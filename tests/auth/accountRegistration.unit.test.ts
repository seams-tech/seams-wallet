import { expect, test } from '@playwright/test';
import { requireParsed } from '../../packages/mpc-wallet/src/protocol/passkey-custody/primitives';
import {
  parseAccountMethodId,
  parseWalletId,
} from '../../packages/mpc-wallet/src/protocol/domainIds';
import type { RegistrationIntentV1 } from '../../packages/mpc-wallet/src/protocol/registration/registrationIntent';
import { createRegistrationSetupOperationId } from '../../packages/mpc-wallet/src/protocol/registration/registrationSetupOperation';
import type { SignedIn } from '../../packages/auth/src/worker/core';
import { generateTokenSigningJwk, importTokenSigner } from '../../packages/auth/src/proofs/tokens';
import {
  parseAccountProof,
  verifyAccountEmail,
  verifyAccountPasskey,
  verifyAccountRegistration,
  verifyAccountWalletOwner,
} from '../../packages/mpc-wallet-server/src/accountLayer/accountRegistrationProof';
import { parseAuthWorkerTrust } from '../../packages/mpc-wallet-server/src/accountLayer/authWorkerTrust';
import { CloudflareD1WalletAuthMethodService } from '../../packages/mpc-wallet-server/src/router/cloudflare/d1/wallet/d1WalletAuthMethodService';
import { handleRouterApiWalletRegistrationSetup } from '../../packages/mpc-wallet-server/src/router/domains/walletRegistration/walletRegistrationRoutes';
import { createRouterApiRouteDefinitions } from '../../packages/mpc-wallet-server/src/router/framework/routeDefinitions';
import { createSoftwarePasskey } from '../conformance/ceremonies/passkeyCredentials';
import {
  ACCOUNT_ORIGIN,
  ENVIRONMENT_ID,
  ISSUER,
  PROJECT_ID,
  RP_ID,
  openAuthWorker,
  type AuthWorkerHarness,
} from './harness';

// The proof that founds the wallet of an account, with statements of the real Auth Worker. The
// wallet pins the public key of the statement, and only when the assertion verifies with it.

let worker: AuthWorkerHarness;

test.beforeAll(async () => {
  worker = await openAuthWorker();
});

test.afterAll(async () => {
  await worker.close();
});

const DIGEST = 'registration-intent-digest-0123456789abcdef';

const EMAIL_METHOD = {
  kind: 'email_otp',
  proofKind: 'account',
  email: 'owner@example.test',
  providerSubject: 'owner@example.test',
};

async function signUp() {
  const { passkey, session } = await worker.signUpWithPasskey();
  return { passkey, accountId: session.accountId, methodId: session.methods[0]?.id ?? '' };
}

type Account = Awaited<ReturnType<typeof signUp>>;

async function prove(account: Account, challenge = DIGEST) {
  const proof = await worker.passkeyProof(account.passkey, 'wallet', challenge);
  const answer = await worker.call('/v1/proofs', { audience: 'wallet', challenge, proof });
  const { statement } = worker.requireOk<{ statement: string }>(answer);
  return { statement, assertion: proof.assertion };
}

function verify(
  account: Account,
  proof: { statement: string; assertion: unknown },
  overrides: {
    intent?: object;
    jwks?: object;
    nowMs?: number;
    intentDigestB64u?: string;
    expectedOrigin?: string;
  } = {},
) {
  const intent = {
    walletId: account.accountId,
    foundingWalletAuthMethodId: account.methodId,
    authMethod: { kind: 'passkey', rpId: RP_ID },
    ...overrides.intent,
  } as unknown as RegistrationIntentV1;
  return verifyAccountRegistration({
    orgId: 'org-1',
    authWorker: parseAuthWorkerTrust(
      ISSUER,
      JSON.stringify(overrides.jwks ?? worker.jwks),
      ENVIRONMENT_ID,
    ),
    proof,
    intent,
    intentDigestB64u: overrides.intentDigestB64u ?? DIGEST,
    expectedOrigin: overrides.expectedOrigin ?? ACCOUNT_ORIGIN,
    nowMs: overrides.nowMs ?? worker.clock.nowMs,
  });
}

test('the wallet pins the passkey of the account that signed up', async () => {
  const account = await signUp();
  expect(await verify(account, await prove(account))).toMatchObject({
    ok: true,
    authority: {
      kind: 'passkey',
      walletId: account.accountId,
      rpId: RP_ID,
      credentialIdB64u: account.passkey.credentialIdB64u,
      credentialPublicKeyB64u: account.passkey.publicKeyB64u,
      registrationIntentDigestB64u: DIGEST,
    },
  });
});

test('a statement serves only its account, its method and its ceremony', async () => {
  const account = await signUp();
  const proof = await prove(account);
  const other = await signUp();
  for (const refused of [
    verify(other, proof),
    verify(account, proof, { intent: { walletId: other.accountId } }),
    verify(account, proof, { intent: { foundingWalletAuthMethodId: other.methodId } }),
    verify(account, proof, { intentDigestB64u: 'another-registration-digest-0123456789' }),
    verify(account, proof, { intent: { authMethod: EMAIL_METHOD } }),
    verify(account, proof, { nowMs: worker.clock.nowMs + 3 * 60_000 }),
  ]) {
    expect(await refused).toMatchObject({ ok: false });
  }
});

test('the assertion must verify with the key of the statement, on the account origin', async () => {
  const account = await signUp();
  const { statement, assertion } = await prove(account);
  const forged = await worker.passkeyProof(account.passkey, 'wallet', DIGEST, {
    signingKey: createSoftwarePasskey().privateKey,
  });
  const login = await worker.passkeyProof(account.passkey, 'login', DIGEST);
  const other = await worker.passkeyProof((await signUp()).passkey, 'wallet', DIGEST);
  const unverified = await worker.passkeyProof(account.passkey, 'wallet', DIGEST, {
    userVerified: false,
  });
  for (const refused of [forged, login, other, unverified]) {
    expect(await verify(account, { statement, assertion: refused.assertion })).toMatchObject({
      ok: false,
    });
  }
  for (const overrides of [
    { expectedOrigin: 'https://shop.example.test' },
    { intent: { authMethod: { kind: 'passkey', rpId: 'shop.example.test' } } },
  ]) {
    expect(await verify(account, { statement, assertion }, overrides)).toMatchObject({ ok: false });
  }
});

test('an email statement, another signer and no Auth Worker pin no passkey', async () => {
  const account = await signUp();
  const proof = await prove(account);
  const { publicJwk } = await importTokenSigner(await generateTokenSigningJwk());
  expect(await verify(account, proof, { jwks: { keys: [publicJwk] } })).toMatchObject({
    code: 'unauthorized',
  });
  expect(
    await verifyAccountRegistration({
      orgId: 'org-1',
      authWorker: null,
      proof,
      intent: { authMethod: { kind: 'passkey', rpId: RP_ID } } as unknown as RegistrationIntentV1,
      intentDigestB64u: DIGEST,
      expectedOrigin: ACCOUNT_ORIGIN,
      nowMs: worker.clock.nowMs,
    }),
  ).toMatchObject({ code: 'not_configured' });

  const other = await emailAccount();
  expect(
    await verify(
      { ...account, accountId: other.accountId, methodId: other.methodId },
      { statement: await other.prove(), assertion: proof.assertion },
    ),
  ).toMatchObject({ code: 'unauthorized' });
});

/** An account with an email method, and the proof of its address for one purpose. */
async function emailAccount() {
  const email = `founding-${crypto.randomUUID()}@example.test`;
  const session = worker.requireOk<{ accountId: string; methods: { id: string }[] }>(
    await worker.signInWithEmail(email),
  );
  const methodId = session.methods[0]?.id ?? '';
  const prove = async (purpose = 'create_wallet', challenge = DIGEST) => {
    const sent = worker.requireOk<{ codeId: string }>(
      await worker.call('/v1/email-codes', { audience: 'wallet', challenge, purpose, methodId }),
    );
    const proof = { factor: 'email_code', codeId: sent.codeId, code: worker.emailCode(email) };
    const answer = await worker.call('/v1/proofs', { audience: 'wallet', challenge, proof });
    return worker.requireOk<{ statement: string }>(answer).statement;
  };
  const authMethod = { ...EMAIL_METHOD, email, providerSubject: email };
  const check = (statement: string, intent: object = {}) =>
    verify(
      { passkey: createSoftwarePasskey(), accountId: session.accountId, methodId },
      { statement, assertion: undefined },
      { intent: { authMethod, ...intent } },
    );
  return { email, accountId: session.accountId, methodId, prove, authMethod, check };
}

test('the wallet pins the address of the account that signed up with an email code', async () => {
  const account = await emailAccount();
  expect(await account.check(await account.prove())).toMatchObject({
    ok: true,
    authority: {
      kind: 'email_otp',
      walletId: account.accountId,
      email: account.email,
      providerSubject: account.email,
      registrationAuthorityId: DIGEST,
      registrationIntentDigestB64u: DIGEST,
    },
  });
});

test('an email statement serves only its address, its purpose and its ceremony', async () => {
  const account = await emailAccount();
  const statement = await account.prove();
  const other = await emailAccount();
  for (const refused of [
    account.check(await account.prove('wallet_unlock')),
    account.check(await account.prove('create_wallet', 'another-digest-0123456789abcdef')),
    account.check(await other.prove()),
    account.check(statement, { authMethod: other.authMethod }),
    account.check(statement, { authMethod: { ...account.authMethod, providerSubject: 'google' } }),
    account.check(statement, { authMethod: { ...account.authMethod, proofKind: 'otp_challenge' } }),
    account.check(statement, { walletId: other.accountId }),
    account.check(statement, { foundingWalletAuthMethodId: other.methodId }),
  ]) {
    expect(await refused).toMatchObject({ ok: false, code: 'unauthorized' });
  }
  expect(await account.check(statement)).toMatchObject({ ok: true });
});

test('a method of the account is added with a proof for that addition only', async () => {
  const first = await signUp();
  const proof = await prove(first);
  const trust = {
    authWorker: parseAuthWorkerTrust(ISSUER, JSON.stringify(worker.jwks), ENVIRONMENT_ID),
    intentDigestB64u: DIGEST,
    nowMs: worker.clock.nowMs,
  };
  const passkey = {
    ...trust,
    proof,
    walletId: requireParsed(parseWalletId(first.accountId), 'test'),
    methodId: requireParsed(parseAccountMethodId(first.methodId), 'test'),
    rpId: RP_ID,
    expectedOrigin: ACCOUNT_ORIGIN,
  };
  expect(await verifyAccountPasskey(passkey)).toMatchObject({
    ok: true,
    credential: { credentialPublicKeyB64u: first.passkey.publicKeyB64u },
  });
  const second = await signUp();
  for (const other of [
    { walletId: requireParsed(parseWalletId(second.accountId), 'test') },
    { methodId: requireParsed(parseAccountMethodId(second.methodId), 'test') },
    { intentDigestB64u: 'another-addition-digest-0123456789ab' },
  ]) {
    expect(await verifyAccountPasskey({ ...passkey, ...other })).toMatchObject({ ok: false });
  }

  const account = await emailAccount();
  const email = {
    ...trust,
    proof: { statement: await account.prove('add_to_wallet'), assertion: undefined },
    walletId: requireParsed(parseWalletId(account.accountId), 'test'),
    methodId: requireParsed(parseAccountMethodId(account.methodId), 'test'),
    email: account.email,
    purpose: 'add_to_wallet',
    orgId: 'org-1',
  } as const;
  expect(await verifyAccountEmail(email)).toMatchObject({
    ok: true,
    authority: { providerSubject: account.email },
  });
  // A code that founds a wallet does not add a method, and the reverse.
  expect(await verifyAccountEmail({ ...email, purpose: 'create_wallet' })).toMatchObject({
    code: 'unauthorized',
  });
  expect(
    await verifyAccountEmail({ ...email, proof: { ...proof, statement: await account.prove() } }),
  ).toMatchObject({ code: 'unauthorized' });
  expect(await account.check(await account.prove('add_to_wallet'))).toMatchObject({ ok: false });
});

test('a statement of another environment of the same Auth Worker pins nothing', async () => {
  const account = await signUp();
  const proof = await prove(account);
  const input = {
    proof,
    intentDigestB64u: DIGEST,
    walletId: requireParsed(parseWalletId(account.accountId), 'test'),
    methodId: requireParsed(parseAccountMethodId(account.methodId), 'test'),
    rpId: RP_ID,
    expectedOrigin: ACCOUNT_ORIGIN,
    nowMs: worker.clock.nowMs,
  };
  const keys = JSON.stringify(worker.jwks);
  const verifyIn = (environmentId: string) =>
    verifyAccountPasskey({
      ...input,
      authWorker: parseAuthWorkerTrust(ISSUER, keys, environmentId),
    });
  expect(await verifyIn(ENVIRONMENT_ID)).toMatchObject({ ok: true });
  expect(await verifyIn('project-1:staging')).toMatchObject({ ok: false, code: 'unauthorized' });
});

test('only the signed-in account reserves the wallet ID that is its account ID', async () => {
  const { session } = await worker.signUpWithPasskey();
  const other = worker.requireOk<SignedIn>(
    await worker.signInWithEmail(`reserve-${crypto.randomUUID()}@example.test`),
  );
  const input = {
    authWorker: parseAuthWorkerTrust(ISSUER, JSON.stringify(worker.jwks), ENVIRONMENT_ID),
    wallet: {
      kind: 'provided',
      walletId: requireParsed(parseWalletId(session.accountId), 'test'),
    },
    projectId: PROJECT_ID,
    accountToken: session.loginToken as unknown,
    nowMs: worker.clock.nowMs,
  } as const;
  expect(await verifyAccountWalletOwner(input)).toBeNull();
  const statement = await (await emailAccount()).prove();
  const keys = JSON.stringify(worker.jwks);
  for (const overrides of [
    { accountToken: undefined },
    { accountToken: other.loginToken },
    { accountToken: statement },
    { projectId: 'project-2' },
    { authWorker: parseAuthWorkerTrust(ISSUER, keys, 'project-1:staging') },
    { nowMs: worker.clock.nowMs + 11 * 60_000 },
  ]) {
    expect(await verifyAccountWalletOwner({ ...input, ...overrides })).toMatchObject({
      code: 'unauthorized',
    });
  }
  expect(await verifyAccountWalletOwner({ ...input, authWorker: null })).toMatchObject({
    code: 'not_configured',
  });
  // A wallet with no account needs no login.
  for (const wallet of [
    undefined,
    { kind: 'server_allocated' } as const,
    {
      kind: 'provided',
      walletId: requireParsed(parseWalletId('brave-fox-abc123'), 'test'),
    } as const,
  ]) {
    expect(
      await verifyAccountWalletOwner({ ...input, wallet, accountToken: undefined }),
    ).toBeNull();
  }
});

test('the setup of another account reserves nothing', async () => {
  const { session } = await worker.signUpWithPasskey();
  const authWorker = parseAuthWorkerTrust(ISSUER, JSON.stringify(worker.jwks), ENVIRONMENT_ID);
  const route = createRouterApiRouteDefinitions().find(
    (definition) => definition.id === 'wallet_registration_setup',
  );
  let reservations = 0;
  const setup = (accountToken: unknown) =>
    handleRouterApiWalletRegistrationSetup({
      body: {
        registrationOperationId: createRegistrationSetupOperationId(),
        completion: 'wallet_session',
        wallet: { kind: 'provided', walletId: session.accountId },
        authMethod: { kind: 'passkey', rpId: RP_ID },
        signerSelection: {
          kind: 'signer_set',
          signers: [
            {
              kind: 'near_ed25519',
              accountProvisioning: {
                kind: 'implicit_account',
                accountIdSource: 'ed25519_public_key',
              },
              signerSlot: 1,
              participantIds: [1, 2],
              derivationVersion: 1,
            },
          ],
        },
        accountToken,
      },
      headers: { authorization: 'Bearer pk_test_1', 'x-seams-environment-id': ENVIRONMENT_ID },
      origin: 'https://app.example.test',
      route,
      services: {
        walletRegistration: {
          refuseForeignAccountWallet: (
            input: Pick<Parameters<typeof verifyAccountWalletOwner>[0], 'wallet' | 'accountToken'>,
          ) =>
            verifyAccountWalletOwner({
              ...input,
              authWorker,
              projectId: PROJECT_ID,
              nowMs: worker.clock.nowMs,
            }),
        },
        // The key store of a hosted deployment reserves the wallet with this call.
        registrationContext: {
          resolve: async () => {
            reservations += 1;
            return { ok: false, status: 403, code: 'publishable_key_invalid', message: 'stop' };
          },
        },
      },
    } as never);
  const other = worker.requireOk<SignedIn>(
    await worker.signInWithEmail(`setup-${crypto.randomUUID()}@example.test`),
  );
  for (const token of [undefined, 'not-a-token', other.loginToken]) {
    expect(await setup(token)).toMatchObject({ status: 401 });
  }
  expect(reservations).toBe(0);
  expect(await setup(session.loginToken)).toMatchObject({ status: 403 });
  expect(reservations).toBe(1);
});

test('only an ID that auth makes is the ID of an account method', () => {
  const id = `passkey_${'A'.repeat(22)}`;
  expect(parseAccountMethodId(id)).toMatchObject({ ok: true });
  for (const value of ['wallet-auth-method:abc', 'passkey_short', `${id}x`, `acct_${id}`, '', 1]) {
    expect(parseAccountMethodId(value)).toMatchObject({ ok: false });
  }
});

test('a wallet with the ID of an account is created only with the proof of the account', async () => {
  // The refusal comes before the service reads anything, so it needs no database.
  const service = Object.create(
    CloudflareD1WalletAuthMethodService.prototype,
  ) as CloudflareD1WalletAuthMethodService;
  const { accountId, methodId } = await signUp();
  for (const authority of [
    { kind: 'passkey', webauthnRegistration: {} },
    { kind: 'email_otp', emailOtpRegistrationProof: {} },
  ]) {
    for (const intent of [
      { walletId: accountId, foundingWalletAuthMethodId: 'wallet-auth-method:abc' },
      { walletId: 'brave-fox-abc123', foundingWalletAuthMethodId: methodId },
    ]) {
      expect(
        await service.verifyRegistrationAuthorityForIntent({ authority, intent } as never),
      ).toMatchObject({ ok: false, code: 'unauthorized' });
    }
  }
});

test('the body of an account proof needs a statement', () => {
  expect(parseAccountProof({ statement: 's', assertion: {} })).toEqual({
    statement: 's',
    assertion: {},
  });
  for (const value of [null, 's', {}, { statement: 1 }, ['s']]) {
    expect(parseAccountProof(value)).toBeNull();
  }
});
