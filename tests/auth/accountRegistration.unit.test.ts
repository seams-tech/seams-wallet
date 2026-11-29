import { expect, test } from '@playwright/test';
import type { RegistrationIntentV1 } from '../../packages/shared-ts/src/utils/registrationIntent';
import { generateTokenSigningJwk, importTokenSigner } from '../../packages/auth/src/proofs/tokens';
import {
  parseAccountProof,
  verifyAccountPasskeyRegistration,
} from '../../packages/mpc-wallet-server/src/accountLayer/accountRegistrationProof';
import { parseAuthWorkerTrust } from '../../packages/mpc-wallet-server/src/accountLayer/authWorkerTrust';
import { createSoftwarePasskey } from '../conformance/ceremonies/passkeyCredentials';
import { ACCOUNT_ORIGIN, ISSUER, RP_ID, openAuthWorker, type AuthWorkerHarness } from './harness';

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
  return verifyAccountPasskeyRegistration({
    authWorker: parseAuthWorkerTrust(ISSUER, JSON.stringify(overrides.jwks ?? worker.jwks)),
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
    verify(account, proof, { intent: { authMethod: { kind: 'email_otp' } } }),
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
    await verifyAccountPasskeyRegistration({
      authWorker: null,
      proof,
      intent: { authMethod: { kind: 'passkey', rpId: RP_ID } } as unknown as RegistrationIntentV1,
      intentDigestB64u: DIGEST,
      expectedOrigin: ACCOUNT_ORIGIN,
      nowMs: worker.clock.nowMs,
    }),
  ).toMatchObject({ code: 'not_configured' });

  const email = `founding-${crypto.randomUUID()}@example.test`;
  const session = worker.requireOk<{ accountId: string; methods: { id: string }[] }>(
    await worker.signInWithEmail(email),
  );
  const methodId = session.methods[0]?.id ?? '';
  const sent = worker.requireOk<{ codeId: string }>(
    await worker.call('/v1/email-codes', {
      audience: 'wallet',
      challenge: DIGEST,
      purpose: 'wallet_unlock',
      methodId,
    }),
  );
  const { statement } = worker.requireOk<{ statement: string }>(
    await worker.call('/v1/proofs', {
      audience: 'wallet',
      challenge: DIGEST,
      proof: { factor: 'email_code', codeId: sent.codeId, code: worker.emailCode(email) },
    }),
  );
  expect(
    await verify(
      { ...account, accountId: session.accountId, methodId },
      { statement, assertion: proof.assertion },
    ),
  ).toMatchObject({ code: 'unauthorized' });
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
