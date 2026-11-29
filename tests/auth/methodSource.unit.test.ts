import { expect, test } from '@playwright/test';
import { requireParsed } from '../../packages/mpc-wallet/src/protocol/passkey-custody/primitives';
import { sha256HexUtf8 } from '../../packages/shared-ts/src/utils/digests';
import {
  parseWalletAuthorityId,
  parseWalletAuthMethodId,
  parseWalletId,
} from '../../packages/mpc-wallet/src/protocol/domainIds';
import type { WalletAuthMethodRecordV2 } from '../../packages/mpc-wallet/src/protocol/walletAuthMethodRecord';
import type { SignedIn } from '../../packages/auth/src/worker/core';
import {
  generateTokenSigningJwk,
  importTokenSigner,
  issueMethodRequest,
} from '../../packages/auth/src/proofs/tokens';
import type { AuthWorkerTrust } from '../../packages/mpc-wallet-server/src/accountLayer/authWorkerTrust';
import {
  answerMethodRequest,
  type MethodSourcePorts,
} from '../../packages/mpc-wallet-server/src/accountLayer/methodSource';
import { createSoftwarePasskey } from '../conformance/ceremonies/passkeyCredentials';
import { recordedCalls, routerWith } from '../conformance/routes/routeHarness';
import { ENVIRONMENT_ID, ISSUER, openAuthWorker, RP_ID, type AuthWorkerHarness } from './harness';

// A method that the wallet server made (a recovery, a linked device) becomes a login method of
// the account: the real Auth Worker asks, and the real answer of the wallet server comes back.

const SOURCE_URL = 'https://gateway.example.test/wallet/method-source';

let worker: AuthWorkerHarness;

test.beforeAll(async () => {
  worker = await openAuthWorker({ walletMethodSource: SOURCE_URL });
});

test.afterAll(async () => {
  await worker.close();
});

const methodIdOf = (id: string) => requireParsed(parseWalletAuthMethodId(id), 'test');

type Method = Record<string, unknown>;

/** The wallet of an account, with one method that auth does not know. */
async function walletOf(accountId: string, fields: Method, verifiedEmail: string | null = null) {
  const id = methodIdOf(`wallet-auth-method:${crypto.randomUUID()}`);
  const method = {
    version: 'wallet_auth_method_v2',
    walletAuthMethodId: id,
    walletId: requireParsed(parseWalletId(accountId), 'test'),
    walletAuthorityId: requireParsed(parseWalletAuthorityId('authority-2'), 'test'),
    createdAtMs: 1,
    updatedAtMs: 1,
    status: 'active',
    activatedAtMs: 1,
    ...fields,
  } as unknown as WalletAuthMethodRecordV2;
  const ports: MethodSourcePorts = {
    readMethod: async (value) => (value === method.walletAuthMethodId ? method : null),
    readVerifiedEmail: async () => verifiedEmail,
    now: () => worker.clock.nowMs,
  };
  const trust = { issuer: ISSUER, jwks: worker.jwks, environmentId: ENVIRONMENT_ID };
  worker.methodSource.answer = async (body) => {
    const { request } = body as { request: string };
    const reply = await answerMethodRequest(trust, ports, { request, sourceUrl: SOURCE_URL });
    return { status: reply.status, body: reply.body };
  };
  const change = (next: Method) => void Object.assign(method, next);
  return { id, ports, trust, change };
}

async function passkeyMethod(accountId: string, overrides: Method = {}) {
  const passkey = createSoftwarePasskey();
  const wallet = await walletOf(accountId, {
    kind: 'passkey',
    rpId: RP_ID,
    credentialIdB64u: passkey.credentialIdB64u,
    credentialPublicKeyB64u: passkey.publicKeyB64u,
    counter: 0,
    ...overrides,
  });
  return { passkey, ...wallet };
}

const add = (accountId: string, methodId: string) =>
  worker.call('/v1/methods/wallet', { accountId, methodId });

test('a passkey of a recovered wallet signs in to the account', async () => {
  const { session } = await worker.signUpWithPasskey();
  const wallet = await passkeyMethod(session.accountId);
  expect(await worker.signInWithPasskey(wallet.passkey)).not.toMatchObject({ status: 200 });
  expect(await add(session.accountId, wallet.id)).toMatchObject({
    status: 200,
    body: { methodId: wallet.id },
  });
  const signedIn = worker.requireOk<SignedIn>(await worker.signInWithPasskey(wallet.passkey));
  expect(signedIn.accountId).toBe(session.accountId);
  // The same request again changes nothing.
  expect(await add(session.accountId, wallet.id)).toMatchObject({ status: 200 });
});

test('a method that the owner removed from the wallet signs in no more', async () => {
  const { passkey, session } = await worker.signUpWithPasskey();
  const wallet = await passkeyMethod(session.accountId);
  worker.requireOk(await add(session.accountId, wallet.id));
  // A method that the wallet still has stays, whoever asks.
  worker.requireOk(await add(session.accountId, wallet.id));
  worker.requireOk(await worker.signInWithPasskey(wallet.passkey));

  wallet.change({ status: 'revoked', revokedAtMs: 2 });
  expect(await add(session.accountId, wallet.id)).toMatchObject({ status: 404 });
  expect(await worker.signInWithPasskey(wallet.passkey)).not.toMatchObject({ status: 200 });
  worker.requireOk(await worker.signInWithPasskey(passkey));

  // The last method of the account stays, and so does one that the wallet does not know.
  const first = session.methods[0]?.id ?? '';
  wallet.change({ walletAuthMethodId: first });
  expect(await add(session.accountId, first)).toMatchObject({ status: 404 });
  worker.requireOk(await worker.signInWithPasskey(passkey));
});

test('an email method of a linked device gets its own codes', async () => {
  const email = `linked-${crypto.randomUUID()}@example.test`;
  const session = worker.requireOk<SignedIn>(await worker.signInWithEmail(email));
  const fields = { kind: 'email_otp', emailHashHex: await sha256HexUtf8(email) };
  const wallet = await walletOf(session.accountId, fields, email);
  expect(await add(session.accountId, wallet.id)).toMatchObject({ status: 200 });
  const code = {
    audience: 'wallet',
    challenge: 'wallet-challenge-0123456789',
    purpose: 'wallet_unlock',
    methodId: wallet.id,
  };
  expect(await worker.call('/v1/email-codes', code)).toMatchObject({ status: 200 });

  // An address that is not the one of the method does not become a login method.
  const other = await walletOf(session.accountId, fields, 'someone-else@example.test');
  expect(await add(session.accountId, other.id)).toMatchObject({ status: 404 });
});

test('a method of another account, another relying party or no wallet is not added', async () => {
  const { session } = await worker.signUpWithPasskey();
  const other = await worker.signUpWithPasskey();
  const wallet = await passkeyMethod(session.accountId);
  expect(await add(other.session.accountId, wallet.id)).toMatchObject({ status: 404 });
  expect(await add(session.accountId, 'wallet-auth-method:unknown')).toMatchObject({ status: 404 });
  for (const overrides of [
    { rpId: 'shop.example.test' },
    { status: 'revoked', revokedAtMs: 2 },
    { kind: 'voiceid' },
  ]) {
    const refused = await passkeyMethod(session.accountId, overrides);
    expect(await add(session.accountId, refused.id)).toMatchObject({ status: 404 });
  }
  // The route makes no account, and it takes no passkey that another account has.
  const none = await passkeyMethod('acct_0000000000000000000000');
  expect(await add('acct_0000000000000000000000', none.id)).toMatchObject({ status: 404 });
  const taken = await passkeyMethod(session.accountId, {
    credentialIdB64u: other.passkey.credentialIdB64u,
  });
  expect(await add(session.accountId, taken.id)).toMatchObject({ body: { code: 'method_exists' } });
});

test('with no configured wallet server, and with one that does not answer, nothing is added', async () => {
  const { session } = await worker.signUpWithPasskey();
  worker.methodSource.answer = async () => {
    throw new Error('The wallet server did not answer');
  };
  expect(await add(session.accountId, 'wallet-auth-method:a')).not.toMatchObject({ status: 200 });
  // An answer of a server that is not ready says nothing about the method, so the caller asks again.
  for (const status of [503, 429]) {
    worker.methodSource.answer = async () => ({ status, body: { ok: false, code: 'unavailable' } });
    expect(await add(session.accountId, 'wallet-auth-method:a')).toMatchObject({
      body: { code: 'internal' },
    });
  }
  const without = await openAuthWorker();
  const account = await without.signUpWithPasskey();
  expect(
    await without.call('/v1/methods/wallet', {
      accountId: account.session.accountId,
      methodId: 'wallet-auth-method:a',
    }),
  ).toMatchObject({ status: 404 });
  await without.close();
});

test('the wallet server answers only the trusted Auth Worker, for its own URL', async () => {
  const { session } = await worker.signUpWithPasskey();
  const wallet = await passkeyMethod(session.accountId);
  const signer = await importTokenSigner(await generateTokenSigningJwk());
  const request = (sourceUrl: string) =>
    issueMethodRequest(signer, {
      issuer: ISSUER,
      environmentId: ENVIRONMENT_ID,
      nowMs: worker.clock.nowMs,
      ttlMs: 60_000,
      sourceUrl,
      accountId: session.accountId,
      methodId: wallet.id,
    });
  const trust = {
    issuer: ISSUER,
    jwks: { keys: [signer.publicJwk] },
    environmentId: ENVIRONMENT_ID,
  };
  const answer = async (value: unknown, trusted: AuthWorkerTrust | null = trust) =>
    await answerMethodRequest(trusted, wallet.ports, { request: value, sourceUrl: SOURCE_URL });
  expect(await answer(await request(SOURCE_URL))).toMatchObject({ status: 200 });
  expect(await answer(await request('https://other.example.test/source'))).toMatchObject({
    status: 401,
  });
  expect(await answer(await request(SOURCE_URL), wallet.trust)).toMatchObject({ status: 401 });
  expect(await answer('not-a-request')).toMatchObject({ status: 401 });
  expect(await answer(await request(SOURCE_URL), null)).toMatchObject({ status: 503 });
});

test('POST /wallet/method-source passes the request and its own URL, and keeps the answer', async () => {
  const reply = { status: 404, body: { ok: false, code: 'not_found' } };
  const answer = recordedCalls(reply);
  const router = routerWith({ walletAuthMethods: { answerMethodRequest: answer.answer } });
  const body = { accountId: 'wallet-1', request: 'signed-request' };
  expect(await router.call('POST', '/wallet/method-source', { body })).toEqual(reply);
  expect(answer.calls).toEqual([{ request: 'signed-request', sourceUrl: SOURCE_URL }]);
  expect(
    await router.call('POST', '/wallet/method-source', { body: { accountId: 'wallet-1' } }),
  ).toMatchObject({ status: 400 });
});
