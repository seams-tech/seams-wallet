import { expect, test } from '@playwright/test';
import { requireParsed } from '../../packages/mpc-wallet/src/protocol/passkey-custody/primitives';
import {
  parseWalletAuthMethodId,
  parseWalletAuthorityId,
  parseWalletId,
} from '../../packages/mpc-wallet/src/protocol/domainIds';
import type { WalletAuthMethodRecordV2 } from '../../packages/mpc-wallet/src/protocol/walletAuthMethodRecord';
import {
  generateTokenSigningJwk,
  importTokenSigner,
  issueRemovalNotice,
} from '../../packages/auth/src/proofs/tokens';
import {
  answerRemovalNotice,
  type MethodRevocationPorts,
} from '../../packages/mpc-wallet-server/src/accountLayer/methodRevocation';
import { recordedCalls, routerWith } from '../conformance/routes/routeHarness';
import { ENVIRONMENT_ID, ISSUER } from './harness';

// The removal subscriber of the wallet server: what it answers, and what it revokes before it
// agrees. The stores are fakes; the journeys run the same batch over the real database.

const SUBSCRIBER_URL = 'https://gateway.example.test/wallet/method-removal';
const WALLET_ID = requireParsed(parseWalletId('wallet-removal-1'), 'test');
const methodIdOf = (id: string) => requireParsed(parseWalletAuthMethodId(id), 'test');

function emailMethod(id: string) {
  return {
    version: 'wallet_auth_method_v2',
    walletAuthMethodId: methodIdOf(id),
    walletId: WALLET_ID,
    walletAuthorityId: requireParsed(parseWalletAuthorityId('authority-1'), 'test'),
    createdAtMs: 1,
    updatedAtMs: 1,
    status: 'active',
    activatedAtMs: 1,
    kind: 'email_otp',
    emailHashHex: 'ab'.repeat(32),
    registrationAuthorityId: 'registration-1',
  } as WalletAuthMethodRecordV2;
}

async function removal(options: { methods: string[]; commit?: string }) {
  const signer = await importTokenSigner(await generateTokenSigningJwk());
  const trust = {
    issuer: ISSUER,
    jwks: { keys: [signer.publicJwk] },
    environmentId: ENVIRONMENT_ID,
  };
  const methods = options.methods.map(emailMethod);
  const batches: unknown[] = [];
  const ports = {
    methods: {
      readByIdV2: async ({ walletAuthMethodId }: { walletAuthMethodId: string }) =>
        methods.find((method) => method.walletAuthMethodId === walletAuthMethodId) ?? null,
      listForWalletV2: async () => methods,
    },
    authorities: {
      readById: async () => ({
        authorityId: 'authority-1',
        walletId: WALLET_ID,
        state: 'active',
        revocationEpoch: 3,
      }),
      revokeWalletAuthMethod: async (batch: unknown) => {
        batches.push(batch);
        return { kind: options.commit ?? 'revoked_method' };
      },
    },
    envelopes: {
      prepareMethodEnvelopeRevocationStatements: async () => ({
        kind: 'prepared',
        statements: ['envelope'],
      }),
    },
    emailOtp: { prepareRevokedMethodStatements: () => ['factor'] },
    prepareOwnerWalletSessionRevocation: () => ['sessions'],
  } as unknown as MethodRevocationPorts;
  const notice = (
    methodId: string,
    accountId: string = WALLET_ID,
    provenMethodId: string = 'email-2',
  ) =>
    issueRemovalNotice(signer, {
      issuer: ISSUER,
      environmentId: ENVIRONMENT_ID,
      nowMs: Date.now(),
      ttlMs: 60_000,
      subscriberUrl: SUBSCRIBER_URL,
      accountId,
      methodId,
      method: 'email_otp',
      provenMethodId,
      removalId: `removal:${methodId}`,
    });
  const answer = async (value: unknown, subscriberUrl = SUBSCRIBER_URL) =>
    await answerRemovalNotice(trust, ports, { notice: value, subscriberUrl });
  return { ports, batches, notice, answer };
}

test('the wallet revokes the method with its sessions, envelope and factor, and then agrees', async () => {
  const wallet = await removal({ methods: ['email-1', 'email-2'] });
  expect(await wallet.answer(await wallet.notice('email-1'))).toEqual({
    status: 200,
    body: { ok: true },
  });
  expect(wallet.batches).toEqual([
    expect.objectContaining({
      walletId: WALLET_ID,
      walletAuthMethodId: 'email-1',
      expectedAuthorityRevocationEpoch: 3,
      sessionRevocationStatements: ['sessions', 'envelope', 'factor'],
    }),
  ]);
});

test('the wallet refuses its last method, and agrees about a method that it does not have', async () => {
  const wallet = await removal({ methods: ['email-1'] });
  expect(await wallet.answer(await wallet.notice('email-1'))).toEqual({
    status: 409,
    body: { ok: false, code: 'last_envelope' },
  });
  for (const notice of [
    await wallet.notice('sign-in-only'),
    await wallet.notice('email-1', 'another-account'),
  ]) {
    expect((await wallet.answer(notice)).status).toBe(200);
  }
  expect(wallet.batches).toEqual([]);
});

test('a method that the wallet does not have removes no method of the wallet', async () => {
  const wallet = await removal({ methods: ['email-1', 'email-2'] });
  for (const prover of ['removed-from-the-wallet', '']) {
    const answer = await wallet.answer(await wallet.notice('email-1', WALLET_ID, prover));
    expect(answer.status).not.toBe(200);
  }
  expect(wallet.batches).toEqual([]);
});

test('a notice for another URL or of no trusted Worker, and a lost commit, stop the removal', async () => {
  const wallet = await removal({ methods: ['email-1', 'email-2'], commit: 'conflict' });
  const notice = await wallet.notice('email-1');
  expect(await wallet.answer(notice, 'https://other.example.test/removal')).toMatchObject({
    status: 401,
  });
  expect(await wallet.answer('not-a-notice')).toMatchObject({ status: 401 });
  expect(
    await answerRemovalNotice(null, wallet.ports, { notice, subscriberUrl: SUBSCRIBER_URL }),
  ).toMatchObject({ status: 503 });
  expect(wallet.batches).toEqual([]);
  expect(await wallet.answer(notice)).toEqual({
    status: 503,
    body: { ok: false, code: 'conflict' },
  });
});

test('POST /wallet/method-removal passes the notice and its own URL, and keeps the answer', async () => {
  const reply = { status: 409, body: { ok: false, code: 'last_envelope' } };
  const answer = recordedCalls(reply);
  const router = routerWith({ walletAuthMethods: { answerMethodRemoval: answer.answer } });
  const body = { accountId: WALLET_ID, notice: 'signed-notice' };
  expect(await router.call('POST', '/wallet/method-removal', { body })).toEqual(reply);
  expect(answer.calls).toEqual([{ notice: 'signed-notice', subscriberUrl: SUBSCRIBER_URL }]);
  expect(
    await router.call('POST', '/wallet/method-removal', { body: { notice: 'signed-notice' } }),
  ).toMatchObject({ status: 400 });
});
