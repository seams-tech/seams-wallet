import { expect, test } from '@playwright/test';
import { requireParsed } from '../../packages/mpc-wallet/src/protocol/passkey-custody/primitives';
import { sha256HexUtf8 } from '../../packages/shared-ts/src/utils/digests';
import {
  parseWalletAuthMethodId,
  parseWalletAuthorityId,
  parseWalletId,
} from '../../packages/mpc-wallet/src/protocol/domainIds';
import type { WalletEmailOtpLoginOperation } from '../../packages/mpc-wallet/src/protocol/emailOtpDomain';
import type { WalletAuthMethodRecordV2 } from '../../packages/mpc-wallet/src/protocol/walletAuthMethodRecord';
import { generateTokenSigningJwk, importTokenSigner } from '../../packages/auth/src/proofs/tokens';
import type { SignedIn } from '../../packages/auth/src/worker/core';
import { parseAuthWorkerTrust } from '../../packages/mpc-wallet-server/src/accountLayer/authWorkerTrust';
import { createEmailStatementService } from '../../packages/mpc-wallet-server/src/accountLayer/emailStatementProofs';
import { CloudflareD1EmailOtpGrantStore } from '../../packages/mpc-wallet-server/src/router/cloudflare/d1/emailOtp/d1EmailOtpGrantStore';
import type { ScopedD1Prepare } from '../../packages/mpc-wallet-server/src/core/emailOtpD1Statements';
import { D1_BATCH_CAS_GUARD_SQL } from '../../packages/mpc-wallet-server/src/storage/d1Sql';
import { openSignerD1 } from '../fixtures/signer-d1.mjs';
import { ENVIRONMENT_ID, ISSUER, openAuthWorker, type AuthWorkerHarness } from './harness';

// The proof of an Email OTP method by a statement of the real Auth Worker, over the real signer
// database: the wallet server issues the challenge, uses it once and answers a login grant.

let worker: AuthWorkerHarness;
let signer: Awaited<ReturnType<typeof openSignerD1>>;

test.beforeAll(async () => {
  worker = await openAuthWorker();
  signer = await openSignerD1();
});

test.afterAll(async () => {
  await worker.close();
  await signer.close();
});

const walletIdOf = (value: string) => requireParsed(parseWalletId(value), 'test');
const methodIdOf = (value: string) => requireParsed(parseWalletAuthMethodId(value), 'test');

/** An account with an email method in auth, and the wallet that pinned that method. */
async function emailWallet(options: { pinnedEmail?: string; limited?: boolean } = {}) {
  const email = `statement-${crypto.randomUUID()}@example.test`;
  const session = worker.requireOk<SignedIn>(await worker.signInWithEmail(email));
  const walletId = walletIdOf(session.accountId);
  const walletAuthMethodId = methodIdOf(session.methods[0]?.id ?? '');
  const method = {
    version: 'wallet_auth_method_v2',
    walletAuthMethodId,
    walletId,
    walletAuthorityId: requireParsed(parseWalletAuthorityId('authority-1'), 'test'),
    createdAtMs: 1,
    updatedAtMs: 1,
    status: 'active',
    activatedAtMs: 1,
    kind: 'email_otp',
    emailHashHex: await sha256HexUtf8(options.pinnedEmail ?? email),
    registrationAuthorityId: 'registration-1',
  } as WalletAuthMethodRecordV2;
  const prepare: ScopedD1Prepare = (sql, values) =>
    signer.database
      .prepare(sql)
      .bind('namespace-1', 'org-1', 'project-1', 'env-1', ...values) as never;
  const grants = new CloudflareD1EmailOtpGrantStore({ prepare });
  const ports = {
    authWorker: parseAuthWorkerTrust(ISSUER, JSON.stringify(worker.jwks), ENVIRONMENT_ID),
    prepare,
    readMethod: async (id: string) => (id === walletAuthMethodId ? method : null),
    consumeRateLimit: async () =>
      options.limited
        ? ({ ok: false, code: 'rate_limited', message: 'limited' } as const)
        : ({ ok: true } as const),
    batchGuard: () => signer.database.prepare(D1_BATCH_CAS_GUARD_SQL) as never,
    issueLoginGrant: (proof: Parameters<typeof grants.issueLoginGrant>[1]) =>
      grants.issueLoginGrant(120_000, proof),
    maskEmail: (address: string) => `masked ${address}`,
    now: () => worker.clock.nowMs,
  };
  const service = createEmailStatementService(ports);
  const scope = (operation: WalletEmailOtpLoginOperation = 'wallet_unlock') => ({
    walletId,
    walletAuthMethodId,
    operation,
    ownerProofBindingDigest: 'binding-1',
    userId: 'provider-1',
    orgId: 'org-1',
    email,
  });

  async function issue(operation?: WalletEmailOtpLoginOperation): Promise<string> {
    const issued = await service.createEmailStatementChallenge(scope(operation));
    if (!issued.ok) throw new Error(issued.code);
    return issued.challenge;
  }

  /** The owner enters the code in the account origin, and the Auth Worker signs the statement. */
  async function prove(challenge: string): Promise<string> {
    const sent = worker.requireOk<{ codeId: string }>(
      await worker.call('/v1/email-codes', {
        audience: 'wallet',
        challenge,
        purpose: 'wallet_unlock',
        methodId: walletAuthMethodId,
      }),
    );
    const proof = { factor: 'email_code', codeId: sent.codeId, code: worker.emailCode(email) };
    const answer = await worker.call('/v1/proofs', { audience: 'wallet', challenge, proof });
    return worker.requireOk<{ statement: string }>(answer).statement;
  }

  return { service, ports, grants, scope, issue, prove };
}

test('a statement for the challenge gives one login grant for its operation', async () => {
  const wallet = await emailWallet();
  const issued = await wallet.service.createEmailStatementChallenge(wallet.scope());
  expect(issued).toMatchObject({
    ok: true,
    authUrl: ISSUER,
    emailHint: `masked ${wallet.scope().email}`,
  });
  const challenge = await wallet.issue();
  const statement = await wallet.prove(challenge);
  const verified = await wallet.service.verifyEmailStatement({
    ...wallet.scope(),
    challenge,
    statement,
  });
  expect(verified).toMatchObject({ ok: true, challengeId: challenge });
  if (!verified.ok) return;
  expect(await wallet.grants.read(verified.loginGrant)).toMatchObject({
    userId: 'provider-1',
    walletId: wallet.scope().walletId,
    operation: 'wallet_unlock',
    ownerProofBindingDigest: 'binding-1',
    action: 'wallet_email_otp_unseal',
    challengeId: challenge,
  });
  // The challenge is used. The same statement proves nothing more.
  expect(
    await wallet.service.verifyEmailStatement({ ...wallet.scope(), challenge, statement }),
  ).toMatchObject({ ok: false, code: 'challenge_expired_or_invalid' });
});

test('a statement serves only the operation, the binding and the wallet of its challenge', async () => {
  const wallet = await emailWallet();
  const challenge = await wallet.issue();
  const statement = await wallet.prove(challenge);
  const other = await emailWallet();
  for (const scope of [
    wallet.scope('export_key'),
    { ...wallet.scope(), ownerProofBindingDigest: 'binding-2' },
    { ...wallet.scope(), walletId: other.scope().walletId },
    other.scope(),
  ]) {
    expect(
      await wallet.service.verifyEmailStatement({ ...scope, challenge, statement }),
    ).toMatchObject({ ok: false });
  }
  // A refused proof does not use the challenge.
  expect(
    await wallet.service.verifyEmailStatement({ ...wallet.scope(), challenge, statement }),
  ).toMatchObject({ ok: true });
});

test('a challenge of the owner is needed: a statement for another challenge is refused', async () => {
  const wallet = await emailWallet();
  const invented = 'challenge-that-no-wallet-server-issued';
  const statement = await wallet.prove(invented);
  expect(
    await wallet.service.verifyEmailStatement({
      ...wallet.scope(),
      challenge: invented,
      statement,
    }),
  ).toMatchObject({ ok: false, code: 'challenge_expired_or_invalid' });
  const challenge = await wallet.issue();
  expect(
    await wallet.service.verifyEmailStatement({ ...wallet.scope(), challenge, statement }),
  ).toMatchObject({ ok: false, code: 'challenge_expired_or_invalid' });
});

test('an expired challenge, another address and another signer are refused', async () => {
  const wallet = await emailWallet();
  const challenge = await wallet.issue();
  const statement = await wallet.prove(challenge);
  const late = createEmailStatementService({
    ...wallet.ports,
    now: () => worker.clock.nowMs + 11 * 60_000,
  });
  expect(
    await late.verifyEmailStatement({ ...wallet.scope(), challenge, statement }),
  ).toMatchObject({ ok: false });

  const moved = await emailWallet({ pinnedEmail: 'another@example.test' });
  const movedChallenge = await moved.issue();
  expect(
    await moved.service.verifyEmailStatement({
      ...moved.scope(),
      challenge: movedChallenge,
      statement: await moved.prove(movedChallenge),
    }),
  ).toMatchObject({ ok: false, code: 'challenge_expired_or_invalid' });

  const { publicJwk } = await importTokenSigner(await generateTokenSigningJwk());
  const untrusted = createEmailStatementService({
    ...wallet.ports,
    authWorker: parseAuthWorkerTrust(ISSUER, JSON.stringify({ keys: [publicJwk] }), ENVIRONMENT_ID),
  });
  expect(
    await untrusted.verifyEmailStatement({ ...wallet.scope(), challenge, statement }),
  ).toMatchObject({ ok: false, code: 'challenge_expired_or_invalid' });
});

test('an owner proof spends its challenge in the batch of its operation, with no grant', async () => {
  const wallet = await emailWallet();
  const challenge = await wallet.issue();
  const statement = await wallet.prove(challenge);
  const proof = { ...wallet.scope(), challenge, statement };
  const first = await wallet.service.prepareEmailStatement(proof);
  expect(first).toMatchObject({ ok: true, challengeId: challenge });
  expect(first).not.toHaveProperty('loginGrant');
  // Until a batch commits, the challenge stays: a commit that failed can be sent again.
  const second = await wallet.service.prepareEmailStatement(proof);
  if (!first.ok || !second.ok) throw new Error('the statement was refused');
  await signer.database.batch(first.consumeInBatch as never);
  // The guard aborts a second batch that would spend the same challenge.
  await expect(signer.database.batch(second.consumeInBatch as never)).rejects.toThrow();
  expect(await wallet.service.prepareEmailStatement(proof)).toMatchObject({
    ok: false,
    code: 'challenge_expired_or_invalid',
  });
});

test('the source proof of an addition uses its challenge once, with no grant', async () => {
  const wallet = await emailWallet();
  const challenge = await wallet.issue();
  const statement = await wallet.prove(challenge);
  const proof = { ...wallet.scope(), challenge, statement };
  const consumed = await wallet.service.consumeEmailStatement(proof);
  expect(consumed).toEqual({ ok: true, challengeId: challenge });
  expect(await wallet.service.consumeEmailStatement(proof)).toMatchObject({
    ok: false,
    code: 'challenge_expired_or_invalid',
  });
  // A statement for another purpose does not prove this challenge.
  const exported = await wallet.issue('export_key');
  expect(
    await wallet.service.consumeEmailStatement({
      ...wallet.scope('export_key'),
      challenge: exported,
      statement: await wallet.prove(exported),
    }),
  ).toMatchObject({ ok: false, code: 'challenge_expired_or_invalid' });
});

test('a wallet with no account gets no challenge, so the Gateway sends its code', async () => {
  const wallet = await emailWallet();
  const scope = { ...wallet.scope(), walletId: walletIdOf('calm-river-3k7m9p') };
  expect(await wallet.service.createEmailStatementChallenge(scope)).toMatchObject({
    ok: false,
    code: 'not_configured',
  });
  // The Auth Worker would refuse its code: it knows no account with this ID.
  const followed = await worker.call('/v1/methods/wallet', {
    accountId: scope.walletId,
    methodId: scope.walletAuthMethodId,
  });
  expect(followed).toMatchObject({ body: { ok: false, code: 'not_found' } });
});

test('a deployment with no Auth Worker, and a limited caller, get no challenge', async () => {
  const limited = await emailWallet({ limited: true });
  expect(await limited.service.createEmailStatementChallenge(limited.scope())).toMatchObject({
    code: 'rate_limited',
  });
  const without = createEmailStatementService({
    ...limited.ports,
    authWorker: parseAuthWorkerTrust(undefined, undefined, ENVIRONMENT_ID),
  });
  expect(await without.createEmailStatementChallenge(limited.scope())).toMatchObject({
    code: 'not_configured',
  });
  expect(
    await without.verifyEmailStatement({ ...limited.scope(), challenge: 'x', statement: 'x' }),
  ).toMatchObject({ code: 'not_configured' });
  expect(() => parseAuthWorkerTrust(ISSUER, undefined, ENVIRONMENT_ID)).toThrow();
  expect(() => parseAuthWorkerTrust(ISSUER, '{"keys":[]}', ENVIRONMENT_ID)).toThrow();
});
