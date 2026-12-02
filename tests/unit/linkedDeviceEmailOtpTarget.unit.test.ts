import { expect, test } from '@playwright/test';
import type {
  LinkedDeviceApprovalV1,
  LinkedDeviceTargetPreparationV1,
} from '../../packages/mpc-wallet/src/protocol/device-linking/contracts';
import {
  buildLinkedDeviceTargetPreparationV1,
  parseLinkedDeviceEmailOtpChallengeResultV1,
  parseLinkedDeviceEmailOtpChallengeStartRequestV1,
  parseLinkedDeviceEmailOtpChallengeVerifyRequestV1,
} from '../../packages/mpc-wallet/src/protocol/device-linking/parsers';
import {
  parseLinkDeviceSessionId,
  parseLinkedDeviceEnrollmentId,
  parseLinkedDeviceId,
} from '../../packages/mpc-wallet/src/protocol/signing-lanes/ids';
import {
  parseVerifiedEmailAddress,
  parseWalletAuthMethodId,
  parseWalletId,
  parseWalletKeyId,
} from '../../packages/mpc-wallet/src/protocol/domainIds';
import type { EmailOtpWalletEnrollmentRecord } from '../../packages/mpc-wallet-server/src/core/EmailOtpStores';
import type { LinkedDeviceSessionRecordV1 } from '../../packages/mpc-wallet-server/src/core/deviceLinking/linkedDeviceSessionRecord';
import { D1LinkedDeviceEmailOtpTargetFactorV1 } from '../../packages/mpc-wallet-server/src/router/cloudflare/d1/deviceLinking/d1LinkedDeviceEmailOtpTargetFactor';
import { buildEmailOtpEnrollmentFixture } from './helpers/emailOtpAuthMethod.fixtures';
import { sha256HexUtf8 } from '../../packages/shared-ts/src/utils/digests';

function required<T>(parsed: { ok: true; value: T } | { ok: false; error: { message: string } }) {
  if (!parsed.ok) throw new Error(parsed.error.message);
  return parsed.value;
}

const WALLET_ID = required(parseWalletId('wallet-link-target'));
// Only Seams Auth makes a wallet ID of this form: the wallet of an account.
const ACCOUNT_WALLET_ID = required(parseWalletId('acct_AAAAAAAAAAAAAAAAAAAAAA'));
const TARGET_EMAIL = required(parseVerifiedEmailAddress('owner@example.test'));
const ORG_ID = 'org-link-target';
const SOURCE_METHOD_ID = 'wallet-auth-method:email-source';

function linkFixture(walletId: typeof WALLET_ID) {
  const approval = {
    linkSessionId: required(parseLinkDeviceSessionId('link-session:email-target')),
    walletId,
    enrollmentId: required(parseLinkedDeviceEnrollmentId('enrollment:email-target')),
    deviceId: required(parseLinkedDeviceId('linked-device:email-target')),
    targetFactor: { kind: 'email_otp', targetEmail: TARGET_EMAIL },
    expiresAtMs: 10_000,
  } as unknown as LinkedDeviceApprovalV1;
  const preparation: LinkedDeviceTargetPreparationV1 = buildLinkedDeviceTargetPreparationV1({
    linkSessionId: approval.linkSessionId,
    walletId: approval.walletId,
    enrollmentId: approval.enrollmentId,
    deviceId: approval.deviceId,
    deliveryRecipientPublicKey65B64u:
      'BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU',
    walletAuthMethodId: required(parseWalletAuthMethodId('wallet-auth-method:email-target')),
    ed25519ExportRoot: null,
    targetFactor: { kind: 'email_otp' },
    targetEmail: TARGET_EMAIL,
    ordinarySignerMaterialRecipientRequirements: [
      {
        kind: 'ordinary_signer_material_recipient_requirement_v1',
        walletKeyId: required(parseWalletKeyId('wallet-key:email-target')),
        keyFamily: 'ed25519',
      },
    ],
    issuedAtMs: 1_000,
    expiresAtMs: 10_000,
  });
  return { approval, preparation };
}

function targetFactor(
  enrollment: EmailOtpWalletEnrollmentRecord | null,
  walletId: typeof WALLET_ID = WALLET_ID,
) {
  const issued: Record<string, unknown>[] = [];
  const statementChallenges: Record<string, unknown>[] = [];
  const consumed: Record<string, unknown>[] = [];
  const provider = new D1LinkedDeviceEmailOtpTargetFactorV1({
    issuer: {
      create: async (input: Record<string, unknown>) => {
        issued.push(input);
        return {
          ok: true,
          challenge: { challengeId: 'challenge-1', issuedAtMs: 1_000, expiresAtMs: 5_000 },
          delivery: { emailHint: 'o***@example.test' },
        };
      },
    } as never,
    verifier: {} as never,
    enrollments: { readEnrollment: async () => enrollment },
    emailStatements: {
      createEmailStatementChallenge: async (input) => {
        statementChallenges.push(input);
        return {
          ok: true,
          challenge: 'statement-challenge-1',
          expiresAtMs: 6_000,
          authUrl: 'https://auth.example.test',
          emailHint: 'o***@example.test',
        };
      },
      consumeEmailStatement: async (input) => {
        consumed.push(input);
        return { ok: true, challengeId: input.challenge };
      },
    },
    methods: {
      listForWalletV2: async () =>
        enrollment
          ? [
              {
                kind: 'email_otp',
                status: 'active',
                walletAuthMethodId: SOURCE_METHOD_ID,
                emailHashHex: await sha256HexUtf8(enrollment.verifiedEmail),
              } as never,
            ]
          : [],
    },
    orgId: ORG_ID,
    grants: {
      issueV1: async () => ({ kind: 'issued' }),
    } as never,
  });
  return { provider, issued, statementChallenges, consumed, ...linkFixture(walletId) };
}

function start(
  { provider, approval, preparation }: ReturnType<typeof targetFactor>,
  takesAuthWorkerCode = false,
) {
  return provider.startChallengeV1({
    session: {} as LinkedDeviceSessionRecordV1,
    approval,
    preparation,
    resend: false,
    takesAuthWorkerCode,
    requestedAtMs: 1_000,
  });
}

function walletEnrollment(
  email: string,
  walletId: typeof WALLET_ID = WALLET_ID,
): EmailOtpWalletEnrollmentRecord {
  return buildEmailOtpEnrollmentFixture({
    walletId: String(walletId),
    orgId: ORG_ID,
    providerUserId: 'google:owner-subject',
    email,
    nowMs: 100,
  });
}

test('a wallet with no Email OTP sends a registration code to the typed address', async () => {
  const factor = targetFactor(null);
  const { issued } = factor;
  expect(await start(factor)).toMatchObject({ kind: 'sent', challengeId: 'challenge-1' });
  expect(issued).toHaveLength(1);
  expect(issued[0]).toMatchObject({
    userId: String(TARGET_EMAIL),
    email: TARGET_EMAIL,
    action: 'wallet_email_otp_registration',
  });
});

test("a wallet with Email OTP sends a device-link code under the enrollment's identity", async () => {
  const factor = targetFactor(walletEnrollment(String(TARGET_EMAIL)));
  const { issued } = factor;
  expect(await start(factor)).toMatchObject({ kind: 'sent' });
  expect(issued).toHaveLength(1);
  expect(issued[0]).toMatchObject({
    userId: 'google:owner-subject',
    orgId: ORG_ID,
    action: 'wallet_email_otp_device_link',
    operation: 'device_link',
  });
  // The issuer reads the address from the enrollment, so the request names none.
  expect(issued[0]).not.toHaveProperty('email');
});

test("a typed address that is not the enrollment's address is refused", async () => {
  const factor = targetFactor(walletEnrollment('other@example.test'));
  const { issued } = factor;
  expect(await start(factor)).toMatchObject({ kind: 'refused', code: 'target_email_mismatch' });
  expect(issued).toHaveLength(0);
});

test('the wallet of an account refuses a new address on a linked device', async () => {
  const factor = targetFactor(null, ACCOUNT_WALLET_ID);
  expect(await start(factor, true)).toMatchObject({
    kind: 'refused',
    code: 'new_email_address_not_allowed',
  });
  expect(factor.issued).toHaveLength(0);
  expect(factor.statementChallenges).toHaveLength(0);
});

test("the Auth Worker sends the code of an account wallet to the wallet's email method", async () => {
  const factor = targetFactor(
    walletEnrollment(String(TARGET_EMAIL), ACCOUNT_WALLET_ID),
    ACCOUNT_WALLET_ID,
  );
  const started = await start(factor, true);
  expect(started).toMatchObject({
    kind: 'sent',
    challengeId: 'statement-challenge-1',
    maskedEmailHint: 'o***@example.test',
    authWorker: { walletAuthMethodId: SOURCE_METHOD_ID },
  });
  expect(factor.issued).toHaveLength(0);
  expect(factor.statementChallenges).toEqual([
    expect.objectContaining({
      walletId: ACCOUNT_WALLET_ID,
      walletAuthMethodId: SOURCE_METHOD_ID,
      operation: 'device_link',
      userId: 'google:owner-subject',
    }),
  ]);
  const binding = factor.statementChallenges[0].ownerProofBindingDigest;
  expect(started.kind === 'sent' && started.authWorker?.proofChallenge).toMatchObject({
    challenge: 'statement-challenge-1',
    ownerProofBindingDigest: binding,
  });

  // The statement proves the code under the same method, operation and binding.
  const verified = await factor.provider.verifyChallengeV1({
    session: {
      state: { state: 'awaiting_target_factor' },
      targetFactor: { kind: 'email_otp' },
      emailOtpChallenge: { state: 'sent', challengeId: 'statement-challenge-1' },
    } as unknown as LinkedDeviceSessionRecordV1,
    approval: factor.approval,
    preparation: factor.preparation,
    code: { challengeId: 'statement-challenge-1', statement: 'signed.statement' },
    requestedAtMs: 1_000,
  });
  expect(verified).toMatchObject({ kind: 'verified' });
  expect(factor.consumed).toEqual([
    expect.objectContaining({
      walletAuthMethodId: SOURCE_METHOD_ID,
      operation: 'device_link',
      ownerProofBindingDigest: binding,
      challenge: 'statement-challenge-1',
      statement: 'signed.statement',
    }),
  ]);
});

test('a new address takes no statement in place of the code', async () => {
  const factor = targetFactor(null);
  const refused = await factor.provider.verifyChallengeV1({
    session: {
      state: { state: 'awaiting_target_factor' },
      targetFactor: { kind: 'email_otp' },
      emailOtpChallenge: { state: 'sent', challengeId: 'challenge-1' },
    } as unknown as LinkedDeviceSessionRecordV1,
    approval: factor.approval,
    preparation: factor.preparation,
    code: { challengeId: 'challenge-1', statement: 'signed.statement' },
    requestedAtMs: 1_000,
  });
  expect(refused).toMatchObject({ kind: 'refused', code: 'statement_not_allowed' });
  expect(factor.consumed).toHaveLength(0);
});

test('the device-link wire takes a code sender, an Auth Worker challenge and a statement', () => {
  const linkSessionId = 'link-session:email-target';
  expect(
    parseLinkedDeviceEmailOtpChallengeStartRequestV1({
      kind: 'linked_device_email_otp_challenge_start_request_v1',
      linkSessionId,
      codeSender: 'auth_worker',
    }),
  ).toMatchObject({ codeSender: 'auth_worker' });
  expect(() =>
    parseLinkedDeviceEmailOtpChallengeStartRequestV1({
      kind: 'linked_device_email_otp_challenge_start_request_v1',
      linkSessionId,
      codeSender: 'gateway',
    }),
  ).toThrow('codeSender');
  const verify = {
    kind: 'linked_device_email_otp_challenge_verify_request_v1',
    linkSessionId,
    challengeId: 'challenge-1',
  };
  expect(
    parseLinkedDeviceEmailOtpChallengeVerifyRequestV1({ ...verify, statement: 'signed.statement' }),
  ).toEqual({ ...verify, statement: 'signed.statement' });
  expect(() =>
    parseLinkedDeviceEmailOtpChallengeVerifyRequestV1({
      ...verify,
      statement: 'signed.statement',
      otpCode: '123456',
    }),
  ).toThrow();
  const result = {
    kind: 'linked_device_email_otp_challenge_result_v1',
    challengeId: 'challenge-1',
    maskedEmailHint: 'o***@example.test',
    expiresAtMs: 5_000,
    resendAvailableAtMs: 2_000,
  };
  expect(parseLinkedDeviceEmailOtpChallengeResultV1(result)).toEqual(result);
  const authWorker = {
    proofChallenge: { challenge: 'challenge-1' },
    walletAuthMethodId: SOURCE_METHOD_ID,
  };
  expect(parseLinkedDeviceEmailOtpChallengeResultV1({ ...result, authWorker })).toEqual({
    ...result,
    authWorker,
  });
});
