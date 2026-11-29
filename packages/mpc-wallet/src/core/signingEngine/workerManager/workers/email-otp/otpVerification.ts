/** OTP challenges and the factor release that a verified OTP or its grant unlocks. */
import { asRecord, requireRecord } from '@shared/utils/validation';
import { normalizeOptionalTrimmedString } from '@shared/utils/normalize';
import {
  EMAIL_OTP_CHANNEL,
  WALLET_EMAIL_OTP_ACTIONS,
  WALLET_EMAIL_OTP_REGISTRATION_OPERATION,
  readEmailOtpFactorEvaluation,
  type WalletEmailOtpLoginOperation,
} from '@protocol/emailOtpDomain';
import { normalizeRuntimePolicyScope } from '@protocol/threshold/signingRootScope';
import type { WalletSessionOperationCredentialV1 } from '@protocol/device-linking';
import { parseEmailOtpChallengeDelivery } from '@/core/signingEngine/session/emailOtp/challengeDelivery';
import {
  parseEmailOtpUnlockEd25519Identity,
  parseEmailOtpUnlockEd25519Selection,
} from '@/core/signingEngine/session/emailOtp/publicTypes';
import type {
  EmailOtpAuthoritySelector,
  EmailOtpWorkerOperationMap,
} from '@/core/signingEngine/workerManager/workerTypes';
import { postEmailOtpJson } from './fetch';
import {
  emailOtpRoutePath,
  type EmailOtpRoutePlan,
} from '../../../stepUpConfirmation/otpPrompt/authLane';
import { emailOtpAuthoritySelectorBody, readString } from './payloadParsing';
import { authWorkerCodeGrant, sendAuthWorkerCode } from './authWorkerCode';
import {
  blindEmailOtpDeviceFactors,
  discardEmailOtpDeviceFactorBlinds,
  openEmailOtpFactorEvaluation,
} from './deviceFactor';

function parseEmailOtpChallengeSignerSelection(
  value: unknown,
): EmailOtpWorkerOperationMap['requestEmailOtpChallenge']['result']['signerSelection'] {
  const selection = asRecord(value);
  if (!selection) {
    throw new Error('signerSelection must be an object');
  }
  const kind = Reflect.get(selection, 'kind');
  if (kind === 'ed25519_only') {
    return {
      kind: 'ed25519_only',
      ...parseEmailOtpUnlockEd25519Identity(selection),
    };
  }
  if (kind !== 'ecdsa') throw new Error('signerSelection.kind is invalid');
  return {
    kind: 'ecdsa',
    keyHandle: readString(Reflect.get(selection, 'keyHandle'), 'signerSelection.keyHandle'),
    runtimePolicyScope: normalizeRuntimePolicyScope(Reflect.get(selection, 'runtimePolicyScope')),
    ed25519: parseEmailOtpUnlockEd25519Selection(Reflect.get(selection, 'ed25519')),
  };
}

function assertEmailOtpChallengeAction(args: {
  response: Record<string, unknown>;
  expectedAction: string;
  label: string;
}): void {
  const challenge = asRecord(args.response.challenge);
  const action = normalizeOptionalTrimmedString(challenge?.action);
  if (action && action !== args.expectedAction) {
    throw new Error(`${args.label} returned ${action}; expected ${args.expectedAction}`);
  }
}

export function emailOtpRouteSessionAuth(
  routePlan: EmailOtpRoutePlan,
): WalletSessionOperationCredentialV1 | undefined {
  if (routePlan.routeFamily === 'operation_step_up') return routePlan.operationCredential;
  return routePlan.routeFamily === 'signing_session'
    ? routePlan.authLane.operationCredential
    : undefined;
}

/** Posts an Email OTP challenge request and rejects a challenge issued for another action. */
export async function postEmailOtpChallenge(args: {
  readonly relayUrl: string;
  readonly routePlan: EmailOtpRoutePlan;
  readonly body: Record<string, unknown>;
  readonly expectedAction: string;
  readonly label: string;
}): Promise<Record<string, unknown>> {
  const sessionAuth = emailOtpRouteSessionAuth(args.routePlan);
  const response = await postEmailOtpJson({
    relayUrl: args.relayUrl,
    route: emailOtpRoutePath(args.routePlan, 'challenge'),
    ...(sessionAuth ? { sessionAuth } : {}),
    body: args.body,
  });
  assertEmailOtpChallengeAction({
    response,
    expectedAction: args.expectedAction,
    label: args.label,
  });
  return response;
}

/** A challenge the caller answers directly, with its delivery details. */
export async function requestEmailOtpChallenge(args: Parameters<typeof postEmailOtpChallenge>[0]) {
  const response = await postEmailOtpChallenge(args);
  const challenge = response.challenge as Record<string, unknown>;
  const delivery = parseEmailOtpChallengeDelivery(response.delivery, `${args.label} delivery`);
  return { response, challenge, delivery, expiresAtMs: Number(challenge?.expiresAtMs) };
}

/**
 * The challenge of a login operation. The Auth Worker sends the code when the caller gives its
 * client and the Gateway trusts an Auth Worker. Otherwise the Gateway sends it.
 */
export async function requestEmailOtpLoginChallenge(
  payload: EmailOtpWorkerOperationMap['requestEmailOtpChallenge']['payload'],
): Promise<EmailOtpWorkerOperationMap['requestEmailOtpChallenge']['result']> {
  const { authClient, routePlan } = payload;
  const relayUrl = readString(payload.relayUrl, 'relayUrl');
  const walletId = readString(payload.walletId, 'walletId');
  const response = await postEmailOtpChallenge({
    relayUrl,
    routePlan,
    body: {
      walletId,
      ...(payload.walletAuthMethodId
        ? { walletAuthMethodId: readString(payload.walletAuthMethodId, 'walletAuthMethodId') }
        : {}),
      otpChannel: EMAIL_OTP_CHANNEL,
      operation: routePlan.operation,
      ...(payload.operationFingerprintDigest
        ? { operationFingerprintDigest: payload.operationFingerprintDigest }
        : {}),
      ...(authClient ? { codeSender: 'auth_worker' } : {}),
    },
    expectedAction: WALLET_EMAIL_OTP_ACTIONS.login,
    label: 'Email OTP login challenge',
  });
  const walletAuthMethodId = readString(response.walletAuthMethodId, 'walletAuthMethodId');
  const method = {
    otpChannel: EMAIL_OTP_CHANNEL,
    walletAuthMethodId,
    signerSelection: parseEmailOtpChallengeSignerSelection(response.signerSelection),
  };
  if (authClient && response.proofChallenge) {
    if (routePlan.operation === WALLET_EMAIL_OTP_REGISTRATION_OPERATION) {
      throw new Error('A registration code is not a code of the Auth Worker');
    }
    const sent = await sendAuthWorkerCode({
      client: authClient,
      proofChallenge: response.proofChallenge,
      scope: {
        walletId,
        walletAuthMethodId,
        operation: routePlan.operation,
        operationFingerprintDigest: payload.operationFingerprintDigest ?? null,
      },
    });
    const { emailHint } = sent;
    return { ...sent, ...method, delivery: { kind: 'provider', status: 'sent', emailHint } };
  }
  const challenge = requireRecord(response.challenge, 'Email OTP login challenge');
  const delivery = parseEmailOtpChallengeDelivery(
    response.delivery,
    'Email OTP login challenge delivery',
  );
  const expiresAtMs = Number(challenge.expiresAtMs);
  return {
    ...method,
    challengeId: readString(challenge.challengeId, 'challengeId'),
    delivery,
    emailHint: delivery.emailHint,
    ownerProofBindingDigest: readString(
      challenge.ownerProofBindingDigest,
      'ownerProofBindingDigest',
    ),
    ...(Number.isFinite(expiresAtMs) ? { expiresAtMs } : {}),
  };
}

/**
 * Releases S for one operation. The server needs a fresh email code for that operation, or the
 * grant of one, and the blinded inputs of this device's factors.
 */
export async function releaseEmailOtpFactorSecret(
  args: {
    relayUrl: string;
    walletId: string;
    challengeId: string;
    operation: WalletEmailOtpLoginOperation;
    sessionAuth: WalletSessionOperationCredentialV1 | undefined;
  } & (
    | { kind: 'verified_grant'; loginGrant: string }
    | { kind: 'email_otp'; authoritySelector: EmailOtpAuthoritySelector; otpCode: string }
  ),
): Promise<{
  enrollmentId: string;
  enrollmentSealKeyVersion: string;
  factorSecret32: Uint8Array;
}> {
  const loginGrant =
    args.kind === 'verified_grant' ? args.loginGrant : await authWorkerCodeGrant(args);
  const blinds = await blindEmailOtpDeviceFactors(args.walletId);
  try {
    const released = await postEmailOtpJson({
      relayUrl: args.relayUrl,
      route: '/wallet/email-otp/factor-release',
      ...(args.sessionAuth ? { sessionAuth: args.sessionAuth } : {}),
      body: {
        walletId: args.walletId,
        ...(args.kind === 'verified_grant' || loginGrant
          ? { kind: 'verified_grant', loginGrant }
          : {
              kind: 'email_otp',
              ...emailOtpAuthoritySelectorBody(args.authoritySelector),
              challengeId: args.challengeId,
              otpCode: args.otpCode,
            }),
        operation: args.operation,
        deviceFactors: blinds.deviceFactors,
      },
    });
    const evaluation = readEmailOtpFactorEvaluation(released);
    if (evaluation.challengeId !== args.challengeId) {
      throw new Error('Email OTP factor release challenge binding changed');
    }
    return {
      enrollmentId: evaluation.enrollmentId,
      enrollmentSealKeyVersion: evaluation.enrollmentSealKeyVersion,
      factorSecret32: await openEmailOtpFactorEvaluation({ blinds, evaluation }),
    };
  } finally {
    discardEmailOtpDeviceFactorBlinds(blinds);
  }
}
