import type { VoiceIdOperationAssertion } from '@protocol/authorization/voiceIdDeviceAssertion';
import { normalizeAuthenticationCredential } from '@/core/signingEngine/webauthnAuth/credentials/helpers';
import type { ConfirmIntentDigestSigningOperationResult } from '../shared/signingConfirmation';
import type { EvmFamilyPreparedStepUpAuth } from './requireEvmFamilyStepUpAuth';
import type {
  EmailOtpConfirmPrompt,
  EmailOtpStepUpAuthorization,
  PasskeyStepUpAuthorization,
  SigningAuthPlan,
  WarmSessionStepUpAuthorization,
} from '@/core/signingEngine/stepUpConfirmation/types';

type EvmFamilyEcdsaWarmSessionStepUpAuthorization = WarmSessionStepUpAuthorization<
  Extract<SigningAuthPlan, { kind: 'warmSession'; curve: 'ecdsa' }>
>;

export type EvmFamilyEcdsaEmailOtpStepUpAuthorization = EmailOtpStepUpAuthorization<
  Extract<SigningAuthPlan, { kind: 'emailOtpReauth' }>
>;

export type EvmFamilyEcdsaPasskeyStepUpAuthorization = PasskeyStepUpAuthorization<
  Extract<SigningAuthPlan, { kind: 'passkeyReauth' }>
>;

/** A fresh voice check: the enrolled device key signed the operation's step-up challenge. */
export type EvmFamilyEcdsaVoiceIdStepUpAuthorization = {
  kind: 'voiceid';
  signingAuthPlan: Extract<SigningAuthPlan, { kind: 'voiceIdReauth' }>;
  assertion: VoiceIdOperationAssertion;
};

type EvmFamilyEcdsaStepUpAuthorization =
  | EvmFamilyEcdsaWarmSessionStepUpAuthorization
  | EvmFamilyEcdsaEmailOtpStepUpAuthorization
  | EvmFamilyEcdsaPasskeyStepUpAuthorization
  | EvmFamilyEcdsaVoiceIdStepUpAuthorization;

function buildEvmFamilyWarmSessionStepUpAuthorization(args: {
  signingAuthPlan: Extract<SigningAuthPlan, { kind: 'warmSession'; curve: 'ecdsa' }>;
}): EvmFamilyEcdsaWarmSessionStepUpAuthorization {
  return {
    kind: 'warm_session',
    signingAuthPlan: args.signingAuthPlan,
    materialActivation: args.signingAuthPlan.materialActivation,
    authorization: args.signingAuthPlan.authorization,
    expiresAtMs: args.signingAuthPlan.expiresAtMs,
    remainingUses: args.signingAuthPlan.remainingUses,
  };
}

function buildEvmFamilyEmailOtpStepUpAuthorization(args: {
  signingAuthPlan: Extract<SigningAuthPlan, { kind: 'emailOtpReauth' }>;
  prompt: EmailOtpConfirmPrompt;
  confirmation: Pick<ConfirmIntentDigestSigningOperationResult, 'otpCode' | 'emailOtpChallengeId'>;
}): EvmFamilyEcdsaEmailOtpStepUpAuthorization {
  return {
    kind: 'email_otp',
    signingAuthPlan: args.signingAuthPlan,
    challengeId: normalizeChallengeId(
      args.confirmation.emailOtpChallengeId,
      args.prompt,
      'EVM-family step-up authorization',
    ),
    otpCode: normalizeOtpCode(args.confirmation.otpCode),
    ...(args.prompt.emailHint ? { emailHint: args.prompt.emailHint } : {}),
  };
}

function buildEvmFamilyPasskeyStepUpAuthorization(args: {
  signingAuthPlan: Extract<SigningAuthPlan, { kind: 'passkeyReauth' }>;
  confirmation: Pick<ConfirmIntentDigestSigningOperationResult, 'credential'>;
}): EvmFamilyEcdsaPasskeyStepUpAuthorization {
  if (!args.confirmation.credential) {
    throw new Error('[chains] missing WebAuthn credential for EVM-family step-up authorization');
  }
  return {
    kind: 'passkey',
    signingAuthPlan: args.signingAuthPlan,
    credential: normalizeAuthenticationCredential(args.confirmation.credential),
  };
}

export function buildEvmFamilyEcdsaStepUpAuthorization(args: {
  prepared: EvmFamilyPreparedStepUpAuth;
  confirmation: ConfirmIntentDigestSigningOperationResult;
}): EvmFamilyEcdsaStepUpAuthorization {
  if (args.prepared.kind === 'active_wallet_authority') {
    throw new Error('[chains] active Wallet Authority confirmation has no threshold step-up');
  }
  if (args.prepared.kind === 'warm_session') {
    return buildEvmFamilyWarmSessionStepUpAuthorization({
      signingAuthPlan: args.prepared.confirmationAuthPayload.signingAuthPlan,
    });
  }

  if (args.prepared.kind === 'voiceid') {
    if (!args.confirmation.voiceIdAssertion) {
      throw new Error('[chains] missing VoiceID assertion for EVM-family step-up authorization');
    }
    return {
      kind: 'voiceid',
      signingAuthPlan: args.prepared.confirmationAuthPayload.signingAuthPlan,
      assertion: args.confirmation.voiceIdAssertion,
    };
  }

  if (args.prepared.kind === 'email_otp') {
    return buildEvmFamilyEmailOtpStepUpAuthorization({
      signingAuthPlan: args.prepared.confirmationAuthPayload.signingAuthPlan,
      prompt: args.prepared.emailOtpPrompt,
      confirmation: args.confirmation,
    });
  }

  return buildEvmFamilyPasskeyStepUpAuthorization({
    signingAuthPlan: args.prepared.confirmationAuthPayload.signingAuthPlan,
    confirmation: args.confirmation,
  });
}

function normalizeOtpCode(otpCodeRaw: unknown): string {
  const otpCode = String(otpCodeRaw || '').trim();
  if (!/^\d{6}$/.test(otpCode)) {
    throw new Error('[chains] missing Email OTP code from touchConfirm');
  }
  return otpCode;
}

function normalizeChallengeId(
  challengeIdRaw: unknown,
  prompt: EmailOtpConfirmPrompt,
  context: string,
): string {
  const challengeId = String(challengeIdRaw || prompt.challengeId || '').trim();
  if (!challengeId) {
    throw new Error(`[chains] missing Email OTP challenge id for ${context}`);
  }
  return challengeId;
}
