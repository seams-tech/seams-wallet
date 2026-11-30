import { prepareStepUpAuth } from '@/core/signingEngine/stepUpConfirmation/requireStepUpAuth';
import type {
  EmailOtpConfirmPrompt,
  SigningAuthPlan,
  StepUpPolicy,
} from '@/core/signingEngine/stepUpConfirmation/types';
import {
  isEmailOtpSigningAuthPlan,
  isPasskeySigningAuthPlan,
  isWarmSessionSigningAuthPlan,
} from '@/core/signingEngine/stepUpConfirmation/types';
import type { EvmFamilyThresholdEcdsaOperation } from './thresholdAdmission';
import type {
  EvmFamilyEcdsaEmailOtpStepUpAuthorization,
  EvmFamilyEcdsaPasskeyStepUpAuthorization,
  EvmFamilyEcdsaVoiceIdStepUpAuthorization,
} from './stepUpAuthorization';
import type { EvmFamilySigningAuthSideEffect } from './freshAuthRetryPolicy';
import type { OperationDigestSet } from '@protocol/authorization/operationFingerprint';
import type { ReadySecp256k1SigningMaterial } from './readySecp256k1Material';
import type { PreparedEcdsaOperationStepUp } from '../../threshold/ecdsa/operationStepUp';
import type { HydratedEcdsaSignerMaterial } from '../../session/identity/evmFamilyEcdsaIdentity';
import type { SignerAuthMethod } from '@protocol/signerDomain';
import { requirePositiveSafeInteger } from '@shared/utils/validation';

type EvmFamilyEmailOtpStepUpRuntime = {
  prepare: () => Promise<{ challengeId: string; emailHint?: string }>;
  resend?: () => Promise<{ challengeId: string; emailHint?: string }>;
};

type EvmFamilyOperationStepUpRuntime = {
  prepare: (args: {
    operation: EvmFamilyThresholdEcdsaOperation;
    operationDigests: OperationDigestSet;
    material: HydratedEcdsaSignerMaterial;
  }) => Promise<PreparedEcdsaOperationStepUp>;
  authorize: (args: {
    authorization:
      | EvmFamilyEcdsaEmailOtpStepUpAuthorization
      | EvmFamilyEcdsaPasskeyStepUpAuthorization
      | EvmFamilyEcdsaVoiceIdStepUpAuthorization;
    prepared: PreparedEcdsaOperationStepUp;
    material: HydratedEcdsaSignerMaterial;
  }) => Promise<ReadySecp256k1SigningMaterial>;
};

/** Whether a reusable Wallet Session authorizes this capability right now.
 * When it does not, the material candidate is auth-neutral: a warm-session plan
 * cannot be satisfied, and the operation must be authorized by a step-up on the
 * capability's own factor. The factor is carried here so the escalation is
 * same-method by construction rather than by the confirmation's preference. */
type EvmFamilyReusableAuthorizationState =
  | { kind: 'active' }
  | { kind: 'absent'; requiredFactor: SignerAuthMethod };

export type EvmFamilyThresholdEcdsaStepUpRuntime = {
  emailOtpSigning?: EvmFamilyEmailOtpStepUpRuntime;
  operationStepUp: EvmFamilyOperationStepUpRuntime;
  reusableAuthorization: EvmFamilyReusableAuthorizationState;
  onAuthSideEffectStarted?: (sideEffect: EvmFamilySigningAuthSideEffect) => void;
};

export type EvmFamilyThresholdEcdsaStepUp =
  | {
      kind: 'not_required';
    }
  | {
      kind: 'required';
      authPlan: {
        kind: 'planned';
        signingAuthPlan: SigningAuthPlan;
      };
      operation: EvmFamilyThresholdEcdsaOperation;
      runtime: EvmFamilyThresholdEcdsaStepUpRuntime;
    };

type EvmFamilyPreparedStepUpAuthBase = {
  kind: 'warm_session' | 'active_wallet_authority' | 'email_otp' | 'passkey' | 'voiceid';
  confirmationAuthPayload: { signingAuthPlan: SigningAuthPlan };
};

type EvmFamilyWarmSessionStepUpAuth = EvmFamilyPreparedStepUpAuthBase & {
  kind: 'warm_session';
  confirmationAuthPayload: {
    signingAuthPlan: Extract<SigningAuthPlan, { kind: 'warmSession'; curve: 'ecdsa' }>;
  };
};

type EvmFamilyActiveWalletAuthorityStepUpAuth = EvmFamilyPreparedStepUpAuthBase & {
  kind: 'active_wallet_authority';
  confirmationAuthPayload: {
    signingAuthPlan: Extract<SigningAuthPlan, { kind: 'active_wallet_authority' }>;
  };
};

type EvmFamilyEmailOtpStepUpAuth = EvmFamilyPreparedStepUpAuthBase & {
  kind: 'email_otp';
  confirmationAuthPayload: {
    signingAuthPlan: Extract<SigningAuthPlan, { kind: 'emailOtpReauth' }>;
  };
  emailOtpPrompt: EmailOtpConfirmPrompt;
};

type EvmFamilyPasskeyStepUpAuth = EvmFamilyPreparedStepUpAuthBase & {
  kind: 'passkey';
  confirmationAuthPayload: {
    signingAuthPlan: Extract<SigningAuthPlan, { kind: 'passkeyReauth' }>;
  };
};

type EvmFamilyVoiceIdStepUpAuth = EvmFamilyPreparedStepUpAuthBase & {
  kind: 'voiceid';
  confirmationAuthPayload: {
    signingAuthPlan: Extract<SigningAuthPlan, { kind: 'voiceIdReauth' }>;
  };
};

export type EvmFamilyPreparedStepUpAuth =
  | EvmFamilyWarmSessionStepUpAuth
  | EvmFamilyActiveWalletAuthorityStepUpAuth
  | EvmFamilyEmailOtpStepUpAuth
  | EvmFamilyPasskeyStepUpAuth
  | EvmFamilyVoiceIdStepUpAuth;

export function signingAuthPlanFromThresholdEcdsaStepUp(
  stepUp: EvmFamilyThresholdEcdsaStepUp,
): SigningAuthPlan | undefined {
  return stepUp.kind === 'required' ? stepUp.authPlan.signingAuthPlan : undefined;
}

export async function requireEvmFamilyStepUpAuth(args: {
  thresholdEcdsaStepUp: EvmFamilyThresholdEcdsaStepUp;
  hasThresholdEcdsaRequest: boolean;
  needsWebAuthn: boolean;
  requiredSignatureUses: number;
  explicitAuthErrorLabel: 'EVM' | 'Tempo';
}): Promise<EvmFamilyPreparedStepUpAuth> {
  const signingAuthPlan = signingAuthPlanFromThresholdEcdsaStepUp(args.thresholdEcdsaStepUp);
  const runtime =
    args.thresholdEcdsaStepUp.kind === 'required' ? args.thresholdEcdsaStepUp.runtime : undefined;
  const reusableAuthorization: EvmFamilyReusableAuthorizationState =
    runtime?.reusableAuthorization ?? { kind: 'active' };
  const selectedLane = resolveEvmFamilyStepUpLane({
    signingAuthPlan,
    hasEmailOtpSigning: Boolean(runtime?.emailOtpSigning),
    hasThresholdEcdsaRequest: args.hasThresholdEcdsaRequest,
    needsWebAuthn: args.needsWebAuthn,
    reusableAuthorization,
  });
  if (!selectedLane) {
    throw new Error(`[chains] ${args.explicitAuthErrorLabel} signing requires explicit auth input`);
  }
  const prepared = await prepareStepUpAuth({
    operation: {
      kind: 'evm_family_threshold_ecdsa_step_up' as const,
      usesNeeded: requirePositiveSafeInteger(
        args.requiredSignatureUses,
        `[chains] ${args.explicitAuthErrorLabel} required signature uses`,
      ),
    },
    selectedLane,
    policy: stepUpPolicyFromSigningAuthPlan(signingAuthPlan, reusableAuthorization),
    methods: {
      ...(runtime?.emailOtpSigning
        ? {
            email_code: {
              prepareChallenge: runtime.emailOtpSigning.prepare,
              ...(runtime.emailOtpSigning.resend
                ? { resendChallenge: runtime.emailOtpSigning.resend }
                : {}),
              complete: async () => undefined,
            },
          }
        : {}),
      webauthn: {
        prepare: async () => ({}),
        complete: async () => undefined,
      },
      // The authority is the capability's; the voice check runs in the confirm card.
      device_key: { prepare: async () => undefined },
    },
  });
  if (prepared.method === 'warm_session') {
    if (!signingAuthPlan || !isEcdsaWarmSessionSigningAuthPlan(signingAuthPlan)) {
      throw new Error('[chains] warm-session step-up requires an existing warm-session plan');
    }
    return {
      kind: 'warm_session',
      confirmationAuthPayload: { signingAuthPlan },
    };
  }
  if (prepared.method === 'voiceid') {
    if (signingAuthPlan?.kind !== 'voiceIdReauth') {
      throw new Error('[chains] VoiceID step-up requires a VoiceID signing auth plan');
    }
    return { kind: 'voiceid', confirmationAuthPayload: { signingAuthPlan } };
  }
  if (prepared.method === 'email_otp') {
    const plan = signingAuthPlanFromPreparedEvmFamilyStepUp({ signingAuthPlan, prepared });
    if (!isEmailOtpSigningAuthPlan(plan)) {
      throw new Error('[chains] Email OTP step-up requires an Email OTP signing auth plan');
    }
    return {
      kind: 'email_otp',
      confirmationAuthPayload: { signingAuthPlan: plan },
      emailOtpPrompt: prepared.prompt,
    };
  }
  const plan = signingAuthPlanFromPreparedEvmFamilyStepUp({ signingAuthPlan, prepared });
  if (!isPasskeySigningAuthPlan(plan)) {
    throw new Error('[chains] passkey step-up requires a passkey signing auth plan');
  }
  return {
    kind: 'passkey',
    confirmationAuthPayload: { signingAuthPlan: plan },
  };
}

function resolveEvmFamilyStepUpLane(args: {
  signingAuthPlan?: SigningAuthPlan;
  hasEmailOtpSigning: boolean;
  hasThresholdEcdsaRequest: boolean;
  needsWebAuthn: boolean;
  reusableAuthorization: EvmFamilyReusableAuthorizationState;
}): { authMethod: SignerAuthMethod } | null {
  // An auth-neutral candidate is authorized by its own factor. The plan's
  // preference cannot select a different one, and cannot select warm session.
  if (args.reusableAuthorization.kind === 'absent') {
    return { authMethod: args.reusableAuthorization.requiredFactor };
  }
  if (args.signingAuthPlan) {
    if (isEmailOtpSigningAuthPlan(args.signingAuthPlan)) return { authMethod: 'email_otp' };
    if (isPasskeySigningAuthPlan(args.signingAuthPlan)) return { authMethod: 'passkey' };
    return { authMethod: args.signingAuthPlan.method };
  }
  if (args.hasEmailOtpSigning) return { authMethod: 'email_otp' };
  if (!args.hasThresholdEcdsaRequest && args.needsWebAuthn) return { authMethod: 'passkey' };
  return null;
}

function stepUpPolicyFromSigningAuthPlan(
  signingAuthPlan: SigningAuthPlan | undefined,
  reusableAuthorization: EvmFamilyReusableAuthorizationState,
): StepUpPolicy {
  // Reusing a warm session requires one to exist; without it the operation
  // takes the selected same-method lane.
  if (reusableAuthorization.kind === 'absent') return { kind: 'use_selected_lane' };
  if (signingAuthPlan && isWarmSessionSigningAuthPlan(signingAuthPlan)) {
    if (signingAuthPlan.curve !== 'ecdsa') {
      throw new Error('[chains] EVM-family warm-session step-up requires an ECDSA auth plan');
    }
    return {
      kind: 'reuse_warm_session',
      authorization: {
        method: signingAuthPlan.method,
        curve: 'ecdsa',
        materialActivation: signingAuthPlan.materialActivation,
        authorization: signingAuthPlan.authorization,
        expiresAtMs: signingAuthPlan.expiresAtMs,
        remainingUses: signingAuthPlan.remainingUses,
      },
    };
  }
  return { kind: 'use_selected_lane' };
}

function isEcdsaWarmSessionSigningAuthPlan(
  plan: SigningAuthPlan,
): plan is Extract<SigningAuthPlan, { kind: 'warmSession'; curve: 'ecdsa' }> {
  return isWarmSessionSigningAuthPlan(plan) && plan.curve === 'ecdsa';
}

// The confirmation plan must describe the method actually being prepared. An
// incoming plan survives only when it already matches; otherwise the prepared
// method wins. This is what lets an escalated warm-session plan carry the
// capability's own factor into confirmation instead of being rejected by the
// branch it no longer matches.
function signingAuthPlanFromPreparedEvmFamilyStepUp(args: {
  signingAuthPlan?: SigningAuthPlan;
  prepared: Awaited<ReturnType<typeof prepareStepUpAuth>>;
}): SigningAuthPlan {
  if (args.signingAuthPlan) {
    if (args.prepared.method === 'email_otp') {
      return {
        kind: 'emailOtpReauth',
        method: 'email_otp',
        emailOtpPrompt: args.prepared.prompt,
      };
    }
    if (args.prepared.method === 'passkey' && !isPasskeySigningAuthPlan(args.signingAuthPlan)) {
      return { kind: 'passkeyReauth', method: 'passkey' };
    }
    return args.signingAuthPlan;
  }
  if (args.prepared.method === 'email_otp') {
    return {
      kind: 'emailOtpReauth',
      method: 'email_otp',
      emailOtpPrompt: args.prepared.prompt,
    };
  }
  if (args.prepared.method === 'passkey') {
    return { kind: 'passkeyReauth', method: 'passkey' };
  }
  throw new Error('[chains] warm-session step-up requires an existing signing auth plan');
}
