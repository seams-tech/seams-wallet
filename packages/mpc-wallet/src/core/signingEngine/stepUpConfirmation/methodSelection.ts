import { STEP_UP_FACTORS, type StepUpLaneMethod, type StepUpMethodRunners } from './methodRunners';
import type { StepUpPolicy, StepUpWarmSessionAuthorization } from './types';

/** The lane's factor has no step-up runner for this operation. */
class UnsupportedStepUpMethodError extends Error {
  readonly code = 'unsupported_step_up_method';
  readonly factor: (typeof STEP_UP_FACTORS)[StepUpLaneMethod];

  constructor(factor: UnsupportedStepUpMethodError['factor']) {
    super(`Unsupported step-up method: ${factor}`);
    this.name = 'UnsupportedStepUpMethodError';
    this.factor = factor;
  }
}

type SelectableLane = {
  authMethod: StepUpLaneMethod;
};

type Runners<TLane extends SelectableLane, TOperation, TPasskey, TEmailOtp> = StepUpMethodRunners<
  TLane,
  TOperation,
  TPasskey,
  TEmailOtp
>;

type StepUpMethodRoute<TLane extends SelectableLane, TOperation, TPasskey, TEmailOtp> =
  | {
      method: 'warm_session';
      authorization: StepUpWarmSessionAuthorization;
    }
  | {
      method: 'passkey';
      runner: NonNullable<Runners<TLane, TOperation, TPasskey, TEmailOtp>['webauthn']>;
    }
  | {
      method: 'email_otp';
      runner: NonNullable<Runners<TLane, TOperation, TPasskey, TEmailOtp>['email_code']>;
    }
  | {
      method: 'voiceid';
      runner: NonNullable<Runners<TLane, TOperation, TPasskey, TEmailOtp>['device_key']>;
    };

/** Selects the runner of the lane's factor, or reuses a warm session. */
export function selectStepUpMethod<
  TLane extends SelectableLane,
  TOperation,
  TPasskeyAuthorization,
  TEmailOtpAuthorization,
>(args: {
  selectedLane: TLane;
  policy: StepUpPolicy;
  methods: Runners<TLane, TOperation, TPasskeyAuthorization, TEmailOtpAuthorization>;
}): StepUpMethodRoute<TLane, TOperation, TPasskeyAuthorization, TEmailOtpAuthorization> {
  if (args.policy.kind === 'reuse_warm_session') {
    return { method: 'warm_session', authorization: args.policy.authorization };
  }
  const factor = STEP_UP_FACTORS[args.selectedLane.authMethod];
  switch (factor) {
    case 'webauthn':
      if (!args.methods.webauthn) throw new UnsupportedStepUpMethodError(factor);
      return { method: 'passkey', runner: args.methods.webauthn };
    case 'email_code':
      if (!args.methods.email_code) throw new UnsupportedStepUpMethodError(factor);
      return { method: 'email_otp', runner: args.methods.email_code };
    case 'device_key':
      if (!args.methods.device_key) throw new UnsupportedStepUpMethodError(factor);
      return { method: 'voiceid', runner: args.methods.device_key };
    default:
      factor satisfies never;
      throw new UnsupportedStepUpMethodError(factor);
  }
}
