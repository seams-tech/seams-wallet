import type {
  EmailOtpConfirmPrompt,
  EmailOtpStepUpConfirmation,
  PasskeyPromptPlan,
  PasskeyStepUpConfirmation,
  StepUpPolicy,
} from './types';

/** The factor of each method of a lane. A step-up runs the runner of the lane's factor. */
export const STEP_UP_FACTORS = {
  passkey: 'webauthn',
  email_otp: 'email_code',
  voiceid: 'device_key',
} as const;

export type StepUpLaneMethod = keyof typeof STEP_UP_FACTORS;

type PasskeyStepUpRunner<TLane extends { authMethod: string }, TOperation, TAuthorization> = {
  prepare(): Promise<PasskeyPromptPlan>;
  complete(input: {
    operation: TOperation;
    selectedLane: TLane;
    policy: StepUpPolicy;
    prompt: PasskeyPromptPlan;
    confirmation: PasskeyStepUpConfirmation;
  }): Promise<TAuthorization>;
};

export type EmailOtpSigningChallenge = {
  challengeId: string;
  emailHint?: string;
};

type EmailOtpStepUpRunner<TLane extends { authMethod: string }, TOperation, TAuthorization> = {
  prepareChallenge(input: {
    operation: TOperation;
    selectedLane: TLane;
    policy: StepUpPolicy;
  }): Promise<EmailOtpSigningChallenge>;
  resendChallenge?(input: {
    operation: TOperation;
    selectedLane: TLane;
    policy: StepUpPolicy;
    currentPrompt: EmailOtpConfirmPrompt;
  }): Promise<EmailOtpSigningChallenge>;
  complete(input: {
    operation: TOperation;
    selectedLane: TLane;
    policy: StepUpPolicy;
    prompt: EmailOtpConfirmPrompt;
    confirmation: EmailOtpStepUpConfirmation;
  }): Promise<TAuthorization>;
};

/**
 * The device key of a VoiceID lane signs the operation's challenge after a voice check inside the
 * confirm card, so the runner only plans the authority before the card opens.
 */
type DeviceKeyStepUpRunner = {
  prepare(): Promise<void>;
};

/** The step-up runners of an operation, by factor. A factor with no runner cannot step up. */
export type StepUpMethodRunners<
  TLane extends { authMethod: string },
  TOperation,
  TPasskeyAuthorization,
  TEmailOtpAuthorization,
> = {
  webauthn?: PasskeyStepUpRunner<TLane, TOperation, TPasskeyAuthorization>;
  email_code?: EmailOtpStepUpRunner<TLane, TOperation, TEmailOtpAuthorization>;
  device_key?: DeviceKeyStepUpRunner;
};
