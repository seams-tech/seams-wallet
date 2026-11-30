import { expect, test } from '@playwright/test';
import { selectStepUpMethod } from '@/core/signingEngine/stepUpConfirmation/methodSelection';

const passkeyRunner = { prepare: async () => ({}), complete: async () => undefined };
const emailRunner = {
  prepareChallenge: async () => ({ challengeId: 'challenge-1' }),
  complete: async () => undefined,
};
const deviceKeyRunner = { prepare: async () => undefined };
const policy = { kind: 'use_selected_lane' } as const;

test('a step-up runs the runner of the lane factor, and a VoiceID lane the device key one', () => {
  const methods = { webauthn: passkeyRunner, email_code: emailRunner, device_key: deviceKeyRunner };
  expect(selectStepUpMethod({ selectedLane: { authMethod: 'passkey' }, policy, methods })).toEqual({
    method: 'passkey',
    runner: passkeyRunner,
  });
  expect(
    selectStepUpMethod({ selectedLane: { authMethod: 'email_otp' }, policy, methods }),
  ).toEqual({ method: 'email_otp', runner: emailRunner });
  expect(selectStepUpMethod({ selectedLane: { authMethod: 'voiceid' }, policy, methods })).toEqual({
    method: 'voiceid',
    runner: deviceKeyRunner,
  });
});

test('a factor with no runner is one error, unsupported_step_up_method', () => {
  for (const authMethod of ['passkey', 'email_otp', 'voiceid'] as const) {
    expect(() => selectStepUpMethod({ selectedLane: { authMethod }, policy, methods: {} })).toThrow(
      expect.objectContaining({ code: 'unsupported_step_up_method' }),
    );
  }
});
