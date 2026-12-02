import type { LinkedDeviceEmailOtpChallengeResultV1 } from '@protocol/device-linking/contracts';
import {
  WALLET_EMAIL_OTP_DEVICE_LINK_OPERATION,
  type StepUpEmailCode,
} from '@protocol/emailOtpDomain';
import { stepUpEmailCode } from '@/core/signingEngine/session/emailOtp/stepUpEmailCode';
import {
  codeSenderField,
  ownerEmailChallenge,
  requireAuthWorkerStatement,
} from '@/SeamsWeb/operations/authMethods/emailOtp/ownerEmailCode';
import type { GetLinkedDeviceAuthenticationContext } from './linkDeviceFlowSupport';

// The email code of a new device that links with the wallet's email method. For the wallet of an
// account, the Auth Worker sends the code when the device asks for it: the email worker of this
// device asks the Auth Worker, and later proves the typed code for the Auth Worker's statement.
// Otherwise the Gateway sends the code, and the typed code is the proof.

function linkedDeviceSurface(getContext: GetLinkedDeviceAuthenticationContext | null) {
  const surface = getContext?.().signingEngine;
  if (!surface) throw new Error('linked-device authentication context is unavailable');
  return surface;
}

/** The field that asks the Gateway for a code of the Auth Worker, when this app has one. */
export function linkedDeviceCodeSender(getContext: GetLinkedDeviceAuthenticationContext | null): {
  readonly codeSender?: 'auth_worker';
} {
  const surface = getContext?.().signingEngine;
  return surface ? codeSenderField(surface) : {};
}

/** Asks the Auth Worker to send the code of a challenge that it sends. */
export async function sendLinkedDeviceEmailCode(
  getContext: GetLinkedDeviceAuthenticationContext | null,
  walletId: string,
  challenge: LinkedDeviceEmailOtpChallengeResultV1,
): Promise<void> {
  if (!challenge.authWorker) return;
  const sent = await ownerEmailChallenge(
    linkedDeviceSurface(getContext),
    { proofChallenge: challenge.authWorker.proofChallenge },
    {
      walletId,
      walletAuthMethodId: challenge.authWorker.walletAuthMethodId,
      operation: WALLET_EMAIL_OTP_DEVICE_LINK_OPERATION,
    },
  );
  if (sent.challengeId !== challenge.challengeId) {
    throw new Error('linked-device Email OTP challenge changed');
  }
}

/** The proof of the typed code: the Auth Worker's statement for a code that it sent. */
export async function linkedDeviceEmailCode(
  getContext: GetLinkedDeviceAuthenticationContext | null,
  challenge: LinkedDeviceEmailOtpChallengeResultV1,
  otpCode: string,
): Promise<StepUpEmailCode> {
  const typed = { challengeId: challenge.challengeId, otpCode };
  if (!challenge.authWorker) return typed;
  return requireAuthWorkerStatement(
    await stepUpEmailCode(linkedDeviceSurface(getContext).getSignerWorkerContext(), typed),
  );
}
