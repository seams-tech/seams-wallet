import type { StepUpEmailCode } from '@protocol/emailOtpDomain';
import type { WorkerOperationContext } from '../../workerManager/executeWorkerOperation';

/**
 * The proof of a code that the owner typed for a step-up. The email worker holds the codes that
 * the Auth Worker sent: for one of them it proves the code and answers the Auth Worker's
 * statement, which the step-up route takes in place of the code. A code that the Gateway sent
 * stays the proof.
 */
export async function stepUpEmailCode(
  workerCtx: WorkerOperationContext | null | undefined,
  typed: { readonly challengeId: string; readonly otpCode: string },
): Promise<StepUpEmailCode> {
  if (!workerCtx) return { challengeId: typed.challengeId, otpCode: typed.otpCode };
  return await workerCtx.requestWorkerOperation({
    kind: 'emailOtp',
    request: {
      type: 'proveStepUpEmailCode',
      timeoutMs: 30_000,
      payload: { challengeId: typed.challengeId, otpCode: typed.otpCode },
    },
  });
}

/** The wire fields of a step-up email code in the snake case of the ECDSA and NEAR routes. */
export function stepUpEmailCodeWire(
  code: StepUpEmailCode,
):
  | { readonly challenge_id: string; readonly otp_code: string; readonly statement?: never }
  | { readonly challenge_id: string; readonly statement: string; readonly otp_code?: never } {
  return code.statement !== undefined
    ? { challenge_id: code.challengeId, statement: code.statement }
    : { challenge_id: code.challengeId, otp_code: code.otpCode };
}
