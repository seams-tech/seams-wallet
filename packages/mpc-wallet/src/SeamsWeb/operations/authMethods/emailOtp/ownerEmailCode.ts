import type { StepUpEmailCode, WalletEmailOtpStatementOperation } from '@protocol/emailOtpDomain';
import { requireTrimmedString } from '@shared/utils/validation';
import { stepUpEmailCode } from '@/core/signingEngine/session/emailOtp/stepUpEmailCode';
import type {
  EmailOtpOwnerConfirmationPurpose,
  EmailOtpOwnerConfirmationSurface,
  SignerWorkerContextSurface,
} from '@/SeamsWeb/signingSurface/ports';

// The email code of an owner proof. When the Gateway trusts an Auth Worker and the wallet is the
// wallet of an account, the Auth Worker sends the code: the email worker asks for it, keeps its
// ID, and proves the typed code for the Auth Worker's statement. Otherwise the Gateway sent the
// code, and the typed code is the proof.

type OwnerEmailSurface = EmailOtpOwnerConfirmationSurface & SignerWorkerContextSurface;
/** The surface that asks the Auth Worker for a code, with no prompt of its own. */
type CodeSenderSurface = Pick<EmailOtpOwnerConfirmationSurface, 'getEmailOtpAuthClient'> &
  SignerWorkerContextSurface;
type PromptParams = Parameters<OwnerEmailSurface['requestEmailOtpOwnerConfirmation']>[0];

/** The challenge of a code, as the owner's prompt shows it. */
type OwnerEmailChallenge = {
  readonly challengeId: string;
  readonly emailHint?: string;
  /** The Auth Worker sent the code, so only its statement proves the code. */
  readonly fromAuthWorker?: true;
};

/** The field that asks a Gateway route for a code of the Auth Worker, when this app has one. */
export function codeSenderField(
  surface: Pick<EmailOtpOwnerConfirmationSurface, 'getEmailOtpAuthClient'>,
): {
  readonly codeSender?: 'auth_worker';
} {
  return surface.getEmailOtpAuthClient() ? { codeSender: 'auth_worker' } : {};
}

/**
 * Reads the answer of a Gateway route that issued the challenge of an owner proof. With
 * `proofChallenge`, the email worker asks the Auth Worker for the code of the method.
 */
export async function ownerEmailChallenge(
  surface: CodeSenderSurface,
  answer: {
    readonly challengeId?: unknown;
    readonly emailHint?: unknown;
    readonly proofChallenge?: unknown;
  },
  scope: {
    readonly walletId: string;
    readonly walletAuthMethodId: string;
    readonly operation: WalletEmailOtpStatementOperation;
  },
): Promise<OwnerEmailChallenge> {
  const authClient = surface.getEmailOtpAuthClient();
  if (answer.proofChallenge === undefined || !authClient) {
    const challengeId = requireTrimmedString(answer.challengeId, 'challengeId');
    return typeof answer.emailHint === 'string' && answer.emailHint
      ? { challengeId, emailHint: answer.emailHint }
      : { challengeId };
  }
  const sent = await surface.getSignerWorkerContext().requestWorkerOperation({
    kind: 'emailOtp',
    request: {
      type: 'sendAuthWorkerCode',
      timeoutMs: 30_000,
      payload: { authClient, proofChallenge: answer.proofChallenge, ...scope },
    },
  });
  return { challengeId: sent.challengeId, emailHint: sent.emailHint, fromAuthWorker: true };
}

/**
 * The statement of a code that the Auth Worker sent. The email worker forgets the code once the
 * Auth Worker proves it, or when it restarts; the typed code alone then proves nothing, so the
 * owner needs a new code.
 */
export function requireAuthWorkerStatement(code: StepUpEmailCode): StepUpEmailCode {
  if (code.statement === undefined) {
    throw new Error('This email code is no longer open. Send a new code.');
  }
  return code;
}

/**
 * Asks the owner for the code in the wallet's own prompt, and answers the proof: the Auth
 * Worker's statement for a code that it sent, or the typed code when the Gateway sent it.
 */
export async function confirmOwnerEmailCode(
  surface: OwnerEmailSurface,
  args: {
    readonly purpose: EmailOtpOwnerConfirmationPurpose;
    readonly walletId: string;
    readonly emailAddress?: string;
    readonly challenge: OwnerEmailChallenge;
    readonly resend?: () => Promise<OwnerEmailChallenge>;
  } & Pick<PromptParams, 'confirmerText' | 'confirmationConfigOverride'>,
): Promise<StepUpEmailCode> {
  const { challenge, resend, emailAddress, ...prompt } = args;
  const typed = await surface.requestEmailOtpOwnerConfirmation({
    ...prompt,
    emailAddress: emailAddress ?? (challenge.emailHint || 'your email'),
    challengeId: challenge.challengeId,
    ...(challenge.emailHint ? { emailHint: challenge.emailHint } : {}),
    ...(resend ? { onResend: resend } : {}),
  });
  const code = await stepUpEmailCode(surface.getSignerWorkerContext(), typed);
  return challenge.fromAuthWorker ? requireAuthWorkerStatement(code) : code;
}
