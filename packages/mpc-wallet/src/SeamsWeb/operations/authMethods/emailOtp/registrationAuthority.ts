import { EMAIL_OTP_CHANNEL } from '@protocol/emailOtpDomain';
import type {
  EmailOtpRegistrationAuthMethodInput,
  EmailOtpRegistrationProof,
} from '@protocol/registration/registrationAuthMethodInput';
import type { AccountEmailPurpose, AccountMethod, AccountProof } from '@/account/walletAccount';
import type {
  EmailOtpOwnerConfirmationPurpose,
  EmailOtpOwnerConfirmationSurface,
} from '@/SeamsWeb/signingSurface/ports';
import { requestEmailOtpEnrollmentChallenge } from '@/SeamsWeb/operations/authMethods/emailOtp/challenge';

/** A proof of this registration, or the proof of the email method of the signed-in account. */
export type RegistrationEmailProof =
  | { readonly kind: 'new'; readonly emailOtpRegistrationProof: EmailOtpRegistrationProof }
  | { readonly kind: 'account'; readonly accountProof: AccountProof };

type FetchLike = typeof fetch;

type EmailOtpRegistrationAuthorityMaterial = {
  kind: 'email_otp';
  proof: RegistrationEmailProof;
  registrationAuthorityId: string;
  providerSubject: string;
  email: string;
};

function requireTrimmedField(value: unknown, label: string): string {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) {
    throw new Error(`${label} is required for Email OTP registration authority`);
  }
  return text;
}

/**
 * The Auth Worker sends a code for the challenge, the owner enters it in the wallet's prompt, and
 * the Gateway gets only the statement.
 */
export async function collectAccountEmailProof(args: {
  account: AccountMethod;
  surface: EmailOtpOwnerConfirmationSurface;
  email: string;
  challenge: string;
  purpose: AccountEmailPurpose;
  prompt: EmailOtpOwnerConfirmationPurpose;
}): Promise<RegistrationEmailProof> {
  const { account, challenge, purpose } = args;
  let sent = await account.sendEmailCode(challenge, purpose);
  const entered = await args.surface.requestEmailOtpOwnerConfirmation({
    purpose: args.prompt,
    walletId: String(account.walletId),
    emailAddress: args.email,
    challengeId: challenge,
    onResend: async () => {
      sent = await account.sendEmailCode(challenge, purpose);
      return { challengeId: challenge };
    },
  });
  return { kind: 'account', accountProof: { statement: await sent.state(entered.otpCode) } };
}

export async function collectEmailOtpRegistrationAuthority(args: {
  authMethod: EmailOtpRegistrationAuthMethodInput;
  relayUrl: string;
  walletId: string;
  registrationIntentDigestB64u: string;
  fetchImpl?: FetchLike;
  /** The signed-in account that founds the wallet, and the prompt for its code. */
  account: { account: AccountMethod; surface: EmailOtpOwnerConfirmationSurface } | null;
}): Promise<EmailOtpRegistrationAuthorityMaterial> {
  const email = requireTrimmedField(args.authMethod.email, 'email').toLowerCase();
  const providerSubject = requireTrimmedField(args.authMethod.providerSubject, 'providerSubject');
  const relayUrl = requireTrimmedField(args.relayUrl, 'relayUrl');
  const walletId = requireTrimmedField(args.walletId, 'walletId');
  const registrationIntentDigestB64u = requireTrimmedField(
    args.registrationIntentDigestB64u,
    'registrationIntentDigestB64u',
  );
  if (args.authMethod.proofKind === 'account') {
    if (!args.account) throw new Error('The wallet has no account');
    return {
      kind: 'email_otp',
      proof: await collectAccountEmailProof({
        ...args.account,
        email,
        challenge: registrationIntentDigestB64u,
        purpose: 'create_wallet',
        prompt: 'create_wallet',
      }),
      // The Gateway names this authority with the digest that the statement is bound to.
      registrationAuthorityId: registrationIntentDigestB64u,
      providerSubject,
      email,
    };
  }
  if (args.authMethod.proofKind === 'google_sso_registration') {
    const registrationAttemptId = requireTrimmedField(
      args.authMethod.googleEmailOtpRegistrationAttemptId,
      'googleEmailOtpRegistrationAttemptId',
    );
    const registrationOfferId = requireTrimmedField(
      args.authMethod.googleEmailOtpRegistrationOfferId,
      'googleEmailOtpRegistrationOfferId',
    );
    const registrationCandidateId = requireTrimmedField(
      args.authMethod.googleEmailOtpRegistrationCandidateId,
      'googleEmailOtpRegistrationCandidateId',
    );
    return {
      kind: 'email_otp',
      proof: {
        kind: 'new',
        emailOtpRegistrationProof: {
          version: 'email_otp_registration_proof_v1',
          proofKind: 'google_sso_registration',
          providerSubject,
          email,
          googleEmailOtpRegistrationAttemptId: registrationAttemptId,
          googleEmailOtpRegistrationOfferId: registrationOfferId,
          googleEmailOtpRegistrationCandidateId: registrationCandidateId,
          registrationIntentDigestB64u,
        },
      },
      registrationAuthorityId: registrationAttemptId,
      providerSubject,
      email,
    };
  }
  const otpCode = requireTrimmedField(args.authMethod.otpCode, 'otpCode');
  const inputChallengeId =
    typeof args.authMethod.challengeId === 'string' ? args.authMethod.challengeId.trim() : '';
  const challenge = inputChallengeId
    ? null
    : await requestEmailOtpEnrollmentChallenge({
        relayUrl,
        walletId,
        fetchImpl: args.fetchImpl,
      });
  const challengeId =
    inputChallengeId || requireTrimmedField(challenge?.challengeId, 'challengeId');
  return {
    kind: 'email_otp',
    proof: {
      kind: 'new',
      emailOtpRegistrationProof: {
        version: 'email_otp_registration_proof_v1',
        proofKind: 'otp_challenge',
        providerSubject,
        email,
        challengeId,
        otpCode,
        otpChannel: EMAIL_OTP_CHANNEL,
        registrationIntentDigestB64u,
      },
    },
    registrationAuthorityId: challengeId,
    providerSubject,
    email,
  };
}
