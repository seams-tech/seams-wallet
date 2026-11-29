import { sha256HexUtf8 } from '@shared/utils/digests';
import {
  parseChallengeSubjectId,
  parseEmailOtpChallengeId,
  parseOrgId,
  parseProviderSubject,
} from '@shared/utils/domainIds';
import { failure } from '@shared/utils/failure';
import { isPlainObject } from '@shared/utils/validation';
import type { RegistrationAuthority } from '@shared/utils/registrationAuthMethodInput';
import type { RegistrationIntentV1 } from '@shared/utils/registrationIntent';
import { deriveWebAuthnAuthenticatorDeviceInfo } from '@shared/utils/webauthnDeviceInfo';
import { webauthnChallengeB64u } from '../../../auth/src/proofs/audience';
import { verifyProofStatement, type ProofStatement } from '../../../auth/src/proofs/tokens';
import { verifyPasskeyAssertion } from '../../../auth/src/proofs/webauthn';
import type { AuthWorkerTrust } from './authWorkerTrust';
import { WALLET_AUDIENCE } from './walletFactorProof';

// The proof of a signed-in account that founds its wallet. The account ID is the wallet ID and
// the account's method is the wallet's first method, with the same ID. The challenge is the
// digest of the registration intent, so a proof serves one ceremony.

export type AccountProof = { readonly statement: string; readonly assertion: unknown };

export function parseAccountProof(value: unknown): AccountProof | null {
  return isPlainObject(value) && typeof value.statement === 'string'
    ? { statement: value.statement, assertion: value.assertion }
    : null;
}

type Refusal = { readonly ok: false; readonly code: string; readonly message: string };

/** The purpose of the email code that founds a wallet. A code for an unlock does not serve. */
const FOUNDING_PURPOSE = 'create_wallet';

type RegistrationInput = {
  readonly proof: AccountProof;
  readonly intent: RegistrationIntentV1;
  readonly intentDigestB64u: string;
  readonly expectedOrigin: string;
  readonly orgId: string;
  readonly userAgent?: string;
};

/** Checks that the proof is of the account and the method that the intent names. */
export async function verifyAccountRegistration(
  input: RegistrationInput & {
    readonly authWorker: AuthWorkerTrust | null;
    readonly nowMs: number;
  },
): Promise<{ readonly ok: true; readonly authority: RegistrationAuthority } | Refusal> {
  const { authWorker, intent } = input;
  if (!authWorker) return failure('not_configured', 'This deployment has no Auth Worker');
  const statement = await verifyProofStatement(input.proof.statement, {
    jwks: authWorker.jwks,
    issuer: authWorker.issuer,
    audience: WALLET_AUDIENCE,
    challenge: input.intentDigestB64u,
    nowMs: input.nowMs,
  });
  if (!statement.ok) return failure('unauthorized', statement.reason);
  if (
    statement.accountId !== intent.walletId ||
    statement.methodId !== intent.foundingWalletAuthMethodId
  ) {
    return failure('unauthorized', 'The statement names another account or another method');
  }
  return intent.authMethod.kind === 'passkey'
    ? await passkeyAuthority(input, statement, intent.authMethod.rpId)
    : await emailAuthority(input, statement, intent.authMethod);
}

/**
 * The Auth Worker's statement names the passkey and its public key. The wallet pins that key
 * only after the assertion verifies with it here.
 */
async function passkeyAuthority(
  input: RegistrationInput,
  { factor, passkey }: ProofStatement,
  rpId: Extract<RegistrationIntentV1['authMethod'], { kind: 'passkey' }>['rpId'],
): Promise<{ readonly ok: true; readonly authority: RegistrationAuthority } | Refusal> {
  if (factor !== 'webauthn' || !passkey) {
    return failure('unauthorized', 'The statement names another kind of method');
  }
  const verified = await verifyPasskeyAssertion({
    assertion: input.proof.assertion,
    scope: { rpId, origins: [input.expectedOrigin] },
    expectedChallengeB64u: await webauthnChallengeB64u(WALLET_AUDIENCE, input.intentDigestB64u),
    key: { ...passkey, counter: 0 },
  });
  if (!verified.ok) return failure(verified.code, verified.message);
  return {
    ok: true,
    authority: {
      kind: 'passkey',
      walletId: input.intent.walletId,
      rpId,
      credentialIdB64u: passkey.credentialIdB64u,
      credentialPublicKeyB64u: passkey.publicKeyB64u,
      counter: verified.newCounter,
      // An assertion carries no authenticator model and no transports.
      device: deriveWebAuthnAuthenticatorDeviceInfo({
        userAgent: input.userAgent,
        aaguid: undefined,
        backedUp: undefined,
        transports: [],
      }),
      registrationIntentDigestB64u: input.intentDigestB64u,
    },
  };
}

/**
 * The Auth Worker checked a code that it sent to the address of the intent. The provider subject
 * of the method is the address, and no other subject, because the statement proves only that.
 */
async function emailAuthority(
  input: RegistrationInput,
  statement: ProofStatement,
  method: Extract<RegistrationIntentV1['authMethod'], { kind: 'email_otp' }>,
): Promise<{ readonly ok: true; readonly authority: RegistrationAuthority } | Refusal> {
  const email = method.email.toLowerCase();
  const emailHashHex = await sha256HexUtf8(email);
  if (
    method.proofKind !== 'account' ||
    method.providerSubject !== email ||
    statement.factor !== 'email_code' ||
    statement.purpose !== FOUNDING_PURPOSE ||
    statement.emailHashHex !== emailHashHex
  ) {
    return failure('unauthorized', 'The statement names another address or another purpose');
  }
  const { walletId } = input.intent;
  const providerSubject = parseProviderSubject(email);
  const challengeSubjectId = parseChallengeSubjectId(email);
  const challengeId = parseEmailOtpChallengeId(input.intentDigestB64u);
  const orgId = parseOrgId(input.orgId);
  if (!providerSubject.ok || !challengeSubjectId.ok || !challengeId.ok || !orgId.ok) {
    return failure('invalid_body', 'The email method of the account is invalid');
  }
  return {
    ok: true,
    authority: {
      kind: 'email_otp',
      proofKind: 'otp_challenge',
      walletId,
      providerSubject: providerSubject.value,
      challengeSubjectId: challengeSubjectId.value,
      email,
      emailHashHex,
      challengeId: challengeId.value,
      registrationAuthorityId: challengeId.value,
      originalWalletId: walletId,
      finalWalletId: walletId,
      orgId: orgId.value,
      ownerProofBindingDigest: input.intentDigestB64u,
      challengePurpose: 'registration',
      registrationIntentDigestB64u: input.intentDigestB64u,
    },
  };
}
