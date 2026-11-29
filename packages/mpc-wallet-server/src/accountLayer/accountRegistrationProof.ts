import { sha256HexUtf8 } from '@shared/utils/digests';
import {
  parseChallengeSubjectId,
  parseEmailOtpChallengeId,
  parseOrgId,
  parseProviderSubject,
  type WalletAuthMethodId,
  type WalletId,
} from '@protocol/domainIds';
import { failure } from '@shared/utils/failure';
import { isPlainObject } from '@shared/utils/validation';
import type {
  RegisterWalletInput,
  RegistrationAuthority,
} from '@protocol/registration/registrationAuthMethodInput';
import { isAccountWalletId } from '@protocol/registration/registrationIds';
import type { RegistrationIntentV1 } from '@protocol/registration/registrationIntent';
import { deriveWebAuthnAuthenticatorDeviceInfo } from '@protocol/webauthnDeviceInfo';
import { webauthnChallengeB64u } from '../../../auth/src/proofs/audience';
import {
  verifyLoginTokenWithJwks,
  verifyProofStatement,
  type ProofStatement,
} from '../../../auth/src/proofs/tokens';
import { verifyPasskeyAssertion } from '../../../auth/src/proofs/webauthn';
import type { AuthWorkerTrust } from './authWorkerTrust';
import { WALLET_AUDIENCE } from './walletFactorProof';

// The proof of a method of the signed-in account that becomes a method of the account's wallet:
// the first one, or an added one. The account ID is the wallet ID, and the method keeps its ID.
// The challenge is the digest of the intent, so a proof serves one ceremony.

export type AccountProof = { readonly statement: string; readonly assertion: unknown };

export function parseAccountProof(value: unknown): AccountProof | null {
  return isPlainObject(value) && typeof value.statement === 'string'
    ? { statement: value.statement, assertion: value.assertion }
    : null;
}

type Refusal = { readonly ok: false; readonly code: string; readonly message: string };

/** An email code is for one of these purposes. A code for an unlock does not serve. */
type EmailPurpose = 'create_wallet' | 'add_to_wallet';

type AccountMethodInput = {
  readonly authWorker: AuthWorkerTrust | null;
  readonly proof: AccountProof;
  readonly walletId: WalletId;
  readonly methodId: WalletAuthMethodId;
  readonly intentDigestB64u: string;
  readonly nowMs: number;
};

type AccountPasskey = Pick<
  Extract<RegistrationAuthority, { kind: 'passkey' }>,
  'credentialIdB64u' | 'credentialPublicKeyB64u' | 'counter' | 'device'
>;

async function verifyStatement(
  input: AccountMethodInput,
): Promise<({ readonly ok: true } & ProofStatement) | Refusal> {
  const { authWorker } = input;
  if (!authWorker) return failure('not_configured', 'This deployment has no Auth Worker');
  const statement = await verifyProofStatement(input.proof.statement, {
    ...authWorker,
    audience: WALLET_AUDIENCE,
    challenge: input.intentDigestB64u,
    nowMs: input.nowMs,
  });
  if (!statement.ok) return failure('unauthorized', statement.reason);
  return statement.accountId === input.walletId && statement.methodId === input.methodId
    ? statement
    : failure('unauthorized', 'The statement names another account or another method');
}

/**
 * Only the signed-in account can reserve the wallet ID that is its account ID. The proof of the
 * method comes later and founds the wallet. This check keeps another party from the ID.
 */
export async function verifyAccountWalletOwner(input: {
  readonly authWorker: AuthWorkerTrust | null;
  readonly wallet: RegisterWalletInput | undefined;
  readonly projectId: string;
  readonly accountToken: unknown;
  readonly nowMs: number;
}): Promise<Refusal | null> {
  const { authWorker, wallet } = input;
  if (wallet?.kind !== 'provided' || !isAccountWalletId(wallet.walletId)) return null;
  if (!authWorker) return failure('not_configured', 'This deployment has no Auth Worker');
  const login = await verifyLoginTokenWithJwks(input.accountToken, {
    ...authWorker,
    audience: input.projectId,
    nowMs: input.nowMs,
  });
  if (!login.ok) return failure('unauthorized', login.reason);
  return login.accountId === wallet.walletId
    ? null
    : failure('unauthorized', 'The login token names another account');
}

/**
 * The Auth Worker's statement names the passkey and its public key. The wallet pins that key
 * only after the assertion verifies with it here.
 */
export async function verifyAccountPasskey(
  input: AccountMethodInput & {
    readonly rpId: string;
    readonly expectedOrigin: string;
    readonly userAgent?: string;
  },
): Promise<{ readonly ok: true; readonly credential: AccountPasskey } | Refusal> {
  const statement = await verifyStatement(input);
  if (!statement.ok) return statement;
  const { passkey } = statement;
  if (statement.factor !== 'webauthn' || !passkey) {
    return failure('unauthorized', 'The statement names another kind of method');
  }
  const verified = await verifyPasskeyAssertion({
    assertion: input.proof.assertion,
    scope: { rpId: input.rpId, origins: [input.expectedOrigin] },
    expectedChallengeB64u: await webauthnChallengeB64u(WALLET_AUDIENCE, input.intentDigestB64u),
    key: { ...passkey, counter: 0 },
  });
  if (!verified.ok) return failure(verified.code, verified.message);
  return {
    ok: true,
    credential: {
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
    },
  };
}

/**
 * The Auth Worker checked a code that it sent to this address. The provider subject of the
 * method is the address, and no other subject, because the statement proves only that.
 */
export async function verifyAccountEmail(
  input: AccountMethodInput & {
    readonly email: string;
    readonly purpose: EmailPurpose;
    readonly orgId: string;
  },
): Promise<
  | { readonly ok: true; readonly authority: Extract<RegistrationAuthority, { kind: 'email_otp' }> }
  | Refusal
> {
  const statement = await verifyStatement(input);
  if (!statement.ok) return statement;
  const { walletId, intentDigestB64u } = input;
  const email = input.email.toLowerCase();
  const emailHashHex = await sha256HexUtf8(email);
  if (
    statement.factor !== 'email_code' ||
    statement.purpose !== input.purpose ||
    statement.emailHashHex !== emailHashHex
  ) {
    return failure('unauthorized', 'The statement names another address or another purpose');
  }
  const providerSubject = parseProviderSubject(email);
  const challengeSubjectId = parseChallengeSubjectId(email);
  const challengeId = parseEmailOtpChallengeId(intentDigestB64u);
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
      ownerProofBindingDigest: intentDigestB64u,
      challengePurpose: 'registration',
      registrationIntentDigestB64u: intentDigestB64u,
    },
  };
}

/** Checks that the proof is of the account and the method that the registration intent names. */
export async function verifyAccountRegistration(
  input: Omit<AccountMethodInput, 'walletId' | 'methodId'> & {
    readonly intent: RegistrationIntentV1;
    readonly expectedOrigin: string;
    readonly orgId: string;
    readonly userAgent?: string;
  },
): Promise<{ readonly ok: true; readonly authority: RegistrationAuthority } | Refusal> {
  const { walletId, foundingWalletAuthMethodId, authMethod } = input.intent;
  const method = { ...input, walletId, methodId: foundingWalletAuthMethodId };
  if (authMethod.kind === 'email_otp') {
    return authMethod.proofKind === 'account' &&
      authMethod.providerSubject === authMethod.email.toLowerCase()
      ? await verifyAccountEmail({ ...method, email: authMethod.email, purpose: 'create_wallet' })
      : failure('unauthorized', 'The intent names no email method of the account');
  }
  const { rpId } = authMethod;
  const verified = await verifyAccountPasskey({ ...method, rpId });
  if (!verified.ok) return verified;
  const registrationIntentDigestB64u = input.intentDigestB64u;
  return {
    ok: true,
    authority: {
      kind: 'passkey',
      walletId,
      rpId,
      ...verified.credential,
      registrationIntentDigestB64u,
    },
  };
}
