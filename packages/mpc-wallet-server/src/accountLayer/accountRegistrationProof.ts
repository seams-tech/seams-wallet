import { failure } from '@shared/utils/failure';
import { isPlainObject } from '@shared/utils/validation';
import type { RegistrationAuthority } from '@shared/utils/registrationAuthMethodInput';
import type { RegistrationIntentV1 } from '@shared/utils/registrationIntent';
import { deriveWebAuthnAuthenticatorDeviceInfo } from '@shared/utils/webauthnDeviceInfo';
import { webauthnChallengeB64u } from '../../../auth/src/proofs/audience';
import { verifyProofStatement } from '../../../auth/src/proofs/tokens';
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

/**
 * Checks the proof of an account's passkey. The Auth Worker's statement names the passkey and its
 * public key. The wallet pins that key only after the assertion verifies with it here.
 */
export async function verifyAccountPasskeyRegistration(input: {
  readonly authWorker: AuthWorkerTrust | null;
  readonly proof: AccountProof;
  readonly intent: RegistrationIntentV1;
  readonly intentDigestB64u: string;
  readonly expectedOrigin: string;
  readonly nowMs: number;
  readonly userAgent?: string;
}): Promise<
  | { readonly ok: true; readonly authority: Extract<RegistrationAuthority, { kind: 'passkey' }> }
  | Refusal
> {
  const { authWorker, intent } = input;
  if (!authWorker) return failure('not_configured', 'This deployment has no Auth Worker');
  if (intent.authMethod.kind !== 'passkey') {
    return failure('invalid_body', 'The proof of a passkey needs a passkey intent');
  }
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
    statement.methodId !== intent.foundingWalletAuthMethodId ||
    statement.factor !== 'webauthn' ||
    !statement.passkey
  ) {
    return failure('unauthorized', 'The statement names another account or another method');
  }
  const { passkey } = statement;
  const verified = await verifyPasskeyAssertion({
    assertion: input.proof.assertion,
    scope: { rpId: intent.authMethod.rpId, origins: [input.expectedOrigin] },
    expectedChallengeB64u: await webauthnChallengeB64u(WALLET_AUDIENCE, input.intentDigestB64u),
    key: { ...passkey, counter: 0 },
  });
  if (!verified.ok) return failure(verified.code, verified.message);
  return {
    ok: true,
    authority: {
      kind: 'passkey',
      walletId: intent.walletId,
      rpId: intent.authMethod.rpId,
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
