import { webauthnChallengeB64u } from '../../../../../../auth/src/proofs/audience';
import { WALLET_AUDIENCE, type AccountProof, type WalletAccount } from '@/account/walletAccount';
import { redactCredentialExtensionOutputs } from '@/core/signingEngine/webauthnAuth/credentials/credentialExtensions';
import type { PasskeyLoginAssertionSurface } from '@/SeamsWeb/operations/authMethods/passkey/loginAssertion';
import type { RegistrationHooksOptions } from '@/core/types/sdkSentEvents';
import type {
  RegistrationPasskeyCredential,
  WebAuthnRegistrationCredential,
} from '@/core/types/webauthn';
import type { ConfirmationConfig } from '@/core/types/signer-worker';
import type { RegistrationConfirmationDiagnostics } from '@/core/signingEngine/stepUpConfirmation/types';
import type { WebAuthnRegistrationConfirmationSurface } from '@/SeamsWeb/signingSurface/types';
import type { WalletId } from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { requirePasskeyPrfFirstB64u } from '@/SeamsWeb/operations/authMethods/passkey/ecdsaBootstrap';
import { redactedPasskeyRegistrationCredential } from '@/core/signingEngine/webauthnAuth/credentials/helpers';

/** A new passkey of this registration, or a passkey of the signed-in account. */
export type RegistrationPasskeyProof =
  | { readonly kind: 'new'; readonly webauthnRegistration: WebAuthnRegistrationCredential }
  | { readonly kind: 'account'; readonly accountProof: AccountProof };

type PasskeyRegistrationAuthorityMaterial = {
  kind: 'passkey';
  credential: RegistrationPasskeyCredential;
  proof: RegistrationPasskeyProof;
  prfFirstB64u: string;
  diagnostics: PasskeyRegistrationAuthorityDiagnostics;
};

export type PasskeyRegistrationAuthorityDiagnostics = {
  kind: 'passkey_registration_authority_diagnostics_v1';
  requestConfirmationMs: number;
  prfExtractionMs: number;
  credentialRedactionMs: number;
  confirmationWorkerReadyMs: number;
  confirmationWorkerRequestRoundTripMs: number;
  confirmationWorkerResponseValidationMs: number;
  confirmationRequestSetupMs: number;
  confirmationPromptUserMs: number;
  confirmationPromptElementDefineMs: number;
  confirmationPromptMountMs: number;
  confirmationPromptHostFirstUpdateMs: number;
  confirmationPromptHostInteractiveMs: number;
  confirmationPromptConfirmEventMs: number;
  confirmationPromptDecisionWaitMs: number;
  confirmationCredentialCreateStartMs: number;
  confirmationCredentialCreateMs: number;
  confirmationCredentialSerializeMs: number;
  confirmationDuplicateRetryCount: number;
  confirmationMainThreadTotalMs: number;
};

function roundDurationMs(startedAt: number): number {
  return Math.max(0, Math.round(performance.now() - startedAt));
}

function zeroRegistrationConfirmationDiagnostics(): RegistrationConfirmationDiagnostics {
  return {
    kind: 'registration_confirmation_diagnostics_v1',
    workerReadyMs: 0,
    workerRequestRoundTripMs: 0,
    workerResponseValidationMs: 0,
    requestSetupMs: 0,
    promptUserMs: 0,
    promptElementDefineMs: 0,
    promptMountMs: 0,
    promptHostFirstUpdateMs: 0,
    promptHostInteractiveMs: 0,
    promptConfirmEventMs: 0,
    promptDecisionWaitMs: 0,
    credentialCreateStartMs: 0,
    credentialCreateMs: 0,
    credentialSerializeMs: 0,
    duplicateRetryCount: 0,
    mainThreadTotalMs: 0,
  };
}

function confirmationDiagnostics(
  diagnostics: RegistrationConfirmationDiagnostics,
): PasskeyRegistrationAuthorityDiagnostics {
  return {
    kind: 'passkey_registration_authority_diagnostics_v1',
    requestConfirmationMs: 0,
    prfExtractionMs: 0,
    credentialRedactionMs: 0,
    confirmationWorkerReadyMs: diagnostics.workerReadyMs,
    confirmationWorkerRequestRoundTripMs: diagnostics.workerRequestRoundTripMs,
    confirmationWorkerResponseValidationMs: diagnostics.workerResponseValidationMs,
    confirmationRequestSetupMs: diagnostics.requestSetupMs,
    confirmationPromptUserMs: diagnostics.promptUserMs,
    confirmationPromptElementDefineMs: diagnostics.promptElementDefineMs,
    confirmationPromptMountMs: diagnostics.promptMountMs,
    confirmationPromptHostFirstUpdateMs: diagnostics.promptHostFirstUpdateMs,
    confirmationPromptHostInteractiveMs: diagnostics.promptHostInteractiveMs,
    confirmationPromptConfirmEventMs: diagnostics.promptConfirmEventMs,
    confirmationPromptDecisionWaitMs: diagnostics.promptDecisionWaitMs,
    confirmationCredentialCreateStartMs: diagnostics.credentialCreateStartMs,
    confirmationCredentialCreateMs: diagnostics.credentialCreateMs,
    confirmationCredentialSerializeMs: diagnostics.credentialSerializeMs,
    confirmationDuplicateRetryCount: diagnostics.duplicateRetryCount,
    confirmationMainThreadTotalMs: diagnostics.mainThreadTotalMs,
  };
}

function buildPasskeyRegistrationAuthorityMaterial(args: {
  credential: WebAuthnRegistrationCredential;
  diagnostics: RegistrationConfirmationDiagnostics;
  requestConfirmationMs: number;
}): PasskeyRegistrationAuthorityMaterial {
  const prfExtractionStartedAt = performance.now();
  const prfFirstB64u = requirePasskeyPrfFirstB64u(
    args.credential,
    'Passkey registration authority',
  );
  const prfExtractionMs = roundDurationMs(prfExtractionStartedAt);
  const credentialRedactionStartedAt = performance.now();
  const webauthnRegistration = redactedPasskeyRegistrationCredential(args.credential);
  const credentialRedactionMs = roundDurationMs(credentialRedactionStartedAt);
  return {
    kind: 'passkey',
    credential: args.credential,
    proof: { kind: 'new', webauthnRegistration },
    prfFirstB64u,
    diagnostics: {
      ...confirmationDiagnostics(args.diagnostics),
      requestConfirmationMs: args.requestConfirmationMs,
      prfExtractionMs,
      credentialRedactionMs,
    },
  };
}

export async function collectPasskeyRegistrationAuthorityFromCredential(
  credentialPromise: Promise<WebAuthnRegistrationCredential>,
): Promise<PasskeyRegistrationAuthorityMaterial> {
  const startedAt = performance.now();
  const credential = await credentialPromise;
  return buildPasskeyRegistrationAuthorityMaterial({
    credential,
    diagnostics: zeroRegistrationConfirmationDiagnostics(),
    requestConfirmationMs: roundDurationMs(startedAt),
  });
}

export async function collectPasskeyRegistrationAuthority(args: {
  context: { signingEngine: WebAuthnRegistrationConfirmationSurface };
  walletId: WalletId;
  signerSlot: number;
  registrationIntentDigestB64u: string;
  options: RegistrationHooksOptions;
  confirmationConfigOverride: Partial<ConfirmationConfig>;
}): Promise<PasskeyRegistrationAuthorityMaterial> {
  const requestConfirmationStartedAt = performance.now();
  const registrationSession =
    await args.context.signingEngine.requestRegistrationCredentialConfirmation({
      walletId: args.walletId,
      signerSlot: args.signerSlot,
      confirmerText: args.options.confirmerText,
      confirmationConfigOverride: args.confirmationConfigOverride,
      challengeB64u: args.registrationIntentDigestB64u,
    });
  const requestConfirmationMs = roundDurationMs(requestConfirmationStartedAt);
  const confirmationDiagnostics =
    registrationSession.registrationDiagnostics ?? zeroRegistrationConfirmationDiagnostics();

  return buildPasskeyRegistrationAuthorityMaterial({
    credential: registrationSession.credential,
    diagnostics: confirmationDiagnostics,
    requestConfirmationMs,
  });
}

/**
 * Proves the passkey of the signed-in account for this registration. One assertion serves both
 * servers: the Auth Worker states which passkey it is, and the Gateway checks the assertion again
 * with the stated key before it pins the key.
 */
export async function collectAccountPasskeyAuthority(args: {
  context: { signingEngine: PasskeyLoginAssertionSurface };
  account: WalletAccount;
  registrationIntentDigestB64u: string;
}): Promise<PasskeyRegistrationAuthorityMaterial> {
  const { account, registrationIntentDigestB64u } = args;
  if (!account.credentialIdB64u) {
    throw new Error('Sign in with the passkey before the wallet is created.');
  }
  const startedAt = performance.now();
  const transports: AuthenticatorTransport[] = [];
  const credential = await args.context.signingEngine.getAuthenticationCredentialsSerialized({
    subjectId: String(account.walletId),
    challengeB64u: await webauthnChallengeB64u(WALLET_AUDIENCE, registrationIntentDigestB64u),
    allowCredentials: [{ id: account.credentialIdB64u, type: 'public-key', transports }],
    includeSecondPrfOutput: false,
  });
  const assertion = redactCredentialExtensionOutputs(credential);
  const statement = await account.statePasskeyProof(registrationIntentDigestB64u, assertion);
  return {
    kind: 'passkey',
    credential: { id: credential.id, rawId: credential.rawId, response: { transports } },
    proof: { kind: 'account', accountProof: { statement, assertion } },
    prfFirstB64u: requirePasskeyPrfFirstB64u(credential, 'Account passkey authority'),
    diagnostics: {
      ...confirmationDiagnostics(zeroRegistrationConfirmationDiagnostics()),
      requestConfirmationMs: roundDurationMs(startedAt),
    },
  };
}
