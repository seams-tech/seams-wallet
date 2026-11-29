import type { CorrelationId } from '@shared/utils/canonicalPrimitives';
import type { RegistrationSignerSetSelection } from '@protocol/registration/registrationSignerPlan';
import type { RegistrationEstablishedSessionProjectionV2 } from '@protocol/registration/registrationEstablishedSession';
import type {
  RegisterWalletInput,
  RegistrationAuthMethodInput,
} from '@protocol/registration/registrationAuthMethodInput';
import type {
  RouterAbEcdsaRegistrationRequestV1,
  RouterAbEcdsaVerifiedClientActivationFactsV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import type { RouterAbEd25519YaoActivationExecuteRequestV1 } from '@protocol/router-ab/routerAbEd25519Yao';
import type {
  WalletRegistrationAuthorityInput,
  WalletRegistrationFinalizeSignerWork,
} from '../../../core/registrationContracts';
import type { ThresholdRuntimePolicyScope } from '../../../core/types';
import type {
  WalletRegistrationSetupMinter,
  WalletRegistrationSetupVerifier,
} from './walletRegistrationSetupPayload';

export type WalletRegistrationSetupRequest = {
  readonly completion: import('@protocol/registration/registrationIntent').RegistrationCompletion;
  readonly registrationOperationId: string;
  readonly wallet?: RegisterWalletInput;
  readonly signerSelection: RegistrationSignerSetSelection;
  readonly authMethod: RegistrationAuthMethodInput;
  /** The app's budget for the Wallet Session that registration gives. Absent: none. */
  readonly walletSessionBudget?: import('@protocol/threshold/walletSessionBudget').WalletSessionBudget;
};

export type WalletRegistrationSetupInput = {
  readonly request: WalletRegistrationSetupRequest;
  readonly orgId: string;
  /** The login token of the account that the wallet is for. The request digest has no part of it. */
  readonly accountToken: unknown;
  readonly expectedOrigin: string;
  /* The Gateway session signer, supplied at the route boundary where the
     other wallet-session minting already happens. Gateway is the sole
     minting authority. */
  readonly signer: WalletRegistrationSetupMinter;
  readonly runtimePolicyScope?: ThresholdRuntimePolicyScope;
  readonly signingRootId?: string;
  readonly signingRootVersion?: string;
  /** Collects the `[name, ms]` waits of this setup for its `Server-Timing` header. */
  readonly serverTiming?: Array<readonly [string, number]>;
};

export type WalletRegistrationRespondInput = {
  readonly registrationCeremonyId: string;
  readonly signedSetup: unknown;
  readonly authority: WalletRegistrationAuthorityInput;
  /** Checked against the plan the ceremony recorded before anything runs. */
  readonly planKind: 'evm_family_ecdsa' | 'near_ed25519_and_evm_family_ecdsa' | 'near_ed25519';
  /** Absent exactly when the plan is Ed25519-only. */
  readonly ecdsa?: {
    readonly kind: 'router_ab_ecdsa_registration_v1';
    readonly strictRegistration: RouterAbEcdsaRegistrationRequestV1;
    readonly requestDigestB64u: string;
  };
  /**
   * The execute request of an Ed25519-only plan, prepared from the admission
   * that setup described. Respond admits, then runs it in the same request.
   */
  readonly ed25519Execution?: RouterAbEd25519YaoActivationExecuteRequestV1<'registration'>;
  /** Verifies the opaque setup token before authority-bound work begins. */
  readonly verifier: WalletRegistrationSetupVerifier;
  readonly userAgent?: string;
};

export type WalletRegistrationNearAdmissionInput = {
  readonly registrationCeremonyId: string;
  readonly signedSetup: unknown;
  readonly authority: WalletRegistrationAuthorityInput;
  readonly verifier: WalletRegistrationSetupVerifier;
  readonly userAgent?: string;
};

export type WalletRegistrationActivateInput = {
  readonly registrationCeremonyId: string;
  readonly signedSetup: unknown;
  readonly idempotencyKey: string;
  /**
   * No `expectedKeyHandles`. That field was the client's cross-check between
   * two separate requests: activate returned the key handle, and the client
   * echoed it to finalize so a mismatched pair could be caught. With both
   * legs in one call the handle is produced and consumed inside the same
   * request, so the client has nothing to cross-check against and asking it
   * to supply one would be theatre.
   */
  readonly planKind: 'evm_family_ecdsa' | 'near_ed25519_and_evm_family_ecdsa';
  readonly ecdsa: {
    readonly activationCorrelationId: CorrelationId;
    readonly activationRequestDigestB64u: string;
    readonly clientActivation: RouterAbEcdsaVerifiedClientActivationFactsV1;
  };
  readonly emailOtpEnrollment?: unknown;
  /** The custody ceremony's sealed output; the admission gate owns validation. */
  readonly walletCustodyCommit?: unknown;
  readonly verifier: WalletRegistrationSetupVerifier;
};

export type WalletRegistrationNearProvisioningInput = {
  readonly authorization:
    | { readonly kind: 'registration_grant' }
    | { readonly kind: 'wallet_session'; readonly credential: string };
  readonly registrationCeremonyId: string;
  readonly signedSetup: unknown;
  readonly idempotencyKey: string;
  readonly ed25519: Extract<
    WalletRegistrationFinalizeSignerWork,
    { readonly kind: 'near_ed25519' }
  >['ed25519'];
  readonly emailOtpEnrollment?: unknown;
  /**
   * The custody ceremony's sealed output. NEAR-only registration commits its
   * wallet and custody here after Yao and recovery backup complete.
   */
  readonly walletCustodyCommit?: unknown;
  readonly verifier: WalletRegistrationSetupVerifier;
  /** Runs after session persistence, beside home publication. It exposes no response. */
  readonly onSessionCommitted?: (
    session: RegistrationEstablishedSessionProjectionV2,
  ) => Promise<void>;
};
