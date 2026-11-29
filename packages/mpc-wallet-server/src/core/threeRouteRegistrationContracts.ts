import type { WalletSessionHome } from '@protocol/device-linking/contracts';
import type { SigningSessionSealEvaluation } from '@protocol/signingSessionSeal';
import type { ActiveWalletAuthMethodRecordV2 } from '@protocol/walletAuthMethodRecord';
import type {
  WalletRegistrationEcdsaPreparePayload,
  WalletRegistrationFinalizeSuccess,
  WalletRegistrationStartRequest,
  WalletRegistrationStartResponse,
  WalletRegistrationEcdsaActivationResponse,
  WalletRegistrationEcdsaWalletKey,
  WalletRegistrationEd25519YaoPublicResult,
  WalletRegistrationRouteDiagnostics,
} from './registrationContracts';
import type { WalletRegistrationFinalizeAuthMethod } from '@protocol/registration/registrationContracts';
import type {
  RegistrationEstablishedSessionProjectionV2,
  RegistrationEstablishedSessionResultV2,
} from '@protocol/registration/registrationEstablishedSession';
import type { WalletAuthMethodId, WalletId } from '@protocol/domainIds';
import type { WalletSessionMintId } from '@protocol/authorization/capabilityKinds';
import type { ActiveWalletAuthorityV1 } from '@protocol/authorization/walletAuthority';
import type {
  RegistrationNearAccountProvisioning,
  ResolvedRegistrationNearAccount,
  RegistrationSignerPlan,
} from '@protocol/registration/registrationSignerPlan';
import type { RegistrationAuthority } from '@protocol/registration/registrationAuthMethodInput';
import type { WalletAuthAuthority } from '@protocol/walletAuthAuthority';
import type { WalletCustodyRegistrationOutcome } from '@protocol/passkey-custody';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import type {
  RouterAbEd25519YaoActivationAdmissionReceiptV1,
  RouterAbEd25519YaoActivationResultV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import type {
  ThresholdEd25519AuthorityScope,
  EcdsaDerivationServerBootstrapResponse,
} from './types';
import type {
  StoredWalletRegistrationNearEd25519YaoAuthorizedBranch,
  StoredWalletRegistrationPreparedContext,
} from './RegistrationCeremonyStore';

/**
 * The three-route registration wire contract.
 *
 * Everything here derives from the existing contracts by indexed access, so a
 * change to an underlying payload surfaces as a compile error in this file
 * rather than silent drift. The routes:
 *
 *   1. POST /wallets/register/setup      — replaces grant + intent + start
 *   2. POST /wallets/register/respond    — replaces derivation/respond
 *   3. POST /wallets/register/activate   — replaces derivation/activate + finalize
 *
 * Design rules encoded in the shapes:
 * - The client carries exactly one opaque signed payload (`signedSetup`) and
 *   never parses it. Policy does not cross the public wire: the Gateway mints
 *   an internal Router-policy JWT per concrete Router call.
 * - Each route binds its own canonical `PublicDigest32` over that route's
 *   canonical encoded bytes; no signed payload satisfies a route it was not
 *   minted for.
 * - Route 3's completion row stores the credential-free committed projection
 *   and request fingerprint. A direct-capability first response carries the
 *   ephemeral primary credential after the receipt CAS; exact retry returns
 *   `already_committed` with the stable projection and no credential. The
 *   receipt projection retains the parent session expiry. A conflicting
 *   fingerprint returns the typed conflict.
 * - The V2 wire contract has no legacy fields or dual-write.
 */

declare const signedSetupPayloadBrand: unique symbol;
/** Compact Ed25519 JWS, opaque to the client; verified with pinned keys. */
export type SignedSetupPayloadB64u = string & { readonly [signedSetupPayloadBrand]: true };

/* Reused pieces, named once so route shapes below stay readable. Indexed
   access keeps them bound to the canonical definitions. */
type SetupEd25519Work =
  Extract<WalletRegistrationStartResponse, { kind: 'near_ed25519' }> extends {
    ed25519: infer T;
  }
    ? T
    : never;
type EcdsaFinalizeSuccess = Extract<
  WalletRegistrationFinalizeSuccess,
  { kind: 'evm_family_ecdsa' }
>;
type EcdsaActivationSuccess = Extract<WalletRegistrationEcdsaActivationResponse, { ok: true }>;

/**
 * Credential-free installation facts retained with a mixed registration's
 * ECDSA commit. Deferred NEAR finalization can use this after the ceremony is
 * consumed, without rebuilding a Wallet Session credential or re-reading the
 * original intent.
 */
export type WalletRegistrationCommittedInstallationProjectionV1 = {
  readonly kind: 'wallet_registration_committed_installation_projection_v1';
  readonly registrationCeremonyId: string;
  readonly walletId: WalletId;
  readonly orgId: string;
  readonly registrationAuthority: RegistrationAuthority;
  readonly signerPlan: RegistrationSignerPlan;
  readonly preparedContext: StoredWalletRegistrationPreparedContext;
  readonly nearEd25519: StoredWalletRegistrationNearEd25519YaoAuthorizedBranch;
};

type WalletRegistrationSessionCommitReceiptMetadataV2 = {
  readonly kind: 'wallet_registration_session_commit_receipt_v2';
  readonly operation: 'registration_activate' | 'near_provisioning';
  readonly operationFingerprint: string;
  readonly registrationCeremonyId: string;
  readonly walletId: WalletId;
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly authority: WalletAuthAuthority;
  readonly authMethod: WalletRegistrationFinalizeAuthMethod;
  readonly expectedOrigin: string;
  readonly registrationDiagnostics?: WalletRegistrationRouteDiagnostics;
};

type WalletRegistrationSessionCommitReadyBaseV2 =
  WalletRegistrationSessionCommitReceiptMetadataV2 & {
    readonly foundingAuthority: ActiveWalletAuthorityV1;
    readonly foundingAuthMethod: ActiveWalletAuthMethodRecordV2;
    readonly mintId: WalletSessionMintId;
    readonly issuedAtMs: number;
    readonly expiresAtMs: number;
    readonly custodyKeyManifestDigestB64u: DigestB64u;
    readonly walletCustody?: WalletCustodyRegistrationOutcome;
  };

export type WalletRegistrationSessionCommitReceiptV2 =
  | {
      readonly kind: 'wallet_registration_session_commit_receipt_v2';
      readonly operation: 'near_provisioning';
      readonly operationFingerprint: string;
      readonly registrationCeremonyId: string;
      readonly committed: {
        readonly kind: 'near_owner_ready';
        readonly expectedOrigin: string;
        readonly response: Extract<WalletRegistrationFinalizeSuccess, { kind: 'near_ed25519' }>;
      };
    }
  | {
      readonly kind: 'wallet_registration_session_commit_receipt_v2';
      readonly operation: 'registration_activate' | 'near_provisioning';
      readonly operationFingerprint: string;
      readonly registrationCeremonyId: string;
      readonly committed: {
        readonly kind: 'error';
        readonly error: WalletRegistrationRouteErrorV2;
      };
    }
  | (WalletRegistrationSessionCommitReadyBaseV2 & {
      readonly committed: WalletRegistrationEcdsaReadyCommitV2;
    })
  | (WalletRegistrationSessionCommitReadyBaseV2 & {
      readonly committed: {
        readonly kind: 'near_ready';
        readonly authorityScope: ThresholdEd25519AuthorityScope;
        readonly accountProvisioning: RegistrationNearAccountProvisioning;
        readonly resolvedAccount: ResolvedRegistrationNearAccount;
        readonly ed25519: WalletRegistrationEd25519YaoPublicResult;
        readonly session: RegistrationEstablishedSessionProjectionV2;
        readonly nearProvisioning: { readonly status: 'near_ready' };
      };
    });

type WalletRegistrationEcdsaReadyCommitBaseV2 = {
  readonly kind: 'ecdsa_ready';
  readonly ecdsa: {
    readonly walletKeys: readonly WalletRegistrationEcdsaWalletKey[];
    readonly activation: EcdsaActivationSuccess['ecdsa']['activation'];
    readonly bootstrap: EcdsaDerivationServerBootstrapResponse;
  };
  readonly session: RegistrationEstablishedSessionProjectionV2;
};

type WalletRegistrationEcdsaReadyCommitV2 =
  | (WalletRegistrationEcdsaReadyCommitBaseV2 & {
      readonly nearProvisioning?: never;
      readonly installation?: never;
    })
  | (WalletRegistrationEcdsaReadyCommitBaseV2 & {
      readonly nearProvisioning: { readonly status: 'near_pending' };
      readonly installation: WalletRegistrationCommittedInstallationProjectionV1;
    });

export type WalletRegistrationRouteErrorV2 = {
  ok: false;
  code: string;
  message: string;
  retryAfterMs?: number;
};

/**
 * Setup is ECDSA-only, uniformly, for both authentication methods.
 *
 * Yao admission binds the Ed25519 authority scope, and that scope is only
 * sound once the proof is verified. Preparing it at setup would have been
 * possible for a passkey and not for Email OTP — which would have meant two
 * different setup protocols depending on auth method. One protocol that always
 * defers is simpler and strictly safer, so Ed25519 work does not appear in the
 * setup request or response at all. Respond derives it, authority-bound, for
 * both methods.
 *
 * Setup does mint the Yao identity of a NEAR branch, its material identity
 * and its session, and stores it with the ceremony. That identity binds no
 * authority and admits nothing: respond issues the admission over it.
 *
 * For an Ed25519-only passkey plan, setup also describes that admission (see
 * `WalletRegistrationSetupEd25519AdmissionV2`). The description is not work
 * and not an admission. It lets the client prepare during the prompt.
 */
type WalletRegistrationSetupSuccessBase = {
  readonly home: WalletSessionHome;
  ok: true;
  registrationCeremonyId: string;
  walletId: string;
  walletAuthMethodId: WalletAuthMethodId;
  /** The WebAuthn create challenge; the client signs exactly this. */
  registrationIntentDigestB64u: string;
  intent: WalletRegistrationStartRequest['intent'];
  /** Opaque; echoed verbatim on routes 2 and 3. */
  signedSetup: SignedSetupPayloadB64u;
};

/**
 * What setup says about the Yao admission of an Ed25519-only plan.
 *
 * A passkey's authority scope is its relying party, which the intent fixes.
 * So setup can describe the admission that respond will issue: the request,
 * and the receipt over the session that setup minted. The client prepares
 * its protocol inputs from it during the prompt and sends them with the
 * proof. Nothing is admitted until respond has verified that proof.
 *
 * An Email OTP scope holds the verified provider subject, so its admission
 * is known after the proof only.
 */
export type WalletRegistrationSetupEd25519AdmissionV2 =
  | {
      readonly status: 'described';
      readonly admissionRequest: RespondEd25519DeferredWorkV2['admissionRequest'];
      readonly admissionReceipt: RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
    }
  | {
      readonly status: 'after_proof';
      readonly admissionRequest?: never;
      readonly admissionReceipt?: never;
    };

/**
 * Setup's shape follows the signer plan, exhaustively.
 *
 * An Ed25519-only wallet has no ECDSA branch to prepare, so `ecdsa` is not an
 * optional field that happens to be absent — the arm types it `never`, and a
 * caller that reads it fails to compile. Yao work is still absent from both
 * arms: it binds the authority scope, which no proof has established yet.
 */
export type WalletRegistrationSetupResponseV2 =
  | (WalletRegistrationSetupSuccessBase & {
      kind: 'evm_family_ecdsa' | 'near_ed25519_and_evm_family_ecdsa';
      ecdsa: WalletRegistrationEcdsaPreparePayload;
    })
  | (WalletRegistrationSetupSuccessBase & {
      /* Nothing to prepare before the proof: the ceremony and its challenge
         are the whole of setup's work for this plan. */
      kind: 'near_ed25519';
      ecdsa?: never;
      ed25519: WalletRegistrationSetupEd25519AdmissionV2;
    })
  | WalletRegistrationRouteErrorV2;

/**
 * What respond returns for the ceremony's signer plan.
 *
 * Respond verifies the authority first, then derives the authority-bound Yao
 * admission — for both authentication methods, since by this point the proof
 * exists either way. The plan's shape is exhaustive rather than an optional
 * `ed25519` field: a mixed plan always carries its deferred NEAR work, and an
 * ECDSA-only plan has no arm to omit.
 *
 * Mixed wallets defer NEAR work because their ECDSA signer is already usable.
 * NEAR-only wallets receive an admitted Yao session and complete it before
 * finalization.
 */
type WalletRegistrationRespondSignerPlanV2 =
  | {
      kind: 'evm_family_ecdsa';
      ecdsa: RespondEcdsaProofBundles;
      ed25519?: never;
    }
  | {
      kind: 'near_ed25519_and_evm_family_ecdsa';
      ecdsa: RespondEcdsaProofBundles;
      /** Authority-bound admission, derived here because the proof now exists. */
      ed25519: RespondEd25519DeferredWorkV2;
    }
  | {
      /** The client completes Yao and recovery backup before committing this wallet. */
      kind: 'near_ed25519';
      ecdsa?: never;
      ed25519: WalletRegistrationRespondEd25519AdmissionV2;
    };

/**
 * `executed` answers a respond that carried the execute request: the Gateway
 * admitted and then ran it, and `activationResult` is what the execute route
 * returns. `admitted` answers every other respond, and a respond whose
 * execution did not complete: the admission is stored, and the client runs
 * or repeats the execution through the execute route.
 */
export type WalletRegistrationRespondEd25519AdmissionV2 =
  | {
      readonly status: 'admitted';
      readonly admissionRequest: RespondEd25519DeferredWorkV2['admissionRequest'];
      readonly admissionReceipt: RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
      readonly activationResult?: never;
    }
  | {
      readonly status: 'executed';
      readonly admissionRequest: RespondEd25519DeferredWorkV2['admissionRequest'];
      readonly admissionReceipt: RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
      readonly activationResult: RouterAbEd25519YaoActivationResultV1<'registration'>;
    };

/** Exact A/B role bundles, unchanged from the derivation respond leg. */
type RespondEcdsaProofBundles = {
  kind: 'router_ab_ecdsa_registration_forwarded_v1';
  strictResult: unknown; // RouterAbEcdsaStrictForwardedRegistrationResponseV1; bound at the parser
};

export type RespondEd25519DeferredWorkV2 = {
  status: 'deferred';
  admissionRequest: SetupEd25519Work extends { admissionRequest: infer T } ? T : never;
};

export type WalletRegistrationRespondResponseV2 =
  | ({ ok: true; registrationCeremonyId: string } & WalletRegistrationRespondSignerPlanV2)
  | WalletRegistrationRouteErrorV2;

export type WalletRegistrationNearAdmissionResponseV2 =
  | {
      readonly ok: true;
      readonly registrationCeremonyId: string;
      readonly ed25519: RespondEd25519DeferredWorkV2;
    }
  | WalletRegistrationRouteErrorV2;

/**
 * Activate's terminal response is both legs merged.
 *
 * The commit half supplies the wallet keys; the activation half supplies the
 * receipt and the derivation bootstrap the client needs to bring the wallet
 * online. Separate requests used to return these separately — folding the
 * legs without merging the payloads would leave the client unable to finish,
 * so `ecdsa` carries all three.
 */
type ActivateEcdsaTerminalPayload = EcdsaFinalizeSuccess['ecdsa'] & {
  activation: EcdsaActivationSuccess['ecdsa']['activation'];
  bootstrap: EcdsaActivationSuccess['ecdsa']['bootstrap'];
};

type DistributiveOmit<T, K extends keyof any> = T extends unknown ? Omit<T, K> : never;

export type WalletRegistrationActivateResponseV2 =
  | (DistributiveOmit<EcdsaFinalizeSuccess, 'ecdsa'> & {
      ecdsa: ActivateEcdsaTerminalPayload;
      registrationEstablishedSession: RegistrationEstablishedSessionResultV2;
      /** Mixed plans: deferred NEAR snapshot; never identifiers before readiness. */
      nearProvisioning?: { status: 'near_pending' };
    })
  | WalletRegistrationRouteErrorV2;

type ActivateSuccessV2 = Exclude<
  WalletRegistrationActivateResponseV2,
  WalletRegistrationRouteErrorV2
>;

export type WalletRegistrationActivateRouteResponseV2 =
  | ActivateSuccessV2
  | WalletRegistrationRouteErrorV2;

type WalletRegistrationNearProvisioningFinalizeSuccessV2 = Extract<
  WalletRegistrationFinalizeSuccess,
  { kind: 'near_ed25519' }
>;

type WalletRegistrationNearProvisioningSuccessBaseV2 = {
  registrationEstablishedSession: RegistrationEstablishedSessionResultV2;
  nearProvisioning: { status: 'near_ready' };
};

type WalletRegistrationNearProvisioningSuccessV2 =
  | (Extract<
      WalletRegistrationNearProvisioningFinalizeSuccessV2,
      { authMethod: { kind: 'passkey' } }
    > &
      WalletRegistrationNearProvisioningSuccessBaseV2 & {
        sessionSeal?: SigningSessionSealEvaluation & {
          readonly expiresAtMs: number;
          readonly remainingUses: number;
        };
      })
  | (Extract<
      WalletRegistrationNearProvisioningFinalizeSuccessV2,
      { authMethod: { kind: 'email_otp' } }
    > &
      WalletRegistrationNearProvisioningSuccessBaseV2 & {
        sessionSeal?: never;
      });

export type WalletRegistrationNearProvisioningResponseV2 =
  | WalletRegistrationNearProvisioningSuccessV2
  | (WalletRegistrationRouteErrorV2 & {
      /**
       * A retryable failure leaves the pending wallet intact and the call
       * repeatable — the wallet must never be destroyed because its signer
       * ceremony needs another attempt.
       */
      nearProvisioning?: { status: 'near_failed_retryable' };
    });

/** Public route response after the Gateway mints the Email OTP authentication session. */
