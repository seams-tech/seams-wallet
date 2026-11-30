import { walletWebAuthnChallengeB64u } from '@protocol/walletAudience';
import type { WalletExecutionAuthority } from '../../walletRegistration/walletRegistrationReservation';
import {
  ROUTER_AB_ED25519_YAO_EXPORT_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_EXPORT_EXECUTE_PATH_V1,
  parseRouterAbEd25519YaoExportAdmissionReceiptV1,
  parseRouterAbEd25519YaoExportAdmissionRequestV1,
  parseRouterAbEd25519YaoExportExecuteRequestV1,
  parseRouterAbEd25519YaoExportResultV1,
  type RouterAbEd25519YaoExportAdmissionReceiptV1,
  type RouterAbEd25519YaoExportAdmissionRequestV1,
  type RouterAbEd25519YaoExportAuthorizationIdentityV1,
  type RouterAbEd25519YaoExportBindingV1,
  type RouterAbEd25519YaoExportExecuteRequestV1,
  type RouterAbEd25519YaoExportResultV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import {
  deriveRouterAbEd25519YaoExportAuthorizationDigestV1,
  deriveRouterAbEd25519YaoExportConfirmationDigestV1,
  deriveRouterAbEd25519YaoRuntimePolicyBindingV1,
} from '@protocol/router-ab/routerAbEd25519YaoDigests';
import {
  createRouterAbTraceContextV1,
  parseRouterAbTraceContextV1,
  ROUTER_AB_TRACE_ID_HEADER_V1,
  type RouterAbTraceContextV1,
} from '@protocol/router-ab/routerAbTraceContext';
import {
  parseThresholdEd25519SessionId,
  type ThresholdEd25519SessionId,
  type WalletId,
} from '@protocol/domainIds';
import {
  parseAuthFactorId,
  parseAuthorizationAuditEventId,
  parseAuthorizationEvidenceId,
  parseAuthorizationEvidenceSetId,
  parseAuthorizedOperationId,
  parseCapabilityId,
  parseCapabilityOperationId,
  parsePrincipalId,
} from '@protocol/authorization/capabilityKinds';
import { buildCapabilityOperationEnvelope } from '@protocol/authorization/operationFingerprint';
import {
  parseEmailOtpChallengeId,
  parseWalletAuthMethodId,
  parseWalletId,
  parseWebAuthnCredentialIdB64u,
  parseWebAuthnRpId,
} from '@protocol/domainIds';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import type {
  WalletAuthAuthority,
  WalletAuthAuthorityRef,
} from '@protocol/walletAuthAuthority';
import {
  walletAuthAuthorityRef,
} from '@protocol/walletAuthAuthority';
import { WALLET_EMAIL_OTP_EXPORT_OPERATION, type StepUpEmailCode } from '@protocol/emailOtpDomain';
import { base64UrlEncode } from '@shared/utils/encoders';
import { alphabetizeStringify, sha256BytesUtf8 } from '@shared/utils/digests';
import { isPlainObject } from '@shared/utils/validation';
import {
  hashEmailOtpOperationBinding,
  verifyStepUpEmailCode,
} from '../../emailOtp/emailOtpSessionRouteHelpers';
import {
  parseVoiceIdOperationAssertion,
  type VoiceIdOperationAssertion,
} from '@protocol/authorization/voiceIdDeviceAssertion';
import type { VoiceIdSeedEnvelope } from '@protocol/passkey-custody/custodyEnvelope';
import type { VerifiedVoiceIdOperationProof } from '../../../../authorization/voiceIdDeviceProof';
import type { WebAuthnAuthenticationCredential } from '../../../../core/types';
import { normalizeCorsOrigin } from '../../../../core/SessionService';
import {
  parseWebAuthnAuthenticationCredential,
  webAuthnCredentialIdB64uFromCredential,
} from '../../../auth/webAuthnCredentialCodecs';
import type {
  RouterApiAuthorizedOperationService,
  RouterApiEmailOtpRouteService,
  RouterApiWalletAuthMethodService,
  RouterApiWalletRegistrationService,
  RouterApiWalletUnlockService,
  RouterApiWebAuthnService,
} from '../../../framework/authServicePort';
import { json, readJson } from '../../../framework/http';
import { createRouterApiModule, type RouterApiModule } from '../../../framework/modules';
import { defineRoute } from '../../../framework/routeDefinitions';
import {
  parseSessionOrigin,
  parseVerifiedOwnerProofId,
  type AuthorizedOperationInput,
  type SessionOrigin,
} from '../../../../authorization/domain';
import {
  buildVerifiedWalletOperationEmailOtpFactorResult,
  buildVerifiedWalletOperationPasskeyFactorResult,
  buildVerifiedWalletOperationVoiceIdFactorResult,
} from '../../../../authorization/factorEvidence';
import type {
  RouterApiFetchRouteExtensionInput,
  RouterApiRouteExtension,
} from '../../../framework/routeExtensions';
import type {
  RouterAbEd25519YaoActiveCapabilityDescriptorV1,
  RouterAbEd25519YaoActiveCapabilityResolverV1,
} from '../recovery/routerAbEd25519YaoRecovery';
import type { RouterAbEd25519YaoExportExecuteAdmissionContextV1 } from '../routerAbEd25519YaoGatewayEnvelope';
import type { RouterAbEd25519YaoPreparedWriteV1 } from '../capabilityLifecycle/routerAbEd25519YaoProductRegistrationPartitionedStateStore';
import { sameRouterAbMpcMaterialActivationRef } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import type { ReadonlyExclusiveUnion } from '@shared/utils/variant';

const EXPORT_AUTH_MAX_TTL_MS = 60_000;
const EXPORT_AUTH_CLOCK_SKEW_MS = 30_000;

export type RouterAbEd25519YaoExportFailure = {
  readonly ok: false;
  readonly status: 400 | 404 | 408 | 409 | 429 | 500 | 502 | 503;
  readonly code:
    | 'invalid_backend_response'
    | 'admission_failed'
    | 'admission_in_progress'
    | 'unknown_export'
    | 'binding_mismatch'
    | 'export_consumed'
    | 'execution_in_progress'
    | 'execution_failed'
    | 'ceremony_expired'
    | 'active_identity_mismatch';
  readonly message: string;
};

export type RouterAbEd25519YaoExportServiceResult<T> =
  | { readonly ok: true; readonly status: 200; readonly value: T }
  | RouterAbEd25519YaoExportFailure;

export type RouterAbEd25519YaoExportBackendResult =
  | { readonly ok: true; readonly body: unknown }
  | {
      readonly ok: false;
      readonly status: 400 | 408 | 409 | 429 | 500 | 502 | 503;
      readonly code: string;
      readonly message: string;
    };

function exportBackendFailure(
  result: Extract<RouterAbEd25519YaoExportBackendResult, { readonly ok: false }>,
  fallbackCode: 'admission_failed' | 'execution_failed',
): RouterAbEd25519YaoExportFailure {
  return {
    ok: false,
    status: result.code === 'ceremony_expired' ? 409 : result.status,
    code: result.code === 'ceremony_expired' ? 'ceremony_expired' : fallbackCode,
    message: `${result.code}: ${result.message}`,
  };
}

export interface RouterAbEd25519YaoExportBackend {
  admitExport(
    request: RouterAbEd25519YaoExportAdmissionRequestV1,
    traceContext?: RouterAbTraceContextV1,
  ): Promise<RouterAbEd25519YaoExportBackendResult> | RouterAbEd25519YaoExportBackendResult;
  executeExport(
    request: RouterAbEd25519YaoExportExecuteRequestV1,
    claim: RouterAbEd25519YaoExportExecuteClaimV1,
    traceContext?: RouterAbTraceContextV1,
  ): Promise<RouterAbEd25519YaoExportBackendResult> | RouterAbEd25519YaoExportBackendResult;
}

export interface RouterAbEd25519YaoExportService {
  admitExport(
    request: RouterAbEd25519YaoExportAdmissionRequestV1,
    authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
    ownershipGeneration: number,
    admission: RouterAbEd25519YaoExportOperationAdmissionV1,
    factorRelease: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 | null,
    traceContext?: RouterAbTraceContextV1,
  ): Promise<RouterAbEd25519YaoExportServiceResult<RouterAbEd25519YaoExportAdmissionReceiptV1>>;
  executeExport(
    request: RouterAbEd25519YaoExportExecuteRequestV1,
    authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
    traceContext?: RouterAbTraceContextV1,
  ): Promise<RouterAbEd25519YaoExportServiceResult<RouterAbEd25519YaoExportResultV1>>;
}

/**
 * What authorizing one export did to the state: authorized it, a change the
 * caller commits with the export's operation admission, or answered it from
 * an authorization already there.
 */
type RouterAbEd25519YaoExportAuthorizationDecisionV1 =
  | { readonly kind: 'authorized' }
  | {
      readonly kind: 'completed';
      readonly value: RouterAbEd25519YaoExportAuthorizationResult;
    };

export type RouterAbEd25519YaoExportAdmissionClaimV1 = {
  readonly kind: 'router_ab_ed25519_yao_export_admission_claim_v1';
  readonly lifecycleId: string;
  readonly exportKey: string;
  readonly authorizationFingerprint: string;
};

type RouterAbEd25519YaoExportAdmissionPreparationV1 =
  | {
      readonly kind: 'claimed';
      readonly claim: RouterAbEd25519YaoExportAdmissionClaimV1;
    }
  | {
      readonly kind: 'completed';
      readonly value: RouterAbEd25519YaoExportAdmissionReceiptV1;
    }
  | {
      readonly kind: 'failed';
      readonly failure: RouterAbEd25519YaoExportFailure;
    };

type RouterAbEd25519YaoExportAdmissionCommitInputV1 = {
  readonly request: RouterAbEd25519YaoExportAdmissionRequestV1;
  readonly claim: RouterAbEd25519YaoExportAdmissionClaimV1;
  readonly outcome: {
    readonly kind: 'backend_response';
    readonly result: RouterAbEd25519YaoExportBackendResult;
  };
};

export type RouterAbEd25519YaoExportExecuteClaimV1 = {
  readonly kind: 'router_ab_ed25519_yao_export_execute_claim_v1';
  readonly lifecycleId: string;
  readonly exportKey: string;
  readonly sessionId: string;
  readonly executeFingerprint: string;
  readonly admissionRequest: RouterAbEd25519YaoExportExecuteAdmissionContextV1;
  readonly ownershipGeneration: number;
};

type RouterAbEd25519YaoExportExecutePreparationV1 =
  | {
      readonly kind: 'claimed';
      readonly claim: RouterAbEd25519YaoExportExecuteClaimV1;
    }
  | {
      readonly kind: 'completed';
      readonly value: RouterAbEd25519YaoExportResultV1;
    }
  | {
      readonly kind: 'failed';
      readonly failure: RouterAbEd25519YaoExportFailure;
    };

type RouterAbEd25519YaoExportExecuteCommitInputV1 = {
  readonly request: RouterAbEd25519YaoExportExecuteRequestV1;
  readonly claim: RouterAbEd25519YaoExportExecuteClaimV1;
  readonly outcome: {
    readonly kind: 'backend_response';
    readonly result: RouterAbEd25519YaoExportBackendResult;
  };
};

type RouterAbEd25519YaoTraceContextResolutionV1 =
  | { readonly ok: true; readonly value: RouterAbTraceContextV1 }
  | { readonly ok: false; readonly message: string };

function resolveTraceContext(request: Request): RouterAbEd25519YaoTraceContextResolutionV1 {
  const parsed = parseRouterAbTraceContextV1(request.headers.get(ROUTER_AB_TRACE_ID_HEADER_V1));
  if (parsed.ok) return parsed;
  if (parsed.reason === 'missing') {
    return { ok: true, value: createRouterAbTraceContextV1() };
  }
  return { ok: false, message: parsed.message };
}

type RouterAbEd25519YaoExportAdmissionAuthorization = ReadonlyExclusiveUnion<
  | {
      readonly kind: 'passkey';
      readonly webauthnAuthentication: WebAuthnAuthenticationCredential;
    }
  | ({
      readonly kind: 'email_otp_factor';
      readonly providerSubjectId: string;
      /* Several active methods can share one wallet's verified email once a
         device is linked, so the exact method must be named here the way the
         Passkey branch names its exact credential. */
      readonly walletAuthMethodId: string;
    } & StepUpEmailCode)
  | {
      readonly kind: 'voiceid_device';
      /* The exact VoiceID method; its enrolled device key signed the statement. */
      readonly walletAuthMethodId: string;
      readonly assertion: VoiceIdOperationAssertion;
    }
>;

/**
 * The VoiceID seed envelope the admission returns after a voice check. The
 * browser opens it with the factor secret from the same check.
 */
export type RouterAbEd25519YaoExportVoiceIdCustodyReleaseV1 = {
  readonly kind: 'voiceid_custody_envelope';
  readonly envelope: VoiceIdSeedEnvelope;
};

type RouterAbEd25519YaoExportAdmissionAuthorizationInputV1 = {
  readonly request: Request;
  readonly body: RouterAbEd25519YaoExportAdmissionRequestV1;
  readonly authorization: RouterAbEd25519YaoExportAdmissionAuthorization;
  readonly expectedOrigin: string;
};

type RouterAbEd25519YaoExportExecutionAuthorizationInputV1 = {
  readonly request: Request;
  readonly body: RouterAbEd25519YaoExportExecuteRequestV1;
};

export type RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 = {
  readonly kind: 'email_otp_login_grant';
  readonly challengeId: string;
  readonly loginGrant: string;
  readonly expiresAtMs: number;
};

export type RouterAbEd25519YaoExportAuthorizationResult =
  | {
      readonly ok: true;
      readonly factorRelease?: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1;
    }
  | {
      readonly ok: false;
      readonly ownershipGeneration?: never;
      readonly status: 401 | 403 | 409 | 429 | 503;
      readonly code: string;
      readonly message: string;
    };

type RouterAbEd25519YaoExportAuthorizationFailure = Extract<
  RouterAbEd25519YaoExportAuthorizationResult,
  { readonly ok: false }
>;

export type RouterAbEd25519YaoExportServerAuthorizationIdentityV1 = {
  readonly thresholdSessionId: ThresholdEd25519SessionId;
};

/**
 * The authorized operation a verified export proof admits, not yet admitted.
 * It commits in the batch that authorizes the export, so the operation, the
 * nonce claim and the export's `authorized` state are durable together.
 */
export interface RouterAbEd25519YaoExportOperationAdmissionV1 {
  /** The admission's writes for that batch, or why it needs none. */
  prepare(): Promise<RouterAbEd25519YaoExportPreparedOperationAdmissionV1>;
  /** The rejection a failed batch stands for, when the admission refused it. */
  classifyFailure(error: unknown): RouterAbEd25519YaoExportAuthorizationFailure | null;
  /** The admission applied alone, for export state no batch can include. */
  admit(): Promise<RouterAbEd25519YaoExportAuthorizationResult>;
}

type RouterAbEd25519YaoExportPreparedOperationAdmissionV1 =
  | { readonly kind: 'prepared'; readonly write: RouterAbEd25519YaoPreparedWriteV1 }
  | { readonly kind: 'already_admitted' }
  | { readonly kind: 'rejected'; readonly failure: RouterAbEd25519YaoExportAuthorizationFailure };

export type RouterAbEd25519YaoExportAdmissionAuthorizationResultV1 =
  | {
      readonly ok: true;
      readonly authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1;
      readonly admission: RouterAbEd25519YaoExportOperationAdmissionV1;
      readonly ownershipGeneration: number;
      readonly factorRelease?: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1;
      readonly custodyRelease?: RouterAbEd25519YaoExportVoiceIdCustodyReleaseV1;
    }
  | RouterAbEd25519YaoExportAuthorizationFailure;

type RouterAbEd25519YaoExportVoiceIdCustodyReleaseResultV1 =
  | {
      readonly ok: true;
      readonly custodyRelease: RouterAbEd25519YaoExportVoiceIdCustodyReleaseV1;
    }
  | RouterAbEd25519YaoExportAuthorizationFailure;

type RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult =
  | {
      readonly ok: true;
      readonly authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1;
    }
  | Extract<RouterAbEd25519YaoExportAuthorizationResult, { readonly ok: false }>;

export interface RouterAbEd25519YaoExportAuthorizationAdapter {
  authorizeAdmission(
    input: RouterAbEd25519YaoExportAdmissionAuthorizationInputV1,
  ):
    | Promise<RouterAbEd25519YaoExportAdmissionAuthorizationResultV1>
    | RouterAbEd25519YaoExportAdmissionAuthorizationResultV1;
  authorizeExecution(
    input: RouterAbEd25519YaoExportExecutionAuthorizationInputV1,
  ):
    | Promise<RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult>
    | RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult;
  /**
   * The VoiceID seed envelope for an exact retry of an export already
   * authorized with VoiceID. The retry's statement is verified again; its
   * export is not authorized again.
   */
  releaseVoiceIdCustodyForAuthorizedExport(
    input: RouterAbEd25519YaoExportAdmissionAuthorizationInputV1,
  ): Promise<RouterAbEd25519YaoExportVoiceIdCustodyReleaseResultV1>;
  /** The identity an already-authorized export's admission resolves to now. */
  resolveAuthorizationIdentity(
    body: RouterAbEd25519YaoExportAdmissionRequestV1,
  ):
    | Promise<RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult>
    | RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult;
}

type ExportAuthorizationContext = {
  readonly ownershipGeneration: number;
  readonly request: RouterAbEd25519YaoExportAdmissionRequestV1;
  readonly authorizationFingerprint: string;
  readonly authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1;
  /**
   * The Email OTP factor release the authorization answered with, if any. Its
   * proof is spent once verified, so an exact replay answers with this.
   */
  readonly factorRelease: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 | null;
};

type ServerDerivedExportAuthorizationIdentity =
  RouterAbEd25519YaoExportServerAuthorizationIdentityV1;

type ExportAuthorizedState = ExportAuthorizationContext & {
  readonly kind: 'authorized';
};

type ExportAdmittingState = ExportAuthorizationContext & {
  readonly kind: 'admitting';
};

type ExportAdmissionFailedState = ExportAuthorizationContext & {
  readonly kind: 'admission_failed';
  readonly failure: RouterAbEd25519YaoExportFailure;
};

type ExportAdmittedState = ExportAuthorizationContext & {
  readonly kind: 'admitted';
  readonly receipt: RouterAbEd25519YaoExportAdmissionReceiptV1;
};

type ExportExecutingState = ExportAuthorizationContext & {
  readonly kind: 'executing';
  readonly receipt: RouterAbEd25519YaoExportAdmissionReceiptV1;
  readonly executeFingerprint: string;
};

type ExportExecutionFailedState = ExportAuthorizationContext & {
  readonly kind: 'execution_failed';
  readonly receipt: RouterAbEd25519YaoExportAdmissionReceiptV1;
  readonly executeFingerprint: string;
  readonly failure: RouterAbEd25519YaoExportFailure;
};

type ExportCompletedState = ExportAuthorizationContext & {
  readonly kind: 'completed';
  readonly receipt: RouterAbEd25519YaoExportAdmissionReceiptV1;
  readonly executeFingerprint: string;
  readonly result: RouterAbEd25519YaoExportResultV1;
};

type ExportLifecycleState =
  | ExportAuthorizedState
  | ExportAdmittingState
  | ExportAdmissionFailedState
  | ExportAdmittedState
  | ExportExecutingState
  | ExportExecutionFailedState
  | ExportCompletedState;

export class InMemoryRouterAbEd25519YaoExportStateV1 {
  readonly exports = new Map<string, ExportLifecycleState>();
  readonly authorizationNonceOwners = new Map<string, string>();
  readonly authorizationUncertainOwners = new Map<string, string>();
}

function bytesToHex(bytes: readonly number[]): string {
  let encoded = '';
  for (const byte of bytes) encoded += byte.toString(16).padStart(2, '0');
  return encoded;
}

function equalBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

function exactParticipants(left: readonly number[], right: readonly number[]): boolean {
  return left.length === 2 && left[0] === right[0] && left[1] === right[1];
}

function exactApplicationBinding(
  left: RouterAbEd25519YaoExportAdmissionRequestV1['application_binding'],
  right: RouterAbEd25519YaoExportAdmissionRequestV1['application_binding'],
): boolean {
  return (
    left.wallet_id === right.wallet_id &&
    left.near_ed25519_signing_key_id === right.near_ed25519_signing_key_id &&
    left.signing_root_id === right.signing_root_id &&
    left.key_creation_signer_slot === right.key_creation_signer_slot
  );
}

function activeCapabilityIdentityMatchesExportScope(
  request: RouterAbEd25519YaoExportAdmissionRequestV1,
  capability: RouterAbEd25519YaoActiveCapabilityDescriptorV1,
): boolean {
  const scope = request.scope;
  const lifecycle = capability.lifecycle;
  return (
    scope.account_id === request.application_binding.wallet_id &&
    lifecycle.rootShareEpoch === scope.root_share_epoch &&
    lifecycle.accountId === scope.account_id &&
    lifecycle.thresholdSessionId === scope.threshold_session_id &&
    lifecycle.signerSetId === scope.signer_set_id &&
    lifecycle.signingWorkerId === scope.signing_worker_id &&
    sameRouterAbMpcMaterialActivationRef(capability.materialActivation, scope.material_activation)
  );
}

function receiptMatchesAdmissionScope(
  request: RouterAbEd25519YaoExportAdmissionRequestV1,
  receipt: RouterAbEd25519YaoExportAdmissionReceiptV1,
): boolean {
  const scope = request.scope;
  const lifecycle = receipt.binding.ceremony.lifecycle;
  return (
    receipt.binding.ceremony.operation === 'export' &&
    lifecycle.work_kind === 'key_export' &&
    lifecycle.primitive_request_kind === 'export' &&
    lifecycle.lifecycle_id === scope.lifecycle_id &&
    lifecycle.root_share_epoch === scope.root_share_epoch &&
    lifecycle.account_id === scope.account_id &&
    lifecycle.session_id === scope.threshold_session_id &&
    lifecycle.signer_set_id === scope.signer_set_id &&
    lifecycle.selected_server_id === scope.signing_worker_id &&
    sameRouterAbMpcMaterialActivationRef(
      receipt.binding.ceremony.material_activation,
      scope.material_activation,
    )
  );
}

function exportIdentity(
  request: RouterAbEd25519YaoExportAdmissionRequestV1,
): RouterAbEd25519YaoExportAuthorizationIdentityV1 {
  return {
    scope: request.scope,
    application_binding: request.application_binding,
    participant_ids: request.participant_ids,
    registered_public_key: request.registered_public_key,
    state_epoch: request.state_epoch,
    runtime_policy_binding: request.runtime_policy_binding,
  };
}

function sameExportIdentityFieldsV1(
  left: Pick<
    RouterAbEd25519YaoExportAdmissionRequestV1,
    | 'scope'
    | 'application_binding'
    | 'participant_ids'
    | 'registered_public_key'
    | 'state_epoch'
    | 'runtime_policy_binding'
  >,
  right: Pick<
    RouterAbEd25519YaoExportAdmissionRequestV1,
    | 'scope'
    | 'application_binding'
    | 'participant_ids'
    | 'registered_public_key'
    | 'state_epoch'
    | 'runtime_policy_binding'
  >,
): boolean {
  const leftScope = left.scope;
  const rightScope = right.scope;
  return (
    leftScope.lifecycle_id === rightScope.lifecycle_id &&
    leftScope.root_share_epoch === rightScope.root_share_epoch &&
    leftScope.account_id === rightScope.account_id &&
    leftScope.threshold_session_id === rightScope.threshold_session_id &&
    leftScope.signer_set_id === rightScope.signer_set_id &&
    leftScope.signing_worker_id === rightScope.signing_worker_id &&
    sameRouterAbMpcMaterialActivationRef(
      leftScope.material_activation,
      rightScope.material_activation,
    ) &&
    exactApplicationBinding(left.application_binding, right.application_binding) &&
    exactParticipants(left.participant_ids, right.participant_ids) &&
    equalBytes(left.registered_public_key, right.registered_public_key) &&
    left.state_epoch === right.state_epoch &&
    equalBytes(left.runtime_policy_binding, right.runtime_policy_binding)
  );
}

function sameExportIdentityV1(
  left: RouterAbEd25519YaoExportAuthorizationIdentityV1,
  right: RouterAbEd25519YaoExportAuthorizationIdentityV1,
): boolean {
  return sameExportIdentityFieldsV1(left, right);
}

function sameExportAuthorizationV1(
  left: RouterAbEd25519YaoExportAdmissionRequestV1['authorization'],
  right: RouterAbEd25519YaoExportAdmissionRequestV1['authorization'],
): boolean {
  return (
    equalBytes(left.confirmation_digest, right.confirmation_digest) &&
    equalBytes(left.authorization_digest, right.authorization_digest) &&
    equalBytes(left.nonce, right.nonce) &&
    left.issued_at_ms === right.issued_at_ms &&
    left.expires_at_ms === right.expires_at_ms
  );
}

function sameExportAdmissionRequestV1(
  left: RouterAbEd25519YaoExportAdmissionRequestV1,
  right: RouterAbEd25519YaoExportAdmissionRequestV1,
): boolean {
  return (
    sameExportIdentityFieldsV1(left, right) &&
    sameExportAuthorizationV1(left.authorization, right.authorization)
  );
}

function sameExportServerAuthorizationIdentityV1(
  left: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
  right: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
): boolean {
  return left.thresholdSessionId === right.thresholdSessionId;
}

function sameExportCeremonyBindingV1(
  left: RouterAbEd25519YaoExportBindingV1['ceremony'],
  right: RouterAbEd25519YaoExportBindingV1['ceremony'],
): boolean {
  return (
    left.operation === right.operation &&
    equalBytes(left.session_id, right.session_id) &&
    equalBytes(left.stable_key_context_binding, right.stable_key_context_binding) &&
    sameRouterAbMpcMaterialActivationRef(left.material_activation, right.material_activation) &&
    left.lifecycle.lifecycle_id === right.lifecycle.lifecycle_id &&
    left.lifecycle.work_kind === right.lifecycle.work_kind &&
    left.lifecycle.primitive_request_kind === right.lifecycle.primitive_request_kind &&
    left.lifecycle.root_share_epoch === right.lifecycle.root_share_epoch &&
    left.lifecycle.account_id === right.lifecycle.account_id &&
    left.lifecycle.session_id === right.lifecycle.session_id &&
    left.lifecycle.signer_set_id === right.lifecycle.signer_set_id &&
    left.lifecycle.selected_server_id === right.lifecycle.selected_server_id
  );
}

function sameExportBindingV1(
  left: RouterAbEd25519YaoExportBindingV1,
  right: RouterAbEd25519YaoExportBindingV1,
): boolean {
  return (
    sameExportCeremonyBindingV1(left.ceremony, right.ceremony) &&
    equalBytes(left.registered_public_key, right.registered_public_key) &&
    left.state_epoch === right.state_epoch &&
    equalBytes(left.runtime_policy_binding, right.runtime_policy_binding) &&
    equalBytes(left.authorization_digest, right.authorization_digest)
  );
}

async function resolveActiveExportAuthorizationIdentity(input: {
  readonly body: RouterAbEd25519YaoExportAdmissionRequestV1;
  readonly resolveEd25519MaterialActivation: RouterApiWalletRegistrationService['resolveEd25519MaterialActivation'];
}): Promise<RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult> {
  const thresholdSessionId = parseThresholdEd25519SessionId(input.body.scope.threshold_session_id);
  if (!thresholdSessionId.ok) {
    return authorizationFailure({
      status: 403,
      code: 'invalid_body',
      message: thresholdSessionId.error.message,
    });
  }
  const activeMaterial = await input.resolveEd25519MaterialActivation({
    walletId: input.body.application_binding.wallet_id,
    materialActivation: input.body.scope.material_activation,
  });
  if (!activeMaterial.ok) {
    return authorizationFailure({
      status: activeMaterial.code === 'internal' ? 503 : 403,
      code: activeMaterial.code,
      message: activeMaterial.message,
    });
  }
  if (!sameExportIdentityV1(activeMaterial.exportIdentity, exportIdentity(input.body))) {
    return authorizationFailure({
      status: 403,
      code: 'active_identity_mismatch',
      message: 'Ed25519 Yao export does not match the active material identity',
    });
  }
  return {
    ok: true,
    authorizationIdentity: { thresholdSessionId: thresholdSessionId.value },
  };
}

function failure(input: {
  status: RouterAbEd25519YaoExportFailure['status'];
  code: RouterAbEd25519YaoExportFailure['code'];
  message: string;
}): RouterAbEd25519YaoExportFailure {
  return { ok: false, ...input };
}

function canonicalFingerprint(value: unknown): string {
  return JSON.stringify(value);
}

function exportKey(request: RouterAbEd25519YaoExportAdmissionRequestV1): string {
  return bytesToHex(request.authorization.authorization_digest);
}

function authorizationConflict(
  code: string,
  message: string,
): Extract<RouterAbEd25519YaoExportAuthorizationResult, { readonly ok: false }> {
  return { ok: false, status: 409, code, message };
}

function assertNeverExportState(value: never): never {
  throw new Error(`Unhandled Ed25519 Yao export state: ${String(value)}`);
}

function exportStateHasReceipt(
  state: ExportLifecycleState,
): state is
  | ExportAdmittedState
  | ExportExecutingState
  | ExportExecutionFailedState
  | ExportCompletedState {
  switch (state.kind) {
    case 'admitted':
    case 'executing':
    case 'execution_failed':
    case 'completed':
      return true;
    case 'authorized':
    case 'admitting':
    case 'admission_failed':
      return false;
    default:
      return assertNeverExportState(state);
  }
}

export class InMemoryRouterAbEd25519YaoExportService implements RouterAbEd25519YaoExportService {
  constructor(
    private readonly backend: RouterAbEd25519YaoExportBackend,
    private readonly capabilities: RouterAbEd25519YaoActiveCapabilityResolverV1,
    private readonly state: InMemoryRouterAbEd25519YaoExportStateV1 = new InMemoryRouterAbEd25519YaoExportStateV1(),
  ) {}

  authorizationIsUncertain(request: RouterAbEd25519YaoExportAdmissionRequestV1): boolean {
    return this.state.authorizationUncertainOwners.has(exportKey(request));
  }

  recordAuthorizationUncertain(request: RouterAbEd25519YaoExportAdmissionRequestV1): void {
    this.state.authorizationUncertainOwners.set(exportKey(request), request.scope.account_id);
  }

  async admitExport(
    request: RouterAbEd25519YaoExportAdmissionRequestV1,
    authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
    ownershipGeneration: number,
    admission: RouterAbEd25519YaoExportOperationAdmissionV1,
    factorRelease: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 | null,
    traceContext?: RouterAbTraceContextV1,
  ): Promise<RouterAbEd25519YaoExportServiceResult<RouterAbEd25519YaoExportAdmissionReceiptV1>> {
    /* This state lives in memory, so the operation admits on its own first. */
    const admitted = await admission.admit();
    if (!admitted.ok) {
      return failure({
        status: admitted.status === 503 ? 503 : 409,
        code: 'admission_failed',
        message: admitted.message,
      });
    }
    const authorization = this.authorizeExport(
      request,
      exportKey(request),
      authorizationIdentity,
      ownershipGeneration,
      factorRelease,
    );
    if (authorization.kind === 'completed' && !authorization.value.ok) {
      return failure({
        status: authorization.value.status === 503 ? 503 : 409,
        code: 'admission_failed',
        message: authorization.value.message,
      });
    }
    const preparation = await this.prepareAdmitExport(request, authorizationIdentity);
    switch (preparation.kind) {
      case 'completed':
        return { ok: true, status: 200, value: preparation.value };
      case 'failed':
        return preparation.failure;
      case 'claimed':
        break;
    }
    let outcome: RouterAbEd25519YaoExportAdmissionCommitInputV1['outcome'];
    try {
      outcome = {
        kind: 'backend_response',
        result: await this.backend.admitExport(request, traceContext),
      };
    } catch (error: unknown) {
      return this.failUncertainAdmission(preparation.claim, error);
    }
    return this.commitAdmitExport({ request, claim: preparation.claim, outcome });
  }

  /**
   * Authorizes one export: its nonce claimed and its state `authorized`, in
   * this state for the caller to commit with the export's operation
   * admission. An export already here answers from its state instead, with
   * the factor release it recorded.
   */
  authorizeExport(
    request: RouterAbEd25519YaoExportAdmissionRequestV1,
    authorizationFingerprint: string,
    authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
    ownershipGeneration: number,
    factorRelease: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 | null,
  ): RouterAbEd25519YaoExportAuthorizationDecisionV1 {
    const key = exportKey(request);
    const existing = this.state.exports.get(key);
    if (existing) {
      if (
        existing.ownershipGeneration !== ownershipGeneration ||
        !sameExportServerAuthorizationIdentityV1(
          existing.authorizationIdentity,
          authorizationIdentity,
        )
      ) {
        return {
          kind: 'completed',
          value: authorizationConflict(
            'export_authorization_conflict',
            'Export authorization owner changed for an existing request',
          ),
        };
      }
      if (existing.authorizationFingerprint !== authorizationFingerprint) {
        return {
          kind: 'completed',
          value: authorizationConflict(
            'export_authorization_conflict',
            'Export authorization changed for an existing request',
          ),
        };
      }
      switch (existing.kind) {
        case 'authorized':
        case 'admitting':
        case 'admission_failed':
        case 'admitted':
        case 'executing':
        case 'execution_failed':
        case 'completed':
          return {
            kind: 'completed',
            value: {
              ok: true,
              ...(existing.factorRelease ? { factorRelease: existing.factorRelease } : {}),
            },
          };
        default:
          return assertNeverExportState(existing);
      }
    }
    const nonce = bytesToHex(request.authorization.nonce);
    if (this.state.authorizationNonceOwners.has(nonce)) {
      return {
        kind: 'completed',
        value: authorizationConflict(
          'export_authorization_replayed',
          'Ed25519 Yao export authorization was already used',
        ),
      };
    }
    this.state.authorizationNonceOwners.set(nonce, request.scope.account_id);
    this.state.exports.set(key, {
      kind: 'authorized',
      request,
      authorizationFingerprint,
      authorizationIdentity,
      ownershipGeneration,
      factorRelease,
    });
    return { kind: 'authorized' };
  }

  readAdmissionAuthority(
    request: RouterAbEd25519YaoExportAdmissionRequestV1,
  ): Pick<ExportAuthorizationContext, 'authorizationIdentity' | 'ownershipGeneration'> | null {
    const current = this.state.exports.get(exportKey(request));
    if (!current) return null;
    return {
      authorizationIdentity: current.authorizationIdentity,
      ownershipGeneration: current.ownershipGeneration,
    };
  }

  async prepareAdmitExport(
    request: RouterAbEd25519YaoExportAdmissionRequestV1,
    _authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
  ): Promise<RouterAbEd25519YaoExportAdmissionPreparationV1> {
    const key = exportKey(request);
    const current = this.state.exports.get(key);
    if (!current || !sameExportAdmissionRequestV1(current.request, request)) {
      return {
        kind: 'failed',
        failure: failure({
          status: 409,
          code: 'admission_failed',
          message: 'Export admission requires a durable successful authorization claim',
        }),
      };
    }
    switch (current.kind) {
      case 'admitted':
      case 'executing':
      case 'execution_failed':
      case 'completed':
        return { kind: 'completed', value: current.receipt };
      case 'admission_failed':
        return { kind: 'failed', failure: current.failure };
      case 'admitting':
        return {
          kind: 'failed',
          failure: failure({
            status: 409,
            code: 'admission_in_progress',
            message: 'Export admission is already in progress',
          }),
        };
      case 'authorized':
        break;
      default:
        return assertNeverExportState(current);
    }
    const active = await this.capabilities.resolveActiveCapability({
      kind: 'router_ab_ed25519_yao_active_capability_lookup_v1',
      walletId: request.application_binding.wallet_id,
      nearEd25519SigningKeyId: request.application_binding.near_ed25519_signing_key_id,
      signerSlot: request.application_binding.key_creation_signer_slot,
      signingWorkerId: request.scope.signing_worker_id,
      participantIds: request.participant_ids,
    });
    if (!active.ok) {
      const rejected = failure({
        status: 409,
        code: 'active_identity_mismatch',
        message: active.message,
      });
      this.storeAdmissionFailure(current, rejected);
      return { kind: 'failed', failure: rejected };
    }
    const runtimePolicyBinding = await deriveRouterAbEd25519YaoRuntimePolicyBindingV1(
      active.capability.runtimePolicyScope,
    );
    const scopeMatches = activeCapabilityIdentityMatchesExportScope(request, active.capability);
    const applicationMatches = exactApplicationBinding(
      request.application_binding,
      active.capability.applicationBinding,
    );
    const participantsMatch = exactParticipants(
      request.participant_ids,
      active.capability.participantIds,
    );
    const publicKeyMatches = equalBytes(
      request.registered_public_key,
      active.capability.registeredPublicKey,
    );
    const stateEpochMatches = request.state_epoch === active.capability.stateEpoch;
    const runtimePolicyMatches = equalBytes(request.runtime_policy_binding, runtimePolicyBinding);
    if (!applicationMatches || !participantsMatch || !publicKeyMatches || !runtimePolicyMatches) {
      const rejected = failure({
        status: 409,
        code: 'active_identity_mismatch',
        message:
          'Ed25519 Yao export does not match the exact active key capability ' +
          `(scope=${scopeMatches}, application=${applicationMatches}, participants=${participantsMatch}, ` +
          `publicKey=${publicKeyMatches}, stateEpoch=${stateEpochMatches}, runtimePolicy=${runtimePolicyMatches})`,
      });
      this.storeAdmissionFailure(current, rejected);
      return { kind: 'failed', failure: rejected };
    }
    this.state.exports.set(key, {
      kind: 'admitting',
      request: current.request,
      authorizationFingerprint: current.authorizationFingerprint,
      authorizationIdentity: current.authorizationIdentity,
      ownershipGeneration: current.ownershipGeneration,
      factorRelease: current.factorRelease,
    });
    return {
      kind: 'claimed',
      claim: {
        kind: 'router_ab_ed25519_yao_export_admission_claim_v1',
        lifecycleId: request.scope.lifecycle_id,
        exportKey: key,
        authorizationFingerprint: current.authorizationFingerprint,
      },
    };
  }

  commitAdmitExport(
    input: RouterAbEd25519YaoExportAdmissionCommitInputV1,
  ): RouterAbEd25519YaoExportServiceResult<RouterAbEd25519YaoExportAdmissionReceiptV1> {
    const key = exportKey(input.request);
    const current = this.state.exports.get(input.claim.exportKey);
    if (
      current?.kind !== 'admitting' ||
      input.claim.lifecycleId !== input.request.scope.lifecycle_id ||
      input.claim.exportKey !== key ||
      input.claim.authorizationFingerprint !== current.authorizationFingerprint ||
      !sameExportAdmissionRequestV1(current.request, input.request)
    ) {
      return failure({
        status: 409,
        code: 'admission_in_progress',
        message: 'Export admission claim is no longer current',
      });
    }
    const backendResult = input.outcome.result;
    if (!backendResult.ok) {
      const rejected = exportBackendFailure(backendResult, 'admission_failed');
      this.storeAdmissionFailure(current, rejected);
      return rejected;
    }
    const parsed = parseRouterAbEd25519YaoExportAdmissionReceiptV1(backendResult.body);
    if (!parsed.ok) {
      const rejected = failure({
        status: 502,
        code: 'invalid_backend_response',
        message: parsed.message,
      });
      this.storeAdmissionFailure(current, rejected);
      return rejected;
    }
    if (
      !receiptMatchesAdmissionScope(input.request, parsed.value) ||
      !equalBytes(
        parsed.value.binding.authorization_digest,
        input.request.authorization.authorization_digest,
      ) ||
      !equalBytes(
        parsed.value.binding.registered_public_key,
        input.request.registered_public_key,
      ) ||
      parsed.value.binding.state_epoch !== input.request.state_epoch ||
      !equalBytes(parsed.value.binding.runtime_policy_binding, input.request.runtime_policy_binding)
    ) {
      const rejected = failure({
        status: 502,
        code: 'invalid_backend_response',
        message: 'Ed25519 Yao export admission receipt changed an exact binding',
      });
      this.storeAdmissionFailure(current, rejected);
      return rejected;
    }
    const session = bytesToHex(parsed.value.binding.ceremony.session_id);
    const sessionOwner = this.findExportBySession(session);
    if (sessionOwner && sessionOwner.key !== key) {
      const rejected = failure({
        status: 502,
        code: 'invalid_backend_response',
        message: 'Ed25519 Yao export backend reused a session identifier',
      });
      this.storeAdmissionFailure(current, rejected);
      return rejected;
    }
    this.state.exports.set(key, {
      kind: 'admitted',
      request: current.request,
      authorizationFingerprint: current.authorizationFingerprint,
      authorizationIdentity: current.authorizationIdentity,
      ownershipGeneration: current.ownershipGeneration,
      factorRelease: current.factorRelease,
      receipt: parsed.value,
    });
    return { ok: true, status: 200, value: parsed.value };
  }

  async executeExport(
    request: RouterAbEd25519YaoExportExecuteRequestV1,
    authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
    traceContext?: RouterAbTraceContextV1,
  ): Promise<RouterAbEd25519YaoExportServiceResult<RouterAbEd25519YaoExportResultV1>> {
    const preparation = this.prepareExecuteExport(request, authorizationIdentity);
    switch (preparation.kind) {
      case 'completed':
        return { ok: true, status: 200, value: preparation.value };
      case 'failed':
        return preparation.failure;
      case 'claimed':
        break;
    }
    let outcome: RouterAbEd25519YaoExportExecuteCommitInputV1['outcome'];
    try {
      outcome = {
        kind: 'backend_response',
        result: await this.backend.executeExport(request, preparation.claim, traceContext),
      };
    } catch (error: unknown) {
      return this.failUncertainExecution(preparation.claim, error);
    }
    return this.commitExecuteExport({ request, claim: preparation.claim, outcome });
  }

  prepareExecuteExport(
    request: RouterAbEd25519YaoExportExecuteRequestV1,
    authorizationIdentity: RouterAbEd25519YaoExportServerAuthorizationIdentityV1,
  ): RouterAbEd25519YaoExportExecutePreparationV1 {
    const session = bytesToHex(request.binding.ceremony.session_id);
    const found = this.findExportBySession(session);
    if (!found) {
      return {
        kind: 'failed',
        failure: failure({
          status: 404,
          code: 'unknown_export',
          message: 'Unknown export session',
        }),
      };
    }
    const current = found.state;
    if (
      !exportStateHasReceipt(current) ||
      !sameExportServerAuthorizationIdentityV1(
        current.authorizationIdentity,
        authorizationIdentity,
      ) ||
      !sameExportBindingV1(current.receipt.binding, request.binding)
    ) {
      const rejected = failure({
        status: 409,
        code: 'binding_mismatch',
        message: 'Ed25519 Yao export execution changed the admitted binding',
      });
      if (exportStateHasReceipt(current)) {
        this.state.exports.set(found.key, {
          kind: 'execution_failed',
          request: current.request,
          authorizationFingerprint: current.authorizationFingerprint,
          authorizationIdentity: current.authorizationIdentity,
          ownershipGeneration: current.ownershipGeneration,
          factorRelease: current.factorRelease,
          receipt: current.receipt,
          executeFingerprint: canonicalFingerprint(request),
          failure: rejected,
        });
      }
      return { kind: 'failed', failure: rejected };
    }
    const executeFingerprint = canonicalFingerprint(request);
    switch (current.kind) {
      case 'admitted':
        this.state.exports.set(found.key, {
          kind: 'executing',
          request: current.request,
          authorizationFingerprint: current.authorizationFingerprint,
          authorizationIdentity: current.authorizationIdentity,
          ownershipGeneration: current.ownershipGeneration,
          factorRelease: current.factorRelease,
          receipt: current.receipt,
          executeFingerprint,
        });
        return {
          kind: 'claimed',
          claim: {
            kind: 'router_ab_ed25519_yao_export_execute_claim_v1',
            lifecycleId: request.binding.ceremony.lifecycle.lifecycle_id,
            exportKey: found.key,
            sessionId: session,
            executeFingerprint,
            admissionRequest: current.request,
            ownershipGeneration: current.ownershipGeneration,
          },
        };
      case 'executing':
        return {
          kind: 'failed',
          failure: failure({
            status: 409,
            code: 'execution_in_progress',
            message: 'Export execution outcome is uncertain and cannot be retried',
          }),
        };
      case 'execution_failed':
        return {
          kind: 'failed',
          failure:
            current.executeFingerprint === executeFingerprint
              ? current.failure
              : failure({
                  status: 409,
                  code: 'export_consumed',
                  message: 'Ed25519 Yao export session was consumed by another execution',
                }),
        };
      case 'completed':
        return current.executeFingerprint === executeFingerprint
          ? { kind: 'completed', value: current.result }
          : {
              kind: 'failed',
              failure: failure({
                status: 409,
                code: 'export_consumed',
                message: 'Ed25519 Yao export session was consumed by another execution',
              }),
            };
      default:
        return assertNeverExportState(current);
    }
  }

  commitExecuteExport(
    input: RouterAbEd25519YaoExportExecuteCommitInputV1,
  ): RouterAbEd25519YaoExportServiceResult<RouterAbEd25519YaoExportResultV1> {
    const current = this.state.exports.get(input.claim.exportKey);
    if (
      current?.kind !== 'executing' ||
      input.claim.lifecycleId !== input.request.binding.ceremony.lifecycle.lifecycle_id ||
      input.claim.sessionId !== bytesToHex(input.request.binding.ceremony.session_id) ||
      input.claim.executeFingerprint !== canonicalFingerprint(input.request) ||
      current.executeFingerprint !== input.claim.executeFingerprint ||
      !sameExportBindingV1(current.receipt.binding, input.request.binding)
    ) {
      return failure({
        status: 409,
        code: 'execution_in_progress',
        message: 'Export execution claim is no longer current',
      });
    }
    const backendResult = input.outcome.result;
    if (!backendResult.ok) {
      const rejected = exportBackendFailure(backendResult, 'execution_failed');
      this.storeExecutionFailure(input.claim.exportKey, current, rejected);
      return rejected;
    }
    const parsed = parseRouterAbEd25519YaoExportResultV1(backendResult.body);
    if (!parsed.ok || !sameExportBindingV1(parsed.value.binding, input.request.binding)) {
      const rejected = failure({
        status: 502,
        code: 'invalid_backend_response',
        message: parsed.ok ? 'Export result changed the admitted binding' : parsed.message,
      });
      this.storeExecutionFailure(input.claim.exportKey, current, rejected);
      return rejected;
    }
    this.state.exports.set(input.claim.exportKey, {
      kind: 'completed',
      request: current.request,
      authorizationFingerprint: current.authorizationFingerprint,
      authorizationIdentity: current.authorizationIdentity,
      ownershipGeneration: current.ownershipGeneration,
      factorRelease: current.factorRelease,
      receipt: current.receipt,
      executeFingerprint: current.executeFingerprint,
      result: parsed.value,
    });
    return { ok: true, status: 200, value: parsed.value };
  }

  private failUncertainAdmission(
    claim: RouterAbEd25519YaoExportAdmissionClaimV1,
    error: unknown,
  ): RouterAbEd25519YaoExportFailure {
    const current = this.state.exports.get(claim.exportKey);
    const rejected = failure({
      status: 503,
      code: 'admission_failed',
      message: error instanceof Error ? error.message : String(error),
    });
    if (current?.kind === 'admitting') this.storeAdmissionFailure(current, rejected);
    return rejected;
  }

  private failUncertainExecution(
    claim: RouterAbEd25519YaoExportExecuteClaimV1,
    error: unknown,
  ): RouterAbEd25519YaoExportFailure {
    const current = this.state.exports.get(claim.exportKey);
    const rejected = failure({
      status: 503,
      code: 'execution_failed',
      message: error instanceof Error ? error.message : String(error),
    });
    if (current?.kind === 'executing') {
      this.storeExecutionFailure(claim.exportKey, current, rejected);
    }
    return rejected;
  }

  private storeAdmissionFailure(
    current: ExportAuthorizationContext,
    rejected: RouterAbEd25519YaoExportFailure,
  ): void {
    this.state.exports.set(exportKey(current.request), {
      kind: 'admission_failed',
      request: current.request,
      authorizationFingerprint: current.authorizationFingerprint,
      authorizationIdentity: current.authorizationIdentity,
      ownershipGeneration: current.ownershipGeneration,
      factorRelease: current.factorRelease,
      failure: rejected,
    });
  }

  private storeExecutionFailure(
    key: string,
    current: ExportExecutingState,
    rejected: RouterAbEd25519YaoExportFailure,
  ): void {
    this.state.exports.set(key, {
      kind: 'execution_failed',
      request: current.request,
      authorizationFingerprint: current.authorizationFingerprint,
      authorizationIdentity: current.authorizationIdentity,
      ownershipGeneration: current.ownershipGeneration,
      factorRelease: current.factorRelease,
      receipt: current.receipt,
      executeFingerprint: current.executeFingerprint,
      failure: rejected,
    });
  }

  private findExportBySession(
    sessionId: string,
  ): { readonly key: string; readonly state: ExportLifecycleState } | null {
    for (const [key, state] of this.state.exports) {
      if (
        exportStateHasReceipt(state) &&
        bytesToHex(state.receipt.binding.ceremony.session_id) === sessionId
      ) {
        return { key, state };
      }
    }
    return null;
  }
}

function authorizationFailure(
  input: Omit<RouterAbEd25519YaoExportAuthorizationFailure, 'ok'>,
): RouterAbEd25519YaoExportAuthorizationFailure {
  return { ok: false, ...input };
}

function requireDigest(value: DigestB64u | null): DigestB64u {
  if (!value) throw new Error('Ed25519 Yao export assertion digest is required');
  return value;
}

function requireString(value: string | null): string {
  if (!value) throw new Error('Ed25519 Yao export passkey credential id is required');
  return value;
}

type ExportAdmissionAuthorizationInput = RouterAbEd25519YaoExportAdmissionAuthorizationInputV1;

type ExportExecutionAuthorizationInput = RouterAbEd25519YaoExportExecutionAuthorizationInputV1;

function assertNeverExportAdmissionAuthorization(value: never): never {
  throw new Error(`Unsupported Ed25519 Yao export admission authorization: ${String(value)}`);
}

function exportPasskeyCredentialId(
  authorization: RouterAbEd25519YaoExportAdmissionAuthorization,
): string | null {
  switch (authorization.kind) {
    case 'passkey': {
      const parsed = webAuthnCredentialIdB64uFromCredential(authorization.webauthnAuthentication);
      return parsed.ok ? parsed.credentialIdB64u : null;
    }
    case 'email_otp_factor':
    case 'voiceid_device':
      return null;
    default:
      return assertNeverExportAdmissionAuthorization(authorization);
  }
}

function exportAuthorizationDigestAuthority(
  authorization: RouterAbEd25519YaoExportAdmissionAuthorization,
  passkeyCredentialId: string | null,
) {
  switch (authorization.kind) {
    case 'passkey':
      return {
        kind: 'passkey' as const,
        credentialIdB64u: requireString(passkeyCredentialId),
      };
    case 'email_otp_factor':
      return {
        kind: 'email_otp' as const,
        providerSubjectId: authorization.providerSubjectId,
      };
    case 'voiceid_device':
      return {
        kind: 'voiceid' as const,
        deviceKeyId: authorization.assertion.statement.deviceKeyId,
      };
    default:
      return assertNeverExportAdmissionAuthorization(authorization);
  }
}

function authorizeExportExecution(
  input: ExportExecutionAuthorizationInput,
  authorizationIdentity: ServerDerivedExportAuthorizationIdentity,
): RouterAbEd25519YaoExportAuthorizationResult {
  const lifecycle = input.body.binding.ceremony.lifecycle;
  if (lifecycle.session_id !== authorizationIdentity.thresholdSessionId) {
    return authorizationFailure({
      status: 403,
      code: 'export_scope_mismatch',
      message: 'Ed25519 Yao export execution changed the admitted threshold session',
    });
  }
  return { ok: true };
}

async function authorizePasskeyExportAdmission(args: {
  readonly authority: Extract<
    WalletAuthAuthority,
    { readonly factor: { readonly kind: 'passkey' } }
  >;
  readonly input: ExportAdmissionAuthorizationInput;
  readonly confirmationDigest: readonly number[];
  readonly webAuthn: Pick<RouterApiWebAuthnService, 'verifyWebAuthnAuthenticationLite'>;
}): Promise<RouterAbEd25519YaoExportAuthorizationResult> {
  if (args.input.authorization.kind !== 'passkey') {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_method_mismatch',
      message: 'Ed25519 Yao export authorization method does not match the active factor',
    });
  }
  const credentialId = webAuthnCredentialIdB64uFromCredential(
    args.input.authorization.webauthnAuthentication,
  );
  if (
    !credentialId.ok ||
    credentialId.credentialIdB64u !== args.authority.factor.credentialIdB64u
  ) {
    return authorizationFailure({
      status: 403,
      code: 'export_webauthn_credential_mismatch',
      message: 'Fresh export assertion used a different passkey credential',
    });
  }
  const verified = await args.webAuthn.verifyWebAuthnAuthenticationLite({
    userId: String(args.authority.walletId),
    rpId: args.authority.verifier.rpId,
    expectedChallenge: await walletWebAuthnChallengeB64u(
      base64UrlEncode(Uint8Array.from(args.confirmationDigest)),
    ),
    webauthn_authentication: args.input.authorization.webauthnAuthentication,
    expected_origin: args.input.expectedOrigin,
  });
  if (!verified.success || !verified.verified) {
    return authorizationFailure({
      status: 403,
      code: verified.code || 'export_webauthn_not_verified',
      message: verified.message || 'Fresh export WebAuthn assertion was not verified',
    });
  }
  return { ok: true };
}

async function authorizeEmailOtpExportAdmission(args: {
  readonly authority: Extract<
    WalletAuthAuthority,
    { readonly factor: { readonly kind: 'email_otp' } }
  >;
  readonly input: ExportAdmissionAuthorizationInput;
  readonly tenantId: string;
  readonly emailOtp: Pick<
    RouterApiEmailOtpRouteService,
    'verifyEmailOtpChallenge' | 'verifyEmailStatement'
  >;
}): Promise<RouterAbEd25519YaoExportAuthorizationResult> {
  if (
    args.input.authorization.kind !== 'email_otp_factor' ||
    args.input.authorization.providerSubjectId !== args.authority.factor.providerUserId
  ) {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_method_mismatch',
      message: 'Fresh Email OTP authority does not match the active factor',
    });
  }
  const requestOrigin = args.input.expectedOrigin;
  const ownerProofBindingDigest = await hashEmailOtpOperationBinding({
    walletId: args.authority.walletId,
    providerUserId: args.authority.factor.providerUserId,
    orgId: args.tenantId,
    operation: WALLET_EMAIL_OTP_EXPORT_OPERATION,
    requestOrigin,
    audience: requestOrigin,
    authorityRef: await walletAuthAuthorityRef({ authority: args.authority }),
  });
  const { authorization } = args.input;
  const verified = await verifyStepUpEmailCode(args.emailOtp, {
    code:
      authorization.statement !== undefined
        ? { challengeId: authorization.challengeId, statement: authorization.statement }
        : { challengeId: authorization.challengeId, otpCode: authorization.otpCode },
    walletId: args.authority.walletId,
    walletAuthMethodId: args.authority.bindingId,
    providerUserId: args.authority.factor.providerUserId,
    orgId: args.tenantId,
    ownerProofBindingDigest,
    operation: WALLET_EMAIL_OTP_EXPORT_OPERATION,
  });
  if (!verified.ok) {
    return authorizationFailure({ status: 403, code: verified.code, message: verified.message });
  }
  return {
    ok: true,
    factorRelease: {
      kind: 'email_otp_login_grant',
      challengeId: verified.challengeId,
      loginGrant: verified.loginGrant,
      expiresAtMs: verified.grantExpiresAtMs,
    },
  };
}

async function authorizeExportAdmission(args: {
  readonly input: ExportAdmissionAuthorizationInput;
  readonly webAuthn: Pick<RouterApiWebAuthnService, 'verifyWebAuthnAuthenticationLite'>;
  readonly emailOtp: Pick<
    RouterApiEmailOtpRouteService,
    'verifyEmailOtpChallenge' | 'verifyEmailStatement'
  >;
  readonly voiceId: Pick<RouterApiWalletUnlockService, 'verifyVoiceIdOperation'>;
  readonly walletAuthMethods: Pick<
    RouterApiWalletAuthMethodService,
    | 'resolveActivePasskeyAuthorityForVerifiedCredential'
    | 'resolveActiveEmailOtpAuthorityForVerifiedMethod'
  >;
  readonly authorizedOperations: RouterApiAuthorizedOperationService;
}): Promise<VerifiedExportAdmission> {
  const walletId = parseWalletId(args.input.body.application_binding.wallet_id);
  if (!walletId.ok || args.input.body.scope.account_id !== String(walletId.value)) {
    return authorizationFailure({
      status: 403,
      code: 'export_scope_mismatch',
      message: 'Ed25519 Yao export wallet scope is invalid',
    });
  }
  const nowMs = Date.now();
  const authorization = args.input.body.authorization;
  if (
    authorization.expires_at_ms <= nowMs ||
    authorization.issued_at_ms > nowMs + EXPORT_AUTH_CLOCK_SKEW_MS ||
    authorization.expires_at_ms - authorization.issued_at_ms > EXPORT_AUTH_MAX_TTL_MS
  ) {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_expired',
      message: 'Ed25519 Yao export authorization is expired or has an invalid lifetime',
    });
  }
  const identity = exportIdentity(args.input.body);
  const passkeyCredentialId = exportPasskeyCredentialId(args.input.authorization);
  if (args.input.authorization.kind === 'passkey' && !passkeyCredentialId) {
    return authorizationFailure({
      status: 403,
      code: 'invalid_body',
      message: 'Passkey credential id is required for Ed25519 Yao export authorization',
    });
  }
  const expectedConfirmation = await deriveRouterAbEd25519YaoExportConfirmationDigestV1({
    identity,
    nonce: authorization.nonce,
    issuedAtMs: authorization.issued_at_ms,
    expiresAtMs: authorization.expires_at_ms,
  });
  const expectedAuthorization = await deriveRouterAbEd25519YaoExportAuthorizationDigestV1({
    identity,
    confirmationDigest: authorization.confirmation_digest,
    nonce: authorization.nonce,
    issuedAtMs: authorization.issued_at_ms,
    expiresAtMs: authorization.expires_at_ms,
    authority: exportAuthorizationDigestAuthority(args.input.authorization, passkeyCredentialId),
  });
  if (
    !equalBytes(expectedConfirmation, authorization.confirmation_digest) ||
    !equalBytes(expectedAuthorization, authorization.authorization_digest)
  ) {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_invalid',
      message: 'Ed25519 Yao export authorization digest is invalid',
    });
  }
  if (args.input.authorization.kind === 'passkey') {
    const rpId = parseWebAuthnRpId(new URL(args.input.expectedOrigin).hostname);
    if (!rpId.ok)
      return authorizationFailure({
        status: 403,
        code: 'invalid_origin',
        message: rpId.error.message,
      });
    const credentialId = parseWebAuthnCredentialIdB64u(passkeyCredentialId);
    if (!credentialId.ok) {
      return authorizationFailure({
        status: 403,
        code: 'invalid_body',
        message: credentialId.error.message,
      });
    }
    const active = await args.walletAuthMethods.resolveActivePasskeyAuthorityForVerifiedCredential({
      walletId: walletId.value,
      rpId: rpId.value,
      credentialIdB64u: credentialId.value,
    });
    if (!active.ok) {
      return authorizationFailure({ status: 403, code: active.code, message: active.message });
    }
    const authority = active.authority;
    const checked = await authorizePasskeyExportAdmission({
      authority,
      input: args.input,
      confirmationDigest: authorization.confirmation_digest,
      webAuthn: args.webAuthn,
    });
    if (!checked.ok) return checked;
    const recorded = await recordFreshExportProof({
      walletId: walletId.value,
      input: args.input,
      authority,
      authorizedOperations: args.authorizedOperations,
      assertionDigest: base64UrlEncode(
        await sha256BytesUtf8(
          alphabetizeStringify(args.input.authorization.webauthnAuthentication),
        ),
      ),
      verifiedAtMs: nowMs,
      expiresAtMs: authorization.expires_at_ms,
    });
    return recorded;
  }
  if (args.input.authorization.kind === 'voiceid_device') {
    return await authorizeVoiceIdExportAdmission({
      walletId: walletId.value,
      input: args.input,
      authorization: args.input.authorization,
      voiceId: args.voiceId,
      authorizedOperations: args.authorizedOperations,
      nowMs,
    });
  }
  /* The exact method the request names, not the wallet's only one: linking
     gives a wallet several active Email methods sharing its verified email. */
  const authority = await args.walletAuthMethods.resolveActiveEmailOtpAuthorityForVerifiedMethod({
    walletId: String(walletId.value),
    walletAuthMethodId: args.input.authorization.walletAuthMethodId,
    providerUserId: args.input.authorization.providerSubjectId,
  });
  if (!authority.ok)
    return authorizationFailure({ status: 403, code: authority.code, message: authority.message });
  const checked = await authorizeEmailOtpExportAdmission({
    authority: authority.authority,
    input: args.input,
    tenantId: String(args.authorizedOperations.tenantId),
    emailOtp: args.emailOtp,
  });
  if (!checked.ok) return checked;
  const recorded = await recordFreshExportProof({
    walletId: walletId.value,
    input: args.input,
    authority: authority.authority,
    authorizedOperations: args.authorizedOperations,
    challengeId: args.input.authorization.challengeId,
    verifiedAtMs: nowMs,
    expiresAtMs: authorization.expires_at_ms,
  });
  if (!recorded.ok) return recorded;
  return {
    ok: true,
    admission: recorded.admission,
    walletId: recorded.walletId,
    factorRelease: checked.factorRelease,
  };
}

type VoiceIdExportAdmissionAuthorization = Extract<
  RouterAbEd25519YaoExportAdmissionAuthorization,
  { readonly kind: 'voiceid_device' }
>;

type VerifiedVoiceIdExportProof =
  | {
      readonly ok: true;
      readonly verified: Extract<
        Awaited<ReturnType<RouterApiWalletUnlockService['verifyVoiceIdOperation']>>,
        { readonly kind: 'verified' }
      >;
    }
  | RouterAbEd25519YaoExportAuthorizationFailure;

/* The statement signs the confirmation digest that a passkey would sign, and
   the export nonce claim makes it single use. Verifying it records nothing. */
async function verifyVoiceIdExportProof(args: {
  readonly walletId: WalletId;
  readonly input: ExportAdmissionAuthorizationInput;
  readonly authorization: VoiceIdExportAdmissionAuthorization;
  readonly voiceId: Pick<RouterApiWalletUnlockService, 'verifyVoiceIdOperation'>;
  readonly nowMs: number;
}): Promise<VerifiedVoiceIdExportProof> {
  const walletAuthMethodId = parseWalletAuthMethodId(args.authorization.walletAuthMethodId);
  let requestOrigin: SessionOrigin;
  let operationChallenge: DigestB64u;
  try {
    requestOrigin = parseSessionOrigin(args.input.expectedOrigin);
    operationChallenge = parseDigestB64u(
      base64UrlEncode(Uint8Array.from(args.input.body.authorization.confirmation_digest)),
    );
  } catch {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_invalid',
      message: 'Ed25519 Yao export VoiceID scope is invalid',
    });
  }
  if (!walletAuthMethodId.ok) {
    return authorizationFailure({
      status: 403,
      code: 'invalid_body',
      message: walletAuthMethodId.error.message,
    });
  }
  let verified: Awaited<ReturnType<RouterApiWalletUnlockService['verifyVoiceIdOperation']>>;
  try {
    verified = await args.voiceId.verifyVoiceIdOperation({
      walletId: args.walletId,
      walletAuthMethodId: walletAuthMethodId.value,
      assertion: args.authorization.assertion,
      operationKind: 'near.export_key',
      operationChallenge,
      requestOrigin,
      nowMs: args.nowMs,
    });
  } catch {
    return authorizationFailure({
      status: 503,
      code: 'export_voiceid_unavailable',
      message: 'VoiceID export verification is unavailable',
    });
  }
  if (verified.kind === 'rejected') {
    return authorizationFailure({
      status: 403,
      code: verified.code === 'method_unavailable' ? 'export_voiceid_method_unavailable' : 'export_voiceid_not_verified',
      message: 'Fresh VoiceID export proof was not verified',
    });
  }
  return { ok: true, verified };
}

async function authorizeVoiceIdExportAdmission(args: {
  readonly walletId: WalletId;
  readonly input: ExportAdmissionAuthorizationInput;
  readonly authorization: VoiceIdExportAdmissionAuthorization;
  readonly voiceId: Pick<RouterApiWalletUnlockService, 'verifyVoiceIdOperation'>;
  readonly authorizedOperations: RouterApiAuthorizedOperationService;
  readonly nowMs: number;
}): Promise<VerifiedExportAdmission> {
  const checked = await verifyVoiceIdExportProof(args);
  if (!checked.ok) return checked;
  const verified = checked.verified;
  const recorded = await recordFreshExportProof({
    walletId: args.walletId,
    input: args.input,
    authority: verified.authority,
    authorizedOperations: args.authorizedOperations,
    voiceIdProof: verified.proof,
    verifiedAtMs: args.nowMs,
    expiresAtMs: Math.min(
      args.input.body.authorization.expires_at_ms,
      verified.proof.statement.expiresAtMs,
    ),
  });
  if (!recorded.ok) return recorded;
  return {
    ok: true,
    admission: recorded.admission,
    walletId: recorded.walletId,
    custodyRelease: { kind: 'voiceid_custody_envelope', envelope: verified.custodyEnvelope },
  };
}

async function recordFreshExportProof(args: {
  readonly walletId: WalletId;
  readonly input: ExportAdmissionAuthorizationInput;
  readonly authority: WalletAuthAuthority;
  readonly authorizedOperations: RouterApiAuthorizedOperationService;
  readonly verifiedAtMs: number;
  readonly expiresAtMs: number;
  readonly assertionDigest?: string;
  readonly challengeId?: string;
  readonly voiceIdProof?: VerifiedVoiceIdOperationProof;
}): Promise<VerifiedExportAdmission> {
  const authorizationIdentitySuffix = base64UrlEncode(
    Uint8Array.from(args.input.body.authorization.authorization_digest),
  );
  const principalId = parsePrincipalId(`ed25519-export:${args.walletId}`);
  const capabilityId = parseCapabilityId(
    String(args.input.body.scope.material_activation.capability),
  );
  const operationId = parseCapabilityOperationId(
    `ed25519-export:${args.input.body.scope.lifecycle_id}:${authorizationIdentitySuffix}`,
  );
  const evidenceId = parseAuthorizationEvidenceId(
    `ed25519-export:evidence:${args.input.body.scope.lifecycle_id}:${authorizationIdentitySuffix}`,
  );
  const evidenceSetId = parseAuthorizationEvidenceSetId(
    `ed25519-export:evidence-set:${args.input.body.scope.lifecycle_id}:${authorizationIdentitySuffix}`,
  );
  const authorizedOperationId = parseAuthorizedOperationId(
    `ed25519-export:authorized:${args.input.body.scope.lifecycle_id}:${authorizationIdentitySuffix}`,
  );
  const auditEventId = parseAuthorizationAuditEventId(
    `ed25519-export:audit:${args.input.body.scope.lifecycle_id}:${authorizationIdentitySuffix}`,
  );
  const proofId = parseVerifiedOwnerProofId(
    `ed25519-export:proof:${args.input.body.scope.lifecycle_id}:${authorizationIdentitySuffix}`,
  );
  let requestOrigin: SessionOrigin;
  let digest: DigestB64u;
  try {
    requestOrigin = parseSessionOrigin(args.input.expectedOrigin);
    digest = parseDigestB64u(
      base64UrlEncode(Uint8Array.from(args.input.body.authorization.authorization_digest)),
    );
  } catch (error: unknown) {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_invalid',
      message:
        error instanceof Error ? error.message : 'Ed25519 Yao export proof digest is invalid',
    });
  }
  let factorId: ReturnType<typeof parseAuthFactorId>;
  let challengeId: ReturnType<typeof parseEmailOtpChallengeId> | null = null;
  let assertionDigest: DigestB64u | null = null;
  switch (args.authority.factor.kind) {
    case 'voiceid':
      factorId = parseAuthFactorId(`voiceid:${args.authority.factor.deviceKeyId}`);
      break;
    case 'passkey':
      factorId = parseAuthFactorId(`passkey:${args.authority.factor.credentialIdB64u}`);
      try {
        assertionDigest = parseDigestB64u(args.assertionDigest || '');
      } catch {
        assertionDigest = null;
      }
      break;
    case 'email_otp': {
      factorId = parseAuthFactorId(`email_otp:${args.authority.factor.providerUserId}`);
      let rawChallengeId = args.challengeId || '';
      if (!rawChallengeId) {
        switch (args.input.authorization.kind) {
          case 'email_otp_factor':
            rawChallengeId = args.input.authorization.challengeId;
            break;
          case 'passkey':
          case 'voiceid_device':
            break;
          default:
            assertNeverExportAdmissionAuthorization(args.input.authorization);
        }
      }
      challengeId = parseEmailOtpChallengeId(rawChallengeId);
      break;
    }
  }
  if (
    !principalId.ok ||
    !capabilityId.ok ||
    !operationId.ok ||
    !evidenceId.ok ||
    !evidenceSetId.ok ||
    !authorizedOperationId.ok ||
    !auditEventId.ok ||
    !factorId.ok ||
    (challengeId !== null && !challengeId.ok) ||
    (args.authority.factor.kind === 'passkey' && assertionDigest === null) ||
    (args.authority.factor.kind === 'voiceid' && !args.voiceIdProof)
  ) {
    return authorizationFailure({
      status: 403,
      code: 'export_authorization_invalid',
      message: 'Ed25519 Yao export owner proof identifiers are invalid',
    });
  }
  const operation = buildCapabilityOperationEnvelope({
    tenantId: args.authorizedOperations.tenantId,
    principalId: principalId.value,
    capabilityId: capabilityId.value,
    operationId: operationId.value,
    operation: {
      capabilityKind: 'near_ed25519_mpc_signing',
      operationKind: 'near.export_key',
    },
    digests: { laneDigest: digest, intentDigest: digest, displayDigest: digest },
  });
  const authorityRef: WalletAuthAuthorityRef = await walletAuthAuthorityRef({
    authority: args.authority,
  });
  let factor;
  switch (args.authority.factor.kind) {
    case 'passkey':
      factor = buildVerifiedWalletOperationPasskeyFactorResult({
        tenantId: args.authorizedOperations.tenantId,
        principalId: principalId.value,
        walletId: args.walletId,
        requestOrigin,
        audience: requestOrigin,
        factorId: factorId.value,
        authorityRef,
        operation,
        credentialIdB64u: args.authority.factor.credentialIdB64u,
        assertionDigest: requireDigest(assertionDigest),
        verifiedAtMs: args.verifiedAtMs,
        expiresAtMs: args.expiresAtMs,
      });
      break;
    case 'email_otp':
      if (!challengeId?.ok) {
        throw new Error('Email OTP export challenge id is required');
      }
      factor = buildVerifiedWalletOperationEmailOtpFactorResult({
        tenantId: args.authorizedOperations.tenantId,
        principalId: principalId.value,
        walletId: args.walletId,
        requestOrigin,
        audience: requestOrigin,
        factorId: factorId.value,
        authorityRef,
        operation,
        challengeId: challengeId.value,
        verificationReceiptDigest: digest,
        verifiedAtMs: args.verifiedAtMs,
        expiresAtMs: args.expiresAtMs,
      });
      break;
    case 'voiceid':
      factor = buildVerifiedWalletOperationVoiceIdFactorResult({
        tenantId: args.authorizedOperations.tenantId,
        principalId: principalId.value,
        walletId: args.walletId,
        requestOrigin,
        audience: requestOrigin,
        factorId: factorId.value,
        authorityRef,
        operation,
        proof: requireVoiceIdProof(args.voiceIdProof),
        verifiedAtMs: args.verifiedAtMs,
        expiresAtMs: args.expiresAtMs,
      });
      break;
  }
  const recordedEvidence =
    await args.authorizedOperations.recordVerifiedWalletOperationFactorEvidenceSet({
      operation,
      evidenceId: evidenceId.value,
      evidenceSetId: evidenceSetId.value,
      factor,
    });
  if (recordedEvidence.kind === 'evidence_conflict') {
    return authorizationFailure({
      status: 409,
      code: 'export_evidence_conflict',
      message: 'This export already holds other owner evidence; start a new export',
    });
  }
  const evidence = recordedEvidence.evidenceSet;
  await args.authorizedOperations.buildVerifiedOwnerProof({
    purpose: 'operation',
    proofId,
    factor,
  });
  return {
    ok: true,
    walletId: args.walletId,
    admission: new ExportOperationAdmission(args.authorizedOperations, {
      tenantId: args.authorizedOperations.tenantId,
      authorizedOperationId: authorizedOperationId.value,
      auditEventId: auditEventId.value,
      operation,
      authorization: { kind: 'verified_step_up', evidenceSetDigest: evidence.evidenceSetDigest },
      quota: { kind: 'quota_neutral' },
      claimedAtMs: args.verifiedAtMs,
    }),
  };
}

function requireVoiceIdProof(
  proof: VerifiedVoiceIdOperationProof | undefined,
): VerifiedVoiceIdOperationProof {
  if (!proof) throw new Error('VoiceID export proof is required');
  return proof;
}

type VerifiedExportAdmission =
  | {
      readonly ok: true;
      readonly walletId: WalletId;
      readonly admission: RouterAbEd25519YaoExportOperationAdmissionV1;
      readonly factorRelease?: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1;
      readonly custodyRelease?: RouterAbEd25519YaoExportVoiceIdCustodyReleaseV1;
    }
  | RouterAbEd25519YaoExportAuthorizationFailure;

class ExportOperationAdmission implements RouterAbEd25519YaoExportOperationAdmissionV1 {
  constructor(
    private readonly authorizedOperations: Pick<
      RouterApiAuthorizedOperationService,
      | 'admitAuthorizedOperation'
      | 'prepareAuthorizedOperationAdmission'
      | 'classifyAuthorizedOperationAdmissionFailure'
    >,
    private readonly operation: AuthorizedOperationInput,
  ) {}

  async prepare(): Promise<RouterAbEd25519YaoExportPreparedOperationAdmissionV1> {
    const prepared = await this.authorizedOperations.prepareAuthorizedOperationAdmission({
      operation: this.operation,
    });
    switch (prepared.kind) {
      case 'prepared':
        return { kind: 'prepared', write: { statements: prepared.statements } };
      case 'replayed':
      case 'operation_in_progress':
        return { kind: 'already_admitted' };
      case 'authorization_grant_rejected':
      case 'verified_step_up_rejected':
      case 'billing_credit_exhausted':
      case 'wallet_session_quota_exhausted':
      case 'material_mismatch':
        return { kind: 'rejected', failure: exportOwnerProofRejected(prepared.kind) };
    }
  }

  classifyFailure(error: unknown): RouterAbEd25519YaoExportAuthorizationFailure | null {
    const rejected = this.authorizedOperations.classifyAuthorizedOperationAdmissionFailure(error);
    return rejected ? exportOwnerProofRejected(rejected.kind) : null;
  }

  async admit(): Promise<RouterAbEd25519YaoExportAuthorizationResult> {
    const admitted = await this.authorizedOperations.admitAuthorizedOperation({
      operation: this.operation,
    });
    switch (admitted.kind) {
      case 'claimed':
      case 'replayed':
      case 'operation_in_progress':
        return { ok: true };
      case 'authorization_grant_rejected':
      case 'verified_step_up_rejected':
      case 'billing_credit_exhausted':
      case 'wallet_session_quota_exhausted':
      case 'material_mismatch':
        return exportOwnerProofRejected(admitted.kind);
    }
  }
}

function exportOwnerProofRejected(code: string): RouterAbEd25519YaoExportAuthorizationFailure {
  return authorizationFailure({
    status: 403,
    code,
    message: 'Ed25519 Yao export owner proof was rejected',
  });
}

export class RouterAbEd25519YaoExportOwnerProofAuthorizationAdapter implements RouterAbEd25519YaoExportAuthorizationAdapter {
  constructor(
    private readonly webAuthn: Pick<RouterApiWebAuthnService, 'verifyWebAuthnAuthenticationLite'>,
    private readonly emailOtp: Pick<
      RouterApiEmailOtpRouteService,
      'verifyEmailOtpChallenge' | 'verifyEmailStatement'
    >,
    private readonly voiceId: Pick<RouterApiWalletUnlockService, 'verifyVoiceIdOperation'>,
    private readonly walletAuthMethods: Pick<
      RouterApiWalletAuthMethodService,
      | 'resolveActivePasskeyAuthorityForVerifiedCredential'
      | 'resolveActiveEmailOtpAuthorityForVerifiedMethod'
    >,
    private readonly authorizedOperations: RouterApiAuthorizedOperationService,
    private readonly resolveEd25519MaterialActivation: RouterApiWalletRegistrationService['resolveEd25519MaterialActivation'],
    private readonly admitEstablishedHome: WalletExecutionAuthority['admitEstablishedHome'],
  ) {}

  async authorizeAdmission(
    input: RouterAbEd25519YaoExportAdmissionAuthorizationInputV1,
  ): Promise<RouterAbEd25519YaoExportAdmissionAuthorizationResultV1> {
    const activeIdentity = await resolveActiveExportAuthorizationIdentity({
      body: input.body,
      resolveEd25519MaterialActivation: this.resolveEd25519MaterialActivation,
    });
    if (!activeIdentity.ok) return activeIdentity;
    const checked = await authorizeExportAdmission({
      input,
      webAuthn: this.webAuthn,
      emailOtp: this.emailOtp,
      voiceId: this.voiceId,
      walletAuthMethods: this.walletAuthMethods,
      authorizedOperations: this.authorizedOperations,
    });
    if (!checked.ok) return checked;
    let home: Awaited<ReturnType<WalletExecutionAuthority['admitEstablishedHome']>>;
    try {
      home = await this.admitEstablishedHome({ walletId: checked.walletId });
    } catch {
      return authorizationFailure({
        status: 503,
        code: 'wallet_home_unavailable',
        message: 'Export wallet home is unavailable',
      });
    }
    if (!home.ok)
      return authorizationFailure({ status: 409, code: home.code, message: home.message });
    return {
      ok: true,
      authorizationIdentity: activeIdentity.authorizationIdentity,
      ownershipGeneration: home.ownershipGeneration,
      admission: checked.admission,
      ...(checked.factorRelease ? { factorRelease: checked.factorRelease } : {}),
      ...(checked.custodyRelease ? { custodyRelease: checked.custodyRelease } : {}),
    };
  }

  authorizeExecution(
    input: RouterAbEd25519YaoExportExecutionAuthorizationInputV1,
  ): RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult {
    const thresholdSessionId = parseThresholdEd25519SessionId(
      input.body.binding.ceremony.lifecycle.session_id,
    );
    if (!thresholdSessionId.ok)
      return authorizationFailure({
        status: 403,
        code: 'invalid_body',
        message: thresholdSessionId.error.message,
      });
    const authorizationIdentity = { thresholdSessionId: thresholdSessionId.value };
    const checked = authorizeExportExecution(input, authorizationIdentity);
    return checked.ok ? { ok: true, authorizationIdentity } : checked;
  }

  async releaseVoiceIdCustodyForAuthorizedExport(
    input: RouterAbEd25519YaoExportAdmissionAuthorizationInputV1,
  ): Promise<RouterAbEd25519YaoExportVoiceIdCustodyReleaseResultV1> {
    const walletId = parseWalletId(input.body.application_binding.wallet_id);
    if (input.authorization.kind !== 'voiceid_device' || !walletId.ok) {
      return authorizationFailure({
        status: 403,
        code: 'export_authorization_method_mismatch',
        message: 'Only a VoiceID export releases a VoiceID custody envelope',
      });
    }
    const checked = await verifyVoiceIdExportProof({
      walletId: walletId.value,
      input,
      authorization: input.authorization,
      voiceId: this.voiceId,
      nowMs: Date.now(),
    });
    if (!checked.ok) return checked;
    return {
      ok: true,
      custodyRelease: {
        kind: 'voiceid_custody_envelope',
        envelope: checked.verified.custodyEnvelope,
      },
    };
  }

  async resolveAuthorizationIdentity(
    body: RouterAbEd25519YaoExportAdmissionRequestV1,
  ): Promise<RouterAbEd25519YaoExportAuthorizationIdentityResolutionResult> {
    return await resolveActiveExportAuthorizationIdentity({
      body,
      resolveEd25519MaterialActivation: this.resolveEd25519MaterialActivation,
    });
  }
}

const ROUTES = Object.freeze([
  defineRoute({
    id: 'router_ab_ed25519_yao_export_admit',
    surface: 'relay',
    method: 'POST',
    path: ROUTER_AB_ED25519_YAO_EXPORT_ADMISSION_PATH_V1,
    auth: {
      plane: 'public',
      proof: 'challenge_exchange',
      rationale:
        'Exact-seed export requires a fresh passkey assertion, Email OTP factor possession or VoiceID device proof.',
    },
    metering: { kind: 'none' },
    requiredServices: [],
    summary: 'Admit one exact Ed25519 Yao seed export',
  }),
  defineRoute({
    id: 'router_ab_ed25519_yao_export_execute',
    surface: 'relay',
    method: 'POST',
    path: ROUTER_AB_ED25519_YAO_EXPORT_EXECUTE_PATH_V1,
    auth: {
      plane: 'public',
      proof: 'threshold_protocol_state',
      rationale: 'Execution consumes one admitted export ceremony with fresh owner proof.',
    },
    metering: { kind: 'none' },
    requiredServices: [],
    summary: 'Execute one admitted Ed25519 Yao seed export',
  }),
]);

type ExportAdmissionAuthorizationParseResult =
  | {
      readonly ok: true;
      readonly value: RouterAbEd25519YaoExportAdmissionAuthorization;
    }
  | { readonly ok: false; readonly message: string };

export type RouterAbEd25519YaoExportAdmissionEnvelopeParseResultV1 =
  | {
      readonly ok: true;
      readonly protocol: RouterAbEd25519YaoExportAdmissionRequestV1;
      readonly authorization: RouterAbEd25519YaoExportAdmissionAuthorization;
    }
  | { readonly ok: false; readonly message: string };

type RouterAbEd25519YaoExportExecuteEnvelopeParseResultV1 =
  | {
      readonly ok: true;
      readonly protocol: RouterAbEd25519YaoExportExecuteRequestV1;
    }
  | { readonly ok: false; readonly message: string };

function firstUnexpectedField(
  record: Record<string, unknown>,
  allowedFields: readonly string[],
): string | null {
  for (const key of Object.keys(record)) {
    if (!allowedFields.includes(key)) return key;
  }
  return null;
}

function parsePasskeyExportAdmissionAuthorization(
  authorization: Record<string, unknown>,
): ExportAdmissionAuthorizationParseResult {
  const unexpectedField = firstUnexpectedField(authorization, ['kind', 'webauthnAuthentication']);
  if (unexpectedField) {
    return {
      ok: false,
      message: `passkey export authorization has unknown field: ${unexpectedField}`,
    };
  }
  const webauthnAuthentication = parseWebAuthnAuthenticationCredential(
    authorization.webauthnAuthentication,
  );
  if (!webauthnAuthentication) {
    return { ok: false, message: 'webauthnAuthentication is invalid' };
  }
  return {
    ok: true,
    value: { kind: 'passkey', webauthnAuthentication },
  };
}

function parseEmailOtpExportAdmissionAuthorization(
  authorization: Record<string, unknown>,
): ExportAdmissionAuthorizationParseResult {
  const unexpectedField = firstUnexpectedField(authorization, [
    'kind',
    'providerSubjectId',
    'walletAuthMethodId',
    'challengeId',
    'otpCode',
    'statement',
  ]);
  if (unexpectedField) {
    return {
      ok: false,
      message: `Email OTP export authorization has unknown field: ${unexpectedField}`,
    };
  }
  if (typeof authorization.providerSubjectId !== 'string') {
    return { ok: false, message: 'providerSubjectId must be a string' };
  }
  const providerSubjectId = authorization.providerSubjectId.trim();
  if (!providerSubjectId) {
    return { ok: false, message: 'providerSubjectId is required' };
  }
  if (typeof authorization.challengeId !== 'string' || !authorization.challengeId.trim()) {
    return { ok: false, message: 'challengeId is required' };
  }
  // The code that the Gateway sent, or the statement of the Auth Worker for its code.
  const byStatement = Object.hasOwn(authorization, 'statement');
  const proven = byStatement ? authorization.statement : authorization.otpCode;
  if (Object.hasOwn(authorization, 'otpCode') === byStatement) {
    return { ok: false, message: 'Email OTP export needs exactly one of otpCode and statement' };
  }
  if (typeof proven !== 'string' || !proven.trim()) {
    return { ok: false, message: `${byStatement ? 'statement' : 'otpCode'} is required` };
  }
  if (
    typeof authorization.walletAuthMethodId !== 'string' ||
    !authorization.walletAuthMethodId.trim()
  ) {
    return { ok: false, message: 'walletAuthMethodId is required' };
  }
  return {
    ok: true,
    value: {
      kind: 'email_otp_factor',
      providerSubjectId,
      walletAuthMethodId: authorization.walletAuthMethodId.trim(),
      ...(byStatement
        ? { challengeId: authorization.challengeId.trim(), statement: proven.trim() }
        : { challengeId: authorization.challengeId.trim(), otpCode: proven.trim() }),
    },
  };
}

function parseVoiceIdExportAdmissionAuthorization(
  authorization: Record<string, unknown>,
): ExportAdmissionAuthorizationParseResult {
  const unexpectedField = firstUnexpectedField(authorization, [
    'kind',
    'walletAuthMethodId',
    'assertion',
  ]);
  if (unexpectedField) {
    return {
      ok: false,
      message: `VoiceID export authorization has unknown field: ${unexpectedField}`,
    };
  }
  let assertion: VoiceIdOperationAssertion;
  try {
    assertion = parseVoiceIdOperationAssertion(authorization.assertion);
  } catch (error: unknown) {
    return {
      ok: false,
      message: error instanceof Error ? error.message : 'VoiceID export assertion is invalid',
    };
  }
  if (
    typeof authorization.walletAuthMethodId !== 'string' ||
    authorization.walletAuthMethodId !== assertion.statement.walletAuthMethodId
  ) {
    return { ok: false, message: 'walletAuthMethodId must name the signing VoiceID method' };
  }
  if (assertion.statement.operationKind !== 'near.export_key') {
    return { ok: false, message: 'VoiceID export assertion names another operation' };
  }
  return {
    ok: true,
    value: {
      kind: 'voiceid_device',
      walletAuthMethodId: authorization.walletAuthMethodId,
      assertion,
    },
  };
}

function parseExportAdmissionAuthorization(
  value: unknown,
): ExportAdmissionAuthorizationParseResult {
  if (!isPlainObject(value)) {
    return { ok: false, message: 'export admission authorization must be an object' };
  }
  switch (value.kind) {
    case 'passkey':
      return parsePasskeyExportAdmissionAuthorization(value);
    case 'email_otp_factor':
      return parseEmailOtpExportAdmissionAuthorization(value);
    case 'voiceid_device':
      return parseVoiceIdExportAdmissionAuthorization(value);
    default:
      return { ok: false, message: 'export admission authorization kind is invalid' };
  }
}

export function parseRouterAbEd25519YaoExportAdmissionEnvelopeV1(
  value: unknown,
): RouterAbEd25519YaoExportAdmissionEnvelopeParseResultV1 {
  if (!isPlainObject(value)) {
    return { ok: false, message: 'export admission envelope must be an object' };
  }
  const record = value;
  const keys = Object.keys(record);
  if (
    keys.length !== 2 ||
    !Object.hasOwn(record, 'protocol') ||
    !Object.hasOwn(record, 'authorization')
  ) {
    return {
      ok: false,
      message: 'export admission envelope requires protocol and authorization',
    };
  }
  const protocol = parseRouterAbEd25519YaoExportAdmissionRequestV1(record.protocol);
  if (!protocol.ok) return protocol;
  const authorization = parseExportAdmissionAuthorization(record.authorization);
  if (!authorization.ok) return authorization;
  return {
    ok: true,
    protocol: protocol.value,
    authorization: authorization.value,
  };
}

export function parseRouterAbEd25519YaoExportExecuteEnvelopeV1(
  value: unknown,
): RouterAbEd25519YaoExportExecuteEnvelopeParseResultV1 {
  if (!isPlainObject(value)) {
    return { ok: false, message: 'export execute envelope must be an object' };
  }
  const keys = Object.keys(value);
  if (keys.length !== 1 || !Object.hasOwn(value, 'protocol')) {
    return {
      ok: false,
      message: 'export execute envelope requires protocol',
    };
  }
  const protocol = parseRouterAbEd25519YaoExportExecuteRequestV1(value.protocol);
  if (!protocol.ok) return protocol;
  return {
    ok: true,
    protocol: protocol.value,
  };
}

class RouterAbEd25519YaoExportRouteExtension implements RouterApiRouteExtension {
  readonly kind = 'fetch_route_extension' as const;
  readonly id = 'router_ab_ed25519_yao_export';
  readonly routes = ROUTES;

  constructor(
    private readonly service: RouterAbEd25519YaoExportService,
    private readonly authorization: RouterAbEd25519YaoExportAuthorizationAdapter,
  ) {}

  async handleFetchRoute(input: RouterApiFetchRouteExtensionInput): Promise<Response> {
    if (input.method !== 'POST') {
      return json(
        { ok: false, code: 'method_not_allowed', message: 'Method not allowed' },
        { status: 405 },
      );
    }
    const raw = await readJson(input.request);
    if (input.pathname === ROUTER_AB_ED25519_YAO_EXPORT_ADMISSION_PATH_V1) {
      const traceContext = resolveTraceContext(input.request);
      if (!traceContext.ok)
        return json(
          { ok: false, code: 'invalid_trace_id', message: traceContext.message },
          { status: 400 },
        );
      const parsed = parseRouterAbEd25519YaoExportAdmissionEnvelopeV1(raw);
      if (!parsed.ok)
        return json({ ok: false, code: 'invalid_body', message: parsed.message }, { status: 400 });
      const expectedOrigin = normalizeCorsOrigin(input.request.headers.get('origin') || undefined);
      if (!expectedOrigin) {
        return json(
          {
            ok: false,
            code: 'forbidden',
            message: 'Origin header is required and must be a valid exact origin',
          },
          { status: 403 },
        );
      }
      const authorized = await this.authorization.authorizeAdmission({
        request: input.request,
        body: parsed.protocol,
        authorization: parsed.authorization,
        expectedOrigin,
      });
      if (!authorized.ok)
        return json(
          { ok: false, code: authorized.code, message: authorized.message },
          { status: authorized.status },
        );
      const result = await this.service.admitExport(
        parsed.protocol,
        authorized.authorizationIdentity,
        authorized.ownershipGeneration,
        authorized.admission,
        authorized.factorRelease ?? null,
        traceContext.value,
      );
      return result.ok
        ? json(
            {
              protocol: result.value,
              ...(authorized.factorRelease ? { factorRelease: authorized.factorRelease } : {}),
              ...(authorized.custodyRelease
                ? { voiceIdCustodyEnvelope: authorized.custodyRelease.envelope }
                : {}),
            },
            { status: result.status },
          )
        : json(
            { ok: false, code: result.code, message: result.message },
            { status: result.status },
          );
    }
    if (input.pathname === ROUTER_AB_ED25519_YAO_EXPORT_EXECUTE_PATH_V1) {
      const traceContext = resolveTraceContext(input.request);
      if (!traceContext.ok)
        return json(
          { ok: false, code: 'invalid_trace_id', message: traceContext.message },
          { status: 400 },
        );
      const parsed = parseRouterAbEd25519YaoExportExecuteEnvelopeV1(raw);
      if (!parsed.ok)
        return json({ ok: false, code: 'invalid_body', message: parsed.message }, { status: 400 });
      const authorized = await this.authorization.authorizeExecution({
        request: input.request,
        body: parsed.protocol,
      });
      if (!authorized.ok)
        return json(
          { ok: false, code: authorized.code, message: authorized.message },
          { status: authorized.status },
        );
      const result = await this.service.executeExport(
        parsed.protocol,
        authorized.authorizationIdentity,
        traceContext.value,
      );
      return result.ok
        ? json(result.value, { status: result.status })
        : json(
            { ok: false, code: result.code, message: result.message },
            { status: result.status },
          );
    }
    return json({ ok: false, code: 'not_found', message: 'Not found' }, { status: 404 });
  }
}

export function createRouterAbEd25519YaoExportModule(input: {
  readonly service: RouterAbEd25519YaoExportService;
  readonly authorization: RouterAbEd25519YaoExportAuthorizationAdapter;
}): RouterApiModule {
  return createRouterApiModule({
    id: 'router_ab_ed25519_yao_export',
    routeExtensions: [
      new RouterAbEd25519YaoExportRouteExtension(input.service, input.authorization),
    ],
  });
}
