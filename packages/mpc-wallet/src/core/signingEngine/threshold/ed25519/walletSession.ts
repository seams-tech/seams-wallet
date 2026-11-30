import { stepUpEmailCodeWire } from '../../session/emailOtp/stepUpEmailCode';
import type { StepUpEmailCode } from '@protocol/emailOtpDomain';
import { readEmailOtpFactorEvaluation } from '@protocol/emailOtpDomain';
import { isPlainObject, stripTrailingSlashes, toTrimmedString } from '@shared/utils/validation';
import { errorMessage } from '@shared/utils/errors';
import { ROUTER_AB_ED25519_WALLET_SESSION_PATH } from '@protocol/signingSessionSeal';
import {
  normalizeThresholdRuntimePolicyScope,
  type Ed25519SessionPolicy,
  type ThresholdRuntimePolicyScope,
} from '../sessionPolicy';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import type { WebAuthnAuthenticationCredential } from '@/core/types/webauthn';
import {
  getPrfFirstB64uFromCredential,
  redactCredentialExtensionOutputs,
} from '../crypto/webauthn';
import {
  buildWebAuthnPrfFirstSecretSource,
  type RequiredPrfAuthenticatorSuccess,
  type WebAuthnPrfFirstSecretSource,
} from '@/core/platform/types';
import { toRpId } from '../../session/identity/evmFamilyEcdsaIdentity';
import type {
  RouterAbOwnerNormalSigningCredential,
  RouterAbNormalSigningPrepareRequestV2Wire,
} from '@/core/rpcClients/relayer/routerAbNormalSigning';
import type {
  RouterAbEd25519OperationStepUpMaterialRecoveryRequest,
  RouterAbEd25519OperationStepUpMaterialRecoveryResponse,
} from '@protocol/router-ab/routerAbNormalSigningIdentity';
import {
  buildWalletSessionAuthorizationHeaders,
  buildRelayerJsonPostRequestInit,
} from '@/core/rpcClients/relayer/relayerHttp';
import type {
  PasskeyWalletAuthAuthority,
  VoiceIdWalletAuthAuthority,
  WalletAuthAuthorityRef,
} from '@protocol/walletAuthAuthority';
import type { VoiceIdOperationAssertion } from '@protocol/authorization/voiceIdDeviceAssertion';
import {
  parseThresholdEd25519SessionId,
  type ThresholdEd25519SessionId,
} from '@protocol/domainIds';
import {
  parseMpcWalletSigningQuotaId,
  parseWalletSessionAuthorizationId,
  parseWalletSessionId,
  type MpcWalletSigningQuotaId,
  type WalletSessionAuthorizationId,
  type WalletSessionId,
} from '@protocol/authorization/capabilityKinds';
import {
  parseWalletSessionOperationCredentialV1,
  type WalletSessionOperationCredentialV1,
} from '@protocol/device-linking';
import {
  parseWalletSessionAlreadyCommittedResponseV1,
  type WalletSessionAlreadyCommittedResponseV1,
  type WalletSessionRejectionV1,
} from '@protocol/authorization';

const ED25519_WALLET_SESSION_MINT_TIMEOUT_MS = 15_000;

function abortEd25519WalletSessionMint(controller: AbortController): void {
  controller.abort('timeout');
}

export type ThresholdEd25519WebAuthnPrfSecretSource = {
  kind: 'webauthn_prf_first_credential';
  credential: WebAuthnAuthenticationCredential;
  secretSource: WebAuthnPrfFirstSecretSource;
  prfFirstB64u?: never;
};

export type Ed25519WalletSessionMintAuthorization = {
  kind: 'threshold_session_policy_webauthn';
  policySecretSource: ThresholdEd25519WebAuthnPrfSecretSource;
  localSecretSource?: never;
  localPrfCredential?: never;
  webauthnAuthentication?: never;
  localPrfFirstB64u?: never;
};

function requireNonEmptyEd25519SecretSourceString(value: unknown, field: string): string {
  const normalized = String(value ?? '').trim();
  if (!normalized) {
    throw new Error(`[threshold-ed25519] ${field} is required`);
  }
  return normalized;
}

function buildRequiredPrfAuthenticatorSuccess(args: {
  credential: WebAuthnAuthenticationCredential;
  rpId: string;
}): RequiredPrfAuthenticatorSuccess {
  const prfFirstB64u = requireNonEmptyEd25519SecretSourceString(
    getPrfFirstB64uFromCredential(args.credential),
    'prfFirstB64u',
  );
  return {
    ok: true,
    operation: 'get_passkey',
    requirePrfFirst: true,
    credential: args.credential,
    credentialIdB64u: requireNonEmptyEd25519SecretSourceString(
      args.credential.rawId || args.credential.id,
      'credentialIdB64u',
    ),
    rawIdB64u: String(args.credential.rawId || '').trim(),
    rpId: toRpId(args.rpId),
    prf: {
      kind: 'required',
      prfFirstB64u,
    },
  };
}

export function buildThresholdEd25519WebAuthnPrfSecretSource(args: {
  credential: WebAuthnAuthenticationCredential;
  rpId: string;
}): ThresholdEd25519WebAuthnPrfSecretSource {
  return {
    kind: 'webauthn_prf_first_credential',
    credential: args.credential,
    secretSource: buildWebAuthnPrfFirstSecretSource(buildRequiredPrfAuthenticatorSuccess(args)),
  };
}

export function localPrfFirstForEd25519WalletSessionMintAuthorization(
  auth: Ed25519WalletSessionMintAuthorization,
): string {
  return auth.policySecretSource.secretSource.prfFirstB64u;
}

type Ed25519WalletSessionMintSuccess =
  | {
      readonly ok: true;
      readonly sessionKind: 'issued_exact_wallet_session';
      readonly thresholdSessionId: ThresholdEd25519SessionId;
      readonly authorizationId: WalletSessionAuthorizationId;
      readonly walletSessionId: WalletSessionId;
      readonly quotaId: MpcWalletSigningQuotaId;
      readonly expiresAtMs: number;
      readonly remainingUses: number;
      readonly runtimePolicyScope: ThresholdRuntimePolicyScope;
      readonly operationCredential: WalletSessionOperationCredentialV1;
    }
  | {
      readonly ok: true;
      readonly sessionKind: 'already_committed_exact_wallet_session';
      readonly thresholdSessionId: ThresholdEd25519SessionId;
      readonly authorizationId: WalletSessionAuthorizationId;
      readonly walletSessionId: WalletSessionId;
      readonly quotaId: MpcWalletSigningQuotaId;
      readonly expiresAtMs: number;
      readonly remainingUses: number;
      readonly runtimePolicyScope: ThresholdRuntimePolicyScope;
      readonly operationCredential?: never;
    };

type Ed25519WalletSessionMintResult =
  | Ed25519WalletSessionMintSuccess
  | WalletSessionAlreadyCommittedResponseV1
  | WalletSessionRejectionV1;

function parseWalletSessionMintExpiresAtMs(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const expiresAtMs = Date.parse(value);
  return Number.isSafeInteger(expiresAtMs) && expiresAtMs > Date.now() ? expiresAtMs : null;
}

function parseWalletSessionMintRemainingUses(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : null;
}

/**
 * Ed25519 Wallet Session mint.
 *
 * `threshold_session_policy_webauthn` sends a WebAuthn assertion of the
 * `sessionPolicyDigest32` for the audience `wallet`. The local PRF credential stays in wallet origin.
 *
 * Notes:
 * - PRF outputs must never be sent to the Router API; they should be used only in wallet origin.
 */
export async function mintEd25519WalletSession(args: {
  relayerUrl: string;
  sessionKind: 'opaque';
  relayerKeyId: string;
  sessionPolicy: Ed25519SessionPolicy;
  auth: Ed25519WalletSessionMintAuthorization;
  projectEnvironmentId?: string;
  publishableKey?: string;
  existingOperationCredential?: WalletSessionOperationCredentialV1;
}): Promise<Ed25519WalletSessionMintResult> {
  const relayerUrl = stripTrailingSlashes(toTrimmedString(args.relayerUrl));
  if (!relayerUrl) {
    return {
      ok: false,
      code: 'invalid_args',
      message: 'Missing relayerUrl for Wallet Session mint',
    };
  }

  if (typeof fetch !== 'function') {
    return {
      ok: false,
      code: 'unsupported',
      message: 'fetch is not available for Wallet Session mint',
    };
  }

  const webauthn_authentication = redactCredentialExtensionOutputs(
    args.auth.policySecretSource.credential,
  );

  const controller = new AbortController();
  let timeoutId: ReturnType<typeof setTimeout> | null = null;
  try {
    const url = `${relayerUrl}${ROUTER_AB_ED25519_WALLET_SESSION_PATH}`;
    const existingOperationCredential = args.existingOperationCredential;
    const publishableKey = String(args.publishableKey || '').trim() || undefined;
    const bearerToken = existingOperationCredential?.token || publishableKey;
    const projectEnvironmentId =
      !existingOperationCredential && publishableKey
        ? String(args.projectEnvironmentId || '').trim() || undefined
        : undefined;
    timeoutId = setTimeout(
      abortEd25519WalletSessionMint,
      ED25519_WALLET_SESSION_MINT_TIMEOUT_MS,
      controller,
    );
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(bearerToken ? { Authorization: `Bearer ${bearerToken}` } : {}),
      },
      credentials: 'omit',
      signal: controller.signal,
      body: JSON.stringify({
        sessionKind: args.sessionKind,
        relayerKeyId: args.relayerKeyId,
        sessionPolicy: args.sessionPolicy,
        ...(projectEnvironmentId ? { projectEnvironmentId } : {}),
        walletSessionTarget: { kind: 'new_wallet_session' },
        ...(webauthn_authentication ? { webauthn_authentication } : {}),
      }),
    });

    let data: Record<string, unknown>;
    try {
      const parsed: unknown = await response.json();
      data = isPlainObject(parsed) ? parsed : {};
    } catch (error: unknown) {
      if (controller.signal.aborted) throw error;
      data = {};
    }
    if (!response.ok) {
      const alreadyCommitted = parseWalletSessionAlreadyCommittedResponseV1(data);
      if (alreadyCommitted) return alreadyCommitted;
      return {
        ok: false,
        code: typeof data.code === 'string' ? data.code : 'http_error',
        message: typeof data.message === 'string' ? data.message : `HTTP ${response.status}`,
      };
    }
    const alreadyCommitted = parseWalletSessionAlreadyCommittedResponseV1(data);
    if (alreadyCommitted) return alreadyCommitted;
    if (data.ok !== true) {
      return {
        ok: false,
        code: typeof data.code === 'string' ? data.code : 'invalid_response',
        message:
          typeof data.message === 'string'
            ? data.message
            : 'Wallet Session mint returned an unsuccessful response',
      };
    }
    const thresholdSessionId = parseThresholdEd25519SessionId(data.thresholdSessionId);
    if (!thresholdSessionId.ok) {
      return {
        ok: false,
        code: 'invalid_response',
        message: 'Wallet Session mint returned an invalid thresholdSessionId',
      };
    }
    const walletSessionId = parseWalletSessionId(data.walletSessionId);
    const authorizationId = parseWalletSessionAuthorizationId(data.authorizationId);
    const quotaId = parseMpcWalletSigningQuotaId(data.quotaId);
    if (!walletSessionId.ok || !authorizationId.ok || !quotaId.ok) {
      return {
        ok: false,
        code: 'invalid_response',
        message: 'Wallet Session mint returned invalid authorization identity',
      };
    }
    const expiresAtMs = parseWalletSessionMintExpiresAtMs(data.expiresAt);
    const remainingUses = parseWalletSessionMintRemainingUses(data.remainingUses);
    const runtimePolicyScope = normalizeThresholdRuntimePolicyScope(data.runtimePolicyScope);
    if (!expiresAtMs || !remainingUses || !runtimePolicyScope) {
      return {
        ok: false,
        code: 'invalid_response',
        message: 'Wallet Session mint returned invalid lifecycle or policy data',
      };
    }
    const base = {
      ok: true as const,
      thresholdSessionId: thresholdSessionId.value,
      walletSessionId: walletSessionId.value,
      authorizationId: authorizationId.value,
      quotaId: quotaId.value,
      expiresAtMs,
      remainingUses,
      runtimePolicyScope,
    };
    if (data.sessionKind === 'issued_exact_wallet_session') {
      let operationCredential: WalletSessionOperationCredentialV1;
      try {
        operationCredential = parseWalletSessionOperationCredentialV1(data.operationCredential);
      } catch (error: unknown) {
        return {
          ok: false,
          code: 'invalid_response',
          message:
            errorMessage(error) || 'Wallet Session mint returned an invalid operation credential',
        };
      }
      if (operationCredential.walletSessionId !== walletSessionId.value) {
        return {
          ok: false,
          code: 'invalid_response',
          message: 'Wallet Session mint credential does not identify its session',
        };
      }
      return { ...base, sessionKind: data.sessionKind, operationCredential };
    }
    if (
      data.sessionKind !== 'already_committed_exact_wallet_session' ||
      data.operationCredential !== undefined
    ) {
      return {
        ok: false,
        code: 'invalid_response',
        message: 'Wallet Session mint returned an invalid session branch',
      };
    }
    if (!existingOperationCredential) {
      return {
        ok: false,
        code: 'invalid_response',
        message: 'Reused Wallet Session mint requires the credential the caller already holds',
      };
    }
    if (existingOperationCredential.walletSessionId !== walletSessionId.value) {
      return {
        ok: false,
        code: 'invalid_response',
        message: 'Reused Wallet Session mint returned another lifecycle identity',
      };
    }
    return { ...base, sessionKind: data.sessionKind };
  } catch (e: unknown) {
    const msg = errorMessage(e) || 'Failed to mint threshold session';
    const timedOut = controller.signal.aborted;
    return {
      ok: false,
      code: timedOut ? 'timeout' : 'network_error',
      message: timedOut
        ? `Wallet Session mint timed out after ${ED25519_WALLET_SESSION_MINT_TIMEOUT_MS}ms`
        : msg,
    };
  } finally {
    if (timeoutId !== null) clearTimeout(timeoutId);
  }
}

export type Ed25519OperationStepUpProof =
  | {
      kind: 'passkey';
      authority: PasskeyWalletAuthAuthority;
      credential: WebAuthnAuthenticationCredential;
      challengeId?: never;
      otpCode?: never;
    }
  | (Ed25519EmailOtpStepUpSubject & { challengeId: string; otpCode: string })
  | {
      /* The enrolled device key signed the step-up challenge after a voice match. */
      kind: 'voiceid';
      authority: VoiceIdWalletAuthAuthority;
      assertion: VoiceIdOperationAssertion;
      credential?: never;
      challengeId?: never;
      otpCode?: never;
    };

type Ed25519EmailOtpStepUpSubject = {
  kind: 'email_otp';
  authorityRef: WalletAuthAuthorityRef;
  providerSubjectId: string;
  credential?: never;
  authority?: never;
};

/**
 * An email step-up proof that the step-up route takes: the owner's code, or the Auth Worker's
 * statement for a code that it sent. Only the email worker holds those codes, so it proves them.
 */
export type Ed25519EmailOtpProvenStepUpProof = Ed25519EmailOtpStepUpSubject & StepUpEmailCode;
type Ed25519NoMaterialRecoveryRequest = Extract<
  RouterAbEd25519OperationStepUpMaterialRecoveryRequest,
  { kind: 'not_requested' }
>;
type Ed25519EmailOtpFactorEvaluationRequest = Extract<
  RouterAbEd25519OperationStepUpMaterialRecoveryRequest,
  { kind: 'email_otp_factor_evaluation_v1' }
>;

type Ed25519OperationStepUpAuthorizationRequestBase = {
  relayerUrl: string;
  normalSigningRequest: RouterAbNormalSigningPrepareRequestV2Wire;
  displayDigest: string;
  credential: Ed25519OperationStepUpCredential;
};

export type Ed25519OperationStepUpCredential = RouterAbOwnerNormalSigningCredential;

export type Ed25519OperationStepUpAuthorizationRequest =
  Ed25519OperationStepUpAuthorizationRequestBase &
    (
      | {
          proof: Extract<Ed25519OperationStepUpProof, { kind: 'passkey' | 'voiceid' }>;
          materialRecovery: Ed25519NoMaterialRecoveryRequest;
        }
      | {
          proof: Ed25519EmailOtpProvenStepUpProof;
          materialRecovery:
            Ed25519NoMaterialRecoveryRequest | Ed25519EmailOtpFactorEvaluationRequest;
        }
    );

type Ed25519OperationStepUpProofWire =
  | {
      kind: 'passkey';
      authority: PasskeyWalletAuthAuthority;
      webauthn_authentication: WebAuthnAuthenticationCredential;
    }
  | ({
      kind: 'email_otp';
      authority_ref: WalletAuthAuthorityRef;
      provider_subject_id: string;
    } & ReturnType<typeof stepUpEmailCodeWire>)
  | {
      kind: 'voiceid';
      authority: VoiceIdWalletAuthAuthority;
      assertion: VoiceIdOperationAssertion;
    };

function serializeEd25519OperationStepUpProof(
  proof: Ed25519OperationStepUpAuthorizationRequest['proof'],
): Ed25519OperationStepUpProofWire {
  switch (proof.kind) {
    case 'passkey':
      return {
        kind: 'passkey',
        authority: proof.authority,
        webauthn_authentication: redactCredentialExtensionOutputs(proof.credential),
      };
    case 'email_otp':
      return {
        kind: 'email_otp',
        authority_ref: proof.authorityRef,
        provider_subject_id: requireNonEmptyEd25519SecretSourceString(
          proof.providerSubjectId,
          'providerSubjectId',
        ),
        ...stepUpEmailCodeWire({
          challengeId: requireNonEmptyEd25519SecretSourceString(proof.challengeId, 'challengeId'),
          ...(proof.statement !== undefined
            ? { statement: requireNonEmptyEd25519SecretSourceString(proof.statement, 'statement') }
            : { otpCode: requireNonEmptyEd25519SecretSourceString(proof.otpCode, 'otpCode') }),
        }),
      };
    case 'voiceid':
      return { kind: 'voiceid', authority: proof.authority, assertion: proof.assertion };
    default:
      proof satisfies never;
      throw new Error('[threshold-ed25519] unsupported operation step-up proof');
  }
}

export type IssuedEd25519OperationStepUpAuthorization = {
  kind: 'verified_step_up';
  authorization: { kind: 'operation_step_up'; evidence_set_digest: string };
  expiresAtMs: number;
  materialRecovery: RouterAbEd25519OperationStepUpMaterialRecoveryResponse;
};

function requireEd25519OperationStepUpResponseRecord(
  value: unknown,
  label: string,
): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`[threshold-ed25519] ${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function requireExactEd25519OperationStepUpResponseKeys(
  record: Record<string, unknown>,
  expectedKeys: readonly string[],
  label: string,
): void {
  const actual = Object.keys(record).sort();
  const expected = [...expectedKeys].sort();
  if (actual.length !== expected.length) {
    throw new Error(`[threshold-ed25519] ${label} contains unexpected fields`);
  }
  for (let index = 0; index < actual.length; index += 1) {
    if (actual[index] !== expected[index]) {
      throw new Error(`[threshold-ed25519] ${label} contains unexpected fields`);
    }
  }
}

function requireNormalizedEd25519OperationStepUpString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error(`[threshold-ed25519] ${field} must be a non-empty normalized string`);
  }
  return value;
}

function buildEd25519OperationStepUpMaterialRecoveryRequest(
  request: Ed25519OperationStepUpAuthorizationRequest,
): RouterAbEd25519OperationStepUpMaterialRecoveryRequest {
  switch (request.proof.kind) {
    case 'passkey':
    case 'voiceid':
      if (request.materialRecovery.kind !== 'not_requested') {
        throw new Error(
          `[threshold-ed25519] ${request.proof.kind} operation step-up cannot request material recovery`,
        );
      }
      return { kind: 'not_requested' };
    case 'email_otp':
      switch (request.materialRecovery.kind) {
        case 'not_requested':
          return { kind: 'not_requested' };
        case 'email_otp_factor_evaluation_v1':
          return {
            kind: 'email_otp_factor_evaluation_v1',
            deviceFactors: request.materialRecovery.deviceFactors,
          };
        default:
          request.materialRecovery satisfies never;
          throw new Error('[threshold-ed25519] unsupported material recovery request');
      }
    default:
      request.proof satisfies never;
      throw new Error('[threshold-ed25519] unsupported operation step-up proof');
  }
}

function parseEd25519OperationStepUpMaterialRecoveryResponse(args: {
  value: unknown;
  requested: RouterAbEd25519OperationStepUpMaterialRecoveryRequest;
}): RouterAbEd25519OperationStepUpMaterialRecoveryResponse {
  const response = requireEd25519OperationStepUpResponseRecord(
    args.value,
    'operation step-up material recovery',
  );
  switch (response.kind) {
    case 'not_requested': {
      requireExactEd25519OperationStepUpResponseKeys(
        response,
        ['kind'],
        'operation step-up material recovery',
      );
      if (args.requested.kind !== 'not_requested') {
        throw new Error(
          '[threshold-ed25519] operation step-up material recovery response does not match the request',
        );
      }
      return { kind: 'not_requested' };
    }
    case 'email_otp_factor_evaluation_v1': {
      requireExactEd25519OperationStepUpResponseKeys(
        response,
        [
          'kind',
          'challengeId',
          'enrollmentId',
          'enrollmentSealKeyVersion',
          'factorNonceB64u',
          'publicKeyB64u',
          'evaluatedElementB64u',
          'proofB64u',
          'wrappedFactorB64u',
        ],
        'operation step-up material recovery',
      );
      if (args.requested.kind !== 'email_otp_factor_evaluation_v1') {
        throw new Error(
          '[threshold-ed25519] operation step-up material recovery response does not match the request',
        );
      }
      return readEmailOtpFactorEvaluation(response);
    }
    default:
      throw new Error('[threshold-ed25519] operation step-up material recovery kind is invalid');
  }
}

function parseIssuedEd25519OperationStepUpAuthorization(args: {
  body: unknown;
  requestedMaterialRecovery: RouterAbEd25519OperationStepUpMaterialRecoveryRequest;
}): IssuedEd25519OperationStepUpAuthorization {
  const body = requireEd25519OperationStepUpResponseRecord(args.body, 'operation step-up response');
  requireExactEd25519OperationStepUpResponseKeys(
    body,
    ['ok', 'kind', 'authorization', 'expiresAtMs', 'materialRecovery'],
    'operation step-up response',
  );
  if (body.ok !== true || body.kind !== 'verified_step_up') {
    throw new Error('[threshold-ed25519] operation step-up response kind is invalid');
  }
  const authorization = requireEd25519OperationStepUpResponseRecord(
    body.authorization,
    'operation step-up authorization',
  );
  requireExactEd25519OperationStepUpResponseKeys(
    authorization,
    ['kind', 'evidence_set_digest'],
    'operation step-up authorization',
  );
  if (authorization.kind !== 'operation_step_up') {
    throw new Error('[threshold-ed25519] operation step-up authorization marker is invalid');
  }
  const evidenceSetDigest = requireNormalizedEd25519OperationStepUpString(
    authorization.evidence_set_digest,
    'operation step-up authorization.evidence_set_digest',
  );
  parseDigestB64u(evidenceSetDigest);
  if (
    typeof body.expiresAtMs !== 'number' ||
    !Number.isSafeInteger(body.expiresAtMs) ||
    body.expiresAtMs <= Date.now()
  ) {
    throw new Error('[threshold-ed25519] operation step-up expiry is invalid');
  }
  return {
    kind: 'verified_step_up',
    authorization: { kind: 'operation_step_up', evidence_set_digest: evidenceSetDigest },
    expiresAtMs: body.expiresAtMs,
    materialRecovery: parseEd25519OperationStepUpMaterialRecoveryResponse({
      value: body.materialRecovery,
      requested: args.requestedMaterialRecovery,
    }),
  };
}

export async function issueEd25519OperationStepUpAuthorization(
  args: Ed25519OperationStepUpAuthorizationRequest,
): Promise<IssuedEd25519OperationStepUpAuthorization> {
  const relayerUrl = stripTrailingSlashes(toTrimmedString(args.relayerUrl));
  if (!relayerUrl) throw new Error('[threshold-ed25519] operation step-up relayerUrl is required');
  const materialRecovery = buildEd25519OperationStepUpMaterialRecoveryRequest(args);
  const bearer =
    args.credential.kind === 'wallet_session_opaque'
      ? {
          token: args.credential.walletSessionToken,
          home: args.credential.home,
        }
      : null;
  const requestInit = buildRelayerJsonPostRequestInit({
    ...(bearer ? { headers: buildWalletSessionAuthorizationHeaders(bearer) } : {}),
    body: {
      kind: 'router_ab_ed25519_yao_operation_step_up_grant_v1',
      normalSigningRequest: args.normalSigningRequest,
      displayDigest: args.displayDigest,
      proof: serializeEd25519OperationStepUpProof(args.proof),
      materialRecovery:
        materialRecovery.kind === 'email_otp_factor_evaluation_v1'
          ? {
              kind: materialRecovery.kind,
              device_factors: materialRecovery.deviceFactors.map((factor) => ({
                factor_nonce_b64u: factor.factorNonceB64u,
                blinded_element_b64u: factor.blindedElementB64u,
              })),
            }
          : materialRecovery,
    },
  });
  const response = await fetch(`${relayerUrl}${ROUTER_AB_ED25519_WALLET_SESSION_PATH}`, {
    ...requestInit,
  });
  const body: unknown = await response.json().catch(() => ({}));
  if (!response.ok) {
    const errorBody =
      body && typeof body === 'object' && !Array.isArray(body)
        ? (body as Record<string, unknown>)
        : {};
    throw new Error(
      `[threshold-ed25519] operation step-up failed: ${String(
        errorBody.message || `HTTP ${response.status}`,
      )}`,
    );
  }
  return parseIssuedEd25519OperationStepUpAuthorization({
    body,
    requestedMaterialRecovery: materialRecovery,
  });
}
