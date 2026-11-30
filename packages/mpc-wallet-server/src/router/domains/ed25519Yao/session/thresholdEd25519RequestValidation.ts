import { normalizeThresholdEd25519ParticipantIds } from '@protocol/threshold/participants';
import {
  parseSignedPolicyWalletSessionBudget,
  type WalletSessionBudget,
} from '@protocol/threshold/walletSessionBudget';
import { isPlainObject } from '@shared/utils/validation';
import { parseEmailOtpDeviceFactorBlinds } from '@protocol/emailOtpDomain';
import { normalizeRuntimePolicyScope } from '@protocol/threshold/signingRootScope';
import { parseRouterAbEd25519NormalSigningState } from '@protocol/signingSessionSeal';
import {
  parseThresholdEd25519SessionId,
  type ThresholdEd25519SessionId,
} from '@protocol/domainIds';
import {
  isPasskeyWalletAuthAuthority,
  isVoiceIdWalletAuthAuthority,
  parseWalletAuthAuthority,
  parseWalletAuthAuthorityRef,
} from '@protocol/walletAuthAuthority';
import type { WebAuthnAuthenticationCredential } from '../../../../core/types';
import type {
  RouterAbEd25519YaoOperationStepUpGrantCommandV1,
  RouterAbEd25519YaoSessionPolicyV1,
  RouterAbEd25519YaoSessionRouteCommandV1,
} from './routerAbEd25519YaoWalletSession';

const OPERATION_STEP_UP_GRANT_KEYS = [
  'kind',
  'normalSigningRequest',
  'displayDigest',
  'proof',
  'materialRecovery',
] as const;
const OPERATION_STEP_UP_PASSKEY_PROOF_KEYS = [
  'kind',
  'authority',
  'webauthn_authentication',
] as const;
const OPERATION_STEP_UP_EMAIL_OTP_PROOF_KEYS = [
  'kind',
  'authority_ref',
  'provider_subject_id',
  'challenge_id',
  'otp_code',
  'statement',
] as const;
const OPERATION_STEP_UP_VOICEID_PROOF_KEYS = ['kind', 'authority', 'assertion'] as const;
const OPERATION_STEP_UP_NO_MATERIAL_RECOVERY_KEYS = ['kind'] as const;
const OPERATION_STEP_UP_EMAIL_OTP_MATERIAL_RECOVERY_KEYS = ['kind', 'device_factors'] as const;
import {
  findUnexpectedRouteKey,
  optionalRouteTrimmedString,
  parseWebAuthnAuthenticationCredential,
} from '../../../framework/routeRequestValidation';

type ThresholdEd25519RouteErrorBody = {
  ok: false;
  code: 'invalid_body';
  message: string;
};

type ThresholdEd25519RouteParseError = { ok: false; body: ThresholdEd25519RouteErrorBody };

type ThresholdEd25519RouteParseResult<T> =
  | { ok: true; request: T }
  | ThresholdEd25519RouteParseError;

const SESSION_KEYS = [
  'relayerKeyId',
  'sessionPolicy',
  'projectEnvironmentId',
  'webauthn_authentication',
  'walletSessionTarget',
  'sessionKind',
] as const;

const SESSION_POLICY_KEYS = [
  'version',
  'nearAccountId',
  'nearEd25519SigningKeyId',
  'authority',
  'relayerKeyId',
  'thresholdSessionId',
  'runtimePolicyScope',
  'routerAbNormalSigning',
  'participantIds',
  'ttlMs',
  'remainingUses',
] as const;

function parseWalletSessionTarget(
  raw: unknown,
): ThresholdEd25519RouteParseResult<
  RouterAbEd25519YaoSessionRouteCommandV1['walletSessionTarget']
> {
  if (!isPlainObject(raw)) {
    return invalidThresholdEd25519Body('walletSessionTarget is required');
  }
  const unsupported = findUnexpectedRouteKey(raw, ['kind']);
  if (unsupported) {
    return invalidThresholdEd25519Body(`Unsupported walletSessionTarget field: ${unsupported}`);
  }
  switch (raw.kind) {
    case 'new_wallet_session':
      return { ok: true, request: { kind: 'new_wallet_session' } };
    default:
      return invalidThresholdEd25519Body('walletSessionTarget.kind is invalid');
  }
}

function invalidThresholdEd25519Body(message: string): ThresholdEd25519RouteParseError {
  return { ok: false, body: { ok: false, code: 'invalid_body', message } };
}

function requiredStringField(
  record: Record<string, unknown>,
  field: string,
): ThresholdEd25519RouteParseResult<string> {
  const value = record[field];
  if (typeof value !== 'string' || !value.trim()) {
    return invalidThresholdEd25519Body(`${field} is required`);
  }
  return { ok: true, request: value.trim() };
}

function requiredThresholdEd25519SessionId(
  record: Record<string, unknown>,
  field: string,
): ThresholdEd25519RouteParseResult<ThresholdEd25519SessionId> {
  const value = requiredStringField(record, field);
  if (!value.ok) return value;
  const parsed = parseThresholdEd25519SessionId(value.request);
  return parsed.ok
    ? { ok: true, request: parsed.value }
    : invalidThresholdEd25519Body(`${field} is invalid`);
}

function optionalStringField(record: Record<string, unknown>, field: string): string | undefined {
  return optionalRouteTrimmedString(record, field);
}

function parseOptionalWebAuthnAuthentication(
  record: Record<string, unknown>,
): ThresholdEd25519RouteParseResult<WebAuthnAuthenticationCredential | null> {
  if (record.webauthn_authentication === undefined) {
    return { ok: true, request: null };
  }
  const credential = parseWebAuthnAuthenticationCredential(record.webauthn_authentication);
  return credential
    ? { ok: true, request: credential }
    : invalidThresholdEd25519Body('webauthn_authentication is invalid');
}

function parseRouterAbEd25519YaoSessionPolicyV1(
  raw: unknown,
): ThresholdEd25519RouteParseResult<RouterAbEd25519YaoSessionPolicyV1> {
  if (!isPlainObject(raw)) return invalidThresholdEd25519Body('sessionPolicy is required');
  if (Object.prototype.hasOwnProperty.call(raw, 'rpId')) {
    return invalidThresholdEd25519Body('sessionPolicy.rpId belongs in sessionPolicy.authority');
  }
  const unsupported = findUnexpectedRouteKey(raw, SESSION_POLICY_KEYS);
  if (unsupported) {
    return invalidThresholdEd25519Body(
      `Unsupported threshold-ed25519 sessionPolicy field: ${unsupported}`,
    );
  }
  if (raw.version !== 'threshold_session_v1') {
    return invalidThresholdEd25519Body('sessionPolicy.version must be threshold_session_v1');
  }
  const nearAccountId = requiredStringField(raw, 'nearAccountId');
  if (!nearAccountId.ok) return nearAccountId;
  const nearEd25519SigningKeyId = requiredStringField(raw, 'nearEd25519SigningKeyId');
  if (!nearEd25519SigningKeyId.ok) return nearEd25519SigningKeyId;
  const authority = parseWalletAuthAuthority(raw.authority);
  if (!authority) {
    return invalidThresholdEd25519Body('sessionPolicy.authority is invalid');
  }
  const relayerKeyId = requiredStringField(raw, 'relayerKeyId');
  if (!relayerKeyId.ok) return relayerKeyId;
  const thresholdSessionId = requiredThresholdEd25519SessionId(raw, 'thresholdSessionId');
  if (!thresholdSessionId.ok) return thresholdSessionId;
  let budget: WalletSessionBudget;
  try {
    budget = parseSignedPolicyWalletSessionBudget(raw, 'sessionPolicy');
  } catch (error: unknown) {
    return invalidThresholdEd25519Body(
      error instanceof Error ? error.message : 'sessionPolicy budget is invalid',
    );
  }
  const participantIds = normalizeThresholdEd25519ParticipantIds(raw.participantIds);
  if (!participantIds || participantIds.length !== 2 || participantIds[0] === participantIds[1]) {
    return invalidThresholdEd25519Body(
      'sessionPolicy.participantIds must contain exactly two distinct participants',
    );
  }
  let runtimePolicyScope: RouterAbEd25519YaoSessionPolicyV1['runtimePolicyScope'];
  try {
    runtimePolicyScope = normalizeRuntimePolicyScope(raw.runtimePolicyScope);
  } catch {
    return invalidThresholdEd25519Body('sessionPolicy.runtimePolicyScope is required');
  }
  const routerAbNormalSigning = parseRouterAbEd25519NormalSigningState(raw.routerAbNormalSigning);
  if (!routerAbNormalSigning) {
    return invalidThresholdEd25519Body('sessionPolicy.routerAbNormalSigning is required');
  }
  return {
    ok: true,
    request: {
      version: 'threshold_session_v1',
      nearAccountId: nearAccountId.request,
      nearEd25519SigningKeyId: nearEd25519SigningKeyId.request,
      authority,
      relayerKeyId: relayerKeyId.request,
      thresholdSessionId: thresholdSessionId.request,
      runtimePolicyScope,
      routerAbNormalSigning,
      participantIds: [participantIds[0]!, participantIds[1]!],
      ttlMs: budget.ttlMs,
      remainingUses: budget.remainingUses,
    },
  };
}

export function parseThresholdEd25519SessionRouteRequest(
  raw: unknown,
): ThresholdEd25519RouteParseResult<RouterAbEd25519YaoSessionRouteCommandV1> {
  if (!isPlainObject(raw)) return invalidThresholdEd25519Body('Expected JSON object body');
  if (raw.sessionKind !== 'opaque') {
    return invalidThresholdEd25519Body(
      'Router A/B Ed25519 Wallet Session issuance requires sessionKind=opaque',
    );
  }
  const unsupported = findUnexpectedRouteKey(raw, SESSION_KEYS);
  if (unsupported) {
    return invalidThresholdEd25519Body(
      `Unsupported threshold-ed25519 session field: ${unsupported}`,
    );
  }
  const relayerKeyId = requiredStringField(raw, 'relayerKeyId');
  if (!relayerKeyId.ok) return relayerKeyId;
  const sessionPolicy = parseRouterAbEd25519YaoSessionPolicyV1(raw.sessionPolicy);
  if (!sessionPolicy.ok) return sessionPolicy;
  if (sessionPolicy.request.relayerKeyId !== relayerKeyId.request) {
    return invalidThresholdEd25519Body('relayerKeyId must match sessionPolicy.relayerKeyId');
  }
  const webauthnAuthentication = parseOptionalWebAuthnAuthentication(raw);
  if (!webauthnAuthentication.ok) return webauthnAuthentication;
  if (!webauthnAuthentication.request) {
    return invalidThresholdEd25519Body('WebAuthn authentication is required');
  }
  const projectEnvironmentId = optionalStringField(raw, 'projectEnvironmentId');
  const walletSessionTarget = parseWalletSessionTarget(raw.walletSessionTarget);
  if (!walletSessionTarget.ok) return walletSessionTarget;
  return {
    ok: true,
    request: {
      relayerKeyId: relayerKeyId.request,
      sessionPolicy: sessionPolicy.request,
      ...(projectEnvironmentId ? { projectEnvironmentId } : {}),
      routeAuth: {
        kind: 'passkey',
        webauthnAuthentication: webauthnAuthentication.request,
      },
      walletSessionTarget: walletSessionTarget.request,
      sessionKind: 'opaque',
    },
  };
}

export function parseThresholdEd25519OperationStepUpGrantRequest(
  raw: unknown,
): ThresholdEd25519RouteParseResult<RouterAbEd25519YaoOperationStepUpGrantCommandV1> {
  if (!isPlainObject(raw)) return invalidThresholdEd25519Body('Expected JSON object body');
  const unsupported = findUnexpectedRouteKey(raw, OPERATION_STEP_UP_GRANT_KEYS);
  if (unsupported) {
    return invalidThresholdEd25519Body(`Unsupported operation step-up grant field: ${unsupported}`);
  }
  if (raw.kind !== 'router_ab_ed25519_yao_operation_step_up_grant_v1') {
    return invalidThresholdEd25519Body(
      'kind must be router_ab_ed25519_yao_operation_step_up_grant_v1',
    );
  }
  if (!isPlainObject(raw.normalSigningRequest)) {
    return invalidThresholdEd25519Body('normalSigningRequest is required');
  }
  const displayDigest = requiredStringField(raw, 'displayDigest');
  if (!displayDigest.ok) return displayDigest;
  if (!isPlainObject(raw.proof)) {
    return invalidThresholdEd25519Body('proof is required');
  }
  if (!isPlainObject(raw.materialRecovery)) {
    return invalidThresholdEd25519Body('materialRecovery is required');
  }
  const proof = raw.proof;
  const materialRecovery = raw.materialRecovery;
  switch (proof.kind) {
    case 'passkey': {
      const authority = parseWalletAuthAuthority(proof.authority);
      const unsupportedProofKey = findUnexpectedRouteKey(
        proof,
        OPERATION_STEP_UP_PASSKEY_PROOF_KEYS,
      );
      if (unsupportedProofKey) {
        return invalidThresholdEd25519Body(
          `Unsupported passkey operation step-up proof field: ${unsupportedProofKey}`,
        );
      }
      if (!authority || !isPasskeyWalletAuthAuthority(authority)) {
        return invalidThresholdEd25519Body('proof.authority must be an exact passkey authority');
      }
      const credential = parseOptionalWebAuthnAuthentication(proof);
      if (!credential.ok) return credential;
      if (!credential.request) {
        return invalidThresholdEd25519Body('proof.webauthn_authentication is required');
      }
      const unsupportedMaterialRecoveryKey = findUnexpectedRouteKey(
        materialRecovery,
        OPERATION_STEP_UP_NO_MATERIAL_RECOVERY_KEYS,
      );
      if (unsupportedMaterialRecoveryKey) {
        return invalidThresholdEd25519Body(
          `Unsupported Passkey operation step-up material recovery field: ${unsupportedMaterialRecoveryKey}`,
        );
      }
      if (materialRecovery.kind !== 'not_requested') {
        return invalidThresholdEd25519Body(
          'Passkey operation step-up materialRecovery.kind must be not_requested',
        );
      }
      return {
        ok: true,
        request: {
          kind: 'router_ab_ed25519_yao_operation_step_up_grant_v1',
          normalSigningRequest: raw.normalSigningRequest,
          displayDigest: displayDigest.request,
          proof: {
            kind: 'passkey',
            authority,
            webauthnAuthentication: credential.request,
          },
          materialRecovery: { kind: 'not_requested' },
        },
      };
    }
    case 'email_otp': {
      const unsupportedProofKey = findUnexpectedRouteKey(
        proof,
        OPERATION_STEP_UP_EMAIL_OTP_PROOF_KEYS,
      );
      if (unsupportedProofKey) {
        return invalidThresholdEd25519Body(
          `Unsupported Email OTP operation step-up proof field: ${unsupportedProofKey}`,
        );
      }
      const authorityRef = parseWalletAuthAuthorityRef(proof.authority_ref);
      if (!authorityRef) {
        return invalidThresholdEd25519Body(
          'proof.authority_ref must be an exact wallet authority reference',
        );
      }
      const providerSubjectId = requiredStringField(proof, 'provider_subject_id');
      if (!providerSubjectId.ok) return providerSubjectId;
      const challengeId = requiredStringField(proof, 'challenge_id');
      if (!challengeId.ok) return challengeId;
      // The code that the Gateway sent, or the statement of the Auth Worker for its code.
      if (Object.hasOwn(proof, 'otp_code') === Object.hasOwn(proof, 'statement')) {
        return invalidThresholdEd25519Body(
          'Email OTP operation step-up proof needs exactly one of otp_code and statement',
        );
      }
      const byStatement = Object.hasOwn(proof, 'statement');
      const codeOrStatement = requiredStringField(proof, byStatement ? 'statement' : 'otp_code');
      if (!codeOrStatement.ok) return codeOrStatement;
      let parsedMaterialRecovery: RouterAbEd25519YaoOperationStepUpGrantCommandV1['materialRecovery'];
      switch (materialRecovery.kind) {
        case 'not_requested': {
          const unsupportedMaterialRecoveryKey = findUnexpectedRouteKey(
            materialRecovery,
            OPERATION_STEP_UP_NO_MATERIAL_RECOVERY_KEYS,
          );
          if (unsupportedMaterialRecoveryKey) {
            return invalidThresholdEd25519Body(
              `Unsupported Email OTP operation step-up material recovery field: ${unsupportedMaterialRecoveryKey}`,
            );
          }
          parsedMaterialRecovery = { kind: 'not_requested' };
          break;
        }
        case 'email_otp_factor_evaluation_v1': {
          const unsupportedMaterialRecoveryKey = findUnexpectedRouteKey(
            materialRecovery,
            OPERATION_STEP_UP_EMAIL_OTP_MATERIAL_RECOVERY_KEYS,
          );
          if (unsupportedMaterialRecoveryKey) {
            return invalidThresholdEd25519Body(
              `Unsupported Email OTP operation step-up material recovery field: ${unsupportedMaterialRecoveryKey}`,
            );
          }
          const rawFactors = materialRecovery.device_factors;
          const deviceFactors = parseEmailOtpDeviceFactorBlinds(
            Array.isArray(rawFactors)
              ? rawFactors.map((factor: unknown) =>
                  isPlainObject(factor)
                    ? {
                        factorNonceB64u: factor.factor_nonce_b64u,
                        blindedElementB64u: factor.blinded_element_b64u,
                      }
                    : factor,
                )
              : rawFactors,
          );
          if (!deviceFactors) {
            return invalidThresholdEd25519Body(
              'Email OTP operation step-up materialRecovery.device_factors is invalid',
            );
          }
          parsedMaterialRecovery = { kind: 'email_otp_factor_evaluation_v1', deviceFactors };
          break;
        }
        default:
          return invalidThresholdEd25519Body(
            'Email OTP operation step-up materialRecovery.kind is invalid',
          );
      }
      return {
        ok: true,
        request: {
          kind: 'router_ab_ed25519_yao_operation_step_up_grant_v1',
          normalSigningRequest: raw.normalSigningRequest,
          displayDigest: displayDigest.request,
          proof: {
            kind: 'email_otp',
            authorityRef,
            providerSubjectId: providerSubjectId.request,
            ...(byStatement
              ? { challengeId: challengeId.request, statement: codeOrStatement.request }
              : { challengeId: challengeId.request, otpCode: codeOrStatement.request }),
          },
          materialRecovery: parsedMaterialRecovery,
        },
      };
    }
    case 'voiceid': {
      const unsupportedProofKey = findUnexpectedRouteKey(
        proof,
        OPERATION_STEP_UP_VOICEID_PROOF_KEYS,
      );
      if (unsupportedProofKey) {
        return invalidThresholdEd25519Body(
          `Unsupported VoiceID operation step-up proof field: ${unsupportedProofKey}`,
        );
      }
      const authority = parseWalletAuthAuthority(proof.authority);
      if (!authority || !isVoiceIdWalletAuthAuthority(authority)) {
        return invalidThresholdEd25519Body('proof.authority must be an exact VoiceID authority');
      }
      // The VoiceID check parses the signed statement; here it only has to be an object.
      if (!isPlainObject(proof.assertion)) {
        return invalidThresholdEd25519Body('proof.assertion is required');
      }
      const unsupportedMaterialRecoveryKey = findUnexpectedRouteKey(
        materialRecovery,
        OPERATION_STEP_UP_NO_MATERIAL_RECOVERY_KEYS,
      );
      if (unsupportedMaterialRecoveryKey || materialRecovery.kind !== 'not_requested') {
        return invalidThresholdEd25519Body(
          'VoiceID operation step-up materialRecovery.kind must be not_requested',
        );
      }
      return {
        ok: true,
        request: {
          kind: 'router_ab_ed25519_yao_operation_step_up_grant_v1',
          normalSigningRequest: raw.normalSigningRequest,
          displayDigest: displayDigest.request,
          proof: { kind: 'voiceid', authority, assertion: proof.assertion },
          materialRecovery: { kind: 'not_requested' },
        },
      };
    }
    default:
      return invalidThresholdEd25519Body('proof.kind must be passkey, email_otp or voiceid');
  }
}
