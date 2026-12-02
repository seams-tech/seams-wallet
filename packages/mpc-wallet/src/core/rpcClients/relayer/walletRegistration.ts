import type { RegistrationPasskeyProof } from '@/SeamsWeb/operations/authMethods/passkey/registrationAuthority';
import type { RegistrationEmailProof } from '@/SeamsWeb/operations/authMethods/emailOtp/registrationAuthority';
import type { WalletEmailOtpEnrollmentMaterialV1 } from '@protocol/registration/registrationAuthMethodInput';
import { WALLET_REGISTRATION_SETUP_PATH } from './walletRegistrationSetupPrewarm';
import type { StepUpEmailCode } from '@protocol/emailOtpDomain';
import { isPlainObject } from '@shared/utils/validation';
import { parseWalletSessionHome } from '@protocol/device-linking/activeWalletSession';
import type { WalletSessionHome } from '@protocol/device-linking/contracts';
import {
  registrationSetupRepository,
  registrationSetupScopeDigest,
} from '@/core/indexedDB/seamsWalletDB/registrationSetup';
import type {
  AddAuthMethodIntentGrant,
  AddAuthMethodIntentCallerV1,
  AddAuthMethodIntentV1,
  AddSignerIntentV1,
  AddSignerIntentGrant,
  RegistrationIntentV1,
  WalletId,
  WebAuthnRpId,
} from '@protocol/registration/registrationIntent';
import type { ActiveWalletAuthMethodRecordV2 } from '@protocol/walletAuthMethodRecord';
import {
  parseOptionalWalletSessionBudget,
  type WalletSessionBudget,
} from '@protocol/threshold/walletSessionBudget';
import type {
  RegistrationNearAccountProvisioning,
  RegistrationSignerRequest,
  RegistrationSignerSetSelection,
  ResolvedRegistrationNearAccount,
} from '@protocol/registration/registrationSignerPlan';
import type {
  AddAuthMethodInput,
  WalletAddAuthMethodEmailOtpTargetV1,
  RegistrationAuthMethodInput,
  RegisterWalletInput,
} from '@protocol/registration/registrationAuthMethodInput';
import {
  addAuthMethodIntentGrantFromString,
  addSignerIntentGrantFromString,
  computeRegistrationIntentDigestB64u,
  parseAddAuthMethodIntentV1,
  parseAddSignerIntentV1,
  sameAddAuthMethodIntentV1,
  sameAddSignerIntentV1,
} from '@protocol/registration/registrationIntent';
import { type WalletAuthMethodRevocationProof } from '@protocol/walletAuthMethodRecord';
import { walletIdFromString } from '@protocol/registration/registrationIds';
import {
  normalizeRegistrationSignerPlan,
  registrationSignerSetSelectionFromPlan,
} from '@protocol/registration/registrationSignerPlan';
import { normalizeRegistrationAuthMethodInput } from '@protocol/registration/registrationAuthMethodInput';
import {
  parseWalletAuthorityV1,
  type ActiveWalletAuthorityV1,
} from '@protocol/authorization/walletAuthority';
import {
  parsePasskeyCustodyEnvelopeRecord,
  type PasskeyCustodyEnvelopeRecord,
  type WalletCustodyCeremonyCommitPayload,
  type WalletCustodyRegistrationOutcome,
} from '@protocol/passkey-custody';
import { parseImplicitNearAccountId, parseNamedNearAccountId } from '@shared/utils/near';
import { parseDigestB64u, type CorrelationId } from '@shared/utils/canonicalPrimitives';
import type { RegistrationEstablishedSessionResultV2 } from '@protocol/registration/registrationEstablishedSession';
import { parseRegistrationEstablishedSessionResultV2 } from '@protocol/registration/registrationEstablishedSession';
import {
  parseWebAuthnCredentialIdB64u,
  parseWebAuthnRpId,
  parseWalletAuthMethodId,
  parseWalletId,
  type RootShareEpoch,
  type ThresholdEd25519SessionId,
  type WalletAuthMethodId,
} from '@protocol/domainIds';
import { parseWebAuthnAuthenticatorDeviceInfo } from '@protocol/webauthnDeviceInfo';
import type { EcdsaKeyFactsInventoryWalletSessionCredential } from '@/core/types/sdkSentEvents';
import {
  ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1,
  parseRouterAbEd25519YaoRegistrationAdmissionRequestV1,
  parseRouterAbEd25519YaoRegistrationActivationAdmissionReceiptV1,
  parseRouterAbEd25519YaoRegistrationActivationResultV1,
  type RouterAbEd25519YaoActivationAdmissionReceiptV1,
  type RouterAbEd25519YaoActivationExecuteRequestV1,
  type RouterAbEd25519YaoActivationResultV1,
  type RouterAbEd25519YaoRegistrationAdmissionRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import type {
  CreateAddAuthMethodIntentSuccess,
  CreateAddSignerIntentSuccess,
  CreateRegistrationIntentRequest,
  WalletAddAuthMethodFinalizeSuccess,
  WalletEd25519YaoSignerPublicResult,
  WalletRegistrationEd25519YaoActivationReference,
  WalletRegistrationEd25519YaoStart,
  WalletRegistrationFinalizeAuthMethod,
  WalletRegistrationRouteDiagnostics,
} from '@protocol/registration/registrationContracts';
import {
  parseWalletAuthAuthority,
  type WalletAuthAuthority,
} from '@protocol/walletAuthAuthority';
import {
  ROUTER_AB_ED25519_NORMAL_SIGNING_PATH,
  ROUTER_AB_ED25519_NORMAL_SIGNING_PREPARE_PATH,
  SIGNING_SESSION_SEAL_EVALUATION_FIELDS,
  readSigningSessionSealEvaluation,
  type RouterAbEd25519NormalSigningState,
  type SigningSessionSealEvaluation,
} from '@protocol/signingSessionSeal';
import {
  parseRouterAbEcdsaRegistrationPublicActivationReceiptV1,
  parseRouterAbEcdsaRegistrationRequestFactsV1,
  parseRouterAbEcdsaStrictForwardedRegistrationResponseV1,
  requireRouterAbEcdsaDerivationNormalSigningStateV1,
  type RouterAbEcdsaRegistrationRequestFactsV1,
  type RouterAbEcdsaRegistrationRequestV1,
  type RouterAbEcdsaRegistrationPublicActivationReceiptV1,
  type RouterAbEcdsaVerifiedClientActivationFactsV1,
  type RouterAbEcdsaStrictForwardedRegistrationResponseV1,
  type RouterAbEcdsaDerivationPublicCapabilityV1,
  type RouterAbEcdsaDerivationNormalSigningStateV1,
  type RouterAbPublicDigest32V1Wire,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import type { WebAuthnAuthenticationCredential } from '@/core/types';
import {
  parseThresholdEcdsaKeyIdentityTargets,
  type ThresholdEcdsaKeyIdentityInventoryEntry,
} from '@/core/signingEngine/session/passkey/ecdsaKeyFactsInventory';
import {
  thresholdEcdsaChainTargetsEqual,
  type ThresholdEcdsaChainTarget,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import {
  normalizeThresholdRuntimePolicyScope,
  type Ed25519AuthorityScope,
  type ThresholdRuntimePolicyScope,
} from '@/core/signingEngine/threshold/sessionPolicy';
import type {
  EcdsaDerivationRoleLocalPublicIdentity,
  ThresholdEcdsaDerivationRoleLocalBootstrapValue,
} from './thresholdEcdsa';
import { parseThresholdEcdsaDerivationRoleLocalBootstrapValue } from './thresholdEcdsa';
import {
  WALLET_MANAGEMENT_PROTOCOL_HEADER,
  WALLET_MANAGEMENT_PROTOCOL_VERSION,
} from '@protocol/walletManagementProtocol';
import {
  buildBearerAuthorizationHeader,
  buildWalletSessionAuthorizationHeaders,
  buildRelayerJsonPostRequestInit,
  normalizeRelayerBaseUrl,
  prewarmRelayerPreflights,
} from './relayerHttp';
import {
  parseWalletAddSignerChainTarget,
  parseWalletAddSignerEcdsaWalletKey,
  parseWalletEd25519YaoSignerPublicResult,
  parseWalletRegistrationFinalizeResponse,
  requireResponseParticipantPair,
  requireResponseRpId,
  requireResponseSafeInteger,
  requireResponseString,
} from './walletRegistrationTerminalResponse';

export { parseWalletRegistrationFinalizeResponse };

const REGISTRATION_ROUTE_PAYLOAD_DIAGNOSTICS_LABEL = '[Registration] wallet route payload summary';
const ROUTE_PAYLOAD_BREAKDOWN_MAX_DEPTH = 2;
const ROUTE_PAYLOAD_BREAKDOWN_MAX_FIELDS = 64;
const WALLET_REGISTRATION_RESPOND_PATH = '/wallets/register/respond';
const WALLET_REGISTRATION_NEAR_ADMISSION_PATH = '/wallets/register/near-admission';
const WALLET_REGISTRATION_ACTIVATE_PATH = '/wallets/register/activate';
const WALLET_REGISTRATION_NEAR_PROVISIONING_PATH = '/wallets/register/near-provisioning';
/** Managed environment id header for Router API `api_credentials` auth. */
const ROUTER_API_ENVIRONMENT_ID_HEADER = 'X-Seams-Environment-Id';

/**
 * Preflights the routes that a registration calls after setup, and the routes
 * of a NEAR wallet's first signature. Setup and the authenticator prompt run
 * meanwhile, so each later request starts without that exchange.
 */
export function prewarmWalletRegistrationRoutes(input: {
  relayerUrl: string;
  nearEd25519: boolean;
  evmFamilyEcdsa: boolean;
}): void {
  const paths: string[] = [WALLET_REGISTRATION_RESPOND_PATH];
  if (input.evmFamilyEcdsa) paths.push(WALLET_REGISTRATION_ACTIVATE_PATH);
  if (input.nearEd25519) {
    if (input.evmFamilyEcdsa) paths.push(WALLET_REGISTRATION_NEAR_ADMISSION_PATH);
    paths.push(
      ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1,
      WALLET_REGISTRATION_NEAR_PROVISIONING_PATH,
      ROUTER_AB_ED25519_NORMAL_SIGNING_PREPARE_PATH,
      ROUTER_AB_ED25519_NORMAL_SIGNING_PATH,
    );
  }
  prewarmRelayerPreflights(input.relayerUrl, paths);
}

function utf8Bytes(value: string): number {
  try {
    return new TextEncoder().encode(String(value || '')).length;
  } catch {
    return String(value || '').length;
  }
}

function registrationBenchmarkDiagnosticsEnabled(): boolean {
  try {
    return (
      (globalThis as { __SEAMS_REGISTRATION_BENCHMARK_DIAGNOSTICS?: unknown })
        .__SEAMS_REGISTRATION_BENCHMARK_DIAGNOSTICS === true
    );
  } catch {
    return false;
  }
}

function collectPayloadSizeBreakdown(input: {
  value: unknown;
  out: Record<string, number>;
  path: string;
  depth: number;
}): void {
  if (!input.value || typeof input.value !== 'object' || Array.isArray(input.value)) return;
  if (Object.keys(input.out).length >= ROUTE_PAYLOAD_BREAKDOWN_MAX_FIELDS) return;
  for (const [key, entry] of Object.entries(input.value as Record<string, unknown>)) {
    if (Object.keys(input.out).length >= ROUTE_PAYLOAD_BREAKDOWN_MAX_FIELDS) return;
    const fieldPath = input.path ? `${input.path}.${key}` : key;
    if (typeof entry === 'string') {
      input.out[`${fieldPath}Bytes`] = utf8Bytes(entry);
    } else if (Array.isArray(entry)) {
      input.out[`${fieldPath}Count`] = entry.length;
    } else if (input.depth > 0 && entry && typeof entry === 'object') {
      collectPayloadSizeBreakdown({
        value: entry,
        out: input.out,
        path: fieldPath,
        depth: input.depth - 1,
      });
    }
  }
}

function payloadSizeBreakdown(value: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  collectPayloadSizeBreakdown({
    value,
    out,
    path: '',
    depth: ROUTE_PAYLOAD_BREAKDOWN_MAX_DEPTH,
  });
  return out;
}

function parseJsonText(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** The server's answers for a registration that can never complete, also not with a retry. */
const ENDED_REGISTRATION_CODES: readonly unknown[] = [
  'registration_expired',
  'registration_cancelled',
  'registration_used',
  // The signed setup expired, or its key is gone.
  'invalid_grant',
];

/** The server's code of a refused request. */
export function registrationErrorCode(error: unknown): unknown {
  return readParsedJsonField(error, 'code');
}

function isEndedRegistrationError(error: unknown): boolean {
  return ENDED_REGISTRATION_CODES.includes(registrationErrorCode(error));
}

function readParsedJsonField(value: unknown, field: string): unknown {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return Reflect.get(value, field);
}

async function readResponseText(response: Response): Promise<string> {
  try {
    return await response.text();
  } catch {
    return '{}';
  }
}

async function postJson(args: {
  relayerUrl: string;
  path: string;
  body: unknown;
  headers?: Record<string, string>;
  /**
   * Receives the raw `Server-Timing` response header when the Gateway sends
   * one. Diagnostics only: never awaited, never allowed to throw into the
   * request, and null whenever the header is absent or unexposed by CORS.
   */
  onServerTiming?: (header: string | null) => void;
}): Promise<unknown> {
  const startedAt = Date.now();
  const requestBody = JSON.stringify(args.body);
  const response = await fetch(
    `${normalizeRelayerBaseUrl(args.relayerUrl, { trim: false })}${args.path}`,
    buildRelayerJsonPostRequestInit({
      headers: {
        ...args.headers,
        [WALLET_MANAGEMENT_PROTOCOL_HEADER]: WALLET_MANAGEMENT_PROTOCOL_VERSION,
      },
      body: args.body,
      bodyJson: requestBody,
    }),
  );
  if (args.onServerTiming) {
    try {
      args.onServerTiming(response.headers.get('Server-Timing'));
    } catch {
      // Diagnostics must never change registration behavior.
    }
  }
  const responseText = await readResponseText(response);
  const data = parseJsonText(responseText);
  if (registrationBenchmarkDiagnosticsEnabled()) {
    console.info(REGISTRATION_ROUTE_PAYLOAD_DIAGNOSTICS_LABEL, {
      path: args.path,
      status: response.status,
      requestBytes: utf8Bytes(requestBody),
      requestSizeBreakdown: payloadSizeBreakdown(args.body),
      responseBytes: utf8Bytes(responseText),
      responseSizeBreakdown: payloadSizeBreakdown(data),
      totalMs: Date.now() - startedAt,
    });
  }
  if (!response.ok || readParsedJsonField(data, 'ok') === false) {
    // The server's code, such as `production_paused`, reaches the caller unchanged.
    const code = String(readParsedJsonField(data, 'code') || '').trim();
    const message = String(
      readParsedJsonField(data, 'message') ||
        readParsedJsonField(data, 'error') ||
        code ||
        `HTTP ${response.status}`,
    );
    throw Object.assign(new Error(message), code ? { code } : {});
  }
  return data;
}

type FundImplicitNearAccountForTestingResponse =
  | {
      ok: true;
      walletId: string;
      nearAccountId: string;
      fundedAmountYocto: string;
      transactionHash?: string;
      message?: string;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

const FUND_IMPLICIT_NEAR_SUCCESS_REQUIRED_FIELDS = [
  'ok',
  'walletId',
  'nearAccountId',
  'fundedAmountYocto',
] as const;
const FUND_IMPLICIT_NEAR_SUCCESS_OPTIONAL_FIELDS = ['transactionHash', 'message'] as const;
const FUND_IMPLICIT_NEAR_FAILURE_FIELDS = ['ok', 'code', 'message'] as const;

function requireFundImplicitNearResponseObject(value: unknown, label: string): object {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value;
}

function assertFundImplicitNearResponseFields(
  value: object,
  requiredFields: readonly string[],
  optionalFields: readonly string[],
  label: string,
): void {
  const allowedFields = new Set([...requiredFields, ...optionalFields]);
  const actualFields = Object.keys(value);
  if (actualFields.some((field) => !allowedFields.has(field))) {
    throw new Error(`${label} contains unexpected fields`);
  }
  for (const field of requiredFields) {
    if (!actualFields.includes(field)) {
      throw new Error(`${label}.${field} is required`);
    }
  }
}

function readFundImplicitNearResponseField(value: object, field: string): unknown {
  return Reflect.get(value, field);
}

function requireFundImplicitNearResponseString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`${field} must be a non-empty string`);
  }
  return value.trim();
}

function requireFundImplicitNearOptionalString(value: unknown, field: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') throw new Error(`${field} must be a string`);
  return value;
}

function parseFundImplicitNearAccountForTestingResponse(
  value: unknown,
): FundImplicitNearAccountForTestingResponse {
  const response = requireFundImplicitNearResponseObject(
    value,
    'fund implicit NEAR account response',
  );
  const ok = readFundImplicitNearResponseField(response, 'ok');
  if (ok === true) {
    assertFundImplicitNearResponseFields(
      response,
      FUND_IMPLICIT_NEAR_SUCCESS_REQUIRED_FIELDS,
      FUND_IMPLICIT_NEAR_SUCCESS_OPTIONAL_FIELDS,
      'fund implicit NEAR account success response',
    );
    const walletIdResult = parseWalletId(readFundImplicitNearResponseField(response, 'walletId'));
    if (!walletIdResult.ok) throw new Error('fund implicit NEAR account walletId is invalid');
    const nearAccountIdResult = parseImplicitNearAccountId(
      readFundImplicitNearResponseField(response, 'nearAccountId'),
    );
    if (!nearAccountIdResult.ok) {
      throw new Error('fund implicit NEAR account nearAccountId is invalid');
    }
    const transactionHash = requireFundImplicitNearOptionalString(
      readFundImplicitNearResponseField(response, 'transactionHash'),
      'fund implicit NEAR account transactionHash',
    );
    const message = requireFundImplicitNearOptionalString(
      readFundImplicitNearResponseField(response, 'message'),
      'fund implicit NEAR account message',
    );
    return {
      ok: true,
      walletId: walletIdResult.value,
      nearAccountId: nearAccountIdResult.value,
      fundedAmountYocto: requireFundImplicitNearResponseString(
        readFundImplicitNearResponseField(response, 'fundedAmountYocto'),
        'fund implicit NEAR account fundedAmountYocto',
      ),
      ...(transactionHash === undefined ? {} : { transactionHash }),
      ...(message === undefined ? {} : { message }),
    };
  }
  if (ok === false) {
    assertFundImplicitNearResponseFields(
      response,
      FUND_IMPLICIT_NEAR_FAILURE_FIELDS,
      [],
      'fund implicit NEAR account failure response',
    );
    return {
      ok: false,
      code: requireFundImplicitNearResponseString(
        readFundImplicitNearResponseField(response, 'code'),
        'fund implicit NEAR account code',
      ),
      message: requireFundImplicitNearResponseString(
        readFundImplicitNearResponseField(response, 'message'),
        'fund implicit NEAR account message',
      ),
    };
  }
  throw new Error('fund implicit NEAR account response has an invalid ok discriminator');
}

export async function fundImplicitNearAccountForTesting(args: {
  relayerUrl: string;
  walletId: WalletId | string;
  nearAccountId: string;
  nearPublicKeyStr: string;
  walletSessionToken: string;
}): Promise<FundImplicitNearAccountForTestingResponse> {
  const walletId = String(args.walletId || '').trim();
  const nearAccountId = String(args.nearAccountId || '').trim();
  const nearPublicKeyStr = String(args.nearPublicKeyStr || '').trim();
  const walletSessionToken = String(args.walletSessionToken || '').trim();
  if (!walletId) throw new Error('walletId is required for implicit NEAR account funding');
  if (!nearAccountId) {
    throw new Error('nearAccountId is required for implicit NEAR account funding');
  }
  if (!nearPublicKeyStr) {
    throw new Error('nearPublicKeyStr is required for implicit NEAR account funding');
  }
  if (!walletSessionToken) {
    throw new Error('walletSessionToken is required for implicit NEAR account funding');
  }
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/near/implicit-account/fund`,
    headers: buildBearerAuthorizationHeader({
      token: walletSessionToken,
      missingMessage: 'walletSessionToken is required for implicit NEAR account funding',
    }),
    body: {
      nearAccountId,
      nearPublicKeyStr,
    },
  });
  return parseFundImplicitNearAccountForTestingResponse(response);
}

export type RegistrationPreparationId = string & { readonly __brand: 'RegistrationPreparationId' };

export function registrationPreparationIdFromString(value: string): RegistrationPreparationId {
  const normalized = String(value || '').trim();
  if (!normalized) {
    throw new Error('Registration preparation id is required');
  }
  return normalized as RegistrationPreparationId;
}

export type WalletRegistrationEcdsaPreparePayload = {
  kind: 'evm_family_ecdsa_keygen';
  chainTargets: readonly [ThresholdEcdsaChainTarget, ...ThresholdEcdsaChainTarget[]];
  prepare: WalletRegistrationEcdsaPrepareContext;
  strictRegistration: RouterAbEcdsaRegistrationRequestFactsV1;
};

const WALLET_REGISTRATION_ECDSA_PREPARE_FIELDS = [
  'formatVersion',
  'walletId',
  'evmFamilySigningKeySlotId',
  'ecdsaThresholdKeyId',
  'signingRootId',
  'signingRootVersion',
  'keyScope',
  'relayerKeyId',
  'registrationPreparationId',
  'requestId',
  'thresholdSessionId',
  'ttlMs',
  'remainingUses',
  'participantIds',
  'runtimePolicyScope',
] as const;

type WalletRegistrationSetupChainTarget =
  | {
      kind: 'evm';
      namespace: 'eip155';
      chainId: number;
      networkSlug?: string;
    }
  | {
      kind: 'tempo';
      chainId: number;
      networkSlug?: string;
    };

export type WalletRegistrationSetupEcdsaPreparePayload = Omit<
  WalletRegistrationEcdsaPreparePayload,
  'chainTargets'
> & {
  chainTargets: readonly [
    WalletRegistrationSetupChainTarget,
    ...WalletRegistrationSetupChainTarget[],
  ];
};

type WalletRegistrationStartResponseBase = {
  ok: true;
  registrationCeremonyId: string;
  intent: RegistrationIntentV1;
  registrationDiagnostics?: WalletRegistrationRouteDiagnostics;
};

export type WalletRegistrationStartResponse = WalletRegistrationStartResponseBase &
  (
    | {
        kind: 'near_ed25519';
        ed25519: WalletRegistrationEd25519YaoStart;
        ecdsa?: never;
      }
    | {
        kind: 'evm_family_ecdsa';
        ecdsa: WalletRegistrationEcdsaPreparePayload;
        ed25519?: never;
      }
    | {
        kind: 'near_ed25519_and_evm_family_ecdsa';
        ed25519: WalletRegistrationEd25519YaoStart;
        ecdsa: WalletRegistrationEcdsaPreparePayload;
      }
  );

/** `signedSetup` is opaque to the client: it is carried to routes 2 and 3 and
 * echoed verbatim, never parsed. `registrationIntentDigestB64u` is the
 * challenge the WebAuthn create must sign.
 */
type WalletRegistrationSetupSuccessBase = {
  readonly home: WalletSessionHome;
  ok: true;
  registrationCeremonyId: string;
  walletId: WalletId;
  walletAuthMethodId: WalletAuthMethodId;
  registrationIntentDigestB64u: string;
  intent: RegistrationIntentV1;
  signedSetup: string;
};

/**
 * What setup says about the Yao admission of an Ed25519-only plan.
 *
 * `described` holds the admission that respond will issue. Nothing is
 * admitted yet: the client only prepares its protocol inputs from it while
 * the user answers the passkey prompt, and sends them with the proof.
 * `after_proof` means that respond is the first to state the admission.
 */
export type WalletRegistrationSetupEd25519Admission =
  | {
      readonly status: 'described';
      readonly admissionRequest: WalletRegistrationEd25519YaoStart['admissionRequest'];
      readonly admissionReceipt: RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
    }
  | {
      readonly status: 'after_proof';
      readonly admissionRequest?: never;
      readonly admissionReceipt?: never;
    };

export type WalletRegistrationSetupSuccessV2 =
  | (WalletRegistrationSetupSuccessBase & {
      kind: 'evm_family_ecdsa' | 'near_ed25519_and_evm_family_ecdsa';
      ecdsa: WalletRegistrationSetupEcdsaPreparePayload;
      ed25519?: never;
    })
  | (WalletRegistrationSetupSuccessBase & {
      kind: 'near_ed25519';
      ecdsa?: never;
      ed25519: WalletRegistrationSetupEd25519Admission;
    });

export type WalletRegistrationSetupResponseV2 =
  | WalletRegistrationSetupSuccessV2
  | { ok: false; code: string; message: string; retryAfterMs?: number };

function requireWalletRegistrationResponseObject(args: {
  responseName: string;
  field: string;
  value: unknown;
}): object {
  if (args.value === null || typeof args.value !== 'object' || Array.isArray(args.value)) {
    throw new Error(`${args.responseName} response missing ${args.field}`);
  }
  return args.value;
}

function readWalletRegistrationResponseField(
  record: object,
  field: string,
  label: string,
): unknown {
  if (!Object.keys(record).includes(field)) {
    throw new Error(`${label} is missing ${field}`);
  }
  return Reflect.get(record, field);
}

function readOptionalWalletRegistrationResponseField(
  record: object,
  field: string,
  _label: string,
): unknown {
  if (!Object.keys(record).includes(field)) return undefined;
  return Reflect.get(record, field);
}

function assertWalletRegistrationResponseKeys(
  record: object,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!allowedSet.has(key)) throw new Error(`${label} contains unexpected ${key}`);
  }
}

function requireWalletRegistrationResponseArray(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new Error(`${label} must be an array`);
  }
  return value;
}

function hasWalletRegistrationResponseField(record: object, field: string): boolean {
  return Object.keys(record).includes(field);
}

function requireWalletRegistrationSetupString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error(`${label} must be a non-empty canonical string`);
  }
  return value;
}

function requireWalletRegistrationSetupSafeInteger(
  value: unknown,
  label: string,
  minimum: number,
): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum) {
    throw new Error(`${label} must be a safe integer`);
  }
  return value;
}

function readWalletRegistrationSetupString(record: object, field: string, label: string): string {
  return requireWalletRegistrationSetupString(
    readWalletRegistrationResponseField(record, field, label),
    `${label}.${field}`,
  );
}

function readWalletRegistrationSetupOptionalString(
  record: object,
  field: string,
  label: string,
): string | undefined {
  if (!hasWalletRegistrationResponseField(record, field)) return undefined;
  return requireWalletRegistrationSetupString(
    readWalletRegistrationResponseField(record, field, label),
    `${label}.${field}`,
  );
}

function readWalletRegistrationSetupSafeInteger(
  record: object,
  field: string,
  label: string,
  minimum: number,
): number {
  return requireWalletRegistrationSetupSafeInteger(
    readWalletRegistrationResponseField(record, field, label),
    `${label}.${field}`,
    minimum,
  );
}

function parseWalletRegistrationSetupParticipantIds(
  value: unknown,
  label: string,
): readonly number[] {
  const values = requireWalletRegistrationResponseArray(value, label);
  if (values.length === 0) throw new Error(`${label} must not be empty`);
  const participantIds: number[] = [];
  for (let index = 0; index < values.length; index += 1) {
    participantIds.push(
      requireWalletRegistrationSetupSafeInteger(values[index], `${label}[${index}]`, 1),
    );
  }
  return participantIds;
}

function parseWalletRegistrationSetupParticipantPair(
  value: unknown,
  label: string,
): readonly [number, number] {
  const participantIds = parseWalletRegistrationSetupParticipantIds(value, label);
  if (participantIds.length !== 2 || participantIds[0] !== 1 || participantIds[1] !== 2) {
    throw new Error(`${label} must be [1, 2]`);
  }
  return [1, 2];
}

function parseWalletRegistrationSetupRuntimePolicyScope(
  value: unknown,
  responseName: string,
  requireSigningRootVersion = false,
): RegistrationIntentV1['runtimePolicyScope'] {
  if (value === undefined) return undefined;
  const scopeName = `${responseName} runtimePolicyScope`;
  const scope = requireWalletRegistrationResponseObject({
    responseName: scopeName,
    field: 'value',
    value,
  });
  assertWalletRegistrationResponseKeys(
    scope,
    ['orgId', 'projectId', 'envId', 'signingRootVersion'],
    scopeName,
  );
  const signingRootVersion = readWalletRegistrationSetupOptionalString(
    scope,
    'signingRootVersion',
    scopeName,
  );
  if (requireSigningRootVersion && signingRootVersion === undefined) {
    throw new Error(`${scopeName}.signingRootVersion is required`);
  }
  const base = {
    orgId: readWalletRegistrationSetupString(scope, 'orgId', scopeName),
    projectId: readWalletRegistrationSetupString(scope, 'projectId', scopeName),
    envId: readWalletRegistrationSetupString(scope, 'envId', scopeName),
  };
  return signingRootVersion === undefined
    ? base
    : {
        ...base,
        signingRootVersion,
      };
}

function parseWalletRegistrationSetupPrepareRuntimePolicyScope(
  value: unknown,
  responseName: string,
): ThresholdRuntimePolicyScope {
  const runtimePolicyScope = parseWalletRegistrationSetupRuntimePolicyScope(
    value,
    responseName,
    true,
  );
  if (!runtimePolicyScope || runtimePolicyScope.signingRootVersion === undefined) {
    throw new Error(`${responseName} runtimePolicyScope is invalid`);
  }
  return {
    orgId: runtimePolicyScope.orgId,
    projectId: runtimePolicyScope.projectId,
    envId: runtimePolicyScope.envId,
    signingRootVersion: runtimePolicyScope.signingRootVersion,
  };
}

function parseWalletRegistrationSetupAuthMethod(value: unknown): RegistrationAuthMethodInput {
  const responseName = 'Wallet registration setup intent authMethod';
  const authMethod = requireWalletRegistrationResponseObject({
    responseName,
    field: 'value',
    value,
  });
  const kind = readWalletRegistrationSetupString(authMethod, 'kind', responseName);
  switch (kind) {
    case 'passkey': {
      assertWalletRegistrationResponseKeys(
        authMethod,
        ['kind', 'rpId', 'authenticatorOptions'],
        responseName,
      );
      const rpId = parseWebAuthnRpId(
        readWalletRegistrationSetupString(authMethod, 'rpId', responseName),
      );
      if (!rpId.ok) throw new Error(`${responseName}.rpId is invalid`);
      if (!hasWalletRegistrationResponseField(authMethod, 'authenticatorOptions')) {
        break;
      }
      if (
        readWalletRegistrationResponseField(authMethod, 'authenticatorOptions', responseName) ===
        undefined
      ) {
        throw new Error(`${responseName}.authenticatorOptions must be defined when present`);
      }
      break;
    }
    case 'email_otp': {
      const proofKind = readWalletRegistrationSetupString(authMethod, 'proofKind', responseName);
      switch (proofKind) {
        case 'account': {
          assertWalletRegistrationResponseKeys(
            authMethod,
            ['kind', 'proofKind', 'email', 'providerSubject'],
            responseName,
          );
          readWalletRegistrationSetupString(authMethod, 'email', responseName);
          readWalletRegistrationSetupString(authMethod, 'providerSubject', responseName);
          break;
        }
        case 'otp_challenge': {
          assertWalletRegistrationResponseKeys(
            authMethod,
            ['kind', 'proofKind', 'email', 'providerSubject', 'otpCode', 'challengeId'],
            responseName,
          );
          readWalletRegistrationSetupOptionalString(authMethod, 'challengeId', responseName);
          readWalletRegistrationSetupString(authMethod, 'email', responseName);
          readWalletRegistrationSetupString(authMethod, 'providerSubject', responseName);
          readWalletRegistrationSetupString(authMethod, 'otpCode', responseName);
          break;
        }
        case 'google_sso_registration': {
          assertWalletRegistrationResponseKeys(
            authMethod,
            [
              'kind',
              'proofKind',
              'email',
              'providerSubject',
              'googleEmailOtpRegistrationAttemptId',
              'googleEmailOtpRegistrationOfferId',
              'googleEmailOtpRegistrationCandidateId',
            ],
            responseName,
          );
          readWalletRegistrationSetupString(authMethod, 'email', responseName);
          readWalletRegistrationSetupString(authMethod, 'providerSubject', responseName);
          readWalletRegistrationSetupString(
            authMethod,
            'googleEmailOtpRegistrationAttemptId',
            responseName,
          );
          readWalletRegistrationSetupString(
            authMethod,
            'googleEmailOtpRegistrationOfferId',
            responseName,
          );
          readWalletRegistrationSetupString(
            authMethod,
            'googleEmailOtpRegistrationCandidateId',
            responseName,
          );
          break;
        }
        default:
          throw new Error(`${responseName}.proofKind is invalid`);
      }
      break;
    }
    default:
      throw new Error(`${responseName}.kind is invalid`);
  }
  const normalized = normalizeRegistrationAuthMethodInput(value);
  if (!normalized) throw new Error(`${responseName} is invalid`);
  return normalized;
}

function parseWalletRegistrationSetupNearAccountProvisioning(
  value: unknown,
): RegistrationNearAccountProvisioning {
  const responseName = 'Wallet registration setup intent accountProvisioning';
  const provisioning = requireWalletRegistrationResponseObject({
    responseName,
    field: 'value',
    value,
  });
  const kind = readWalletRegistrationSetupString(provisioning, 'kind', responseName);
  switch (kind) {
    case 'implicit_account':
      assertWalletRegistrationResponseKeys(provisioning, ['kind', 'accountIdSource'], responseName);
      if (
        readWalletRegistrationSetupString(provisioning, 'accountIdSource', responseName) !==
        'ed25519_public_key'
      ) {
        throw new Error(`${responseName}.accountIdSource is invalid`);
      }
      return { kind, accountIdSource: 'ed25519_public_key' };
    case 'sponsored_named_account': {
      assertWalletRegistrationResponseKeys(
        provisioning,
        ['kind', 'requestedAccountId', 'sponsor'],
        responseName,
      );
      if (readWalletRegistrationSetupString(provisioning, 'sponsor', responseName) !== 'relayer') {
        throw new Error(`${responseName}.sponsor is invalid`);
      }
      const requestedAccountId = parseNamedNearAccountId(
        readWalletRegistrationSetupString(provisioning, 'requestedAccountId', responseName),
      );
      if (!requestedAccountId.ok) throw new Error(`${responseName}.requestedAccountId is invalid`);
      return { kind, requestedAccountId: requestedAccountId.value, sponsor: 'relayer' };
    }
    default:
      throw new Error(`${responseName}.kind is invalid`);
  }
}

function sameWalletRegistrationSetupChainTarget(
  left: WalletRegistrationSetupChainTarget,
  right: WalletRegistrationSetupChainTarget,
): boolean {
  switch (left.kind) {
    case 'evm':
      return (
        right.kind === 'evm' &&
        left.namespace === right.namespace &&
        left.chainId === right.chainId &&
        left.networkSlug === right.networkSlug
      );
    case 'tempo':
      return (
        right.kind === 'tempo' &&
        left.chainId === right.chainId &&
        left.networkSlug === right.networkSlug
      );
    default:
      return assertNeverWalletRegistrationSetupChainTarget(left);
  }
}

function assertNeverWalletRegistrationSetupChainTarget(value: never): never {
  throw new Error(`Unsupported wallet registration setup chain target: ${String(value)}`);
}

function parseWalletRegistrationSetupEcdsaChainTarget(
  value: unknown,
  responseName: string,
): WalletRegistrationSetupChainTarget {
  const target = requireWalletRegistrationResponseObject({
    responseName,
    field: 'chainTarget',
    value,
  });
  const kind = readWalletRegistrationSetupString(target, 'kind', responseName);
  switch (kind) {
    case 'evm': {
      assertWalletRegistrationResponseKeys(
        target,
        ['kind', 'namespace', 'chainId', 'networkSlug'],
        responseName,
      );
      if (readWalletRegistrationSetupString(target, 'namespace', responseName) !== 'eip155') {
        throw new Error(`${responseName}.namespace is invalid`);
      }
      const chainId = readWalletRegistrationSetupSafeInteger(target, 'chainId', responseName, 1);
      const networkSlug = readWalletRegistrationSetupOptionalString(
        target,
        'networkSlug',
        responseName,
      );
      return networkSlug === undefined
        ? { kind, namespace: 'eip155', chainId }
        : { kind, namespace: 'eip155', chainId, networkSlug };
    }
    case 'tempo': {
      assertWalletRegistrationResponseKeys(
        target,
        ['kind', 'chainId', 'networkSlug'],
        responseName,
      );
      const chainId = readWalletRegistrationSetupSafeInteger(target, 'chainId', responseName, 1);
      const networkSlug = readWalletRegistrationSetupOptionalString(
        target,
        'networkSlug',
        responseName,
      );
      return networkSlug === undefined ? { kind, chainId } : { kind, chainId, networkSlug };
    }
    default:
      throw new Error(`${responseName}.kind is invalid`);
  }
}

function normalizeWalletRegistrationSetupEcdsaChainTarget(
  value: unknown,
): WalletRegistrationSetupChainTarget | null {
  try {
    return parseWalletRegistrationSetupEcdsaChainTarget(value, 'Wallet registration setup intent');
  } catch {
    return null;
  }
}

function parseWalletRegistrationSetupSignerRequest(value: unknown): RegistrationSignerRequest {
  const responseName = 'Wallet registration setup intent signer';
  const signer = requireWalletRegistrationResponseObject({
    responseName,
    field: 'value',
    value,
  });
  const kind = readWalletRegistrationSetupString(signer, 'kind', responseName);
  switch (kind) {
    case 'near_ed25519':
      assertWalletRegistrationResponseKeys(
        signer,
        ['kind', 'accountProvisioning', 'signerSlot', 'participantIds', 'derivationVersion'],
        responseName,
      );
      if (
        readWalletRegistrationSetupSafeInteger(signer, 'derivationVersion', responseName, 1) !== 1
      ) {
        throw new Error(`${responseName}.derivationVersion is invalid`);
      }
      return {
        kind,
        accountProvisioning: parseWalletRegistrationSetupNearAccountProvisioning(
          readWalletRegistrationResponseField(signer, 'accountProvisioning', responseName),
        ),
        signerSlot: readWalletRegistrationSetupSafeInteger(signer, 'signerSlot', responseName, 1),
        participantIds: parseWalletRegistrationSetupParticipantIds(
          readWalletRegistrationResponseField(signer, 'participantIds', responseName),
          `${responseName}.participantIds`,
        ),
        derivationVersion: 1,
      };
    case 'evm_family_ecdsa': {
      assertWalletRegistrationResponseKeys(
        signer,
        ['kind', 'participantIds', 'chainTargets'],
        responseName,
      );
      const chainTargets = requireWalletRegistrationResponseArray(
        readWalletRegistrationResponseField(signer, 'chainTargets', responseName),
        `${responseName}.chainTargets`,
      );
      if (chainTargets.length === 0)
        throw new Error(`${responseName}.chainTargets must not be empty`);
      const parsedChainTargets: WalletRegistrationSetupChainTarget[] = [];
      for (const chainTarget of chainTargets) {
        const parsed = parseWalletRegistrationSetupEcdsaChainTarget(
          chainTarget,
          `${responseName}.chainTargets`,
        );
        if (
          parsedChainTargets.some((existing) =>
            sameWalletRegistrationSetupChainTarget(existing, parsed),
          )
        ) {
          throw new Error(`${responseName}.chainTargets contains a duplicate target`);
        }
        parsedChainTargets.push(parsed);
      }
      return {
        kind,
        participantIds: parseWalletRegistrationSetupParticipantIds(
          readWalletRegistrationResponseField(signer, 'participantIds', responseName),
          `${responseName}.participantIds`,
        ),
        chainTargets: parsedChainTargets,
      };
    }
    default:
      throw new Error(`${responseName}.kind is invalid`);
  }
}

function parseWalletRegistrationSetupSignerSelection(
  value: unknown,
): RegistrationSignerSetSelection {
  const responseName = 'Wallet registration setup intent signerSelection';
  const selection = requireWalletRegistrationResponseObject({
    responseName,
    field: 'value',
    value,
  });
  assertWalletRegistrationResponseKeys(selection, ['kind', 'signers'], responseName);
  if (readWalletRegistrationSetupString(selection, 'kind', responseName) !== 'signer_set') {
    throw new Error(`${responseName}.kind is invalid`);
  }
  const rawSigners = requireWalletRegistrationResponseArray(
    readWalletRegistrationResponseField(selection, 'signers', responseName),
    `${responseName}.signers`,
  );
  if (rawSigners.length === 0) throw new Error(`${responseName}.signers must not be empty`);
  const signers: RegistrationSignerRequest[] = [];
  for (const rawSigner of rawSigners)
    signers.push(parseWalletRegistrationSetupSignerRequest(rawSigner));
  return { kind: 'signer_set', signers };
}

function parseWalletRegistrationSetupIntent(value: unknown): RegistrationIntentV1 {
  const responseName = 'Wallet registration setup intent';
  const intent = requireWalletRegistrationResponseObject({
    responseName,
    field: 'intent',
    value,
  });
  assertWalletRegistrationResponseKeys(
    intent,
    [
      'version',
      'completion',
      'walletId',
      'authMethod',
      'signerSelection',
      'foundingWalletAuthMethodId',
      'runtimePolicyScope',
      'walletSessionBudget',
      'nonceB64u',
    ],
    responseName,
  );
  if (
    readWalletRegistrationSetupString(intent, 'version', responseName) !== 'registration_intent_v1'
  ) {
    throw new Error(`${responseName}.version is invalid`);
  }
  const completion = readWalletRegistrationSetupString(intent, 'completion', responseName);
  if (completion !== 'wallet_session' && completion !== 'owner_operations') throw new Error('Invalid registration completion');
  const walletIdValue = readWalletRegistrationSetupString(intent, 'walletId', responseName);
  const walletId = parseWalletId(walletIdValue);
  if (!walletId.ok) throw new Error(`${responseName}.walletId is invalid`);
  const foundingWalletAuthMethodIdValue = readWalletRegistrationSetupString(
    intent,
    'foundingWalletAuthMethodId',
    responseName,
  );
  const foundingWalletAuthMethodId = parseWalletAuthMethodId(foundingWalletAuthMethodIdValue);
  if (!foundingWalletAuthMethodId.ok) {
    throw new Error(`${responseName}.foundingWalletAuthMethodId is invalid`);
  }
  const authMethod = parseWalletRegistrationSetupAuthMethod(
    readWalletRegistrationResponseField(intent, 'authMethod', responseName),
  );
  const signerSelection = parseWalletRegistrationSetupSignerSelection(
    readWalletRegistrationResponseField(intent, 'signerSelection', responseName),
  );
  const runtimePolicyScope = parseWalletRegistrationSetupRuntimePolicyScope(
    readOptionalWalletRegistrationResponseField(intent, 'runtimePolicyScope', responseName),
    responseName,
  );
  const walletSessionBudget = parseOptionalWalletSessionBudget(
    readOptionalWalletRegistrationResponseField(intent, 'walletSessionBudget', responseName),
    `${responseName}.walletSessionBudget`,
  );
  const nonceB64u = readWalletRegistrationSetupString(intent, 'nonceB64u', responseName);
  // An optional field is absent, not undefined, so the intent digest stays the same.
  return {
    version: 'registration_intent_v1',
    completion,
    walletId: walletId.value,
    authMethod,
    signerSelection,
    foundingWalletAuthMethodId: foundingWalletAuthMethodId.value,
    ...(runtimePolicyScope === undefined ? {} : { runtimePolicyScope }),
    ...(walletSessionBudget ? { walletSessionBudget } : {}),
    nonceB64u,
  };
}

function parseWalletAddSignerEcdsaRespondResponse(
  value: unknown,
): WalletAddSignerEcdsaRespondResponse {
  const responseName = 'Wallet add-signer ECDSA derivation';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'response',
    value,
  });
  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'addSignerCeremonyId', 'ecdsa'],
    `${responseName} response`,
  );
  if (readWalletRegistrationResponseField(response, 'ok', `${responseName} response`) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const ecdsa = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa',
    value: readWalletRegistrationResponseField(response, 'ecdsa', `${responseName} response`),
  });
  assertWalletRegistrationResponseKeys(
    ecdsa,
    ['kind', 'strictResult'],
    `${responseName} response ecdsa`,
  );
  if (
    readWalletRegistrationResponseField(ecdsa, 'kind', `${responseName} response ecdsa`) !==
    'router_ab_ecdsa_registration_forwarded_v1'
  ) {
    throw new Error(`${responseName} response kind is invalid`);
  }
  return {
    ok: true,
    addSignerCeremonyId: requireResponseString({
      responseName,
      field: 'addSignerCeremonyId',
      value: readWalletRegistrationResponseField(response, 'addSignerCeremonyId', responseName),
    }),
    ecdsa: {
      kind: 'router_ab_ecdsa_registration_forwarded_v1',
      strictResult: parseRouterAbEcdsaStrictForwardedRegistrationResponseV1(
        readWalletRegistrationResponseField(
          ecdsa,
          'strictResult',
          `${responseName} response ecdsa`,
        ),
      ),
    },
  };
}

function parseWalletAddSignerEcdsaActivationResponse(
  value: unknown,
): WalletAddSignerEcdsaActivationResponse {
  const responseName = 'Wallet add-signer ECDSA activation';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'response',
    value,
  });
  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'addSignerCeremonyId', 'ecdsa'],
    `${responseName} response`,
  );
  if (readWalletRegistrationResponseField(response, 'ok', `${responseName} response`) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const ecdsa = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa',
    value: readWalletRegistrationResponseField(response, 'ecdsa', `${responseName} response`),
  });
  assertWalletRegistrationResponseKeys(
    ecdsa,
    ['kind', 'activation', 'bootstrap'],
    `${responseName} response ecdsa`,
  );
  if (
    readWalletRegistrationResponseField(ecdsa, 'kind', `${responseName} response ecdsa`) !==
    'router_ab_ecdsa_registration_activated_v1'
  ) {
    throw new Error(`${responseName} response kind is invalid`);
  }
  return {
    ok: true,
    addSignerCeremonyId: requireResponseString({
      responseName,
      field: 'addSignerCeremonyId',
      value: readWalletRegistrationResponseField(response, 'addSignerCeremonyId', responseName),
    }),
    ecdsa: {
      kind: 'router_ab_ecdsa_registration_activated_v1',
      activation: parseRouterAbEcdsaRegistrationPublicActivationReceiptV1(
        readWalletRegistrationResponseField(ecdsa, 'activation', `${responseName} response ecdsa`),
      ),
      bootstrap: parseThresholdEcdsaDerivationRoleLocalBootstrapValue(
        readWalletRegistrationResponseField(ecdsa, 'bootstrap', `${responseName} response ecdsa`),
      ),
    },
  };
}

export type WalletRegistrationEd25519YaoPublicResult = WalletEd25519YaoSignerPublicResult & {
  thresholdSessionId: ThresholdEd25519SessionId;
  runtimePolicyScope: ThresholdRuntimePolicyScope;
  routerAbNormalSigning: RouterAbEd25519NormalSigningState;
};

type WalletRegistrationFinalizeResponseBase = {
  ok: true;
  walletId: WalletId;
  authority: WalletAuthAuthority;
  foundingAuthority: ActiveWalletAuthorityV1;
  foundingAuthMethod: ActiveWalletAuthMethodRecordV2;
  registrationDiagnostics?: WalletRegistrationRouteDiagnostics;
  /**
   * What became of the custody run that rode this leg, when one did. Absent
   * means no custody payload was sent — never that a sent one succeeded.
   *
   * A caller must act on anything other than `committed`: the registration
   * itself succeeded either way, so this is the only signal that the wallet's
   * seed is not yet recoverable.
   */
  walletCustody?: WalletCustodyRegistrationOutcome;
};

/**
 * The manifest the wallet's key set was registered against. Owner Wallet
 * Sessions name this digest, so the finalize that creates the key set is where
 * the client first learns it. Finalize-only: the activate leg precedes the key
 * set and has no manifest to name.
 */
type WalletRegistrationFinalizeManifest = {
  /**
   * Optional on the wire only because the activate leg's server builder does
   * not yet honor the contract that requires it; validated whenever present.
   * The NEAR provisioning completion always carries it.
   */
  custodyKeyManifestDigestB64u?: string;
};

type WalletRegistrationFinalizeResponseAuthority =
  | {
      rpId: string;
      authMethod: Extract<WalletRegistrationFinalizeAuthMethod, { kind: 'passkey' }>;
    }
  | {
      authMethod: Extract<WalletRegistrationFinalizeAuthMethod, { kind: 'email_otp' }>;
      rpId?: never;
    };

type WalletRegistrationFinalizeSignerResult = ExclusiveUnion<
  | {
      kind: 'near_ed25519';
      authorityScope: Ed25519AuthorityScope;
      accountProvisioning: RegistrationNearAccountProvisioning;
      resolvedAccount: ResolvedRegistrationNearAccount;
      ed25519: WalletRegistrationEd25519YaoPublicResult;
    }
  | {
      kind: 'evm_family_ecdsa';
      ecdsa: { walletKeys: WalletRegistrationEcdsaWalletKey[] };
    }
>;

type EmailOtpWalletRegistrationFinalizeResponse = WalletRegistrationFinalizeResponseBase &
  WalletRegistrationFinalizeManifest &
  Extract<WalletRegistrationFinalizeResponseAuthority, { authMethod: { kind: 'email_otp' } }> &
  WalletRegistrationFinalizeSignerResult;

export type WalletRegistrationFinalizeResponse =
  | (WalletRegistrationFinalizeResponseBase &
      WalletRegistrationFinalizeManifest &
      Extract<WalletRegistrationFinalizeResponseAuthority, { authMethod: { kind: 'passkey' } }> &
      WalletRegistrationFinalizeSignerResult)
  | EmailOtpWalletRegistrationFinalizeResponse;

export function isEmailOtpWalletRegistrationFinalizeResponse(
  response: WalletRegistrationFinalizeResponse,
): response is EmailOtpWalletRegistrationFinalizeResponse {
  return response.authMethod.kind === 'email_otp';
}

export type CreateAddAuthMethodIntentRequest = {
  walletId: WalletId;
  rpId: string;
  authMethod: AddAuthMethodInput;
  /**
   * Which operation is asking. Required, and part of the digest the source
   * proof signs, so a proof taken for a same-device addition cannot start a
   * linked-device ceremony.
   */
  caller: AddAuthMethodIntentCallerV1;
  /** The method of the account that becomes a method of the wallet. */
  accountMethodId?: WalletAuthMethodId;
};

function parseCreateAddAuthMethodIntentResponse(value: unknown): CreateAddAuthMethodIntentSuccess {
  const responseName = 'Wallet add-auth-method intent';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value,
  });
  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'intent', 'addAuthMethodIntentDigestB64u', 'addAuthMethodIntentGrant', 'expiresAtMs'],
    responseName,
  );
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const intent = parseAddAuthMethodIntentV1(
    readWalletRegistrationResponseField(response, 'intent', responseName),
  );
  let addAuthMethodIntentDigestB64u: string;
  try {
    addAuthMethodIntentDigestB64u = parseDigestB64u(
      readWalletRegistrationResponseField(response, 'addAuthMethodIntentDigestB64u', responseName),
    );
  } catch {
    throw new Error(`${responseName} response has invalid addAuthMethodIntentDigestB64u`);
  }
  const grantValue = readWalletRegistrationResponseField(
    response,
    'addAuthMethodIntentGrant',
    responseName,
  );
  if (typeof grantValue !== 'string' || !grantValue.trim()) {
    throw new Error(`${responseName} response is missing addAuthMethodIntentGrant`);
  }
  return {
    ok: true,
    intent,
    addAuthMethodIntentDigestB64u,
    addAuthMethodIntentGrant: addAuthMethodIntentGrantFromString(grantValue),
    expiresAtMs: requireResponseSafeInteger({
      responseName,
      field: 'expiresAtMs',
      value: readWalletRegistrationResponseField(response, 'expiresAtMs', responseName),
      minimum: 1,
    }),
  };
}

export type CreateAddSignerIntentRequest = {
  walletId: WalletId;
  rpId: string;
  signerSelection: AddSignerIntentV1['signerSelection'];
};

function parseCreateAddSignerIntentResponse(value: unknown): CreateAddSignerIntentSuccess {
  const responseName = 'Wallet add-signer intent';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value,
  });
  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'intent', 'addSignerIntentDigestB64u', 'addSignerIntentGrant', 'expiresAtMs'],
    responseName,
  );
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const intent = parseAddSignerIntentV1(
    readWalletRegistrationResponseField(response, 'intent', responseName),
  );
  let addSignerIntentDigestB64u: string;
  try {
    addSignerIntentDigestB64u = parseDigestB64u(
      readWalletRegistrationResponseField(response, 'addSignerIntentDigestB64u', responseName),
    );
  } catch {
    throw new Error(`${responseName} response has invalid addSignerIntentDigestB64u`);
  }
  const grantValue = readWalletRegistrationResponseField(
    response,
    'addSignerIntentGrant',
    responseName,
  );
  if (typeof grantValue !== 'string' || !grantValue.trim()) {
    throw new Error(`${responseName} response is missing addSignerIntentGrant`);
  }
  return {
    ok: true,
    intent,
    addSignerIntentDigestB64u,
    addSignerIntentGrant: addSignerIntentGrantFromString(grantValue),
    expiresAtMs: requireResponseSafeInteger({
      responseName,
      field: 'expiresAtMs',
      value: readWalletRegistrationResponseField(response, 'expiresAtMs', responseName),
      minimum: 1,
    }),
  };
}

export type AddSignerAuth = {
  kind: 'webauthn_assertion';
  rpId: string;
  credential: WebAuthnAuthenticationCredential;
  expectedChallengeDigestB64u: string;
};

export type AddAuthMethodAuth =
  | {
      kind: 'webauthn_assertion';
      rpId: WebAuthnRpId;
      credential: WebAuthnAuthenticationCredential;
      expectedChallengeDigestB64u: string;
    }
  | {
      /* Owner authority carried by the active owner Wallet Session. The token
         travels as the bearer credential, never in the request body; the
         server resolves every identity fact from it. */
      kind: 'wallet_session';
      walletSessionToken: string;
    }
  | ({
      /* `email_otp_to_passkey`: the source is the wallet's Email OTP
         method, proved freshly by a one-time code the server verifies against
         this addition's intent digest, or by the Auth Worker's statement for
         a code that it sent. The digest travels so the server can refuse a
         code taken for any other operation. */
      kind: 'email_otp';
      expectedChallengeDigestB64u: string;
    } & StepUpEmailCode);

export type WalletAddAuthMethodAuthority =
  { kind: 'passkey' } | { kind: 'email_otp'; proof: RegistrationEmailProof };

/**
 * Declared once in the shared package. The server mints these options, this
 * client hands them to `navigator.credentials.create`, and the linked-device
 * target preparation carries them to Device 2 — one declaration, so none of
 * the three can drift from the ceremony.
 */
import {
  parseWalletAddAuthMethodRegistrationOptions,
  type WalletAddAuthMethodRegistrationOptions,
} from '@protocol/registration/addAuthMethodRegistration';
import type { ExclusiveUnion } from '@shared/utils/variant';
export type { WalletAddAuthMethodRegistrationOptions };

export type WalletAddAuthMethodStartResponse =
  | {
      ok: true;
      addAuthMethodCeremonyId: string;
      intent: AddAuthMethodIntentV1;
      custodyEnvelope: PasskeyCustodyEnvelopeRecord;
      registration: WalletAddAuthMethodRegistrationOptions;
      /** When the ceremony itself stops being finalizable. */
      addAuthMethodCeremonyExpiresAtMs: number;
    }
  | {
      ok: true;
      addAuthMethodCeremonyId: string;
      intent: AddAuthMethodIntentV1;
      /* The Email OTP target reseals the wallet's existing seed under
         its new factor, so this branch carries the source envelope too. Only
         the created-credential options are passkey-specific. */
      custodyEnvelope: PasskeyCustodyEnvelopeRecord;
      emailOtpTargetKind: WalletAddAuthMethodEmailOtpTargetV1['kind'];
      registration?: never;
      addAuthMethodCeremonyExpiresAtMs: number;
    };

function parseWalletAddAuthMethodFinalizeResponse(
  value: unknown,
): WalletAddAuthMethodFinalizeSuccess {
  const responseName = 'Wallet add-auth-method finalize';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value,
  });
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const authMethod = requireWalletRegistrationResponseObject({
    responseName,
    field: 'authMethod',
    value: readWalletRegistrationResponseField(response, 'authMethod', responseName),
  });
  const authMethodKind = readWalletRegistrationResponseField(
    authMethod,
    'kind',
    `${responseName} authMethod`,
  );
  if (authMethodKind !== 'passkey' && authMethodKind !== 'email_otp') {
    throw new Error(`${responseName} response has invalid authMethod kind`);
  }
  const walletIdResult = parseWalletId(
    readWalletRegistrationResponseField(response, 'walletId', responseName),
  );
  if (!walletIdResult.ok) {
    throw new Error(`${responseName} response has invalid walletId`);
  }
  const authority = parseWalletAuthAuthority(
    readWalletRegistrationResponseField(response, 'authority', responseName),
  );
  if (!authority) {
    throw new Error(`${responseName} response has invalid authority`);
  }
  if (authority.walletId !== walletIdResult.value) {
    throw new Error(`${responseName} response authority wallet mismatch`);
  }

  if (authMethodKind === 'passkey') {
    assertWalletRegistrationResponseKeys(
      response,
      ['ok', 'walletId', 'authority', 'rpId', 'authMethod'],
      responseName,
    );
    assertWalletRegistrationResponseKeys(
      authMethod,
      ['kind', 'status', 'credentialIdB64u', 'credentialPublicKeyB64u', 'counter', 'device'],
      `${responseName} authMethod`,
    );
    if (readWalletRegistrationResponseField(authMethod, 'status', responseName) !== 'active') {
      throw new Error(`${responseName} response has invalid authMethod status`);
    }
    if (authority.factor.kind !== 'passkey' || authority.verifier.kind !== 'webauthn') {
      throw new Error(`${responseName} response has inconsistent passkey authority`);
    }
    const rpId = parseWebAuthnRpId(
      readWalletRegistrationResponseField(response, 'rpId', responseName),
    );
    if (!rpId.ok) {
      throw new Error(`${responseName} response has invalid rpId`);
    }
    const credentialIdB64u = parseWebAuthnCredentialIdB64u(
      readWalletRegistrationResponseField(authMethod, 'credentialIdB64u', responseName),
    );
    if (!credentialIdB64u.ok) {
      throw new Error(`${responseName} response has invalid credentialIdB64u`);
    }
    const credentialPublicKeyB64uValue = readWalletRegistrationResponseField(
      authMethod,
      'credentialPublicKeyB64u',
      responseName,
    );
    if (typeof credentialPublicKeyB64uValue !== 'string' || !credentialPublicKeyB64uValue.trim()) {
      throw new Error(`${responseName} response is missing credentialPublicKeyB64u`);
    }
    const counter = readWalletRegistrationResponseField(authMethod, 'counter', responseName);
    if (typeof counter !== 'number' || !Number.isSafeInteger(counter) || counter < 0) {
      throw new Error(`${responseName} response has invalid counter`);
    }
    const device = parseWebAuthnAuthenticatorDeviceInfo(
      readWalletRegistrationResponseField(authMethod, 'device', responseName),
    );
    if (!device) {
      throw new Error(`${responseName} response has invalid device`);
    }
    if (
      authority.factor.credentialIdB64u !== credentialIdB64u.value ||
      authority.verifier.rpId !== rpId.value
    ) {
      throw new Error(`${responseName} response passkey authority binding mismatch`);
    }
    return {
      ok: true,
      walletId: walletIdResult.value,
      authority,
      rpId: rpId.value,
      authMethod: {
        kind: 'passkey',
        status: 'active',
        credentialIdB64u: credentialIdB64u.value,
        credentialPublicKeyB64u: credentialPublicKeyB64uValue.trim(),
        counter,
        device,
      },
    };
  }

  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'walletId', 'authority', 'authMethod'],
    responseName,
  );
  assertWalletRegistrationResponseKeys(
    authMethod,
    ['kind', 'status'],
    `${responseName} authMethod`,
  );
  if (readWalletRegistrationResponseField(authMethod, 'status', responseName) !== 'active') {
    throw new Error(`${responseName} response has invalid authMethod status`);
  }
  if (
    authority.factor.kind !== 'email_otp' ||
    authority.verifier.kind !== 'email_otp_wallet_auth_method'
  ) {
    throw new Error(`${responseName} response has inconsistent email OTP authority`);
  }
  return {
    ok: true,
    walletId: walletIdResult.value,
    authority,
    authMethod: { kind: 'email_otp', status: 'active' },
  };
}

function parseWalletAddAuthMethodStartResponse(args: {
  readonly value: unknown;
  readonly expectedIntent: AddAuthMethodIntentV1;
}): WalletAddAuthMethodStartResponse {
  const responseName = 'Wallet add-auth-method start';
  const record = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value: args.value,
  });
  if (readWalletRegistrationResponseField(record, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const addAuthMethodCeremonyId = requireResponseString({
    responseName,
    field: 'addAuthMethodCeremonyId',
    value: readWalletRegistrationResponseField(record, 'addAuthMethodCeremonyId', responseName),
  });
  const intent = requireExactAddAuthMethodIntent(
    readWalletRegistrationResponseField(record, 'intent', responseName),
    args.expectedIntent,
  );
  if (args.expectedIntent.authMethod.kind === 'email_otp') {
    assertWalletRegistrationResponseKeys(
      record,
      [
        'ok',
        'addAuthMethodCeremonyId',
        'intent',
        'custodyEnvelope',
        'emailOtpTargetKind',
        'addAuthMethodCeremonyExpiresAtMs',
      ],
      responseName,
    );
    const targetKind = readWalletRegistrationResponseField(
      record,
      'emailOtpTargetKind',
      responseName,
    );
    if (targetKind !== 'existing_enrollment' && targetKind !== 'new_enrollment') {
      throw new Error(`${responseName}.emailOtpTargetKind is invalid`);
    }
    return {
      ok: true,
      addAuthMethodCeremonyId,
      intent,
      emailOtpTargetKind: targetKind,
      custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(
        readWalletRegistrationResponseField(record, 'custodyEnvelope', responseName),
      ),
      addAuthMethodCeremonyExpiresAtMs: requireResponseSafeInteger({
        responseName,
        field: 'addAuthMethodCeremonyExpiresAtMs',
        value: readWalletRegistrationResponseField(
          record,
          'addAuthMethodCeremonyExpiresAtMs',
          responseName,
        ),
        minimum: 1,
      }),
    };
  }
  assertWalletRegistrationResponseKeys(
    record,
    [
      'ok',
      'addAuthMethodCeremonyId',
      'intent',
      'custodyEnvelope',
      'registration',
      'addAuthMethodCeremonyExpiresAtMs',
    ],
    responseName,
  );
  return {
    ok: true,
    addAuthMethodCeremonyId,
    intent,
    custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(
      readWalletRegistrationResponseField(record, 'custodyEnvelope', responseName),
    ),
    registration: parseWalletAddAuthMethodRegistrationOptions(
      readWalletRegistrationResponseField(record, 'registration', responseName),
    ),
    addAuthMethodCeremonyExpiresAtMs: requireResponseSafeInteger({
      responseName,
      field: 'addAuthMethodCeremonyExpiresAtMs',
      value: readWalletRegistrationResponseField(
        record,
        'addAuthMethodCeremonyExpiresAtMs',
        responseName,
      ),
      minimum: 1,
    }),
  };
}

type WalletAddSignerStartResponseBase = {
  ok: true;
  addSignerCeremonyId: string;
  intent: AddSignerIntentV1;
};

export type WalletAddSignerStartResponse =
  | (WalletAddSignerStartResponseBase & {
      readonly authorizationKind: 'webauthn_assertion';
      kind: 'near_ed25519';
      ed25519: {
        admissionRequest: RouterAbEd25519YaoRegistrationAdmissionRequestV1;
        custodyEnvelope: PasskeyCustodyEnvelopeRecord;
      };
      ecdsa?: never;
    })
  | (WalletAddSignerStartResponseBase & {
      readonly authorizationKind: 'webauthn_assertion';
      kind: 'evm_family_ecdsa';
      ecdsa: WalletRegistrationEcdsaPreparePayload & {
        readonly custodyEnvelope: PasskeyCustodyEnvelopeRecord;
      };
      ed25519?: never;
    });

type WalletAddSignerEcdsaRespondResponse = {
  ok: true;
  addSignerCeremonyId: string;
  ecdsa: {
    kind: 'router_ab_ecdsa_registration_forwarded_v1';
    strictResult: RouterAbEcdsaStrictForwardedRegistrationResponseV1;
  };
};

export type WalletAddSignerEcdsaActivationResponse = {
  ok: true;
  addSignerCeremonyId: string;
  ecdsa: {
    kind: 'router_ab_ecdsa_registration_activated_v1';
    activation: RouterAbEcdsaRegistrationPublicActivationReceiptV1;
    bootstrap: ThresholdEcdsaDerivationRoleLocalBootstrapValue;
  };
};

export type WalletAddSignerFinalizeResponse = {
  ok: true;
  walletId: WalletId;
} & (
  | {
      kind: 'near_ed25519';
      rpId: string;
      credentialIdB64u: string;
      ed25519: WalletEd25519YaoSignerPublicResult;
      ecdsa?: never;
    }
  | {
      kind: 'evm_family_ecdsa';
      rpId: string;
      ecdsa: { walletKeys: WalletRegistrationEcdsaWalletKey[] };
      /** The authorizing authority, extended with the added ECDSA signer. */
      authority: ActiveWalletAuthorityV1;
      ed25519?: never;
    }
);

function requireExactAddSignerIntent(
  value: unknown,
  expected: AddSignerIntentV1,
): AddSignerIntentV1 {
  try {
    const actual = parseAddSignerIntentV1(value);
    if (!sameAddSignerIntentV1(actual, expected)) {
      throw new Error('intent mismatch');
    }
  } catch {
    throw new Error('Wallet add-signer start response changed the admitted intent');
  }
  return expected;
}

function requireExactAddAuthMethodIntent(
  value: unknown,
  expected: AddAuthMethodIntentV1,
): AddAuthMethodIntentV1 {
  try {
    const actual = parseAddAuthMethodIntentV1(value);
    if (!sameAddAuthMethodIntentV1(actual, expected)) {
      throw new Error('intent mismatch');
    }
  } catch {
    throw new Error('Wallet add-auth-method start response changed the admitted intent');
  }
  return expected;
}

function parseWalletAddSignerEcdsaPrepareContext(
  value: unknown,
  responseName: string,
): WalletRegistrationEcdsaPrepareContext {
  const prepare = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa.prepare',
    value,
  });
  assertWalletRegistrationResponseKeys(
    prepare,
    WALLET_REGISTRATION_ECDSA_PREPARE_FIELDS,
    responseName,
  );
  if (
    readWalletRegistrationResponseField(prepare, 'formatVersion', responseName) !==
      'ecdsa-derivation-role-local' ||
    readWalletRegistrationResponseField(prepare, 'keyScope', responseName) !== 'evm-family'
  ) {
    throw new Error(`${responseName} response has invalid prepare discriminator`);
  }
  const runtimePolicyScope = normalizeThresholdRuntimePolicyScope(
    readWalletRegistrationResponseField(prepare, 'runtimePolicyScope', responseName),
  );
  if (!runtimePolicyScope) {
    throw new Error(`${responseName} response has invalid runtimePolicyScope`);
  }
  const result: WalletRegistrationEcdsaPrepareContext = {
    formatVersion: 'ecdsa-derivation-role-local',
    walletId: requireResponseString({
      responseName,
      field: 'prepare.walletId',
      value: readWalletRegistrationResponseField(prepare, 'walletId', responseName),
    }),
    evmFamilySigningKeySlotId: requireResponseString({
      responseName,
      field: 'prepare.evmFamilySigningKeySlotId',
      value: readWalletRegistrationResponseField(
        prepare,
        'evmFamilySigningKeySlotId',
        responseName,
      ),
    }),
    ecdsaThresholdKeyId: requireResponseString({
      responseName,
      field: 'prepare.ecdsaThresholdKeyId',
      value: readWalletRegistrationResponseField(prepare, 'ecdsaThresholdKeyId', responseName),
    }),
    signingRootId: requireResponseString({
      responseName,
      field: 'prepare.signingRootId',
      value: readWalletRegistrationResponseField(prepare, 'signingRootId', responseName),
    }),
    signingRootVersion: requireResponseString({
      responseName,
      field: 'prepare.signingRootVersion',
      value: readWalletRegistrationResponseField(prepare, 'signingRootVersion', responseName),
    }),
    keyScope: 'evm-family',
    relayerKeyId: requireResponseString({
      responseName,
      field: 'prepare.relayerKeyId',
      value: readWalletRegistrationResponseField(prepare, 'relayerKeyId', responseName),
    }),
    registrationPreparationId: registrationPreparationIdFromString(
      requireResponseString({
        responseName,
        field: 'prepare.registrationPreparationId',
        value: readWalletRegistrationResponseField(
          prepare,
          'registrationPreparationId',
          responseName,
        ),
      }),
    ),
    requestId: requireResponseString({
      responseName,
      field: 'prepare.requestId',
      value: readWalletRegistrationResponseField(prepare, 'requestId', responseName),
    }),
    thresholdSessionId: requireResponseString({
      responseName,
      field: 'prepare.thresholdSessionId',
      value: readWalletRegistrationResponseField(prepare, 'thresholdSessionId', responseName),
    }),
    ttlMs: requireResponseSafeInteger({
      responseName,
      field: 'prepare.ttlMs',
      value: readWalletRegistrationResponseField(prepare, 'ttlMs', responseName),
      minimum: 1,
    }),
    remainingUses: requireResponseSafeInteger({
      responseName,
      field: 'prepare.remainingUses',
      value: readWalletRegistrationResponseField(prepare, 'remainingUses', responseName),
      minimum: 0,
    }),
    participantIds: [
      ...requireResponseParticipantPair(
        readWalletRegistrationResponseField(prepare, 'participantIds', responseName),
        responseName,
      ),
    ],
    runtimePolicyScope,
  };
  return result;
}

function assertWalletRegistrationSetupEcdsaPrepareContext(
  value: unknown,
  responseName: string,
): void {
  const prepare = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa.prepare',
    value,
  });
  assertWalletRegistrationResponseKeys(
    prepare,
    WALLET_REGISTRATION_ECDSA_PREPARE_FIELDS,
    responseName,
  );
  if (
    readWalletRegistrationResponseField(prepare, 'formatVersion', responseName) !==
      'ecdsa-derivation-role-local' ||
    readWalletRegistrationResponseField(prepare, 'keyScope', responseName) !== 'evm-family'
  ) {
    throw new Error(`${responseName} response has invalid prepare discriminator`);
  }
  for (const field of [
    'walletId',
    'evmFamilySigningKeySlotId',
    'ecdsaThresholdKeyId',
    'signingRootId',
    'signingRootVersion',
    'relayerKeyId',
    'registrationPreparationId',
    'requestId',
    'thresholdSessionId',
  ] as const) {
    readWalletRegistrationSetupString(prepare, field, responseName);
  }
  readWalletRegistrationSetupSafeInteger(prepare, 'ttlMs', responseName, 1);
  readWalletRegistrationSetupSafeInteger(prepare, 'remainingUses', responseName, 0);
  parseWalletRegistrationSetupParticipantPair(
    readWalletRegistrationResponseField(prepare, 'participantIds', responseName),
    `${responseName}.participantIds`,
  );
  parseWalletRegistrationSetupPrepareRuntimePolicyScope(
    readWalletRegistrationResponseField(prepare, 'runtimePolicyScope', responseName),
    responseName,
  );
}

function parseWalletRegistrationEcdsaPrepare(
  value: unknown,
): WalletRegistrationSetupEcdsaPreparePayload {
  const responseName = 'Wallet registration setup ECDSA';
  const ecdsa = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa',
    value,
  });
  assertWalletRegistrationResponseKeys(
    ecdsa,
    ['kind', 'chainTargets', 'prepare', 'strictRegistration'],
    responseName,
  );
  if (
    readWalletRegistrationResponseField(ecdsa, 'kind', responseName) !== 'evm_family_ecdsa_keygen'
  ) {
    throw new Error(`${responseName} response has an invalid kind`);
  }
  const rawChainTargets = readWalletRegistrationResponseField(ecdsa, 'chainTargets', responseName);
  if (!Array.isArray(rawChainTargets) || rawChainTargets.length === 0) {
    throw new Error(`${responseName} response has invalid chainTargets`);
  }
  const chainTargets: WalletRegistrationSetupChainTarget[] = [];
  for (const rawChainTarget of rawChainTargets) {
    const chainTarget = parseWalletRegistrationSetupEcdsaChainTarget(
      rawChainTarget,
      `${responseName}.chainTargets`,
    );
    if (
      chainTargets.some((existing) => sameWalletRegistrationSetupChainTarget(existing, chainTarget))
    ) {
      throw new Error(`${responseName} response has duplicate chainTargets`);
    }
    chainTargets.push(chainTarget);
  }
  const [firstTarget, ...remainingTargets] = chainTargets;
  if (!firstTarget) throw new Error(`${responseName} response has invalid chainTargets`);
  const rawPrepare = readWalletRegistrationResponseField(ecdsa, 'prepare', responseName);
  assertWalletRegistrationSetupEcdsaPrepareContext(rawPrepare, responseName);
  const prepare = parseWalletAddSignerEcdsaPrepareContext(rawPrepare, responseName);
  const strictRegistration = parseRouterAbEcdsaRegistrationRequestFactsV1(
    readWalletRegistrationResponseField(ecdsa, 'strictRegistration', responseName),
  );
  if (strictRegistration.registration_purpose !== 'wallet_registration') {
    throw new Error(`${responseName} response has an invalid registration purpose`);
  }
  return {
    kind: 'evm_family_ecdsa_keygen',
    chainTargets: [firstTarget, ...remainingTargets],
    prepare,
    strictRegistration,
  };
}

type WalletRegistrationSetupSuccessKind =
  | 'near_ed25519'
  | 'evm_family_ecdsa'
  | 'near_ed25519_and_evm_family_ecdsa';

function walletRegistrationSetupKindFromIntent(
  intent: RegistrationIntentV1,
): WalletRegistrationSetupSuccessKind {
  let hasNearEd25519 = false;
  let hasEvmFamilyEcdsa = false;
  for (const signer of intent.signerSelection.signers) {
    switch (signer.kind) {
      case 'near_ed25519':
        hasNearEd25519 = true;
        break;
      case 'evm_family_ecdsa':
        hasEvmFamilyEcdsa = true;
        break;
      default:
        return assertNeverWalletRegistrationSetupSigner(signer);
    }
  }
  if (hasNearEd25519 && hasEvmFamilyEcdsa) {
    return 'near_ed25519_and_evm_family_ecdsa';
  }
  if (hasEvmFamilyEcdsa) return 'evm_family_ecdsa';
  if (hasNearEd25519) return 'near_ed25519';
  throw new Error('Wallet registration setup intent has no signer branch');
}

function assertNeverWalletRegistrationSetupSigner(value: never): never {
  throw new Error(`Unsupported wallet registration setup signer: ${String(value)}`);
}

function sameWalletRegistrationSetupParticipantIds(
  left: readonly number[],
  right: readonly number[],
): boolean {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function sameWalletRegistrationSetupRuntimePolicyScope(
  left: RegistrationIntentV1['runtimePolicyScope'],
  right: ThresholdRuntimePolicyScope,
): boolean {
  return (
    left !== undefined &&
    left.orgId === right.orgId &&
    left.projectId === right.projectId &&
    left.envId === right.envId &&
    left.signingRootVersion === right.signingRootVersion
  );
}

function sameWalletRegistrationSetupChainTargetValue(
  left: unknown,
  right: WalletRegistrationSetupChainTarget,
): boolean {
  try {
    return sameWalletRegistrationSetupChainTarget(
      parseWalletRegistrationSetupEcdsaChainTarget(left, 'Wallet registration setup intent'),
      right,
    );
  } catch {
    return false;
  }
}

function assertWalletRegistrationSetupEcdsaBindings(args: {
  responseName: string;
  registrationCeremonyId: string;
  walletId: WalletId;
  intent: RegistrationIntentV1;
  ecdsa: WalletRegistrationSetupEcdsaPreparePayload;
}): void {
  const ecdsaSigner = args.intent.signerSelection.signers.find(
    (signer): signer is Extract<RegistrationSignerRequest, { kind: 'evm_family_ecdsa' }> =>
      signer.kind === 'evm_family_ecdsa',
  );
  if (!ecdsaSigner) {
    throw new Error(`${args.responseName} response has no ECDSA intent branch`);
  }
  if (
    ecdsaSigner.chainTargets.length !== args.ecdsa.chainTargets.length ||
    ecdsaSigner.chainTargets.some(
      (target, index) =>
        !sameWalletRegistrationSetupChainTargetValue(target, args.ecdsa.chainTargets[index]!),
    )
  ) {
    throw new Error(`${args.responseName} response ECDSA chainTargets do not match intent`);
  }
  if (
    !sameWalletRegistrationSetupParticipantIds(
      ecdsaSigner.participantIds,
      args.ecdsa.prepare.participantIds,
    )
  ) {
    throw new Error(`${args.responseName} response ECDSA participantIds do not match intent`);
  }
  if (args.ecdsa.prepare.walletId !== String(args.walletId)) {
    throw new Error(`${args.responseName} response ECDSA prepare walletId does not match response`);
  }
  if (
    !sameWalletRegistrationSetupRuntimePolicyScope(
      args.intent.runtimePolicyScope,
      args.ecdsa.prepare.runtimePolicyScope,
    )
  ) {
    throw new Error(`${args.responseName} response ECDSA runtimePolicyScope does not match intent`);
  }
  const strictLifecycle = args.ecdsa.strictRegistration.lifecycle;
  if (
    strictLifecycle.lifecycle_id !== args.registrationCeremonyId ||
    strictLifecycle.account_id !== String(args.walletId) ||
    args.ecdsa.strictRegistration.client_id !== String(args.walletId)
  ) {
    throw new Error(`${args.responseName} response ECDSA identities do not match response`);
  }
}

function parseWalletRegistrationSetupResponseV2(value: unknown): WalletRegistrationSetupResponseV2 {
  const responseName = 'Wallet registration setup';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value,
  });
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const kind = readWalletRegistrationResponseField(response, 'kind', responseName);
  if (
    kind !== 'near_ed25519' &&
    kind !== 'evm_family_ecdsa' &&
    kind !== 'near_ed25519_and_evm_family_ecdsa'
  ) {
    throw new Error(`${responseName} response kind is invalid`);
  }
  const carriesEcdsa = kind !== 'near_ed25519';
  assertWalletRegistrationResponseKeys(
    response,
    [
      'ok',
      'registrationCeremonyId',
      'walletId',
      'walletAuthMethodId',
      'registrationIntentDigestB64u',
      'intent',
      'signedSetup',
      'home',
      'kind',
      carriesEcdsa ? 'ecdsa' : 'ed25519',
    ],
    responseName,
  );
  const registrationCeremonyId = readWalletRegistrationSetupString(
    response,
    'registrationCeremonyId',
    responseName,
  );
  const walletId = parseWalletId(
    readWalletRegistrationSetupString(response, 'walletId', responseName),
  );
  if (!walletId.ok) throw new Error(`${responseName} response has an invalid walletId`);
  const walletAuthMethodId = parseWalletAuthMethodId(
    readWalletRegistrationSetupString(response, 'walletAuthMethodId', responseName),
  );
  if (!walletAuthMethodId.ok) {
    throw new Error(`${responseName} response has an invalid walletAuthMethodId`);
  }
  const intent = parseWalletRegistrationSetupIntent(
    readWalletRegistrationResponseField(response, 'intent', responseName),
  );
  if (intent.walletId !== walletId.value) {
    throw new Error(`${responseName} response walletId does not match intent`);
  }
  if (intent.foundingWalletAuthMethodId !== walletAuthMethodId.value) {
    throw new Error(`${responseName} response walletAuthMethodId does not match intent`);
  }
  let registrationIntentDigestB64u: string;
  try {
    registrationIntentDigestB64u = parseDigestB64u(
      readWalletRegistrationResponseField(response, 'registrationIntentDigestB64u', responseName),
    );
  } catch {
    throw new Error(`${responseName} response has an invalid registrationIntentDigestB64u`);
  }
  const home = parseWalletSessionHome(
    readWalletRegistrationResponseField(response, 'home', responseName),
  );
  const signedSetup = readWalletRegistrationResponseField(response, 'signedSetup', responseName);
  if (typeof signedSetup !== 'string' || !signedSetup.trim()) {
    throw new Error(`${responseName} response missing signedSetup`);
  }
  if (!carriesEcdsa) {
    if (walletRegistrationSetupKindFromIntent(intent) !== kind) {
      throw new Error(`${responseName} response kind does not match intent`);
    }
    return {
      ok: true,
      registrationCeremonyId,
      walletId: walletId.value,
      walletAuthMethodId: walletAuthMethodId.value,
      registrationIntentDigestB64u,
      intent,
      signedSetup,
      home,
      kind: 'near_ed25519',
      ed25519: parseWalletRegistrationSetupEd25519Admission(
        readWalletRegistrationResponseField(response, 'ed25519', responseName),
        { registrationCeremonyId, walletId: walletId.value },
      ),
    };
  }
  const ecdsa = parseWalletRegistrationEcdsaPrepare(
    readWalletRegistrationResponseField(response, 'ecdsa', responseName),
  );
  if (walletRegistrationSetupKindFromIntent(intent) !== kind) {
    throw new Error(`${responseName} response kind does not match intent`);
  }
  assertWalletRegistrationSetupEcdsaBindings({
    responseName,
    registrationCeremonyId,
    walletId: walletId.value,
    intent,
    ecdsa,
  });
  return {
    ok: true,
    registrationCeremonyId,
    walletId: walletId.value,
    walletAuthMethodId: walletAuthMethodId.value,
    registrationIntentDigestB64u,
    intent,
    signedSetup,
    home,
    kind,
    ecdsa,
  };
}

/**
 * The described admission must be the one of this ceremony and this wallet.
 * The client seals its inputs to it before any proof exists.
 */
function parseWalletRegistrationSetupEd25519Admission(
  value: unknown,
  expected: { readonly registrationCeremonyId: string; readonly walletId: WalletId },
): WalletRegistrationSetupEd25519Admission {
  const responseName = 'Wallet registration setup ed25519';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'ed25519', value });
  const status = readWalletRegistrationResponseField(record, 'status', responseName);
  if (status === 'after_proof') {
    assertWalletRegistrationResponseKeys(record, ['status'], responseName);
    return { status: 'after_proof' };
  }
  if (status !== 'described') throw new Error(`${responseName} status is invalid`);
  assertWalletRegistrationResponseKeys(
    record,
    ['status', 'admissionRequest', 'admissionReceipt'],
    responseName,
  );
  const request = parseRouterAbEd25519YaoRegistrationAdmissionRequestV1(
    readWalletRegistrationResponseField(record, 'admissionRequest', responseName),
  );
  const receipt = parseRouterAbEd25519YaoRegistrationActivationAdmissionReceiptV1(
    readWalletRegistrationResponseField(record, 'admissionReceipt', responseName),
  );
  if (!request.ok || !receipt.ok) {
    throw new Error(`${responseName} request or receipt is invalid`);
  }
  if (
    request.value.scope.lifecycle_id !== expected.registrationCeremonyId ||
    request.value.scope.account_id !== expected.walletId ||
    request.value.application_binding.wallet_id !== expected.walletId ||
    receipt.value.binding.lifecycle.lifecycle_id !== expected.registrationCeremonyId ||
    receipt.value.binding.lifecycle.account_id !== expected.walletId
  ) {
    throw new Error(`${responseName} admission does not belong to this registration`);
  }
  return {
    status: 'described',
    admissionRequest: request.value,
    admissionReceipt: receipt.value,
  };
}

type WalletRegistrationSetupRequestForBinding = {
  readonly completion?: RegistrationIntentV1['completion'];
  readonly wallet?: RegisterWalletInput;
  readonly authMethod: RegistrationAuthMethodInput;
  readonly signerSelection: RegistrationSignerSetSelection;
  /**
   * The app's budget for the Wallet Session that registration gives. Only a
   * `wallet_session` registration gives one. Absent: the app asks for none.
   */
  readonly walletSessionBudget?: WalletSessionBudget;
};

function normalizeWalletRegistrationSetupRequestForBinding(
  request: WalletRegistrationSetupRequestForBinding,
): {
  readonly completion: RegistrationIntentV1['completion'];
  readonly wallet: RegisterWalletInput;
  readonly authMethod: RegistrationAuthMethodInput;
  readonly signerSelection: RegistrationSignerSetSelection;
  readonly walletSessionBudget?: WalletSessionBudget;
} {
  const completion = request.completion ?? 'wallet_session';
  if (completion !== 'wallet_session' && completion !== 'owner_operations') throw new Error('Invalid registration completion');
  if (request.walletSessionBudget && completion !== 'wallet_session') {
    throw new Error('Only a wallet_session registration asks for a Wallet Session budget');
  }
  const authMethod = normalizeRegistrationAuthMethodInput(request.authMethod);
  if (!authMethod) throw new Error('Wallet registration setup request authMethod is invalid');
  const signerPlan = normalizeRegistrationSignerPlan(request.signerSelection);
  if (!signerPlan.ok) {
    throw new Error(
      `Wallet registration setup request signerSelection is invalid: ${signerPlan.message}`,
    );
  }
  const signerSelection = registrationSignerSetSelectionFromPlan(signerPlan.value, {
    normalizeEcdsaChainTarget: normalizeWalletRegistrationSetupEcdsaChainTarget,
  });
  if (!signerSelection.ok) {
    throw new Error(
      `Wallet registration setup request signerSelection is invalid: ${signerSelection.message}`,
    );
  }
  return {
    completion,
    wallet: request.wallet ?? { kind: 'server_allocated' },
    authMethod,
    signerSelection: signerSelection.value,
    // Absent, not undefined: the request digest of the setup journal stays the same.
    ...(request.walletSessionBudget ? { walletSessionBudget: request.walletSessionBudget } : {}),
  };
}

/** The intent that the server must sign for this request, with the server's own fields. */
function registrationIntentWithExpectedSetupRequest(
  intent: RegistrationIntentV1,
  request: ReturnType<typeof normalizeWalletRegistrationSetupRequestForBinding>,
): RegistrationIntentV1 {
  return {
    version: 'registration_intent_v1',
    completion: request.completion,
    walletId: intent.walletId,
    authMethod: request.authMethod,
    signerSelection: request.signerSelection,
    foundingWalletAuthMethodId: intent.foundingWalletAuthMethodId,
    ...(intent.runtimePolicyScope === undefined
      ? {}
      : { runtimePolicyScope: intent.runtimePolicyScope }),
    ...(request.walletSessionBudget ? { walletSessionBudget: request.walletSessionBudget } : {}),
    nonceB64u: intent.nonceB64u,
  };
}

async function assertWalletRegistrationSetupRequestBindings(args: {
  response: WalletRegistrationSetupSuccessV2;
  requestedWallet?: RegisterWalletInput;
  request: ReturnType<typeof normalizeWalletRegistrationSetupRequestForBinding>;
}): Promise<void> {
  if (args.requestedWallet?.kind === 'provided') {
    const requestedWalletId = String(args.requestedWallet.walletId);
    if (requestedWalletId !== args.response.walletId) {
      throw new Error('Wallet registration setup response walletId does not match request');
    }
    const { accountMethodId } = args.requestedWallet;
    if (accountMethodId && accountMethodId !== args.response.intent.foundingWalletAuthMethodId) {
      throw new Error('Wallet registration setup response names another method of the account');
    }
  }
  const actualDigest = await computeRegistrationIntentDigestB64u(args.response.intent);
  if (actualDigest !== args.response.registrationIntentDigestB64u) {
    throw new Error('Wallet registration setup response digest does not match intent');
  }
  const expectedIntent = registrationIntentWithExpectedSetupRequest(
    args.response.intent,
    args.request,
  );
  const expectedDigest = await computeRegistrationIntentDigestB64u(expectedIntent);
  if (expectedDigest !== args.response.registrationIntentDigestB64u) {
    throw new Error('Wallet registration setup response intent does not match request');
  }
}

function parseWalletAddSignerEcdsaPrepare(
  value: unknown,
  expectedIntent: AddSignerIntentV1,
): WalletRegistrationEcdsaPreparePayload {
  const responseName = 'Wallet add-signer ECDSA start';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'ecdsa', value });
  assertWalletRegistrationResponseKeys(
    record,
    ['kind', 'chainTargets', 'prepare', 'strictRegistration', 'custodyEnvelope'],
    responseName,
  );
  const kind = readWalletRegistrationResponseField(record, 'kind', responseName);
  const responseChainTargets = readWalletRegistrationResponseField(
    record,
    'chainTargets',
    responseName,
  );
  if (kind !== 'evm_family_ecdsa_keygen' || !Array.isArray(responseChainTargets)) {
    throw new Error(`${responseName} response has invalid payload`);
  }
  if (expectedIntent.signerSelection.mode !== 'ecdsa') {
    throw new Error(`${responseName} response substituted signer branch`);
  }
  const expectedTargets = expectedIntent.signerSelection.ecdsa.chainTargets;
  if (responseChainTargets.length !== expectedTargets.length) {
    throw new Error(`${responseName} response changed target count`);
  }
  const chainTargets: ThresholdEcdsaChainTarget[] = [];
  for (let index = 0; index < responseChainTargets.length; index += 1) {
    const target = responseChainTargets[index];
    const actual = parseWalletAddSignerChainTarget(target, responseName);
    const expectedValue = expectedTargets[index];
    if (!expectedValue) {
      throw new Error(`${responseName} response changed chainTarget`);
    }
    const expected = parseWalletAddSignerChainTarget(expectedValue, responseName);
    if (!thresholdEcdsaChainTargetsEqual(actual, expected)) {
      throw new Error(`${responseName} response changed chainTarget`);
    }
    chainTargets.push(actual);
  }
  const [firstTarget, ...remainingTargets] = chainTargets;
  if (!firstTarget) {
    throw new Error(`${responseName} response requires an EVM-family target`);
  }
  const prepare = parseWalletAddSignerEcdsaPrepareContext(
    readWalletRegistrationResponseField(record, 'prepare', responseName),
    responseName,
  );
  const strictRegistration = parseRouterAbEcdsaRegistrationRequestFactsV1(
    readWalletRegistrationResponseField(record, 'strictRegistration', responseName),
  );
  if (strictRegistration.registration_purpose !== 'wallet_add_signer') {
    throw new Error(`${responseName} response has invalid registration purpose`);
  }
  return {
    kind: 'evm_family_ecdsa_keygen',
    chainTargets: [firstTarget, ...remainingTargets],
    prepare,
    strictRegistration,
  };
}

export function parseWalletAddSignerStartResponse(args: {
  value: unknown;
  expectedIntent: AddSignerIntentV1;
}): WalletAddSignerStartResponse {
  const responseName = 'Wallet add-signer start';
  const record = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value: args.value,
  });
  assertWalletRegistrationResponseKeys(
    record,
    ['ok', 'addSignerCeremonyId', 'intent', 'authorizationKind', 'kind', 'ed25519', 'ecdsa'],
    responseName,
  );
  if (readWalletRegistrationResponseField(record, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const addSignerCeremonyId = requireResponseString({
    responseName,
    field: 'addSignerCeremonyId',
    value: readWalletRegistrationResponseField(record, 'addSignerCeremonyId', responseName),
  });
  const intent = requireExactAddSignerIntent(
    readWalletRegistrationResponseField(record, 'intent', responseName),
    args.expectedIntent,
  );
  const authorizationKind = readWalletRegistrationResponseField(
    record,
    'authorizationKind',
    responseName,
  );
  if (authorizationKind !== 'webauthn_assertion') {
    throw new Error(`${responseName} response has invalid authorization kind`);
  }
  const kind = readWalletRegistrationResponseField(record, 'kind', responseName);
  switch (kind) {
    case 'near_ed25519': {
      if (
        authorizationKind !== 'webauthn_assertion' ||
        intent.signerSelection.mode !== 'ed25519' ||
        readOptionalWalletRegistrationResponseField(record, 'ecdsa', responseName) !== undefined
      ) {
        throw new Error(`${responseName} response substituted signer branch`);
      }
      const ed25519 = requireWalletRegistrationResponseObject({
        responseName,
        field: 'ed25519',
        value: readWalletRegistrationResponseField(record, 'ed25519', responseName),
      });
      assertWalletRegistrationResponseKeys(
        ed25519,
        ['admissionRequest', 'custodyEnvelope'],
        responseName,
      );
      const admission = parseRouterAbEd25519YaoRegistrationAdmissionRequestV1(
        readWalletRegistrationResponseField(ed25519, 'admissionRequest', responseName),
      );
      if (!admission.ok) throw new Error(admission.message);
      return {
        ok: true,
        addSignerCeremonyId,
        intent,
        authorizationKind: 'webauthn_assertion',
        kind: 'near_ed25519',
        ed25519: {
          admissionRequest: admission.value,
          custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(
            readWalletRegistrationResponseField(ed25519, 'custodyEnvelope', responseName),
          ),
        },
      };
    }
    case 'evm_family_ecdsa': {
      if (
        intent.signerSelection.mode !== 'ecdsa' ||
        readOptionalWalletRegistrationResponseField(record, 'ed25519', responseName) !== undefined
      ) {
        throw new Error(`${responseName} response substituted signer branch`);
      }
      const rawEcdsa = readWalletRegistrationResponseField(record, 'ecdsa', responseName);
      const ecdsa = parseWalletAddSignerEcdsaPrepare(rawEcdsa, intent);
      const ecdsaRecord = requireWalletRegistrationResponseObject({
        responseName,
        field: 'ecdsa',
        value: rawEcdsa,
      });
      return {
        ok: true,
        addSignerCeremonyId,
        intent,
        authorizationKind: 'webauthn_assertion',
        kind: 'evm_family_ecdsa',
        ecdsa: {
          ...ecdsa,
          custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(
            readWalletRegistrationResponseField(ecdsaRecord, 'custodyEnvelope', responseName),
          ),
        },
      };
    }
    default:
      throw new Error(`${responseName} response has invalid kind`);
  }
}

function parseWalletAddSignerFinalizeResponse(args: {
  value: unknown;
  expectedKind: FinalizeWalletAddSignerArgs['kind'];
}): WalletAddSignerFinalizeResponse {
  const responseName = 'Wallet add-signer finalize';
  const record = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value: args.value,
  });
  assertWalletRegistrationResponseKeys(
    record,
    ['ok', 'walletId', 'kind', 'rpId', 'credentialIdB64u', 'ed25519', 'ecdsa', 'authority'],
    responseName,
  );
  const ok = readWalletRegistrationResponseField(record, 'ok', responseName);
  const kind = readWalletRegistrationResponseField(record, 'kind', responseName);
  if (ok !== true || kind !== args.expectedKind) {
    throw new Error(`${responseName} response substituted signer branch`);
  }
  const walletId = walletIdFromString(
    requireResponseString({
      responseName,
      field: 'walletId',
      value: readWalletRegistrationResponseField(record, 'walletId', responseName),
    }),
  );
  const rpId = requireResponseRpId(
    readWalletRegistrationResponseField(record, 'rpId', responseName),
    responseName,
  );
  switch (kind) {
    case 'near_ed25519': {
      if (
        readOptionalWalletRegistrationResponseField(record, 'ecdsa', responseName) !== undefined ||
        readOptionalWalletRegistrationResponseField(record, 'authority', responseName) !== undefined
      ) {
        throw new Error(`${responseName} response mixed signer branches`);
      }
      const ed25519 = parseWalletEd25519YaoSignerPublicResult(
        readWalletRegistrationResponseField(record, 'ed25519', responseName),
        'Wallet add-signer Ed25519 finalize',
      );
      return {
        ok: true,
        walletId,
        kind: 'near_ed25519',
        rpId,
        credentialIdB64u: requireResponseString({
          responseName,
          field: 'credentialIdB64u',
          value: readWalletRegistrationResponseField(record, 'credentialIdB64u', responseName),
        }),
        ed25519,
      };
    }
    case 'evm_family_ecdsa': {
      if (
        readOptionalWalletRegistrationResponseField(record, 'ed25519', responseName) !==
          undefined ||
        readOptionalWalletRegistrationResponseField(record, 'credentialIdB64u', responseName) !==
          undefined
      ) {
        throw new Error(`${responseName} response mixed signer branches`);
      }
      const ecdsa = requireWalletRegistrationResponseObject({
        responseName,
        field: 'ecdsa',
        value: readWalletRegistrationResponseField(record, 'ecdsa', responseName),
      });
      assertWalletRegistrationResponseKeys(ecdsa, ['walletKeys'], responseName);
      const walletKeys = requireWalletRegistrationResponseArray(
        readWalletRegistrationResponseField(ecdsa, 'walletKeys', responseName),
        `${responseName} walletKeys`,
      );
      if (walletKeys.length === 0) {
        throw new Error(`${responseName} response has invalid walletKeys`);
      }
      const authority = parseWalletAuthorityV1(
        readWalletRegistrationResponseField(record, 'authority', responseName),
      );
      if (
        !authority.ok ||
        authority.value.state !== 'active' ||
        authority.value.walletId !== walletId
      ) {
        throw new Error(`${responseName} response has invalid authority`);
      }
      return {
        ok: true,
        walletId,
        kind: 'evm_family_ecdsa',
        rpId,
        ecdsa: {
          walletKeys: walletKeys.map(parseWalletAddSignerEcdsaFinalizeWalletKey),
        },
        authority: authority.value,
      };
    }
    default:
      throw new Error(`${responseName} response has invalid kind`);
  }
}

function parseWalletAddSignerEcdsaFinalizeWalletKey(
  value: unknown,
): WalletRegistrationEcdsaWalletKey {
  return parseWalletAddSignerEcdsaWalletKey(value, 'Wallet add-signer ECDSA finalize');
}

export type WalletRegistrationEcdsaPrepareContext = {
  formatVersion: 'ecdsa-derivation-role-local';
  walletId: string;
  evmFamilySigningKeySlotId: string;
  ecdsaThresholdKeyId: string;
  signingRootId: string;
  signingRootVersion: string;
  keyScope: 'evm-family';
  relayerKeyId: string;
  registrationPreparationId: RegistrationPreparationId;
  requestId: string;
  thresholdSessionId: string;
  ttlMs: number;
  remainingUses: number;
  participantIds: readonly [number, number];
  runtimePolicyScope: ThresholdRuntimePolicyScope;
};

export type WalletRegistrationEcdsaClientBootstrap = WalletRegistrationEcdsaPrepareContext & {
  derivationClientSharePublicKey33B64u: string;
  clientShareRetryCounter: number;
  contextBinding32B64u: string;
  clientRootProof?: never;
  passkeyBootstrapAuthorization?: never;
};

export type WalletRegistrationEcdsaWalletKey = {
  keyScope: 'evm-family';
  chainTarget: ThresholdEcdsaChainTarget;
  walletId: string;
  evmFamilySigningKeySlotId: string;
  keyHandle: string;
  ecdsaThresholdKeyId: string;
  signingRootId: string;
  signingRootVersion: string;
  thresholdEcdsaPublicKeyB64u: string;
  thresholdOwnerAddress: string;
  relayerKeyId: string;
  relayerVerifyingShareB64u: string;
  contextBinding32B64u: string;
  derivationClientSharePublicKey33B64u: string;
  clientShareRetryCounter: number;
  relayerShareRetryCounter: number;
  participantIds: readonly [number, number];
  publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
};

type WalletRegistrationStartAuthority =
  | { kind: 'passkey'; proof: RegistrationPasskeyProof }
  | { kind: 'email_otp'; proof: RegistrationEmailProof };

export type WalletRegistrationEcdsaDerivationRespondBootstrap = {
  walletId: string;
  evmFamilySigningKeySlotId: string;
  ecdsaThresholdKeyId: string;
  relayerKeyId: string;
  applicationBindingDigestB64u: string;
  contextBinding32B64u: string;
  publicIdentity: EcdsaDerivationRoleLocalPublicIdentity;
  relayerShareRetryCounter: number;
  keyHandle: string;
  signingRootId: string;
  signingRootVersion: string;
  thresholdEcdsaPublicKeyB64u: string;
  ethereumAddress: string;
  relayerVerifyingShareB64u: string;
  participantIds: number[];
  routerAbEcdsaDerivationNormalSigning: RouterAbEcdsaDerivationNormalSigningStateV1;
};

function requireMatchingString(args: {
  field: string;
  expected: unknown;
  actual: unknown;
}): string {
  const expected = String(args.expected || '').trim();
  const actual = String(args.actual || '').trim();
  if (!expected || !actual) {
    throw new Error(`ECDSA registration bootstrap returned incomplete ${args.field}`);
  }
  if (expected !== actual) {
    throw new Error(`ECDSA registration bootstrap ${args.field} mismatch`);
  }
  return actual;
}

function requireMatchingParticipantIds(args: {
  expected: readonly unknown[];
  actual: readonly unknown[];
}): number[] {
  const expected = args.expected.map((participantId) => Math.floor(Number(participantId)));
  const actual = args.actual.map((participantId) => Math.floor(Number(participantId)));
  const invalid =
    expected.length === 0 ||
    actual.length === 0 ||
    expected.some((participantId) => !Number.isSafeInteger(participantId) || participantId <= 0) ||
    actual.some((participantId) => !Number.isSafeInteger(participantId) || participantId <= 0);
  if (invalid) {
    throw new Error('ECDSA registration bootstrap returned incomplete participantIds');
  }
  if (expected.length !== actual.length || expected.some((id, index) => id !== actual[index])) {
    throw new Error('ECDSA registration bootstrap participantIds mismatch');
  }
  return actual;
}

export function parseWalletRegistrationEcdsaDerivationRespond(args: {
  clientBootstrap: WalletRegistrationEcdsaClientBootstrap;
  serverBootstrap: ThresholdEcdsaDerivationRoleLocalBootstrapValue;
  activationEpoch: RootShareEpoch;
}): WalletRegistrationEcdsaDerivationRespondBootstrap {
  const clientBootstrap = args.clientBootstrap;
  const serverBootstrap = args.serverBootstrap;
  requireMatchingString({
    field: 'derivationClientSharePublicKey33B64u',
    expected: clientBootstrap.derivationClientSharePublicKey33B64u,
    actual: serverBootstrap.publicIdentity.derivationClientSharePublicKey33B64u,
  });
  const contextBinding32B64u = requireMatchingString({
    field: 'contextBinding32B64u',
    expected: clientBootstrap.contextBinding32B64u,
    actual: serverBootstrap.contextBinding32B64u,
  });
  const walletId = requireMatchingString({
    field: 'walletId',
    expected: clientBootstrap.walletId,
    actual: serverBootstrap.walletId,
  });
  const evmFamilySigningKeySlotId = requireMatchingString({
    field: 'evmFamilySigningKeySlotId',
    expected: clientBootstrap.evmFamilySigningKeySlotId,
    actual: serverBootstrap.evmFamilySigningKeySlotId,
  });
  requireMatchingString({
    field: 'activationEpoch',
    expected: args.activationEpoch,
    actual: serverBootstrap.activationEpoch,
  });
  const participantIds = requireMatchingParticipantIds({
    expected: clientBootstrap.participantIds,
    actual: serverBootstrap.participantIds,
  });

  const routerAbEcdsaDerivationNormalSigning = requireRouterAbEcdsaDerivationNormalSigningStateV1(
    serverBootstrap.routerAbEcdsaDerivationNormalSigning,
  );
  const ecdsaThresholdKeyId = String(serverBootstrap.ecdsaThresholdKeyId || '').trim();
  const keyHandle = String(serverBootstrap.keyHandle || '').trim();
  const signingRootId = String(serverBootstrap.signingRootId || '').trim();
  const signingRootVersion = String(serverBootstrap.signingRootVersion || '').trim();
  const applicationBindingDigestB64u = String(
    serverBootstrap.applicationBindingDigestB64u || '',
  ).trim();
  const thresholdEcdsaPublicKeyB64u = String(
    serverBootstrap.thresholdEcdsaPublicKeyB64u || '',
  ).trim();
  const ethereumAddress = String(serverBootstrap.ethereumAddress || '').trim();
  const relayerKeyId = String(serverBootstrap.relayerKeyId || '').trim();
  const relayerVerifyingShareB64u = String(serverBootstrap.relayerVerifyingShareB64u || '').trim();
  const relayerShareRetryCounter = Math.floor(Number(serverBootstrap.relayerShareRetryCounter));
  if (
    !walletId ||
    !evmFamilySigningKeySlotId ||
    !keyHandle ||
    !ecdsaThresholdKeyId ||
    !signingRootId ||
    !signingRootVersion ||
    !applicationBindingDigestB64u ||
    !thresholdEcdsaPublicKeyB64u ||
    !ethereumAddress ||
    !relayerKeyId ||
    !relayerVerifyingShareB64u ||
    !Number.isSafeInteger(relayerShareRetryCounter) ||
    relayerShareRetryCounter < 0 ||
    !participantIds.length ||
    participantIds.some(
      (participantId) => !Number.isSafeInteger(participantId) || participantId <= 0,
    )
  ) {
    throw new Error('ECDSA registration bootstrap returned incomplete session material');
  }
  return {
    walletId,
    evmFamilySigningKeySlotId,
    ecdsaThresholdKeyId,
    relayerKeyId,
    applicationBindingDigestB64u,
    contextBinding32B64u,
    publicIdentity: serverBootstrap.publicIdentity,
    relayerShareRetryCounter,
    keyHandle,
    signingRootId,
    signingRootVersion,
    thresholdEcdsaPublicKeyB64u,
    ethereumAddress,
    relayerVerifyingShareB64u,
    participantIds,
    routerAbEcdsaDerivationNormalSigning,
  };
}

export type WalletEcdsaKeyFactsInventoryTarget = {
  keyHandle: string;
  ecdsaThresholdKeyId?: never;
  chainTarget: ThresholdEcdsaChainTarget;
};

export type WalletEcdsaKeyFactsInventoryResponse = {
  ok: true;
  records: ThresholdEcdsaKeyIdentityInventoryEntry[];
  diagnostics: unknown;
};

function parseWalletEcdsaKeyFactsInventoryResponse(args: {
  readonly value: unknown;
  readonly walletId: WalletId;
  readonly rpId: string;
}): WalletEcdsaKeyFactsInventoryResponse {
  const responseName = 'Wallet ECDSA key-facts inventory';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value: args.value,
  });
  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'ecdsaKeyIdentityTargets', 'diagnostics'],
    responseName,
  );
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const records = requireWalletRegistrationResponseArray(
    readWalletRegistrationResponseField(response, 'ecdsaKeyIdentityTargets', responseName),
    `${responseName} ecdsaKeyIdentityTargets`,
  );
  return {
    ok: true,
    records: parseThresholdEcdsaKeyIdentityTargets({
      walletId: args.walletId,
      rpId: args.rpId,
      records,
    }),
    diagnostics: readWalletRegistrationResponseField(response, 'diagnostics', responseName),
  };
}

export async function setupWalletRegistration(args: {
  relayerUrl: string;
  request: {
    completion?: RegistrationIntentV1['completion'];
    wallet?: RegisterWalletInput;
    signerSelection: CreateRegistrationIntentRequest['signerSelection'];
    authMethod: CreateRegistrationIntentRequest['authMethod'];
    walletSessionBudget?: WalletSessionBudget;
  };
  auth: { publishableKey: string; environmentId: string };
  /** The login token of the account that the wallet is for. Null: the wallet has no account. */
  accountToken?: string | null;
  headers?: Record<string, string>;
  onServerTiming?: (header: string | null) => void;
}): Promise<WalletRegistrationSetupResponseV2> {
  const publishableKey = String(args.auth?.publishableKey || '').trim();
  const environmentId = String(args.auth?.environmentId || '').trim();
  if (!publishableKey || !environmentId) {
    return {
      ok: false,
      code: 'invalid_body',
      message: 'registration setup requires a publishable key and environment id',
    };
  }
  const request = normalizeWalletRegistrationSetupRequestForBinding(args.request);
  const scopeDigest = await registrationSetupScopeDigest({
    relayerUrl: args.relayerUrl,
    publishableKey,
    environmentId,
  });
  const attempt = await registrationSetupRepository.begin(scopeDigest, request);
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: WALLET_REGISTRATION_SETUP_PATH,
    headers: {
      ...args.headers,
      Authorization: `Bearer ${publishableKey}`,
      [ROUTER_API_ENVIRONMENT_ID_HEADER]: environmentId,
    },
    body: {
      registrationOperationId: attempt.operationId,
      completion: request.completion,
      wallet: request.wallet,
      signerSelection: request.signerSelection,
      authMethod: request.authMethod,
      ...(request.walletSessionBudget ? { walletSessionBudget: request.walletSessionBudget } : {}),
      ...(args.accountToken ? { accountToken: args.accountToken } : {}),
    },
    ...(args.onServerTiming ? { onServerTiming: args.onServerTiming } : {}),
  }).catch(async (error: unknown) => {
    // The next setup starts again. With the same operation the server answers this again.
    if (isEndedRegistrationError(error)) await registrationSetupRepository.drop(attempt);
    throw error;
  });
  const parsed = parseWalletRegistrationSetupResponseV2(response);
  if (!parsed.ok) return parsed;
  await assertWalletRegistrationSetupRequestBindings({
    response: parsed,
    ...(args.request.wallet ? { requestedWallet: args.request.wallet } : {}),
    request,
  });
  await registrationSetupRepository.accept(attempt, parsed);
  return parsed;
}

export async function createWalletAddSignerIntent(args: {
  relayerUrl: string;
  walletId: WalletId;
  request: CreateAddSignerIntentRequest;
  auth: { publishableKey: string; environmentId: string };
}): Promise<CreateAddSignerIntentSuccess> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-signer intent');
  const publishableKey = String(args.auth.publishableKey || '').trim();
  const environmentId = String(args.auth.environmentId || '').trim();
  if (!publishableKey || !environmentId) {
    throw new Error('add-signer intent requires a publishable key and environment id');
  }
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/intent`,
    headers: {
      Authorization: `Bearer ${publishableKey}`,
      [ROUTER_API_ENVIRONMENT_ID_HEADER]: environmentId,
    },
    body: args.request,
  });
  return parseCreateAddSignerIntentResponse(response);
}

type RevokeWalletAuthMethodResponse =
  | {
      readonly ok: true;
      readonly walletId: WalletId;
      readonly authMethod: { readonly kind: 'passkey'; readonly status: 'revoked' };
      readonly rpId: WebAuthnRpId;
    }
  | {
      readonly ok: true;
      readonly walletId: WalletId;
      readonly authMethod: { readonly kind: 'email_otp' | 'voiceid'; readonly status: 'revoked' };
      readonly rpId?: never;
    };

function parseRevokeWalletAuthMethodResponse(value: unknown): RevokeWalletAuthMethodResponse {
  const responseName = 'Wallet auth-method revoke';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value,
  });
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const walletIdResult = parseWalletId(
    readWalletRegistrationResponseField(response, 'walletId', responseName),
  );
  if (!walletIdResult.ok) {
    throw new Error(`${responseName} response has invalid walletId`);
  }
  const authMethod = requireWalletRegistrationResponseObject({
    responseName,
    field: 'authMethod',
    value: readWalletRegistrationResponseField(response, 'authMethod', responseName),
  });
  assertWalletRegistrationResponseKeys(
    authMethod,
    ['kind', 'status'],
    `${responseName} response authMethod`,
  );
  if (readWalletRegistrationResponseField(authMethod, 'status', responseName) !== 'revoked') {
    throw new Error(`${responseName} response has invalid authMethod status`);
  }
  const kind = readWalletRegistrationResponseField(authMethod, 'kind', responseName);
  switch (kind) {
    case 'passkey':
      assertWalletRegistrationResponseKeys(
        response,
        ['ok', 'walletId', 'authMethod', 'rpId'],
        responseName,
      );
      return {
        ok: true,
        walletId: walletIdResult.value,
        authMethod: { kind: 'passkey', status: 'revoked' },
        rpId: requireResponseRpId(
          readWalletRegistrationResponseField(response, 'rpId', responseName),
          responseName,
        ),
      };
    case 'email_otp':
    case 'voiceid':
      assertWalletRegistrationResponseKeys(
        response,
        ['ok', 'walletId', 'authMethod'],
        responseName,
      );
      return {
        ok: true,
        walletId: walletIdResult.value,
        authMethod: { kind, status: 'revoked' },
      };
    default:
      throw new Error(`${responseName} response has invalid authMethod kind`);
  }
}

/**
 * Revoke one auth method using a proof from a different active one.
 *
 * The route is the wallet's own auth-method management, not device linking:
 * a sibling on the same device is not a device, and the linked-device
 * management path authenticates an owner *request* rather than a factor proof
 * bound to this exact revocation.
 */
export async function revokeWalletAuthMethod(args: {
  relayerUrl: string;
  walletId: WalletId;
  walletAuthMethodId: string;
  requestedAtMs: number;
  sourceProof: WalletAuthMethodRevocationProof;
}): Promise<RevokeWalletAuthMethodResponse> {
  const walletId = String(args.walletId || '').trim();
  const walletAuthMethodId = String(args.walletAuthMethodId || '').trim();
  if (!walletId || !walletAuthMethodId) {
    throw new Error('auth-method revoke requires a wallet and a target method');
  }
  const request = {
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/auth-methods/${encodeURIComponent(
      walletAuthMethodId,
    )}/revoke`,
    // The server matches these four keys exactly; anything else is refused.
    body: {
      walletId,
      walletAuthMethodId,
      requestedAtMs: args.requestedAtMs,
      sourceProof: args.sourceProof,
    },
  };
  let response: unknown;
  try {
    response = await postJson(request);
  } catch (error: unknown) {
    /* The Gateway records a revocation's answer against this exact request
       and spends its proof only when the revocation commits. A lost response
       (fetch rejects with a TypeError) is recovered by asking again with the
       same body, even when its Email OTP code is already spent. A Gateway
       answer, even a refusal, is final. */
    if (!(error instanceof TypeError)) throw error;
    response = await postJson(request);
  }
  return parseRevokeWalletAuthMethodResponse(response);
}

export async function createWalletAddAuthMethodIntent(args: {
  relayerUrl: string;
  walletId: WalletId;
  request: CreateAddAuthMethodIntentRequest;
  auth: { publishableKey: string; environmentId: string };
}): Promise<CreateAddAuthMethodIntentSuccess> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-auth-method intent');
  const publishableKey = String(args.auth.publishableKey || '').trim();
  const environmentId = String(args.auth.environmentId || '').trim();
  if (!publishableKey || !environmentId) {
    throw new Error('add-auth-method intent requires a publishable key and environment id');
  }
  /* Flat, not nested. The caller branch travels as `caller` and `source`
     siblings because that is the shape the intent itself has, and the server
     reads the branch straight off the body with the same normalizer it uses on
     a stored intent. Sending `caller: { caller, source }` gives that normalizer
     an object where it expects the discriminant, and it refuses. */
  const callerBody =
    args.request.caller.caller === 'same_device_addition'
      ? { caller: 'same_device_addition' as const, source: args.request.caller.source }
      : { caller: 'linked_device_ceremony' as const };
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/auth-methods/intent`,
    headers: {
      Authorization: `Bearer ${publishableKey}`,
      [ROUTER_API_ENVIRONMENT_ID_HEADER]: environmentId,
    },
    body: {
      walletId: args.request.walletId,
      rpId: args.request.rpId,
      authMethod: args.request.authMethod,
      accountMethodId: args.request.accountMethodId,
      ...callerBody,
    },
  });
  const created = parseCreateAddAuthMethodIntentResponse(response);
  const { accountMethodId } = args.request;
  if (accountMethodId && created.intent.targetWalletAuthMethodId !== accountMethodId) {
    throw new Error('Wallet add-auth-method intent names another method of the account');
  }
  return created;
}

/**
 * Route 2. Authenticated respond: the proof the client just collected against
 * setup's challenge travels with the ECDSA registration request, so one round
 * trip both establishes the verified authority and runs the Router leg.
 *
 * The result follows the signer plan. Mixed wallets carry deferred NEAR work
 * while ECDSA is usable. NEAR-only wallets receive their admitted Yao session
 * here and complete it before finalization.
 */
export type WalletRegistrationRespondEd25519DeferredWork = {
  status: 'deferred';
  admissionRequest: WalletRegistrationEd25519YaoStart['admissionRequest'];
};

type WalletRegistrationRespondEcdsaBundles = {
  kind: 'router_ab_ecdsa_registration_forwarded_v1';
  strictResult: RouterAbEcdsaStrictForwardedRegistrationResponseV1;
};

export type WalletRegistrationRespondResponseV2 =
  | {
      ok: true;
      registrationCeremonyId: string;
      kind: 'evm_family_ecdsa';
      ecdsa: WalletRegistrationRespondEcdsaBundles;
      ed25519?: never;
    }
  | {
      ok: true;
      registrationCeremonyId: string;
      kind: 'near_ed25519_and_evm_family_ecdsa';
      ecdsa: WalletRegistrationRespondEcdsaBundles;
      ed25519: WalletRegistrationRespondEd25519DeferredWork;
    }
  | {
      /* The verified registration response includes its admitted Yao session. */
      ok: true;
      registrationCeremonyId: string;
      kind: 'near_ed25519';
      ecdsa?: never;
      ed25519: WalletRegistrationRespondEd25519Admission;
    };

/**
 * `executed` answers a respond that carried the execute request: the Gateway
 * admitted, ran the execution and returns what the execute route returns.
 * `admitted` answers every other respond and one whose execution did not
 * complete: the client then runs the execution through the execute route.
 */
export type WalletRegistrationRespondEd25519Admission =
  | {
      readonly status: 'admitted';
      readonly admissionRequest: WalletRegistrationEd25519YaoStart['admissionRequest'];
      readonly admissionReceipt: RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
      readonly activationResult?: never;
    }
  | {
      readonly status: 'executed';
      readonly admissionRequest: WalletRegistrationEd25519YaoStart['admissionRequest'];
      readonly admissionReceipt: RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
      readonly activationResult: RouterAbEd25519YaoActivationResultV1<'registration'>;
    };

export type WalletRegistrationNearAdmissionResponseV2 = {
  ok: true;
  registrationCeremonyId: string;
  ed25519: WalletRegistrationRespondEd25519DeferredWork;
};

/**
 * Strict boundary parser for route 2.
 *
 * `kind` selects which fields are legal, so the allowed-key set is computed
 * from it: a mixed response missing its Ed25519 arm, or an ECDSA-only response
 * carrying one, is rejected rather than silently narrowed. That is the point
 * of the discriminated union — a wallet whose NEAR branch was requested but
 * whose deferred work never arrived must fail loudly here, not register as
 * ECDSA-only.
 */
function parseWalletRegistrationRespondResponseV2(
  value: unknown,
): WalletRegistrationRespondResponseV2 {
  const responseName = 'Wallet registration respond';
  const response = requireWalletRegistrationResponseObject({ responseName, field: 'body', value });
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const registrationCeremonyId = requireResponseString({
    responseName,
    field: 'registrationCeremonyId',
    value: readWalletRegistrationResponseField(response, 'registrationCeremonyId', responseName),
  });
  /* Discriminate and check shape before parsing any nested payload. A wrong
     plan shape should say so, not surface as a confusing failure from deep
     inside the ECDSA bundle parser. */
  const kind = readWalletRegistrationResponseField(response, 'kind', responseName);
  if (
    kind !== 'evm_family_ecdsa' &&
    kind !== 'near_ed25519_and_evm_family_ecdsa' &&
    kind !== 'near_ed25519'
  ) {
    throw new Error(`${responseName} response kind is invalid`);
  }
  const carriesEcdsa = kind !== 'near_ed25519';
  const carriesEd25519 = kind !== 'evm_family_ecdsa';
  assertWalletRegistrationResponseKeys(
    response,
    [
      'ok',
      'registrationCeremonyId',
      'kind',
      ...(carriesEcdsa ? ['ecdsa'] : []),
      ...(carriesEd25519 ? ['ed25519'] : []),
    ],
    responseName,
  );
  const ed25519Response = readOptionalWalletRegistrationResponseField(
    response,
    'ed25519',
    responseName,
  );
  if (carriesEd25519 && ed25519Response === undefined) {
    throw new Error(`${responseName} signer plan is missing its ed25519 deferred work`);
  }
  if (!carriesEcdsa) {
    /* No ECDSA leg ran, so there is nothing to verify in the browser. */
    return {
      ok: true,
      registrationCeremonyId,
      kind: 'near_ed25519',
      ed25519: parseWalletRegistrationRespondEd25519Admission(ed25519Response),
    };
  }
  const ecdsaRecord = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa',
    value: readWalletRegistrationResponseField(response, 'ecdsa', responseName),
  });
  assertWalletRegistrationResponseKeys(
    ecdsaRecord,
    ['kind', 'strictResult'],
    `${responseName} ecdsa`,
  );
  if (
    readWalletRegistrationResponseField(ecdsaRecord, 'kind', `${responseName} ecdsa`) !==
    'router_ab_ecdsa_registration_forwarded_v1'
  ) {
    throw new Error(`${responseName} ecdsa kind is invalid`);
  }
  const ed25519 = carriesEd25519
    ? parseWalletRegistrationRespondEd25519DeferredWork(ed25519Response)
    : null;
  const ecdsa: WalletRegistrationRespondEcdsaBundles = {
    kind: 'router_ab_ecdsa_registration_forwarded_v1',
    strictResult: parseRouterAbEcdsaStrictForwardedRegistrationResponseV1(
      readWalletRegistrationResponseField(ecdsaRecord, 'strictResult', `${responseName} ecdsa`),
    ),
  };
  return ed25519
    ? {
        ok: true,
        registrationCeremonyId,
        kind: 'near_ed25519_and_evm_family_ecdsa',
        ecdsa,
        ed25519,
      }
    : { ok: true, registrationCeremonyId, kind: 'evm_family_ecdsa', ecdsa };
}

function parseWalletRegistrationRespondEd25519Admission(
  value: unknown,
): WalletRegistrationRespondEd25519Admission {
  const responseName = 'Wallet registration respond ed25519 admission';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'ed25519', value });
  const status = readWalletRegistrationResponseField(record, 'status', responseName);
  if (status !== 'admitted' && status !== 'executed') {
    throw new Error(`${responseName} status is invalid`);
  }
  assertWalletRegistrationResponseKeys(
    record,
    [
      'status',
      'admissionRequest',
      'admissionReceipt',
      ...(status === 'executed' ? ['activationResult'] : []),
    ],
    responseName,
  );
  const request = parseRouterAbEd25519YaoRegistrationAdmissionRequestV1(
    readWalletRegistrationResponseField(record, 'admissionRequest', responseName),
  );
  const receipt = parseRouterAbEd25519YaoRegistrationActivationAdmissionReceiptV1(
    readWalletRegistrationResponseField(record, 'admissionReceipt', responseName),
  );
  if (!request.ok || !receipt.ok) {
    throw new Error(`${responseName} request or receipt is invalid`);
  }
  if (status === 'admitted') {
    return { status: 'admitted', admissionRequest: request.value, admissionReceipt: receipt.value };
  }
  const result = parseRouterAbEd25519YaoRegistrationActivationResultV1(
    readWalletRegistrationResponseField(record, 'activationResult', responseName),
  );
  if (!result.ok) throw new Error(`${responseName} activationResult is invalid`);
  return {
    status: 'executed',
    admissionRequest: request.value,
    admissionReceipt: receipt.value,
    activationResult: result.value,
  };
}

function parseWalletRegistrationRespondEd25519DeferredWork(
  value: unknown,
): WalletRegistrationRespondEd25519DeferredWork {
  const responseName = 'Wallet registration respond ed25519';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'ed25519', value });
  assertWalletRegistrationResponseKeys(record, ['status', 'admissionRequest'], responseName);
  /* `deferred` is the only legal status. Anything else would mean the server
     believes this work is already running or complete, which no client is
     entitled to assume about NEAR provisioning. */
  if (readWalletRegistrationResponseField(record, 'status', responseName) !== 'deferred') {
    throw new Error(`${responseName} status is invalid`);
  }
  const admissionRequest = parseRouterAbEd25519YaoRegistrationAdmissionRequestV1(
    readWalletRegistrationResponseField(record, 'admissionRequest', responseName),
  );
  if (!admissionRequest.ok) {
    throw new Error(`${responseName} admissionRequest is invalid`);
  }
  return {
    status: 'deferred',
    admissionRequest: admissionRequest.value,
  };
}

type WalletRegistrationSignerPlanKind = WalletRegistrationRespondResponseV2['kind'];

type RespondWalletRegistrationArgsBase = {
  relayerUrl: string;
  headers?: Record<string, string>;
  registrationCeremonyId: string;
  /** Opaque; echoed exactly as setup returned it. */
  signedSetup: string;
  onServerTiming?: (header: string | null) => void;
} & WalletRegistrationStartAuthority;

type WalletRegistrationRespondEcdsaRequest = {
  kind: 'router_ab_ecdsa_registration_v1';
  strictRegistration: RouterAbEcdsaRegistrationRequestV1;
  requestDigestB64u: string;
};

type RespondWalletRegistrationArgs =
  | (RespondWalletRegistrationArgsBase & {
      signerPlanKind: 'near_ed25519';
      ecdsa?: never;
      /**
       * The execute request that the client prepared from the admission that
       * setup described. The Gateway admits, then runs it in this request.
       */
      ed25519Execution?: RouterAbEd25519YaoActivationExecuteRequestV1<'registration'>;
    })
  | (RespondWalletRegistrationArgsBase & {
      signerPlanKind: Exclude<WalletRegistrationSignerPlanKind, 'near_ed25519'>;
      ecdsa: WalletRegistrationRespondEcdsaRequest;
      ed25519Execution?: never;
    });

/** The fields of a registration proof in a request body. The Gateway takes exactly one. */
function registrationProofBody(authority: WalletRegistrationStartAuthority) {
  const { proof } = authority;
  if (proof.kind === 'account') return { accountProof: proof.accountProof };
  return 'webauthnRegistration' in proof
    ? { webauthn_registration: proof.webauthnRegistration }
    : { emailOtpRegistrationProof: proof.emailOtpRegistrationProof };
}

function walletRegistrationRespondBody(
  args: RespondWalletRegistrationArgs,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    registrationCeremonyId: args.registrationCeremonyId,
    signedSetup: args.signedSetup,
    kind: args.signerPlanKind,
  };
  Object.assign(body, registrationProofBody(args));
  body.ecdsa = args.ecdsa;
  if (args.ed25519Execution !== undefined) body.ed25519Execution = args.ed25519Execution;
  return body;
}

export async function respondWalletRegistration(
  args: RespondWalletRegistrationArgs,
): Promise<WalletRegistrationRespondResponseV2> {
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: WALLET_REGISTRATION_RESPOND_PATH,
    headers: args.headers,
    body: walletRegistrationRespondBody(args),
    onServerTiming: args.onServerTiming,
  }).catch(async (error: unknown) => {
    if (isEndedRegistrationError(error)) {
      await registrationSetupRepository.dropCeremony(args.registrationCeremonyId);
    }
    throw error;
  });
  const responded = parseWalletRegistrationRespondResponseV2(response);
  // Only this run can go on from here. After a closed page, the next setup starts again.
  void registrationSetupRepository
    .dropCeremony(args.registrationCeremonyId)
    .catch((error: unknown) => console.warn('Registration setup journal was not cleaned', error));
  return responded;
}

export async function authorizeWalletRegistrationNearAdmission(
  args: RespondWalletRegistrationArgsBase,
): Promise<WalletRegistrationNearAdmissionResponseV2> {
  const body: Record<string, unknown> = {
    registrationCeremonyId: args.registrationCeremonyId,
    signedSetup: args.signedSetup,
  };
  Object.assign(body, registrationProofBody(args));
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: WALLET_REGISTRATION_NEAR_ADMISSION_PATH,
    headers: args.headers,
    body,
  });
  const responseName = 'Wallet registration NEAR admission';
  const record = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value: response,
  });
  assertWalletRegistrationResponseKeys(
    record,
    ['ok', 'registrationCeremonyId', 'ed25519'],
    responseName,
  );
  if (readWalletRegistrationResponseField(record, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  return {
    ok: true,
    registrationCeremonyId: requireResponseString({
      responseName,
      field: 'registrationCeremonyId',
      value: readWalletRegistrationResponseField(record, 'registrationCeremonyId', responseName),
    }),
    ed25519: parseWalletRegistrationRespondEd25519DeferredWork(
      readWalletRegistrationResponseField(record, 'ed25519', responseName),
    ),
  };
}

/**
 * Route 3. Activate absorbs finalize: one call carries the browser-verified
 * activation facts and the Email OTP enrollment material that used to ride a
 * separate finalize request, and returns the terminal wallet.
 *
 * `nearProvisioning` is a snapshot only. It never carries NEAR identifiers
 * before readiness — those appear once deferred provisioning reaches
 * `near_ready`, never from this response.
 */
/**
 * Activate absorbed two routes, so its response is the union of what both
 * returned: the finalize terminal wallet *and* the activation payload the old
 * `derivation/activate` returned.
 *
 * Both halves are load-bearing on the client. `activation` feeds
 * `finalizeRouterAbEcdsaRegistrationActivation`, and `bootstrap` feeds the
 * session bootstrap; without them the wallet registers server-side and cannot
 * sign locally, which is the opposite of what this route exists to deliver.
 *
 * Both live inside `ecdsa` alongside the wallet keys, matching the server
 * contract: one payload carrying everything the terminal leg produced. The
 * strict parser rejects a response missing them, so a server that folded the
 * legs without merging the payloads fails at the boundary rather than
 * silently producing a wallet that cannot sign.
 */
type ActivateTerminalEcdsaPayload = Extract<
  WalletRegistrationFinalizeResponse,
  { ok: true; kind: 'evm_family_ecdsa' }
>['ecdsa'] & {
  activation: RouterAbEcdsaRegistrationPublicActivationReceiptV1;
  bootstrap: ThresholdEcdsaDerivationRoleLocalBootstrapValue;
};

export type WalletRegistrationActivateResponseV2 = Extract<
  WalletRegistrationFinalizeResponse,
  { ok: true; kind: 'evm_family_ecdsa' }
> & {
  ecdsa: ActivateTerminalEcdsaPayload;
  registrationEstablishedSession: RegistrationEstablishedSessionResultV2;
  nearProvisioning?: { status: 'near_pending' };
};

function parseRegistrationEstablishedSessionResult(
  value: unknown,
  expectedWalletId: WalletId,
): RegistrationEstablishedSessionResultV2 {
  const responseName = 'Wallet registration established session';
  const parsed = parseRegistrationEstablishedSessionResultV2(value);
  if (parsed === null || (parsed.kind === 'owner_operations' ? parsed.walletId !== expectedWalletId : parsed.session.walletId !== expectedWalletId)) {
    throw new Error(`${responseName} direct session result is invalid`);
  }
  return parsed;
}

function buildWalletRegistrationFinalizeTerminalResponse(record: object, ecdsa: object): object {
  const responseName = 'Wallet registration activate';
  const registrationDiagnostics = readOptionalWalletRegistrationResponseField(
    record,
    'registrationDiagnostics',
    responseName,
  );
  const rpId = readOptionalWalletRegistrationResponseField(record, 'rpId', responseName);
  const walletCustody = readOptionalWalletRegistrationResponseField(
    record,
    'walletCustody',
    responseName,
  );
  const custodyKeyManifestDigestB64u = readOptionalWalletRegistrationResponseField(
    record,
    'custodyKeyManifestDigestB64u',
    responseName,
  );
  const terminal = {
    ok: readWalletRegistrationResponseField(record, 'ok', responseName),
    walletId: readWalletRegistrationResponseField(record, 'walletId', responseName),
    authority: readWalletRegistrationResponseField(record, 'authority', responseName),
    foundingAuthority: readWalletRegistrationResponseField(
      record,
      'foundingAuthority',
      responseName,
    ),
    foundingAuthMethod: readWalletRegistrationResponseField(
      record,
      'foundingAuthMethod',
      responseName,
    ),
    ...(registrationDiagnostics === undefined ? {} : { registrationDiagnostics }),
    ...(rpId === undefined ? {} : { rpId }),
    authMethod: readWalletRegistrationResponseField(record, 'authMethod', responseName),
    ...(walletCustody === undefined ? {} : { walletCustody }),
    ...(custodyKeyManifestDigestB64u === undefined ? {} : { custodyKeyManifestDigestB64u }),
    kind: 'evm_family_ecdsa' as const,
    ecdsa: {
      walletKeys: readWalletRegistrationResponseField(ecdsa, 'walletKeys', responseName),
    },
  };
  return terminal;
}

function buildWalletRegistrationNearFinalizeTerminalResponse(record: object): object {
  const responseName = 'Wallet registration NEAR provisioning';
  const registrationDiagnostics = readOptionalWalletRegistrationResponseField(
    record,
    'registrationDiagnostics',
    responseName,
  );
  const rpId = readOptionalWalletRegistrationResponseField(record, 'rpId', responseName);
  const walletCustody = readOptionalWalletRegistrationResponseField(
    record,
    'walletCustody',
    responseName,
  );
  const custodyKeyManifestDigestB64u = readOptionalWalletRegistrationResponseField(
    record,
    'custodyKeyManifestDigestB64u',
    responseName,
  );
  return {
    ok: readWalletRegistrationResponseField(record, 'ok', responseName),
    walletId: readWalletRegistrationResponseField(record, 'walletId', responseName),
    authority: readWalletRegistrationResponseField(record, 'authority', responseName),
    foundingAuthority: readWalletRegistrationResponseField(
      record,
      'foundingAuthority',
      responseName,
    ),
    foundingAuthMethod: readWalletRegistrationResponseField(
      record,
      'foundingAuthMethod',
      responseName,
    ),
    ...(registrationDiagnostics === undefined ? {} : { registrationDiagnostics }),
    ...(rpId === undefined ? {} : { rpId }),
    authMethod: readWalletRegistrationResponseField(record, 'authMethod', responseName),
    ...(walletCustody === undefined ? {} : { walletCustody }),
    ...(custodyKeyManifestDigestB64u === undefined ? {} : { custodyKeyManifestDigestB64u }),
    kind: 'near_ed25519' as const,
    authorityScope: readWalletRegistrationResponseField(record, 'authorityScope', responseName),
    accountProvisioning: readWalletRegistrationResponseField(
      record,
      'accountProvisioning',
      responseName,
    ),
    resolvedAccount: readWalletRegistrationResponseField(record, 'resolvedAccount', responseName),
    ed25519: readWalletRegistrationResponseField(record, 'ed25519', responseName),
  };
}

/**
 * Strict boundary parser for route 3.
 *
 * The terminal wallet body is exactly the finalize success this route
 * absorbed, so it is parsed by the existing finalize parser rather than a
 * second copy that could drift from it. Only `nearProvisioning` is new.
 *
 * That field is a status and nothing else: NEAR identifiers before readiness
 * are precisely what the deferred lifecycle exists to prevent, so a payload
 * carrying them here is rejected instead of passed through.
 */
function parseWalletRegistrationActivateResponseV2(
  value: unknown,
): WalletRegistrationActivateResponseV2 {
  const responseName = 'Wallet registration activate';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'body', value });
  const kind = readWalletRegistrationResponseField(record, 'kind', responseName);
  const nearProvisioning = readOptionalWalletRegistrationResponseField(
    record,
    'nearProvisioning',
    responseName,
  );
  const rawEstablishedSession = readOptionalWalletRegistrationResponseField(
    record,
    'registrationEstablishedSession',
    responseName,
  );
  if (kind !== 'evm_family_ecdsa') {
    throw new Error(`${responseName} response has invalid kind`);
  }
  const ecdsaRecord = requireWalletRegistrationResponseObject({
    responseName,
    field: 'ecdsa',
    value: readWalletRegistrationResponseField(record, 'ecdsa', responseName),
  });
  assertWalletRegistrationResponseKeys(
    record,
    [
      'ok',
      'walletId',
      'authority',
      'foundingAuthority',
      'foundingAuthMethod',
      'registrationDiagnostics',
      'rpId',
      'authMethod',
      'walletCustody',
      'custodyKeyManifestDigestB64u',
      'kind',
      'ecdsa',
      'nearProvisioning',
      'registrationEstablishedSession',
    ],
    responseName,
  );
  assertWalletRegistrationResponseKeys(
    ecdsaRecord,
    ['walletKeys', 'activation', 'bootstrap'],
    responseName,
  );
  const activation = readOptionalWalletRegistrationResponseField(
    ecdsaRecord,
    'activation',
    responseName,
  );
  const bootstrap = readOptionalWalletRegistrationResponseField(
    ecdsaRecord,
    'bootstrap',
    responseName,
  );
  /* Validate the snapshot before the terminal body, so a leaked NEAR
     identifier is reported as such rather than buried behind whatever the
     finalize parser objects to first. */
  if (nearProvisioning !== undefined) {
    const provisioning = requireWalletRegistrationResponseObject({
      responseName,
      field: 'nearProvisioning',
      value: nearProvisioning,
    });
    assertWalletRegistrationResponseKeys(
      provisioning,
      ['status'],
      `${responseName} nearProvisioning`,
    );
    if (
      readWalletRegistrationResponseField(
        provisioning,
        'status',
        `${responseName} nearProvisioning`,
      ) !== 'near_pending'
    ) {
      throw new Error(`${responseName} nearProvisioning status is invalid`);
    }
  }
  /* Without these the wallet cannot sign locally, so their absence is a
     failure of the route rather than an optional extra. */
  if (activation === undefined || bootstrap === undefined) {
    throw new Error(
      `${responseName} is missing the activation payload the client needs to build its ECDSA session`,
    );
  }
  const finalizeTerminal = buildWalletRegistrationFinalizeTerminalResponse(record, ecdsaRecord);
  const finalized = parseWalletRegistrationFinalizeResponse({
    value: finalizeTerminal,
    expectedKind: 'evm_family_ecdsa',
  });
  if (!finalized.ok || finalized.kind !== 'evm_family_ecdsa') {
    throw new Error(`${responseName} did not return an activated ECDSA wallet`);
  }
  const registrationEstablishedSession = parseRegistrationEstablishedSessionResult(
    rawEstablishedSession,
    finalized.walletId,
  );
  return {
    ...finalized,
    ecdsa: {
      ...finalized.ecdsa,
      activation: parseRouterAbEcdsaRegistrationPublicActivationReceiptV1(activation),
      bootstrap: parseThresholdEcdsaDerivationRoleLocalBootstrapValue(bootstrap),
    },
    registrationEstablishedSession,
    ...(nearProvisioning === undefined
      ? {}
      : { nearProvisioning: { status: 'near_pending' as const } }),
  };
}

type ActivateWalletRegistrationArgsBase = {
  relayerUrl: string;
  headers?: Record<string, string>;
  registrationCeremonyId: string;
  signedSetup: string;
  idempotencyKey: string;
  emailOtpEnrollment?: WalletEmailOtpEnrollmentMaterialV1;
  /** The custody ceremony's sealed output for the key set this call activates. */
  walletCustodyCommit?: WalletCustodyCeremonyCommitPayload;
  onServerTiming?: (header: string | null) => void;
};

type WalletRegistrationActivateEcdsaRequest = {
  activationCorrelationId: CorrelationId;
  activationRequestDigestB64u: string;
  clientActivation: RouterAbEcdsaVerifiedClientActivationFactsV1;
  expectedKeyHandles?: string[];
};

type ActivateWalletRegistrationArgs = ActivateWalletRegistrationArgsBase & {
  signerPlanKind: Exclude<WalletRegistrationSignerPlanKind, 'near_ed25519'>;
  ecdsa: WalletRegistrationActivateEcdsaRequest;
};

function walletRegistrationActivateBody(
  args: ActivateWalletRegistrationArgs,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    registrationCeremonyId: args.registrationCeremonyId,
    kind: args.signerPlanKind,
    signedSetup: args.signedSetup,
    idempotencyKey: args.idempotencyKey,
  };
  body.ecdsa = args.ecdsa;
  if (args.emailOtpEnrollment) body.emailOtpEnrollment = args.emailOtpEnrollment;
  if (args.walletCustodyCommit) body.walletCustodyCommit = args.walletCustodyCommit;
  return body;
}

export async function activateWalletRegistration(
  args: ActivateWalletRegistrationArgs,
): Promise<WalletRegistrationActivateResponseV2> {
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: WALLET_REGISTRATION_ACTIVATE_PATH,
    headers: args.headers,
    body: walletRegistrationActivateBody(args),
    onServerTiming: args.onServerTiming,
  });
  return parseWalletRegistrationActivateResponseV2(response);
}

/**
 * Finalizes the NEAR signer after Yao and the recovery backup complete.
 *
 * One completion path serves both plans: an Ed25519-only wallet installs its
 * sole signer here, and a mixed wallet's NEAR arm lands here too. It carries
 * its own idempotency key because it is a separate effect from activate's —
 * sharing one would let a retry of this call replay activate's commit.
 *
 * A retryable failure retains the client checkpoint. Repeating the same
 * request replays its committed result without issuing another credential.
 */
type WalletRegistrationNearProvisioningFinalizeSuccessV2 = Extract<
  WalletRegistrationFinalizeResponse,
  { ok: true; kind: 'near_ed25519' }
>;

type WalletRegistrationNearProvisioningSuccessBaseV2 = {
  registrationEstablishedSession: RegistrationEstablishedSessionResultV2;
  nearProvisioning: { status: 'near_ready' };
};

export type WalletRegistrationNearProvisioningResponseV2 =
  | (Extract<
      WalletRegistrationNearProvisioningFinalizeSuccessV2,
      { authMethod: { kind: 'passkey' } }
    > &
      WalletRegistrationNearProvisioningSuccessBaseV2 & {
        sessionSeal?: WalletRegistrationSessionSealResponse;
      })
  | (Extract<
      WalletRegistrationNearProvisioningFinalizeSuccessV2,
      { authMethod: { kind: 'email_otp' } }
    > &
      WalletRegistrationNearProvisioningSuccessBaseV2 & {
        sessionSeal?: never;
      })
  | {
      ok: false;
      code: string;
      message: string;
      nearProvisioning?: { status: 'near_failed_retryable' };
    };

type WalletRegistrationSessionSealResponse = SigningSessionSealEvaluation & {
  readonly expiresAtMs: number;
  readonly remainingUses: number;
};

function parseWalletRegistrationSessionSealResponse(
  value: unknown,
): WalletRegistrationSessionSealResponse {
  const responseName = 'Wallet registration session seal';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'body', value });
  assertWalletRegistrationResponseKeys(
    record,
    [...SIGNING_SESSION_SEAL_EVALUATION_FIELDS, 'expiresAtMs', 'remainingUses'],
    responseName,
  );
  const evaluation = readSigningSessionSealEvaluation(record);
  const expiresAtMs = readWalletRegistrationResponseField(record, 'expiresAtMs', responseName);
  const remainingUses = readWalletRegistrationResponseField(record, 'remainingUses', responseName);
  if (
    !evaluation ||
    typeof expiresAtMs !== 'number' ||
    !Number.isSafeInteger(expiresAtMs) ||
    expiresAtMs <= 0 ||
    typeof remainingUses !== 'number' ||
    !Number.isSafeInteger(remainingUses) ||
    remainingUses < 0
  ) {
    throw new Error(`${responseName} is invalid`);
  }
  return { ...evaluation, expiresAtMs, remainingUses };
}

function parseWalletRegistrationNearProvisioningResponseV2(
  value: unknown,
): WalletRegistrationNearProvisioningResponseV2 {
  const responseName = 'Wallet registration NEAR provisioning';
  const record = requireWalletRegistrationResponseObject({ responseName, field: 'body', value });
  if (readWalletRegistrationResponseField(record, 'ok', responseName) !== true) {
    const allowed = ['ok', 'code', 'message', 'nearProvisioning'] as const;
    assertWalletRegistrationResponseKeys(record, allowed, responseName);
    const code = readWalletRegistrationResponseField(record, 'code', responseName);
    const message = readWalletRegistrationResponseField(record, 'message', responseName);
    if (typeof code !== 'string' || typeof message !== 'string') {
      throw new Error(`${responseName} failure is invalid`);
    }
    const nearProvisioning = readOptionalWalletRegistrationResponseField(
      record,
      'nearProvisioning',
      responseName,
    );
    if (nearProvisioning !== undefined) {
      const status = requireWalletRegistrationResponseObject({
        responseName,
        field: 'nearProvisioning',
        value: nearProvisioning,
      });
      assertWalletRegistrationResponseKeys(status, ['status'], `${responseName} nearProvisioning`);
      if (
        readWalletRegistrationResponseField(
          status,
          'status',
          `${responseName} nearProvisioning`,
        ) !== 'near_failed_retryable'
      ) {
        throw new Error(`${responseName} failure status is invalid`);
      }
      return {
        ok: false,
        code,
        message,
        nearProvisioning: { status: 'near_failed_retryable' },
      };
    }
    return { ok: false, code, message };
  }
  assertWalletRegistrationResponseKeys(
    record,
    [
      'ok',
      'walletId',
      'authority',
      'foundingAuthority',
      'foundingAuthMethod',
      'registrationDiagnostics',
      'rpId',
      'authMethod',
      'walletCustody',
      'custodyKeyManifestDigestB64u',
      'kind',
      'accountProvisioning',
      'resolvedAccount',
      'ed25519',
      'authorityScope',
      'nearProvisioning',
      'registrationEstablishedSession',
      'sessionSeal',
    ],
    responseName,
  );
  const provisioning = requireWalletRegistrationResponseObject({
    responseName,
    field: 'nearProvisioning',
    value: readWalletRegistrationResponseField(record, 'nearProvisioning', responseName),
  });
  assertWalletRegistrationResponseKeys(
    provisioning,
    ['status'],
    `${responseName} nearProvisioning`,
  );
  if (
    readWalletRegistrationResponseField(
      provisioning,
      'status',
      `${responseName} nearProvisioning`,
    ) !== 'near_ready'
  ) {
    throw new Error(`${responseName} success status is invalid`);
  }
  const finalized = parseWalletRegistrationFinalizeResponse({
    value: buildWalletRegistrationNearFinalizeTerminalResponse(record),
    expectedKind: 'near_ed25519',
  });
  if (!finalized.ok || finalized.kind !== 'near_ed25519') {
    throw new Error(`${responseName} did not return a finalized Ed25519 wallet`);
  }
  const sessionSeal = readOptionalWalletRegistrationResponseField(
    record,
    'sessionSeal',
    responseName,
  );
  const registrationEstablishedSession = parseRegistrationEstablishedSessionResult(
    readWalletRegistrationResponseField(record, 'registrationEstablishedSession', responseName),
    finalized.walletId,
  );
  if (isEmailOtpWalletRegistrationFinalizeResponse(finalized)) {
    if (sessionSeal !== undefined) {
      throw new Error(`${responseName} returned a session seal for an Email OTP authority`);
    }
    return {
      ...finalized,
      nearProvisioning: { status: 'near_ready' },
      registrationEstablishedSession,
    };
  }
  const success = {
    ...finalized,
    nearProvisioning: { status: 'near_ready' } as const,
    registrationEstablishedSession,
  };
  if (sessionSeal === undefined) return success;
  return { ...success, sessionSeal: parseWalletRegistrationSessionSealResponse(sessionSeal) };
}

type CompleteWalletRegistrationNearProvisioningBaseArgs = {
  relayerUrl: string;
  headers?: Record<string, string>;
  registrationCeremonyId: string;
  signedSetup: string;
  /** Distinct from activate's: a separate effect needs a separate key. */
  idempotencyKey: string;
  ed25519: { activationReference: WalletRegistrationEd25519YaoActivationReference };
  /**
   * The custody ceremony's sealed output. For an Ed25519-only wallet this is
   * the call that establishes custody: activate had no key set to seal against.
   */
  walletCustodyCommit?: WalletCustodyCeremonyCommitPayload;
  onServerTiming?: (header: string | null) => void;
};

type CompleteWalletRegistrationNearProvisioningArgs =
  CompleteWalletRegistrationNearProvisioningBaseArgs &
    (
      | {
          auth:
            | { kind: 'passkey' }
            | {
                kind: 'email_otp';
                enrollment: WalletEmailOtpEnrollmentMaterialV1;
              };
          sessionSeal?: never;
        }
      | {
          auth: { kind: 'passkey' };
          sessionSeal: {
            readonly thresholdSessionId: string;
            readonly blindedElementB64u: string;
            readonly keyVersion?: string;
          };
        }
    );

export async function completeWalletRegistrationNearProvisioning(
  args: CompleteWalletRegistrationNearProvisioningArgs,
): Promise<WalletRegistrationNearProvisioningResponseV2> {
  const body: Record<string, unknown> = {
    registrationCeremonyId: args.registrationCeremonyId,
    signedSetup: args.signedSetup,
    idempotencyKey: args.idempotencyKey,
    ed25519: args.ed25519,
  };

  if (args.auth.kind === 'email_otp') {
    body.emailOtpEnrollment = args.auth.enrollment;
  }
  if (args.walletCustodyCommit) body.walletCustodyCommit = args.walletCustodyCommit;
  if (args.sessionSeal) body.sessionSeal = args.sessionSeal;
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: WALLET_REGISTRATION_NEAR_PROVISIONING_PATH,
    headers: args.headers,
    body,
    ...(args.onServerTiming ? { onServerTiming: args.onServerTiming } : {}),
  });
  return parseWalletRegistrationNearProvisioningResponseV2(response);
}

type FinalizeWalletRegistrationBaseArgs = {
  relayerUrl: string;
  headers?: Record<string, string>;
  registrationCeremonyId: string;
  idempotencyKey: string;
  emailOtpEnrollment?: WalletEmailOtpEnrollmentMaterialV1;
};

export type FinalizeWalletRegistrationArgs = FinalizeWalletRegistrationBaseArgs &
  (
    | {
        kind: 'near_ed25519';
        ed25519: { activationReference: WalletRegistrationEd25519YaoActivationReference };
        ecdsa?: never;
      }
    | {
        kind: 'evm_family_ecdsa';
        ecdsa: { expectedKeyHandles?: string[] };
        ed25519?: never;
      }
  );

function addSignerAuthBody(auth: AddSignerAuth): unknown {
  switch (auth.kind) {
    case 'webauthn_assertion':
      return {
        kind: 'webauthn_assertion',
        rpId: auth.rpId,
        credential: auth.credential,
        expectedChallengeDigestB64u: auth.expectedChallengeDigestB64u,
      };
  }
}

function addAuthMethodAuthBody(auth: AddAuthMethodAuth): unknown {
  switch (auth.kind) {
    case 'webauthn_assertion':
      return {
        kind: 'webauthn_assertion',
        rpId: auth.rpId,
        credential: auth.credential,
        expectedChallengeDigestB64u: auth.expectedChallengeDigestB64u,
      };
    case 'wallet_session':
      // The kind only. The token is the bearer credential, and the server
      // refuses a body that carries session or credential facts.
      return { kind: 'wallet_session' };
    case 'email_otp':
      return {
        kind: 'email_otp',
        challengeId: auth.challengeId,
        ...(auth.statement !== undefined
          ? { statement: auth.statement }
          : { otpCode: auth.otpCode }),
        expectedChallengeDigestB64u: auth.expectedChallengeDigestB64u,
      };
  }
}

function addAuthMethodAuthorityBody(
  authority: WalletAddAuthMethodAuthority,
): Record<string, unknown> {
  switch (authority.kind) {
    case 'passkey':
      return {};
    case 'email_otp':
      return registrationProofBody(authority);
  }
}

export async function startWalletAddSigner(args: {
  relayerUrl: string;
  walletId: WalletId;
  addSignerIntentGrant: AddSignerIntentGrant;
  addSignerIntentDigestB64u: string;
  intent: AddSignerIntentV1;
  auth: AddSignerAuth;
}): Promise<WalletAddSignerStartResponse> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-signer start');
  const value = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/start`,
    body: {
      addSignerIntentGrant: args.addSignerIntentGrant,
      addSignerIntentDigestB64u: args.addSignerIntentDigestB64u,
      intent: args.intent,
      auth: addSignerAuthBody(args.auth),
    },
  });
  return parseWalletAddSignerStartResponse({ value, expectedIntent: args.intent });
}

function parseAddAuthMethodEmailOtpChallengeResponse(value: unknown): {
  challengeId: string;
  expiresAtMs: number;
  emailHint: string;
} {
  const responseName = 'Email OTP enrollment code';
  const response = requireWalletRegistrationResponseObject({
    responseName,
    field: 'body',
    value,
  });
  assertWalletRegistrationResponseKeys(
    response,
    ['ok', 'challengeId', 'expiresAtMs', 'emailHint'],
    responseName,
  );
  if (readWalletRegistrationResponseField(response, 'ok', responseName) !== true) {
    throw new Error(`${responseName} response is not successful`);
  }
  const challengeIdValue = readWalletRegistrationResponseField(
    response,
    'challengeId',
    responseName,
  );
  if (typeof challengeIdValue !== 'string' || !challengeIdValue.trim()) {
    throw new Error(`${responseName} response missing challengeId`);
  }
  const expiresAtMs = readWalletRegistrationResponseField(response, 'expiresAtMs', responseName);
  if (typeof expiresAtMs !== 'number' || !Number.isSafeInteger(expiresAtMs) || expiresAtMs < 1) {
    throw new Error(`${responseName} response has invalid expiresAtMs`);
  }
  const emailHint = readWalletRegistrationResponseField(response, 'emailHint', responseName);
  if (typeof emailHint !== 'string') {
    throw new Error(`${responseName} response has invalid emailHint`);
  }
  return {
    challengeId: challengeIdValue.trim(),
    expiresAtMs,
    emailHint,
  };
}

/**
 * Sends the enrollment code for an Email OTP addition.
 *
 * Carries no address: the server reads it from the intent the grant names, so
 * a client cannot redirect a wallet's enrollment code. Callable more than once
 * for the same intent, which is what a resend is.
 */
export async function requestAddAuthMethodEmailOtpChallenge(
  args: AddAuthMethodEmailOtpChallengeRequest,
): Promise<{ challengeId: string; expiresAtMs: number; emailHint: string }> {
  return parseAddAuthMethodEmailOtpChallengeResponse(
    await postAddAuthMethodEmailOtpChallenge(args, {}),
  );
}

/**
 * Asks for the code of the wallet's Email OTP method, the source of a passkey addition. With
 * `proofChallenge` in the answer, the Auth Worker sends the code; otherwise the Gateway sent it.
 */
export async function requestAddAuthMethodSourceCode(
  args: AddAuthMethodEmailOtpChallengeRequest,
  codeSender: { readonly codeSender?: 'auth_worker' },
): Promise<
  | { challengeId: string; expiresAtMs: number; emailHint: string }
  | { proofChallenge: Record<string, unknown> }
> {
  const response = await postAddAuthMethodEmailOtpChallenge(args, codeSender);
  if (!isPlainObject(response) || !Object.hasOwn(response, 'proofChallenge')) {
    return parseAddAuthMethodEmailOtpChallengeResponse(response);
  }
  assertWalletRegistrationResponseKeys(response, ['ok', 'proofChallenge'], 'Email OTP source code');
  if (response.ok !== true || !isPlainObject(response.proofChallenge)) {
    throw new Error('Email OTP source code response is not successful');
  }
  return { proofChallenge: response.proofChallenge };
}

type AddAuthMethodEmailOtpChallengeRequest = {
  relayerUrl: string;
  walletId: WalletId;
  addAuthMethodIntentGrant: AddAuthMethodIntentGrant;
  addAuthMethodIntentDigestB64u: string;
};

async function postAddAuthMethodEmailOtpChallenge(
  args: AddAuthMethodEmailOtpChallengeRequest,
  codeSender: { readonly codeSender?: 'auth_worker' },
): Promise<unknown> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for the Email OTP enrollment code');
  return await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/auth-methods/email-otp/challenge`,
    body: {
      addAuthMethodIntentGrant: args.addAuthMethodIntentGrant,
      addAuthMethodIntentDigestB64u: args.addAuthMethodIntentDigestB64u,
      ...codeSender,
    },
  });
}

export async function startWalletAddAuthMethod(args: {
  relayerUrl: string;
  walletId: WalletId;
  addAuthMethodIntentGrant: AddAuthMethodIntentGrant;
  addAuthMethodIntentDigestB64u: string;
  intent: AddAuthMethodIntentV1;
  auth: AddAuthMethodAuth;
  authority: WalletAddAuthMethodAuthority;
}): Promise<WalletAddAuthMethodStartResponse> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-auth-method start');
  const value = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/auth-methods/start`,
    body: {
      addAuthMethodIntentGrant: args.addAuthMethodIntentGrant,
      addAuthMethodIntentDigestB64u: args.addAuthMethodIntentDigestB64u,
      intent: args.intent,
      auth: addAuthMethodAuthBody(args.auth),
      ...addAuthMethodAuthorityBody(args.authority),
    },
    ...(args.auth.kind === 'wallet_session'
      ? { headers: { authorization: `Bearer ${args.auth.walletSessionToken}` } }
      : {}),
  });
  return parseWalletAddAuthMethodStartResponse({ value, expectedIntent: args.intent });
}

export async function respondWalletAddSignerEcdsa(args: {
  relayerUrl: string;
  walletId: WalletId;
  addSignerCeremonyId: string;
  ecdsa: {
    kind: 'router_ab_ecdsa_registration_v1';
    strictRegistration: RouterAbEcdsaRegistrationRequestV1;
    requestDigestB64u: string;
  };
}): Promise<WalletAddSignerEcdsaRespondResponse> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-signer ECDSA respond');
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/derivation/respond`,
    body: {
      addSignerCeremonyId: args.addSignerCeremonyId,
      ecdsa: args.ecdsa,
    },
  });
  return parseWalletAddSignerEcdsaRespondResponse(response);
}

export async function activateWalletAddSignerEcdsa(args: {
  relayerUrl: string;
  walletId: WalletId;
  addSignerCeremonyId: string;
  activationCorrelationId: CorrelationId;
  publicFacts: RouterAbEcdsaVerifiedClientActivationFactsV1;
  expectedActivationRequestDigest: RouterAbPublicDigest32V1Wire;
}): Promise<WalletAddSignerEcdsaActivationResponse> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-signer ECDSA activation');
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/derivation/activate`,
    body: {
      addSignerCeremonyId: args.addSignerCeremonyId,
      ecdsa: {
        kind: 'router_ab_ecdsa_registration_activation_v1',
        activationCorrelationId: args.activationCorrelationId,
        publicFacts: args.publicFacts,
        expectedActivationRequestDigest: args.expectedActivationRequestDigest,
      },
    },
  });
  return parseWalletAddSignerEcdsaActivationResponse(response);
}

export type FinalizeWalletAddSignerArgs = {
  relayerUrl: string;
  walletId: WalletId;
  addSignerCeremonyId: string;
  idempotencyKey: string;
} & (
  | {
      kind: 'near_ed25519';
      ed25519: {
        activationReference: WalletRegistrationEd25519YaoActivationReference;
      };
      custodyKeySet: {
        readonly kind: 'near_ed25519_v1';
        readonly keyManifestDigestB64u: string;
        readonly registeredPublicKeyB64u: string;
      };
      ecdsa?: never;
    }
  | {
      kind: 'evm_family_ecdsa';
      ecdsa: {
        expectedKeyHandles?: string[];
      };
      custodyKeySet: {
        readonly kind: 'evm_family_ecdsa_v1';
        readonly keyManifestDigestB64u: string;
        readonly clientRootPublicKey33B64u: string;
      };
      ed25519?: never;
    }
);

function addSignerFinalizeBody(args: FinalizeWalletAddSignerArgs): unknown {
  switch (args.kind) {
    case 'near_ed25519':
      return {
        addSignerCeremonyId: args.addSignerCeremonyId,
        idempotencyKey: args.idempotencyKey,
        kind: args.kind,
        ed25519: args.ed25519,
        custodyKeySet: args.custodyKeySet,
      };
    case 'evm_family_ecdsa':
      return {
        addSignerCeremonyId: args.addSignerCeremonyId,
        idempotencyKey: args.idempotencyKey,
        kind: args.kind,
        ecdsa: args.ecdsa,
        custodyKeySet: args.custodyKeySet,
      };
  }
}

export async function finalizeWalletAddSigner(
  args: FinalizeWalletAddSignerArgs,
): Promise<WalletAddSignerFinalizeResponse> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-signer finalize');
  const value = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/finalize`,
    body: addSignerFinalizeBody(args),
  });
  return parseWalletAddSignerFinalizeResponse({ value, expectedKind: args.kind });
}

export async function finalizeWalletAddAuthMethod(
  args:
    | {
        relayerUrl: string;
        walletId: WalletId;
        addAuthMethodCeremonyId: string;
        passkeyProof: RegistrationPasskeyProof;
        custodyEnvelope: PasskeyCustodyEnvelopeRecord;
        emailOtpTarget?: never;
      }
    | {
        /* The Email OTP target: verified by its one-use grant, so the body
           carries the resealed envelope and no created credential. The
           enrollment target says whether this addition creates the wallet's
           shared Email enrollment or binds to the one it already has. */
        relayerUrl: string;
        walletId: WalletId;
        addAuthMethodCeremonyId: string;
        passkeyProof?: never;
        custodyEnvelope: PasskeyCustodyEnvelopeRecord;
        emailOtpTarget: WalletAddAuthMethodEmailOtpTargetV1;
      }
    | {
        relayerUrl: string;
        walletId: WalletId;
        addAuthMethodCeremonyId: string;
        passkeyProof?: never;
        custodyEnvelope?: never;
        emailOtpTarget?: never;
      },
): Promise<WalletAddAuthMethodFinalizeSuccess> {
  const walletId = String(args.walletId || '').trim();
  if (!walletId) throw new Error('walletId is required for add-auth-method finalize');
  const body =
    args.custodyEnvelope === undefined
      ? { addAuthMethodCeremonyId: args.addAuthMethodCeremonyId }
      : args.passkeyProof === undefined
        ? {
            addAuthMethodCeremonyId: args.addAuthMethodCeremonyId,
            custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(args.custodyEnvelope),
            emailOtpTarget: args.emailOtpTarget,
          }
        : {
            addAuthMethodCeremonyId: args.addAuthMethodCeremonyId,
            ...(args.passkeyProof.kind === 'new'
              ? { webauthnRegistration: args.passkeyProof.webauthnRegistration }
              : { accountProof: args.passkeyProof.accountProof }),
            custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(args.custodyEnvelope),
          };
  const request = {
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/auth-methods/finalize`,
    body,
  };
  let response: unknown;
  try {
    response = await postJson(request);
  } catch (error: unknown) {
    /* The Gateway commits finalize once per ceremony and replays that outcome
       for the exact same request, so a lost response (fetch rejects with a
       TypeError) is recovered by asking again with the same body. A Gateway
       answer, even a refusal, is final. */
    if (!(error instanceof TypeError)) throw error;
    response = await postJson(request);
  }
  return parseWalletAddAuthMethodFinalizeResponse(response);
}

export async function fetchWalletEcdsaKeyFactsInventoryWithOperationCredential(args: {
  relayerUrl: string;
  walletId: WalletId;
  rpId: string;
  operationCredential: EcdsaKeyFactsInventoryWalletSessionCredential;
  keyTargets: readonly WalletEcdsaKeyFactsInventoryTarget[];
}): Promise<WalletEcdsaKeyFactsInventoryResponse> {
  const walletId = String(args.walletId || '').trim();
  const rpId = String(args.rpId || '').trim();
  const operationCredential = args.operationCredential;
  if (!walletId) {
    throw new Error('walletId is required for ECDSA key-facts inventory');
  }
  if (!rpId) {
    throw new Error('rpId is required for ECDSA key-facts inventory');
  }
  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/ecdsa/key-facts/inventory`,
    headers: buildWalletSessionAuthorizationHeaders(operationCredential),
    body: {
      rpId,
      keyTargets: args.keyTargets,
      auth: {
        kind: operationCredential.kind,
        walletSessionId: operationCredential.walletSessionId,
      },
    },
  });
  return parseWalletEcdsaKeyFactsInventoryResponse({
    value: response,
    walletId: args.walletId,
    rpId,
  });
}

export async function fetchWalletEcdsaKeyFactsInventoryWithWebAuthn(args: {
  relayerUrl: string;
  walletId: WalletId;
  rpId: string;
  credential: WebAuthnAuthenticationCredential;
  keyTargets: readonly WalletEcdsaKeyFactsInventoryTarget[];
  serverNonceB64u: string;
  expectedChallengeDigestB64u: string;
  runtimePolicyScope?: ThresholdRuntimePolicyScope;
}): Promise<WalletEcdsaKeyFactsInventoryResponse> {
  const walletId = String(args.walletId || '').trim();
  const rpId = String(args.rpId || '').trim();
  const serverNonceB64u = String(args.serverNonceB64u || '').trim();
  const expectedChallengeDigestB64u = String(args.expectedChallengeDigestB64u || '').trim();
  if (!walletId) {
    throw new Error('walletId is required for ECDSA key-facts inventory');
  }
  if (!rpId) {
    throw new Error('rpId is required for ECDSA key-facts inventory');
  }
  if (!serverNonceB64u || !expectedChallengeDigestB64u) {
    throw new Error('WebAuthn ECDSA key-facts inventory requires challenge binding');
  }

  const response = await postJson({
    relayerUrl: args.relayerUrl,
    path: `/wallets/${encodeURIComponent(walletId)}/signers/ecdsa/key-facts/inventory`,
    body: {
      rpId,
      keyTargets: args.keyTargets,
      auth: {
        kind: 'webauthn_assertion',
        credential: args.credential,
        serverNonceB64u,
        expectedChallengeDigestB64u,
        ...(args.runtimePolicyScope ? { runtimePolicyScope: args.runtimePolicyScope } : {}),
      },
    },
  });
  return parseWalletEcdsaKeyFactsInventoryResponse({
    value: response,
    walletId: args.walletId,
    rpId,
  });
}
