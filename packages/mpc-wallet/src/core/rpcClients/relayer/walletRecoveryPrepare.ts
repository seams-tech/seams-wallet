import { buildRelayerJsonPostRequestInit, normalizeRelayerBaseUrl } from './relayerHttp';
import {
  parseDigestField,
  parseEnvelopeCiphertextB64u,
  parseEnvelopeNonceB64u,
  parseUnixMs,
  type EnvelopeCiphertextB64u,
  type EnvelopeNonceB64u,
} from '@protocol/passkey-custody';
import {
  parseWalletRecoveryEnvelopeEntry,
  type WalletRecoveryEnvelopeEntry,
} from '@protocol/wallet-recovery';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import { requireArray } from '@shared/utils/validation';
import {
  wireLiteral,
  wireObject,
  wireResult,
  type AllTrue,
  type ParsesExactly,
  type WireParser,
} from '@shared/utils/wireSchema';
import { parseRouterAbMpcMaterialActivationRef } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import type {
  RouterAbEd25519YaoApplicationBindingFactsV1,
  RouterAbEd25519YaoLifecycleScopeV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import type { WalletRecoveryPreparationNearRecoveryBasisV1 } from '@protocol/wallet-recovery/walletRecoveryPreparation';
import {
  parseRouterAbEcdsaDerivationPublicCapabilityV1,
  parseRouterAbEcdsaRegistrationActivationReceiptV1,
  type RouterAbEcdsaRegistrationActivationReceiptV1,
  type RouterAbEcdsaDerivationPublicCapabilityV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import {
  parseWalletRecoveryEcdsaPossessionChallengeV1,
  type WalletRecoveryEcdsaPossessionChallengeV1,
} from '@protocol/wallet-recovery/walletRecoveryEcdsaPossession';
import {
  parseEcdsaServerGeneration,
  type EcdsaServerGeneration,
} from '@protocol/router-ab/ecdsaCapabilityActivation';
import {
  normalizeRuntimePolicyScope,
  type RuntimePolicyScope,
} from '@protocol/threshold/signingRootScope';
import {
  parseWebAuthnCredentialIdB64u,
  parseWebAuthnRpId,
  parseWalletAuthMethodId,
  parseWalletAuthorityId,
  parseWalletRecoveryOperationId,
  parseWalletId,
  type WalletId,
  type WebAuthnCredentialIdB64u,
  type WebAuthnRpId,
  type WalletAuthMethodId,
  type WalletAuthorityId,
  type WalletRecoveryOperationId,
} from '@protocol/domainIds';
import { parseDeviceId, type DeviceId } from '@protocol/authorization/capabilityKinds';
import { base64UrlDecode, base64UrlEncode } from '@shared/utils/base64';
import {
  PASSKEY_PRF_FIRST_SALT_V1,
  PASSKEY_PRF_SECOND_SALT_V1,
} from '@protocol/signingSessionSeal';
import {
  ecdsaClientRootPublicKey33B64uFromString,
  parseSdkEcdsaDerivationSigningRootId,
  parseSdkEcdsaDerivationSigningRootVersion,
  parseSdkEcdsaDerivationThresholdKeyId,
  type EcdsaClientRootPublicKey33B64u,
  type EcdsaThresholdKeyId,
  type SigningRootId,
  type SigningRootVersion,
} from '@protocol/threshold/ecdsaDerivationRoleLocalBootstrap';
import type { ThresholdEcdsaChainTarget } from '@/core/platform/types';
import { thresholdEcdsaChainTargetKey } from '@protocol/router-ab/thresholdEcdsaChainTarget';
import { requireEvmFamilySigningKeySlotId } from '@protocol/signing-lanes';
import {
  parseRecoveryCodeReservationId,
  type RecoveryCodeReservationId,
} from '@protocol/wallet-recovery/recoveryCodeReservation';
import {
  parseWalletRecoveryTargetV1,
  type WalletRecoveryTargetV1,
} from '@protocol/wallet-recovery/walletRecoveryTarget';

/**
 * Preparing an admitted wallet recovery.
 *
 * The response is ciphertext: a wrapped manifest KEK and the entry ciphertexts
 * it opens. The code never leaves this call, and the server cannot open what
 * it returns — it only matched a derived identifier against stored wraps.
 *
 * Unknown and malformed codes remain generic. A consumed code has a durable
 * locator tombstone and receives the distinct `consumed` result used by the
 * recovery menu.
 *
 * `conflict` is the exception worth distinguishing, because it is the one
 * failure where the same code is still worth trying again.
 */

const WALLET_RECOVERY_PREPARE_PATH = '/wallets/recovery/prepare';

const WALLET_RECOVERY_PREPARE_COMMON_RESPONSE_FIELDS = [
  'ok',
  'walletId',
  'target',
  'recoveryOperationId',
  'targetDeviceId',
  'targetAuthorityId',
  'targetWalletAuthMethodId',
  'wrap',
  'entries',
  'keyManifest',
  'reservationId',
  'reservationExpiresAtMs',
  'storeVersion',
] as const;
const WALLET_RECOVERY_PREPARE_PASSKEY_RESPONSE_FIELDS = [
  ...WALLET_RECOVERY_PREPARE_COMMON_RESPONSE_FIELDS,
  'registration',
] as const;

function decodeJsonObject(raw: unknown, label: string): object {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${label} must be an object`);
  }
  return raw;
}

function assertExactJsonObjectKeys(value: object, fields: readonly string[], label: string): void {
  const expected = new Set(fields);
  const actual = Object.keys(value);
  if (actual.length !== expected.size || actual.some((field) => !expected.has(field))) {
    throw new Error(`${label} contains unexpected fields`);
  }
}

function decodeExactJsonObject(raw: unknown, fields: readonly string[], label: string): object {
  const value = decodeJsonObject(raw, label);
  assertExactJsonObjectKeys(value, fields, label);
  return value;
}

function readJsonField(value: object, field: string): unknown {
  return Object.prototype.hasOwnProperty.call(value, field) ? Reflect.get(value, field) : undefined;
}

function decodeJsonObjectOrNull(raw: unknown): object | null {
  try {
    return decodeJsonObject(raw, 'walletRecoveryPrepare response');
  } catch {
    return null;
  }
}

export type WalletRecoveryPreparationKeyManifestEntry =
  | {
      readonly kind: 'near_ed25519';
      readonly keySetId: `near_ed25519:${string}`;
      readonly signerId: string;
      readonly nearAccountId: string;
      readonly recordedKeyManifestDigestB64u: DigestB64u;
      readonly recoveryBasis: WalletRecoveryPreparationNearRecoveryBasisV1;
    }
  | {
      readonly kind: 'evm_family_ecdsa';
      readonly keySetId: `evm_family_ecdsa:${string}`;
      readonly keyHandle: string;
      readonly evmFamilySigningKeySlotId: string;
      readonly recordedKeyManifestDigestB64u: DigestB64u;
      readonly recoveryBasis: WalletRecoveryPreparationEcdsaRecoveryBasis;
    };

type WalletRecoveryPreparationEcdsaRecoveryBasis = {
  readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
  readonly activationReceipt: RouterAbEcdsaRegistrationActivationReceiptV1;
  readonly serverGeneration: EcdsaServerGeneration;
  readonly clientRootPublicKey33B64u: EcdsaClientRootPublicKey33B64u;
  readonly chainTargets: readonly [ThresholdEcdsaChainTarget, ...ThresholdEcdsaChainTarget[]];
  readonly ecdsaThresholdKeyId: EcdsaThresholdKeyId;
  readonly signingRootId: SigningRootId;
  readonly signingRootVersion: SigningRootVersion;
  readonly runtimePolicyScope: RuntimePolicyScope;
  readonly participantIds: readonly [1, 2];
  readonly possessionChallenge: WalletRecoveryEcdsaPossessionChallengeV1;
};

export type WalletCustodyUnlockKeyManifestEntry =
  | {
      readonly kind: 'near_ed25519';
      readonly keySetId: `near_ed25519:${string}`;
      readonly signerId: string;
      readonly nearAccountId: string;
      readonly nearEd25519SigningKeyId: string;
      readonly signerSlot: number;
      readonly registeredPublicKeyB64u: string;
      readonly recordedKeyManifestDigestB64u: DigestB64u;
      readonly activeCapabilityBinding: readonly number[];
    }
  | {
      readonly kind: 'evm_family_ecdsa';
      readonly keySetId: `evm_family_ecdsa:${string}`;
      readonly keyHandle: string;
      readonly evmFamilySigningKeySlotId: string;
      readonly recordedKeyManifestDigestB64u: DigestB64u;
      readonly clientRootPublicKey33B64u: EcdsaClientRootPublicKey33B64u;
      readonly applicationBindingDigestB64u: DigestB64u;
      readonly chainTargetKeys: readonly string[];
    };

export type WalletCustodyUnlockKeyManifest = {
  readonly version: 'wallet_custody_unlock_key_manifest_v1';
  readonly walletId: string;
  readonly entries: readonly WalletCustodyUnlockKeyManifestEntry[];
};

export type WalletRecoveryPreparationKeyManifest = {
  readonly version: 'wallet_recovery_preparation_key_manifest_v1';
  readonly walletId: string;
  readonly entries: readonly WalletRecoveryPreparationKeyManifestEntry[];
};

type WalletRecoveryRegistrationCredentialDescriptor = {
  readonly type: 'public-key';
  readonly id: WebAuthnCredentialIdB64u;
};

export type WalletRecoveryRegistrationOptions = {
  readonly kind: 'webauthn_recovery_registration_v1';
  readonly challengeId: string;
  readonly challengeB64u: string;
  readonly replacementId: string;
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly rpId: WebAuthnRpId;
  readonly user: {
    readonly idB64u: string;
    readonly name: string;
    readonly displayName: string;
  };
  readonly pubKeyCredParams: readonly [
    { readonly type: 'public-key'; readonly alg: -7 },
    { readonly type: 'public-key'; readonly alg: -257 },
  ];
  readonly authenticatorSelection: {
    readonly residentKey: 'required';
    readonly userVerification: 'required';
  };
  readonly timeoutMs: number;
  readonly attestation: 'none';
  readonly extensions: {
    readonly prf: {
      readonly eval: {
        readonly firstB64u: string;
        readonly secondB64u: string;
      };
    };
  };
  readonly excludeCredentials: readonly WalletRecoveryRegistrationCredentialDescriptor[];
};

export type WalletRecoveryAttemptFailure =
  | { readonly kind: 'refused' }
  | { readonly kind: 'retryable_conflict' }
  | { readonly kind: 'transport_uncertain' };

type WalletRecoveryPrepareResult =
  | (WalletRecoveryPrepareResultCommon & {
      readonly target: Extract<WalletRecoveryTargetV1, { readonly kind: 'passkey' }>;
      readonly registration: WalletRecoveryRegistrationOptions;
    })
  | (WalletRecoveryPrepareResultCommon & {
      readonly target: Extract<WalletRecoveryTargetV1, { readonly kind: 'google_email_otp' }>;
      readonly registration?: never;
    })
  | WalletRecoveryAttemptFailure
  | { readonly kind: 'consumed' };

type WalletRecoveryPrepareResultCommon = {
  readonly kind: 'prepared';
  readonly walletId: WalletId;
  readonly recoveryOperationId: WalletRecoveryOperationId;
  readonly targetDeviceId: DeviceId;
  readonly targetAuthorityId: WalletAuthorityId;
  readonly targetWalletAuthMethodId: WalletAuthMethodId;
  readonly wrap: {
    readonly nonceB64u: EnvelopeNonceB64u;
    readonly wrappedManifestKekB64u: EnvelopeCiphertextB64u;
    readonly aadHashB64u: DigestB64u;
  };
  readonly entries: readonly [WalletRecoveryEnvelopeEntry];
  readonly keyManifest: WalletRecoveryPreparationKeyManifest;
  readonly reservationId: RecoveryCodeReservationId;
  readonly reservationExpiresAtMs: number;
  readonly storeVersion: string;
};

export type PreparedWalletRecovery = Extract<
  WalletRecoveryPrepareResult,
  { readonly kind: 'prepared' }
>;

/**
 * Builds the only recovery-custody wire accepted by the ceremony WASM.
 *
 * The recovery key id and code are absent. Rust derives the id from the code
 * bytes supplied through the worker's separate secret field, so serialized
 * custody can contain only the reserved wrap and the wallet's single seed
 * entry.
 */
export function buildWalletRecoveryCeremonyCustodyJson(args: {
  readonly walletId: string;
  readonly prepared: PreparedWalletRecovery;
}): string {
  const walletId = parseWalletId(args.walletId);
  if (!walletId.ok) throw new Error(`wallet recovery ${walletId.error.message}`);
  return JSON.stringify({
    walletId: String(walletId.value),
    wrap: args.prepared.wrap,
    entry: args.prepared.entries[0],
  });
}

export async function prepareWalletRecoveryWithCode(args: {
  readonly relayUrl: string;
  readonly target: WalletRecoveryTargetV1;
  readonly recoveryCodeB64u: string;
  readonly reservationId: RecoveryCodeReservationId;
  readonly fetchImpl?: typeof fetch;
}): Promise<WalletRecoveryPrepareResult> {
  const requested = await requestWalletRecoveryPrepare(args);
  if (!requested.ok) return { kind: requested.kind };
  return await parseWalletRecoveryPrepareResponse({
    response: requested.response,
    target: args.target,
    reservationId: args.reservationId,
  });
}

async function requestWalletRecoveryPrepare(args: {
  readonly relayUrl: string;
  readonly target: WalletRecoveryTargetV1;
  readonly recoveryCodeB64u: string;
  readonly reservationId: RecoveryCodeReservationId;
  readonly fetchImpl?: typeof fetch;
}): Promise<
  | { readonly ok: true; readonly response: Response }
  | { readonly ok: false; readonly kind: 'transport_uncertain' }
> {
  const url = `${normalizeRelayerBaseUrl(args.relayUrl)}${WALLET_RECOVERY_PREPARE_PATH}`;
  const doFetch = args.fetchImpl || fetch;

  try {
    const response = await doFetch(
      url,
      buildRelayerJsonPostRequestInit({
        body: {
          recoveryCodeB64u: args.recoveryCodeB64u,
          reservationId: args.reservationId,
          target: args.target,
        },
      }),
    );
    return { ok: true, response };
  } catch {
    return { ok: false, kind: 'transport_uncertain' };
  }
}

async function parseWalletRecoveryPrepareResponse(args: {
  readonly response: Response;
  readonly target: WalletRecoveryTargetV1;
  readonly reservationId: RecoveryCodeReservationId;
}): Promise<WalletRecoveryPrepareResult> {
  const response = args.response;
  const bodyUnknown: unknown = await response.json().catch(() => ({}));
  const body = decodeJsonObjectOrNull(bodyUnknown);
  if (response.status === 200 && body && readJsonField(body, 'ok') === true) {
    try {
      const preparedResponse = decodeExactJsonObject(
        body,
        args.target.kind === 'passkey'
          ? WALLET_RECOVERY_PREPARE_PASSKEY_RESPONSE_FIELDS
          : WALLET_RECOVERY_PREPARE_COMMON_RESPONSE_FIELDS,
        'walletRecoveryPrepare',
      );
      const wrap = preparedRecoveryWrap()(
        readJsonField(preparedResponse, 'wrap'),
        'walletRecoveryPrepare.wrap',
      );
      const entries = parsePreparedRecoveryEntries(readJsonField(preparedResponse, 'entries'));
      const walletIdResult = parseWalletId(readJsonField(preparedResponse, 'walletId'));
      if (!walletIdResult.ok) throw new Error('walletRecoveryPrepare.walletId is invalid');
      const walletId = walletIdResult.value;
      const target = parseWalletRecoveryTargetV1(readJsonField(preparedResponse, 'target'));
      if (!recoveryTargetsMatch(target, args.target)) {
        throw new Error('wallet recovery preparation changed the recovery target');
      }
      const recoveryOperationId = parseWalletRecoveryOperationId(
        readJsonField(preparedResponse, 'recoveryOperationId'),
      );
      const targetDeviceId = parseDeviceId(readJsonField(preparedResponse, 'targetDeviceId'));
      const targetAuthorityId = parseWalletAuthorityId(
        readJsonField(preparedResponse, 'targetAuthorityId'),
      );
      const targetWalletAuthMethodId = parseWalletAuthMethodId(
        readJsonField(preparedResponse, 'targetWalletAuthMethodId'),
      );
      if (
        !recoveryOperationId.ok ||
        !targetDeviceId.ok ||
        !targetAuthorityId.ok ||
        !targetWalletAuthMethodId.ok
      ) {
        throw new Error('wallet recovery preparation target identity is invalid');
      }
      const keyManifest = parseWalletRecoveryPreparationKeyManifest(
        readJsonField(preparedResponse, 'keyManifest'),
        walletId,
      );
      const reservationId = parseRecoveryCodeReservationId(
        readJsonField(preparedResponse, 'reservationId'),
      );
      const reservationExpiresAtMs = parseUnixMs(
        readJsonField(preparedResponse, 'reservationExpiresAtMs'),
        'walletRecoveryPrepare.reservationExpiresAtMs',
      );
      const storeVersion = requireResponseString(
        readJsonField(preparedResponse, 'storeVersion'),
        'storeVersion',
      );
      if (reservationId !== args.reservationId) {
        throw new Error('wallet recovery preparation changed the reservation identity');
      }
      const common = {
        kind: 'prepared' as const,
        walletId,
        recoveryOperationId: recoveryOperationId.value,
        targetDeviceId: targetDeviceId.value,
        targetAuthorityId: targetAuthorityId.value,
        targetWalletAuthMethodId: targetWalletAuthMethodId.value,
        wrap,
        entries,
        keyManifest,
        reservationId,
        reservationExpiresAtMs,
        storeVersion,
      };
      switch (target.kind) {
        case 'passkey': {
          const registration = walletRecoveryRegistrationOptions(String(walletId), target.rpId)(
            readJsonField(preparedResponse, 'registration'),
            'registration',
          );
          if (registration.walletAuthMethodId !== targetWalletAuthMethodId.value) {
            throw new Error('wallet recovery registration changed the target auth method');
          }
          return { ...common, target, registration };
        }
        case 'google_email_otp':
          if (Object.prototype.hasOwnProperty.call(preparedResponse, 'registration')) {
            throw new Error('Google Email OTP recovery cannot carry passkey registration');
          }
          return { ...common, target };
        default:
          return assertNeverRecoveryTarget(target);
      }
    } catch {
      return { kind: 'transport_uncertain' };
    }
  }

  if (response.status === 409) {
    return { kind: 'retryable_conflict' };
  }
  if (response.status === 401 && body && readJsonField(body, 'code') === 'recovery_code_used') {
    return { kind: 'consumed' };
  }
  if (response.status === 401 || response.status === 400) {
    return { kind: 'refused' };
  }
  return { kind: 'transport_uncertain' };
}

function walletRecoveryRegistrationOptions(expectedWalletId: string, expectedRpId: WebAuthnRpId) {
  const expectedUserIdB64u = base64UrlEncode(new TextEncoder().encode(expectedWalletId));
  const credentialDescriptor = wireObject({
    type: wireLiteral('public-key'),
    id: (raw, label) => {
      const id = wireResult(parseWebAuthnCredentialIdB64u)(raw, label);
      requireCanonicalNonEmptyB64u(id, label);
      return id;
    },
  });
  return wireObject(
    {
      kind: wireLiteral('webauthn_recovery_registration_v1'),
      challengeId: requireResponseString,
      challengeB64u: (raw, label) => requireCanonicalBytesB64u(raw, 32, label),
      replacementId: requireResponseString,
      walletAuthMethodId: wireResult(parseWalletAuthMethodId),
      rpId: wireResult(parseWebAuthnRpId),
      user: wireObject(
        {
          idB64u: requireCanonicalNonEmptyB64u,
          name: requireResponseString,
          displayName: requireResponseString,
        },
        (user, label) => {
          if (
            user.idB64u !== expectedUserIdB64u ||
            user.name !== expectedWalletId ||
            user.displayName !== expectedWalletId
          ) {
            throw new Error(`${label} is bound to another wallet`);
          }
        },
      ),
      pubKeyCredParams: (raw, label): WalletRecoveryRegistrationOptions['pubKeyCredParams'] => {
        if (!Array.isArray(raw) || raw.length !== 2) throw new Error(`${label} is invalid`);
        return [
          publicKeyCredentialParameter(-7)(raw[0], `${label}[0]`),
          publicKeyCredentialParameter(-257)(raw[1], `${label}[1]`),
        ];
      },
      authenticatorSelection: wireObject({
        residentKey: wireLiteral('required'),
        userVerification: wireLiteral('required'),
      }),
      timeoutMs: (raw, label) => {
        const timeoutMs = Number(raw);
        if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
          throw new Error(`${label} is invalid`);
        }
        return timeoutMs;
      },
      attestation: wireLiteral('none'),
      extensions: wireObject({
        prf: wireObject({
          eval: wireObject({
            firstB64u: prfSalt(PASSKEY_PRF_FIRST_SALT_V1),
            secondB64u: prfSalt(PASSKEY_PRF_SECOND_SALT_V1),
          }),
        }),
      }),
      excludeCredentials: (raw, label) =>
        requireArray(raw, label).map((entry, index) =>
          credentialDescriptor(entry, `${label}[${index}]`),
        ),
    },
    (registration, label) => {
      if (registration.rpId !== expectedRpId) {
        throw new Error(`${label} changed the relying party`);
      }
    },
  );
}

function publicKeyCredentialParameter<A extends -7 | -257>(alg: A) {
  return wireObject({
    type: wireLiteral('public-key'),
    alg: (raw, label): A => {
      if (raw !== alg) throw new Error(`${label} is invalid`);
      return alg;
    },
  });
}

function prfSalt(salt: Uint8Array): WireParser<string> {
  return (raw, label) => {
    const value = requireCanonicalBytesB64u(raw, salt.length, label);
    if (value !== base64UrlEncode(salt)) throw new Error(`${label} is unsupported`);
    return value;
  };
}

function recoveryTargetsMatch(
  left: WalletRecoveryTargetV1,
  right: WalletRecoveryTargetV1,
): boolean {
  if (left.kind !== right.kind) return false;
  switch (left.kind) {
    case 'passkey':
      return right.kind === 'passkey' && left.rpId === right.rpId;
    case 'google_email_otp':
      return right.kind === 'google_email_otp' && left.googleProvider === right.googleProvider;
    default:
      return assertNeverRecoveryTarget(left);
  }
}

function assertNeverRecoveryTarget(value: never): never {
  throw new Error(`unsupported wallet recovery target: ${String(value)}`);
}

function preparedRecoveryWrap() {
  return wireObject({
    nonceB64u: parseEnvelopeNonceB64u,
    wrappedManifestKekB64u: parseEnvelopeCiphertextB64u,
    aadHashB64u: parseDigestField,
  });
}

function parsePreparedRecoveryEntries(raw: unknown): readonly [WalletRecoveryEnvelopeEntry] {
  if (!Array.isArray(raw) || raw.length !== 1) {
    throw new Error('walletRecoveryPrepare.entries must contain exactly one custody seed');
  }
  return [parseWalletRecoveryEnvelopeEntry(raw[0], 'walletRecoveryPrepare.entries[0]')];
}

function requireResponseString(raw: unknown, field: string): string {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`walletRecoveryPrepare.${field} must be a non-empty string`);
  }
  return raw.trim();
}

export function parseWalletRecoveryPreparationKeyManifest(
  raw: unknown,
  expectedWalletId: string,
): WalletRecoveryPreparationKeyManifest {
  const manifest = decodeExactJsonObject(
    raw,
    ['version', 'walletId', 'entries'],
    'walletRecoveryPrepare.keyManifest',
  );
  if (readJsonField(manifest, 'version') !== 'wallet_recovery_preparation_key_manifest_v1') {
    throw new Error('walletRecoveryPrepare.keyManifest version is invalid');
  }
  const walletId = requireResponseString(
    readJsonField(manifest, 'walletId'),
    'keyManifest.walletId',
  );
  if (walletId !== expectedWalletId) {
    throw new Error('walletRecoveryPrepare.keyManifest changed the wallet identity');
  }
  const rawEntries = readJsonField(manifest, 'entries');
  if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
    throw new Error('walletRecoveryPrepare.keyManifest must contain a key set');
  }
  const entries = rawEntries.map((entry: unknown) =>
    parseWalletRecoveryPreparationKeyManifestEntry(entry, walletId),
  );
  const keySetIds = new Set(
    entries.map((entry: WalletRecoveryPreparationKeyManifestEntry) => entry.keySetId),
  );
  if (keySetIds.size !== entries.length) {
    throw new Error('walletRecoveryPrepare.keyManifest contains duplicate key sets');
  }
  return {
    version: 'wallet_recovery_preparation_key_manifest_v1',
    walletId,
    entries,
  };
}

export function parseWalletCustodyUnlockKeyManifest(
  raw: unknown,
  expectedWalletId: string,
): WalletCustodyUnlockKeyManifest {
  const manifest = decodeExactJsonObject(
    raw,
    ['version', 'walletId', 'entries'],
    'walletCustodyUnlock.keyManifest',
  );
  if (readJsonField(manifest, 'version') !== 'wallet_custody_unlock_key_manifest_v1') {
    throw new Error('walletCustodyUnlock.keyManifest version is invalid');
  }
  const walletId = requireResponseString(
    readJsonField(manifest, 'walletId'),
    'walletCustodyUnlock.walletId',
  );
  if (walletId !== expectedWalletId) {
    throw new Error('walletCustodyUnlock.keyManifest changed the wallet identity');
  }
  const rawEntries = readJsonField(manifest, 'entries');
  if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
    throw new Error('walletCustodyUnlock.keyManifest must contain a key set');
  }
  const entries = rawEntries.map((entry: unknown) =>
    parseWalletCustodyUnlockKeyManifestEntry(entry),
  );
  const keySetIds = new Set(
    entries.map((entry: WalletCustodyUnlockKeyManifestEntry) => entry.keySetId),
  );
  if (keySetIds.size !== entries.length) {
    throw new Error('walletCustodyUnlock.keyManifest contains duplicate key sets');
  }
  return {
    version: 'wallet_custody_unlock_key_manifest_v1',
    walletId,
    entries,
  };
}

function parseWalletCustodyUnlockKeyManifestEntry(
  raw: unknown,
): WalletCustodyUnlockKeyManifestEntry {
  const entry = decodeJsonObject(raw, 'walletCustodyUnlock.keyManifest.entries[]');
  const kind = readJsonField(entry, 'kind');
  switch (kind) {
    case 'near_ed25519': {
      const exactEntry = decodeExactJsonObject(
        raw,
        [
          'kind',
          'keySetId',
          'signerId',
          'nearAccountId',
          'nearEd25519SigningKeyId',
          'signerSlot',
          'registeredPublicKeyB64u',
          'recordedKeyManifestDigestB64u',
          'activeCapabilityBinding',
        ],
        'walletCustodyUnlock.keyManifest.entries[].near_ed25519',
      );
      const signerId = requireResponseString(
        readJsonField(exactEntry, 'signerId'),
        'walletCustodyUnlock.signerId',
      );
      const suppliedKeySetId = requireResponseString(
        readJsonField(exactEntry, 'keySetId'),
        'walletCustodyUnlock.keySetId',
      );
      const keySetId = `near_ed25519:${signerId}` as const;
      if (suppliedKeySetId !== keySetId) {
        throw new Error('walletCustodyUnlock NEAR key-set identity is inconsistent');
      }
      const signerSlot = Number(readJsonField(exactEntry, 'signerSlot'));
      if (!Number.isSafeInteger(signerSlot) || signerSlot <= 0) {
        throw new Error('walletCustodyUnlock NEAR signer slot is invalid');
      }
      return {
        kind: 'near_ed25519',
        keySetId,
        signerId,
        nearAccountId: requireResponseString(
          readJsonField(exactEntry, 'nearAccountId'),
          'walletCustodyUnlock.nearAccountId',
        ),
        nearEd25519SigningKeyId: requireResponseString(
          readJsonField(exactEntry, 'nearEd25519SigningKeyId'),
          'walletCustodyUnlock.nearEd25519SigningKeyId',
        ),
        signerSlot,
        registeredPublicKeyB64u: requireCanonicalBytesB64u(
          readJsonField(exactEntry, 'registeredPublicKeyB64u'),
          32,
          'walletCustodyUnlock.registeredPublicKeyB64u',
        ),
        recordedKeyManifestDigestB64u: parseDigestField(
          readJsonField(exactEntry, 'recordedKeyManifestDigestB64u'),
          'walletCustodyUnlock.recordedKeyManifestDigestB64u',
        ),
        activeCapabilityBinding: requireByteArray(
          readJsonField(exactEntry, 'activeCapabilityBinding'),
          32,
          'walletCustodyUnlock.activeCapabilityBinding',
        ),
      };
    }
    case 'evm_family_ecdsa': {
      const exactEntry = decodeExactJsonObject(
        raw,
        [
          'kind',
          'keySetId',
          'keyHandle',
          'evmFamilySigningKeySlotId',
          'recordedKeyManifestDigestB64u',
          'clientRootPublicKey33B64u',
          'applicationBindingDigestB64u',
          'chainTargetKeys',
        ],
        'walletCustodyUnlock.keyManifest.entries[].evm_family_ecdsa',
      );
      const keyHandle = requireResponseString(
        readJsonField(exactEntry, 'keyHandle'),
        'walletCustodyUnlock.keyHandle',
      );
      const suppliedKeySetId = requireResponseString(
        readJsonField(exactEntry, 'keySetId'),
        'walletCustodyUnlock.keySetId',
      );
      const keySetId = `evm_family_ecdsa:${keyHandle}` as const;
      if (suppliedKeySetId !== keySetId) {
        throw new Error('walletCustodyUnlock ECDSA key-set identity is inconsistent');
      }
      const chainTargetKeys = readJsonField(exactEntry, 'chainTargetKeys');
      if (!Array.isArray(chainTargetKeys) || chainTargetKeys.length === 0) {
        throw new Error('walletCustodyUnlock ECDSA key set has no chain targets');
      }
      return {
        kind: 'evm_family_ecdsa',
        keySetId,
        keyHandle,
        evmFamilySigningKeySlotId: requireEvmFamilySigningKeySlotId(
          readJsonField(exactEntry, 'evmFamilySigningKeySlotId'),
        ),
        recordedKeyManifestDigestB64u: parseDigestField(
          readJsonField(exactEntry, 'recordedKeyManifestDigestB64u'),
          'walletCustodyUnlock.recordedKeyManifestDigestB64u',
        ),
        clientRootPublicKey33B64u: ecdsaClientRootPublicKey33B64uFromString(
          requireResponseString(
            readJsonField(exactEntry, 'clientRootPublicKey33B64u'),
            'walletCustodyUnlock.clientRootPublicKey33B64u',
          ),
        ),
        applicationBindingDigestB64u: parseDigestField(
          readJsonField(exactEntry, 'applicationBindingDigestB64u'),
          'walletCustodyUnlock.applicationBindingDigestB64u',
        ),
        chainTargetKeys: chainTargetKeys.map((value: unknown) =>
          requireResponseString(value, 'walletCustodyUnlock.chainTargetKeys[]'),
        ),
      };
    }
    default:
      throw new Error('walletCustodyUnlock key-manifest entry kind is invalid');
  }
}

function parseWalletRecoveryPreparationKeyManifestEntry(
  raw: unknown,
  expectedWalletId: string,
): WalletRecoveryPreparationKeyManifestEntry {
  const entry = decodeJsonObject(raw, 'walletRecoveryPrepare.keyManifest.entries[]');
  const kind = readJsonField(entry, 'kind');
  switch (kind) {
    case 'near_ed25519': {
      const exactEntry = decodeExactJsonObject(
        raw,
        [
          'kind',
          'keySetId',
          'signerId',
          'nearAccountId',
          'recordedKeyManifestDigestB64u',
          'recoveryBasis',
        ],
        'walletRecoveryPrepare.keyManifest.entries[].near_ed25519',
      );
      const signerId = requireResponseString(
        readJsonField(exactEntry, 'signerId'),
        'keyManifest.entries[].signerId',
      );
      const suppliedKeySetId = requireResponseString(
        readJsonField(exactEntry, 'keySetId'),
        'keyManifest.entries[].keySetId',
      );
      const keySetId = `near_ed25519:${signerId}` as const;
      if (suppliedKeySetId !== keySetId) {
        throw new Error('walletRecoveryPrepare NEAR key-set identity is inconsistent');
      }
      const nearAccountId = requireResponseString(
        readJsonField(exactEntry, 'nearAccountId'),
        'keyManifest.entries[].nearAccountId',
      );
      const recoveryBasis = parseWalletRecoveryPreparationNearRecoveryBasis(
        readJsonField(exactEntry, 'recoveryBasis'),
        expectedWalletId,
      );
      return {
        kind: 'near_ed25519',
        keySetId,
        signerId,
        nearAccountId,
        recordedKeyManifestDigestB64u: parseDigestField(
          readJsonField(exactEntry, 'recordedKeyManifestDigestB64u'),
          'walletRecoveryPrepare.keyManifest.entries[].recordedKeyManifestDigestB64u',
        ),
        recoveryBasis,
      };
    }
    case 'evm_family_ecdsa': {
      const exactEntry = decodeExactJsonObject(
        raw,
        [
          'kind',
          'keySetId',
          'keyHandle',
          'evmFamilySigningKeySlotId',
          'recordedKeyManifestDigestB64u',
          'recoveryBasis',
        ],
        'walletRecoveryPrepare.keyManifest.entries[].evm_family_ecdsa',
      );
      const keyHandle = requireResponseString(
        readJsonField(exactEntry, 'keyHandle'),
        'keyManifest.entries[].keyHandle',
      );
      const suppliedKeySetId = requireResponseString(
        readJsonField(exactEntry, 'keySetId'),
        'keyManifest.entries[].keySetId',
      );
      const keySetId = `evm_family_ecdsa:${keyHandle}` as const;
      if (suppliedKeySetId !== keySetId) {
        throw new Error('walletRecoveryPrepare ECDSA key-set identity is inconsistent');
      }
      const recoveryBasis = parseWalletRecoveryPreparationEcdsaRecoveryBasis(
        readJsonField(exactEntry, 'recoveryBasis'),
        expectedWalletId,
      );
      return {
        kind: 'evm_family_ecdsa',
        keySetId,
        keyHandle,
        evmFamilySigningKeySlotId: requireEvmFamilySigningKeySlotId(
          readJsonField(exactEntry, 'evmFamilySigningKeySlotId'),
        ),
        recordedKeyManifestDigestB64u: parseDigestField(
          readJsonField(exactEntry, 'recordedKeyManifestDigestB64u'),
          'walletRecoveryPrepare.keyManifest.entries[].recordedKeyManifestDigestB64u',
        ),
        recoveryBasis,
      };
    }
    default:
      throw new Error('walletRecoveryPrepare key-manifest entry kind is invalid');
  }
}

function parseWalletRecoveryPreparationNearRecoveryBasis(
  raw: unknown,
  expectedWalletId: string,
): WalletRecoveryPreparationNearRecoveryBasisV1 {
  const basis = decodeExactJsonObject(
    raw,
    [
      'capabilityKind',
      'activeCapabilityBinding',
      'scope',
      'applicationBinding',
      'participantIds',
      'registeredPublicKey',
      'runtimePolicyScope',
      'activationTranscript',
      'activationStateEpoch',
      'signingWorkerVerifyingShare',
    ],
    'walletRecoveryPrepare.keyManifest.entries[].recoveryBasis',
  );
  const capabilityKind = readJsonField(basis, 'capabilityKind');
  if (capabilityKind !== 'registration' && capabilityKind !== 'recovery') {
    throw new Error('walletRecoveryPrepare NEAR recovery capability kind is invalid');
  }
  const activeCapabilityBinding = requireByteArray(
    readJsonField(basis, 'activeCapabilityBinding'),
    32,
    'NEAR recovery active capability binding',
  );
  const scope = parseWalletRecoveryNearLifecycleScope(readJsonField(basis, 'scope'));
  const applicationBinding = parseWalletRecoveryNearApplicationBinding(
    readJsonField(basis, 'applicationBinding'),
  );
  const participantIds = requireParticipantPair(
    readJsonField(basis, 'participantIds'),
    'NEAR recovery participant IDs',
  );
  const registeredPublicKey = requireByteArray(
    readJsonField(basis, 'registeredPublicKey'),
    32,
    'NEAR recovery registered public key',
  );
  const runtimePolicyScope = parseWalletRecoveryRuntimePolicyScope(
    readJsonField(basis, 'runtimePolicyScope'),
  );
  const activationTranscript = requireByteArray(
    readJsonField(basis, 'activationTranscript'),
    32,
    'NEAR recovery activation transcript',
  );
  const activationStateEpoch = Number(readJsonField(basis, 'activationStateEpoch'));
  if (!Number.isSafeInteger(activationStateEpoch) || activationStateEpoch <= 0) {
    throw new Error('walletRecoveryPrepare NEAR recovery activation state epoch is invalid');
  }
  const signingWorkerVerifyingShare = requireByteArray(
    readJsonField(basis, 'signingWorkerVerifyingShare'),
    32,
    'NEAR recovery signing-worker verifying share',
  );
  if (
    applicationBinding.wallet_id !== expectedWalletId ||
    scope.account_id !== expectedWalletId ||
    scope.root_share_epoch !== runtimePolicyScope.signingRootVersion
  ) {
    throw new Error('walletRecoveryPrepare NEAR recovery basis changed its wallet scope');
  }
  return {
    capabilityKind,
    activeCapabilityBinding,
    scope,
    applicationBinding,
    participantIds,
    registeredPublicKey,
    runtimePolicyScope,
    activationTranscript,
    activationStateEpoch,
    signingWorkerVerifyingShare,
  };
}

function parseWalletRecoveryPreparationEcdsaRecoveryBasis(
  raw: unknown,
  expectedWalletId: string,
): WalletRecoveryPreparationEcdsaRecoveryBasis {
  const basis = decodeExactJsonObject(
    raw,
    [
      'publicCapability',
      'activationReceipt',
      'serverGeneration',
      'clientRootPublicKey33B64u',
      'chainTargets',
      'ecdsaThresholdKeyId',
      'signingRootId',
      'signingRootVersion',
      'runtimePolicyScope',
      'participantIds',
      'possessionChallenge',
    ],
    'walletRecoveryPrepare.keyManifest.entries[].recoveryBasis',
  );
  const publicCapability = parseRouterAbEcdsaDerivationPublicCapabilityV1(
    readJsonField(basis, 'publicCapability'),
  );
  const activationReceipt = parseRouterAbEcdsaRegistrationActivationReceiptV1(
    readJsonField(basis, 'activationReceipt'),
  );
  if (publicCapability.client_id !== expectedWalletId) {
    throw new Error('walletRecoveryPrepare ECDSA recovery capability changed the wallet scope');
  }
  const signingRootId = parseSdkEcdsaDerivationSigningRootId(readJsonField(basis, 'signingRootId'));
  const signingRootVersion = parseSdkEcdsaDerivationSigningRootVersion(
    readJsonField(basis, 'signingRootVersion'),
  );
  const runtimePolicyScope = parseWalletRecoveryRuntimePolicyScope(
    readJsonField(basis, 'runtimePolicyScope'),
  );
  if (runtimePolicyScope.signingRootVersion !== signingRootVersion) {
    throw new Error('walletRecoveryPrepare ECDSA recovery scope changed the signing root');
  }
  const serverGeneration = parseEcdsaServerGeneration(readJsonField(basis, 'serverGeneration'));
  if (String(activationReceipt.server_generation) !== String(serverGeneration)) {
    throw new Error('walletRecoveryPrepare ECDSA activation receipt changed server generation');
  }
  const possessionChallenge = parseWalletRecoveryEcdsaPossessionChallengeV1(
    readJsonField(basis, 'possessionChallenge'),
  );
  if (
    possessionChallenge.walletId !== expectedWalletId ||
    possessionChallenge.expectedServerGeneration !== String(serverGeneration) ||
    possessionChallenge.derivationClientSharePublicKey33B64u !==
      publicCapability.public_identity.derivation_client_share_public_key33_b64u
  ) {
    throw new Error('walletRecoveryPrepare ECDSA possession challenge changed its capability');
  }
  return {
    publicCapability,
    activationReceipt,
    serverGeneration,
    clientRootPublicKey33B64u: ecdsaClientRootPublicKey33B64uFromString(
      requireResponseString(
        readJsonField(basis, 'clientRootPublicKey33B64u'),
        'keyManifest.entries[].recoveryBasis.clientRootPublicKey33B64u',
      ),
    ),
    chainTargets: parseWalletRecoveryEcdsaChainTargets(readJsonField(basis, 'chainTargets')),
    ecdsaThresholdKeyId: parseSdkEcdsaDerivationThresholdKeyId(
      readJsonField(basis, 'ecdsaThresholdKeyId'),
    ),
    signingRootId,
    signingRootVersion,
    runtimePolicyScope,
    participantIds: parseWalletRecoveryEcdsaParticipantIds(readJsonField(basis, 'participantIds')),
    possessionChallenge,
  };
}

function parseWalletRecoveryEcdsaChainTargets(
  raw: unknown,
): readonly [ThresholdEcdsaChainTarget, ...ThresholdEcdsaChainTarget[]] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error('walletRecoveryPrepare ECDSA recovery chain targets are invalid');
  }
  const targets = raw.map((value, index) => parseWalletRecoveryEcdsaChainTarget(value, index));
  const keys = new Set(targets.map(thresholdEcdsaChainTargetKey));
  if (keys.size !== targets.length) {
    throw new Error('walletRecoveryPrepare ECDSA recovery chain targets are duplicated');
  }
  const first = targets[0];
  if (!first) {
    throw new Error('walletRecoveryPrepare ECDSA recovery chain targets are invalid');
  }
  return [first, ...targets.slice(1)];
}

function parseWalletRecoveryEcdsaChainTarget(
  raw: unknown,
  index: number,
): ThresholdEcdsaChainTarget {
  const label = `walletRecoveryPrepare.keyManifest.entries[].recoveryBasis.chainTargets[${index}]`;
  const target = decodeJsonObject(raw, label);
  const kind = readJsonField(target, 'kind');
  assertExactJsonObjectKeys(
    target,
    kind === 'evm'
      ? ['kind', 'namespace', 'chainId', 'networkSlug']
      : ['kind', 'chainId', 'networkSlug'],
    label,
  );
  const namespace = readJsonField(target, 'namespace');
  const chainId = Number(readJsonField(target, 'chainId'));
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error('walletRecoveryPrepare ECDSA recovery chain id is invalid');
  }
  const networkSlugValue = readJsonField(target, 'networkSlug');
  const networkSlug =
    typeof networkSlugValue === 'string' && networkSlugValue.trim()
      ? networkSlugValue.trim()
      : null;
  if (kind === 'evm') {
    if (namespace !== 'eip155') {
      throw new Error('walletRecoveryPrepare ECDSA recovery EVM namespace is invalid');
    }
    return {
      kind: 'evm',
      namespace: 'eip155',
      chainId,
      networkSlug: networkSlug ?? `evm-${chainId}`,
    };
  }
  if (kind === 'tempo') {
    return {
      kind: 'tempo',
      chainId,
      networkSlug: networkSlug ?? `tempo-${chainId}`,
    };
  }
  throw new Error('walletRecoveryPrepare ECDSA recovery chain family is invalid');
}

function parseWalletRecoveryEcdsaParticipantIds(raw: unknown): readonly [1, 2] {
  if (!Array.isArray(raw) || raw.length !== 2 || raw[0] !== 1 || raw[1] !== 2) {
    throw new Error('walletRecoveryPrepare ECDSA recovery participant IDs are invalid');
  }
  return [1, 2];
}

function parseWalletRecoveryNearLifecycleScope(raw: unknown): RouterAbEd25519YaoLifecycleScopeV1 {
  const scope = decodeExactJsonObject(
    raw,
    [
      'lifecycle_id',
      'root_share_epoch',
      'account_id',
      'threshold_session_id',
      'signer_set_id',
      'signing_worker_id',
      'material_activation',
    ],
    'walletRecoveryPrepare.keyManifest.entries[].recoveryBasis.scope',
  );
  return {
    lifecycle_id: requireResponseString(
      readJsonField(scope, 'lifecycle_id'),
      'keyManifest.entries[].recoveryBasis.scope.lifecycle_id',
    ),
    root_share_epoch: requireResponseString(
      readJsonField(scope, 'root_share_epoch'),
      'keyManifest.entries[].recoveryBasis.scope.root_share_epoch',
    ),
    account_id: requireResponseString(
      readJsonField(scope, 'account_id'),
      'keyManifest.entries[].recoveryBasis.scope.account_id',
    ),
    threshold_session_id: requireResponseString(
      readJsonField(scope, 'threshold_session_id'),
      'keyManifest.entries[].recoveryBasis.scope.threshold_session_id',
    ),
    signer_set_id: requireResponseString(
      readJsonField(scope, 'signer_set_id'),
      'keyManifest.entries[].recoveryBasis.scope.signer_set_id',
    ),
    signing_worker_id: requireResponseString(
      readJsonField(scope, 'signing_worker_id'),
      'keyManifest.entries[].recoveryBasis.scope.signing_worker_id',
    ),
    material_activation: parseRouterAbMpcMaterialActivationRef(
      readJsonField(scope, 'material_activation'),
    ),
  };
}

function parseWalletRecoveryNearApplicationBinding(
  raw: unknown,
): RouterAbEd25519YaoApplicationBindingFactsV1 {
  const applicationBinding = decodeExactJsonObject(
    raw,
    ['wallet_id', 'near_ed25519_signing_key_id', 'signing_root_id', 'key_creation_signer_slot'],
    'walletRecoveryPrepare.keyManifest.entries[].recoveryBasis.applicationBinding',
  );
  const keyCreationSignerSlot = Number(
    readJsonField(applicationBinding, 'key_creation_signer_slot'),
  );
  if (!Number.isSafeInteger(keyCreationSignerSlot) || keyCreationSignerSlot <= 0) {
    throw new Error('walletRecoveryPrepare NEAR recovery key-creation signer slot is invalid');
  }
  return {
    wallet_id: requireResponseString(
      readJsonField(applicationBinding, 'wallet_id'),
      'keyManifest.entries[].recoveryBasis.applicationBinding.wallet_id',
    ),
    near_ed25519_signing_key_id: requireResponseString(
      readJsonField(applicationBinding, 'near_ed25519_signing_key_id'),
      'keyManifest.entries[].recoveryBasis.applicationBinding.near_ed25519_signing_key_id',
    ),
    signing_root_id: requireResponseString(
      readJsonField(applicationBinding, 'signing_root_id'),
      'keyManifest.entries[].recoveryBasis.applicationBinding.signing_root_id',
    ),
    key_creation_signer_slot: keyCreationSignerSlot,
  };
}

function parseWalletRecoveryRuntimePolicyScope(raw: unknown): RuntimePolicyScope {
  const scope = decodeExactJsonObject(
    raw,
    ['orgId', 'projectId', 'envId', 'signingRootVersion'],
    'walletRecoveryPrepare.keyManifest.entries[].recoveryBasis.runtimePolicyScope',
  );
  try {
    return normalizeRuntimePolicyScope(scope);
  } catch {
    throw new Error('walletRecoveryPrepare NEAR recovery runtime policy scope is invalid');
  }
}

function requireParticipantPair(raw: unknown, label: string): readonly [number, number] {
  if (
    !Array.isArray(raw) ||
    raw.length !== 2 ||
    !Number.isSafeInteger(raw[0]) ||
    !Number.isSafeInteger(raw[1]) ||
    Number(raw[0]) <= 0 ||
    Number(raw[1]) <= 0 ||
    Number(raw[0]) === Number(raw[1])
  ) {
    throw new Error(`walletRecoveryPrepare ${label} is invalid`);
  }
  return [Number(raw[0]), Number(raw[1])];
}

function requireCanonicalBytesB64u(raw: unknown, length: number, label: string): string {
  const value = requireResponseString(raw, label);
  const bytes = base64UrlDecode(value);
  if (bytes.length !== length || base64UrlEncode(bytes) !== value) {
    throw new Error(`walletRecoveryPrepare ${label} is invalid`);
  }
  return value;
}

function requireCanonicalNonEmptyB64u(raw: unknown, label: string): string {
  const value = requireResponseString(raw, label);
  const bytes = base64UrlDecode(value);
  if (bytes.length === 0 || base64UrlEncode(bytes) !== value) {
    throw new Error(`walletRecoveryPrepare ${label} is invalid`);
  }
  return value;
}

function requireByteArray(raw: unknown, length: number, label: string): readonly number[] {
  if (
    !Array.isArray(raw) ||
    raw.length !== length ||
    raw.some((value) => !Number.isInteger(value) || value < 0 || value > 255)
  ) {
    throw new Error(`walletRecoveryPrepare ${label} is invalid`);
  }
  return raw.map(Number);
}

declare const schemasParseTheirDeclaredTypes: AllTrue<
  [
    ParsesExactly<
      ReturnType<typeof walletRecoveryRegistrationOptions>,
      WalletRecoveryRegistrationOptions
    >,
    ParsesExactly<typeof preparedRecoveryWrap, PreparedWalletRecovery['wrap']>,
  ]
>;
