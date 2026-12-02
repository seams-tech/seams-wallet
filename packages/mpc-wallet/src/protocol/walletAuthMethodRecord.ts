// A wallet's auth-method records: the stored passkey, Email OTP, and VoiceID methods, their lifecycle,
// and the fingerprint of a request to revoke one.
import {
  parseVoiceIdDevicePublicKeyB64u,
  type VoiceIdDevicePublicKeyB64u,
} from './authorization/voiceIdDeviceAssertion';
import {
  parseDigestB64u,
  sha256Utf8DigestB64u,
  type DigestB64u,
} from '../../../shared-ts/src/utils/canonicalPrimitives';
import { alphabetizeStringify } from '../../../shared-ts/src/utils/digests';
import { hasExactKeys } from '../../../shared-ts/src/utils/exactKeys';
import {
  parseWalletAuthMethodId,
  parseWalletAuthorityId,
  parseWalletId,
  parseWebAuthnCredentialIdB64u,
  parseWebAuthnRpId,
  type WalletAuthMethodId,
  type WalletAuthorityId,
  type WalletId,
  type WebAuthnCredentialIdB64u,
  type WebAuthnRpId,
} from './domainIds';
import type { StepUpEmailCode } from './emailOtpDomain';
import { inspectRawObject, trimString } from './registration/registrationAuthMethodInput';
import type { Variant, ReadonlyExclusiveUnion } from '../../../shared-ts/src/utils/variant';

export type WalletAuthMethodRevocationProof =
  | {
      readonly kind: 'webauthn_assertion';
      rpId: WebAuthnRpId;
      credential: unknown;
      expectedChallengeDigestB64u: string;
    }
  | ({
      readonly kind: 'email_otp';
      readonly ownerProofBindingDigest: string;
    } & StepUpEmailCode);

/**
 * Reads the Email OTP proof of a revocation: the code that the Gateway sent, or the Auth Worker's
 * statement for the code that it sent, never both. Null: the proof is not one of them.
 */
export function parseEmailOtpRevocationProof(
  raw: Record<string, unknown>,
): Variant<WalletAuthMethodRevocationProof, 'kind', 'email_otp'> | null {
  const answer = Object.hasOwn(raw, 'statement') ? 'statement' : 'otpCode';
  const typed = raw[answer];
  if (
    !hasExactKeys(raw, ['challengeId', 'kind', answer, 'ownerProofBindingDigest']) ||
    raw.kind !== 'email_otp' ||
    typeof raw.challengeId !== 'string' ||
    typeof typed !== 'string' ||
    typeof raw.ownerProofBindingDigest !== 'string' ||
    !raw.challengeId.trim() ||
    !typed.trim() ||
    !raw.ownerProofBindingDigest.trim()
  ) {
    return null;
  }
  const challengeId = raw.challengeId.trim();
  return {
    kind: 'email_otp',
    ownerProofBindingDigest: raw.ownerProofBindingDigest.trim(),
    ...(answer === 'statement'
      ? { challengeId, statement: typed.trim() }
      : { challengeId, otpCode: typed.trim() }),
  };
}

export async function computeWalletAuthMethodRevokeOperationFingerprintV1(input: {
  readonly walletId: WalletId;
  readonly targetWalletAuthMethodId: WalletAuthMethodId;
  readonly requestedAtMs: number;
}): Promise<DigestB64u> {
  return sha256Utf8DigestB64u(
    alphabetizeStringify({
      version: 'wallet_auth_method_revoke_operation_v1',
      walletId: String(input.walletId),
      targetWalletAuthMethodId: String(input.targetWalletAuthMethodId),
      requestedAtMs: input.requestedAtMs,
    }),
  );
}

export type WalletAuthMethodRecord =
  | {
      version: 'wallet_auth_method_v1';
      kind: 'passkey';
      status: 'active' | 'revoked';
      walletId: WalletId;
      rpId: WebAuthnRpId;
      credentialIdB64u: string;
      credentialPublicKeyB64u: string;
      counter: number;
      createdAtMs: number;
      updatedAtMs: number;
      emailHashHex?: never;
      challengeId?: never;
    }
  | {
      version: 'wallet_auth_method_v1';
      kind: 'email_otp';
      status: 'active' | 'revoked';
      walletId: WalletId;
      emailHashHex: string;
      registrationAuthorityId: string;
      createdAtMs: number;
      updatedAtMs: number;
      rpId?: never;
      credentialIdB64u?: never;
      credentialPublicKeyB64u?: never;
      counter?: never;
    };

type WalletAuthMethodLifecycleV1 = ReadonlyExclusiveUnion<
  | { readonly status: 'pending_local_install' }
  | { readonly status: 'active'; readonly activatedAtMs: number }
  | { readonly status: 'revoked'; readonly activatedAtMs: number; readonly revokedAtMs: number }
>;

type WalletAuthMethodDraftCommonV1 = {
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly walletId: WalletId;
  readonly createdAtMs: number;
};

export type PasskeyWalletAuthMethodDraftV1 = WalletAuthMethodDraftCommonV1 & {
  readonly kind: 'passkey';
  readonly rpId: WebAuthnRpId;
  readonly credentialIdB64u: WebAuthnCredentialIdB64u;
  readonly credentialPublicKeyB64u: string;
  readonly counter: number;
  readonly emailHashHex?: never;
  readonly registrationAuthorityId?: never;
};

export type EmailOtpWalletAuthMethodDraftV1 = WalletAuthMethodDraftCommonV1 & {
  readonly kind: 'email_otp';
  readonly emailHashHex: string;
  readonly registrationAuthorityId: string;
  readonly rpId?: never;
  readonly credentialIdB64u?: never;
  readonly credentialPublicKeyB64u?: never;
  readonly counter?: never;
};

export type VoiceIdWalletAuthMethodDraftV1 = WalletAuthMethodDraftCommonV1 & {
  readonly kind: 'voiceid';
  readonly deviceKeyId: DigestB64u;
  readonly devicePublicKeyB64u: VoiceIdDevicePublicKeyB64u;
  readonly rpId?: never;
  readonly credentialIdB64u?: never;
  readonly credentialPublicKeyB64u?: never;
  readonly counter?: never;
  readonly emailHashHex?: never;
  readonly registrationAuthorityId?: never;
};

type WalletAuthMethodCommonV1 = {
  readonly version: 'wallet_auth_method_v2';
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly walletId: WalletId;
  readonly walletAuthorityId: WalletAuthorityId;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
};

export type WalletAuthMethodRecordV2 = WalletAuthMethodCommonV1 &
  (
    | (PasskeyWalletAuthMethodDraftV1 & WalletAuthMethodLifecycleV1)
    | (EmailOtpWalletAuthMethodDraftV1 & WalletAuthMethodLifecycleV1)
    | (VoiceIdWalletAuthMethodDraftV1 & WalletAuthMethodLifecycleV1)
  );

export type PasskeyWalletAuthMethodRecordV2 = Variant<WalletAuthMethodRecordV2, 'kind', 'passkey'>;
export type EmailOtpWalletAuthMethodRecordV2 = Variant<
  WalletAuthMethodRecordV2,
  'kind',
  'email_otp'
>;
export type VoiceIdWalletAuthMethodRecordV2 = Variant<WalletAuthMethodRecordV2, 'kind', 'voiceid'>;
export type PendingWalletAuthMethodRecordV2 = Variant<
  WalletAuthMethodRecordV2,
  'status',
  'pending_local_install'
>;
export type ActiveWalletAuthMethodRecordV2 = Variant<WalletAuthMethodRecordV2, 'status', 'active'>;
export type RevokedWalletAuthMethodRecordV2 = Variant<
  WalletAuthMethodRecordV2,
  'status',
  'revoked'
>;
export type ActivePasskeyWalletAuthMethodRecordV2 = Variant<
  ActiveWalletAuthMethodRecordV2,
  'kind',
  'passkey'
>;
export type ActiveEmailOtpWalletAuthMethodRecordV2 = Variant<
  ActiveWalletAuthMethodRecordV2,
  'kind',
  'email_otp'
>;
export type ActiveVoiceIdWalletAuthMethodRecordV2 = Variant<
  ActiveWalletAuthMethodRecordV2,
  'kind',
  'voiceid'
>;

export function sameWalletAuthMethodRecordV2(
  left: WalletAuthMethodRecordV2,
  right: WalletAuthMethodRecordV2,
): boolean {
  if (
    left.version !== right.version ||
    left.walletAuthMethodId !== right.walletAuthMethodId ||
    left.walletId !== right.walletId ||
    left.walletAuthorityId !== right.walletAuthorityId ||
    left.status !== right.status ||
    left.createdAtMs !== right.createdAtMs ||
    left.updatedAtMs !== right.updatedAtMs
  ) {
    return false;
  }
  switch (left.kind) {
    case 'passkey':
      if (right.kind !== 'passkey') return false;
      if (
        left.rpId === right.rpId &&
        left.credentialIdB64u === right.credentialIdB64u &&
        left.credentialPublicKeyB64u === right.credentialPublicKeyB64u &&
        left.counter === right.counter
      ) {
        break;
      }
      return false;
    case 'email_otp':
      if (right.kind !== 'email_otp') return false;
      if (
        left.emailHashHex === right.emailHashHex &&
        left.registrationAuthorityId === right.registrationAuthorityId
      ) {
        break;
      }
      return false;
    case 'voiceid':
      if (right.kind !== 'voiceid') return false;
      if (
        left.deviceKeyId === right.deviceKeyId &&
        left.devicePublicKeyB64u === right.devicePublicKeyB64u
      ) {
        break;
      }
      return false;
    default:
      return assertNeverWalletAuthMethodRecordV2(left, 'wallet auth method kind');
  }

  switch (left.status) {
    case 'pending_local_install':
      return right.status === 'pending_local_install';
    case 'active':
      return right.status === 'active' && left.activatedAtMs === right.activatedAtMs;
    case 'revoked':
      return (
        right.status === 'revoked' &&
        left.activatedAtMs === right.activatedAtMs &&
        left.revokedAtMs === right.revokedAtMs
      );
    default:
      return assertNeverWalletAuthMethodRecordV2(left, 'wallet auth method lifecycle');
  }
}

function assertNeverWalletAuthMethodRecordV2(value: never, label: string): never {
  throw new Error(`${label} branch is unsupported: ${String(value)}`);
}

export function buildWalletAuthMethodRecordV2(
  input: WalletAuthMethodRecordV2,
): WalletAuthMethodRecordV2 {
  validateWalletAuthMethodRecordV2(input);
  if (input.kind === 'passkey') {
    switch (input.status) {
      case 'pending_local_install':
        return {
          version: 'wallet_auth_method_v2',
          walletAuthMethodId: input.walletAuthMethodId,
          walletId: input.walletId,
          walletAuthorityId: input.walletAuthorityId,
          kind: 'passkey',
          status: 'pending_local_install',
          rpId: input.rpId,
          credentialIdB64u: input.credentialIdB64u,
          credentialPublicKeyB64u: input.credentialPublicKeyB64u,
          counter: input.counter,
          createdAtMs: input.createdAtMs,
          updatedAtMs: input.updatedAtMs,
        };
      case 'active':
        return {
          version: 'wallet_auth_method_v2',
          walletAuthMethodId: input.walletAuthMethodId,
          walletId: input.walletId,
          walletAuthorityId: input.walletAuthorityId,
          kind: 'passkey',
          status: 'active',
          rpId: input.rpId,
          credentialIdB64u: input.credentialIdB64u,
          credentialPublicKeyB64u: input.credentialPublicKeyB64u,
          counter: input.counter,
          createdAtMs: input.createdAtMs,
          updatedAtMs: input.updatedAtMs,
          activatedAtMs: input.activatedAtMs,
        };
      case 'revoked':
        return {
          version: 'wallet_auth_method_v2',
          walletAuthMethodId: input.walletAuthMethodId,
          walletId: input.walletId,
          walletAuthorityId: input.walletAuthorityId,
          kind: 'passkey',
          status: 'revoked',
          rpId: input.rpId,
          credentialIdB64u: input.credentialIdB64u,
          credentialPublicKeyB64u: input.credentialPublicKeyB64u,
          counter: input.counter,
          createdAtMs: input.createdAtMs,
          updatedAtMs: input.updatedAtMs,
          activatedAtMs: input.activatedAtMs,
          revokedAtMs: input.revokedAtMs,
        };
    }
  }
  if (input.kind === 'voiceid') {
    switch (input.status) {
      case 'pending_local_install':
        return {
          version: 'wallet_auth_method_v2',
          walletAuthMethodId: input.walletAuthMethodId,
          walletId: input.walletId,
          walletAuthorityId: input.walletAuthorityId,
          kind: 'voiceid',
          status: 'pending_local_install',
          deviceKeyId: input.deviceKeyId,
          devicePublicKeyB64u: input.devicePublicKeyB64u,
          createdAtMs: input.createdAtMs,
          updatedAtMs: input.updatedAtMs,
        };
      case 'active':
        return {
          version: 'wallet_auth_method_v2',
          walletAuthMethodId: input.walletAuthMethodId,
          walletId: input.walletId,
          walletAuthorityId: input.walletAuthorityId,
          kind: 'voiceid',
          status: 'active',
          deviceKeyId: input.deviceKeyId,
          devicePublicKeyB64u: input.devicePublicKeyB64u,
          createdAtMs: input.createdAtMs,
          updatedAtMs: input.updatedAtMs,
          activatedAtMs: input.activatedAtMs,
        };
      case 'revoked':
        return {
          version: 'wallet_auth_method_v2',
          walletAuthMethodId: input.walletAuthMethodId,
          walletId: input.walletId,
          walletAuthorityId: input.walletAuthorityId,
          kind: 'voiceid',
          status: 'revoked',
          deviceKeyId: input.deviceKeyId,
          devicePublicKeyB64u: input.devicePublicKeyB64u,
          createdAtMs: input.createdAtMs,
          updatedAtMs: input.updatedAtMs,
          activatedAtMs: input.activatedAtMs,
          revokedAtMs: input.revokedAtMs,
        };
    }
  }
  switch (input.status) {
    case 'pending_local_install':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.walletAuthMethodId,
        walletId: input.walletId,
        walletAuthorityId: input.walletAuthorityId,
        kind: 'email_otp',
        status: 'pending_local_install',
        emailHashHex: input.emailHashHex,
        registrationAuthorityId: input.registrationAuthorityId,
        createdAtMs: input.createdAtMs,
        updatedAtMs: input.updatedAtMs,
      };
    case 'active':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.walletAuthMethodId,
        walletId: input.walletId,
        walletAuthorityId: input.walletAuthorityId,
        kind: 'email_otp',
        status: 'active',
        emailHashHex: input.emailHashHex,
        registrationAuthorityId: input.registrationAuthorityId,
        createdAtMs: input.createdAtMs,
        updatedAtMs: input.updatedAtMs,
        activatedAtMs: input.activatedAtMs,
      };
    case 'revoked':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.walletAuthMethodId,
        walletId: input.walletId,
        walletAuthorityId: input.walletAuthorityId,
        kind: 'email_otp',
        status: 'revoked',
        emailHashHex: input.emailHashHex,
        registrationAuthorityId: input.registrationAuthorityId,
        createdAtMs: input.createdAtMs,
        updatedAtMs: input.updatedAtMs,
        activatedAtMs: input.activatedAtMs,
        revokedAtMs: input.revokedAtMs,
      };
  }
}

export function parseWalletAuthMethodRecordV2(raw: unknown): WalletAuthMethodRecordV2 | null {
  const record = inspectRawObject(raw);
  if (!record || !('version' in record) || !('kind' in record) || !('status' in record)) {
    return null;
  }
  const version = trimString(record.version);
  const kind = trimString(record.kind);
  const status = trimString(record.status);
  if (
    version !== 'wallet_auth_method_v2' ||
    (kind !== 'passkey' && kind !== 'email_otp' && kind !== 'voiceid')
  ) {
    return null;
  }
  try {
    const common = parseWalletAuthMethodRecordV2Common(record);
    if (kind === 'passkey') {
      if (
        !('rpId' in record) ||
        !('credentialIdB64u' in record) ||
        !('credentialPublicKeyB64u' in record) ||
        !('counter' in record)
      ) {
        return null;
      }
      exactWalletAuthMethodV2Fields(record, 'passkey', status);
      const rpId = parseWebAuthnRpId(record.rpId);
      const credentialIdB64u = parseWebAuthnCredentialIdB64u(record.credentialIdB64u);
      if (
        !rpId.ok ||
        !credentialIdB64u.ok ||
        typeof record.credentialPublicKeyB64u !== 'string' ||
        !record.credentialPublicKeyB64u.trim() ||
        Object.prototype.hasOwnProperty.call(record, 'emailHashHex') ||
        Object.prototype.hasOwnProperty.call(record, 'registrationAuthorityId')
      ) {
        return null;
      }
      return buildParsedPasskeyWalletAuthMethodRecordV2({
        common,
        lifecycle: parseWalletAuthMethodLifecycle(record),
        rpId: rpId.value,
        credentialIdB64u: credentialIdB64u.value,
        credentialPublicKeyB64u: record.credentialPublicKeyB64u,
        counter: parseNonNegativeInteger(record.counter),
      });
    }
    if (kind === 'voiceid') {
      if (!('deviceKeyId' in record) || !('devicePublicKeyB64u' in record)) return null;
      exactWalletAuthMethodV2Fields(record, 'voiceid', status);
      return buildParsedVoiceIdWalletAuthMethodRecordV2({
        common,
        lifecycle: parseWalletAuthMethodLifecycle(record),
        deviceKeyId: parseDigestB64u(record.deviceKeyId),
        devicePublicKeyB64u: parseVoiceIdDevicePublicKeyB64u(record.devicePublicKeyB64u),
      });
    }
    if (!('emailHashHex' in record) || !('registrationAuthorityId' in record)) return null;
    exactWalletAuthMethodV2Fields(record, 'email_otp', status);
    const emailHashHex = trimString(record.emailHashHex);
    const registrationAuthorityId = trimString(record.registrationAuthorityId);
    if (
      !emailHashHex ||
      !registrationAuthorityId ||
      Object.prototype.hasOwnProperty.call(record, 'rpId') ||
      Object.prototype.hasOwnProperty.call(record, 'credentialIdB64u') ||
      Object.prototype.hasOwnProperty.call(record, 'credentialPublicKeyB64u') ||
      Object.prototype.hasOwnProperty.call(record, 'counter')
    ) {
      return null;
    }
    return buildParsedEmailOtpWalletAuthMethodRecordV2({
      common,
      lifecycle: parseWalletAuthMethodLifecycle(record),
      emailHashHex,
      registrationAuthorityId,
    });
  } catch {
    return null;
  }
}

function parseWalletAuthMethodRecordV2Common(raw: object): WalletAuthMethodCommonV1 {
  if (
    !('walletAuthMethodId' in raw) ||
    !('walletId' in raw) ||
    !('walletAuthorityId' in raw) ||
    !('createdAtMs' in raw) ||
    !('updatedAtMs' in raw)
  ) {
    throw new Error('wallet auth method common fields are required');
  }
  const walletAuthMethodId = parseWalletAuthMethodIdRequired(raw.walletAuthMethodId);
  const walletId = parseWalletIdRequired(raw.walletId);
  const walletAuthorityId = parseWalletAuthorityIdRequired(raw.walletAuthorityId);
  const createdAtMs = parseNonNegativeInteger(raw.createdAtMs);
  const updatedAtMs = parseNonNegativeInteger(raw.updatedAtMs);
  return {
    version: 'wallet_auth_method_v2',
    walletAuthMethodId,
    walletId,
    walletAuthorityId,
    createdAtMs,
    updatedAtMs,
  };
}

function validateWalletAuthMethodRecordV2(value: WalletAuthMethodRecordV2): void {
  if (value.version !== 'wallet_auth_method_v2') {
    throw new Error('wallet auth method record version is unsupported');
  }
  if (!value.walletAuthMethodId || !value.walletId || !value.walletAuthorityId) {
    throw new Error('wallet auth method record identities are required');
  }
  if (!Number.isSafeInteger(value.createdAtMs) || value.createdAtMs < 0) {
    throw new Error('wallet auth method createdAtMs must be a non-negative safe integer');
  }
  if (!Number.isSafeInteger(value.updatedAtMs) || value.updatedAtMs < value.createdAtMs) {
    throw new Error('wallet auth method updatedAtMs must follow createdAtMs');
  }
  switch (value.kind) {
    case 'passkey':
      if (!value.rpId || !value.credentialIdB64u || !value.credentialPublicKeyB64u.trim()) {
        throw new Error('passkey wallet auth method fields are required');
      }
      if (!Number.isSafeInteger(value.counter) || value.counter < 0) {
        throw new Error('passkey authenticator counter must be non-negative');
      }
      break;
    case 'email_otp':
      if (!value.emailHashHex.trim() || !value.registrationAuthorityId.trim()) {
        throw new Error('email OTP wallet auth method fields are required');
      }
      break;
    case 'voiceid':
      parseDigestB64u(value.deviceKeyId);
      parseVoiceIdDevicePublicKeyB64u(value.devicePublicKeyB64u);
      break;
  }
  switch (value.status) {
    case 'pending_local_install':
      return;
    case 'active':
      validateNonNegativeInteger(value.activatedAtMs, 'activatedAtMs');
      return;
    case 'revoked':
      validateNonNegativeInteger(value.activatedAtMs, 'activatedAtMs');
      validateNonNegativeInteger(value.revokedAtMs, 'revokedAtMs');
      if (value.revokedAtMs < value.activatedAtMs) {
        throw new Error('revokedAtMs cannot precede activatedAtMs');
      }
      return;
  }
}

function parseWalletAuthMethodLifecycle(raw: object): WalletAuthMethodLifecycleV1 {
  if (!('status' in raw)) throw new Error('wallet auth method status is required');
  switch (raw.status) {
    case 'pending_local_install':
      return { status: 'pending_local_install' };
    case 'active':
      if (!('activatedAtMs' in raw)) {
        throw new Error('wallet auth method activatedAtMs is required');
      }
      return {
        status: 'active',
        activatedAtMs: parseNonNegativeInteger(raw.activatedAtMs),
      };
    case 'revoked':
      if (!('activatedAtMs' in raw) || !('revokedAtMs' in raw)) {
        throw new Error('wallet auth method revocation timestamps are required');
      }
      return {
        status: 'revoked',
        activatedAtMs: parseNonNegativeInteger(raw.activatedAtMs),
        revokedAtMs: parseNonNegativeInteger(raw.revokedAtMs),
      };
    default:
      throw new Error('wallet auth method status is unsupported');
  }
}

function exactWalletAuthMethodV2Fields(
  raw: object,
  kind: WalletAuthMethodRecordV2['kind'],
  status: string,
): void {
  const fields = [
    'version',
    'walletAuthMethodId',
    'walletId',
    'walletAuthorityId',
    'kind',
    'status',
    'createdAtMs',
    'updatedAtMs',
  ];
  if (kind === 'passkey') {
    fields.push('rpId', 'credentialIdB64u', 'credentialPublicKeyB64u', 'counter');
  } else if (kind === 'email_otp') {
    fields.push('emailHashHex', 'registrationAuthorityId');
  } else {
    fields.push('deviceKeyId', 'devicePublicKeyB64u');
  }
  if (status === 'active') fields.push('activatedAtMs');
  if (status === 'revoked') fields.push('activatedAtMs', 'revokedAtMs');
  if (status !== 'pending_local_install' && status !== 'active' && status !== 'revoked') {
    throw new Error('wallet auth method status is unsupported');
  }
  const expected = new Set(fields);
  const actual = Object.keys(raw);
  if (actual.length !== fields.length)
    throw new Error('wallet auth method record has invalid fields');
  for (const field of actual) {
    if (!expected.has(field)) throw new Error(`wallet auth method field ${field} is invalid`);
  }
}

function buildParsedPasskeyWalletAuthMethodRecordV2(input: {
  readonly common: WalletAuthMethodCommonV1;
  readonly lifecycle: WalletAuthMethodLifecycleV1;
  readonly rpId: WebAuthnRpId;
  readonly credentialIdB64u: WebAuthnCredentialIdB64u;
  readonly credentialPublicKeyB64u: string;
  readonly counter: number;
}): WalletAuthMethodRecordV2 {
  switch (input.lifecycle.status) {
    case 'pending_local_install':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'passkey',
        status: 'pending_local_install',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        rpId: input.rpId,
        credentialIdB64u: input.credentialIdB64u,
        credentialPublicKeyB64u: input.credentialPublicKeyB64u,
        counter: input.counter,
      };
    case 'active':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'passkey',
        status: 'active',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        rpId: input.rpId,
        credentialIdB64u: input.credentialIdB64u,
        credentialPublicKeyB64u: input.credentialPublicKeyB64u,
        counter: input.counter,
        activatedAtMs: input.lifecycle.activatedAtMs,
      };
    case 'revoked':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'passkey',
        status: 'revoked',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        rpId: input.rpId,
        credentialIdB64u: input.credentialIdB64u,
        credentialPublicKeyB64u: input.credentialPublicKeyB64u,
        counter: input.counter,
        activatedAtMs: input.lifecycle.activatedAtMs,
        revokedAtMs: input.lifecycle.revokedAtMs,
      };
  }
}

function buildParsedEmailOtpWalletAuthMethodRecordV2(input: {
  readonly common: WalletAuthMethodCommonV1;
  readonly lifecycle: WalletAuthMethodLifecycleV1;
  readonly emailHashHex: string;
  readonly registrationAuthorityId: string;
}): WalletAuthMethodRecordV2 {
  switch (input.lifecycle.status) {
    case 'pending_local_install':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'email_otp',
        status: 'pending_local_install',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        emailHashHex: input.emailHashHex,
        registrationAuthorityId: input.registrationAuthorityId,
      };
    case 'active':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'email_otp',
        status: 'active',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        emailHashHex: input.emailHashHex,
        registrationAuthorityId: input.registrationAuthorityId,
        activatedAtMs: input.lifecycle.activatedAtMs,
      };
    case 'revoked':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'email_otp',
        status: 'revoked',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        emailHashHex: input.emailHashHex,
        registrationAuthorityId: input.registrationAuthorityId,
        activatedAtMs: input.lifecycle.activatedAtMs,
        revokedAtMs: input.lifecycle.revokedAtMs,
      };
  }
}

function buildParsedVoiceIdWalletAuthMethodRecordV2(input: {
  readonly common: WalletAuthMethodCommonV1;
  readonly lifecycle: WalletAuthMethodLifecycleV1;
  readonly deviceKeyId: DigestB64u;
  readonly devicePublicKeyB64u: VoiceIdDevicePublicKeyB64u;
}): WalletAuthMethodRecordV2 {
  switch (input.lifecycle.status) {
    case 'pending_local_install':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'voiceid',
        status: 'pending_local_install',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        deviceKeyId: input.deviceKeyId,
        devicePublicKeyB64u: input.devicePublicKeyB64u,
      };
    case 'active':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'voiceid',
        status: 'active',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        deviceKeyId: input.deviceKeyId,
        devicePublicKeyB64u: input.devicePublicKeyB64u,
        activatedAtMs: input.lifecycle.activatedAtMs,
      };
    case 'revoked':
      return {
        version: 'wallet_auth_method_v2',
        walletAuthMethodId: input.common.walletAuthMethodId,
        walletId: input.common.walletId,
        walletAuthorityId: input.common.walletAuthorityId,
        kind: 'voiceid',
        status: 'revoked',
        createdAtMs: input.common.createdAtMs,
        updatedAtMs: input.common.updatedAtMs,
        deviceKeyId: input.deviceKeyId,
        devicePublicKeyB64u: input.devicePublicKeyB64u,
        activatedAtMs: input.lifecycle.activatedAtMs,
        revokedAtMs: input.lifecycle.revokedAtMs,
      };
  }
}

function parseWalletAuthMethodIdRequired(raw: unknown): WalletAuthMethodId {
  const parsed = parseWalletAuthMethodId(raw);
  if (!parsed.ok) throw new Error(parsed.error.message);
  return parsed.value;
}

function parseWalletIdRequired(raw: unknown): WalletId {
  const parsed = parseWalletId(raw);
  if (!parsed.ok) throw new Error(parsed.error.message);
  return parsed.value;
}

function parseWalletAuthorityIdRequired(raw: unknown): WalletAuthorityId {
  const parsed = parseWalletAuthorityId(raw);
  if (!parsed.ok) throw new Error(parsed.error.message);
  return parsed.value;
}

function parseNonNegativeInteger(raw: unknown): number {
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 0) {
    throw new Error('value must be a non-negative safe integer');
  }
  return raw;
}

function validateNonNegativeInteger(raw: number, label: string): void {
  if (!Number.isSafeInteger(raw) || raw < 0) {
    throw new Error(`${label} must be a non-negative safe integer`);
  }
}

export function walletAuthMethodRecordId(record: WalletAuthMethodRecord): WalletAuthMethodId {
  const raw =
    record.kind === 'passkey'
      ? `passkey:${record.rpId}:${record.credentialIdB64u}`
      : `email_otp:${record.walletId}:${record.emailHashHex}`;
  const parsed = parseWalletAuthMethodId(raw);
  if (!parsed.ok) {
    throw new Error(parsed.error.message);
  }
  return parsed.value;
}
