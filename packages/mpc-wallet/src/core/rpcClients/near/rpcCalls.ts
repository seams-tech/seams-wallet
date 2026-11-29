/**
 * NEAR RPC helpers
 *
 * This file centralizes NEAR RPC access-key polling and transaction context calls.
 *
 * Wallet unlock verification and NEAR RPC helpers share this transport module.
 */

import { webauthnChallengeB64u } from '../../../../../auth/src/proofs/audience';
import type { WebAuthnAuthenticationCredential } from '../../types/webauthn';
import type { ThresholdEcdsaChainTarget } from '../../platform';

import { errorMessage } from '@shared/utils/errors';
import { joinNormalizedUrl } from '@shared/utils/normalize';
import { isObject, requireTrimmedString } from '@shared/utils/validation';
import { redactCredentialExtensionOutputs } from '../../signingEngine/webauthnAuth/credentials/credentialExtensions';
import {
  parseRouterAbEcdsaCredentialFreeSessionActivationResponseV1,
  parseRouterAbEcdsaPostRegistrationSessionActivationPolicyV1,
  parseRouterAbEcdsaPostRegistrationSessionActivationResponseV1,
  parseRouterAbEcdsaDerivationPublicCapabilityV1,
  parseRouterAbEcdsaRegistrationActivationReceiptV1,
  type RouterAbEcdsaCredentialFreeSessionActivationResponseV1,
  type RouterAbEcdsaPostRegistrationSessionActivationPolicyV1,
  type RouterAbEcdsaPostRegistrationSessionActivationResponseV1,
  type RouterAbEcdsaRegistrationActivationReceiptV1,
  type RouterAbEcdsaDerivationPublicCapabilityV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import {
  normalizeRuntimePolicyScope,
  type RuntimePolicyScope,
} from '@protocol/threshold/signingRootScope';
import {
  parseEd25519YaoRecoveryCapabilityV1,
  type ParsedYaoRecoveryCapabilityV1,
} from '../../signingEngine/flows/recovery/passkeyEd25519YaoRecovery';
import {
  parsePasskeyCustodyEnvelopeRecord,
  type PasskeyCustodyEnvelopeRecord,
} from '@protocol/passkey-custody';
import {
  parseMpcWalletSigningQuotaId,
  parseWalletSessionAuthorizationId,
  parseWalletSessionId,
  type MpcWalletSigningQuotaId,
  type WalletSessionAuthorizationId,
  type WalletSessionId,
} from '@protocol/authorization/capabilityKinds';
import { mpcMaterialActivationRefsEqual } from '@protocol/domainIds';
import { routerAbMpcMaterialActivationRefFromWire } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import {
  parseActiveWalletSessionV1,
  parseWalletSessionOperationCredentialV1,
  type ActiveWalletSessionV1,
  type WalletSessionOperationCredentialV1,
} from '@protocol/device-linking';
import { WalletSessionStatusReadScope } from '../relayer/walletSessionAuthorizationStatus';
import type { ExactWalletSessionAuthorization } from '../../signingEngine/session/persistence/walletSessionAuthorizationProjection';
import {
  parseWalletSessionAlreadyCommittedResponseV1,
  parseWalletUnlockAlreadyCommittedResponseV1,
  type WalletSessionCommittedIdentityV1,
} from '@protocol/authorization';
import {
  parseThresholdEd25519SessionId,
  type ThresholdEd25519SessionId,
} from '@protocol/domainIds';
import {
  requireRouterAbEd25519NormalSigningState,
  type RouterAbEd25519NormalSigningState,
} from '@protocol/signingSessionSeal';
import type { WalletSessionBudget } from '@protocol/threshold/walletSessionBudget';

/** Whether the unlock also issues an Ed25519 session. Its budget is the Wallet Session budget. */
type PasskeyEd25519SessionRequest =
  | { readonly kind: 'not_requested' }
  | { readonly kind: 'requested' };

type PasskeyWalletUnlockInputCore = {
  type: 'passkey_assertion';
  challengeId: string;
  webauthn_authentication: WebAuthnAuthenticationCredential;
  ed25519SessionRequest: PasskeyEd25519SessionRequest;
  /** The app's budget. Null: the app asks for none, and the server uses its default. */
  walletSessionBudget: WalletSessionBudget | null;
  expected_origin?: string;
};

export type PasskeyWalletUnlockInputWithoutEcdsaActivation = PasskeyWalletUnlockInputCore & {
  ecdsaSessionPolicy?: never;
};

export type PasskeyWalletUnlockInputWithEcdsaActivation = PasskeyWalletUnlockInputCore & {
  walletId: string;
  ecdsaSessionPolicy: RouterAbEcdsaPostRegistrationSessionActivationPolicyV1;
};

export type PasskeyWalletUnlockInput =
  | PasskeyWalletUnlockInputWithoutEcdsaActivation
  | PasskeyWalletUnlockInputWithEcdsaActivation;

type WalletUnlockAlreadyCommittedFailure = {
  success: false;
  kind: 'already_committed';
  code: 'already_committed';
  message: string;
  next: 'unlock_exact_method';
  committed: WalletSessionCommittedIdentityV1;
  sessionUserId?: never;
  sessionExpiresAt?: never;
  ecdsaSession?: never;
  ed25519Session?: never;
  walletCustody?: never;
  walletSessionAuthorization?: never;
  error?: never;
};

type WalletUnlockFailure =
  | {
      success: false;
      kind?: never;
      code?: never;
      message?: never;
      next?: never;
      committed?: never;
      sessionUserId?: never;
      sessionExpiresAt?: never;
      ecdsaSession?: never;
      ed25519Session?: never;
      walletCustody?: never;
      walletSessionAuthorization?: never;
      error: string;
    }
  | WalletUnlockAlreadyCommittedFailure;

type PasskeyWalletUnlockEd25519SessionBase = {
  readonly walletId: string;
  readonly nearAccountId: string;
  readonly nearEd25519SigningKeyId: string;
  readonly relayerKeyId: string;
  readonly participantIds: readonly [number, number];
  readonly thresholdSessionId: ThresholdEd25519SessionId;
  readonly authorizationId: WalletSessionAuthorizationId;
  readonly walletSessionId: WalletSessionId;
  readonly quotaId: MpcWalletSigningQuotaId;
  readonly expiresAtMs: number;
  readonly remainingUses: number;
  readonly runtimePolicyScope: RuntimePolicyScope;
  readonly routerAbNormalSigning: RouterAbEd25519NormalSigningState;
};

export type PasskeyWalletUnlockEd25519Session =
  | (PasskeyWalletUnlockEd25519SessionBase & {
      readonly sessionKind: 'issued_exact_wallet_session';
      readonly operationCredential: WalletSessionOperationCredentialV1;
    })
  | (PasskeyWalletUnlockEd25519SessionBase & {
      readonly sessionKind: 'already_committed_exact_wallet_session';
      readonly operationCredential?: never;
    });

export type PasskeyWalletUnlockEcdsaSessionActivation =
  | RouterAbEcdsaPostRegistrationSessionActivationResponseV1
  | RouterAbEcdsaCredentialFreeSessionActivationResponseV1;

type WalletUnlockSuccessCore = {
  success: true;
  ed25519Session: PasskeyWalletUnlockEd25519Session | null;
  sessionUserId?: string;
  sessionExpiresAt?: string;
  error?: never;
};

export type PasskeySessionCustodyUnlockV1 = {
  readonly kind: 'wallet_custody_passkey_login_v1';
  readonly envelope: PasskeyCustodyEnvelopeRecord;
  readonly storeVersion: string;
  readonly ed25519:
    | { readonly kind: 'absent' }
    | {
        readonly kind: 'active';
        readonly nearAccountId: string;
        readonly nearEd25519SigningKeyId: string;
        readonly signerSlot: number;
        readonly publicKey: string;
        readonly relayerKeyId: string;
        readonly participantIds: readonly [number, number];
        readonly capability: ParsedYaoRecoveryCapabilityV1;
      };
};

export type PasskeySessionEcdsaCustodySignerV1 = {
  readonly chainTarget: ThresholdEcdsaChainTarget;
  readonly walletKey: {
    readonly walletId: string;
    readonly keyHandle: string;
    readonly ecdsaThresholdKeyId: string;
    readonly signingRootId: string;
    readonly signingRootVersion: string;
    readonly relayerKeyId: string;
    readonly contextBinding32B64u: string;
    readonly derivationClientSharePublicKey33B64u: string;
    readonly participantIds: readonly [number, number];
    readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
  };
  readonly activationReceipt: RouterAbEcdsaRegistrationActivationReceiptV1;
  readonly runtimePolicyScope: RuntimePolicyScope;
};

export type PasskeySessionEcdsaCustodyContinuityV1 = {
  readonly kind: 'wallet_custody_ecdsa_sync_continuity_v1';
  readonly signers: readonly PasskeySessionEcdsaCustodySignerV1[];
};

type WalletUnlockSuccessWithoutEcdsaActivation = WalletUnlockSuccessCore & {
  ecdsaSession?: never;
  walletCustody?: never;
  walletSessionAuthorization?: never;
};

type WalletUnlockSuccessWithEcdsaActivation = WalletUnlockSuccessCore & {
  ecdsaSession: RouterAbEcdsaPostRegistrationSessionActivationResponseV1;
  ecdsaActivationReceipt: RouterAbEcdsaRegistrationActivationReceiptV1;
  ecdsaCustody: PasskeySessionEcdsaCustodyContinuityV1;
  walletCustody: PasskeySessionCustodyUnlockV1;
  walletSessionAuthorization?: never;
};

type PasskeyWalletUnlockSuccessWithCredentialFreeEcdsaActivation = WalletUnlockSuccessCore & {
  ecdsaSession: RouterAbEcdsaCredentialFreeSessionActivationResponseV1;
  ecdsaActivationReceipt: RouterAbEcdsaRegistrationActivationReceiptV1;
  ecdsaCustody: PasskeySessionEcdsaCustodyContinuityV1;
  walletCustody: PasskeySessionCustodyUnlockV1;
  walletSessionAuthorization: ExactWalletSessionAuthorization;
};

type PasskeyWalletUnlockSuccessWithoutEcdsaActivation =
  | (Omit<WalletUnlockSuccessCore, 'ed25519Session'> & {
      ed25519Session: PasskeyWalletUnlockEd25519Session;
      ecdsaSession?: never;
      walletCustody: PasskeySessionCustodyUnlockV1;
      walletSessionAuthorization: ExactWalletSessionAuthorization;
    })
  | (Omit<WalletUnlockSuccessCore, 'ed25519Session'> & {
      ed25519Session: null;
      ecdsaSession?: never;
      walletCustody: PasskeySessionCustodyUnlockV1;
      walletSessionAuthorization?: never;
    });

type WalletUnlockResult =
  | WalletUnlockFailure
  | WalletUnlockSuccessWithoutEcdsaActivation
  | PasskeyWalletUnlockSuccessWithoutEcdsaActivation
  | WalletUnlockSuccessWithEcdsaActivation
  | PasskeyWalletUnlockSuccessWithCredentialFreeEcdsaActivation;

type WalletUnlockResultFor<Input extends PasskeyWalletUnlockInput> =
  Input extends PasskeyWalletUnlockInputWithEcdsaActivation
    ?
        | WalletUnlockFailure
        | WalletUnlockSuccessWithEcdsaActivation
        | PasskeyWalletUnlockSuccessWithCredentialFreeEcdsaActivation
    : WalletUnlockFailure | PasskeyWalletUnlockSuccessWithoutEcdsaActivation;

function parsePasskeyWalletCustodyUnlockV1(raw: unknown): PasskeySessionCustodyUnlockV1 {
  if (!isObject(raw) || raw.kind !== 'wallet_custody_passkey_login_v1') {
    throw new Error('Passkey wallet unlock returned invalid custody data');
  }
  if (!isObject(raw.ed25519)) {
    throw new Error('Passkey wallet unlock omitted Ed25519 custody continuity');
  }
  if (raw.ed25519.kind === 'absent') {
    return {
      kind: 'wallet_custody_passkey_login_v1',
      envelope: parsePasskeyCustodyEnvelopeRecord(raw.envelope),
      storeVersion: requireTrimmedString(raw.storeVersion, 'walletCustody.storeVersion'),
      ed25519: { kind: 'absent' },
    };
  }
  if (raw.ed25519.kind !== 'active') {
    throw new Error('Passkey wallet unlock returned invalid Ed25519 custody state');
  }
  const signerSlot = Number(raw.ed25519.signerSlot);
  const participantIds = raw.ed25519.participantIds;
  if (
    !Number.isSafeInteger(signerSlot) ||
    signerSlot < 1 ||
    !Array.isArray(participantIds) ||
    participantIds.length !== 2 ||
    !participantIds.every((value) => Number.isSafeInteger(value) && Number(value) > 0) ||
    participantIds[0] === participantIds[1]
  ) {
    throw new Error('Passkey wallet unlock returned invalid Ed25519 signer identity');
  }
  return {
    kind: 'wallet_custody_passkey_login_v1',
    envelope: parsePasskeyCustodyEnvelopeRecord(raw.envelope),
    storeVersion: requireTrimmedString(raw.storeVersion, 'walletCustody.storeVersion'),
    ed25519: {
      kind: 'active',
      nearAccountId: requireTrimmedString(
        raw.ed25519.nearAccountId,
        'walletCustody.ed25519.nearAccountId',
      ),
      nearEd25519SigningKeyId: requireTrimmedString(
        raw.ed25519.nearEd25519SigningKeyId,
        'walletCustody.ed25519.nearEd25519SigningKeyId',
      ),
      signerSlot,
      publicKey: requireTrimmedString(raw.ed25519.publicKey, 'walletCustody.ed25519.publicKey'),
      relayerKeyId: requireTrimmedString(
        raw.ed25519.relayerKeyId,
        'walletCustody.ed25519.relayerKeyId',
      ),
      participantIds: [Number(participantIds[0]), Number(participantIds[1])],
      capability: parseEd25519YaoRecoveryCapabilityV1(raw.ed25519.capability),
    },
  };
}

function parseSessionEcdsaChainTarget(value: unknown): ThresholdEcdsaChainTarget {
  if (!isObject(value)) throw new Error('ECDSA custody chain target is invalid');
  const kind = requireTrimmedString(value.kind, 'ecdsaCustody.chainTarget.kind');
  const chainId = Number(value.chainId);
  const networkSlug = requireTrimmedString(
    value.networkSlug,
    'ecdsaCustody.chainTarget.networkSlug',
  );
  if (!Number.isSafeInteger(chainId) || chainId < 0 || !networkSlug) {
    throw new Error('ECDSA custody chain target is invalid');
  }
  if (kind === 'evm') {
    if (value.namespace !== 'eip155') throw new Error('ECDSA custody EVM namespace is invalid');
    return { kind: 'evm', namespace: 'eip155', chainId, networkSlug };
  }
  if (kind === 'tempo') return { kind: 'tempo', chainId, networkSlug };
  throw new Error('ECDSA custody chain target kind is invalid');
}

function parsePasskeySessionEcdsaCustodyContinuity(
  raw: unknown,
): PasskeySessionEcdsaCustodyContinuityV1 {
  if (!isObject(raw) || raw.kind !== 'wallet_custody_ecdsa_sync_continuity_v1') {
    throw new Error('Passkey wallet unlock returned invalid ECDSA custody continuity');
  }
  if (!Array.isArray(raw.signers)) {
    throw new Error('Passkey wallet unlock returned invalid ECDSA custody signers');
  }
  const signers: PasskeySessionEcdsaCustodySignerV1[] = [];
  for (const value of raw.signers) {
    if (!isObject(value) || !isObject(value.walletKey)) {
      throw new Error('Passkey wallet unlock returned invalid ECDSA custody signer');
    }
    const walletKey = value.walletKey;
    const participantIds = walletKey.participantIds;
    if (
      !Array.isArray(participantIds) ||
      participantIds.length !== 2 ||
      participantIds[0] !== 1 ||
      participantIds[1] !== 2
    ) {
      throw new Error('Passkey wallet unlock returned invalid ECDSA custody participants');
    }
    signers.push({
      chainTarget: parseSessionEcdsaChainTarget(value.chainTarget),
      walletKey: {
        walletId: requireTrimmedString(walletKey.walletId, 'ecdsaCustody.walletKey.walletId'),
        keyHandle: requireTrimmedString(walletKey.keyHandle, 'ecdsaCustody.walletKey.keyHandle'),
        ecdsaThresholdKeyId: requireTrimmedString(
          walletKey.ecdsaThresholdKeyId,
          'ecdsaCustody.walletKey.ecdsaThresholdKeyId',
        ),
        signingRootId: requireTrimmedString(
          walletKey.signingRootId,
          'ecdsaCustody.walletKey.signingRootId',
        ),
        signingRootVersion: requireTrimmedString(
          walletKey.signingRootVersion,
          'ecdsaCustody.walletKey.signingRootVersion',
        ),
        relayerKeyId: requireTrimmedString(
          walletKey.relayerKeyId,
          'ecdsaCustody.walletKey.relayerKeyId',
        ),
        contextBinding32B64u: requireTrimmedString(
          walletKey.contextBinding32B64u,
          'ecdsaCustody.walletKey.contextBinding32B64u',
        ),
        derivationClientSharePublicKey33B64u: requireTrimmedString(
          walletKey.derivationClientSharePublicKey33B64u,
          'ecdsaCustody.walletKey.derivationClientSharePublicKey33B64u',
        ),
        participantIds: [1, 2],
        publicCapability: parseRouterAbEcdsaDerivationPublicCapabilityV1(
          walletKey.publicCapability,
        ),
      },
      activationReceipt: parseRouterAbEcdsaRegistrationActivationReceiptV1(value.activationReceipt),
      runtimePolicyScope: normalizeRuntimePolicyScope(value.runtimePolicyScope),
    });
  }
  if (signers.length === 0) throw new Error('Passkey wallet unlock omitted ECDSA custody signers');
  return { kind: 'wallet_custody_ecdsa_sync_continuity_v1', signers };
}

type PasskeyWalletUnlockEd25519SessionCredential =
  | {
      readonly sessionKind: 'issued_exact_wallet_session';
      readonly operationCredential: WalletSessionOperationCredentialV1;
    }
  | {
      readonly sessionKind: 'already_committed_exact_wallet_session';
      readonly operationCredential?: never;
    };

/**
 * Resolves the response branch and validates the exact credential supplied by
 * the branch. A reused response has no new credential of its own.
 */
function parseEd25519SessionCredential(input: {
  readonly raw: Record<string, unknown>;
  readonly walletSessionId: WalletSessionId;
  readonly unlockCredential: unknown;
}): PasskeyWalletUnlockEd25519SessionCredential {
  const sessionKind = input.raw.sessionKind;
  if (sessionKind === 'issued_exact_wallet_session') {
    const issued = parseWalletSessionOperationCredentialV1(input.raw.operationCredential);
    if (issued.walletSessionId !== input.walletSessionId) {
      throw new Error('Wallet unlock Ed25519 credential does not identify its session');
    }
    return { sessionKind, operationCredential: issued };
  }
  if (sessionKind !== 'already_committed_exact_wallet_session') {
    throw new Error('Wallet unlock returned an unsupported Ed25519 session kind');
  }
  if (input.raw.operationCredential !== undefined) {
    throw new Error('Reused Ed25519 Wallet Session must not carry its own credential');
  }
  const reused = parseWalletSessionOperationCredentialV1(input.unlockCredential);
  if (reused.walletSessionId !== input.walletSessionId) {
    throw new Error('Wallet unlock Ed25519 session reuses another Wallet Session');
  }
  return { sessionKind };
}

function parsePasskeyWalletUnlockEd25519Session(
  raw: unknown,
  unlockCredential: unknown,
): PasskeyWalletUnlockEd25519Session | null {
  if (raw === null) return null;
  if (!isObject(raw)) throw new Error('Wallet unlock returned invalid Ed25519 session data');
  const thresholdSessionId = parseThresholdEd25519SessionId(raw.thresholdSessionId);
  const authorizationId = parseWalletSessionAuthorizationId(raw.authorizationId);
  const walletSessionId = parseWalletSessionId(raw.walletSessionId);
  const quotaId = parseMpcWalletSigningQuotaId(raw.quotaId);
  const expiresAtMs = Number(raw.expiresAtMs);
  const remainingUses = Number(raw.remainingUses);
  const runtimePolicyScope = normalizeRuntimePolicyScope(raw.runtimePolicyScope);
  const routerAbNormalSigning = requireRouterAbEd25519NormalSigningState(raw.routerAbNormalSigning);
  const participantIds = raw.participantIds;
  if (
    !thresholdSessionId.ok ||
    !authorizationId.ok ||
    !walletSessionId.ok ||
    !quotaId.ok ||
    !Number.isSafeInteger(expiresAtMs) ||
    expiresAtMs <= Date.now() ||
    !Number.isSafeInteger(remainingUses) ||
    remainingUses < 1 ||
    !Array.isArray(participantIds) ||
    participantIds.length !== 2 ||
    !participantIds.every(
      (participantId) => Number.isSafeInteger(participantId) && participantId > 0,
    ) ||
    participantIds[0] === participantIds[1]
  ) {
    throw new Error('Wallet unlock returned invalid Ed25519 session lifecycle');
  }
  const credential = parseEd25519SessionCredential({
    raw,
    walletSessionId: walletSessionId.value,
    unlockCredential,
  });
  const base: PasskeyWalletUnlockEd25519SessionBase = {
    walletId: requireTrimmedString(raw.walletId, 'ed25519Session.walletId'),
    nearAccountId: requireTrimmedString(raw.nearAccountId, 'ed25519Session.nearAccountId'),
    nearEd25519SigningKeyId: requireTrimmedString(
      raw.nearEd25519SigningKeyId,
      'ed25519Session.nearEd25519SigningKeyId',
    ),
    relayerKeyId: requireTrimmedString(raw.relayerKeyId, 'ed25519Session.relayerKeyId'),
    participantIds: [Number(participantIds[0]), Number(participantIds[1])],
    thresholdSessionId: thresholdSessionId.value,
    authorizationId: authorizationId.value,
    walletSessionId: walletSessionId.value,
    quotaId: quotaId.value,
    expiresAtMs,
    remainingUses,
    runtimePolicyScope,
    routerAbNormalSigning,
  };
  return { ...base, ...credential };
}

function assertPasskeyCredentialFreeActivationMatchesAuthorization(input: {
  readonly ed25519Session: PasskeyWalletUnlockEd25519Session;
  readonly ecdsaSession: RouterAbEcdsaCredentialFreeSessionActivationResponseV1;
  readonly authorization: ExactWalletSessionAuthorization;
}): void {
  const record = input.authorization.record;
  const ecdsaMaterialActivation = routerAbMpcMaterialActivationRefFromWire(
    input.ecdsaSession.public_capability.material_activation,
  );
  let matchingEcdsaSubjectCount = 0;
  for (const subject of record.capabilitySubjects) {
    if (
      subject.kind === 'sign' &&
      subject.keyFamily === 'ecdsa_secp256k1' &&
      mpcMaterialActivationRefsEqual(subject.materialActivation, ecdsaMaterialActivation)
    ) {
      matchingEcdsaSubjectCount += 1;
    }
  }
  if (
    record.walletId !== input.ed25519Session.walletId ||
    record.walletId !== input.ecdsaSession.public_capability.client_id ||
    record.authorizationId !== input.ed25519Session.authorizationId ||
    record.authorizationId !== input.ecdsaSession.session.authorization_id ||
    record.quotaId !== input.ed25519Session.quotaId ||
    record.quotaId !== input.ecdsaSession.session.quota_id ||
    record.expiresAtMs !== input.ed25519Session.expiresAtMs ||
    record.expiresAtMs !== input.ecdsaSession.session.expires_at_ms ||
    input.ed25519Session.walletSessionId !== input.ecdsaSession.session.wallet_session_id ||
    input.authorization.operationCredential.walletSessionId !==
      input.ed25519Session.walletSessionId ||
    input.ed25519Session.remainingUses !== input.ecdsaSession.session.remaining_uses ||
    matchingEcdsaSubjectCount !== 1
  ) {
    throw new Error('Passkey ECDSA activation authority does not match its Wallet Session');
  }
}

function assertPasskeyEd25519SessionMatchesAuthorization(input: {
  readonly ed25519Session: PasskeyWalletUnlockEd25519Session;
  readonly authorization: ExactWalletSessionAuthorization;
}): void {
  const record = input.authorization.record;
  if (
    record.walletId !== input.ed25519Session.walletId ||
    record.authorizationId !== input.ed25519Session.authorizationId ||
    record.quotaId !== input.ed25519Session.quotaId ||
    record.expiresAtMs !== input.ed25519Session.expiresAtMs ||
    input.authorization.operationCredential.walletSessionId !== input.ed25519Session.walletSessionId
  ) {
    throw new Error('Passkey Ed25519 Wallet Session authorization is inconsistent');
  }
}

async function resolvePasskeyEd25519SessionAuthorization(
  input: {
    readonly relayServerUrl: string;
    readonly data: Record<string, unknown>;
    readonly ed25519Session: PasskeyWalletUnlockEd25519Session;
  },
  statusReads: WalletSessionStatusReadScope,
): Promise<ExactWalletSessionAuthorization> {
  const hasWalletSession = input.data.walletSession !== undefined;
  const hasOperationCredential = input.data.operationCredential !== undefined;
  if (hasWalletSession !== hasOperationCredential) {
    throw new Error('Passkey wallet unlock returned a partial Wallet Session authorization');
  }

  if (hasWalletSession) {
    if (input.ed25519Session.sessionKind !== 'already_committed_exact_wallet_session') {
      throw new Error('Passkey wallet unlock returned competing Wallet Session credentials');
    }
    const authorization: ExactWalletSessionAuthorization = {
      record: parseActiveWalletSessionV1(input.data.walletSession),
      operationCredential: parseWalletSessionOperationCredentialV1(input.data.operationCredential),
    };
    assertPasskeyEd25519SessionMatchesAuthorization({
      ed25519Session: input.ed25519Session,
      authorization,
    });
    return authorization;
  }

  if (input.ed25519Session.sessionKind !== 'issued_exact_wallet_session') {
    throw new Error('Passkey wallet unlock omitted the exact Wallet Session credential');
  }
  const status = await statusReads.read(
    {
      relayerUrl: input.relayServerUrl,
      operationCredential: input.ed25519Session.operationCredential,
    },
    {
      walletSessionId: input.ed25519Session.walletSessionId,
      quotaId: input.ed25519Session.quotaId,
    },
  );
  if (
    status.status !== 'active' ||
    status.walletSessionId !== input.ed25519Session.walletSessionId ||
    status.quotaId !== input.ed25519Session.quotaId ||
    status.expiresAtMs !== input.ed25519Session.expiresAtMs ||
    status.remainingUses !== input.ed25519Session.remainingUses
  ) {
    throw new Error('Passkey wallet unlock returned an inconsistent issued Wallet Session');
  }
  const authorization: ExactWalletSessionAuthorization = {
    record: status.authorization,
    operationCredential: input.ed25519Session.operationCredential,
  };
  assertPasskeyEd25519SessionMatchesAuthorization({
    ed25519Session: input.ed25519Session,
    authorization,
  });
  return authorization;
}

async function resolvePasskeyCredentialFreeSessionAuthorization(
  input: {
    readonly relayServerUrl: string;
    readonly data: Record<string, unknown>;
    readonly ed25519Session: PasskeyWalletUnlockEd25519Session;
    readonly ecdsaSession: RouterAbEcdsaCredentialFreeSessionActivationResponseV1;
  },
  statusReads: WalletSessionStatusReadScope,
): Promise<ExactWalletSessionAuthorization> {
  const authorization = await resolvePasskeyEd25519SessionAuthorization(input, statusReads);
  assertPasskeyCredentialFreeActivationMatchesAuthorization({
    ed25519Session: input.ed25519Session,
    ecdsaSession: input.ecdsaSession,
    authorization,
  });
  return authorization;
}

function parseWalletUnlockAlreadyCommittedFailure(
  data: Record<string, unknown>,
): WalletUnlockAlreadyCommittedFailure | null {
  /* Unlock verification has one outer flat response and one nested Yao
     provisioning response; both are current exact-method contracts. */
  const response =
    parseWalletUnlockAlreadyCommittedResponseV1(data) ??
    parseWalletSessionAlreadyCommittedResponseV1(data);
  if (!response) return null;
  return {
    success: false,
    kind: 'already_committed',
    code: response.code,
    message: response.message,
    next: response.next,
    committed: response.committed,
  };
}

export function verifyPasskeyWalletUnlock<Input extends PasskeyWalletUnlockInput>(
  relayServerUrl: string,
  input: Input,
  statusReads: WalletSessionStatusReadScope,
): Promise<WalletUnlockResultFor<Input>>;
export async function verifyPasskeyWalletUnlock(
  relayServerUrl: string,
  input: PasskeyWalletUnlockInput,
  statusReads: WalletSessionStatusReadScope,
): Promise<WalletUnlockResult> {
  try {
    if (input.type !== 'passkey_assertion') {
      throw new Error('Passkey wallet unlock requires a passkey assertion');
    }
    const challengeId = requireTrimmedString(input.challengeId, 'challengeId');
    const webauthnAuthentication = input.webauthn_authentication;
    const expectedOrigin = String(input.expected_origin || '').trim();
    const body: Record<string, unknown> = {
      unlockBackend: 'passkey',
      challengeId,
      ...('walletId' in input && input.walletId ? { walletId: input.walletId } : {}),
      webauthn_authentication: redactCredentialExtensionOutputs(webauthnAuthentication),
      ed25519SessionRequest: input.ed25519SessionRequest,
      ...(input.walletSessionBudget ? { walletSessionBudget: input.walletSessionBudget } : {}),
      ...(expectedOrigin ? { expected_origin: expectedOrigin } : {}),
      ...(input.ecdsaSessionPolicy
        ? {
            ecdsaSessionPolicy: parseRouterAbEcdsaPostRegistrationSessionActivationPolicyV1(
              input.ecdsaSessionPolicy,
            ),
          }
        : {}),
    };
    const url = joinNormalizedUrl(relayServerUrl, '/wallet/unlock/verify');
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'omit',
      body: JSON.stringify(body),
    });

    const dataJson: unknown = await response.json().catch(() => ({}));
    const data: Record<string, unknown> = isObject(dataJson) ? dataJson : {};
    if (!response.ok) {
      const alreadyCommitted = parseWalletUnlockAlreadyCommittedFailure(data);
      if (alreadyCommitted) return alreadyCommitted;
      return {
        success: false,
        error: typeof data.message === 'string' ? data.message : `HTTP ${response.status}`,
      };
    }
    if (data.ok !== true) {
      const alreadyCommitted = parseWalletUnlockAlreadyCommittedFailure(data);
      if (alreadyCommitted) return alreadyCommitted;
      return {
        success: false,
        error:
          typeof data.message === 'string' ? data.message : 'Wallet unlock verification failed',
      };
    }
    const requestedEcdsaActivation =
      input.type === 'passkey_assertion' && input.ecdsaSessionPolicy !== undefined;
    const ed25519Session = parsePasskeyWalletUnlockEd25519Session(
      data.ed25519Session,
      data.operationCredential,
    );
    if (input.ed25519SessionRequest.kind === 'requested' && !ed25519Session) {
      throw new Error('Wallet unlock omitted the requested Ed25519 Wallet Session');
    }
    if (input.ed25519SessionRequest.kind === 'not_requested' && ed25519Session) {
      throw new Error('Wallet unlock returned an unrequested Ed25519 Wallet Session');
    }
    const walletCustody = parsePasskeyWalletCustodyUnlockV1(data.walletCustody);
    let ecdsaSession: PasskeyWalletUnlockEcdsaSessionActivation | undefined;
    let walletSessionAuthorization: ExactWalletSessionAuthorization | undefined;
    let ecdsaActivationReceipt: RouterAbEcdsaRegistrationActivationReceiptV1 | undefined;
    let ecdsaCustody: PasskeySessionEcdsaCustodyContinuityV1 | undefined;
    if (requestedEcdsaActivation) {
      if (data.ecdsaSession === undefined) {
        throw new Error('Wallet unlock omitted the requested ECDSA Wallet Session activation');
      }
      ecdsaSession =
        isObject(data.ecdsaSession) &&
        data.ecdsaSession.kind === 'router_ab_ecdsa_credential_free_session_activated_v1'
          ? parseRouterAbEcdsaCredentialFreeSessionActivationResponseV1(data.ecdsaSession)
          : parseRouterAbEcdsaPostRegistrationSessionActivationResponseV1(data.ecdsaSession);
      if (data.ecdsaActivationReceipt === undefined || data.ecdsaCustody === undefined) {
        throw new Error('Wallet unlock omitted ECDSA custody continuity');
      }
      ecdsaActivationReceipt = parseRouterAbEcdsaRegistrationActivationReceiptV1(
        data.ecdsaActivationReceipt,
      );
      ecdsaCustody = parsePasskeySessionEcdsaCustodyContinuity(data.ecdsaCustody);
      if (!walletCustody) {
        throw new Error('Wallet unlock omitted wallet custody for ECDSA activation');
      }
      if (ecdsaSession.kind === 'router_ab_ecdsa_credential_free_session_activated_v1') {
        if (!ed25519Session) {
          throw new Error('Credential-free ECDSA activation requires an Ed25519 Wallet Session');
        }
        walletSessionAuthorization = await resolvePasskeyCredentialFreeSessionAuthorization(
          {
            relayServerUrl,
            data,
            ed25519Session,
            ecdsaSession,
          },
          statusReads,
        );
      }
    } else if (data.ecdsaSession !== undefined) {
      throw new Error('Wallet unlock returned an unrequested ECDSA Wallet Session activation');
    } else if (ed25519Session) {
      walletSessionAuthorization = await resolvePasskeyEd25519SessionAuthorization(
        {
          relayServerUrl,
          data,
          ed25519Session,
        },
        statusReads,
      );
    }
    if (ecdsaSession && ecdsaActivationReceipt && ecdsaCustody && walletCustody) {
      if (ecdsaSession.kind === 'router_ab_ecdsa_credential_free_session_activated_v1') {
        if (!walletSessionAuthorization) {
          throw new Error(
            'Credential-free ECDSA activation omitted exact Wallet Session authority',
          );
        }
        return {
          success: true,
          ecdsaSession,
          ecdsaActivationReceipt,
          ecdsaCustody,
          ed25519Session,
          walletCustody,
          walletSessionAuthorization,
        };
      }
      return {
        success: true,
        ecdsaSession,
        ecdsaActivationReceipt,
        ecdsaCustody,
        ed25519Session,
        walletCustody,
      };
    }
    if (walletCustody && ed25519Session && walletSessionAuthorization) {
      return {
        success: true,
        ed25519Session,
        walletCustody,
        walletSessionAuthorization,
      };
    }
    if (walletCustody && !ed25519Session) {
      return {
        success: true,
        ed25519Session: null,
        walletCustody,
      };
    }
    throw new Error('Passkey wallet unlock returned incomplete exact session state');
  } catch (error: unknown) {
    return { success: false, error: errorMessage(error) || 'Failed to verify wallet unlock' };
  }
}

export type LinkedDevicePasskeyWalletSessionUnlockInput = {
  readonly challengeId: string;
  readonly webauthn_authentication: WebAuthnAuthenticationCredential;
  /** A linked device sends no budget: the server gives it the budget of a linked device. */
  readonly ed25519SessionRequest: PasskeyEd25519SessionRequest;
  readonly expected_origin?: string;
};

type LinkedDevicePasskeyWalletSessionUnlockResult =
  | {
      readonly success: false;
      readonly kind?: never;
      readonly code?: never;
      readonly message?: never;
      readonly next?: never;
      readonly committed?: never;
      readonly error: string;
    }
  | {
      readonly success: false;
      readonly kind: 'already_committed';
      readonly code: 'already_committed';
      readonly message: string;
      readonly next: 'unlock_exact_method';
      readonly committed: WalletSessionCommittedIdentityV1;
      readonly error?: never;
    }
  | {
      readonly success: true;
      readonly walletSession: ActiveWalletSessionV1;
      readonly operationCredential: WalletSessionOperationCredentialV1;
      readonly ed25519Session: PasskeyWalletUnlockEd25519Session | null;
    };

/** A passkey unlock is a proof of Seams Auth for this audience. */
const WALLET_AUDIENCE = 'wallet';

type PasskeyUnlockChallenge = {
  readonly challengeId: string;
  /** The WebAuthn challenge: auth's challenge for the audience `wallet` and the server's nonce. */
  readonly challengeB64u: string;
  /** The credential IDs that the server lists for the wallet, as it sent them. */
  readonly credentialIds: unknown;
};

/**
 * Asks the Wallet Gateway for the challenge of a passkey unlock. The Gateway sends a nonce, and
 * the passkey signs the challenge that auth derives from the audience `wallet` and the nonce.
 * A Gateway that names another WebAuthn challenge is refused.
 */
export async function requestPasskeyUnlockChallenge(args: {
  readonly relayUrl: string;
  readonly walletId: string;
  readonly rpId: string;
}): Promise<PasskeyUnlockChallenge> {
  const response = await globalThis.fetch(
    joinNormalizedUrl(args.relayUrl, '/wallet/unlock/challenge'),
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ unlockBackend: 'passkey', userId: args.walletId, rpId: args.rpId }),
    },
  );
  const raw: unknown = await response.json().catch(() => ({}));
  const body = isObject(raw) ? raw : {};
  if (!response.ok || body.ok !== true) {
    throw new Error(
      typeof body.message === 'string' && body.message
        ? body.message
        : `wallet/unlock/challenge failed (HTTP ${response.status})`,
    );
  }
  const challengeId = typeof body.challengeId === 'string' ? body.challengeId.trim() : '';
  const nonce = typeof body.challenge === 'string' ? body.challenge : '';
  const challengeB64u = nonce ? await webauthnChallengeB64u(WALLET_AUDIENCE, nonce) : '';
  if (!challengeId || !challengeB64u || body.challengeB64u !== challengeB64u) {
    throw new Error('wallet/unlock/challenge returned an invalid challenge');
  }
  return { challengeId, challengeB64u, credentialIds: body.credentialIds };
}

/**
 * Verifies a linked-device passkey and returns the exact ordinary Wallet
 * Session issued for its persisted V2 authority. Custody/session bootstrap
 * belongs to the caller's local material opener.
 */
export async function verifyLinkedDevicePasskeyWalletSession(
  relayServerUrl: string,
  input: LinkedDevicePasskeyWalletSessionUnlockInput,
): Promise<LinkedDevicePasskeyWalletSessionUnlockResult> {
  try {
    const challengeId = requireTrimmedString(input.challengeId, 'challengeId');
    const expectedOrigin = String(input.expected_origin || '').trim();
    const body: Record<string, unknown> = {
      unlockBackend: 'passkey',
      challengeId,
      webauthn_authentication: redactCredentialExtensionOutputs(input.webauthn_authentication),
      ed25519SessionRequest: input.ed25519SessionRequest,
      ...(expectedOrigin ? { expected_origin: expectedOrigin } : {}),
    };
    const response = await fetch(joinNormalizedUrl(relayServerUrl, '/wallet/unlock/verify'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'omit',
      body: JSON.stringify(body),
    });
    const dataJson: unknown = await response.json().catch(() => ({}));
    const data: Record<string, unknown> = isObject(dataJson) ? dataJson : {};
    if (!response.ok || data.ok !== true) {
      const alreadyCommitted = parseWalletUnlockAlreadyCommittedFailure(data);
      if (alreadyCommitted) return alreadyCommitted;
      return {
        success: false,
        error:
          typeof data.message === 'string'
            ? data.message
            : `Wallet Session unlock failed (HTTP ${response.status})`,
      };
    }
    if (data.walletCustody !== undefined && data.walletCustody !== null) {
      throw new Error('Linked passkey unlock returned custody data');
    }
    if (data.ecdsaSession !== undefined && data.ecdsaSession !== null) {
      throw new Error('Linked passkey unlock returned an ECDSA activation');
    }
    const ed25519Session = parsePasskeyWalletUnlockEd25519Session(
      data.ed25519Session,
      data.operationCredential,
    );
    if (input.ed25519SessionRequest.kind === 'requested' && !ed25519Session) {
      throw new Error('Linked passkey unlock omitted the requested Ed25519 Wallet Session');
    }
    if (input.ed25519SessionRequest.kind === 'not_requested' && ed25519Session) {
      throw new Error('Linked passkey unlock returned an unrequested Ed25519 Wallet Session');
    }
    return {
      success: true,
      walletSession: parseActiveWalletSessionV1(data.walletSession),
      operationCredential: parseWalletSessionOperationCredentialV1(data.operationCredential),
      ed25519Session,
    };
  } catch (error: unknown) {
    return {
      success: false,
      error: errorMessage(error) || 'Failed to verify linked passkey Wallet Session',
    };
  }
}
