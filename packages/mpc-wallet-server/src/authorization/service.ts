import type {
  WalletSessionLocatorPublication,
  WalletSessionRoutingPublisher,
} from './sessionRouting';
import type {
  D1EcdsaAdmissionPolicyRead,
  D1Ed25519AdmissionPolicyRead,
} from '../router/cloudflare/d1/signingAdmission/d1RouterAbNormalSigningAdmissionStore';
import type { EcdsaMaterialRead } from '../core/d1EcdsaSignerRead';
import type { EcdsaMaterialReadSnapshot } from '../core/ecdsaMaterialReadSnapshot';
import type { Ed25519SignerRead } from '../core/d1Ed25519SignerRead';
import type { D1PreparedStatementLike } from '../storage/tenantRoute';
import type { WalletAuthMethodId, WalletId } from '@protocol/domainIds';
import type { ActiveWalletAuthorityV1 } from '@protocol/authorization/walletAuthority';
import type {
  ActiveWalletSessionQuota,
  AuthorizedOperation,
  AuthorizedOperationInput,
  AuthorizedOperationReplayResponse,
  CompletedCapabilityOperationResult,
  HostedWalletSeamsSessionExchangeCode,
  HostedWalletSeamsSessionExchangeDeliveryV2,
  HostedWalletSeamsSessionExchangeNonce,
  IssuedHostedWalletSeamsSessionExchangeV2,
  PersistedHostedWalletSeamsSessionExchangeV2Result,
  RedeemHostedWalletSeamsSessionExchangeV2Input,
  RedeemHostedWalletSeamsSessionExchangeV2Result,
  ExactWalletSessionStatusV2,
  ExactWalletSessionStatusSnapshotV2,
  WalletSessionAdmissionSnapshotV2,
  WalletSessionExactOperationContext,
  ResolvedHostedWalletSessionOperationCredentialV2,
  SessionOrigin,
  VerifiedAuthorizationEvidenceSet,
  IssuedWalletSessionAuthorizationV2,
  LiveWalletSessionAuthorizationProjectionV2,
  ExactWalletSessionQuotaProjectionV1,
  DirectV2CommitResult,
  DirectV2IssueResult,
  PersistedActiveWalletSessionAuthorizationV2,
  WalletSessionAuthorizationV2MintLookup,
  WalletSessionAuthorizationV2MintRead,
  WalletSessionAuthorizationV2,
  VerifiedOwnerProof,
} from './domain';
import {
  buildActiveWalletSessionQuota,
  buildWalletSessionAuthorizationV2,
  buildWalletSessionCapabilitySubjectsV1,
  buildPersistedActiveWalletSessionAuthorizationV2,
  parseHostedWalletSeamsSessionExchangeCode,
  parseHostedWalletSeamsSessionExchangeNonce,
  parseHostedWalletSessionCredentialId,
  parseHostedWalletSessionOperationCredentialV1,
  parsePrimaryWalletSessionOperationCredentialToken,
  parseMpcWalletSigningQuotaId,
  parseWalletSessionId,
  walletSessionCapabilitySubjectsV1Equal,
} from './domain';
import {
  parseHostedWalletSessionExchangeCodeId,
  parseWalletSessionAuthorizationId,
  type AuthorizedOperationId,
  type AuthorizationEvidenceSetId,
  type PrincipalId,
  type WalletSessionMintId,
  type TenantId,
  type WalletSessionAuthorizationId,
  type WalletSessionId,
} from '@protocol/authorization/capabilityKinds';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import { sha256BytesUtf8 } from '@shared/utils/digests';
import { base64UrlEncode } from '@shared/utils/encoders';
import { secureRandomBase64Url } from '@shared/utils/secureRandomId';
import {
  buildVerifiedWalletOperationFactorEvidenceSet,
  buildVerifiedOwnerProof,
  type VerifiedWalletOperationFactorEvidenceSetInput,
  type VerifiedOwnerProofInput,
} from './factorEvidence';
import type {
  CapabilityPolicyPort,
  AuthorizationEvidenceRequirementEvaluation,
  ParseAuthorizationEvidenceRequirementResult,
} from './capabilityPolicy';
import type { AuthorizationEvidenceRequirement } from '@protocol/authorization/capabilityKinds';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import type { RouterAbMpcMaterialActivationRefWire } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import type { RuntimePolicyScope } from '@protocol/threshold/signingRootScope';
import {
  grantWalletSessionBudget,
  UNREADABLE_TENANT_WALLET_SESSION_LIMITS,
  type WalletSessionBudget,
  type WalletSessionBudgetProfile,
  type WalletSessionLimits,
} from '@protocol/threshold/walletSessionBudget';
import { parseWalletSessionOperationCredentialV1 } from '@protocol/device-linking/activeWalletSession';
import type { CapabilityOperationFingerprintDigest } from '@protocol/authorization/operationFingerprint';

export type EcdsaWalletSessionAdmissionRead = {
  readonly snapshot: WalletSessionAdmissionSnapshotV2;
  readonly materialRead: EcdsaMaterialRead;
  readonly policyRead: D1EcdsaAdmissionPolicyRead;
};

export type Ed25519WalletSessionAdmissionRead = {
  readonly snapshot: WalletSessionAdmissionSnapshotV2;
  readonly signerRead: Ed25519SignerRead;
  readonly policyRead: D1Ed25519AdmissionPolicyRead;
};

export interface AuthorizationSessionPort {
  putIssuedHostedWalletSeamsSessionExchange(
    exchange: IssuedHostedWalletSeamsSessionExchangeV2,
  ): Promise<void>;
  redeemHostedWalletSeamsSessionExchange(
    input: RedeemHostedWalletSeamsSessionExchangeV2Input,
    publishCredentialLocator?: () => Promise<void>,
  ): Promise<PersistedHostedWalletSeamsSessionExchangeV2Result>;
  readHostedWalletSessionOperationCredentialV2(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly requestOrigin: SessionOrigin;
    readonly nowMs: number;
  }): Promise<ResolvedHostedWalletSessionOperationCredentialV2 | null>;
}

export interface AuthorizationEvidencePort {
  readWalletOperationEvidence(
    input: WalletOperationEvidenceLookup,
  ): Promise<StoredWalletOperationEvidence | null>;
  putVerifiedEvidenceSet(
    evidenceSet: VerifiedAuthorizationEvidenceSet,
  ): Promise<PutVerifiedEvidenceSetResult>;
  consumeVerifiedOwnerProof(
    proof: VerifiedOwnerProof,
    consumedAtMs: number,
    consumptionScopeId: string,
  ): Promise<boolean>;
}

/** `conflict`: the evidence set id already holds other evidence. */
export type PutVerifiedEvidenceSetResult = 'recorded' | 'replayed' | 'conflict';

export type RecordWalletOperationFactorEvidenceSetResult =
  | { readonly kind: 'recorded'; readonly evidenceSet: VerifiedAuthorizationEvidenceSet }
  | { readonly kind: 'evidence_conflict' };

export type WalletOperationEvidenceLookup = Readonly<{
  tenantId: TenantId;
  evidenceSetId: AuthorizationEvidenceSetId;
}>;

export type StoredWalletOperationEvidence = Readonly<{
  evidenceSetDigest: DigestB64u;
  verifiedAtMs: number;
  expiresAtMs: number;
}>;

export interface AuthorizationGrantPort {
  readWalletSessionIssuanceGeneration(walletId: WalletId): Promise<number>;
  retireWalletSessionAuthorizationsForAuthMethod(input: {
    readonly tenantId: TenantId;
    readonly walletId: WalletId;
    readonly walletAuthMethodId: WalletAuthMethodId;
    readonly nowMs: number;
  }): Promise<void>;
  replaceWalletSessionAuthorizationV2AuthorityProjection(input: {
    readonly session: WalletSessionAuthorizationV2;
    readonly quota: ActiveWalletSessionQuota | ExactWalletSessionQuotaProjectionV1;
  }): Promise<void>;
  readLiveWalletSessionAuthorizationProjectionV2(input: {
    readonly expected: WalletSessionAuthorizationV2;
    readonly nowMs: number;
  }): Promise<LiveWalletSessionAuthorizationProjectionV2 | null>;
  readWalletSessionAuthorizationV2ByMint(
    input: WalletSessionAuthorizationV2MintLookup,
  ): Promise<WalletSessionAuthorizationV2MintRead | null>;
  commitDirectWalletSessionAuthorizationV2(input: {
    readonly persisted: PersistedActiveWalletSessionAuthorizationV2;
  }): Promise<DirectV2CommitResult>;
  /** Inserted confirms readback of the exact session identity and primary credential digest. */
  commitDirectReplayableWalletSessionAuthorizationV2(input: {
    readonly persisted: PersistedActiveWalletSessionAuthorizationV2;
    readonly purpose: DirectWalletSessionCommitPurpose;
  }): Promise<DirectV2CommitResult>;
  readWalletSessionAuthorizationV2ByAuthorizationId(input: {
    readonly expected: WalletSessionAuthorizationV2;
    readonly nowMs: number;
  }): Promise<IssuedWalletSessionAuthorizationV2 | null>;
  readWalletSessionAuthorizationV2ByIdentity(input: {
    readonly tenantId: TenantId;
    readonly walletId: WalletId;
    readonly walletSessionId: WalletSessionId;
    readonly authorizationId: WalletSessionAuthorizationId;
    readonly nowMs: number;
  }): Promise<IssuedWalletSessionAuthorizationV2 | null>;
  readWalletSessionAuthorizationV2ByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
  }): Promise<IssuedWalletSessionAuthorizationV2 | null>;
  readWalletSessionAdmissionSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
  }): Promise<WalletSessionAdmissionSnapshotV2 | null>;
  readEcdsaWalletSessionAdmissionSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
    readonly materialActivation: RouterAbMpcMaterialActivationRefWire;
  }): Promise<EcdsaWalletSessionAdmissionRead | null>;
  readEd25519WalletSessionAdmissionSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
    readonly materialActivation: RouterAbMpcMaterialActivationRefWire;
  }): Promise<Ed25519WalletSessionAdmissionRead | null>;
  readWalletSessionExactOperationContextByCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
  }): Promise<WalletSessionExactOperationContext | null>;
  readExactWalletSessionStatusByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
  }): Promise<ExactWalletSessionStatusV2>;
  readExactWalletSessionStatusSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly tokenHash: DigestB64u;
    readonly nowMs: number;
  }): Promise<ExactWalletSessionStatusSnapshotV2>;
}

export interface AuthorizedOperationPort {
  readAuthorizedOperationById(input: {
    readonly tenantId: TenantId;
    readonly authorizedOperationId: AuthorizedOperationId;
  }): Promise<AuthorizedOperation | null>;
  readAuthorizedOperation(input: {
    readonly tenantId: TenantId;
    readonly operationFingerprintDigest: CapabilityOperationFingerprintDigest;
  }): Promise<AuthorizedOperation | null>;
  admitAuthorizedOperation(input: {
    readonly operation: AuthorizedOperationInput;
    readonly material?: AuthorizedOperationMaterialScope;
  }): Promise<AuthorizedOperationAdmissionResult>;
  /** The admission `admitAuthorizedOperation` would make, prepared, not applied. */
  prepareAuthorizedOperationAdmission(input: {
    readonly operation: AuthorizedOperationInput;
  }): Promise<PreparedAuthorizedOperationAdmission>;
  /** The rejection a prepared admission's failed batch stands for, if any. */
  classifyAuthorizedOperationAdmissionFailure(
    error: unknown,
  ): AuthorizedOperationAdmissionRejection | null;
  completeAuthorizedOperation(input: {
    readonly operation: AuthorizedOperation;
    readonly result: CompletedCapabilityOperationResult;
    readonly response: AuthorizedOperationReplayResponse;
    readonly completedAtMs: number;
  }): Promise<AuthorizedOperation>;
}

export type AuthorizedOperationAdmissionRejection = {
  readonly kind:
    | 'authorization_grant_rejected'
    | 'verified_step_up_rejected'
    | 'billing_credit_exhausted'
    | 'wallet_session_quota_exhausted'
    | 'material_mismatch';
};

export type AuthorizedOperationAdmissionResult =
  | { readonly kind: 'claimed'; readonly operation: AuthorizedOperation }
  | { readonly kind: 'replayed'; readonly operation: AuthorizedOperation }
  | { readonly kind: 'operation_in_progress'; readonly operation: AuthorizedOperation }
  | AuthorizedOperationAdmissionRejection;

/**
 * An admission prepared for a batch another store owns, after the reads
 * `admitAuthorizedOperation` makes: an operation already admitted for the
 * fingerprint answers as that call would, and nothing is written.
 */
export type PreparedAuthorizedOperationAdmission =
  | { readonly kind: 'prepared'; readonly statements: readonly D1PreparedStatementLike[] }
  | { readonly kind: 'replayed'; readonly operation: AuthorizedOperation }
  | { readonly kind: 'operation_in_progress'; readonly operation: AuthorizedOperation }
  | AuthorizedOperationAdmissionRejection;

export type EcdsaMaterialActivationScope = Readonly<{
  readonly walletId: WalletId;
  readonly keyHandle: string;
  readonly runtimePolicyScope: RuntimePolicyScope;
  readonly materialActivation: RouterAbMpcMaterialActivationRefWire;
}>;

/**
 * The ECDSA material that an operation signs with. With the read that found it
 * active, the admission insert is conditional on that read, so a material that
 * changed after the read is refused at admission. Without it (the V2 custody
 * step-up builds its material from custody records), only the scope check runs.
 */
export type AuthorizedOperationMaterialScope = EcdsaMaterialActivationScope & {
  readonly readSnapshot?: EcdsaMaterialReadSnapshot;
};

/** The tenant's maximum Wallet Session budget for this deployment's project environment. */
export interface WalletSessionLimitsPort {
  /** Throws when the tenant's setting cannot be read. */
  readWalletSessionLimits(): Promise<WalletSessionLimits>;
}

type AuthorizationServicePorts = {
  readonly sessionRouting?: WalletSessionRoutingPublisher;
  readonly policy: CapabilityPolicyPort;
  readonly sessions: AuthorizationSessionPort;
  readonly evidence: AuthorizationEvidencePort;
  readonly grants: AuthorizationGrantPort;
  readonly authorizedOperations: AuthorizedOperationPort;
  readonly walletSessionLimits: WalletSessionLimitsPort;
  readonly audit: object;
};

type IssueWalletSessionAuthorizationV2InputBase = {
  readonly tenantId: TenantId;
  readonly principalId: PrincipalId;
  readonly walletId: WalletId;
  readonly authority: import('@protocol/authorization/walletAuthority').ActiveWalletAuthorityV1;
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly mintId: WalletSessionMintId;
  /**
   * The app's budget, or null for the default. The service grants it up to the
   * tenant's maximum. A linked device's authority gets the linked-device budget.
   */
  readonly requestedBudget: WalletSessionBudget | null;
  readonly issuedAtMs: number;
};

export type IssueWalletSessionAuthorizationV2Input = IssueWalletSessionAuthorizationV2InputBase;

export type DirectWalletSessionCommitPurpose =
  | { readonly kind: 'ordinary'; readonly ceremonyId?: never }
  | { readonly kind: 'registration'; readonly ceremonyId: string };

type DirectWalletSessionReplayMode =
  | { readonly kind: 'strict' }
  | { readonly kind: 'validated_registration_authority_projection' };

export type PreparedWalletSessionAuthorizationV2 = {
  readonly session: WalletSessionAuthorizationV2;
  readonly quota: ActiveWalletSessionQuota;
};

export class AuthorizationService {
  constructor(private readonly ports: AuthorizationServicePorts) {
    // The grant falls back to the default budget when a read fails, so a
    // missing port would pass silently. Every composition names its port.
    if (typeof ports.walletSessionLimits?.readWalletSessionLimits !== 'function') {
      throw new Error('AuthorizationService requires a walletSessionLimits port');
    }
  }

  async retireWalletSessionAuthorizationsForAuthMethod(input: {
    readonly tenantId: TenantId;
    readonly walletId: WalletId;
    readonly walletAuthMethodId: WalletAuthMethodId;
    readonly nowMs: number;
  }): Promise<void> {
    await this.ports.grants.retireWalletSessionAuthorizationsForAuthMethod(input);
  }

  async mintHostedWalletSeamsSessionExchange(input: {
    readonly authorization: IssuedWalletSessionAuthorizationV2;
    readonly appOrigin: SessionOrigin;
    readonly walletOrigin: SessionOrigin;
    readonly issuedAtMs: number;
    readonly expiresAtMs: number;
  }): Promise<HostedWalletSeamsSessionExchangeDeliveryV2> {
    const expiresAtMs = Math.min(
      input.expiresAtMs,
      input.authorization.session.expiresAtMs,
      input.authorization.quota.expiresAtMs,
    );
    if (
      !Number.isSafeInteger(input.issuedAtMs) ||
      input.issuedAtMs <= 0 ||
      !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= input.issuedAtMs
    ) {
      throw new Error('hosted-wallet Seams session exchange expiry must follow issuance');
    }
    const exchangeCode = parseHostedWalletSeamsSessionExchangeCode(
      secureRandomBase64Url(32, 'hosted-wallet Seams session exchange codes'),
    );
    const nonce = parseHostedWalletSeamsSessionExchangeNonce(
      secureRandomBase64Url(32, 'hosted-wallet Seams session exchange nonces'),
    );
    const exchangeCodeId = parseRequired(
      `hwx_${secureRandomBase64Url(18, 'hosted-wallet Seams session exchange identifiers')}`,
      parseHostedWalletSessionExchangeCodeId,
    );
    const codeHash = await digestOpaqueValue(exchangeCode);
    await this.ports.sessionRouting?.publish({
      kind: 'exchange',
      digest: codeHash,
      walletId: input.authorization.session.walletId,
      expiresAtMs,
    });
    await this.ports.sessions.putIssuedHostedWalletSeamsSessionExchange({
      kind: 'issued_hosted_wallet_session_exchange_v2',
      tenantId: input.authorization.session.tenantId,
      exchangeCodeId,
      authorizationId: input.authorization.session.authorizationId,
      walletSessionId: input.authorization.session.walletSessionId,
      quotaId: input.authorization.session.quotaId,
      principalId: input.authorization.session.principalId,
      walletId: input.authorization.session.walletId,
      authorityId: input.authorization.session.authorityId,
      walletAuthMethodId: input.authorization.session.walletAuthMethodId,
      codeHash,
      nonceDigest: await digestOpaqueValue(nonce),
      appOrigin: input.appOrigin,
      walletOrigin: input.walletOrigin,
      issuedAtMs: input.issuedAtMs,
      expiresAtMs,
    });
    return {
      kind: 'hosted_wallet_session_exchange_delivery_v2',
      home: this.ports.sessionRouting?.home() ?? { kind: 'direct' },
      exchangeCode,
      nonce,
      appOrigin: input.appOrigin,
      walletOrigin: input.walletOrigin,
      expiresAtMs,
    };
  }

  async redeemHostedWalletSeamsSessionExchange(input: {
    readonly exchangeCode: HostedWalletSeamsSessionExchangeCode;
    readonly nonce: HostedWalletSeamsSessionExchangeNonce;
    readonly appOrigin: SessionOrigin;
    readonly walletOrigin: SessionOrigin;
    readonly redeemedAtMs: number;
  }): Promise<RedeemHostedWalletSeamsSessionExchangeV2Result> {
    const hostedCredentialToken = `wsh_${secureRandomBase64Url(
      32,
      'hosted-wallet exchanged child credentials',
    )}`;
    const hostedCredentialId = parseHostedWalletSessionCredentialId(
      `hcr_${secureRandomBase64Url(18, 'hosted-wallet child credential identifiers')}`,
    );
    const codeHash = await digestOpaqueValue(input.exchangeCode);
    const tokenHash = await digestOpaqueValue(hostedCredentialToken);
    const persisted = await this.ports.sessions.redeemHostedWalletSeamsSessionExchange(
      {
        codeHash,
        nonceDigest: await digestOpaqueValue(input.nonce),
        appOrigin: input.appOrigin,
        walletOrigin: input.walletOrigin,
        tokenHash,
        hostedCredentialId,
        redeemedAtMs: input.redeemedAtMs,
      },
      this.ports.sessionRouting?.publish.bind(this.ports.sessionRouting, {
        kind: 'exchanged_credential',
        digest: tokenHash,
        exchangeDigest: codeHash,
      }),
    );
    if (persisted.kind !== 'redeemed') return persisted;
    const operationCredential = parseHostedWalletSessionOperationCredentialV1({
      kind: 'opaque_hosted_wallet_session_operation_credential_v1',
      home: this.ports.sessionRouting?.home() ?? { kind: 'direct' },
      token: hostedCredentialToken,
      walletSessionId: persisted.walletSessionId,
    });
    return {
      kind: 'redeemed',
      walletSessionId: persisted.walletSessionId,
      operationCredential,
      expiresAtMs: persisted.expiresAtMs,
    };
  }

  async recordVerifiedWalletOperationFactorEvidenceSet(
    input: VerifiedWalletOperationFactorEvidenceSetInput,
  ): Promise<RecordWalletOperationFactorEvidenceSetResult> {
    const evidenceSet = await buildVerifiedWalletOperationFactorEvidenceSet(input);
    const put = await this.ports.evidence.putVerifiedEvidenceSet(evidenceSet);
    if (put === 'conflict') return { kind: 'evidence_conflict' };
    return { kind: 'recorded', evidenceSet };
  }

  async readWalletOperationEvidence(
    input: WalletOperationEvidenceLookup,
  ): Promise<StoredWalletOperationEvidence | null> {
    return this.ports.evidence.readWalletOperationEvidence(input);
  }

  async buildVerifiedOwnerProof(input: VerifiedOwnerProofInput): Promise<VerifiedOwnerProof> {
    return await buildVerifiedOwnerProof(input);
  }

  async readAuthorizedOperation(input: {
    readonly tenantId: TenantId;
    readonly operationFingerprintDigest: CapabilityOperationFingerprintDigest;
  }): Promise<AuthorizedOperation | null> {
    return await this.ports.authorizedOperations.readAuthorizedOperation(input);
  }

  async readAuthorizedOperationById(input: {
    readonly tenantId: TenantId;
    readonly authorizedOperationId: AuthorizedOperationId;
  }): Promise<AuthorizedOperation | null> {
    return await this.ports.authorizedOperations.readAuthorizedOperationById(input);
  }

  async admitAuthorizedOperation(input: {
    readonly operation: AuthorizedOperationInput;
    readonly material?: AuthorizedOperationMaterialScope;
  }): Promise<AuthorizedOperationAdmissionResult> {
    return await this.ports.authorizedOperations.admitAuthorizedOperation(input);
  }

  async prepareAuthorizedOperationAdmission(input: {
    readonly operation: AuthorizedOperationInput;
  }): Promise<PreparedAuthorizedOperationAdmission> {
    return await this.ports.authorizedOperations.prepareAuthorizedOperationAdmission(input);
  }

  classifyAuthorizedOperationAdmissionFailure(
    error: unknown,
  ): AuthorizedOperationAdmissionRejection | null {
    return this.ports.authorizedOperations.classifyAuthorizedOperationAdmissionFailure(error);
  }

  async completeAuthorizedOperation(input: {
    readonly operation: AuthorizedOperation;
    readonly result: CompletedCapabilityOperationResult;
    readonly response: AuthorizedOperationReplayResponse;
    readonly completedAtMs: number;
  }): Promise<AuthorizedOperation> {
    return await this.ports.authorizedOperations.completeAuthorizedOperation(input);
  }

  /**
   * Issues one exact Wallet Session and its primary credential in the same
   * persistence transition. The replay branch is credential-free because a
   * committed digest cannot reproduce plaintext.
   */
  async issueDirectWalletSessionAuthorizationV2(
    input: IssueWalletSessionAuthorizationV2Input,
  ): Promise<DirectV2IssueResult> {
    const committed = await this.commitDirectWalletSessionAuthorizationV2(
      input,
      { kind: 'strict' },
      { kind: 'ordinary' },
    );
    await this.ports.sessionRouting?.publish(committed.publication);
    return committed.result;
  }

  /** Commits locally. Registration publishes the locator with home completion. */
  async commitDirectWalletSessionAuthorizationV2(
    input: IssueWalletSessionAuthorizationV2Input,
    replayMode: DirectWalletSessionReplayMode,
    purpose: DirectWalletSessionCommitPurpose,
    commitSession: AuthorizationGrantPort['commitDirectReplayableWalletSessionAuthorizationV2'] =
      this.ports.grants.commitDirectReplayableWalletSessionAuthorizationV2.bind(this.ports.grants),
  ): Promise<{
    readonly result: DirectV2IssueResult;
    readonly publication: WalletSessionLocatorPublication & { readonly kind: 'credential' };
    readonly registration: DirectV2CommitResult['registration'];
  }> {
    if (input.authority.walletId !== input.walletId) {
      throw new Error('Wallet Session authorization authority does not identify the wallet');
    }
    const prepared = await this.prepareWalletSessionAuthorizationV2(input);
    const { persisted, token } = await this.prepareDirectWalletSessionIssuance(prepared);
    const commit = await commitSession({
      persisted,
      purpose,
    });
    if (commit.kind === 'already_committed') {
      return {
        result: directV2AlreadyCommitted(prepared.session, commit.committed.session, replayMode),
        publication: committedSessionPublication(commit.committed),
        registration: commit.registration,
      };
    }
    return {
      result: {
        kind: 'issued',
        session: prepared.session,
        quota: prepared.quota,
        operationCredential: parseWalletSessionOperationCredentialV1({
          kind: 'opaque_wallet_session_operation_credential_v1',
          ownershipGeneration: commit.ownershipGeneration,
          home: this.ports.sessionRouting?.home() ?? { kind: 'direct' },
          token,
          walletSessionId: prepared.session.walletSessionId,
        }),
      },
      publication: committedSessionPublication(persisted),
      registration: commit.registration,
    };
  }

  async prepareDirectWalletSessionCredential(prepared: PreparedWalletSessionAuthorizationV2) {
    const ownershipGeneration = await this.ports.grants.readWalletSessionIssuanceGeneration(
      prepared.session.walletId,
    );
    const { persisted, token } = await this.prepareDirectWalletSessionIssuance(prepared);
    const operationCredential = parseWalletSessionOperationCredentialV1({
      kind: 'opaque_wallet_session_operation_credential_v1',
      ownershipGeneration,
      home: this.ports.sessionRouting?.home() ?? { kind: 'direct' },
      token,
      walletSessionId: prepared.session.walletSessionId,
    });
    await this.ports.sessionRouting?.publish(committedSessionPublication(persisted));
    return { persisted, operationCredential };
  }

  private async prepareDirectWalletSessionIssuance(
    prepared: PreparedWalletSessionAuthorizationV2,
  ) {
    const token = `wst_${secureRandomBase64Url(32, 'direct V2 Wallet Session operation credentials')}`;
    const persisted = buildPersistedActiveWalletSessionAuthorizationV2({
      session: prepared.session,
      quota: prepared.quota,
      primaryOperationCredentialDigestB64u: await digestOpaqueValue(token),
    });
    return { persisted, token };
  }

  async refreshWalletSessionAuthorizationV2AuthorityProjection(input: {
    readonly existing: IssuedWalletSessionAuthorizationV2;
    readonly authority: ActiveWalletAuthorityV1;
    readonly walletAuthMethodId: WalletAuthMethodId;
  }): Promise<IssuedWalletSessionAuthorizationV2>;
  async refreshWalletSessionAuthorizationV2AuthorityProjection(input: {
    readonly existing: LiveWalletSessionAuthorizationProjectionV2;
    readonly authority: ActiveWalletAuthorityV1;
    readonly walletAuthMethodId: WalletAuthMethodId;
  }): Promise<LiveWalletSessionAuthorizationProjectionV2>;
  async refreshWalletSessionAuthorizationV2AuthorityProjection(input: {
    readonly existing:
      | IssuedWalletSessionAuthorizationV2
      | LiveWalletSessionAuthorizationProjectionV2;
    readonly authority: ActiveWalletAuthorityV1;
    readonly walletAuthMethodId: WalletAuthMethodId;
  }): Promise<IssuedWalletSessionAuthorizationV2 | LiveWalletSessionAuthorizationProjectionV2> {
    const current = input.existing.session;
    if (
      current.walletId !== input.authority.walletId ||
      current.authorityId !== input.authority.authorityId ||
      current.walletAuthMethodId !== input.walletAuthMethodId
    ) {
      throw new Error('Direct V2 Wallet Session authority projection identity does not match');
    }
    const session = buildWalletSessionAuthorizationV2({
      tenantId: current.tenantId,
      principalId: current.principalId,
      walletId: current.walletId,
      authorityId: current.authorityId,
      walletAuthMethodId: current.walletAuthMethodId,
      authorityDigestB64u: input.authority.authorityDigestB64u,
      authorityRevocationEpoch: input.authority.revocationEpoch,
      mintId: current.mintId,
      authorizationId: current.authorizationId,
      walletSessionId: current.walletSessionId,
      quotaId: current.quotaId,
      capabilitySubjects: buildWalletSessionCapabilitySubjectsV1(input.authority),
      createdAtMs: current.createdAtMs,
      expiresAtMs: current.expiresAtMs,
    });
    await this.ports.grants.replaceWalletSessionAuthorizationV2AuthorityProjection({
      session,
      quota: input.existing.quota,
    });
    const refreshed =
      input.existing.quota.kind === 'active_wallet_session_quota'
        ? await this.ports.grants.readWalletSessionAuthorizationV2ByAuthorizationId({
            expected: session,
            nowMs: Date.now(),
          })
        : await this.ports.grants.readLiveWalletSessionAuthorizationProjectionV2({
            expected: session,
            nowMs: Date.now(),
          });
    if (!refreshed) {
      throw new Error('Direct V2 Wallet Session authority projection was not refreshed');
    }
    return refreshed;
  }

  /** The Wallet Session of an issue input, with the budget that the tenant's maximum allows. */
  async prepareWalletSessionAuthorizationV2(
    input: IssueWalletSessionAuthorizationV2Input,
  ): Promise<PreparedWalletSessionAuthorizationV2> {
    const budget = await this.grantWalletSessionBudget({
      profile: walletSessionBudgetProfile(input.authority),
      requested: input.requestedBudget,
    });
    const session = await this.walletSessionAuthorizationV2ForIssue(
      input,
      input.issuedAtMs + budget.ttlMs,
    );
    const quota = buildActiveWalletSessionQuota({
      tenantId: session.tenantId,
      principalId: session.principalId,
      walletSessionId: session.walletSessionId,
      quotaId: session.quotaId,
      remainingUses: budget.remainingUses,
      expiresAtMs: session.expiresAtMs,
    });
    return { session, quota };
  }

  /**
   * The Wallet Session that an issue input names, with a known expiry. It reads
   * nothing: a replay compares a commit with its input this way, because the
   * tenant's maximum, and so the grant, can change between two calls.
   */
  async walletSessionAuthorizationV2ForIssue(
    input: IssueWalletSessionAuthorizationV2Input,
    expiresAtMs: number,
  ): Promise<WalletSessionAuthorizationV2> {
    if (input.authority.walletId !== input.walletId) {
      throw new Error('Wallet Session authorization authority does not identify the wallet');
    }
    const [authorizationId, walletSessionId, quotaId] = await Promise.all([
      deriveWalletSessionAuthorizationV2Id(input, 'authorization'),
      deriveWalletSessionAuthorizationV2Id(input, 'wallet_session'),
      deriveWalletSessionAuthorizationV2Id(input, 'quota'),
    ]);
    return buildWalletSessionAuthorizationV2({
      tenantId: input.tenantId,
      principalId: input.principalId,
      walletId: input.walletId,
      authorityId: input.authority.authorityId,
      walletAuthMethodId: input.walletAuthMethodId,
      authorityDigestB64u: input.authority.authorityDigestB64u,
      authorityRevocationEpoch: input.authority.revocationEpoch,
      mintId: input.mintId,
      authorizationId: parseRequired(authorizationId, parseWalletSessionAuthorizationId),
      walletSessionId: parseRequired(walletSessionId, parseWalletSessionId),
      quotaId: parseRequired(quotaId, parseMpcWalletSigningQuotaId),
      capabilitySubjects: buildWalletSessionCapabilitySubjectsV1(input.authority),
      createdAtMs: input.issuedAtMs,
      expiresAtMs,
    });
  }

  /** Grants min(request, the tenant's maximum). An unreadable maximum grants at most the default. */
  private async grantWalletSessionBudget(request: {
    readonly profile: WalletSessionBudgetProfile;
    readonly requested: WalletSessionBudget | null;
  }): Promise<WalletSessionBudget> {
    let limits: WalletSessionLimits;
    try {
      limits = await this.ports.walletSessionLimits.readWalletSessionLimits();
    } catch (error) {
      console.warn('[wallet-session] tenant limits are unreadable; granting at most the default', {
        error: error instanceof Error ? error.message : String(error),
      });
      limits = UNREADABLE_TENANT_WALLET_SESSION_LIMITS;
    }
    return grantWalletSessionBudget({ ...request, limits });
  }

  async readWalletSessionAuthorizationV2ByMint(
    input: WalletSessionAuthorizationV2MintLookup,
  ): Promise<WalletSessionAuthorizationV2MintRead | null> {
    return await this.ports.grants.readWalletSessionAuthorizationV2ByMint(input);
  }

  async readWalletSessionAuthorizationV2ByAuthorizationId(input: {
    readonly expected: WalletSessionAuthorizationV2;
    readonly nowMs: number;
  }): Promise<IssuedWalletSessionAuthorizationV2 | null> {
    return await this.ports.grants.readWalletSessionAuthorizationV2ByAuthorizationId(input);
  }

  async readWalletSessionAuthorizationV2ByIdentity(input: {
    readonly tenantId: TenantId;
    readonly walletId: WalletId;
    readonly walletSessionId: WalletSessionId;
    readonly authorizationId: WalletSessionAuthorizationId;
    readonly nowMs: number;
  }): Promise<IssuedWalletSessionAuthorizationV2 | null> {
    return await this.ports.grants.readWalletSessionAuthorizationV2ByIdentity(input);
  }

  async readWalletSessionAuthorizationV2ByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
  }): Promise<IssuedWalletSessionAuthorizationV2 | null> {
    return await this.ports.grants.readWalletSessionAuthorizationV2ByOperationCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(input.token),
      nowMs: input.nowMs,
    });
  }

  /** The session, its authority and its auth method from one read. */
  async readWalletSessionAdmissionSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
  }): Promise<WalletSessionAdmissionSnapshotV2 | null> {
    return await this.ports.grants.readWalletSessionAdmissionSnapshotByOperationCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(input.token),
      nowMs: input.nowMs,
    });
  }

  async readEcdsaWalletSessionAdmissionSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
    readonly materialActivation: RouterAbMpcMaterialActivationRefWire;
  }): Promise<EcdsaWalletSessionAdmissionRead | null> {
    return this.ports.grants.readEcdsaWalletSessionAdmissionSnapshotByOperationCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(input.token),
      nowMs: input.nowMs,
      materialActivation: input.materialActivation,
    });
  }

  async readEd25519WalletSessionAdmissionSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
    readonly materialActivation: RouterAbMpcMaterialActivationRefWire;
  }): Promise<Ed25519WalletSessionAdmissionRead | null> {
    return this.ports.grants.readEd25519WalletSessionAdmissionSnapshotByOperationCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(input.token),
      nowMs: input.nowMs,
      materialActivation: input.materialActivation,
    });
  }

  async readLiveWalletSessionAuthorizationProjectionByCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
  }): Promise<LiveWalletSessionAuthorizationProjectionV2 | null> {
    const status = await this.readExactWalletSessionStatusByOperationCredential(input);
    if (status.kind !== 'active' && status.kind !== 'exhausted') return null;
    return { session: status.session, quota: status.quota };
  }

  async readWalletSessionExactOperationContextByCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
  }): Promise<WalletSessionExactOperationContext | null> {
    let token: ReturnType<typeof parsePrimaryWalletSessionOperationCredentialToken>;
    try {
      token = parsePrimaryWalletSessionOperationCredentialToken(input.token);
    } catch {
      return null;
    }
    return await this.ports.grants.readWalletSessionExactOperationContextByCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(token),
      nowMs: input.nowMs,
    });
  }

  /**
   * Resolves the exact `/wallet/session/status` lifecycle. A credential from
   * another family never reaches persistence: only the primary `wst_` token
   * names a V2 authorization, so anything else is absent by construction.
   */
  async readExactWalletSessionStatusByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
  }): Promise<ExactWalletSessionStatusV2> {
    let token: ReturnType<typeof parsePrimaryWalletSessionOperationCredentialToken>;
    try {
      token = parsePrimaryWalletSessionOperationCredentialToken(input.token);
    } catch {
      return { kind: 'missing' };
    }
    return await this.ports.grants.readExactWalletSessionStatusByOperationCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(token),
      nowMs: input.nowMs,
    });
  }

  /** The exact status with the authority and auth method it was judged against. */
  async readExactWalletSessionStatusSnapshotByOperationCredential(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly nowMs: number;
  }): Promise<ExactWalletSessionStatusSnapshotV2> {
    let token: ReturnType<typeof parsePrimaryWalletSessionOperationCredentialToken>;
    try {
      token = parsePrimaryWalletSessionOperationCredentialToken(input.token);
    } catch {
      return { status: { kind: 'missing' }, authority: null, authMethod: null };
    }
    return await this.ports.grants.readExactWalletSessionStatusSnapshotByOperationCredential({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(token),
      nowMs: input.nowMs,
    });
  }

  async readHostedWalletSessionOperationCredentialV2(input: {
    readonly tenantId: TenantId;
    readonly token: string;
    readonly requestOrigin: SessionOrigin;
    readonly nowMs: number;
  }): Promise<ResolvedHostedWalletSessionOperationCredentialV2 | null> {
    if (!/^wsh_[A-Za-z0-9_-]{43}$/.test(input.token)) return null;
    return await this.ports.sessions.readHostedWalletSessionOperationCredentialV2({
      tenantId: input.tenantId,
      tokenHash: await digestOpaqueValue(input.token),
      requestOrigin: input.requestOrigin,
      nowMs: input.nowMs,
    });
  }

  parseEvidenceRequirement(value: unknown): ParseAuthorizationEvidenceRequirementResult {
    return this.ports.policy.parseEvidenceRequirement(value);
  }

  evaluateEvidenceRequirement(
    requirement: AuthorizationEvidenceRequirement,
    evidenceSet: VerifiedAuthorizationEvidenceSet,
  ): AuthorizationEvidenceRequirementEvaluation {
    return this.ports.policy.evaluateEvidenceRequirement(requirement, evidenceSet);
  }
}

/** A linked device's authority gets the linked-device budget; every other authority gets the default. */
function walletSessionBudgetProfile(authority: ActiveWalletAuthorityV1): WalletSessionBudgetProfile {
  return authority.provenance.kind === 'device_link' ? 'linked_device' : 'default';
}

async function deriveWalletSessionAuthorizationV2Id(
  input: IssueWalletSessionAuthorizationV2Input,
  kind: 'authorization' | 'wallet_session' | 'quota',
): Promise<string> {
  const digest = base64UrlEncode(
    await sha256BytesUtf8(
      [
        'seams:wallet-session-authorization-v2-issuance:v1',
        kind,
        input.tenantId,
        input.principalId,
        input.walletId,
        input.authority.authorityId,
        input.walletAuthMethodId,
        input.authority.authorityDigestB64u,
        String(input.authority.revocationEpoch),
        input.mintId,
      ].join('\0'),
    ),
  );
  const prefix = kind === 'authorization' ? 'wlt' : kind === 'wallet_session' ? 'wls' : 'wsq';
  return `${prefix}_${digest}`;
}

export async function digestOpaqueValue(value: string) {
  return parseDigestB64u(base64UrlEncode(await sha256BytesUtf8(value)));
}

function directV2AlreadyCommitted(
  prepared: WalletSessionAuthorizationV2,
  committed: WalletSessionAuthorizationV2,
  replayMode: DirectWalletSessionReplayMode,
): Extract<DirectV2IssueResult, { readonly kind: 'already_committed' }> {
  switch (replayMode.kind) {
    case 'strict':
      if (!directV2StrictReplayMatches(prepared, committed)) {
        throw new Error(
          'Direct V2 Wallet Session mint replay does not match its committed session',
        );
      }
      break;
    case 'validated_registration_authority_projection':
      if (!directV2MintScopeMatches(prepared, committed)) {
        throw new Error(
          'Registration Ed25519 Wallet Session mint replay does not match its committed identity',
        );
      }
      break;
    default:
      return assertNeverDirectWalletSessionReplayMode(replayMode);
  }
  return {
    kind: 'already_committed',
    walletId: committed.walletId,
    authorityId: committed.authorityId,
    walletAuthMethodId: committed.walletAuthMethodId,
    mintId: committed.mintId,
    authorizationId: committed.authorizationId,
    walletSessionId: committed.walletSessionId,
    quotaId: committed.quotaId,
    next: 'unlock_exact_method',
  };
}

function directV2StrictReplayMatches(
  prepared: WalletSessionAuthorizationV2,
  committed: WalletSessionAuthorizationV2,
): boolean {
  return (
    prepared.kind === committed.kind &&
    prepared.tenantId === committed.tenantId &&
    prepared.principalId === committed.principalId &&
    prepared.walletId === committed.walletId &&
    prepared.authorityId === committed.authorityId &&
    prepared.walletAuthMethodId === committed.walletAuthMethodId &&
    prepared.authorityDigestB64u === committed.authorityDigestB64u &&
    prepared.authorityRevocationEpoch === committed.authorityRevocationEpoch &&
    prepared.mintId === committed.mintId &&
    prepared.authorizationId === committed.authorizationId &&
    prepared.walletSessionId === committed.walletSessionId &&
    prepared.quotaId === committed.quotaId &&
    // The budget is not compared: the grant reads the tenant's current maximum,
    // so a retry can grant another budget than the commit holds.
    walletSessionCapabilitySubjectsV1Equal(prepared.capabilitySubjects, committed.capabilitySubjects)
  );
}

function directV2MintScopeMatches(
  prepared: WalletSessionAuthorizationV2,
  committed: WalletSessionAuthorizationV2,
): boolean {
  return (
    prepared.tenantId === committed.tenantId &&
    prepared.principalId === committed.principalId &&
    prepared.walletId === committed.walletId &&
    prepared.authorityId === committed.authorityId &&
    prepared.walletAuthMethodId === committed.walletAuthMethodId &&
    prepared.mintId === committed.mintId
  );
}

function assertNeverDirectWalletSessionReplayMode(value: never): never {
  throw new Error(`Unsupported direct Wallet Session replay mode: ${String(value)}`);
}

function parseRequired<T>(
  value: unknown,
  parser: (raw: unknown) => { readonly ok: true; readonly value: T } | { readonly ok: false },
): T {
  const parsed = parser(value);
  if (!parsed.ok) throw new Error('generated authorization identifier was invalid');
  return parsed.value;
}

function committedSessionPublication(
  committed: Pick<
    WalletSessionAuthorizationV2MintRead,
    'session' | 'primaryOperationCredentialDigestB64u'
  >,
): WalletSessionLocatorPublication & { readonly kind: 'credential' } {
  return {
    kind: 'credential',
    digest: committed.primaryOperationCredentialDigestB64u,
    walletId: committed.session.walletId,
    expiresAtMs: committed.session.expiresAtMs,
  };
}
