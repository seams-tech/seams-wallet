import {
  normalizeRuntimePolicyScope,
  type RuntimePolicyScope,
} from '@protocol/threshold/signingRootScope';
import { isPlainObject, requireNonEmptyString } from '@shared/utils/validation';
import { ED25519_SIGNER_ACTIVATION_ID_PATH } from '../../../../core/d1WalletStore';
import { isD1DatabaseLike, parseD1JsonColumn } from '../../../../storage/d1Sql';
import type {
  D1DatabaseLike,
  D1PreparedStatementLike,
  D1ResultLike,
} from '../../../../storage/tenantRoute';
import {
  abusePrincipalKey,
  runtimePolicyScopeKey,
} from '../../../domains/signingOperations/routerAbNormalSigningAdmissionCore';
import type { RouterAbNormalSigningAdmissionInput } from '../../../domains/signingOperations/routerAbNormalSigningAdmission';
import type {
  RouterAbNormalSigningAbuseDecision,
  RouterAbNormalSigningAdmissionStore,
  RouterAbNormalSigningProjectPolicyDecision,
  RouterAbNormalSigningPolicyDecision,
} from '../../../domains/signingOperations/routerAbNormalSigningAdmissionCore';

export type CloudflareD1RouterAbNormalSigningAdmissionStoreOptions = {
  readonly database: D1DatabaseLike;
  readonly storageNamespace: string;
  readonly now?: () => number;
};

type CloudflareD1AdmissionDecisionRow = {
  readonly decision: unknown;
  readonly retry_after_ms: unknown;
};

type CloudflareD1PolicyRow = {
  readonly project_key: unknown;
  readonly project_decision: unknown;
  readonly project_retry_after_ms: unknown;
  readonly abuse_key: unknown;
  readonly abuse_decision: unknown;
  readonly abuse_retry_after_ms: unknown;
};

type AdmissionDecisionOwner =
  | { readonly kind: 'project_policy'; readonly walletId: null }
  | { readonly kind: 'abuse'; readonly walletId: string };

const ROUTER_AB_NORMAL_SIGNING_ADMISSION_TABLE = 'router_ab_normal_signing_admission_records';

export class CloudflareD1RouterAbNormalSigningAdmissionStore implements RouterAbNormalSigningAdmissionStore {
  private readonly database: D1DatabaseLike;
  private readonly storageNamespace: string;
  private readonly now: () => number;

  constructor(options: CloudflareD1RouterAbNormalSigningAdmissionStoreOptions) {
    if (!isD1DatabaseLike(options.database)) {
      throw new Error('Router A/B normal-signing admission D1 database is required');
    }
    this.database = options.database;
    this.storageNamespace = requireNonEmptyString(options.storageNamespace, 'storageNamespace');
    this.now = options.now || Date.now;
  }

  async evaluatePolicy(
    input: RouterAbNormalSigningAdmissionInput,
  ): Promise<RouterAbNormalSigningPolicyDecision> {
    const snapshot = credentialPolicyDecision(input, this.database, this.storageNamespace);
    if (snapshot) return snapshot;
    const scope = input.runtimePolicyScope;
    const row = await this.database
      .prepare(
        `WITH scope(namespace, org_id, project_id, env_id, signing_root_version,
                  project_key, abuse_key) AS (VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7))
       SELECT project.record_key AS project_key, project.decision AS project_decision,
              project.retry_after_ms AS project_retry_after_ms,
              abuse.record_key AS abuse_key, abuse.decision AS abuse_decision,
              abuse.retry_after_ms AS abuse_retry_after_ms
         FROM scope
         LEFT JOIN ${ROUTER_AB_NORMAL_SIGNING_ADMISSION_TABLE} AS project
           ON project.namespace = scope.namespace AND project.org_id = scope.org_id
          AND project.project_id = scope.project_id AND project.env_id = scope.env_id
          AND project.signing_root_version = scope.signing_root_version
          AND project.record_kind = 'project_policy' AND project.record_key = scope.project_key
         LEFT JOIN ${ROUTER_AB_NORMAL_SIGNING_ADMISSION_TABLE} AS abuse
           ON abuse.namespace = scope.namespace AND abuse.org_id = scope.org_id
          AND abuse.project_id = scope.project_id AND abuse.env_id = scope.env_id
          AND abuse.signing_root_version = scope.signing_root_version
          AND abuse.record_kind = 'abuse' AND abuse.record_key = scope.abuse_key`,
      )
      .bind(
        this.storageNamespace,
        scope.orgId,
        scope.projectId,
        scope.envId,
        scope.signingRootVersion,
        runtimePolicyScopeKey(scope),
        abusePrincipalKey(input),
      )
      .first<CloudflareD1PolicyRow>();
    return parsePolicyRow(row);
  }

  async setProjectPolicy(
    scope: RuntimePolicyScope,
    decision: RouterAbNormalSigningProjectPolicyDecision,
  ): Promise<void> {
    const normalized = normalizeProjectPolicyDecision(decision);
    await this.putDecision(
      scope,
      { kind: 'project_policy', walletId: null },
      runtimePolicyScopeKey(scope),
      normalized.kind,
      normalized.kind === 'rejected' ? normalized.retryAfterMs : null,
    );
  }

  async clearProjectPolicy(scope: RuntimePolicyScope): Promise<void> {
    await this.deleteRecord(scope, 'project_policy', runtimePolicyScopeKey(scope));
  }

  async setAbuseDecision(
    input: RouterAbNormalSigningAdmissionInput,
    decision: RouterAbNormalSigningAbuseDecision,
  ): Promise<void> {
    const normalized = normalizeAbuseDecision(decision);
    await this.putDecision(
      input.runtimePolicyScope,
      { kind: 'abuse', walletId: input.walletId },
      abusePrincipalKey(input),
      normalized.kind,
      normalized.kind === 'allowed' ? null : normalized.retryAfterMs,
    );
  }

  async clearAbuseDecision(input: RouterAbNormalSigningAdmissionInput): Promise<void> {
    await this.deleteRecord(input.runtimePolicyScope, 'abuse', abusePrincipalKey(input));
  }

  private async putDecision(
    scope: RuntimePolicyScope,
    owner: AdmissionDecisionOwner,
    key: string,
    decision: string,
    retryAfterMs: number | null,
  ): Promise<void> {
    await requireSuccessfulD1Write(
      this.database
        .prepare(
          `INSERT INTO ${ROUTER_AB_NORMAL_SIGNING_ADMISSION_TABLE} (
             namespace, org_id, project_id, env_id, signing_root_version,
             record_kind, record_key, decision, retry_after_ms, updated_at_ms, wallet_id
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
           ON CONFLICT (
             namespace, org_id, project_id, env_id, signing_root_version, record_kind, record_key
           ) DO UPDATE SET
             decision = excluded.decision,
             retry_after_ms = excluded.retry_after_ms,
             updated_at_ms = excluded.updated_at_ms`,
        )
        .bind(
          this.storageNamespace,
          scope.orgId,
          scope.projectId,
          scope.envId,
          scope.signingRootVersion,
          owner.kind,
          key,
          decision,
          retryAfterMs,
          this.now(),
          owner.walletId,
        ),
    );
  }

  private async deleteRecord(
    scope: RuntimePolicyScope,
    kind: 'project_policy' | 'abuse',
    key: string,
  ): Promise<void> {
    await requireSuccessfulD1Write(
      this.database
        .prepare(
          `DELETE FROM ${ROUTER_AB_NORMAL_SIGNING_ADMISSION_TABLE}
            WHERE namespace = ?1
              AND org_id = ?2
              AND project_id = ?3
              AND env_id = ?4
              AND signing_root_version = ?5
              AND record_kind = ?6
              AND record_key = ?7`,
        )
        .bind(
          this.storageNamespace,
          scope.orgId,
          scope.projectId,
          scope.envId,
          scope.signingRootVersion,
          kind,
          key,
        ),
    );
  }
}

export function createCloudflareD1RouterAbNormalSigningAdmissionStore(
  options: CloudflareD1RouterAbNormalSigningAdmissionStoreOptions,
): CloudflareD1RouterAbNormalSigningAdmissionStore {
  return new CloudflareD1RouterAbNormalSigningAdmissionStore(options);
}

function normalizeProjectPolicyDecision(
  decision: RouterAbNormalSigningProjectPolicyDecision,
): RouterAbNormalSigningProjectPolicyDecision {
  switch (decision.kind) {
    case 'allowed':
      return { kind: 'allowed' };
    case 'rejected':
      return {
        kind: 'rejected',
        retryAfterMs: requirePositiveInteger('retryAfterMs', decision.retryAfterMs),
      };
    default:
      return assertNever(decision);
  }
}

function normalizeAbuseDecision(
  decision: RouterAbNormalSigningAbuseDecision,
): RouterAbNormalSigningAbuseDecision {
  switch (decision.kind) {
    case 'allowed':
      return { kind: 'allowed' };
    case 'rate_limited':
      return {
        kind: 'rate_limited',
        retryAfterMs: requirePositiveInteger('retryAfterMs', decision.retryAfterMs),
      };
    case 'rejected':
      return {
        kind: 'rejected',
        retryAfterMs: requirePositiveInteger('retryAfterMs', decision.retryAfterMs),
      };
    default:
      return assertNever(decision);
  }
}

function parseProjectPolicyDecision(
  row: CloudflareD1AdmissionDecisionRow,
): RouterAbNormalSigningProjectPolicyDecision {
  const decision = requireNonEmptyString(row.decision, 'decision');
  switch (decision) {
    case 'allowed':
      return { kind: 'allowed' };
    case 'rejected':
      return {
        kind: 'rejected',
        retryAfterMs: requirePositiveInteger('retry_after_ms', row.retry_after_ms),
      };
    default:
      throw new Error(`Unsupported Router A/B project-policy decision ${decision}`);
  }
}

function parseAbuseDecision(
  row: CloudflareD1AdmissionDecisionRow,
): RouterAbNormalSigningAbuseDecision {
  const decision = requireNonEmptyString(row.decision, 'decision');
  switch (decision) {
    case 'allowed':
      return { kind: 'allowed' };
    case 'rate_limited':
      return {
        kind: 'rate_limited',
        retryAfterMs: requirePositiveInteger('retry_after_ms', row.retry_after_ms),
      };
    case 'rejected':
      return {
        kind: 'rejected',
        retryAfterMs: requirePositiveInteger('retry_after_ms', row.retry_after_ms),
      };
    default:
      throw new Error(`Unsupported Router A/B abuse decision ${decision}`);
  }
}

async function requireSuccessfulD1Write(statement: D1PreparedStatementLike): Promise<void> {
  const result = await statement.run();
  if (!isSuccessfulD1Result(result)) {
    throw new Error('Router A/B normal-signing admission D1 write failed');
  }
}

function isSuccessfulD1Result(result: D1ResultLike): boolean {
  return result.success === true;
}

function requirePositiveInteger(label: string, value: unknown): number {
  const numeric = typeof value === 'bigint' ? Number(value) : value;
  if (typeof numeric === 'number' && Number.isSafeInteger(numeric) && numeric > 0) {
    return numeric;
  }
  if (typeof numeric === 'string') {
    const parsed = Number(numeric);
    if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
  }
  throw new Error(`${label} must be a positive integer`);
}

function assertNever(value: never): never {
  throw new Error(`Unexpected Router A/B normal-signing admission branch: ${String(value)}`);
}

function parsePolicyRow(row: CloudflareD1PolicyRow | null): RouterAbNormalSigningPolicyDecision {
  if (!row) throw new Error('Router A/B admission policy snapshot is missing');
  if (row.project_key !== null) {
    const project = parseProjectPolicyDecision({
      decision: row.project_decision,
      retry_after_ms: row.project_retry_after_ms,
    });
    if (project.kind === 'rejected') {
      return { kind: 'project_policy_rejected', retryAfterMs: project.retryAfterMs };
    }
  }
  if (row.abuse_key === null) return { kind: 'allowed' };
  const abuse = parseAbuseDecision({
    decision: row.abuse_decision,
    retry_after_ms: row.abuse_retry_after_ms,
  });
  return abuse.kind === 'rejected'
    ? { kind: 'abuse_rejected', retryAfterMs: abuse.retryAfterMs }
    : abuse;
}

// Credential candidates are selected by verified material before the adapter consumes a decision.
export class D1EcdsaAdmissionPolicyRead {
  readonly #decisions: ReadonlyMap<string, PolicyReadResult>;

  private constructor(
    private readonly database: D1DatabaseLike,
    private readonly namespace: string,
    private readonly walletId: string,
    private readonly activationId: string,
    decisions: ReadonlyMap<string, PolicyReadResult>,
  ) {
    this.#decisions = decisions;
  }

  static fromRows(
    database: D1DatabaseLike,
    namespace: string,
    walletId: string,
    activationId: string,
    rows: unknown,
  ): D1EcdsaAdmissionPolicyRead {
    return new D1EcdsaAdmissionPolicyRead(
      database,
      namespace,
      walletId,
      activationId,
      parsePolicyCandidates(rows, 'ECDSA'),
    );
  }

  resolve(
    database: D1DatabaseLike,
    namespace: string,
    input: RouterAbNormalSigningAdmissionInput & { readonly curve: 'ecdsa' },
  ): RouterAbNormalSigningPolicyDecision | null {
    if (database !== this.database || namespace !== this.namespace) return null;
    if (input.walletId !== this.walletId || input.materialActivationId !== this.activationId) {
      throw new Error('ECDSA policy credential scope does not match');
    }
    const result = this.#decisions.get(runtimePolicyScopeKey(input.runtimePolicyScope));
    if (!result) throw new Error('Verified ECDSA material policy scope is missing');
    if (!result.ok) throw new Error(result.message);
    return result.decision;
  }
}

/** Policy rows read with an Ed25519 Wallet Session, for the scopes of its signer. */
export class D1Ed25519AdmissionPolicyRead {
  readonly #decisions: ReadonlyMap<string, PolicyReadResult>;

  private constructor(
    private readonly database: D1DatabaseLike,
    private readonly namespace: string,
    private readonly walletId: string,
    private readonly authorityId: string,
    decisions: ReadonlyMap<string, PolicyReadResult>,
  ) {
    this.#decisions = decisions;
  }

  static fromRows(
    database: D1DatabaseLike,
    namespace: string,
    walletId: string,
    authorityId: string,
    rows: unknown,
  ): D1Ed25519AdmissionPolicyRead {
    return new D1Ed25519AdmissionPolicyRead(
      database,
      namespace,
      walletId,
      authorityId,
      parsePolicyCandidates(rows, 'Ed25519'),
    );
  }

  /**
   * Null sends the caller to the database: another store, or a scope this read
   * did not select. Linked-device material has no signer row to select from.
   */
  resolve(
    database: D1DatabaseLike,
    namespace: string,
    input: Ed25519WalletAuthorityAdmissionInput,
  ): RouterAbNormalSigningPolicyDecision | null {
    if (database !== this.database || namespace !== this.namespace) return null;
    if (input.walletId !== this.walletId || input.authorityId !== this.authorityId) {
      throw new Error('Ed25519 policy credential scope does not match');
    }
    const result = this.#decisions.get(runtimePolicyScopeKey(input.runtimePolicyScope));
    if (!result) return null;
    if (!result.ok) throw new Error(result.message);
    return result.decision;
  }
}

type Ed25519WalletAuthorityAdmissionInput = Extract<
  RouterAbNormalSigningAdmissionInput,
  { readonly curve: 'ed25519'; readonly authorityKind: 'wallet_authority_v1' }
>;

/** The decision a credential read already holds for this store, when the request carries one. */
function credentialPolicyDecision(
  input: RouterAbNormalSigningAdmissionInput,
  database: D1DatabaseLike,
  namespace: string,
): RouterAbNormalSigningPolicyDecision | null {
  if (input.curve === 'ecdsa') {
    return input.policyReadSource.kind === 'credential_snapshot'
      ? input.policyReadSource.policyRead.resolve(database, namespace, input)
      : null;
  }
  if (
    input.authorityKind !== 'wallet_authority_v1' ||
    input.policyReadSource.kind !== 'credential_snapshot'
  ) {
    return null;
  }
  return input.policyReadSource.policyRead.resolve(database, namespace, input);
}

type PolicyReadResult =
  | { readonly ok: true; readonly decision: RouterAbNormalSigningPolicyDecision }
  | { readonly ok: false; readonly message: string };

function parsePolicyCandidates(
  rows: unknown,
  curve: 'ECDSA' | 'Ed25519',
): ReadonlyMap<string, PolicyReadResult> {
  if (!Array.isArray(rows)) throw new Error(`${curve} policy candidates are invalid`);
  const decisions = new Map<string, PolicyReadResult>();
  for (const row of rows) {
    if (!isPlainObject(row)) throw new Error(`${curve} policy candidate is invalid`);
    const scope = normalizeRuntimePolicyScope(parseD1JsonColumn(row.scope_json));
    const key = runtimePolicyScopeKey(scope);
    if (decisions.has(key)) throw new Error(`${curve} policy scope is ambiguous`);
    try {
      const decision = parsePolicyRow({
        project_key: row.project_key,
        project_decision: row.project_decision,
        project_retry_after_ms: row.project_retry_after_ms,
        abuse_key: row.abuse_key,
        abuse_decision: row.abuse_decision,
        abuse_retry_after_ms: row.abuse_retry_after_ms,
      });
      decisions.set(key, { ok: true, decision });
    } catch (error: unknown) {
      decisions.set(key, {
        ok: false,
        message: error instanceof Error ? error.message : `${curve} policy read failed`,
      });
    }
  }
  return decisions;
}

/**
 * Policy rows for the runtime scopes of the session wallet's signers, read in
 * the session's own statement. `signers` selects the signer rows, `scopePath`
 * is where a row holds its scope, and `principal` names the abuse principal.
 */
function credentialPolicyProjection(input: {
  readonly family: 'ecdsa' | 'ed25519';
  readonly signers: string;
  readonly scopePath: string;
  readonly principal: string;
}): string {
  return `
  (WITH candidates AS (
     SELECT DISTINCT json_extract(signer.record_json, '${input.scopePath}') AS scope_json
       FROM wallet_signers AS signer
      WHERE ${input.signers}
        AND signer.wallet_id = session.wallet_id AND signer.signer_family = '${input.family}'
        AND json_valid(signer.record_json)
   ), scopes AS (
     SELECT scope_json,
            json_extract(scope_json, '$.orgId') AS org_id,
            json_extract(scope_json, '$.projectId') AS project_id,
            json_extract(scope_json, '$.envId') AS env_id,
            json_extract(scope_json, '$.signingRootVersion') AS signing_root_version,
            json_extract(scope_json, '$.orgId') || char(31) ||
            json_extract(scope_json, '$.projectId') || char(31) ||
            json_extract(scope_json, '$.envId') || char(31) ||
            json_extract(scope_json, '$.signingRootVersion') AS project_key
       FROM candidates
   )
   SELECT json_group_array(json_object(
     'scope_json', scopes.scope_json,
     'project_key', project.record_key, 'project_decision', project.decision,
     'project_retry_after_ms', project.retry_after_ms,
     'abuse_key', abuse.record_key, 'abuse_decision', abuse.decision,
     'abuse_retry_after_ms', abuse.retry_after_ms))
     FROM scopes
     LEFT JOIN router_ab_normal_signing_admission_records AS project
       ON project.namespace = session.namespace AND project.org_id = scopes.org_id
      AND project.project_id = scopes.project_id AND project.env_id = scopes.env_id
      AND project.signing_root_version = scopes.signing_root_version
      AND project.record_kind = 'project_policy' AND project.record_key = scopes.project_key
     LEFT JOIN router_ab_normal_signing_admission_records AS abuse
       ON abuse.namespace = session.namespace AND abuse.org_id = scopes.org_id
      AND abuse.project_id = scopes.project_id AND abuse.env_id = scopes.env_id
      AND abuse.signing_root_version = scopes.signing_root_version
      AND abuse.record_kind = 'abuse'
      AND abuse.record_key = scopes.project_key || char(31) || session.wallet_id || char(31) ||
          ${input.principal} || char(31) || '${input.family}'
  ) AS ${input.family}_policy_records_json,`;
}

/** Binds the material activation id. */
export const ECDSA_CREDENTIAL_POLICY_PROJECTION = credentialPolicyProjection({
  family: 'ecdsa',
  signers: `signer.namespace = session.namespace AND signer.org_id = session.org_id
        AND signer.project_id = session.project_id AND signer.env_id = session.env_id`,
  scopePath: '$.runtimePolicyScope',
  principal: `'material_activation:' || ?`,
});

/** Binds the signer scope (namespace, organization, project, environment) and the activation id. */
export const ED25519_CREDENTIAL_POLICY_PROJECTION = credentialPolicyProjection({
  family: 'ed25519',
  signers: `signer.namespace = ? AND signer.org_id = ?
        AND signer.project_id = ? AND signer.env_id = ?
        AND CASE WHEN json_valid(signer.record_json) THEN
          json_extract(signer.record_json, '${ED25519_SIGNER_ACTIVATION_ID_PATH}') = ?
          ELSE 0 END`,
  scopePath: '$.activeYaoCapability.runtimePolicyScope',
  principal: `'wallet_authority:' || session.authority_id`,
});
