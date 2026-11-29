import {
  isOpaqueWalletAuthMethodId,
  parseWebAuthnRpId,
  type WalletAuthMethodId,
  type WalletAuthorityId,
  type WalletId,
} from '@protocol/domainIds';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import {
  parseWalletAuthMethodRecordV2,
  walletAuthMethodRecordId,
  type ActiveWalletAuthMethodRecordV2,
  type ActiveVoiceIdWalletAuthMethodRecordV2,
  type WalletAuthMethodRecord as SharedWalletAuthMethodRecord,
  type WalletAuthMethodRecordV2,
} from '@protocol/walletAuthMethodRecord';
import { walletIdFromString } from '@protocol/registration/registrationIds';
import { toOptionalTrimmedString, isPlainObject } from '@shared/utils/validation';
import { D1_BATCH_CAS_GUARD_SQL, parseD1JsonColumn } from '../storage/d1Sql';
import type {
  D1DatabaseLike,
  D1PreparedStatementLike,
  D1ResultLike,
} from '../storage/tenantRoute';
import { D1TenantTable, type D1TenantScope, type D1TenantStoreOptions } from './d1TenantStore';

export type WalletAuthMethodRecord = SharedWalletAuthMethodRecord;

/**
 * The V2 auth-method row. The v1 record remains exported for the older
 * registration/add-factor surface while the authority cutover is composed.
 * New authority-owned writes use this type and the V2 statements below.
 */
export type WalletAuthMethodRecordV2Owned = WalletAuthMethodRecordV2;

export type WalletAuthMethodV2Store = {
  putV2(record: WalletAuthMethodRecordV2): Promise<void>;
  insertActiveV2Atomically(input: {
    readonly record: ActiveWalletAuthMethodRecordV2;
    readonly prerequisiteStatements: readonly D1PreparedStatementLike[];
  }): Promise<boolean>;
  prepareV2InsertStatements(
    record: ActiveWalletAuthMethodRecordV2,
  ): readonly D1PreparedStatementLike[];
  prepareActiveV2SourceGuardStatements(input: {
    readonly walletId: WalletId;
    readonly walletAuthMethodId: WalletAuthMethodId;
    readonly walletAuthorityId: WalletAuthorityId;
    readonly authorityDigestB64u: DigestB64u;
    readonly authorityRevocationEpoch: number;
  }): readonly D1PreparedStatementLike[];
  readByIdV2(input: {
    readonly walletAuthMethodId: WalletAuthMethodId;
  }): Promise<WalletAuthMethodRecordV2 | null>;
  getActiveVoiceIdV2(input: {
    readonly walletId: WalletId;
    readonly walletAuthMethodId: WalletAuthMethodId;
    readonly walletAuthorityId: WalletAuthorityId;
  }): Promise<ActiveVoiceIdWalletAuthMethodRecordV2 | null>;
  getPasskeyV2(input: {
    readonly rpId: string;
    readonly credentialIdB64u: string;
  }): Promise<WalletAuthMethodRecordV2 | null>;
  getEmailOtpV2(input: {
    readonly walletId: string;
    readonly emailHashHex: string;
  }): Promise<WalletAuthMethodRecordV2 | null>;
  listForWalletV2(input: {
    readonly walletId: string;
    readonly walletAuthorityId?: WalletAuthorityId;
    readonly rpId?: string;
  }): Promise<WalletAuthMethodRecordV2[]>;
};

export interface WalletAuthMethodStore {
  put(record: WalletAuthMethodRecord): Promise<void>;
  getPasskey(input: {
    rpId: string;
    credentialIdB64u: string;
  }): Promise<WalletAuthMethodRecord | null>;
  getEmailOtp(input: {
    walletId: string;
    emailHashHex: string;
  }): Promise<WalletAuthMethodRecord | null>;
  listForWallet(input: { walletId: string; rpId?: string }): Promise<WalletAuthMethodRecord[]>;
}

export interface D1WalletAuthMethodStoreOptions extends D1TenantStoreOptions {}

export type D1WalletAuthMethodStoreScope = D1TenantScope;

/** Names the wallet auth-method store in D1 scope errors. */
const WALLET_AUTH_METHOD_D1_STORE = 'wallet auth-method store';

type D1WalletAuthMethodRow = {
  readonly record_json?: unknown;
};

function trimString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

export function walletAuthMethodId(record: WalletAuthMethodRecord): WalletAuthMethodId {
  return walletAuthMethodRecordId(record);
}

export function normalizeWalletAuthMethod(raw: unknown): WalletAuthMethodRecord | null {
  if (!isPlainObject(raw)) return null;
  const version = trimString(raw.version);
  const kind = trimString(raw.kind);
  const status = trimString(raw.status);
  const walletId = walletIdFromString(trimString(raw.walletId));
  const rpId = trimString(raw.rpId);
  const createdAtMs = Math.floor(Number(raw.createdAtMs));
  const updatedAtMs = Math.floor(Number(raw.updatedAtMs));
  if (
    version !== 'wallet_auth_method_v1' ||
    (kind !== 'passkey' && kind !== 'email_otp') ||
    (status !== 'active' && status !== 'revoked') ||
    !walletId ||
    !Number.isSafeInteger(createdAtMs) ||
    !Number.isSafeInteger(updatedAtMs)
  ) {
    return null;
  }
  if (kind === 'passkey') {
    const parsedRpId = parseWebAuthnRpId(raw.rpId);
    if (!parsedRpId.ok) return null;
    const credentialIdB64u = trimString(raw.credentialIdB64u);
    const credentialPublicKeyB64u = trimString(raw.credentialPublicKeyB64u);
    const counter = Math.floor(Number(raw.counter));
    if (!credentialIdB64u || !credentialPublicKeyB64u || !Number.isSafeInteger(counter)) {
      return null;
    }
    return {
      version: 'wallet_auth_method_v1',
      kind: 'passkey',
      status,
      walletId,
      rpId: parsedRpId.value,
      credentialIdB64u,
      credentialPublicKeyB64u,
      counter,
      createdAtMs,
      updatedAtMs,
    };
  }
  if (rpId) return null;
  const emailHashHex = trimString(raw.emailHashHex);
  const registrationAuthorityId = trimString(raw.registrationAuthorityId);
  if (!emailHashHex || !registrationAuthorityId) return null;
  return {
    version: 'wallet_auth_method_v1',
    kind: 'email_otp',
    status,
    walletId,
    emailHashHex,
    registrationAuthorityId,
    createdAtMs,
    updatedAtMs,
  };
}

export function normalizeWalletAuthMethodV2(raw: unknown): WalletAuthMethodRecordV2 | null {
  return parseWalletAuthMethodRecordV2(raw);
}

export function walletAuthMethodV2Id(record: WalletAuthMethodRecordV2): WalletAuthMethodId {
  return record.walletAuthMethodId;
}

function bindWalletAuthMethodIdentityV2(record: WalletAuthMethodRecordV2): {
  readonly rpId: string;
  readonly authIdentifierKey: string;
  readonly credentialIdB64u: string | null;
  readonly credentialPublicKeyB64u: string | null;
  readonly emailHashHex: string | null;
  readonly registrationAuthorityId: string | null;
  readonly activatedAtMs: number | null;
  readonly revokedAtMs: number | null;
} {
  switch (record.kind) {
    case 'passkey':
      return {
        rpId: String(record.rpId),
        authIdentifierKey: String(record.credentialIdB64u),
        credentialIdB64u: String(record.credentialIdB64u),
        credentialPublicKeyB64u: record.credentialPublicKeyB64u,
        emailHashHex: null,
        registrationAuthorityId: null,
        activatedAtMs: record.status === 'pending_local_install' ? null : record.activatedAtMs,
        revokedAtMs: record.status === 'revoked' ? record.revokedAtMs : null,
      };
    case 'email_otp':
      return {
        rpId: '',
        authIdentifierKey: record.emailHashHex,
        credentialIdB64u: null,
        credentialPublicKeyB64u: null,
        emailHashHex: record.emailHashHex,
        registrationAuthorityId: record.registrationAuthorityId,
        activatedAtMs: record.status === 'pending_local_install' ? null : record.activatedAtMs,
        revokedAtMs: record.status === 'revoked' ? record.revokedAtMs : null,
      };
    case 'voiceid':
      return {
        rpId: '',
        authIdentifierKey: record.deviceKeyId,
        credentialIdB64u: null,
        credentialPublicKeyB64u: record.devicePublicKeyB64u,
        emailHashHex: null,
        registrationAuthorityId: null,
        activatedAtMs: record.status === 'pending_local_install' ? null : record.activatedAtMs,
        revokedAtMs: record.status === 'revoked' ? record.revokedAtMs : null,
      };
  }
}

function walletAuthMethodV2IdentityColumns(record: WalletAuthMethodRecordV2): {
  readonly walletId: string;
  readonly walletAuthorityId: string;
  readonly kind: WalletAuthMethodRecordV2['kind'];
  readonly walletAuthMethodId: string;
  readonly recordJson: string;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
  readonly rpId: string;
  readonly authIdentifierKey: string;
  readonly credentialIdB64u: string | null;
  readonly credentialPublicKeyB64u: string | null;
  readonly emailHashHex: string | null;
  readonly registrationAuthorityId: string | null;
  readonly status: WalletAuthMethodRecordV2['status'];
  readonly activatedAtMs: number | null;
  readonly revokedAtMs: number | null;
} {
  const identity = bindWalletAuthMethodIdentityV2(record);
  return {
    walletId: String(record.walletId),
    walletAuthorityId: String(record.walletAuthorityId),
    kind: record.kind,
    walletAuthMethodId: String(record.walletAuthMethodId),
    recordJson: JSON.stringify(record),
    createdAtMs: record.createdAtMs,
    updatedAtMs: record.updatedAtMs,
    rpId: identity.rpId,
    authIdentifierKey: identity.authIdentifierKey,
    credentialIdB64u: identity.credentialIdB64u,
    credentialPublicKeyB64u: identity.credentialPublicKeyB64u,
    emailHashHex: identity.emailHashHex,
    registrationAuthorityId: identity.registrationAuthorityId,
    status: record.status,
    activatedAtMs: identity.activatedAtMs,
    revokedAtMs: identity.revokedAtMs,
  };
}

export function prepareD1WalletAuthMethodV2PutStatement(input: {
  readonly database: D1DatabaseLike;
  readonly scope: D1WalletAuthMethodStoreScope;
  readonly record: WalletAuthMethodRecordV2;
  readonly insertOnly?: boolean;
}): D1PreparedStatementLike {
  const parsed = normalizeWalletAuthMethodV2(input.record);
  if (!parsed) throw new Error('Invalid V2 wallet auth method record');
  const columns = walletAuthMethodV2IdentityColumns(parsed);
  const conflictClause = input.insertOnly
    ? ''
    : `
      ON CONFLICT (namespace, org_id, project_id, env_id, wallet_auth_method_id)
      DO UPDATE SET
        wallet_id = EXCLUDED.wallet_id,
        wallet_authority_id = EXCLUDED.wallet_authority_id,
        rp_id = EXCLUDED.rp_id,
        kind = EXCLUDED.kind,
        status = EXCLUDED.status,
        auth_identifier_key = EXCLUDED.auth_identifier_key,
        credential_id_b64u = EXCLUDED.credential_id_b64u,
        credential_public_key_b64u = EXCLUDED.credential_public_key_b64u,
        email_hash_hex = EXCLUDED.email_hash_hex,
        registration_authority_id = EXCLUDED.registration_authority_id,
        record_json = EXCLUDED.record_json,
        created_at_ms = MIN(wallet_auth_methods.created_at_ms, EXCLUDED.created_at_ms),
        updated_at_ms = MAX(wallet_auth_methods.updated_at_ms, EXCLUDED.updated_at_ms),
        activated_at_ms = EXCLUDED.activated_at_ms,
        revoked_at_ms = EXCLUDED.revoked_at_ms`;
  return input.database
    .prepare(
      `INSERT INTO wallet_auth_methods (
        namespace,
        org_id,
        project_id,
        env_id,
        wallet_id,
        wallet_authority_id,
        rp_id,
        kind,
        status,
        wallet_auth_method_id,
        auth_identifier_key,
        credential_id_b64u,
        credential_public_key_b64u,
        email_hash_hex,
        registration_authority_id,
        record_json,
        created_at_ms,
        updated_at_ms,
        activated_at_ms,
        revoked_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ${conflictClause}`,
    )
    .bind(
      input.scope.namespace,
      input.scope.orgId,
      input.scope.projectId,
      input.scope.envId,
      columns.walletId,
      columns.walletAuthorityId,
      columns.rpId,
      columns.kind,
      columns.status,
      columns.walletAuthMethodId,
      columns.authIdentifierKey,
      columns.credentialIdB64u,
      columns.credentialPublicKeyB64u,
      columns.emailHashHex,
      columns.registrationAuthorityId,
      columns.recordJson,
      columns.createdAtMs,
      columns.updatedAtMs,
      columns.activatedAtMs,
      columns.revokedAtMs,
    );
}

function bindWalletAuthMethodIdentity(record: WalletAuthMethodRecord): {
  readonly rpId: string;
  readonly authIdentifierKey: string;
  readonly credentialIdB64u: string | null;
  readonly credentialPublicKeyB64u: string | null;
  readonly emailHashHex: string | null;
  readonly registrationAuthorityId: string | null;
} {
  switch (record.kind) {
    case 'passkey':
      return {
        rpId: record.rpId,
        authIdentifierKey: record.credentialIdB64u,
        credentialIdB64u: record.credentialIdB64u,
        credentialPublicKeyB64u: record.credentialPublicKeyB64u,
        emailHashHex: null,
        registrationAuthorityId: null,
      };
    case 'email_otp':
      return {
        rpId: '',
        authIdentifierKey: record.emailHashHex,
        credentialIdB64u: null,
        credentialPublicKeyB64u: null,
        emailHashHex: record.emailHashHex,
        registrationAuthorityId: record.registrationAuthorityId,
      };
    default:
      return assertNeverWalletAuthMethod(record);
  }
}

function prepareD1WalletAuthMethodWriteStatement(
  input: {
    readonly database: D1DatabaseLike;
    readonly scope: D1WalletAuthMethodStoreScope;
    readonly record: WalletAuthMethodRecord;
  },
  insertOnly: boolean,
): D1PreparedStatementLike {
  const parsed = normalizeWalletAuthMethod(input.record);
  if (!parsed) throw new Error('Invalid wallet auth method record');
  const identity = bindWalletAuthMethodIdentity(parsed);
  const conflictClause = insertOnly
    ? ''
    : `
      ON CONFLICT (namespace, org_id, project_id, env_id, wallet_auth_method_id)
      DO UPDATE SET
        wallet_id = EXCLUDED.wallet_id,
        rp_id = EXCLUDED.rp_id,
        kind = EXCLUDED.kind,
        status = EXCLUDED.status,
        auth_identifier_key = EXCLUDED.auth_identifier_key,
        credential_id_b64u = EXCLUDED.credential_id_b64u,
        credential_public_key_b64u = EXCLUDED.credential_public_key_b64u,
        email_hash_hex = EXCLUDED.email_hash_hex,
        registration_authority_id = EXCLUDED.registration_authority_id,
        record_json = EXCLUDED.record_json,
        created_at_ms = MIN(
          wallet_auth_methods.created_at_ms,
          EXCLUDED.created_at_ms
        ),
        updated_at_ms = MAX(
          wallet_auth_methods.updated_at_ms,
          EXCLUDED.updated_at_ms
        )`;
  return input.database
    .prepare(
      `INSERT INTO wallet_auth_methods (
        namespace,
        org_id,
        project_id,
        env_id,
        wallet_id,
        rp_id,
        kind,
        status,
        wallet_auth_method_id,
        auth_identifier_key,
        credential_id_b64u,
        credential_public_key_b64u,
        email_hash_hex,
        registration_authority_id,
        record_json,
        created_at_ms,
        updated_at_ms
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)${conflictClause}`,
    )
    .bind(
      input.scope.namespace,
      input.scope.orgId,
      input.scope.projectId,
      input.scope.envId,
      parsed.walletId,
      identity.rpId,
      parsed.kind,
      parsed.status,
      walletAuthMethodId(parsed),
      identity.authIdentifierKey,
      identity.credentialIdB64u,
      identity.credentialPublicKeyB64u,
      identity.emailHashHex,
      identity.registrationAuthorityId,
      JSON.stringify(parsed),
      parsed.createdAtMs,
      parsed.updatedAtMs,
    );
}

export function prepareD1WalletAuthMethodPutStatement(input: {
  readonly database: D1DatabaseLike;
  readonly scope: D1WalletAuthMethodStoreScope;
  readonly record: WalletAuthMethodRecord;
}): D1PreparedStatementLike {
  return prepareD1WalletAuthMethodWriteStatement(input, false);
}

/** Insert-only auth-method write used when a new factor and its envelope are
 * committed together. A credential collision must abort the enclosing D1
 * batch instead of updating an existing factor's identity. */
function prepareD1WalletAuthMethodInsertStatement(input: {
  readonly database: D1DatabaseLike;
  readonly scope: D1WalletAuthMethodStoreScope;
  readonly record: WalletAuthMethodRecord;
}): D1PreparedStatementLike {
  return prepareD1WalletAuthMethodWriteStatement(input, true);
}

function assertNeverWalletAuthMethod(record: never): never {
  throw new Error(`Unexpected wallet auth method record: ${JSON.stringify(record)}`);
}

/** Reads one method's stored JSON by id; the caller picks the record version to parse. */
async function readD1WalletAuthMethodJsonById(
  database: D1DatabaseLike,
  scope: D1WalletAuthMethodStoreScope,
  walletAuthMethodId: string,
): Promise<unknown> {
  const row = await database
    .prepare(
      `SELECT record_json
           FROM wallet_auth_methods
          WHERE namespace = ?
            AND org_id = ?
            AND project_id = ?
            AND env_id = ?
            AND wallet_auth_method_id = ?
          LIMIT 1`,
    )
    .bind(scope.namespace, scope.orgId, scope.projectId, scope.envId, walletAuthMethodId)
    .first<D1WalletAuthMethodRow>();
  return parseD1JsonColumn(row?.record_json);
}

/** Aborts the enclosing batch when the statement just before it changed no row. */
function prepareD1InsertCasGuardStatement(database: D1DatabaseLike): D1PreparedStatementLike {
  return database.prepare(D1_BATCH_CAS_GUARD_SQL);
}

export class D1WalletAuthMethodStore implements WalletAuthMethodStore, WalletAuthMethodV2Store {
  readonly adapterKind = 'd1';
  private readonly table: D1TenantTable;

  constructor(input: D1WalletAuthMethodStoreOptions) {
    this.table = new D1TenantTable(input, WALLET_AUTH_METHOD_D1_STORE);
  }

  async put(record: WalletAuthMethodRecord): Promise<void> {
    await prepareD1WalletAuthMethodPutStatement({
      database: this.table.database,
      scope: this.table.scope,
      record,
    }).run();
  }

  /**
   * Prepares the insert-only wallet auth-method mutation used by custody
   * linking. The statement intentionally has no conflict handler; the unique
   * credential index is part of the transaction's fail-closed boundary.
   */
  preparePasskeyRegistrationStatements(
    record: WalletAuthMethodRecord,
  ): readonly D1PreparedStatementLike[] {
    if (record.kind !== 'passkey' || record.status !== 'active') {
      throw new Error('Passkey registration statements require an active passkey record');
    }
    const insert = prepareD1WalletAuthMethodInsertStatement({
      database: this.table.database,
      scope: this.table.scope,
      record,
    });
    return [insert, prepareD1InsertCasGuardStatement(this.table.database)];
  }

  async getPasskey(input: {
    rpId: string;
    credentialIdB64u: string;
  }): Promise<WalletAuthMethodRecord | null> {
    const rpId = toOptionalTrimmedString(input.rpId);
    const credentialIdB64u = toOptionalTrimmedString(input.credentialIdB64u);
    if (!rpId || !credentialIdB64u) return null;
    return normalizeWalletAuthMethod(
      await readD1WalletAuthMethodJsonById(
        this.table.database,
        this.table.scope,
        `passkey:${rpId}:${credentialIdB64u}`,
      ),
    );
  }

  async getEmailOtp(input: {
    walletId: string;
    emailHashHex: string;
  }): Promise<WalletAuthMethodRecord | null> {
    const walletId = toOptionalTrimmedString(input.walletId);
    const emailHashHex = toOptionalTrimmedString(input.emailHashHex);
    if (!walletId || !emailHashHex) return null;
    return normalizeWalletAuthMethod(
      await readD1WalletAuthMethodJsonById(
        this.table.database,
        this.table.scope,
        `email_otp:${walletId}:${emailHashHex}`,
      ),
    );
  }

  async listForWallet(input: {
    walletId: string;
    rpId?: string;
  }): Promise<WalletAuthMethodRecord[]> {
    const walletId = toOptionalTrimmedString(input.walletId);
    if (!walletId) return [];
    const rpId = toOptionalTrimmedString(input.rpId);
    const result = await this.table
      .prepare(
        `SELECT record_json
           FROM wallet_auth_methods
          WHERE namespace = ?
            AND org_id = ?
            AND project_id = ?
            AND env_id = ?
            AND wallet_id = ?
            AND (kind = 'email_otp' OR ? = '' OR rp_id = ?)
          ORDER BY created_at_ms ASC`,
        [walletId, rpId, rpId],
      )
      .all<D1WalletAuthMethodRow>();
    const records: WalletAuthMethodRecord[] = [];
    for (const row of result.results || []) {
      const parsed = normalizeWalletAuthMethod(parseD1JsonColumn(row.record_json));
      if (parsed) records.push(parsed);
    }
    return records;
  }

  async putV2(record: WalletAuthMethodRecordV2): Promise<void> {
    await prepareD1WalletAuthMethodV2PutStatement({
      database: this.table.database,
      scope: this.table.scope,
      record,
    }).run();
  }

  async insertActiveV2Atomically(input: {
    readonly record: ActiveWalletAuthMethodRecordV2;
    readonly prerequisiteStatements: readonly D1PreparedStatementLike[];
  }): Promise<boolean> {
    try {
      const statements = [
        ...input.prerequisiteStatements,
        ...this.prepareV2InsertStatements(input.record),
      ];
      const results = await this.table.database.batch<D1ResultLike>(statements);
      return results.length === statements.length && results.every((result) => result.success);
    } catch {
      return false;
    }
  }

  prepareActiveV2SourceGuardStatements(input: {
    readonly walletId: WalletId;
    readonly walletAuthMethodId: WalletAuthMethodId;
    readonly walletAuthorityId: WalletAuthorityId;
    readonly authorityDigestB64u: DigestB64u;
    readonly authorityRevocationEpoch: number;
  }): readonly D1PreparedStatementLike[] {
    if (
      !Number.isSafeInteger(input.authorityRevocationEpoch) ||
      input.authorityRevocationEpoch < 0
    ) {
      throw new Error('Source authority revocation epoch is invalid');
    }
    const sourceCheck = this.table.database
      .prepare(
        `UPDATE wallet_auth_methods
            SET updated_at_ms = updated_at_ms
          WHERE namespace = ? AND org_id = ? AND project_id = ? AND env_id = ?
            AND wallet_auth_method_id = ? AND wallet_id = ?
            AND wallet_authority_id = ? AND status = 'active'
            AND EXISTS (
              SELECT 1
                FROM wallet_authorities AS source_authority
               WHERE source_authority.namespace = ?
                 AND source_authority.org_id = ?
                 AND source_authority.project_id = ?
                 AND source_authority.env_id = ?
                 AND source_authority.authority_id = ?
                 AND source_authority.wallet_id = ?
                 AND source_authority.lifecycle_state = 'active'
                 AND source_authority.authority_digest_b64u = ?
                 AND source_authority.revocation_epoch = ?
            )`,
      )
      .bind(
        this.table.scope.namespace,
        this.table.scope.orgId,
        this.table.scope.projectId,
        this.table.scope.envId,
        String(input.walletAuthMethodId),
        String(input.walletId),
        String(input.walletAuthorityId),
        this.table.scope.namespace,
        this.table.scope.orgId,
        this.table.scope.projectId,
        this.table.scope.envId,
        String(input.walletAuthorityId),
        String(input.walletId),
        String(input.authorityDigestB64u),
        input.authorityRevocationEpoch,
      );
    const guard = this.table.database.prepare(`
      INSERT INTO wallet_authority_cas_guard (guard_id)
      SELECT 1
       WHERE changes() = 0
    `);
    return [sourceCheck, guard];
  }

  /**
   * Aborts the surrounding batch if the authority already holds an active
   * method of this family.
   *
   * Add-auth-method admission answers `already_configured` before a ceremony
   * starts, but an admission read cannot close a race: two ceremonies can pass
   * it concurrently and both insert. The auth-method insert's own guard covers
   * only the allocated method id, and migration `0011` deliberately dropped
   * the Email uniqueness index so linked devices could share one address, so
   * nothing else in the batch enforces this.
   *
   * The idiom is the repo's existing CAS guard read backwards: the sibling
   * SELECT normally matches nothing and the INSERT is a no-op, and when a
   * sibling does exist it inserts `guard_id = 1` into a singleton table and
   * collides, which aborts the batch.
   */
  prepareActiveV2TargetFamilyAbsentGuardStatements(input: {
    readonly walletId: WalletId;
    readonly walletAuthorityId: WalletAuthorityId;
    readonly kind: WalletAuthMethodRecordV2['kind'];
  }): readonly D1PreparedStatementLike[] {
    const guard = this.table.prepare(
      `INSERT INTO wallet_authority_cas_guard (guard_id)
         SELECT 1
          WHERE EXISTS (
            SELECT 1
              FROM wallet_auth_methods
             WHERE namespace = ? AND org_id = ? AND project_id = ? AND env_id = ?
               AND wallet_id = ? AND wallet_authority_id = ?
               AND kind = ? AND status = 'active'
          )`,
      [String(input.walletId), String(input.walletAuthorityId), input.kind],
    );
    return [guard];
  }

  /**
   * Prepares an insert-only active V2 method mutation. A credential or opaque
   * method-id collision stays inside the surrounding transaction boundary.
   */
  prepareV2InsertStatements(
    record: ActiveWalletAuthMethodRecordV2,
  ): readonly D1PreparedStatementLike[] {
    const parsed = normalizeWalletAuthMethodV2(record);
    if (!parsed || parsed.status !== 'active') {
      throw new Error('V2 insert requires an active V2 auth-method record');
    }
    if (!isOpaqueWalletAuthMethodId(parsed.walletAuthMethodId)) {
      throw new Error('V2 insert requires an opaque auth-method id');
    }
    const insert = prepareD1WalletAuthMethodV2PutStatement({
      database: this.table.database,
      scope: this.table.scope,
      record: parsed,
      insertOnly: true,
    });
    return [insert, prepareD1InsertCasGuardStatement(this.table.database)];
  }

  async readByIdV2(input: {
    readonly walletAuthMethodId: WalletAuthMethodId;
  }): Promise<WalletAuthMethodRecordV2 | null> {
    return normalizeWalletAuthMethodV2(
      await readD1WalletAuthMethodJsonById(
        this.table.database,
        this.table.scope,
        String(input.walletAuthMethodId),
      ),
    );
  }

  /** Checks the method record. Session issuance must also check its parent authority. */
  async getActiveVoiceIdV2(input: {
    readonly walletId: WalletId;
    readonly walletAuthMethodId: WalletAuthMethodId;
    readonly walletAuthorityId: WalletAuthorityId;
  }): Promise<ActiveVoiceIdWalletAuthMethodRecordV2 | null> {
    const record = await this.readByIdV2({ walletAuthMethodId: input.walletAuthMethodId });
    if (
      !record ||
      record.kind !== 'voiceid' ||
      record.status !== 'active' ||
      record.walletId !== input.walletId ||
      record.walletAuthorityId !== input.walletAuthorityId
    ) {
      return null;
    }
    return record;
  }

  async getPasskeyV2(input: {
    rpId: string;
    credentialIdB64u: string;
  }): Promise<WalletAuthMethodRecordV2 | null> {
    const rpId = toOptionalTrimmedString(input.rpId);
    const credentialIdB64u = toOptionalTrimmedString(input.credentialIdB64u);
    if (!rpId || !credentialIdB64u) return null;
    const row = await this.table
      .prepare(
        `SELECT record_json
           FROM wallet_auth_methods
          WHERE namespace = ?
            AND org_id = ?
            AND project_id = ?
            AND env_id = ?
            AND kind = 'passkey'
            AND rp_id = ?
            AND credential_id_b64u = ?
          ORDER BY created_at_ms ASC
          LIMIT 1`,
        [rpId, credentialIdB64u],
      )
      .first<D1WalletAuthMethodRow>();
    return normalizeWalletAuthMethodV2(parseD1JsonColumn(row?.record_json));
  }

  async getEmailOtpV2(input: {
    walletId: string;
    emailHashHex: string;
  }): Promise<WalletAuthMethodRecordV2 | null> {
    const walletId = toOptionalTrimmedString(input.walletId);
    const emailHashHex = toOptionalTrimmedString(input.emailHashHex);
    if (!walletId || !emailHashHex) return null;
    const row = await this.table
      .prepare(
        `SELECT record_json
           FROM wallet_auth_methods
          WHERE namespace = ?
            AND org_id = ?
            AND project_id = ?
            AND env_id = ?
            AND kind = 'email_otp'
            AND wallet_id = ?
            AND email_hash_hex = ?
          ORDER BY created_at_ms ASC
          LIMIT 1`,
        [walletId, emailHashHex],
      )
      .first<D1WalletAuthMethodRow>();
    return normalizeWalletAuthMethodV2(parseD1JsonColumn(row?.record_json));
  }

  async listForWalletV2(input: {
    walletId: string;
    walletAuthorityId?: WalletAuthorityId;
    rpId?: string;
  }): Promise<WalletAuthMethodRecordV2[]> {
    const walletId = toOptionalTrimmedString(input.walletId);
    if (!walletId) return [];
    const authorityId = input.walletAuthorityId ? String(input.walletAuthorityId) : '';
    const rpId = toOptionalTrimmedString(input.rpId);
    const result = await this.table
      .prepare(
        `SELECT record_json
           FROM wallet_auth_methods
          WHERE namespace = ?
            AND org_id = ?
            AND project_id = ?
            AND env_id = ?
            AND wallet_id = ?
            AND (? = '' OR wallet_authority_id = ?)
            AND (kind = 'email_otp' OR ? = '' OR rp_id = ?)
          ORDER BY created_at_ms ASC, wallet_auth_method_id ASC`,
        [walletId, authorityId, authorityId, rpId, rpId],
      )
      .all<D1WalletAuthMethodRow>();
    const records: WalletAuthMethodRecordV2[] = [];
    for (const row of result.results || []) {
      const parsed = normalizeWalletAuthMethodV2(parseD1JsonColumn(row.record_json));
      if (parsed) records.push(parsed);
    }
    return records;
  }
}
