import { expect, test } from '@playwright/test';
import { base64UrlEncode } from '@shared/utils/base64';
import { deriveWebAuthnAuthenticatorDeviceInfo } from '@protocol/webauthnDeviceInfo';
import type { D1DatabaseLike } from '../../../packages/mpc-wallet-server/src/storage/tenantRoute';
import { prepareD1TenantStatement } from '../../../packages/mpc-wallet-server/src/core/d1TenantStore';
import {
  D1WalletAuthMethodStore,
  prepareD1WalletAuthMethodPutStatement,
  prepareD1WalletAuthMethodV2PutStatement,
} from '../../../packages/mpc-wallet-server/src/core/d1WalletAuthMethodStore';
import { CloudflareD1EmailOtpEnrollmentStore } from '../../../packages/mpc-wallet-server/src/router/cloudflare/d1/emailOtp/d1EmailOtpEnrollmentStore';
import { D1WalletExecutionAuthority } from '../../../packages/mpc-wallet-server/src/router/cloudflare/d1/registration/d1WalletExecutionAuthority';
import { createCloudflareD1VersionedJsonRecordStore } from '../../../packages/mpc-wallet-server/src/router/cloudflare/d1/versionedJson/d1VersionedJsonRecordStore';
import { prepareD1WalletAuthorityPutStatement } from '../../../packages/mpc-wallet-server/src/router/cloudflare/d1/wallet/d1WalletAuthorityStore';
import { CloudflareD1WebAuthnStore } from '../../../packages/mpc-wallet-server/src/router/cloudflare/d1/webauthn/d1WebAuthnStore';
import { openAuthD1, openSignerD1 } from '../../fixtures/signer-d1.mjs';
import { AuthStore, type AuthDatabase } from '../../../packages/auth/src/worker/store';
import { copyWalletMethodsToAuth } from '../../../packages/host/src/migration/copyWalletMethodsToAuth';
import { sha256HexUtf8 } from '@shared/utils/digests';
import { seedExecutionGeneration } from '../../e2e/execution-generation.scenario.mjs';
import {
  RECORDS_EMAIL_HASH_HEX,
  RECORDS_RP_ID,
  RECORDS_WALLET_ID,
  authMethodRecordsV2,
  credentialId,
  recordsAuthority,
} from './authMethodRecords';
import { committedRecordFixture, readRecordFixture } from './recordFixtures';

/* D1 rows of the auth tables, as today's writers make them. The new Auth Worker must read
   these rows, or its migration must convert them. Areas 3.12 to 3.14 of the audit. */

const SCOPE = {
  namespace: 'conformance-records',
  orgId: 'conformance-org',
  projectId: 'conformance-project',
  envId: 'test',
} as const;
const WALLET_ID = RECORDS_WALLET_ID;
const RP_ID = RECORDS_RP_ID;
const USER_AGENT =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
/** Far in the future, so that a consume from the fixture is never expired. */
const CHALLENGE_EXPIRES_AT_MS = 4_102_444_800_000;

/** The tables that hold auth records, with the columns that a reader uses. */
const AUTH_TABLES = {
  wallet_auth_methods: 'SELECT * FROM wallet_auth_methods ORDER BY wallet_auth_method_id',
  webauthn_authenticators: 'SELECT * FROM webauthn_authenticators ORDER BY credential_id_b64u',
  webauthn_credential_bindings:
    'SELECT * FROM webauthn_credential_bindings ORDER BY credential_id_b64u',
  webauthn_challenges: 'SELECT * FROM webauthn_challenges ORDER BY challenge_id',
  email_otp_wallet_enrollments: 'SELECT * FROM email_otp_wallet_enrollments ORDER BY wallet_id',
  // created_at_ms and updated_at_ms are the database clock, not record content.
  router_ab_yao_versioned_json_records:
    'SELECT namespace, org_id, project_id, env_id, record_key, version, record_json FROM router_ab_yao_versioned_json_records ORDER BY record_key',
} as const;
type AuthTable = keyof typeof AUTH_TABLES;
type AuthTableRows = Record<AuthTable, Record<string, unknown>[]>;

async function openAuthorityDatabase() {
  const runtime = await openSignerD1();
  const { authority } = await recordsAuthority;
  await seedExecutionGeneration({
    api: { D1WalletExecutionAuthority },
    database: runtime.database,
    scope: SCOPE,
    walletId: authority.walletId,
  });
  await prepareD1WalletAuthorityPutStatement({
    database: runtime.database,
    scope: SCOPE,
    authority,
  }).run();
  return runtime;
}

function webAuthnStore(database: D1DatabaseLike): CloudflareD1WebAuthnStore {
  return new CloudflareD1WebAuthnStore({ database, ...SCOPE });
}

function enrollmentStore(database: D1DatabaseLike): CloudflareD1EmailOtpEnrollmentStore {
  return new CloudflareD1EmailOtpEnrollmentStore({
    prepare: (sql, values) => prepareD1TenantStatement(database, SCOPE, sql, values),
  });
}

function versionedRecords(database: D1DatabaseLike) {
  return createCloudflareD1VersionedJsonRecordStore<Record<string, string>>({
    database,
    scope: SCOPE,
    encode: (value) => value,
    parse: (raw) => (raw && typeof raw === 'object' ? (raw as Record<string, string>) : null),
    keyPrefix: 'conformance-records',
  });
}

async function writeAuthRecords(database: D1DatabaseLike): Promise<void> {
  const { authMethod } = await recordsAuthority;
  await database.batch(
    (await authMethodRecordsV2(authMethod)).map((record) =>
      prepareD1WalletAuthMethodV2PutStatement({ database, scope: SCOPE, record }),
    ),
  );
  const webauthn = webAuthnStore(database);
  await webauthn.writeAuthenticator({
    userId: WALLET_ID,
    record: {
      credentialIdB64u: authMethod.credentialIdB64u,
      credentialPublicKeyB64u: authMethod.credentialPublicKeyB64u,
      counter: 0,
      createdAtMs: 100,
      updatedAtMs: 200,
      deviceInfo: deriveWebAuthnAuthenticatorDeviceInfo({
        userAgent: USER_AGENT,
        aaguid: 'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4',
        backedUp: true,
        transports: ['internal', 'hybrid'],
      }),
    },
  });
  // A binding before the Ed25519 signer settles, and one after it.
  const binding = {
    version: 'webauthn_credential_binding_v1',
    rpId: RP_ID,
    userId: WALLET_ID,
    createdAtMs: 100,
    updatedAtMs: 200,
  } as const;
  await (
    await webauthn.prepareCredentialBindingInsertStatement({
      ...binding,
      credentialIdB64u: authMethod.credentialIdB64u,
    })
  ).run();
  await (
    await webauthn.prepareCredentialBindingInsertStatement({
      ...binding,
      credentialIdB64u: credentialId(44),
      nearAccountId: 'conformance.testnet',
      nearEd25519SigningKeyId: 'near-ed25519-key:conformance',
      signerSlot: 1,
      publicKey: `ed25519:${'1'.repeat(44)}`,
    })
  ).run();
  await webauthn.updateAuthenticatorCounter({
    userId: WALLET_ID,
    credentialIdB64u: authMethod.credentialIdB64u,
    newCounter: 3,
    updatedAtMs: 250,
  });
  const challenge = { createdAtMs: 100, expiresAtMs: CHALLENGE_EXPIRES_AT_MS } as const;
  await webauthn.writeChallenge({
    ...challenge,
    challengeId: 'challenge:conformance-login',
    challengeKind: 'login',
    record: {
      ...challenge,
      version: 'webauthn_login_challenge_v1',
      challengeId: 'challenge:conformance-login',
      userId: authMethod.walletId,
      rpId: RP_ID,
      challengeB64u: base64UrlEncode(new Uint8Array(32).fill(45)),
    },
  });
  await webauthn.writeChallenge({
    ...challenge,
    challengeId: 'challenge:conformance-sync',
    challengeKind: 'sync',
    record: {
      ...challenge,
      version: 'webauthn_sync_challenge_v1',
      challengeId: 'challenge:conformance-sync',
      rpId: RP_ID,
      challengeB64u: base64UrlEncode(new Uint8Array(32).fill(46)),
    },
  });
  // An enrollment row as the code makes it: for each Email OTP method the server keeps the
  // factor nonce and the wrapped factor, never the factor itself.
  await enrollmentStore(database).putEnrollment({
    version: 'email_otp_wallet_enrollment_v1',
    walletId: WALLET_ID,
    providerUserId: 'provider-user:conformance',
    orgId: SCOPE.orgId,
    verifiedEmail: 'owner@example.test',
    enrollmentId: `email-enrollment:${WALLET_ID}`,
    enrollmentVersion: '1',
    enrollmentSealKeyVersion: 'seal-v1',
    unlockKeyVersion: 'unlock-v1',
    factors: [
      {
        walletAuthMethodId: 'wallet-auth-method:conformance-email',
        factorNonceB64u: base64UrlEncode(new Uint8Array(32).fill(46)),
        wrappedFactorB64u: base64UrlEncode(new Uint8Array(48).fill(47)),
        clientUnlockPublicKeyB64u: base64UrlEncode(new Uint8Array(65).fill(4)),
        createdAtMs: 100,
      },
    ],
    createdAtMs: 100,
    updatedAtMs: 200,
  });
  const versioned = versionedRecords(database);
  await versioned.put('envelope:first', { state: 'sealed' }, null);
  await versioned.put('envelope:first', { state: 'resealed' }, '1');
  await versioned.put('envelope:second', { state: 'sealed' }, null);
}

async function readAuthTableRows(database: D1DatabaseLike): Promise<AuthTableRows> {
  const rows: Partial<AuthTableRows> = {};
  for (const [table, sql] of Object.entries(AUTH_TABLES) as [AuthTable, string][]) {
    rows[table] = [...((await database.prepare(sql).all()).results ?? [])] as Record<
      string,
      unknown
    >[];
  }
  return rows as AuthTableRows;
}

async function insertAuthTableRows(database: D1DatabaseLike, rows: AuthTableRows): Promise<void> {
  for (const [table, tableRows] of Object.entries(rows)) {
    for (const row of tableRows) {
      const columns = Object.keys(row);
      await database
        .prepare(
          `INSERT INTO ${table} (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`,
        )
        .bind(...columns.map((column) => row[column]))
        .run();
    }
  }
}

test('today writes the D1 auth rows of the committed fixture', async () => {
  const runtime = await openAuthorityDatabase();
  try {
    await writeAuthRecords(runtime.database);
    const written = await readAuthTableRows(runtime.database);
    expect(written).toEqual(await committedRecordFixture('d1-auth-rows', written));
  } finally {
    await runtime.close();
  }
});

test('today reads each D1 auth row of the committed fixture', async () => {
  const fixture = await readRecordFixture<AuthTableRows>('d1-auth-rows');
  const runtime = await openAuthorityDatabase();
  try {
    const database = runtime.database;
    await insertAuthTableRows(database, fixture);
    const { authMethod } = await recordsAuthority;
    const methods = new D1WalletAuthMethodStore({ database, ...SCOPE });
    const expected = await authMethodRecordsV2(authMethod);
    expect(await methods.listForWalletV2({ walletId: WALLET_ID })).toEqual(
      expect.arrayContaining(expected),
    );
    for (const record of expected) {
      expect(await methods.readByIdV2({ walletAuthMethodId: record.walletAuthMethodId })).toEqual(
        record,
      );
    }
    expect(
      await methods.getPasskeyV2({ rpId: RP_ID, credentialIdB64u: authMethod.credentialIdB64u }),
    ).toEqual(authMethod);
    expect(
      await methods.getEmailOtpV2({ walletId: WALLET_ID, emailHashHex: RECORDS_EMAIL_HASH_HEX }),
    ).toMatchObject({ kind: 'email_otp', status: 'active' });
    expect(
      await methods.getActiveVoiceIdV2({
        walletId: authMethod.walletId,
        walletAuthMethodId: expected[4]!.walletAuthMethodId,
        walletAuthorityId: authMethod.walletAuthorityId,
      }),
    ).toEqual(expected[4]);

    const webauthn = webAuthnStore(database);
    expect(
      await webauthn.readAuthenticator({
        userId: WALLET_ID,
        credentialIdB64u: authMethod.credentialIdB64u,
      }),
    ).toMatchObject({ counter: 3, updatedAtMs: 250, deviceInfo: { synced: true } });
    const bindings = await webauthn.readBindingRows({ userId: WALLET_ID, rpId: RP_ID });
    expect(bindings.map((binding) => binding.signerSlot ?? null).sort()).toEqual([1, null]);
    expect(await webauthn.readBindingByCredentialId(authMethod.credentialIdB64u)).toMatchObject({
      userId: WALLET_ID,
      rpId: RP_ID,
    });
    expect(await webauthn.consumeLoginChallenge('challenge:conformance-login')).toMatchObject({
      userId: WALLET_ID,
    });
    expect(
      await webauthn.consumeSyncChallenge('challenge:conformance-sync', authMethod.credentialIdB64u),
    ).toMatchObject({ ok: true, record: { rpId: RP_ID } });

    expect(await enrollmentStore(database).readEnrollment(WALLET_ID)).toMatchObject({
      walletId: WALLET_ID,
      enrollmentId: `email-enrollment:${WALLET_ID}`,
      verifiedEmail: 'owner@example.test',
    });
    const versioned = versionedRecords(database);
    expect(await versioned.read('envelope:first')).toEqual({
      kind: 'present',
      value: { state: 'resealed' },
      version: '2',
    });
    expect((await versioned.listByKeyPrefix('envelope:')).map((entry) => entry.key)).toEqual([
      'envelope:first',
      'envelope:second',
    ]);
  } finally {
    await runtime.close();
  }
});

/* The table holds only V2 rows since migration 0084: the V1 writer that the older
   registration surface still exports is refused by the table's checks. */
test('the D1 method table refuses a V1 method row', async () => {
  const runtime = await openAuthorityDatabase();
  try {
    const { authMethod } = await recordsAuthority;
    await expect(
      prepareD1WalletAuthMethodPutStatement({
        database: runtime.database,
        scope: SCOPE,
        record: {
          version: 'wallet_auth_method_v1',
          kind: 'passkey',
          status: 'active',
          walletId: authMethod.walletId,
          rpId: authMethod.rpId,
          credentialIdB64u: authMethod.credentialIdB64u,
          credentialPublicKeyB64u: authMethod.credentialPublicKeyB64u,
          counter: 0,
          createdAtMs: 100,
          updatedAtMs: 200,
        },
      }).run(),
    ).rejects.toThrow();
  } finally {
    await runtime.close();
  }
});

// The copy of the wallet's sign-in records into the database of the Auth Worker (the migration
// of the plan, Section 6): the account ID is the wallet ID, and each method keeps its ID.
test('the fixture rows copy into the auth database with the same IDs, and the counts match', async () => {
  const fixture = await readRecordFixture<AuthTableRows>('d1-auth-rows');
  const source = await openAuthorityDatabase();
  const target = await openAuthD1();
  try {
    await insertAuthTableRows(source.database, fixture);
    const copy = () =>
      copyWalletMethodsToAuth({
        source: source.database,
        target: target.database as unknown as AuthDatabase,
        namespace: SCOPE.namespace,
      });
    const report = await copy();
    // The fixture has an active passkey, an active VoiceID method, a revoked passkey, an email
    // method whose digest is not that of the enrolled address, and a pending passkey. It has no
    // wallet row: the account of the methods comes from the methods.
    expect(report).toMatchObject({
      wallets: 0,
      accounts: 0,
      sourceMethods: 4,
      authMethods: 4,
      pendingMethods: 1,
      emailMethodsWithoutAddress: ['wallet-auth-method:conformance-email-otp'],
      complete: true,
    });
    expect(await copy()).toEqual(report);
    // Another region's signer database writes into the same scope. Its copy counts only its
    // own records, so the records of the first copy do not make it fail.
    const otherRegion = await openAuthorityDatabase();
    try {
      expect(
        await copyWalletMethodsToAuth({
          source: otherRegion.database,
          target: target.database as unknown as AuthDatabase,
          namespace: SCOPE.namespace,
        }),
      ).toMatchObject({ wallets: 0, accounts: 0, sourceMethods: 0, authMethods: 0, complete: true });
    } finally {
      await otherRegion.close();
    }

    const store = new AuthStore(target.database as unknown as AuthDatabase, {
      orgId: SCOPE.orgId,
      projectId: SCOPE.projectId,
      envId: SCOPE.envId,
    });
    const { authMethod } = await recordsAuthority;
    const methods = await store.activeMethodsOfAccount(WALLET_ID);
    expect(methods.map((method) => [method.kind, method.methodId]).sort()).toEqual([
      ['passkey', authMethod.walletAuthMethodId],
      ['voiceid', 'wallet-auth-method:conformance-voiceid'],
    ]);
    // The auth record holds the key that the wallet's method record holds.
    const [passkey] = await store.activeMethodsByIdentifier('passkey', authMethod.credentialIdB64u);
    expect(passkey).toMatchObject({
      accountId: WALLET_ID,
      rpId: RP_ID,
      publicKeyB64u: authMethod.credentialPublicKeyB64u,
    });
    const counts = await target.database
      .prepare(
        `SELECT (SELECT COUNT(*) FROM auth_accounts) AS accounts,
           (SELECT COUNT(*) FROM auth_methods WHERE status = 'active') AS active,
           (SELECT COUNT(*) FROM auth_methods WHERE status = 'revoked') AS revoked`,
      )
      .first();
    expect(counts).toEqual({ accounts: 1, active: 2, revoked: 2 });

    // The wallet revoked a method after an earlier copy, so auth has it active. The next copy
    // revokes it there.
    const activePasskeys = `SELECT method_id FROM auth_methods
      WHERE kind = 'passkey' AND status = 'active'`;
    await target.database
      .prepare(
        `UPDATE auth_methods SET status = 'active', revoked_at_ms = NULL WHERE kind = 'passkey'`,
      )
      .run();
    expect((await target.database.prepare(activePasskeys).all()).results).toHaveLength(2);
    expect(await copy()).toEqual(report);
    expect((await target.database.prepare(activePasskeys).all()).results).toEqual([
      { method_id: authMethod.walletAuthMethodId },
    ]);
  } finally {
    await source.close();
    await target.close();
  }
});

test('an email method is copied with the enrolled address when the digests agree', async () => {
  const fixture = await readRecordFixture<AuthTableRows>('d1-auth-rows');
  const [enrollment] = fixture.email_otp_wallet_enrollments;
  const email = String(enrollment?.verified_email);
  const emailHashHex = await sha256HexUtf8(email);
  // The fixture's method names a placeholder digest. Give it the digest of the address.
  for (const method of fixture.wallet_auth_methods) {
    if (method.kind !== 'email_otp') continue;
    method.email_hash_hex = emailHashHex;
    method.auth_identifier_key = emailHashHex;
    method.record_json = JSON.stringify({ ...JSON.parse(String(method.record_json)), emailHashHex });
  }
  const source = await openAuthorityDatabase();
  const target = await openAuthD1();
  try {
    await insertAuthTableRows(source.database, fixture);
    const report = await copyWalletMethodsToAuth({
      source: source.database,
      target: target.database as unknown as AuthDatabase,
      namespace: SCOPE.namespace,
    });
    expect(report).toMatchObject({ emailMethodsWithoutAddress: [], complete: true });
    const store = new AuthStore(target.database as unknown as AuthDatabase, {
      orgId: SCOPE.orgId,
      projectId: SCOPE.projectId,
      envId: SCOPE.envId,
    });
    expect(await store.activeMethodsByIdentifier('email_otp', emailHashHex)).toMatchObject([
      { accountId: WALLET_ID, email, methodId: 'wallet-auth-method:conformance-email-otp' },
    ]);
  } finally {
    await source.close();
    await target.close();
  }
});
