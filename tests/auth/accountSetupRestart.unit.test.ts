import { expect, test } from '@playwright/test';
import { isAccountWalletId } from '../../packages/mpc-wallet/src/protocol/registration/registrationIds';
import { createRegistrationSetupOperationId } from '../../packages/mpc-wallet/src/protocol/registration/registrationSetupOperation';
import { parseWalletId } from '../../packages/mpc-wallet/src/protocol/domainIds';
import { requireParsed } from '../../packages/mpc-wallet/src/protocol/passkey-custody/primitives';
import { LocalRegistrationSetupAuthority } from '../../packages/mpc-wallet-server/src/localRegistrationSetupAuthority';
import { CloudflareD1RegistrationCeremonyIntentStore } from '../../packages/mpc-wallet-server/src/router/cloudflare/d1/registration/d1RegistrationCeremonyStore';
import { D1WalletExecutionAuthority } from '../../packages/mpc-wallet-server/src/router/cloudflare/d1/registration/d1WalletExecutionAuthority';
import { executeD1WalletRegistrationSetup } from '../../packages/mpc-wallet-server/src/router/cloudflare/d1/registration/d1WalletRegistrationSetupExecution';
import type { WalletRegistrationSetupInput } from '../../packages/mpc-wallet-server/src/router/domains/walletRegistration/walletRegistrationInputs';
import type { D1DatabaseLike } from '../../packages/mpc-wallet-server/src/storage/tenantRoute';
import { openSignerD1 } from '../fixtures/signer-d1.mjs';

// The wallet of an account has one ID. A setup that stopped, in this browser or in another, must not
// keep the account from a wallet. The home cancels it and restarts with a new ceremony.

const SCOPE = { namespace: 'namespace', orgId: 'org', projectId: 'project', envId: 'dev' };

function newAccountWallet() {
  const id = `acct_${crypto.randomUUID().replaceAll('-', '').slice(0, 22)}`;
  const walletId = requireParsed(parseWalletId(id), 'test');
  expect(isAccountWalletId(walletId)).toBe(true);
  return walletId;
}

function setupInput(
  walletId: string,
  registrationOperationId = createRegistrationSetupOperationId(),
): WalletRegistrationSetupInput {
  return {
    request: {
      completion: 'wallet_session',
      registrationOperationId,
      wallet: { kind: 'provided', walletId },
      signerSelection: {
        kind: 'signer_set',
        signers: [
          {
            kind: 'near_ed25519',
            accountProvisioning: {
              kind: 'implicit_account',
              accountIdSource: 'ed25519_public_key',
            },
            signerSlot: 1,
            participantIds: [1, 2],
            derivationVersion: 1,
          },
        ],
      },
      authMethod: { kind: 'passkey', rpId: 'localhost' },
    },
    orgId: SCOPE.orgId,
    expectedOrigin: 'https://app.example',
    signer: { signJwt: async (subject: string) => `signed:${subject}` },
    runtimePolicyScope: {
      orgId: SCOPE.orgId,
      projectId: SCOPE.projectId,
      envId: SCOPE.envId,
      signingRootVersion: 'v1',
    },
    signingRootId: `${SCOPE.projectId}:${SCOPE.envId}`,
    signingRootVersion: 'v1',
  } as never;
}

type Row = {
  generation: number;
  origin_id: string;
  state: string;
  registration_completion: string;
};

async function openHome() {
  const opened = await openSignerD1();
  const database = opened.database as unknown as D1DatabaseLike;
  const directory = new LocalRegistrationSetupAuthority(database, SCOPE);
  const home = new D1WalletExecutionAuthority(database, SCOPE, directory);
  const store = new CloudflareD1RegistrationCeremonyIntentStore({
    kind: 'partitioned_d1',
    database,
    scope: SCOPE,
    keyPrefix: 'registration:',
  });
  const dependencies = {
    home: { kind: 'direct' },
    reservation: home,
    store,
    ecdsaStrictRegistration: {},
    ed25519Yao: {
      signingWorkerId: 'worker',
      describeRegistrationAdmission: async () => ({
        ok: false,
        status: 503,
        code: 'admission_failed',
        message: 'This runtime describes no admission before its proof',
      }),
    },
    startRegistrationWallets: null,
  } as never;
  return {
    close: opened.close,
    database,
    directory,
    home,
    setup: (input: WalletRegistrationSetupInput) =>
      executeD1WalletRegistrationSetup(input, dependencies),
    async start(input: WalletRegistrationSetupInput): Promise<string> {
      const answer = await executeD1WalletRegistrationSetup(input, dependencies);
      if (!answer.ok) throw new Error(`${answer.code}: ${answer.message}`);
      return answer.registrationCeremonyId;
    },
    row: (walletId: string) =>
      database
        .prepare(
          `SELECT generation, origin_id, state, registration_completion
           FROM wallet_execution_generations WHERE wallet_id = ?`,
        )
        .bind(walletId)
        .first<Row>(),
    run: (sql: string, ...values: unknown[]) =>
      database
        .prepare(sql)
        .bind(...values)
        .run(),
  };
}

let home: Awaited<ReturnType<typeof openHome>>;

test.beforeAll(async () => {
  home = await openHome();
});

test.afterAll(async () => {
  await home.close();
});

const ESTABLISH = `UPDATE wallet_execution_generations
  SET state = 'active', registration_completion = 'established' WHERE wallet_id = ?`;

test('a new setup of an account replaces the setup that did not finish', async () => {
  const walletId = newAccountWallet();
  const first = setupInput(walletId);
  const left = await home.start(first);
  expect(await home.row(walletId)).toMatchObject({ generation: 1, origin_id: left });
  // A retry of the same request is the same setup.
  expect(await home.start(first)).toBe(left);

  const second = setupInput(walletId);
  const current = await home.start(second);
  expect(current).not.toBe(left);
  expect(await home.row(walletId)).toEqual({
    generation: 1,
    origin_id: current,
    state: 'registering',
    registration_completion: 'pending',
  });
  expect(await home.home.admitHome({ walletId, ceremonyId: current })).toEqual({
    ok: true,
    purpose: 'registration',
    ownershipGeneration: 1,
  });
  // The old ceremony is closed: it is not admitted, and its records do not change.
  expect(await home.home.admitHome({ walletId, ceremonyId: left })).toMatchObject({ ok: false });
  await expect(
    home.run(
      `UPDATE registration_ceremony_records SET version = version + 1
       WHERE json_extract(record_json, '$.registrationCeremonyId') = ?`,
      left,
    ),
  ).rejects.toThrow('registration_cancelled');
  await home.run(
    `UPDATE registration_ceremony_records SET version = version + 1
     WHERE json_extract(record_json, '$.registrationCeremonyId') = ?`,
    current,
  );
});

test('a wallet that exists is not replaced, also before its directory knows it', async () => {
  const walletId = newAccountWallet();
  const ceremonyId = await home.start(setupInput(walletId));
  await home.run(ESTABLISH, walletId);
  const refusal = { ok: false, code: 'wallet_conflict' };
  expect(await home.setup(setupInput(walletId))).toMatchObject(refusal);
  expect(await home.row(walletId)).toMatchObject({ generation: 1, origin_id: ceremonyId });
  // The refused setup cancelled nothing in the directory.
  const session = { kind: 'none' } as const;
  const established = { walletId, ceremonyId, outcome: 'established', session } as const;
  expect(await home.directory.complete(established)).toEqual({ ok: true });
  expect(await home.setup(setupInput(walletId))).toMatchObject(refusal);
  expect(await home.row(walletId)).toMatchObject({ generation: 1, state: 'active' });
});

test('a kept ceremony is not replaced, also when its record is gone', async () => {
  const walletId = newAccountWallet();
  const ceremonyId = await home.start(setupInput(walletId));
  const key = { walletId, ceremonyId };
  // The batch that admits a NEAR key or commits the wallet holds these statements.
  await home.database.batch([...home.home.prepareKeep(key)]);
  await home.database.batch([...home.home.prepareKeep(key)]);
  const refusal = { ok: false, code: 'wallet_conflict' };
  expect(await home.setup(setupInput(walletId))).toMatchObject(refusal);
  await home.run(
    `DELETE FROM registration_ceremony_records WHERE record_scope = 'ceremony'
       AND json_extract(record_json, '$.registrationCeremonyId') = ?`,
    ceremonyId,
  );
  expect(await home.setup(setupInput(walletId))).toMatchObject(refusal);
  expect(await home.row(walletId)).toMatchObject({ origin_id: ceremonyId, state: 'registering' });
  // Also the cancellation of a refused proof gives the home to no other ceremony.
  expect(await home.home.cancel(key)).toEqual({ ok: true });
  expect(await home.setup(setupInput(walletId))).toMatchObject({ ok: false });
  expect(await home.row(walletId)).toMatchObject({ origin_id: ceremonyId, state: 'retired' });
});

test('a ceremony that is replaced can get no key and commit no wallet', async () => {
  const walletId = newAccountWallet();
  const ceremonyId = await home.start(setupInput(walletId));
  // Its proof alone does not keep it.
  await home.run(
    `UPDATE registration_ceremony_records SET version = version + 1
     WHERE record_scope = 'ceremony'
       AND json_extract(record_json, '$.registrationCeremonyId') = ?`,
    ceremonyId,
  );
  const current = await home.start(setupInput(walletId));
  // A batch of the old ceremony fails as a whole.
  const written = home.database
    .prepare(`UPDATE registration_ceremony_records SET updated_at_ms = 1 WHERE record_id LIKE ?`)
    .bind(`%${current}`);
  const keep = home.home.prepareKeep({ walletId, ceremonyId });
  await expect(home.database.batch([written, ...keep])).rejects.toThrow(/UNIQUE constraint/);
  await home.database.batch([...home.home.prepareKeep({ walletId, ceremonyId: current })]);
  // A wallet with an ID of its own has nothing to keep.
  const named = requireParsed(parseWalletId('brave-fox-abc234'), 'test');
  expect(home.home.prepareKeep({ walletId: named, ceremonyId })).toEqual([]);
});

test('a late request of a replaced setup replaces nothing', async () => {
  const walletId = newAccountWallet();
  const first = setupInput(walletId);
  await home.start(first);
  const second = setupInput(walletId);
  const current = await home.start(second);
  const replaced = { ok: false, code: 'registration_cancelled' };
  expect(await home.setup(first)).toMatchObject(replaced);
  expect(await home.setup(first)).toMatchObject(replaced);
  expect(await home.start(second)).toBe(current);
  expect(await home.row(walletId)).toMatchObject({ origin_id: current, state: 'registering' });
  // The user of the first browser starts again, on purpose.
  expect(await home.start(setupInput(walletId))).not.toBe(current);
});

test('a refusal names no ceremony, and the setup of another kind of wallet is left alone', async () => {
  const walletId = newAccountWallet();
  await home.start(setupInput(walletId));
  const held = await home.directory.reserve(setupInput(walletId));
  expect(held).toMatchObject({ ok: false, unfinished: { walletId } });
  const raced = new D1WalletExecutionAuthority(home.database, SCOPE, {
    reserve: async () => held,
    admitHome: () => Promise.reject(new Error('unused')),
    complete: async () => ({ ok: true }),
  });
  expect(await raced.reserve(setupInput(walletId))).toEqual({
    ok: false,
    code: 'wallet_conflict',
    message: expect.any(String),
  });

  // A record of a wallet with its own ID, from before the operation was part of it.
  const operationId = createRegistrationSetupOperationId();
  const named = setupInput('brave-fox-abc234', operationId);
  const reserved = await home.directory.reserve(named);
  await home.run(
    `UPDATE registration_ceremony_records
     SET record_json = json_remove(record_json, '$.operationId')
     WHERE record_scope LIKE '%setup-reservation' AND record_id LIKE ?`,
    `%${operationId}`,
  );
  expect(await home.directory.reserve(named)).toEqual(reserved);
});

test('a setup that stopped before its home row is replaced, and cannot reserve it later', async () => {
  const walletId = newAccountWallet();
  const first = setupInput(walletId);
  const stopped = await home.directory.reserve(first);
  if (!stopped.ok) throw new Error(stopped.code);
  expect(await home.row(walletId)).toBeNull();
  const current = await home.start(setupInput(walletId));
  expect(await home.row(walletId)).toMatchObject({ generation: 1, origin_id: current });
  await expect(
    home.run(
      `INSERT INTO wallet_execution_generations
        (namespace, org_id, project_id, env_id, wallet_id, generation, origin, origin_id, state)
       VALUES (?, ?, ?, ?, 'acct_other', 1, 'registration', ?, 'registering')`,
      SCOPE.namespace,
      SCOPE.orgId,
      SCOPE.projectId,
      SCOPE.envId,
      stopped.reservation.ceremonyId,
    ),
  ).rejects.toThrow('registration_cancelled');
});

test('setups of one account at the same time leave one open ceremony', async () => {
  const walletId = newAccountWallet();
  const answers = await Promise.all(
    Array.from({ length: 4 }, () => home.setup(setupInput(walletId))),
  );
  for (const answer of answers) {
    if (!answer.ok) expect(['wallet_conflict', 'registration_cancelled']).toContain(answer.code);
  }
  const ceremonies = answers.flatMap((answer) =>
    answer?.ok ? [answer.registrationCeremonyId] : [],
  );
  const row = await home.row(walletId);
  expect(row).toMatchObject({ state: 'registering', registration_completion: 'pending' });
  const admitted = await Promise.all(
    ceremonies.map((ceremonyId) => home.home.admitHome({ walletId, ceremonyId })),
  );
  expect(admitted.filter((admission) => admission.ok)).toHaveLength(1);
});

test('only a cancelled registration of an account restarts, and no ceremony comes back', async () => {
  const restart = `UPDATE wallet_execution_generations
    SET generation = ?, origin_id = ?, state = 'registering', registration_completion = 'pending'
    WHERE wallet_id = ?`;
  const cancel = `UPDATE wallet_execution_generations
    SET state = 'retired', registration_completion = 'cancelled' WHERE wallet_id = ?`;
  const insert = `INSERT INTO wallet_execution_generations
    (namespace, org_id, project_id, env_id, wallet_id, generation, origin, origin_id, state)
    VALUES ('namespace', 'org', 'project', 'dev', ?, 1, 'registration', ?, 'registering')`;
  const named = 'brave-fox-abc234';
  await home.run(insert, named, 'wrc_named');
  await home.run(cancel, named);
  await expect(home.run(restart, 1, 'wrc_named_2', named)).rejects.toThrow(/conflicts/);

  const walletId = newAccountWallet();
  await home.run(insert, walletId, 'wrc_account');
  await expect(home.run(restart, 1, 'wrc_account_2', walletId)).rejects.toThrow(/conflicts/);
  await home.run(cancel, walletId);
  await expect(home.run(restart, 2, 'wrc_account_2', walletId)).rejects.toThrow(/conflicts/);
  await expect(home.run(restart, 1, 'wrc_account', walletId)).rejects.toThrow(/conflicts/);
  await home.run(restart, 1, 'wrc_account_2', walletId);
  await home.run(cancel, walletId);
  await expect(home.run(restart, 1, 'wrc_account', walletId)).rejects.toThrow(
    'registration_cancelled',
  );
  await home.run(restart, 1, 'wrc_account_3', walletId);
  expect(await home.row(walletId)).toMatchObject({ generation: 1, origin_id: 'wrc_account_3' });
});
