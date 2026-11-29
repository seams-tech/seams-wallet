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
// keep the account from a wallet. The home cancels it and restarts with a new ceremony, at the next
// ownership generation. Each generation has its own custody objects.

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
    generation: 2,
    origin_id: current,
    state: 'registering',
    registration_completion: 'pending',
  });
  const admitted = { ok: true, purpose: 'registration', ownershipGeneration: 2 };
  const key = { walletId, ceremonyId: current };
  expect(await home.home.admitHome(key)).toEqual(admitted);
  expect(await home.directory.admitHome(key)).toEqual(admitted);
  // A retry of the new setup is the same setup at the same generation.
  expect(await home.start(second)).toBe(current);
  expect(await home.row(walletId)).toMatchObject({ generation: 2, origin_id: current });
  // The old ceremony is closed: it is not admitted, and its records do not change.
  expect(await home.home.admitHome({ walletId, ceremonyId: left })).toMatchObject({
    ok: false,
    code: 'registration_cancelled',
  });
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

test('a committed wallet is not replaced, also when its ceremony has no record', async () => {
  const walletId = newAccountWallet();
  const ceremonyId = await home.start(setupInput(walletId));
  const key = { walletId, ceremonyId };
  // The batch that commits the wallet holds these statements. The home becomes active after it.
  await home.database.batch([...home.home.prepareWalletCommit(key)]);
  await home.database.batch([...home.home.prepareWalletCommit(key)]);
  const refusal = { ok: false, code: 'wallet_conflict' };
  expect(await home.setup(setupInput(walletId))).toMatchObject(refusal);
  await home.run(
    `DELETE FROM registration_ceremony_records WHERE record_scope = 'ceremony'
       AND json_extract(record_json, '$.registrationCeremonyId') = ?`,
    ceremonyId,
  );
  expect(await home.setup(setupInput(walletId))).toMatchObject(refusal);
  // Also the cancellation of a refused proof changes nothing.
  await expect(home.home.cancel(key)).rejects.toThrow(/UNIQUE constraint/);
  expect(await home.row(walletId)).toEqual({
    generation: 1,
    origin_id: ceremonyId,
    state: 'registering',
    registration_completion: 'established',
  });
});

test('the batch of a replaced ceremony commits no wallet', async () => {
  const walletId = newAccountWallet();
  const ceremonyId = await home.start(setupInput(walletId));
  // Its proof and its NEAR key do not keep it.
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
  const commit = home.home.prepareWalletCommit({ walletId, ceremonyId });
  await expect(home.database.batch([written, ...commit])).rejects.toThrow(/UNIQUE constraint/);
  expect(await home.row(walletId)).toMatchObject({ registration_completion: 'pending' });
  await home.database.batch([...home.home.prepareWalletCommit({ walletId, ceremonyId: current })]);
  // A wallet with an ID of its own can be replaced by nothing.
  const named = requireParsed(parseWalletId('brave-fox-abc234'), 'test');
  expect(home.home.prepareWalletCommit({ walletId: named, ceremonyId })).toEqual([]);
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
  expect(await home.row(walletId)).toMatchObject({ generation: 3 });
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

test('a used operation ID with another wallet is a request conflict and reserves nothing', async () => {
  const walletId = newAccountWallet();
  const operationId = createRegistrationSetupOperationId();
  const ceremonyId = await home.start(setupInput(walletId, operationId));
  const otherAccount = newAccountWallet();
  const named = requireParsed(parseWalletId('quiet-owl-xyz234'), 'test');
  for (const other of [otherAccount, named]) {
    const changed = setupInput(other, operationId);
    expect(await home.directory.reserve(changed)).toMatchObject({
      ok: false,
      code: 'request_conflict',
    });
    expect(await home.setup(changed)).toMatchObject({ ok: false, code: 'request_conflict' });
    expect(await home.row(other)).toBeNull();
  }
  const reservations = await home.database
    .prepare(
      `SELECT record_id FROM registration_ceremony_records
       WHERE record_scope LIKE '%setup-reservation' AND (record_id LIKE ? OR record_id LIKE ?)`,
    )
    .bind(`%${otherAccount}`, `%${operationId}`)
    .all();
  expect(reservations.results).toEqual([]);
  // The other account's first setup is new, and the first setup is unchanged.
  expect(await home.directory.reserve(setupInput(otherAccount))).toMatchObject({
    ok: true,
    lifecycle: 'reserved',
    ownershipGeneration: 1,
  });
  expect(await home.start(setupInput(walletId, operationId))).toBe(ceremonyId);
  expect(await home.row(walletId)).toMatchObject({ generation: 1, origin_id: ceremonyId });
});

test('a setup that stopped before its home row is replaced, and cannot reserve it later', async () => {
  const walletId = newAccountWallet();
  const first = setupInput(walletId);
  const stopped = await home.directory.reserve(first);
  if (!stopped.ok) throw new Error(stopped.code);
  expect(await home.row(walletId)).toBeNull();
  const current = await home.start(setupInput(walletId));
  expect(await home.row(walletId)).toMatchObject({ generation: 2, origin_id: current });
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
  await expect(home.run(restart, 2, 'wrc_named_2', named)).rejects.toThrow(/conflicts/);

  const walletId = newAccountWallet();
  await home.run(insert, walletId, 'wrc_account');
  await expect(home.run(restart, 2, 'wrc_account_2', walletId)).rejects.toThrow(/conflicts/);
  await home.run(cancel, walletId);
  // Only the next generation, and only with another ceremony.
  await expect(home.run(restart, 1, 'wrc_account_2', walletId)).rejects.toThrow(/conflicts/);
  await expect(home.run(restart, 3, 'wrc_account_2', walletId)).rejects.toThrow(/conflicts/);
  await expect(home.run(restart, 2, 'wrc_account', walletId)).rejects.toThrow(/conflicts/);
  await home.run(restart, 2, 'wrc_account_2', walletId);
  const move = 'UPDATE wallet_execution_generations SET generation = 3 WHERE wallet_id = ?';
  await expect(home.run(move, walletId)).rejects.toThrow(/conflicts/);
  await home.run(cancel, walletId);
  await expect(home.run(restart, 3, 'wrc_account', walletId)).rejects.toThrow(
    'registration_cancelled',
  );
  await home.run(restart, 3, 'wrc_account_3', walletId);
  expect(await home.row(walletId)).toMatchObject({ generation: 3, origin_id: 'wrc_account_3' });
  // An established wallet never restarts.
  await home.run(ESTABLISH, walletId);
  await expect(home.run(restart, 4, 'wrc_account_4', walletId)).rejects.toThrow(/conflicts/);
  await expect(home.run(cancel, walletId)).rejects.toThrow(/conflicts/);
});
