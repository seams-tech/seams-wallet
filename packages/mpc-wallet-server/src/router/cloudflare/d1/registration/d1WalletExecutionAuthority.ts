import { prepareD1TenantStatement, type D1TenantScope } from '../../../../core/d1TenantStore';
import {
  d1ChangedRows,
  D1_BATCH_CAS_GUARD_SQL,
  isD1TriggerRefusal,
  isD1UniqueConstraintError,
} from '../../../../storage/d1Sql';
import type { D1DatabaseLike, D1ResultLike } from '../../../../storage/tenantRoute';
import { parseRegistrationSessionPublication, type RegistrationSessionPublication } from '../../../domains/walletRegistration/walletRegistrationReservation';
import type { WalletId } from '@protocol/domainIds';
import { isAccountWalletId } from '@protocol/registration/registrationIds';
import type {
  RegistrationActivationWrite,
  UnfinishedRegistration,
  WalletExecutionAuthority,
  WalletRegistrationHomeAuthority,
  WalletRegistrationReservationAuthority,
} from '../../../domains/walletRegistration/walletRegistrationReservation';

type Authority = WalletRegistrationReservationAuthority;
type HomeAdmission = Awaited<ReturnType<Authority['admitHome']>>;
type OrdinaryAdmission = Awaited<ReturnType<WalletExecutionAuthority['admitEstablishedHome']>>;
type RegistrationHomeRow = {
  readonly generation: number;
  readonly state: string;
  readonly registration_completion: string;
  readonly relocation_blocked: number;
};
type DirectoryPublication = {
  readonly walletId: WalletId;
  readonly ceremonyId: string;
  readonly session: RegistrationSessionPublication;
  readonly attempts: number;
};
type DirectoryPublicationRow = {
  readonly wallet_id: WalletId;
  readonly ceremony_id: string;
  readonly session_json: string;
  readonly attempts: number;
};
export type RegistrationDirectoryPublicationDelivery = 'acknowledged' | 'deferred' | 'refused';

/** The finalize response normally delivers first; the scheduled resumption waits this long. */
const DIRECTORY_PUBLICATION_FIRST_RETRY_MS = 60_000;
const DIRECTORY_PUBLICATION_MAX_RETRY_MS = 3_600_000;

/** The ceremony of the home row has no key in a signer Worker. */
const NO_KEY_SQL = `NOT EXISTS (
  SELECT 1 FROM wallet_registration_key_starts AS start
  WHERE start.namespace = wallet_execution_generations.namespace
    AND start.org_id = wallet_execution_generations.org_id
    AND start.project_id = wallet_execution_generations.project_id
    AND start.env_id = wallet_execution_generations.env_id
    AND start.ceremony_id = wallet_execution_generations.origin_id)`;

const REGISTRATION_CANCELLED = {
  ok: false,
  code: 'registration_cancelled',
  message: 'Another setup of this account replaced this registration',
} as const;

// Console admits registration. The local database retains execution identity
// across requests and closes it in the same transaction as session retirement.
export class D1WalletExecutionAuthority
  implements WalletRegistrationHomeAuthority, WalletExecutionAuthority
{
  constructor(
    private readonly database: D1DatabaseLike,
    private readonly scope: D1TenantScope,
    private readonly registration: Authority,
  ) {}

  /**
   * A new setup of an account replaces a setup with no NEAR key. The home cancels the old one first.
   * So a ceremony that gets its key at the same time either wins, and this setup is refused, or is
   * refused itself.
   */
  async reserve(input: Parameters<Authority['reserve']>[0]) {
    const reserved = await this.registration.reserve(input);
    if (reserved.ok || !reserved.unfinished) return reserved;
    const cancelled = await this.cancelUnfinished(reserved.unfinished);
    if (!cancelled.ok) return cancelled;
    const again = await this.registration.reserve(input);
    if (again.ok) return again;
    // A third setup was faster. Only the home sees which one holds the wallet.
    return { ok: false as const, code: again.code, message: again.message };
  }

  async beginKeys(input: Parameters<WalletRegistrationHomeAuthority['beginKeys']>[0]) {
    if (!isAccountWalletId(input.walletId)) return { ok: true as const };
    const identity = [input.walletId, input.ceremonyId];
    try {
      await this.database.batch([
        prepareD1TenantStatement(
          this.database,
          this.scope,
          `UPDATE wallet_execution_generations SET state = state
           WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
             AND wallet_id = ?5 AND origin = 'registration' AND origin_id = ?6
             AND state IN ('registering', 'active') AND registration_completion != 'cancelled'`,
          identity,
        ),
        this.database.prepare(D1_BATCH_CAS_GUARD_SQL),
        prepareD1TenantStatement(
          this.database,
          this.scope,
          `INSERT INTO wallet_registration_key_starts
             (namespace, org_id, project_id, env_id, ceremony_id)
           VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING`,
          [input.ceremonyId],
        ),
      ]);
      return { ok: true as const };
    } catch (error: unknown) {
      if (isD1UniqueConstraintError(error)) return REGISTRATION_CANCELLED;
      throw error;
    }
  }

  private async cancelUnfinished(unfinished: UnfinishedRegistration) {
    const { walletId, ceremonyId } = unfinished;
    const cancelled = await this.database
      .batch<D1ResultLike>([
        // The setup can have stopped before its home row. The row must exist to fence its late writes.
        ...prepareHomeRow(this.database, this.scope, unfinished),
        this.prepareCancellation({ walletId, ceremonyId }, `AND ${NO_KEY_SQL}`),
      ])
      .catch((error: unknown) => {
        // Another setup replaced it already.
        if (isD1TriggerRefusal(error, 'registration_cancelled')) return null;
        throw error;
      });
    if (!cancelled) return REGISTRATION_CANCELLED;
    const cancellation = cancelled.at(-1);
    if (!cancellation || d1ChangedRows(cancellation) === 0) {
      return {
        ok: false as const,
        code: 'wallet_conflict',
        message: 'The wallet of this account exists, or another browser is about to finish it',
      };
    }
    return await this.registration.complete({ walletId, ceremonyId, outcome: 'cancelled' });
  }

  async admitHome(input: Parameters<Authority['admitHome']>[0]): Promise<HomeAdmission> {
    const result = await this.prepareHomeRead(input).all<RegistrationHomeRow>();
    return this.admitHomeRead(input, result);
  }

  prepareHomeRead(input: Parameters<Authority['admitHome']>[0]) {
    return prepareD1TenantStatement(
      this.database,
      this.scope,
      `SELECT generation, state, registration_completion,
         EXISTS (SELECT 1 FROM wallet_relocation_write_blocks block
           WHERE block.namespace = ?1 AND block.org_id = ?2 AND block.project_id = ?3
             AND block.env_id = ?4 AND block.wallet_id = ?5 AND block.source_generation = generation
             AND block.state IN ('draining', 'checked')) AS relocation_blocked
       FROM wallet_execution_generations
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND wallet_id = ?5 AND origin = 'registration' AND origin_id = ?6`,
      [input.walletId, input.ceremonyId],
    );
  }

  async admitHomeRead(
    input: Parameters<Authority['admitHome']>[0],
    result: D1ResultLike<Partial<Record<keyof RegistrationHomeRow, unknown>>>,
  ): Promise<HomeAdmission> {
    if (!result.success) throw new Error('Registration home D1 read failed');
    const local = result.results?.[0];
    if (local) {
      if (
        typeof local.generation !== 'number' ||
        !Number.isSafeInteger(local.generation) ||
        local.generation < 1 ||
        (local.relocation_blocked !== 0 && local.relocation_blocked !== 1)
      ) {
        throw new Error('Registration execution identity is invalid');
      }
      switch (local.state) {
        case 'active':
          if (local.relocation_blocked === 1) {
            return {
              ok: false,
              code: 'wallet_home_unavailable',
              message: 'Wallet execution is not active at this home',
            };
          }
          return { ok: true, purpose: 'ordinary', ownershipGeneration: local.generation };
        case 'registering':
          if (local.registration_completion === 'pending') {
            return { ok: true, purpose: 'registration', ownershipGeneration: local.generation };
          }
          if (local.registration_completion !== 'established') {
            throw new Error('Registration completion state is invalid');
          }
          // The completion record activates the home with its pending publication.
          // Keep signing fenced until that record commits.
          return { ok: true, purpose: 'registration', ownershipGeneration: local.generation };
        case 'retired':
          if (local.registration_completion === 'cancelled') {
            const published = await this.cancel(input);
            if (!published.ok) return published;
          }
          return {
            ok: false,
            code: 'wallet_home_unavailable',
            message: 'Registration execution is retired at this home',
          };
        default:
          throw new Error('Registration execution state is invalid');
      }
    }
    return {
      ok: false,
      code: 'wallet_home_unavailable',
      message: 'Registration setup has no local execution identity',
    };
  }

  async cancel(input: Parameters<WalletRegistrationHomeAuthority['cancel']>[0]) {
    const completion = { ...input, outcome: 'cancelled' as const };
    await this.fixCancellation(input);
    return await this.registration.complete(completion);
  }

  prepareEstablished(
    input: Parameters<WalletRegistrationHomeAuthority['prepareEstablished']>[0],
  ): RegistrationActivationWrite | null {
    // An earlier completion activated the home and recorded its publication.
    if (input.registration.state === 'active') return null;
    const publication: DirectoryPublication = {
      walletId: input.registration.walletId,
      ceremonyId: input.registration.ceremonyId,
      session: input.session,
      attempts: 0,
    };
    return {
      statements: [
        ...this.prepareEstablishedState(input.registration),
        prepareD1TenantStatement(
          this.database,
          this.scope,
          `INSERT INTO wallet_registration_directory_publications
             (namespace, org_id, project_id, env_id, wallet_id, ceremony_id,
              session_json, next_attempt_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
           ON CONFLICT DO NOTHING`,
          [
            publication.walletId,
            publication.ceremonyId,
            JSON.stringify(publication.session),
            Date.now() + DIRECTORY_PUBLICATION_FIRST_RETRY_MS,
          ],
        ),
      ],
      publish: async () => {
        try {
          await this.deliver(publication);
        } catch (error: unknown) {
          console.warn('[wallet-registration] directory publication stays pending', error);
        }
      },
    };
  }

  /** Sends the publications that are due, oldest first, one at a time. */
  async resumeDirectoryPublications(input: {
    readonly nowMs: number;
    readonly limit: number;
  }): Promise<Record<RegistrationDirectoryPublicationDelivery, number>> {
    const due = await prepareD1TenantStatement(
      this.database,
      this.scope,
      `SELECT wallet_id, ceremony_id, session_json, attempts
       FROM wallet_registration_directory_publications
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND state = 'pending' AND next_attempt_at_ms <= ?5
       ORDER BY next_attempt_at_ms LIMIT ?6`,
      [input.nowMs, input.limit],
    ).all<DirectoryPublicationRow>();
    if (!due.success) throw new Error('Registration directory publication read failed');
    const delivered = { acknowledged: 0, deferred: 0, refused: 0 };
    for (const row of due.results ?? []) {
      const outcome = await this.deliver({
        walletId: row.wallet_id,
        ceremonyId: row.ceremony_id,
        session: parseRegistrationSessionPublication(JSON.parse(row.session_json), row.wallet_id),
        attempts: row.attempts,
      });
      delivered[outcome] += 1;
    }
    return delivered;
  }

  // The directory accepts an exact replay of the same session digest and expiry.
  // An acknowledgement deletes the row. A refusal is final and keeps the row for
  // an operator. Any other failure moves the next attempt back.
  private async deliver(
    publication: DirectoryPublication,
  ): Promise<RegistrationDirectoryPublicationDelivery> {
    let completed: Awaited<ReturnType<Authority['complete']>>;
    try {
      completed = await this.registration.complete({
        ceremonyId: publication.ceremonyId,
        walletId: publication.walletId,
        outcome: 'established',
        session: publication.session,
      });
    } catch (error: unknown) {
      console.warn('[wallet-registration] directory publication deferred', error);
      const delayMs = Math.min(
        DIRECTORY_PUBLICATION_FIRST_RETRY_MS * 2 ** Math.min(publication.attempts + 1, 16),
        DIRECTORY_PUBLICATION_MAX_RETRY_MS,
      );
      await this.preparePublicationUpdate(
        publication,
        `attempts = attempts + 1, next_attempt_at_ms = ?7`,
        [Date.now() + delayMs],
      ).run();
      return 'deferred';
    }
    if (!completed.ok) {
      console.error('[wallet-registration] directory refused an established registration', {
        walletId: publication.walletId,
        ceremonyId: publication.ceremonyId,
        code: completed.code,
      });
      await this.preparePublicationUpdate(publication, `state = 'refused'`, []).run();
      return 'refused';
    }
    await prepareD1TenantStatement(
      this.database,
      this.scope,
      `DELETE FROM wallet_registration_directory_publications
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND wallet_id = ?5 AND ceremony_id = ?6 AND state = 'pending'`,
      [publication.walletId, publication.ceremonyId],
    ).run();
    return 'acknowledged';
  }

  private preparePublicationUpdate(
    publication: DirectoryPublication,
    assignments: string,
    values: readonly unknown[],
  ) {
    return prepareD1TenantStatement(
      this.database,
      this.scope,
      `UPDATE wallet_registration_directory_publications SET ${assignments}
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND wallet_id = ?5 AND ceremony_id = ?6 AND state = 'pending'`,
      [publication.walletId, publication.ceremonyId, ...values],
    );
  }

  // Fix cancellation before crossing the database boundary. Exact
  // retries may publish it again; a conflicting outcome never reaches Console.
  private async fixCancellation(
    input: Parameters<WalletRegistrationHomeAuthority['cancel']>[0],
  ): Promise<void> {
    await this.database.batch([
      this.prepareCancellation(input),
      this.database.prepare(D1_BATCH_CAS_GUARD_SQL),
    ]);
  }

  private prepareCancellation(
    input: Parameters<WalletRegistrationHomeAuthority['cancel']>[0],
    condition = '',
  ) {
    return prepareD1TenantStatement(
      this.database,
      this.scope,
      `UPDATE wallet_execution_generations
       SET registration_completion = 'cancelled', state = 'retired'
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND wallet_id = ?5 AND origin = 'registration' AND origin_id = ?6
         AND registration_completion IN ('pending', 'cancelled')
         AND state IN ('registering', 'retired') ${condition}`,
      [input.walletId, input.ceremonyId],
    );
  }

  /** The established-state update with its guard. The guard reads the row count of the update before it. */
  private prepareEstablishedState(input: {
    readonly ceremonyId: string;
    readonly walletId: string;
  }) {
    return [
      prepareD1TenantStatement(
        this.database,
        this.scope,
        `UPDATE wallet_execution_generations SET state = 'active', registration_completion = 'established'
         WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
           AND wallet_id = ?5 AND origin = 'registration' AND origin_id = ?6
           AND state IN ('registering', 'active')`,
        [input.walletId, input.ceremonyId],
      ),
      this.database.prepare(D1_BATCH_CAS_GUARD_SQL),
    ];
  }

  async admitEstablishedHome(
    input: Parameters<WalletExecutionAuthority['admitEstablishedHome']>[0],
  ): Promise<OrdinaryAdmission> {
    return admitD1EstablishedWalletHome(this.database, this.scope, input);
  }
}

/** The row of a registration: a new one, or the restart of a cancelled one with this ceremony. */
function prepareHomeRow(
  database: D1DatabaseLike,
  scope: D1TenantScope,
  input: UnfinishedRegistration,
) {
  const identity = [input.walletId, input.ownershipGeneration, input.ceremonyId];
  return [
    prepareD1TenantStatement(
      database,
      scope,
      `INSERT INTO wallet_execution_generations
        (namespace, org_id, project_id, env_id, wallet_id, generation, origin, origin_id, state)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'registration', ?7, 'registering')
       ON CONFLICT DO NOTHING`,
      identity,
    ),
    prepareD1TenantStatement(
      database,
      scope,
      `UPDATE wallet_execution_generations
       SET origin_id = ?7, state = 'registering', registration_completion = 'pending'
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND wallet_id = ?5 AND generation = ?6 AND origin = 'registration' AND origin_id != ?7
         AND state = 'retired' AND registration_completion = 'cancelled' AND ${NO_KEY_SQL}`,
      identity,
    ),
  ];
}

/** Records the authenticated reservation beside setup. It reopens no home of the same ceremony. */
export function prepareD1RegistrationHomeReservation(
  database: D1DatabaseLike,
  scope: D1TenantScope,
  input: Parameters<Authority['admitHome']>[0] & { readonly ownershipGeneration: number },
) {
  if (!Number.isSafeInteger(input.ownershipGeneration) || input.ownershipGeneration < 1)
    throw new Error('Registration execution generation is invalid');
  return [
    ...prepareHomeRow(database, scope, input),
    prepareD1TenantStatement(
      database,
      scope,
      `UPDATE wallet_execution_generations SET state = state
       WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
         AND wallet_id = ?5 AND generation = ?6 AND origin = 'registration'
         AND origin_id = ?7 AND state IN ('registering', 'active')`,
      [input.walletId, input.ownershipGeneration, input.ceremonyId],
    ),
    database.prepare(D1_BATCH_CAS_GUARD_SQL),
  ];
}

export async function admitD1EstablishedWalletHome(
  database: D1DatabaseLike,
  scope: D1TenantScope,
  input: Parameters<WalletExecutionAuthority['admitEstablishedHome']>[0],
): Promise<OrdinaryAdmission> {
  const row = await prepareD1TenantStatement(
    database,
    scope,
    `SELECT generation FROM wallet_execution_generations
     WHERE namespace = ?1 AND org_id = ?2 AND project_id = ?3 AND env_id = ?4
       AND wallet_id = ?5 AND state = 'active'
       AND NOT EXISTS (SELECT 1 FROM wallet_relocation_write_blocks block
         WHERE block.namespace = ?1 AND block.org_id = ?2 AND block.project_id = ?3
           AND block.env_id = ?4 AND block.wallet_id = ?5 AND block.source_generation = generation
           AND block.state IN ('draining', 'checked'))`,
    [input.walletId],
  ).first<{ readonly generation: number }>();
  if (!row)
    return {
      ok: false,
      code: 'wallet_home_unavailable',
      message: 'Wallet execution is not active at this home',
    };
  return { ok: true, purpose: 'ordinary', ownershipGeneration: row.generation };
}

/**
 * Sends the due directory publications of one tenant scope. The Gateway's
 * scheduled handler runs it, so a publication that the finalize response could
 * not deliver still reaches the directory.
 */
export function resumeRegistrationDirectoryPublicationsV1(input: {
  readonly database: D1DatabaseLike;
  readonly scope: D1TenantScope;
  readonly registrationAuthority: Authority;
  readonly nowMs?: number;
  readonly limit?: number;
}): Promise<Record<RegistrationDirectoryPublicationDelivery, number>> {
  return new D1WalletExecutionAuthority(
    input.database,
    input.scope,
    input.registrationAuthority,
  ).resumeDirectoryPublications({ nowMs: input.nowMs ?? Date.now(), limit: input.limit ?? 20 });
}
