import type { D1DatabaseLike } from './storage/tenantRoute';
import type { D1TenantScope } from './core/d1TenantStore';
import { D1RegistrationCeremonyRecordStore } from './router/cloudflare/d1/registration/d1RegistrationCeremonyRecordStore';
import {
  parseWalletRegistrationSetupReservation,
  proposeWalletRegistrationSetup,
  walletRegistrationSetupRequestDigest,
  type WalletRegistrationReservationAuthority,
  type WalletRegistrationSetupReservationResult,
} from './router/domains/walletRegistration/walletRegistrationReservation';
import { isAccountWalletId } from '@protocol/registration/registrationIds';
import type { WalletRegistrationSetupInput } from './router/domains/walletRegistration/walletRegistrationInputs';

// The standalone local host simulates Console with one persistent local authority.
const NEVER = Number.MAX_SAFE_INTEGER;

const REGISTRATION_CANCELLED = {
  ok: false,
  code: 'registration_cancelled',
  message: 'Registration was cancelled',
} as const;

const REQUEST_CONFLICT = {
  ok: false,
  code: 'request_conflict',
  message: 'Registration operation was already used for another request',
} as const;

/** The standalone host never relocates a wallet. Only a restart of a setup changes its generation. */
const FIRST_OWNERSHIP_GENERATION = 1;

function parseSetupReservation(raw: Record<string, unknown>) {
  return {
    operationId: raw.operationId,
    requestDigest: raw.requestDigest,
    reservation: parseWalletRegistrationSetupReservation(raw.reservation),
    ownershipGeneration:
      typeof raw.ownershipGeneration === 'number'
        ? raw.ownershipGeneration
        : FIRST_OWNERSHIP_GENERATION,
  };
}

export class LocalRegistrationSetupAuthority implements WalletRegistrationReservationAuthority {
  private readonly storage: D1RegistrationCeremonyRecordStore;

  constructor(
    database: D1DatabaseLike,
    private readonly scope: D1TenantScope,
  ) {
    this.storage = new D1RegistrationCeremonyRecordStore({
      database,
      scope,
      keyPrefix: 'local-registration-authority:',
    });
  }

  async reserve(
    input: WalletRegistrationSetupInput,
  ): Promise<WalletRegistrationSetupReservationResult> {
    const scope = input.runtimePolicyScope;
    if (
      !scope ||
      input.orgId !== this.scope.orgId ||
      scope.orgId !== this.scope.orgId ||
      scope.projectId !== this.scope.projectId ||
      scope.envId !== this.scope.envId
    ) {
      return {
        ok: false,
        code: 'scope_conflict',
        message: 'Registration scope differs from the local authority',
      };
    }
    const operationId = input.request.registrationOperationId;
    const requestDigest = await walletRegistrationSetupRequestDigest(this.scope.namespace, input);
    // One operation ID names one request, whatever wallet it names. A used ID with another request
    // reserves nothing, also when that request names another wallet.
    const operation = await this.storage.insertOrRead({
      scope: 'setup-operation',
      id: operationId,
      value: { requestDigest },
      expiresAtMs: NEVER,
    });
    if (operation.value.requestDigest !== requestDigest) return REQUEST_CONFLICT;
    const proposed = proposeWalletRegistrationSetup(input);
    const account = isAccountWalletId(proposed.walletId);
    // The wallet of an account has one ID, so its setups meet there. Each other setup has its own.
    const key = { scope: 'setup-reservation', id: account ? proposed.walletId : operationId };
    const value = {
      operationId,
      requestDigest,
      reservation: proposed,
      ownershipGeneration: FIRST_OWNERSHIP_GENERATION,
    };
    const stored = await this.storage.insertOrRead({ ...key, value, expiresAtMs: NEVER });
    let held = parseSetupReservation(stored.value);
    let outcome = await this.outcome(held.reservation.ceremonyId);
    if (account && (await this.storage.get('setup-replaced', operationId))) {
      return REGISTRATION_CANCELLED;
    }
    if (account && outcome === 'cancelled' && held.operationId !== operationId) {
      // A request of the replaced setup that arrives later must not replace this one.
      await this.storage.putExact({
        scope: 'setup-replaced',
        id: String(held.operationId),
        value: { walletId: proposed.walletId },
        expiresAtMs: NEVER,
      });
      const next = { ...value, ownershipGeneration: held.ownershipGeneration + 1 };
      const update = { next, expectedVersion: stored.version, expiresAtMs: NEVER };
      const restarted = await this.storage.updateExpectedVersion({ ...key, ...update }).then(
        () => true,
        () => false,
      );
      // Another setup of the account was faster. It holds the wallet now.
      if (!restarted) return await this.reserve(input);
      held = parseSetupReservation(next);
      outcome = null;
    }
    const { reservation, ownershipGeneration } = held;
    await this.storage.putExact({
      scope: 'setup-ceremony-index',
      id: reservation.ceremonyId,
      value: { walletId: reservation.walletId },
      expiresAtMs: NEVER,
    });
    if (account && held.operationId !== operationId) {
      const { walletId, ceremonyId } = reservation;
      return {
        ok: false,
        code: 'wallet_conflict',
        message: 'The wallet of this account has another registration',
        ...(outcome ? {} : { unfinished: { walletId, ceremonyId, ownershipGeneration } }),
      };
    }
    // A reservation that is older than the operation index holds its own digest.
    if (held.requestDigest !== requestDigest) return REQUEST_CONFLICT;
    if (outcome === 'cancelled') return REGISTRATION_CANCELLED;
    return { ok: true, reservation, ownershipGeneration, lifecycle: outcome ?? 'reserved' };
  }

  private async outcome(ceremonyId: string): Promise<'established' | 'cancelled' | null> {
    const terminal = await this.storage.get('setup-terminal', ceremonyId);
    const outcome = terminal?.value.outcome;
    return outcome === 'established' || outcome === 'cancelled' ? outcome : null;
  }

  async admitHome(
    input: Parameters<WalletRegistrationReservationAuthority['admitHome']>[0],
  ): Promise<Awaited<ReturnType<WalletRegistrationReservationAuthority['admitHome']>>> {
    const identity = await this.storage.get('setup-ceremony-index', input.ceremonyId);
    const outcome = await this.outcome(input.ceremonyId);
    const stored = isAccountWalletId(input.walletId)
      ? await this.storage.get('setup-reservation', input.walletId)
      : null;
    if (!identity || identity.value.walletId !== input.walletId || outcome === 'cancelled') {
      return {
        ok: false,
        code: 'wallet_home_unavailable',
        message: 'Registration home is unavailable',
      };
    }
    return {
      ok: true,
      ownershipGeneration: stored
        ? parseSetupReservation(stored.value).ownershipGeneration
        : FIRST_OWNERSHIP_GENERATION,
      purpose: outcome === 'established' ? 'ordinary' : 'registration',
    };
  }

  async complete(
    input: Parameters<WalletRegistrationReservationAuthority['complete']>[0],
  ): Promise<Awaited<ReturnType<WalletRegistrationReservationAuthority['complete']>>> {
    const identity = await this.storage.get('setup-ceremony-index', input.ceremonyId);
    if (!identity || identity.value.walletId !== input.walletId) {
      return {
        ok: false,
        code: 'home_conflict',
        message: 'Registration completion does not match its reservation',
      };
    }
    const terminal = await this.storage.insertOrRead({
      scope: 'setup-terminal',
      id: input.ceremonyId,
      value: { walletId: input.walletId, outcome: input.outcome },
      expiresAtMs: NEVER,
    });
    return terminal.value.outcome === input.outcome
      ? { ok: true }
      : {
          ok: false,
          code: 'registration_conflict',
          message: 'Registration terminal outcome conflicts with its reservation',
        };
  }
}
