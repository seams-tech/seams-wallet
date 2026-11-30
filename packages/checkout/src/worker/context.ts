import { hasExactKeys } from '@shared/utils/exactKeys';
import { isPlainObject, isString } from '@shared/utils/validation';
import { isCheckoutMethod, type CheckoutMethod } from '../shared/methods';
import { parseTheme, type CheckoutTheme } from '../shared/protocol';
import type { D1 } from './d1';
import {
  isHttpsUrl,
  parseIdentityConfig,
  type CheckoutProofCheck,
  type IdentityConfig,
  type JwksCache,
} from './identity';
import { RailError, type PaymentRail, type RailAccount, type RailModule } from './rails/rail';
import { getRailAccount, type ProjectRow } from './store';
import { unseal } from './vault';

/** The Worker's own secrets. None of them is a provider key, an account key or a wallet key. */
export type CheckoutKeys = {
  /** Makes the client tokens of the orders. */
  readonly clientToken: string;
  /** Encrypts the secrets that sign the events for the merchants. 32 bytes, base64url. */
  readonly events: string;
  /**
   * One encryption key for each rail, 32 bytes, base64url. A provider key opens only with the
   * key of its own rail.
   */
  readonly rails: Readonly<Record<string, string>>;
};

export type CheckoutContext = {
  readonly db: D1;
  readonly rails: ReadonlyMap<string, RailModule>;
  readonly keys: CheckoutKeys;
  readonly fetch: typeof fetch;
  readonly now: () => number;
  /** The origin of the checkout frame. A provider sends the customer back to a page of it. */
  readonly checkoutOrigin: string;
  readonly jwks: JwksCache;
  /** The check of a one-tap proof. Without it, a returning customer has no one-tap payment. */
  readonly proofs: CheckoutProofCheck | null;
};

/** The configuration of one project. It lives on the server: the browser cannot change it. */
export type ProjectConfig = {
  /** The rail of each method. A method with no rail does not appear. */
  readonly routing: Readonly<Partial<Record<CheckoutMethod, string>>>;
  /** Where the merchant's server receives the order events. */
  readonly eventUrl: string | null;
  /** How many days a konbini voucher or bank details stay payable: 1 to 60. The default is 3. */
  readonly voucherDays?: number;
  /** The login of returning customers. Without it, each customer pays as a guest. */
  readonly identity?: IdentityConfig;
  /** The look of the frame. The theme of the page wins for each value that it gives. */
  readonly theme?: CheckoutTheme;
};

/** A theme from the operator. Unlike a page's theme, a value of another form is refused. */
function parseProjectTheme(input: unknown): CheckoutTheme | undefined {
  if (input === undefined || input === null) return undefined;
  const theme = parseTheme(input);
  // The parse keeps each good value as it is, and drops or changes each other one.
  const kept: Readonly<Record<string, unknown>> = theme;
  const given = isPlainObject(input) ? Object.entries(input) : null;
  if (
    !given ||
    given.length !== Object.keys(kept).length ||
    given.some(([key, value]) => kept[key] !== value)
  ) {
    throw new Error(
      'The theme has an accent #rgb or #rrggbb, a whole radius from 0 to 32, a whole ' +
        'buttonHeight from 36 to 64 and a fontFamily of letters, digits, spaces and , _ -',
    );
  }
  return given.length > 0 ? theme : undefined;
}

/** Checks a configuration from the operator against the rails that this Worker loads. */
export function parseProjectConfig(
  input: unknown,
  rails: ReadonlyMap<string, RailModule>,
  checkoutOrigin: string,
): ProjectConfig {
  if (!isPlainObject(input) || !isPlainObject(input.routing)) {
    throw new Error('A project configuration has a routing table and an eventUrl');
  }
  const { voucherDays, identity, theme: themeInput, ...required } = input;
  if (!hasExactKeys(required, ['routing', 'eventUrl'])) {
    throw new Error(
      'A project configuration has a routing table, an eventUrl, voucherDays, identity and theme',
    );
  }
  const theme = parseProjectTheme(themeInput);
  const days = voucherDays === undefined ? undefined : Number(voucherDays);
  if (days !== undefined && !(Number.isInteger(days) && days >= 1 && days <= 60)) {
    throw new Error('voucherDays is a whole number from 1 to 60');
  }
  const routing: Partial<Record<CheckoutMethod, string>> = {};
  for (const [method, railId] of Object.entries(input.routing)) {
    if (!isCheckoutMethod(method)) throw new Error(`Unknown method ${method}`);
    const rail = isString(railId) ? rails.get(railId) : undefined;
    if (!rail?.methods.has(method)) {
      throw new Error(`No loaded rail ${String(railId)} takes the method ${method}`);
    }
    routing[method] = rail.id;
  }
  const { eventUrl } = input;
  if (eventUrl !== null && !isHttpsUrl(eventUrl)) {
    throw new Error('The eventUrl is an https URL, or null');
  }
  if (eventUrl !== null && new URL(eventUrl).origin === checkoutOrigin) {
    throw new Error("The eventUrl is a URL of the merchant's server");
  }
  return {
    routing,
    eventUrl,
    ...(days === undefined ? {} : { voucherDays: days }),
    ...(identity === undefined || identity === null
      ? {}
      : { identity: parseIdentityConfig(identity) }),
    ...(theme ? { theme } : {}),
  };
}

export function projectConfig(project: ProjectRow): ProjectConfig {
  return JSON.parse(project.config_json) as ProjectConfig;
}

export function railAccountSlot(projectId: string, railId: string): string {
  return `rail-account:${projectId}:${railId}`;
}

export function eventSecretSlot(projectId: string): string {
  return `event-secret:${projectId}`;
}

export function railModule(context: CheckoutContext, railId: string): RailModule {
  const rail = context.rails.get(railId);
  if (!rail) throw new Error(`The Worker does not load the rail ${railId}`);
  return rail;
}

export function railEncryptionKey(context: CheckoutContext, railId: string): string {
  const key = context.keys.rails[railModule(context, railId).id];
  if (!key) throw new Error(`The Worker has no encryption key for the rail ${railId}`);
  return key;
}

/**
 * The rail of a project, connected to the merchant's account. Null when no account is set. An
 * account that this Worker cannot open, or whose rail it does not load, is as a provider that
 * does not answer: its orders wait, and the others go on.
 */
export async function connectRail(
  context: CheckoutContext,
  projectId: string,
  railId: string,
): Promise<PaymentRail | null> {
  const row = await getRailAccount(context.db, projectId, railId);
  if (!row) return null;
  let account: RailAccount;
  let module: RailModule;
  try {
    module = railModule(context, railId);
    const secrets = await unseal(
      railEncryptionKey(context, railId),
      railAccountSlot(projectId, railId),
      row.secrets_sealed,
    );
    account = { public: JSON.parse(row.public_json), secrets: JSON.parse(secrets) };
  } catch {
    // The cause can hold a secret, so it is not kept.
    throw new RailError(
      'unavailable',
      'account_not_readable',
      `The ${railId} account cannot be opened`,
    );
  }
  return module.connect(account, { fetch: context.fetch, now: context.now });
}
