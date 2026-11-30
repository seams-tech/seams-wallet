import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Miniflare } from 'miniflare';
import { unstable_splitSqlQuery } from 'wrangler';
import type {
  CheckoutOrder,
  CheckoutSession,
  CreateOrderInput,
  CreatedOrder,
  CustomerOrderPage,
} from '../../packages/checkout/src/shared/api';
import type { OrderEvent } from '../../packages/checkout/src/shared/events';
import type { D1 } from '../../packages/checkout/src/worker/d1';
import {
  createCheckoutWorker,
  type CheckoutWorker,
} from '../../packages/checkout/src/worker/index';
import type { CheckoutProofCheck } from '../../packages/checkout/src/worker/identity';
import type { RailModule } from '../../packages/checkout/src/worker/rails/rail';
import { FakeProvider, fakeRail } from './fakeRail';

export const migrationsDirectory = fileURLToPath(
  new URL('../../packages/checkout/migrations/', import.meta.url),
);

export const CHECKOUT_ORIGIN = 'https://checkout.example.test';
export const SHOP_ORIGIN = 'https://shop.example.test';
export const EVENT_URL = 'https://shop.example.test/seams-events';
export const PROJECT = 'project-1';
export const SECRET_KEY = 'sk_project_1';
export const PUBLISHABLE_KEY = 'pk_project_1';
const OPERATOR_KEY = 'operator-key';
const START_MS = Date.UTC(2026, 10, 28, 3, 0, 0);
const AES_KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export const ORDER: CreateOrderInput = {
  reference: 'order-1042',
  currency: 'JPY',
  lines: [
    { name: 'Plain baumkuchen', unitAmount: 1800, quantity: 1 },
    { name: 'Matcha baumkuchen', unitAmount: 2200, quantity: 1 },
  ],
  shipping: { amount: 600 },
  customerEmail: 'buyer@example.com',
};

const SESSION_READS = { poll: '?cards=0', refresh: '?cards=0&refresh=1' } as const;

type Answer<T> = { readonly status: number; readonly body: T };

type DeliveredEvent = {
  readonly event: OrderEvent;
  readonly signature: string;
  readonly body: string;
};

type TestDatabase = { readonly db: D1; readonly close: () => Promise<void> };

type CheckoutOptions = {
  /** The database. The default is a new one in a local Workers runtime. */
  readonly database?: TestDatabase;
  /** The rails that the Worker loads. The default is one fake rail that takes cards. */
  readonly rails?: readonly RailModule[];
  readonly fetch?: (url: string, init: RequestInit) => Promise<Response> | null;
  readonly proofs?: CheckoutProofCheck;
  /** The page that can embed the frame. The default is the shop. */
  readonly shopOrigin?: string;
};

export type TestCheckout = Awaited<ReturnType<typeof openCheckout>>;

type MigrationTarget = Awaited<ReturnType<Miniflare['getD1Database']>>;

/** Applies each migration of the checkout, in order. */
export async function applyMigrations(database: MigrationTarget): Promise<void> {
  for (const name of (await readdir(migrationsDirectory)).sort()) {
    const sql = await readFile(join(migrationsDirectory, name), 'utf8');
    await database.batch(unstable_splitSqlQuery(sql).map((query) => database.prepare(query)));
  }
}

/** A database with each migration of the checkout applied, in a local Workers runtime. */
export async function openDatabase(): Promise<TestDatabase> {
  const runtime = new Miniflare({
    modules: true,
    script: 'export default {};',
    d1Databases: ['DB'],
    compatibilityDate: '2026-04-17',
    port: 0,
  });
  const database = await runtime.getD1Database('DB');
  await applyMigrations(database);
  // A plain object in front of the database, so that a test can intercept a query.
  const db = {
    prepare: (query: string) => database.prepare(query),
    batch: (statements: Parameters<typeof database.batch>[0]) => database.batch(statements),
  };
  return { db: db as unknown as D1, close: () => runtime.dispose() };
}

/**
 * The checkout Worker over a real D1 database, with a clock that the test moves, a fake
 * provider and a merchant server that records the events that it gets.
 */
export async function openCheckout(options: CheckoutOptions = {}) {
  const { db, close: closeDatabase } = options.database ?? (await openDatabase());
  let closed = false;
  const running = new Set<Promise<unknown>>();
  const provider = new FakeProvider();
  const clock = { nowMs: START_MS };
  const merchant = { status: 200, events: [] as DeliveredEvent[] };
  const background: Promise<unknown>[] = [];

  const fetcher = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    const custom = options.fetch?.(url, init);
    if (custom) return custom;
    if (url !== EVENT_URL) throw new Error(`Unexpected request to ${url}`);
    const body = String(init.body);
    const signature = new Headers(init.headers).get('seams-signature') ?? '';
    if (merchant.status === 200) merchant.events.push({ event: JSON.parse(body), signature, body });
    return new Response(null, { status: merchant.status });
  };

  const worker: CheckoutWorker = createCheckoutWorker({
    db,
    rails: options.rails ?? [fakeRail(provider)],
    keys: {
      clientToken: 'client-token-key',
      events: AES_KEY,
      rails: { fake: AES_KEY, fake2: AES_KEY, stripe: AES_KEY, komoju: AES_KEY },
    },
    credentials: {
      secretKey: async (key) => (key === SECRET_KEY ? { projectId: PROJECT } : null),
      publishableKey: async (key, origin) =>
        key === PUBLISHABLE_KEY && origin === (options.shopOrigin ?? SHOP_ORIGIN)
          ? { projectId: PROJECT }
          : null,
      operator: async (request) =>
        request.headers.get('authorization') === `Bearer ${OPERATOR_KEY}`,
    },
    checkoutOrigin: CHECKOUT_ORIGIN,
    ...(options.proofs ? { proofs: options.proofs } : {}),
    fetch: fetcher as typeof fetch,
    now: () => clock.nowMs,
  });

  async function call<T>(
    method: string,
    path: string,
    init: { bearer?: string; body?: unknown; headers?: Record<string, string>; raw?: string } = {},
  ): Promise<Answer<T>> {
    const response = await worker.fetch(
      new Request(`${CHECKOUT_ORIGIN}${path}`, {
        method,
        headers: {
          ...(init.bearer ? { authorization: `Bearer ${init.bearer}` } : {}),
          ...init.headers,
        },
        body: init.raw ?? (init.body === undefined ? undefined : JSON.stringify(init.body)),
      }),
      (work) => background.push(work),
    );
    // The events that the request added reach the merchant before the test looks.
    await Promise.all(background.splice(0));
    return { status: response.status, body: (await response.json()) as T };
  }

  const frameHeaders = {
    'seams-publishable-key': PUBLISHABLE_KEY,
    'seams-parent-origin': SHOP_ORIGIN,
  };
  const withLogin = (loginToken?: string) =>
    loginToken ? { ...frameHeaders, 'seams-login-token': loginToken } : frameHeaders;

  /** Sends a signed event of a provider, also a second time. */
  const send = (event: { body: string; signature: string }, rail = 'fake') =>
    call('POST', `/checkout/webhooks/${rail}/${PROJECT}`, {
      raw: event.body,
      headers: { 'fake-signature': event.signature },
    });

  const providerEventOf = async (railProvider: FakeProvider, event: Record<string, unknown>) =>
    send(await railProvider.sign(event));

  async function configure(projectId: string, config: Record<string, unknown>) {
    const path = `/checkout/projects/${projectId}`;
    const read = await call<{ configVersion: number }>('GET', path, { bearer: OPERATOR_KEY });
    return call<{ eventSecret: string | null; configVersion: number }>('PUT', path, {
      bearer: OPERATOR_KEY,
      body: { ...config, configVersion: read.body.configVersion },
    });
  }

  return {
    db,
    worker,
    provider,
    clock,
    merchant,
    call,
    /** Runs the work of a request, or answers null after the test ended. `close` waits for it. */
    async whileOpen<T>(work: () => Promise<T>): Promise<T | null> {
      if (closed) return null;
      const promise = work();
      running.add(promise);
      return await promise.finally(() => running.delete(promise));
    },
    async close() {
      closed = true;
      await Promise.allSettled(running);
      await closeDatabase();
    },
    operator: <T>(method: string, path: string, body?: unknown) =>
      call<T>(method, path, { bearer: OPERATOR_KEY, body }),
    /** Saves a configuration as the Console does: with the version that it read just before. */
    configure,
    /** Makes the project with a routing table and connects an account for each rail in it. */
    async setUp(
      routing: Record<string, string> = { card: 'fake' },
      eventUrl: string | null = EVENT_URL,
      extra: Record<string, unknown> = {},
    ) {
      const made = await configure(PROJECT, { routing, eventUrl, ...extra });
      for (const rail of new Set(Object.values(routing))) {
        await call('PUT', `/checkout/projects/${PROJECT}/rails/${rail}`, {
          bearer: OPERATOR_KEY,
          body: {},
        });
      }
      return made.body.eventSecret ?? '';
    },
    createOrder: (input: Partial<CreateOrderInput> = {}) =>
      call<CreatedOrder>('POST', '/checkout/orders', {
        bearer: SECRET_KEY,
        body: { ...ORDER, ...input },
      }),
    getOrder: async (orderId: string) =>
      (await call<CheckoutOrder>('GET', `/checkout/orders/${orderId}`, { bearer: SECRET_KEY }))
        .body,
    /** `refresh`: the Worker also reads the payment at the provider. */
    session: (clientToken: string, loginToken?: string, read?: 'poll' | 'refresh') =>
      call<CheckoutSession>('GET', `/checkout/session${read ? SESSION_READS[read] : ''}`, {
        bearer: clientToken,
        headers: withLogin(loginToken),
      }),
    start: <T = CheckoutSession['attempt']>(
      clientToken: string,
      body: unknown = { method: 'card' },
      loginToken?: string,
    ) =>
      call<T>('POST', '/checkout/attempts', {
        bearer: clientToken,
        headers: withLogin(loginToken),
        body,
      }),
    /** The signed-in customer's orders, as the frame of `clientToken` lists them. */
    customerOrders: (clientToken: string, loginToken?: string, before?: string) =>
      call<CustomerOrderPage>(
        'GET',
        `/checkout/customer-orders${before ? `?before=${encodeURIComponent(before)}` : ''}`,
        { bearer: clientToken, headers: withLogin(loginToken) },
      ),
    oneTap: (clientToken: string, loginToken?: string) =>
      call<{ challenge: string }>('POST', '/checkout/one-tap', {
        bearer: clientToken,
        headers: withLogin(loginToken),
        body: {},
      }),
    /** Sends the provider's webhook for a payment of the fake rail. */
    async webhook(
      ref: string,
      rail = 'fake',
      railProvider = provider,
      funds?: number,
      place: 'payment' | 'balance' = 'balance',
    ) {
      const event =
        funds === undefined
          ? await railProvider.webhook(ref)
          : await railProvider.fundsWebhook(ref, funds, place);
      return send(event, rail);
    },
    send,
    /** Sends any signed event of the fake provider, such as a dispute. */
    providerEvent: (event: Record<string, unknown>) => providerEventOf(provider, event),
    /** The bank ends a refund, or gives its money back, and the provider sends the event. */
    endRefund(refundId: string, state: 'succeeded' | 'failed', railProvider = provider) {
      railProvider.endRefund(refundId, state);
      return providerEventOf(railProvider, { refund: { refundId } });
    },
    providerEventOf,
    /** One tick of the schedule. */
    async tick() {
      await worker.scheduled();
    },
    eventTypes: () => merchant.events.map((delivered) => delivered.event.type),
  };
}
