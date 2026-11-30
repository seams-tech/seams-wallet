import { isNonEmptyString, isPlainObject } from '@shared/utils/validation';
import {
  CHECKOUT_ROUTES,
  type CheckoutErrorBody,
  type CheckoutErrorCode,
  type StartAttemptInput,
} from '../shared/api';
import { isCheckoutMethod } from '../shared/methods';
import {
  connectRail,
  parseProjectConfig,
  railAccountSlot,
  railEncryptionKey,
  railModule,
  type CheckoutContext,
  type CheckoutKeys,
} from './context';
import type { D1 } from './d1';
import { forEachItem, runPart } from './batch';
import { deliverDueEvents, newEventSecret } from './events';
import { customerOf, issueOneTapChallenge, projectIdentity } from './customers';
import { createJwksCache, type CheckoutProofCheck, type Customer } from './identity';
import { customerOrders, operatorAct, operatorRead } from './operator';
import { cancelOrder, createOrder } from './orders';
import {
  applyRailPayment,
  cancelDue,
  CheckoutError,
  customerOrderPage,
  dueCancels,
  orderView,
  readSession,
  recordOtherPayment,
  recordUnmatchedFunds,
  settleOrder,
  startAttempt,
} from './payments';
import { RailError, type RailModule } from './rails/rail';
import { recordDispute, refundOrder, syncRefund } from './refunds';
import {
  findAttemptByRef,
  getAttempt,
  getOrder,
  getProject,
  getRefund,
  insertProject,
  listDueOrderIds,
  putRailAccount,
  updateProjectConfig,
  type AttemptRow,
  type OrderRow,
} from './store';
import { readClientToken, seal } from './vault';

/**
 * The checks of the project credentials. They belong to the host that deploys the Worker, which
 * owns the keys, the allowed origins and the operator's own credential.
 */
export type CheckoutCredentials = {
  /** The project of a secret key, for the merchant's server. A key can allow some addresses only. */
  secretKey(key: string, request: Request): Promise<{ readonly projectId: string } | null>;
  /**
   * The project of a publishable key, when `origin` is one of its allowed origins.
   * `environmentId` is the environment that the page names, when its key store needs one.
   */
  publishableKey(
    key: string,
    origin: string,
    environmentId: string | null,
  ): Promise<{ readonly projectId: string } | null>;
  /** True for a request of the operator, who connects accounts and sets the routing. */
  operator(request: Request): Promise<boolean>;
};

export type CheckoutWorkerOptions = {
  readonly db: D1;
  /** The rails that this deployment loads. */
  readonly rails: readonly RailModule[];
  readonly keys: CheckoutKeys;
  readonly credentials: CheckoutCredentials;
  /** The origin that serves the checkout frame and these routes. */
  readonly checkoutOrigin: string;
  readonly fetch?: typeof fetch;
  readonly now?: () => number;
  /**
   * The check of a one-tap proof, from the host. The proof is a statement of Seams Auth. Without
   * it, a signed-in customer pays with a new card each time.
   */
  readonly proofs?: CheckoutProofCheck;
};

export type CheckoutWorker = {
  fetch(request: Request, waitUntil?: (work: Promise<unknown>) => void): Promise<Response>;
  /** The work of each schedule tick: end what is past its time, and send the due events. */
  scheduled(): Promise<void>;
};

const STATUS: Readonly<Record<CheckoutErrorCode, number>> = {
  invalid_request: 400,
  unauthorized: 401,
  not_found: 404,
  reference_reused: 409,
  order_not_open: 409,
  refund_not_possible: 409,
  review_outdated: 409,
  config_outdated: 409,
  method_not_available: 409,
  details_required: 422,
  rail_refused: 402,
  rail_unavailable: 503,
  invalid_signature: 400,
};

/** The answers to a request with no valid credential, route or body. */
const REFUSED_AT_DOOR: readonly number[] = [
  STATUS.unauthorized,
  STATUS.not_found,
  STATUS.invalid_request,
];
const SETTLE_BATCH = 50;
/** The frame sends the customer's login token in this header, when the customer signed in. */
const LOGIN_TOKEN_HEADER = 'seams-login-token';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
}

function errorResponse(code: CheckoutErrorCode, message: string): Response {
  const body: CheckoutErrorBody = { error: { code, message } };
  return json(body, STATUS[code]);
}

/** The decoded parts of the path, or null for a path that is not valid. */
function pathSegments(url: URL): string[] | null {
  try {
    return url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  } catch {
    return null;
  }
}

function bearer(request: Request): string {
  const header = request.headers.get('authorization') ?? '';
  return header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : '';
}

async function readJson(request: Request): Promise<unknown> {
  try {
    return await request.json();
  } catch {
    throw new CheckoutError('invalid_request', 'The body is not JSON');
  }
}

/**
 * The settings parsers throw a plain Error whose message says which field is wrong and holds no
 * key. Only those errors are a refusal of the input: a storage fault after them stays a fault.
 */
function parsedInput<T>(parse: () => T): T {
  try {
    return parse();
  } catch (error) {
    if (error instanceof CheckoutError) throw error;
    throw new CheckoutError(
      'invalid_request',
      error instanceof Error ? error.message : 'Bad input',
    );
  }
}

function unauthorized(): CheckoutError {
  return new CheckoutError('unauthorized', 'The credential is missing or not valid');
}

function parseStartAttempt(input: unknown): StartAttemptInput {
  if (!isPlainObject(input) || !isCheckoutMethod(input.method)) {
    throw new CheckoutError('invalid_request', 'The request needs a method');
  }
  const { details, locale } = input;
  if (details !== undefined && !isPlainObject(details)) {
    throw new CheckoutError('invalid_request', 'details is an object');
  }
  if (locale !== undefined && locale !== 'en' && locale !== 'ja') {
    throw new CheckoutError('invalid_request', 'locale is en or ja');
  }
  const texts = Object.entries(details ?? {}).filter(
    (entry): entry is [string, string] => typeof entry[1] === 'string',
  );
  const { saveMethod, oneTap } = input;
  if (saveMethod !== undefined && typeof saveMethod !== 'boolean') {
    throw new CheckoutError('invalid_request', 'saveMethod is true or false');
  }
  const oneTapInput =
    oneTap === undefined
      ? undefined
      : isPlainObject(oneTap) &&
          isNonEmptyString(oneTap.savedCard) &&
          isNonEmptyString(oneTap.proof)
        ? { savedCard: oneTap.savedCard, proof: oneTap.proof }
        : null;
  if (oneTapInput === null)
    throw new CheckoutError('invalid_request', 'oneTap has a savedCard and a proof');
  return {
    method: input.method,
    details: Object.fromEntries(texts),
    locale,
    ...(saveMethod === undefined ? {} : { saveMethod }),
    ...(oneTapInput ? { oneTap: oneTapInput } : {}),
  };
}

export function createCheckoutWorker(options: CheckoutWorkerOptions): CheckoutWorker {
  const { credentials } = options;
  // The Workers runtime refuses a `fetch` that is called as a method of another object.
  const outbound = options.fetch ?? fetch;
  const fetcher: typeof fetch = (input, init) => outbound(input, init);
  const context: CheckoutContext = {
    db: options.db,
    rails: new Map(options.rails.map((rail) => [rail.id, rail])),
    keys: options.keys,
    fetch: fetcher,
    now: options.now ?? Date.now,
    checkoutOrigin: options.checkoutOrigin,
    jwks: createJwksCache(fetcher, options.now ?? Date.now),
    proofs: options.proofs ?? null,
  };

  /** The order of the merchant's own project, for a request with a secret key. */
  async function merchantOrderId(request: Request, orderId: string): Promise<string> {
    const principal = await credentials.secretKey(bearer(request), request);
    if (!principal) throw unauthorized();
    const order = await getOrder(context.db, orderId);
    if (order?.project_id !== principal.projectId) {
      throw new CheckoutError('not_found', 'No such order');
    }
    return orderId;
  }

  /** The order of a client token, and its customer when the frame sends a valid login token. */
  async function browserOrder(
    request: Request,
  ): Promise<{ order: OrderRow; customer: Customer | null }> {
    const order = await getOrder(context.db, await browserOrderId(request));
    if (!order) throw unauthorized();
    const identity = await projectIdentity(context, order.project_id);
    return {
      order,
      customer: await customerOf(context, identity, request.headers.get(LOGIN_TOKEN_HEADER)),
    };
  }

  /** The order of a client token. The frame also names the page that embeds it. */
  async function browserOrderId(request: Request): Promise<string> {
    const orderId = await readClientToken(context.keys.clientToken, bearer(request));
    const order = orderId ? await getOrder(context.db, orderId) : null;
    if (!order) throw unauthorized();
    const principal = await credentials.publishableKey(
      request.headers.get('seams-publishable-key') ?? '',
      request.headers.get('seams-parent-origin') ?? '',
      request.headers.get('seams-environment-id'),
    );
    if (principal?.projectId !== order.project_id) throw unauthorized();
    return order.order_id;
  }

  /**
   * Replaces the configuration of a project. The change names `configVersion`, the version that
   * the operator read: 0 before the first configuration. A change made from an older read is
   * refused, so it cannot undo a newer change.
   */
  async function putProjectConfig(projectId: string, input: unknown): Promise<Response> {
    const { configVersion, ...fields } = isPlainObject(input) ? input : {};
    if (!(Number.isInteger(configVersion) && Number(configVersion) >= 0)) {
      throw new CheckoutError(
        'invalid_request',
        'A configuration change has the configVersion that it read: 0 at first',
      );
    }
    const read = Number(configVersion);
    const config = parsedInput(() =>
      parseProjectConfig(fields, context.rails, context.checkoutOrigin),
    );
    const configJson = JSON.stringify(config);
    if (read === 0) {
      // The merchant sees the event secret once, when the project is made.
      const { eventSecret, sealed } = await newEventSecret(context, projectId);
      const made = await insertProject(
        context.db,
        { project_id: projectId, config_json: configJson, event_secret_sealed: sealed },
        context.now(),
      );
      if (made) return json({ projectId, config, configVersion: 1, eventSecret });
    } else if (await updateProjectConfig(context.db, projectId, configJson, read, context.now())) {
      return json({ projectId, config, configVersion: read + 1, eventSecret: null });
    }
    throw new CheckoutError('config_outdated', 'The configuration changed after it was read');
  }

  /** True for an attempt of this rail in an order of this project. */
  async function ownsAttempt(
    projectId: string,
    railId: string,
    attempt: AttemptRow,
  ): Promise<boolean> {
    if (attempt.rail_id !== railId) return false;
    return (await getOrder(context.db, attempt.order_id))?.project_id === projectId;
  }

  /** The attempt that an event of a rail names, when it is the project's own. */
  async function eventAttempt(
    projectId: string,
    railId: string,
    event: { readonly attemptId: string | null; readonly ref: string | null },
  ): Promise<AttemptRow | null> {
    const attempt =
      (event.attemptId ? await getAttempt(context.db, event.attemptId) : null) ??
      (event.ref ? await findAttemptByRef(context.db, railId, event.ref) : null);
    return attempt && (await ownsAttempt(projectId, railId, attempt)) ? attempt : null;
  }

  async function putAccount(projectId: string, railId: string, input: unknown): Promise<Response> {
    if (!context.rails.has(railId) || !(await getProject(context.db, projectId))) {
      throw new CheckoutError('not_found', 'No such project or rail');
    }
    const account = parsedInput(() => railModule(context, railId).parseAccount(input));
    const secrets = await seal(
      railEncryptionKey(context, railId),
      railAccountSlot(projectId, railId),
      JSON.stringify(account.secrets),
    );
    await putRailAccount(
      context.db,
      {
        project_id: projectId,
        rail_id: railId,
        public_json: JSON.stringify(account.public),
        secrets_sealed: secrets,
      },
      context.now(),
    );
    return json({ projectId, rail: railId, public: account.public });
  }

  /**
   * A webhook of a rail. The signature is checked on the raw body before anything reads it.
   * Then the Worker reads the payment from the provider and applies that state, so a repeated,
   * late or replayed event cannot set a state that the payment does not have.
   */
  async function webhook(request: Request, railId: string, projectId: string): Promise<Response> {
    const rail = context.rails.has(railId) ? await connectRail(context, projectId, railId) : null;
    if (!rail) return errorResponse('not_found', 'No such webhook');
    const body = await request.text();
    const event = await rail.events.verify({
      body,
      header: (name) => request.headers.get(name),
      nowMs: context.now(),
    });
    if (!event) return errorResponse('invalid_signature', 'The signature is not valid');
    // An event names its own project in the URL, so it acts only on that project's orders.
    if (event.kind === 'refund') {
      const refund = await getRefund(context.db, event.refundId);
      const attempt = refund ? await getAttempt(context.db, refund.attempt_id) : null;
      if (attempt && (await ownsAttempt(projectId, railId, attempt)))
        await syncRefund(context, event.refundId);
    }
    if (event.kind === 'dispute') {
      const attempt = await eventAttempt(projectId, railId, event);
      if (attempt) await recordDispute(context, attempt, event.disputeRef);
    }
    if (event.kind === 'unmatched_funds') {
      const attempt = await eventAttempt(projectId, railId, { ...event, ref: null });
      if (attempt) await recordUnmatchedFunds(context, attempt, event);
    }
    if (event.kind === 'payment') {
      const attempt = await eventAttempt(projectId, railId, event);
      // A start with no answer stored no reference. The event then names the payment.
      const ref = attempt?.rail_ref ?? event.ref;
      if (attempt && ref) {
        await applyRailPayment(context, attempt, ref, await rail.read(ref));
        if (event.ref && event.ref !== ref && !event.aliases?.includes(ref))
          await recordOtherPayment(context, attempt, event.ref, await rail.read(event.ref));
      }
    }
    return json({ received: true });
  }

  async function route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { method } = request;
    const segments = pathSegments(url);
    if (!segments) return errorResponse('not_found', 'No such route');
    const [root, area, first, second, third, ...more] = segments;
    if (root !== 'checkout') return errorResponse('not_found', 'No such route');
    const path = `/${root}/${area}`;

    if (path === CHECKOUT_ROUTES.projects && first) {
      if (!(await credentials.operator(request))) throw unauthorized();
      const rest = [second, third, ...more].filter((segment) => segment !== undefined);
      if (method === 'GET') return json(await operatorRead(context, first, rest, url.searchParams));
      if (method === 'POST')
        return json(await operatorAct(context, first, rest, await readJson(request)));
    }
    if (path === CHECKOUT_ROUTES.projects && method === 'PUT' && first) {
      if (!second) return await putProjectConfig(first, await readJson(request));
      if (second === 'rails' && third)
        return await putAccount(first, third, await readJson(request));
    }
    if (path === CHECKOUT_ROUTES.orders) {
      if (method === 'POST' && !first) {
        const principal = await credentials.secretKey(bearer(request), request);
        if (!principal) throw unauthorized();
        return json(await createOrder(context, principal.projectId, await readJson(request)), 201);
      }
      if (method === 'GET' && !first) {
        // A customer's order history, for the merchant's server.
        const principal = await credentials.secretKey(bearer(request), request);
        if (!principal) throw unauthorized();
        const subject = url.searchParams.get('customer');
        if (!subject) throw new CheckoutError('invalid_request', 'The list needs a customer');
        return json(await customerOrders(context, principal.projectId, subject, url.searchParams));
      }
      if (method === 'GET' && first && !second) {
        return json(orderView(await settleOrder(context, await merchantOrderId(request, first))));
      }
      if (method === 'POST' && first && second === 'refunds') {
        const orderId = await merchantOrderId(request, first);
        return json(orderView(await refundOrder(context, orderId, await readJson(request))), 201);
      }
      if (method === 'POST' && first && second === 'cancel') {
        return json(orderView(await cancelOrder(context, await merchantOrderId(request, first))));
      }
    }
    if (path === CHECKOUT_ROUTES.customerOrders && method === 'GET' && !first) {
      const { order, customer } = await browserOrder(request);
      const before = url.searchParams.get('before');
      return json(await customerOrderPage(context, order, customer, before));
    }
    if (path === CHECKOUT_ROUTES.session && method === 'GET' && !first) {
      const { order, customer } = await browserOrder(request);
      // A poll reads the database only. A full read, or one with `refresh`, asks the provider too.
      const cards = url.searchParams.get('cards') !== '0';
      const reads = { cards, provider: cards || url.searchParams.get('refresh') === '1' };
      return json(await readSession(context, order.order_id, customer, reads));
    }
    if (path === CHECKOUT_ROUTES.attempts && method === 'POST' && !first) {
      const { order, customer } = await browserOrder(request);
      const input = parseStartAttempt(await readJson(request));
      return json(await startAttempt(context, order.order_id, input, customer), 201);
    }
    if (path === CHECKOUT_ROUTES.oneTap && method === 'POST' && !first) {
      const { order, customer } = await browserOrder(request);
      return json(await issueOneTapChallenge(context, order, customer), 201);
    }
    if (path === CHECKOUT_ROUTES.webhooks && method === 'POST' && first && second) {
      return webhook(request, first, second);
    }
    return errorResponse('not_found', 'No such route');
  }

  async function answer(request: Request): Promise<Response> {
    try {
      return await route(request);
    } catch (error) {
      if (error instanceof CheckoutError) return errorResponse(error.code, error.message);
      if (error instanceof RailError) {
        const code = error.kind === 'refused' ? 'rail_refused' : 'rail_unavailable';
        return errorResponse(code, error.message);
      }
      throw error;
    }
  }

  return {
    async fetch(request, waitUntil) {
      const response = await answer(request);
      // A change can add an event. The merchant gets it at once, not at the next tick. A request
      // that the Worker refused at its door changed nothing.
      if (request.method !== 'GET' && !REFUSED_AT_DOOR.includes(response.status))
        waitUntil?.(deliverDueEvents(context));
      return response;
    },
    async scheduled() {
      const events = () => deliverDueEvents(context);
      // The events come first: a provider that does not answer must not hold them back.
      await runPart('the events', events);
      await runPart('the orders', async () => {
        const due = await listDueOrderIds(context.db, context.now(), SETTLE_BATCH);
        await forEachItem('an order', due, (orderId) => settleOrder(context, orderId));
      });
      await runPart('the cancels', async () => {
        const due = await dueCancels(context);
        await forEachItem('a cancel', due, (payment) => cancelDue(context, payment));
      });
      await runPart('the new events', events);
    },
  };
}
