import { secureRandomId } from '@shared/utils/secureRandomId';
import type {
  AttemptFailure,
  AttemptView,
  CheckoutErrorCode,
  CheckoutOrder,
  CheckoutSession,
  StartAttemptInput,
} from '../shared/api';
import type { OrderEvent } from '../shared/events';
import type { CustomerDetails, RailStart } from '../shared/methods';
import {
  canMoveAttempt,
  computeOrderState,
  isActiveAttempt,
  type OrderState,
} from '../shared/orderState';
import { connectRail, projectConfig, railModule, type CheckoutContext } from './context';
import { customerView, keepCustomerRef, railCustomer } from './customers';
import type { Customer } from './identity';
import { isUniqueConflict } from './d1';
import {
  RailError,
  type PaymentRail,
  type RailAttempt,
  type RailPaymentState,
  type RailStarted,
} from './rails/rail';
import {
  changeAttempt,
  changeOrderState,
  getAttempt,
  insertEventStatement,
  getOrder,
  getProject,
  insertAttempt,
  listAttempts,
  listRailAccounts,
  listRefunds,
  recordUnexpectedPayment,
  type AttemptRow,
  type OrderRow,
  type RefundRow,
} from './store';

/** A challenge or a redirect in flight gets this long after the order's expiry. */
const IN_FLIGHT_GRACE_MS = 15 * 60_000;
/** A store can take a voucher for a short time after its deadline. */
const OFFLINE_GRACE_MS = 2 * 60 * 60_000;
const DEFAULT_VOUCHER_DAYS = 3;

/** A request that the checkout refuses, with the code that the caller gets. */
export class CheckoutError extends Error {
  readonly code: CheckoutErrorCode;

  constructor(code: CheckoutErrorCode, message: string) {
    super(message);
    this.name = 'CheckoutError';
    this.code = code;
  }
}

export type LoadedOrder = {
  readonly order: OrderRow;
  readonly attempts: readonly AttemptRow[];
  readonly refunds: readonly RefundRow[];
};

/** The sum of the refunds of an order that have one of `states`. */
export function refundTotal(
  refunds: readonly RefundRow[],
  states: readonly RefundRow['state'][],
): number {
  return refunds.reduce(
    (sum, refund) => sum + (states.includes(refund.state) ? refund.amount : 0),
    0,
  );
}

type OrderEventType = OrderEvent['type'];

const STATE_EVENTS: Readonly<Partial<Record<OrderState, OrderEventType>>> = {
  paid: 'order.paid',
  expired: 'order.expired',
  cancelled: 'order.cancelled',
};

function attemptView(attempt: AttemptRow): AttemptView {
  return {
    id: attempt.attempt_id,
    method: attempt.method,
    rail: attempt.rail_id,
    state: attempt.state,
    failure: attempt.failure_json ? (JSON.parse(attempt.failure_json) as AttemptFailure) : null,
  };
}

export function orderView({ order, attempts, refunds }: LoadedOrder): CheckoutOrder {
  return {
    id: order.order_id,
    reference: order.reference,
    state: order.state,
    currency: order.currency,
    amount: order.amount,
    lines: JSON.parse(order.lines_json),
    shippingAmount: order.shipping_amount,
    customerEmail: order.customer_email,
    refundedAmount: refundTotal(refunds, ['succeeded']),
    refunds: refunds.map((refund) => ({
      id: refund.refund_id,
      amount: refund.amount,
      state: refund.state,
    })),
    needsReview: order.needs_review === 1,
    disputed: order.disputed === 1,
    expiresAtMs: order.expires_at_ms,
    createdAtMs: order.created_at_ms,
    attempts: attempts.map(attemptView),
  };
}

export function eventOf(
  context: CheckoutContext,
  loaded: LoadedOrder,
  type: OrderEventType,
  cause: string,
  extra: Record<string, unknown> = {},
) {
  const eventId = secureRandomId('evt', 16);
  const nowMs = context.now();
  const payload = { id: eventId, type, createdAtMs: nowMs, order: orderView(loaded), ...extra };
  return { eventId, order: loaded.order, type, cause, payloadJson: JSON.stringify(payload), nowMs };
}

export async function loadOrder(
  context: CheckoutContext,
  orderId: string,
): Promise<LoadedOrder | null> {
  const order = await getOrder(context.db, orderId);
  if (!order) return null;
  const [attempts, refunds] = await Promise.all([
    listAttempts(context.db, orderId),
    listRefunds(context.db, orderId),
  ]);
  return { order, attempts, refunds };
}

export async function requireRail(
  context: CheckoutContext,
  projectId: string,
  railId: string,
): Promise<PaymentRail> {
  const rail = await connectRail(context, projectId, railId);
  if (!rail) throw new CheckoutError('method_not_available', `No ${railId} account is connected`);
  return rail;
}

/**
 * Ends an active attempt: cancels the provider payment, then stores the final state. Returns
 * false when the provider says that the cancel is too late, because the payment is paid or in
 * its last step. The attempt then stays active, and the rail's event decides it.
 */
export async function endAttempt(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
  state: 'cancelled' | 'expired',
): Promise<boolean> {
  if (attempt.rail_ref) {
    const rail = await requireRail(context, order.project_id, attempt.rail_id);
    // `not_supported`: the attempt ends here, and money that still arrives is recorded as an
    // unexpected payment.
    if ((await rail.cancel(attempt.rail_ref)).kind === 'too_late') return false;
  }
  await changeAttempt(context.db, attempt.attempt_id, attempt.state, { state }, context.now());
  return true;
}

/**
 * Brings an order up to date: ends each attempt that is past its deadline, computes the order
 * state and stores it with its event when it changed. Each reader and writer calls this first.
 */
export async function settleOrder(context: CheckoutContext, orderId: string): Promise<LoadedOrder> {
  let loaded = await loadOrder(context, orderId);
  if (!loaded) throw new CheckoutError('not_found', 'No such order');
  const nowMs = context.now();
  const overdue = loaded.attempts.filter(
    (attempt) => isActiveAttempt(attempt.state) && attempt.deadline_ms <= nowMs,
  );
  for (const attempt of overdue) {
    try {
      await endAttempt(context, loaded.order, attempt, 'expired');
    } catch (error) {
      // The provider gave no answer, or the account is gone. The next settle tries again.
      if (!(error instanceof RailError || error instanceof CheckoutError)) throw error;
    }
  }
  if (overdue.length > 0) loaded = (await loadOrder(context, orderId)) ?? loaded;

  const { order, attempts, refunds } = loaded;
  const state = computeOrderState(
    {
      amount: order.amount,
      expiresAtMs: order.expires_at_ms,
      cancelledAtMs: order.cancelled_at_ms,
      attemptStates: attempts.map((attempt) => attempt.state),
      refundedAmount: refundTotal(refunds, ['succeeded']),
    },
    nowMs,
  );
  if (state === order.state) return loaded;
  const settled = { order: { ...order, state }, attempts, refunds };
  const type = STATE_EVENTS[state];
  await changeOrderState(
    context.db,
    order,
    state,
    type ? eventOf(context, settled, type, state) : null,
  );
  return settled;
}

type Money = { readonly amount: number; readonly currency: string };

/** Records money that the order did not wait for. It never changes the order state alone. */
async function recordUnexpected(
  context: CheckoutContext,
  loaded: LoadedOrder,
  attempt: AttemptRow,
  railRef: string,
  money: Money,
  reason: 'attempt_not_active' | 'wrong_amount',
): Promise<void> {
  const marked = { ...loaded, order: { ...loaded.order, needs_review: 1 } };
  const payment = { rail: attempt.rail_id, ...money, reason };
  await recordUnexpectedPayment(
    context.db,
    { paymentId: secureRandomId('pay', 16), attempt, railRef, ...money, reason },
    eventOf(
      context,
      marked,
      'order.unexpected_payment',
      `unexpected:${attempt.rail_id}:${railRef}`,
      { payment },
    ),
  );
}

/**
 * Records money at the provider that paid no payment, for example a bank transfer that came
 * after its attempt was cancelled, or the rest of a transfer that was too large.
 */
export async function recordUnmatchedFunds(
  context: CheckoutContext,
  attempt: AttemptRow,
  railRef: string,
  money: Money,
): Promise<void> {
  const loaded = await loadOrder(context, attempt.order_id);
  if (!loaded) return;
  const reason =
    attempt.state === 'succeeded' || isActiveAttempt(attempt.state)
      ? 'wrong_amount'
      : 'attempt_not_active';
  await recordUnexpected(context, loaded, attempt, railRef, money, reason);
}

/** Tells the merchant that the order waits for a store payment or a bank transfer. */
async function addPendingEvent(
  context: CheckoutContext,
  orderId: string,
  attemptId: string,
): Promise<void> {
  const loaded = await loadOrder(context, orderId);
  if (!loaded) return;
  await context.db.batch([
    insertEventStatement(
      context.db,
      eventOf(context, loaded, 'order.pending', `pending:${attemptId}`),
    ),
  ]);
}

/** Applies a reported state to the attempt as it was read. False: another writer was first. */
async function applyOnce(
  context: CheckoutContext,
  attempt: AttemptRow,
  railRef: string,
  payment: RailPaymentState,
): Promise<boolean> {
  const loaded = await loadOrder(context, attempt.order_id);
  if (!loaded) return true;
  const { order } = loaded;
  const failureJson = payment.failure ? JSON.stringify(payment.failure) : null;
  const move = (state: AttemptRow['state'], failure = failureJson) =>
    changeAttempt(
      context.db,
      attempt.attempt_id,
      attempt.state,
      { state, failureJson: failure, railRef: attempt.rail_ref ?? railRef },
      context.now(),
    );

  if (payment.state === 'succeeded' && payment.paid) {
    if (attempt.state === 'succeeded') return true;
    const { paid } = payment;
    const exact = paid.amount === order.amount && paid.currency === order.currency;
    if (!exact || !isActiveAttempt(attempt.state)) {
      await recordUnexpected(
        context,
        loaded,
        attempt,
        railRef,
        paid,
        exact ? 'attempt_not_active' : 'wrong_amount',
      );
      if (!isActiveAttempt(attempt.state)) return true;
      return await move(
        'failed',
        JSON.stringify({
          code: 'wrong_amount',
          message: 'The amount paid is not the order amount',
        }),
      );
    }
  }
  if (canMoveAttempt(attempt.state, payment.state)) {
    if (!(await move(payment.state))) return false;
    if (payment.state === 'pending_offline')
      await addPendingEvent(context, order.order_id, attempt.attempt_id);
    return true;
  }
  if (attempt.state === payment.state && failureJson !== attempt.failure_json)
    return await move(attempt.state);
  return true;
}

/**
 * Applies the state that a rail reports for the payment of an attempt. Only this function moves
 * an attempt to `succeeded`, and its callers give it only a state from a rail event.
 */
export async function applyRailPayment(
  context: CheckoutContext,
  attempt: AttemptRow,
  railRef: string,
  payment: RailPaymentState,
): Promise<void> {
  let current: AttemptRow | null = attempt;
  // Another writer can change the attempt between the read and the write. Then this reads it
  // again, so that money is never dropped because the attempt changed.
  for (let round = 0; current && round < 5; round++) {
    if (await applyOnce(context, current, railRef, payment)) {
      await settleOrder(context, attempt.order_id);
      return;
    }
    current = await getAttempt(context.db, attempt.attempt_id);
  }
  throw new Error('The attempt changed too often. The provider sends the event again');
}

function requiredDetails(
  context: CheckoutContext,
  order: OrderRow,
  railId: string,
  input: StartAttemptInput,
): CustomerDetails {
  const details: CustomerDetails = {
    ...(order.customer_email ? { email: order.customer_email } : {}),
    ...input.details,
  };
  const missing = railModule(context, railId)
    .fields(input.method)
    .filter((field) => !details[field]?.trim());
  if (missing.length > 0) {
    throw new CheckoutError('details_required', `The method needs: ${missing.join(', ')}`);
  }
  return details;
}

type StartedAttempt = AttemptView & { readonly start: RailStart | null };

function startedView(attempt: AttemptRow): StartedAttempt {
  return {
    ...attemptView(attempt),
    start: attempt.start_json ? (JSON.parse(attempt.start_json) as RailStart) : null,
  };
}

/**
 * Starts a payment with one method. The amount, the currency and the rail come from the order
 * and the project's routing table, never from the browser. An active attempt of another method
 * is cancelled first, so an order has one active attempt.
 */
export async function startAttempt(
  context: CheckoutContext,
  orderId: string,
  input: StartAttemptInput,
  customer: Customer | null,
): Promise<StartedAttempt> {
  const { order, attempts } = await settleOrder(context, orderId);
  const nowMs = context.now();
  if (order.state !== 'open' || nowMs >= order.expires_at_ms) {
    throw new CheckoutError('order_not_open', `The order is ${order.state}`);
  }
  const project = await getProject(context.db, order.project_id);
  const config = project ? projectConfig(project) : null;
  const railId = config?.routing[input.method];
  if (!railId || !context.rails.get(railId)?.accepts(input.method, order.currency, order.amount)) {
    throw new CheckoutError('method_not_available', `The method ${input.method} has no rail`);
  }
  const details = requiredDetails(context, order, railId, input);
  const active = attempts.find((attempt) => isActiveAttempt(attempt.state));
  // A saved card is charged in the rail call itself. While the answer of that call is missing,
  // each new start finishes the same call: its idempotency key prevents a second charge.
  if (active && !active.rail_ref && storedInput(active).rail.customer?.savedCard) {
    return await runStart(context, order, active);
  }
  const railCustomerOf = await railCustomer(context, order, railId, customer, input);
  const request = JSON.stringify({
    details,
    locale: input.locale ?? 'en',
    customer: railCustomerOf?.subject,
    save: railCustomerOf?.save,
    // A one-tap payment is a new attempt each time, because its proof is used once.
    oneTap: railCustomerOf?.savedCard ? secureRandomId('tap', 8) : undefined,
  });

  if (active) {
    if (
      active.method === input.method &&
      active.rail_id === railId &&
      storedInput(active).request === request
    ) {
      // A repeat of the same request gets the same attempt, for example after a reload. When
      // the first rail call had no answer, the repeat makes the same call again.
      return active.start_json ? startedView(active) : await runStart(context, order, active);
    }
    if (!(await endAttempt(context, order, active, 'cancelled'))) {
      throw new CheckoutError('order_not_open', 'A payment of this order is in its last step');
    }
  }

  const attemptId = secureRandomId('att', 16);
  const railAttempt: RailAttempt = {
    id: attemptId,
    orderReference: order.reference,
    method: input.method,
    amount: order.amount,
    currency: order.currency,
    details,
    locale: input.locale ?? 'en',
    returnUrl: `${context.checkoutOrigin}/return`,
    customer: railCustomerOf,
    offlineDays: config?.voucherDays ?? DEFAULT_VOUCHER_DAYS,
    createdAtMs: nowMs,
  };
  const attempt: AttemptRow = {
    attempt_id: attemptId,
    order_id: order.order_id,
    method: input.method,
    rail_id: railId,
    state: 'created',
    input_json: JSON.stringify({ request, rail: railAttempt }),
    rail_ref: null,
    start_json: null,
    failure_json: null,
    deadline_ms: order.expires_at_ms + IN_FLIGHT_GRACE_MS,
    created_at_ms: nowMs,
  };
  try {
    // The attempt is stored before the rail call, so a retry finds it.
    await insertAttempt(context.db, attempt);
  } catch (error) {
    if (!isUniqueConflict(error)) throw error;
    throw new CheckoutError('order_not_open', 'Another payment of this order started first');
  }
  return await runStart(context, order, attempt);
}

type StoredInput = { readonly request: string; readonly rail: RailAttempt };

function storedInput(attempt: AttemptRow): StoredInput {
  return JSON.parse(attempt.input_json) as StoredInput;
}

/** Makes the rail call of a stored attempt. A second call with the same attempt is safe. */
async function runStart(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
): Promise<StartedAttempt> {
  const { attempt_id: attemptId, rail_id: railId } = attempt;
  const rail = await requireRail(context, order.project_id, railId);
  const { rail: input } = storedInput(attempt);
  let started: RailStarted;
  try {
    started = await rail.start(input);
  } catch (error) {
    if (!(error instanceof RailError)) throw error;
    // No answer: the provider can have the payment, so the attempt stays and a repeat of the
    // request makes the same call. A refusal ends the attempt.
    if (error.kind === 'unavailable') throw new CheckoutError('rail_unavailable', error.message);
    const failureJson = JSON.stringify({ code: error.code, message: error.message });
    await changeAttempt(
      context.db,
      attemptId,
      'created',
      { state: 'failed', failureJson },
      context.now(),
    );
    throw new CheckoutError('rail_refused', error.message);
  }
  await keepCustomerRef(context, order, railId, input.customer, started.customerRef);
  // Only a rail event moves an attempt to `succeeded`. A payment that the call itself
  // completed, such as a saved card, waits for its webhook.
  const state = started.payment.state === 'succeeded' ? 'requires_action' : started.payment.state;
  const change = {
    state,
    railRef: started.ref,
    startJson: JSON.stringify(started.start),
    // A voucher stays payable for some time after its deadline, at the store's register.
    ...(started.deadlineMs ? { deadlineMs: started.deadlineMs + OFFLINE_GRACE_MS } : {}),
  };
  if (!(await changeAttempt(context.db, attemptId, 'created', change, context.now()))) {
    const now = await getAttempt(context.db, attemptId);
    // The webhook, or the same request, was first.
    if (now && (now.rail_ref === started.ref || now.state === 'succeeded')) {
      return { ...startedView(now), start: started.start };
    }
    // The attempt ended while the rail call ran. Its provider payment must not stay open.
    await rail.cancel(started.ref);
    throw new CheckoutError('order_not_open', 'The payment was cancelled while it started');
  }
  if (state === 'pending_offline') await addPendingEvent(context, order.order_id, attemptId);
  return { ...attemptView({ ...attempt, state }), start: started.start };
}

/** What the checkout frame reads: the order, the methods that can pay it, the active attempt. */
export async function readSession(
  context: CheckoutContext,
  orderId: string,
  customer: Customer | null,
): Promise<CheckoutSession> {
  const loaded = await settleOrder(context, orderId);
  const { order, attempts } = loaded;
  const view = orderView(loaded);
  const open = order.state === 'open' && context.now() < order.expires_at_ms;
  const project = open ? await getProject(context.db, order.project_id) : null;
  const accounts = open ? await listRailAccounts(context.db, order.project_id) : [];
  const connected = new Set(accounts.map((account) => account.rail_id));
  const config = project ? projectConfig(project) : null;
  const routing = config?.routing ?? {};
  const methods = Object.entries(routing)
    .map(([method, railId]) => ({ method: method as keyof typeof routing, railId }))
    .filter(
      ({ method, railId }) =>
        connected.has(railId) &&
        context.rails.get(railId)?.accepts(method, order.currency, order.amount),
    )
    .map(({ method, railId }) => ({ method, fields: railModule(context, railId).fields(method) }));
  const active = attempts.find((attempt) => isActiveAttempt(attempt.state));
  return {
    order: {
      id: view.id,
      state: view.state,
      currency: view.currency,
      amount: view.amount,
      lines: view.lines,
      shippingAmount: view.shippingAmount,
      customerEmail: view.customerEmail,
    },
    methods,
    attempt: active ? startedView(active) : null,
    customer: open
      ? await customerView(context, order, config?.identity ?? null, customer, routing.card)
      : { kind: 'none' },
  };
}
