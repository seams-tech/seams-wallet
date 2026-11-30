import { secureRandomId } from '@shared/utils/secureRandomId';
import type {
  AttemptFailure,
  AttemptView,
  CheckoutErrorCode,
  CheckoutOrder,
  CheckoutSession,
  CustomerOrder,
  CustomerOrderPage,
  StartAttemptInput,
  StartedAttempt,
} from '../shared/api';
import type { OrderEvent } from '../shared/events';
import { isNextStep, type CustomerDetails, type RailStart } from '../shared/methods';
import {
  canMoveAttempt,
  computeOrderState,
  isActiveAttempt,
  type OrderState,
} from '../shared/orderState';
import { connectRail, projectConfig, railModule, type CheckoutContext } from './context';
import { customerView, railCustomer } from './customers';
import type { Customer } from './identity';
import { isUniqueConflict, type D1Statement } from './d1';
import {
  RailError,
  soon,
  type PaymentRail,
  type RailAttempt,
  type RailEvent,
  type RailPaymentState,
  type RailStarted,
} from './rails/rail';
import {
  attemptHasState,
  changeAttempt,
  changeOrderState,
  completeStart,
  getAttempt,
  insertEventStatement,
  getOrder,
  getProject,
  insertAttempt,
  keepForCancel,
  listAttempts,
  listDueCancels,
  listProjectOrderIds,
  listRailAccounts,
  listRefunds,
  paidStatements,
  recordUnexpectedPayment,
  setAttemptRetry,
  setCancelDue,
  type AttemptRow,
  type DueCancel,
  type OrderRow,
  type RefundRow,
  type WaitingMoney,
} from './store';

/** A challenge or a redirect in flight gets this long after the order's expiry. */
const IN_FLIGHT_GRACE_MS = 15 * 60_000;
/** A store can take a voucher for a short time after its deadline. */
const OFFLINE_GRACE_MS = 2 * 60 * 60_000;
const DEFAULT_VOUCHER_DAYS = 3;
/** How often a writer reads a row again when another writer was first. */
const ROUNDS = 5;
const CANCEL_RETRY_MS = 10 * 60_000;
const CANCEL_FOR_MS = 60 * 24 * 60 * 60_000;
/** How many cancels one tick makes again. */
const CANCEL_BATCH = 20;
/** After this time with no answer past its deadline, an attempt ends without the provider. */
const SILENT_FOR_MS = 7 * 24 * 60 * 60_000;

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
    createdAtMs: attempt.created_at_ms,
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
      reference: refund.reference,
      amount: refund.amount,
      state: refund.state,
      createdAtMs: refund.created_at_ms,
    })),
    needsReview: order.needs_review === 1,
    disputed: order.disputed === 1,
    expiresAtMs: order.expires_at_ms,
    createdAtMs: order.created_at_ms,
    attempts: attempts.map(attemptView),
  };
}

export function orderStateOf({ order, attempts, refunds }: LoadedOrder, nowMs: number): OrderState {
  return computeOrderState(
    {
      amount: order.amount,
      expiresAtMs: order.expires_at_ms,
      cancelledAtMs: order.cancelled_at_ms,
      attemptStates: attempts.map((attempt) => attempt.state),
      refundedAmount: refundTotal(refunds, ['succeeded']),
    },
    nowMs,
  );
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
 * its last step. The attempt then stays active, and the rail's event decides it. When another
 * writer changed the attempt, for example a start that stored its provider payment, this reads
 * it and decides again, so that no provider payment stays open.
 */
export async function endAttempt(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
  state: 'cancelled' | 'expired',
): Promise<boolean> {
  let current: AttemptRow | null = attempt;
  for (let round = 0; current && round < ROUNDS; round++) {
    if (!isActiveAttempt(current.state)) return current.state !== 'succeeded';
    if (current.rail_ref) {
      const rail = await requireRail(context, order.project_id, current.rail_id);
      // `not_supported`: the attempt ends here, and money that still arrives is recorded as an
      // unexpected payment.
      if ((await rail.cancel(current.rail_ref)).kind === 'too_late') return false;
    }
    if (await changeAttempt(context.db, current, { state }, context.now())) return true;
    current = await getAttempt(context.db, attempt.attempt_id);
  }
  return false;
}

/**
 * Cancels the provider payment of an ended attempt, or sets when to try again. An account that is
 * gone never answers, so the tries end after some days. The provider ends such a payment itself.
 */
async function cancelEnded(
  context: CheckoutContext,
  projectId: string,
  attempt: Pick<AttemptRow, 'attempt_id' | 'rail_id' | 'created_at_ms'>,
  ref: string,
): Promise<void> {
  let done = false;
  try {
    const rail = await requireRail(context, projectId, attempt.rail_id);
    const { kind } = await rail.cancel(ref);
    // Its webhook can have come while the account gave no answer, and then nobody recorded it.
    const payment = kind === 'too_late' ? await rail.read(ref) : null;
    const ended = payment?.paid ? await getAttempt(context.db, attempt.attempt_id) : null;
    if (payment && ended && !isActiveAttempt(ended.state))
      await applyRailPayment(context, ended, ref, payment);
    // A payment in its last step brings its money, or it can be cancelled later.
    done = !payment || !isActiveAttempt(payment.state);
  } catch (error) {
    if (!isNoAnswer(error)) throw error;
  }
  const nowMs = context.now();
  const again = !done && nowMs - attempt.created_at_ms < CANCEL_FOR_MS;
  await setCancelDue(context.db, attempt.attempt_id, again ? nowMs + CANCEL_RETRY_MS : null);
}

/** The work of the schedule: cancels again what a provider did not answer. */
export function dueCancels(context: CheckoutContext): Promise<DueCancel[]> {
  return listDueCancels(context.db, context.now(), CANCEL_BATCH);
}

export function cancelDue(context: CheckoutContext, due: DueCancel): Promise<void> {
  return cancelEnded(context, due.project_id, due, due.rail_ref);
}

/** The provider gave no answer, refused, or has no account here. */
function isNoAnswer(error: unknown): boolean {
  return error instanceof RailError || error instanceof CheckoutError;
}

/**
 * Brings an order up to date: ends each attempt that is past its deadline, computes the order
 * state and stores it with its event when it changed. Each reader and writer calls this first.
 */
export async function settleOrder(context: CheckoutContext, orderId: string): Promise<LoadedOrder> {
  for (let round = 0; round < ROUNDS; round++) {
    const settled = await settleOnce(context, orderId);
    if (settled) return settled;
  }
  throw new Error('The order changed too often');
}

/**
 * Ends an attempt that is past its deadline. When the payment is in its last step, or the provider
 * gives no answer, a later settle tries again. A payment that stays in its last step for days, or a
 * provider that gives no answer for days, for example because its account is gone, holds the order
 * no longer: the attempt ends, and money that still arrives is an unexpected payment.
 */
async function endOverdue(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
): Promise<void> {
  const nowMs = context.now();
  let brings = false;
  try {
    if (await endAttempt(context, order, attempt, 'expired')) return;
    // In its last step, or paid, and then the webhook is missing.
    const rail = await requireRail(context, order.project_id, attempt.rail_id);
    brings = attempt.rail_ref !== null && (await rail.read(attempt.rail_ref)).paid !== null;
  } catch (error) {
    if (!isNoAnswer(error)) throw error;
  }
  if (!brings && nowMs - attempt.deadline_ms >= SILENT_FOR_MS) {
    const change = { state: 'expired', cancelDueMs: nowMs + CANCEL_RETRY_MS } as const;
    if (await changeAttempt(context.db, attempt, change, nowMs)) return;
  }
  await setAttemptRetry(context.db, attempt.attempt_id, nowMs + CANCEL_RETRY_MS);
}

/** Null when another writer changed the order between the read and the write. */
async function settleOnce(context: CheckoutContext, orderId: string): Promise<LoadedOrder | null> {
  let loaded = await loadOrder(context, orderId);
  if (!loaded) throw new CheckoutError('not_found', 'No such order');
  const nowMs = context.now();
  const overdue = loaded.attempts.filter(
    (attempt) =>
      isActiveAttempt(attempt.state) &&
      attempt.deadline_ms <= nowMs &&
      (attempt.retry_at_ms ?? 0) <= nowMs,
  );
  for (const attempt of overdue) await endOverdue(context, loaded.order, attempt);
  if (overdue.length > 0) loaded = (await loadOrder(context, orderId)) ?? loaded;

  const { order, attempts, refunds } = loaded;
  const state = orderStateOf(loaded, nowMs);
  if (state === order.state) return loaded;
  const settled = { order: { ...order, state }, attempts, refunds };
  const type = STATE_EVENTS[state];
  const event = type ? eventOf(context, settled, type, state) : null;
  return (await changeOrderState(context.db, order, state, event)) ? settled : null;
}

type Money = { readonly amount: number; readonly currency: string };

/** Records money that the order did not wait for. It never changes the order state alone. */
async function recordUnexpected(
  context: CheckoutContext,
  loaded: LoadedOrder,
  attempt: AttemptRow,
  railRef: string,
  { amount, currency }: Money,
  reason: 'attempt_not_active' | 'wrong_amount',
  waits: WaitingMoney | null = null,
): Promise<void> {
  const marked = { ...loaded, order: { ...loaded.order, needs_review: 1 } };
  const paymentId = secureRandomId('pay', 16);
  const payment = { id: paymentId, rail: attempt.rail_id, amount, currency, reason };
  await recordUnexpectedPayment(
    context.db,
    { paymentId, attempt, railRef, amount, currency, reason, waits },
    eventOf(context, marked, 'order.unexpected_payment', `unexpected:${paymentId}`, { payment }),
  );
}

/**
 * Records money that waits at the provider and paid no payment, for example a bank transfer that
 * came after its attempt was cancelled, or the rest of a transfer that was too large. The record
 * is stored only while the attempt has the state that decided what the report means.
 */
export async function recordUnmatchedFunds(
  context: CheckoutContext,
  first: AttemptRow,
  funds: Extract<RailEvent, { kind: 'unmatched_funds' }>,
): Promise<void> {
  let attempt = first;
  for (let round = 0; round < ROUNDS; round++) {
    const { attempt_id: id, state } = attempt;
    const loaded = await loadOrder(context, attempt.order_id);
    // The payment of this report is complete, so the part of it waits no more.
    if (!loaded || (funds.place === 'payment' && state === 'succeeded')) return;
    const active = isActiveAttempt(state);
    // A payment that the provider did not cancel yet still keeps the part.
    const moved = funds.place === 'payment' && !active && attempt.cancel_due_ms === null;
    const ref = moved ? funds.balanceRef : funds.ref;
    const reason = state === 'succeeded' || active ? 'wrong_amount' : 'attempt_not_active';
    const kind = moved ? 'moved' : funds.place;
    const waits = { kind, report: funds.report } as const;
    await recordUnexpected(context, loaded, attempt, ref, funds, reason, waits);
    const now = await getAttempt(context.db, id);
    if (!now || now.state === state) return;
    attempt = now;
  }
  throw new Error('The attempt changed too often. The provider sends the event again');
}

/**
 * A second provider payment that names an attempt with a payment. Its money is recorded, and if
 * nobody paid it yet, it must not stay open.
 */
export async function recordOtherPayment(
  context: CheckoutContext,
  attempt: AttemptRow,
  railRef: string,
  payment: RailPaymentState,
): Promise<void> {
  const loaded = await loadOrder(context, attempt.order_id);
  if (!loaded) return;
  if (isActiveAttempt(payment.state)) {
    await (await requireRail(context, loaded.order.project_id, attempt.rail_id)).cancel(railRef);
  } else if (payment.paid) {
    await recordUnexpected(context, loaded, attempt, railRef, payment.paid, 'attempt_not_active');
  }
}

/** The loaded order with another state of one attempt, as it is after the write. */
function withAttempt(
  loaded: LoadedOrder,
  attemptId: string,
  state: AttemptRow['state'],
): LoadedOrder {
  const attempts = loaded.attempts.map((attempt) =>
    attempt.attempt_id === attemptId ? { ...attempt, state } : attempt,
  );
  return { ...loaded, attempts };
}

/** What else changes in the transaction that moves an attempt to `state`. */
function followUps(
  context: CheckoutContext,
  loaded: LoadedOrder,
  attempt: AttemptRow,
  state: AttemptRow['state'],
): D1Statement[] {
  const { attempt_id: attemptId } = attempt;
  if (state === 'pending_offline') {
    // Tells the merchant that the order waits for a store payment or a bank transfer.
    const next = withAttempt(loaded, attemptId, state);
    const event = eventOf(context, next, 'order.pending', `pending:${attemptId}`);
    return [insertEventStatement(context.db, event, attemptHasState(attemptId, state))];
  }
  if (state !== 'succeeded') return [];
  const { customer } = storedInput(attempt).rail;
  return paidStatements(
    context.db,
    attempt,
    customer && {
      projectId: loaded.order.project_id,
      issuer: customer.issuer,
      subject: customer.subject,
      saves: customer.save,
    },
    context.now(),
  );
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
      attempt,
      { state, failureJson: failure, railRef: attempt.rail_ref ?? railRef },
      context.now(),
      followUps(context, loaded, attempt, state),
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
    return await move(payment.state);
  }
  const { attempt_id: attemptId } = attempt;
  if (!isActiveAttempt(attempt.state) && isActiveAttempt(payment.state)) {
    // The attempt ended while its start had no answer, so nobody cancelled this payment.
    await keepForCancel(context.db, attemptId, railRef, context.now());
    await cancelEnded(context, order.project_id, attempt, railRef);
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
  for (let round = 0; current && round < ROUNDS; round++) {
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

function startOf(attempt: AttemptRow): RailStart | null {
  return attempt.start_json ? (JSON.parse(attempt.start_json) as RailStart) : null;
}

function startedView(attempt: AttemptRow): StartedAttempt {
  return { ...attemptView(attempt), start: startOf(attempt) };
}

/** True for a voucher, bank details or a wallet link, which the customer can continue. */
function hasNextStep(attempt: AttemptRow): boolean {
  const start = startOf(attempt);
  return start !== null && isNextStep(start);
}

/**
 * The active attempt as a browser with the client token sees it. Card fields, a wallet button and
 * the action of a saved card belong to the customer who started the payment: another person who
 * pays it would save a card for that customer, or put the order into that customer's history. So
 * only that customer continues it. A voucher, bank details or a wallet link is for each browser.
 */
function sessionAttempt(
  attempt: AttemptRow,
  customer: Customer | null,
  received: boolean,
): NonNullable<CheckoutSession['attempt']> {
  const owner = storedInput(attempt).rail.customer;
  const own = owner?.subject === customer?.subject && owner?.issuer === customer?.issuer;
  return {
    ...attemptView(attempt),
    start: own || hasNextStep(attempt) ? startOf(attempt) : null,
    savesCard: own && owner?.save === true,
    received,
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
    // A card at the issuer's check takes no other card, so the customer gets a new payment.
    const atIssuer = active.state === 'requires_action' && !hasNextStep(active);
    if (
      active.method === input.method &&
      active.rail_id === railId &&
      storedInput(active).request === request &&
      !atIssuer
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
    customer_ref: null,
    deadline_ms: order.expires_at_ms + IN_FLIGHT_GRACE_MS,
    retry_at_ms: null,
    cancel_due_ms: null,
    created_at_ms: nowMs,
  };
  // The attempt is stored before the rail call, so a retry finds it.
  const stored = await insertAttempt(context.db, attempt).catch((error: unknown) => {
    if (!isUniqueConflict(error)) throw error;
    return false;
  });
  if (!stored) {
    throw new CheckoutError('order_not_open', 'The order changed while the payment started');
  }
  return await runStart(context, order, attempt);
}

type StoredInput = { readonly request: string; readonly rail: RailAttempt };

function storedInput(attempt: AttemptRow): StoredInput {
  return JSON.parse(attempt.input_json) as StoredInput;
}

/**
 * Ends an attempt that the rail refused, also its provider payment when it has one. Returns the
 * error for the caller.
 */
async function refuseStart(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
  error: RailError,
): Promise<CheckoutError> {
  const failureJson = JSON.stringify({ code: error.code, message: error.message });
  const change = { state: 'failed', failureJson } as const;
  if ((await changeAttempt(context.db, attempt, change, context.now())) && attempt.rail_ref)
    await cancelEnded(context, order.project_id, attempt, attempt.rail_ref);
  const code = error.kind === 'refused' ? 'rail_refused' : 'rail_unavailable';
  return new CheckoutError(code, error.message);
}

/** The state that the answer of a rail call gives. Only a rail event gives `succeeded`. */
function answeredState(payment: RailPaymentState): AttemptRow['state'] {
  return payment.state === 'succeeded' ? 'requires_action' : payment.state;
}

/** Makes the rail call of a stored attempt. A second call with the same attempt is safe. */
async function runStart(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
): Promise<StartedAttempt> {
  const rail = await requireRail(context, order.project_id, attempt.rail_id);
  const { rail: input } = storedInput(attempt);
  let started: RailStarted;
  try {
    started = await rail.start(input);
  } catch (error) {
    if (!(error instanceof RailError)) throw error;
    // No answer: the attempt stays, and a repeat of the request makes the same call. A refusal
    // ends the attempt, and so does a fault, because the provider can repeat that answer for the
    // same key. Nobody can pay such a payment: what a customer needs for it was in the answer.
    if (error.kind === 'unavailable') throw new CheckoutError('rail_unavailable', error.message);
    throw await refuseStart(context, order, attempt, error);
  }
  const view = await storeStart(context, order, attempt, started, answeredState(started.payment));
  if (started.start || !rail.charge) return view;
  return await chargeSavedCard(context, order, rail, attempt.attempt_id, started.ref, input);
}

/** Stores the answer of a rail call, with the next step of the customer. */
async function storeStart(
  context: CheckoutContext,
  order: OrderRow,
  attempt: AttemptRow,
  started: Pick<RailStarted, 'ref' | 'start' | 'customerRef' | 'deadlineMs'>,
  state: AttemptRow['state'],
): Promise<StartedAttempt> {
  const { attempt_id: attemptId } = attempt;
  const loaded = await loadOrder(context, order.order_id);
  const change = {
    railRef: started.ref,
    ...(started.start ? { startJson: JSON.stringify(started.start) } : {}),
    ...(started.customerRef ? { customerRef: started.customerRef } : {}),
    ...deadlineOf(attempt, started),
  };
  const fits = attempt.rail_ref === null || attempt.rail_ref === started.ref;
  const follow = loaded ? followUps(context, loaded, attempt, state) : [];
  if (
    fits &&
    canStoreStart(attempt.state, state) &&
    (await changeAttempt(context.db, attempt, { state, ...change }, context.now(), follow))
  ) {
    return { ...attemptView({ ...attempt, state }), start: started.start };
  }
  const current = await getAttempt(context.db, attemptId);
  if (
    current?.rail_ref === started.ref &&
    (isActiveAttempt(current.state) || current.state === 'succeeded')
  ) {
    // The webhook, or the same request, was first. It did not know the next step.
    await completeStart(context.db, attemptId, started.ref, change);
    return { ...attemptView(current), start: started.start };
  }
  // The attempt ended while the rail call ran. Its provider payment must not stay open.
  await keepForCancel(context.db, attemptId, started.ref, context.now());
  await cancelEnded(context, order.project_id, attempt, started.ref);
  throw new CheckoutError('order_not_open', 'The payment was cancelled while it started');
}

/**
 * A voucher or bank details can wait longer than the order, and a store takes a voucher for some
 * time after its deadline. Card fields can end before the order, and then the customer gets new ones.
 */
function deadlineOf(
  attempt: AttemptRow,
  { start, deadlineMs }: Pick<RailStarted, 'start' | 'deadlineMs'>,
): { readonly deadlineMs?: number } {
  if (deadlineMs === undefined) return {};
  const waits = start?.kind === 'voucher' || start?.kind === 'bank_details';
  return {
    deadlineMs: waits ? deadlineMs + OFFLINE_GRACE_MS : Math.min(attempt.deadline_ms, deadlineMs),
  };
}

/** An answer can repeat what the attempt has, or move it. It never moves it back. */
function canStoreStart(from: AttemptRow['state'], to: AttemptRow['state']): boolean {
  return from === to || (from === 'created' && canMoveAttempt(from, to));
}

/**
 * Charges the saved card of a one-tap payment. The attempt has the provider payment before this
 * call, so a change of method cancels it, or learns that the charge was first.
 */
async function chargeSavedCard(
  context: CheckoutContext,
  order: OrderRow,
  rail: PaymentRail,
  attemptId: string,
  ref: string,
  input: RailAttempt,
): Promise<StartedAttempt> {
  const attempt = await getAttempt(context.db, attemptId);
  if (!attempt || !rail.charge || !isActiveAttempt(attempt.state)) {
    throw new CheckoutError('order_not_open', 'The payment was cancelled while it started');
  }
  try {
    const { payment, start } = await rail.charge(ref, input);
    return await storeStart(context, order, attempt, { ref, start }, answeredState(payment));
  } catch (error) {
    if (!(error instanceof RailError)) throw error;
    if (error.kind !== 'refused') throw new CheckoutError('rail_unavailable', error.message);
    throw await refuseStart(context, order, attempt, error);
  }
}

/**
 * Reads the payment of the active attempt at the provider, for a customer who waits for it. A
 * refusal, or the end of the payment, then shows before its webhook. Money that arrived is only
 * reported: the webhook moves the attempt. With no answer of the provider, the customer sees what
 * the Worker knows.
 */
async function readProvider(
  context: CheckoutContext,
  loaded: LoadedOrder,
): Promise<'received' | 'waits' | 'no_answer'> {
  const attempt = loaded.attempts.find(({ state }) => isActiveAttempt(state));
  if (!attempt?.rail_ref) return 'waits';
  try {
    const rail = await requireRail(context, loaded.order.project_id, attempt.rail_id);
    const payment = await soon(rail.read(attempt.rail_ref));
    if (payment.state === 'succeeded') return 'received';
    await applyRailPayment(context, attempt, attempt.rail_ref, payment);
    return 'waits';
  } catch (error) {
    if (!isNoAnswer(error)) throw error;
    return 'no_answer';
  }
}

/** The frame lists this many orders of the customer at a time. */
const CUSTOMER_PAGE = 10;
const HAS_MONEY: readonly OrderState[] = ['paid', 'partially_refunded', 'refunded'];

/**
 * A page of the signed-in customer's orders in the project of `order`, newest first, for the
 * frame: those with a payment, and an open one whose voucher or bank details wait. The order of
 * the frame is not in it.
 */
export async function customerOrderPage(
  context: CheckoutContext,
  order: OrderRow,
  customer: Customer | null,
  before: string | null,
): Promise<CustomerOrderPage> {
  // As the session read: a login of another customer of this order is a guest here.
  if (!customer || (order.customer_subject && order.customer_subject !== customer.subject)) {
    throw new CheckoutError('unauthorized', 'The list is for the signed-in customer of the order');
  }
  const ids = await listProjectOrderIds(context.db, order.project_id, {
    needsReview: false,
    customer: customer.subject,
    withPayment: true,
    except: order.order_id,
    before,
    limit: CUSTOMER_PAGE,
  });
  const orders: CustomerOrder[] = [];
  for (const id of ids) {
    const loaded = await settleOrder(context, id);
    const view = orderView(loaded);
    const waits = loaded.attempts.find((attempt) => attempt.state === 'pending_offline');
    const step = waits ? startOf(waits) : null;
    const waiting =
      waits && (step?.kind === 'voucher' || step?.kind === 'bank_details')
        ? { method: waits.method, step }
        : null;
    // The query read the stored state. The order can have ended since: a voucher lapsed, or the
    // merchant cancelled it. Only an order with money, or one that waits, is in the list.
    const shown = view.state === 'open' ? waiting !== null : HAS_MONEY.includes(view.state);
    if (!shown) continue;
    const { id: orderId, reference, state, currency, amount, refundedAmount, createdAtMs } = view;
    orders.push({
      id: orderId,
      reference,
      state,
      currency,
      amount,
      refundedAmount,
      createdAtMs,
      waiting: view.state === 'open' ? waiting : null,
    });
  }
  return { orders, next: ids.length === CUSTOMER_PAGE ? (ids.at(-1) ?? null) : null };
}

/**
 * What the checkout frame reads: the order, the methods that can pay it, the active attempt.
 * `cards`: also the saved cards, which the provider has. `provider`: what the provider says of
 * the payment now.
 */
export async function readSession(
  context: CheckoutContext,
  orderId: string,
  customer: Customer | null,
  reads: { readonly cards: boolean; readonly provider: boolean },
): Promise<CheckoutSession> {
  let loaded = await settleOrder(context, orderId);
  const provider = reads.provider ? await readProvider(context, loaded) : 'waits';
  if (reads.provider) loaded = await settleOrder(context, orderId);
  const { order, attempts } = loaded;
  const view = orderView(loaded);
  const open = order.state === 'open' && context.now() < order.expires_at_ms;
  // The project's theme is also the look of the receipt and of a closed order.
  const project = await getProject(context.db, order.project_id);
  const accounts = open ? await listRailAccounts(context.db, order.project_id) : [];
  const connected = new Set(accounts.map((account) => account.rail_id));
  const config = project ? projectConfig(project) : null;
  const routing = open ? (config?.routing ?? {}) : {};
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
    attempt: active ? sessionAttempt(active, customer, provider === 'received') : null,
    providerAnswered: provider !== 'no_answer',
    theme: config?.theme ?? {},
    customer: open
      ? await customerView(context, order, config?.identity ?? null, customer, {
          rail: routing.card,
          withCards: reads.cards,
        })
      : { kind: 'none' },
  };
}
