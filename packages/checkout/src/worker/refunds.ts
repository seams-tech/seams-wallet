import { secureRandomId } from '@shared/utils/secureRandomId';
import { isPlainObject, isString } from '@shared/utils/validation';
import { isPositiveAmount } from '../shared/money';
import type { CheckoutContext } from './context';
import { isUniqueConflict } from './d1';
import {
  CheckoutError,
  eventOf,
  loadOrder,
  orderStateOf,
  refundTotal,
  requireRail,
  settleOrder,
  type LoadedOrder,
} from './payments';
import { RailError, type RailRefundState } from './rails/rail';
import {
  acceptRefund,
  countRefundCall,
  endRefund,
  getAttempt,
  getOrder,
  getRefund,
  insertRefund,
  markDisputed,
  type AttemptRow,
  type RefundRow,
} from './store';

const RETRY_WINDOW_MS = 23 * 60 * 60_000;
/** A call that went out can still reach the provider for this time. */
const CALL_LIFE_MS = 10 * 60_000;
/** How often a writer reads a refund again when another writer was first. */
const ROUNDS = 5;
const MAX_REFERENCE = 200;
/** The reference of a refund that the provider made, before the provider's refund ID. */
const AT_PROVIDER = 'provider:';

function notPossible(message: string): CheckoutError {
  return new CheckoutError('refund_not_possible', message);
}

/**
 * Ends a refund, when it still has the state that the caller read, and settles its order. A
 * complete refund changes the order state through `settleOrder` and sends `order.refunded` once. A
 * refund that failed sends `order.refund_failed`, also when it was complete before: a bank can
 * give the money back. Returns false when another writer was first.
 */
async function endAs(
  context: CheckoutContext,
  refund: RefundRow,
  state: 'succeeded' | 'failed',
  calls?: number,
): Promise<boolean> {
  const loaded = await loadOrder(context, refund.order_id);
  if (!loaded) return true;
  const refunds = loaded.refunds.map((other) =>
    other.refund_id === refund.refund_id ? { ...other, state } : other,
  );
  // The order as it is after this write.
  const order = {
    ...loaded.order,
    state: orderStateOf({ ...loaded, refunds }, context.now()),
    needs_review: refund.state === 'pending' ? loaded.order.needs_review : 1,
  };
  const { refund_id: id, reference, amount } = refund;
  const type = state === 'succeeded' ? 'order.refunded' : 'order.refund_failed';
  const event = eventOf(context, { ...loaded, refunds, order }, type, `${type}:${id}`, {
    refund: { id, reference, amount, state },
  });
  const ended = await endRefund(context.db, refund, state, event, calls);
  if (ended) await settleOrder(context, refund.order_id);
  return ended;
}

/**
 * Gives a refund the state that the provider has now. It reads the refund before the provider, and
 * writes only over that read, so an old answer never replaces a newer one. Returns what the
 * provider has.
 */
export async function syncRefund(
  context: CheckoutContext,
  refundId: string,
): Promise<RailRefundState> {
  for (let round = 0; round < ROUNDS; round++) {
    const refund = await getRefund(context.db, refundId);
    const order = refund ? await getOrder(context.db, refund.order_id) : null;
    const attempt = refund ? await getAttempt(context.db, refund.attempt_id) : null;
    if (!refund || !order || !attempt?.rail_ref) return 'unknown';
    const rail = await requireRail(context, order.project_id, attempt.rail_id);
    const state = await rail.readRefund(attempt.rail_ref, refund.amount, refundId);
    if (state === 'pending') await acceptRefund(context.db, refundId);
    const ended = state === 'succeeded' || state === 'failed';
    if (!ended || state === refund.state || (await endAs(context, refund, state))) {
      // A write that was lost before can have left the order with its old state.
      await settleOrder(context, refund.order_id);
      return state;
    }
  }
  throw new Error('The refund changed too often. The provider sends the event again');
}

/** True when only the provider can refund the payment of this order, in its dashboard. */
export function refundsOnlyAtProvider(context: CheckoutContext, loaded: LoadedOrder): boolean {
  const paid = loaded.attempts.find((attempt) => attempt.state === 'succeeded');
  const rail = paid ? context.rails.get(paid.rail_id) : undefined;
  return Boolean(paid && rail?.refundsAtProviderOnly.has(paid.method));
}

/** True for the record of a refund that the provider made in its dashboard. */
function isProviderRecord(refund: RefundRow): boolean {
  return refund.reference.startsWith(AT_PROVIDER);
}

/**
 * A new refund of `amount`, or of all that is left, stored before any rail call so that a retry
 * uses the same ID at the provider. The store checks the amount again, in the same write. A record
 * (`atProvider`) is only for a payment that only the provider can refund, and a refund of the
 * checkout only for the others.
 */
async function newRefund(
  context: CheckoutContext,
  loaded: LoadedOrder,
  reference: string,
  requested: unknown,
  atProvider: boolean,
): Promise<RefundRow> {
  const { order, attempts, refunds } = loaded;
  const paid = attempts.find((attempt) => attempt.state === 'succeeded');
  if (!paid || (order.state !== 'paid' && order.state !== 'partially_refunded')) {
    throw notPossible(`The order is ${order.state}`);
  }
  if (refundsOnlyAtProvider(context, loaded) !== atProvider) {
    throw notPossible(
      atProvider
        ? 'The checkout refunds this payment through its provider'
        : 'Only the provider can refund this payment. Refund it there, and record it',
    );
  }
  // A pending refund keeps its amount, so two refunds cannot send back more than was paid.
  const left = order.amount - refundTotal(refunds, ['succeeded', 'pending']);
  const amount = requested ?? left;
  if (!isPositiveAmount(amount) || amount > left) {
    throw notPossible(`The refund amount is a positive integer of at most ${left}`);
  }
  const refund: RefundRow = {
    refund_id: secureRandomId('ref', 16),
    order_id: order.order_id,
    attempt_id: paid.attempt_id,
    reference,
    amount,
    state: 'pending',
    accepted: 0,
    calls: 0,
    called_at_ms: null,
    created_at_ms: context.now(),
  };
  const stored = await insertRefund(context.db, refund).catch((error: unknown) => {
    if (!isUniqueConflict(error)) throw error;
    return false;
  });
  if (!stored) throw notPossible('Another refund took the amount first');
  return refund;
}

/** The refund that has this reference, when a repeat names the same amount. */
function sameRefund(loaded: LoadedOrder, reference: string, amount: unknown): RefundRow | null {
  const existing = loaded.refunds.find((refund) => refund.reference === reference);
  if (existing && amount !== undefined && amount !== existing.amount) {
    throw new CheckoutError('reference_reused', 'Another refund has this reference');
  }
  return existing ?? null;
}

/** The refund of a request: a new one, or the one that has this reference. */
async function refundOf(
  context: CheckoutContext,
  loaded: LoadedOrder,
  input: unknown,
): Promise<RefundRow> {
  const body = isPlainObject(input) ? input : {};
  const reference = isString(body.reference) ? body.reference.trim() : '';
  if (!reference || reference.length > MAX_REFERENCE) {
    throw new CheckoutError('invalid_request', 'The refund needs a reference');
  }
  if (reference.startsWith(AT_PROVIDER)) {
    throw new CheckoutError(
      'invalid_request',
      `A reference that starts with ${AT_PROVIDER} is a refund of the provider`,
    );
  }
  return (
    sameRefund(loaded, reference, body.amount) ??
    newRefund(context, loaded, reference, body.amount, false)
  );
}

/**
 * The operator refunded a payment in the provider's dashboard, because only the provider can
 * refund it, and records that refund here. The order then counts it, and the merchant gets
 * `order.refunded`. The provider's refund ID names the record, so a repeat is the same record.
 */
export async function recordProviderRefund(
  context: CheckoutContext,
  orderId: string,
  input: unknown,
): Promise<LoadedOrder> {
  const body = isPlainObject(input) ? input : {};
  const id = isString(body.providerRefundId) ? body.providerRefundId.trim() : '';
  if (!id || id.length > MAX_REFERENCE - AT_PROVIDER.length) {
    throw new CheckoutError('invalid_request', "The record needs the provider's refund ID");
  }
  if (!isPositiveAmount(body.amount)) {
    throw new CheckoutError('invalid_request', 'The record needs the amount of the refund');
  }
  const loaded = await settleOrder(context, orderId);
  const reference = `${AT_PROVIDER}${id}`;
  const refund =
    sameRefund(loaded, reference, body.amount) ??
    (await newRefund(context, loaded, reference, body.amount, true).catch(
      async (error: unknown) => {
        // A repeat of the same record can come at the same time, and take the reference first.
        const again = sameRefund(await settleOrder(context, orderId), reference, body.amount);
        if (again) return again;
        throw error;
      },
    ));
  if (refund.state === 'failed') throw notPossible('This refund failed. It is not a record');
  // The provider made it, so it is complete. A record whose end was lost ends with a repeat.
  if (refund.state === 'pending') await endAs(context, refund, 'succeeded');
  return (await loadOrder(context, orderId)) ?? loaded;
}

/**
 * Refunds a paid order through the rail of its payment: all of it, or `amount`. When the
 * provider gives no answer, the refund stays pending and the merchant sends the same request
 * again.
 */
export async function refundOrder(
  context: CheckoutContext,
  orderId: string,
  input: unknown,
): Promise<LoadedOrder> {
  const loaded = await settleOrder(context, orderId);
  const refund = await refundOf(context, loaded, input);
  if (refund.state === 'failed') throw notPossible('This refund failed. Use a new reference');
  if (refund.state === 'pending') {
    // A refund that the provider has is not sent again. Its event can be lost, so it is read.
    if (refund.accepted) await syncRefund(context, refund.refund_id);
    else await sendRefund(context, loaded, refund);
  }
  return (await loadOrder(context, orderId)) ?? loaded;
}

/**
 * Asks the rail to make a refund. A refund ends as `failed` only when that is sure: the one call
 * was refused, or the provider has no such refund and no call for it can run any more. Until then
 * it stays pending and keeps its amount, so that the money never goes back twice.
 */
async function sendRefund(
  context: CheckoutContext,
  { order, attempts }: LoadedOrder,
  refund: RefundRow,
): Promise<void> {
  const { refund_id: id } = refund;
  const attempt = attempts.find((candidate) => candidate.attempt_id === refund.attempt_id);
  if (!attempt?.rail_ref) throw notPossible('The payment has no provider reference');
  // A provider keeps an idempotency key for 24 hours. A later call could refund twice. So the
  // provider's own list decides, when no call of before can run any more.
  if (context.now() - refund.created_at_ms > RETRY_WINDOW_MS) {
    const state = await syncRefund(context, id);
    if (state === 'none' && canStillRun(context, refund)) {
      throw new CheckoutError('rail_unavailable', 'A call for this refund can still run');
    }
    if (state === 'none') await endAs(context, refund, 'failed', refund.calls);
    if (state === 'none' || state === 'failed') {
      throw notPossible('The provider did not make this refund. Use a new reference');
    }
    if (state === 'unknown') {
      throw notPossible(
        'The provider has refunds that can be this one. Look there, and set the result in the Console',
      );
    }
    return;
  }
  const rail = await requireRail(context, order.project_id, attempt.rail_id);
  const calls = await countRefundCall(context.db, id, context.now());
  if (calls === null) {
    // Another request with this reference ended the refund meanwhile.
    if ((await getRefund(context.db, id))?.state === 'succeeded') return;
    throw notPossible('This refund failed. Use a new reference');
  }
  try {
    const result = await rail.refund(attempt.rail_ref, refund.amount, id);
    if (result.kind === 'not_supported') {
      // The same for each call, so also for the ones before.
      await endAs(context, refund, 'failed');
      throw notPossible('The provider cannot refund this payment. Refund it at the provider');
    }
    if (result.state === 'pending') await acceptRefund(context.db, id);
    else if (!(await endAs(context, refund, 'succeeded'))) await syncRefund(context, id);
  } catch (error) {
    if (!(error instanceof RailError) || error.kind === 'unavailable') throw error;
    // Only the one call can say that the refund does not exist. After a fault, or when there was
    // another call, the provider says what it made.
    if (error.kind === 'refused' && calls === 1 && (await endAs(context, refund, 'failed', 1)))
      throw error;
    const state = await syncRefund(context, id);
    if (state === 'succeeded' || state === 'pending') return;
    throw error;
  }
}

/** True while a call for the refund can still reach the provider. */
function canStillRun(context: CheckoutContext, refund: RefundRow): boolean {
  return context.now() - (refund.called_at_ms ?? refund.created_at_ms) < CALL_LIFE_MS;
}

/**
 * True for a refund with no result, when no call for it can make one any more. A record is never
 * decided: it ends when it is recorded again.
 */
export function canDecideRefund(context: CheckoutContext, refund: RefundRow): boolean {
  const old = context.now() - refund.created_at_ms > RETRY_WINDOW_MS;
  return (
    refund.state === 'pending' && old && !canStillRun(context, refund) && !isProviderRecord(refund)
  );
}

/**
 * The operator looked at the provider and decides a refund that the rail cannot find there, or
 * whose account gives no answer any more. Only a refund whose calls are over can be decided.
 */
export async function decideRefund(
  context: CheckoutContext,
  orderId: string,
  input: unknown,
): Promise<LoadedOrder> {
  const body = isPlainObject(input) ? input : {};
  const { reference, state } = body;
  if (state !== 'succeeded' && state !== 'failed') {
    throw new CheckoutError('invalid_request', 'state is succeeded or failed');
  }
  const loaded = await settleOrder(context, orderId);
  const refund = loaded.refunds.find((candidate) => candidate.reference === reference);
  if (!refund) throw new CheckoutError('not_found', 'No such refund');
  // The provider has no refund of this ID, so a read would end the record as failed.
  if (isProviderRecord(refund)) throw notPossible('A record ends when it is recorded again');
  if (!canDecideRefund(context, refund)) {
    throw notPossible('The provider decides this refund');
  }
  const made = await syncRefund(context, refund.refund_id).catch((error: unknown) => {
    if (!(error instanceof RailError || error instanceof CheckoutError)) throw error;
    return 'unknown' as const;
  });
  if (made === 'pending') throw notPossible('The provider decides this refund');
  if (made === 'unknown') await endAs(context, refund, state, refund.calls);
  if (made === 'none') await endAs(context, refund, 'failed', refund.calls);
  return (await loadOrder(context, orderId)) ?? loaded;
}

/** Marks the order of a disputed payment and tells the merchant. */
export async function recordDispute(
  context: CheckoutContext,
  attempt: AttemptRow,
  disputeRef: string,
): Promise<void> {
  const loaded = await loadOrder(context, attempt.order_id);
  if (!loaded) return;
  const marked = { ...loaded, order: { ...loaded.order, disputed: 1 } };
  const dispute = { rail: attempt.rail_id, ref: disputeRef };
  await markDisputed(
    context.db,
    attempt.order_id,
    eventOf(context, marked, 'order.disputed', `disputed:${attempt.rail_id}:${disputeRef}`, {
      dispute,
    }),
  );
}
