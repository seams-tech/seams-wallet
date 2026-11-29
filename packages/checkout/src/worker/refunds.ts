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
import { RailError } from './rails/rail';
import {
  acceptRefund,
  endRefund,
  getRefund,
  insertRefund,
  markDisputed,
  type AttemptRow,
  type RefundRow,
} from './store';

const RETRY_WINDOW_MS = 23 * 60 * 60_000;
const MAX_REFERENCE = 200;

function notPossible(message: string): CheckoutError {
  return new CheckoutError('refund_not_possible', message);
}

/**
 * Ends a refund with the result of the rail. A complete refund changes the order state through
 * `settleOrder` and sends `order.refunded` once. A refund that failed sends
 * `order.refund_failed`, also when it was complete before: a bank can give the money back.
 */
export async function completeRefund(
  context: CheckoutContext,
  refundId: string,
  state: 'succeeded' | 'failed',
): Promise<void> {
  const refund = await getRefund(context.db, refundId);
  const ends = refund?.state === 'pending' || (refund?.state === 'succeeded' && state === 'failed');
  const loaded = refund ? await loadOrder(context, refund.order_id) : null;
  if (!refund || !loaded) return;
  if (ends) {
    // The order as it is after this write.
    const next = {
      ...loaded,
      refunds: loaded.refunds.map((other) =>
        other.refund_id === refundId ? { ...other, state } : other,
      ),
    };
    const order = {
      ...loaded.order,
      state: orderStateOf(next, context.now()),
      needs_review: refund.state === 'succeeded' ? 1 : loaded.order.needs_review,
    };
    const view = { id: refundId, reference: refund.reference, amount: refund.amount, state };
    const type = state === 'succeeded' ? 'order.refunded' : 'order.refund_failed';
    await endRefund(
      context.db,
      refund,
      state,
      eventOf(context, { ...next, order }, type, `${type}:${refundId}`, { refund: view }),
    );
  }
  await settleOrder(context, refund.order_id);
}

/** The refund of a request: a new one, or the one that has this reference. */
async function refundOf(
  context: CheckoutContext,
  loaded: LoadedOrder,
  input: unknown,
): Promise<RefundRow> {
  const { order, attempts, refunds } = loaded;
  const body = isPlainObject(input) ? input : {};
  const reference = isString(body.reference) ? body.reference.trim() : '';
  if (!reference || reference.length > MAX_REFERENCE) {
    throw new CheckoutError('invalid_request', 'The refund needs a reference');
  }
  const existing = refunds.find((refund) => refund.reference === reference);
  if (existing) {
    if (body.amount !== undefined && body.amount !== existing.amount) {
      throw new CheckoutError('reference_reused', 'Another refund has this reference');
    }
    return existing;
  }
  const paid = attempts.find((attempt) => attempt.state === 'succeeded');
  if (!paid || (order.state !== 'paid' && order.state !== 'partially_refunded')) {
    throw notPossible(`The order is ${order.state}`);
  }
  // A pending refund keeps its amount, so two refunds cannot send back more than was paid.
  const left = order.amount - refundTotal(refunds, ['succeeded', 'pending']);
  const amount = body.amount ?? left;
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
    created_at_ms: context.now(),
  };
  // The refund is stored before the rail call, so a retry uses the same ID at the provider.
  const stored = await insertRefund(context.db, refund).catch((error: unknown) => {
    if (!isUniqueConflict(error)) throw error;
    return false;
  });
  if (!stored) throw notPossible('Another refund took the amount first');
  return refund;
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
  if (refund.state === 'succeeded' || refund.accepted) return loaded;
  // A provider keeps an idempotency key for 24 hours. A later call could refund twice.
  if (context.now() - refund.created_at_ms > RETRY_WINDOW_MS) {
    throw notPossible('The refund is too old to send again. Check it at the provider');
  }
  const attempt = loaded.attempts.find((candidate) => candidate.attempt_id === refund.attempt_id);
  if (!attempt?.rail_ref) throw notPossible('The payment has no provider reference');
  const rail = await requireRail(context, loaded.order.project_id, attempt.rail_id);
  try {
    const result = await rail.refund(attempt.rail_ref, refund.amount, refund.refund_id);
    if (result.kind === 'not_supported') {
      await completeRefund(context, refund.refund_id, 'failed');
      throw notPossible('The provider cannot refund this payment. Refund it at the provider');
    }
    if (result.state === 'succeeded') await completeRefund(context, refund.refund_id, 'succeeded');
    else await acceptRefund(context.db, refund.refund_id);
  } catch (error) {
    if (error instanceof RailError && error.kind === 'refused') {
      await completeRefund(context, refund.refund_id, 'failed');
    }
    throw error;
  }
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
