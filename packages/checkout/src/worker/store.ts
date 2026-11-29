import type { CheckoutMethod } from '../shared/methods';
import type { Currency } from '../shared/money';
import { ACTIVE_ATTEMPT_STATES, type AttemptState, type OrderState } from '../shared/orderState';
import { changedRows, type D1, type D1Statement } from './d1';

export type ProjectRow = {
  readonly project_id: string;
  readonly config_json: string;
  readonly event_secret_sealed: string;
};

export type RailAccountRow = {
  readonly project_id: string;
  readonly rail_id: string;
  readonly public_json: string;
  readonly secrets_sealed: string;
};

export type OrderRow = {
  readonly order_id: string;
  readonly project_id: string;
  readonly reference: string;
  readonly currency: Currency;
  readonly amount: number;
  readonly lines_json: string;
  readonly shipping_amount: number;
  readonly customer_email: string | null;
  readonly state: OrderState;
  readonly needs_review: number;
  readonly disputed: number;
  readonly expires_at_ms: number;
  readonly cancelled_at_ms: number | null;
  readonly created_at_ms: number;
  readonly customer_subject: string | null;
};

export type AttemptRow = {
  readonly attempt_id: string;
  readonly order_id: string;
  readonly method: CheckoutMethod;
  readonly rail_id: string;
  readonly state: AttemptState;
  readonly input_json: string;
  readonly rail_ref: string | null;
  readonly start_json: string | null;
  readonly failure_json: string | null;
  readonly customer_ref: string | null;
  readonly deadline_ms: number;
  readonly created_at_ms: number;
};

export type RefundRow = {
  readonly refund_id: string;
  readonly order_id: string;
  readonly attempt_id: string;
  readonly reference: string;
  readonly amount: number;
  readonly state: 'pending' | 'succeeded' | 'failed';
  /** 1: the rail answered that it has the refund. */
  readonly accepted: number;
  readonly created_at_ms: number;
};

export type EventRow = {
  readonly event_id: string;
  readonly project_id: string;
  readonly payload_json: string;
  readonly delivery_attempts: number;
  readonly next_attempt_at_ms: number;
};

type NewEvent = {
  readonly eventId: string;
  readonly order: Pick<OrderRow, 'order_id' | 'project_id'>;
  readonly type: string;
  /** One event for each cause in one order. A second insert with the same cause does nothing. */
  readonly cause: string;
  readonly payloadJson: string;
  readonly nowMs: number;
};

const ACTIVE_STATES_SQL = ACTIVE_ATTEMPT_STATES.map((state) => `'${state}'`).join(', ');
/** True when the order ?1 has an attempt that is active or paid. */
const HAS_LIVE_ATTEMPT_SQL = `EXISTS (
  SELECT 1 FROM checkout_attempts
  WHERE order_id = ?1 AND state IN (${ACTIVE_STATES_SQL}, 'succeeded')
)`;

export function getProject(db: D1, projectId: string): Promise<ProjectRow | null> {
  return db
    .prepare('SELECT * FROM checkout_projects WHERE project_id = ?')
    .bind(projectId)
    .first<ProjectRow>();
}

/** Makes a project. Returns false when it exists: its event secret stays. */
export async function insertProject(db: D1, project: ProjectRow, nowMs: number): Promise<boolean> {
  const run = await db
    .prepare(
      `INSERT OR IGNORE INTO checkout_projects
         (project_id, config_json, event_secret_sealed, updated_at_ms)
       VALUES (?, ?, ?, ?)`,
    )
    .bind(project.project_id, project.config_json, project.event_secret_sealed, nowMs)
    .run();
  return changedRows(run) === 1;
}

export async function updateProjectConfig(
  db: D1,
  projectId: string,
  configJson: string,
  nowMs: number,
): Promise<void> {
  await db
    .prepare('UPDATE checkout_projects SET config_json = ?, updated_at_ms = ? WHERE project_id = ?')
    .bind(configJson, nowMs, projectId)
    .run();
}

export function getRailAccount(
  db: D1,
  projectId: string,
  railId: string,
): Promise<RailAccountRow | null> {
  return db
    .prepare('SELECT * FROM checkout_rail_accounts WHERE project_id = ? AND rail_id = ?')
    .bind(projectId, railId)
    .first<RailAccountRow>();
}

export async function listRailAccounts(db: D1, projectId: string): Promise<RailAccountRow[]> {
  const rows = await db
    .prepare('SELECT * FROM checkout_rail_accounts WHERE project_id = ? ORDER BY rail_id')
    .bind(projectId)
    .all<RailAccountRow>();
  return rows.results;
}

export async function putRailAccount(
  db: D1,
  account: RailAccountRow,
  nowMs: number,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO checkout_rail_accounts
         (project_id, rail_id, public_json, secrets_sealed, updated_at_ms)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (project_id, rail_id) DO UPDATE SET
         public_json = excluded.public_json,
         secrets_sealed = excluded.secrets_sealed,
         updated_at_ms = excluded.updated_at_ms`,
    )
    .bind(account.project_id, account.rail_id, account.public_json, account.secrets_sealed, nowMs)
    .run();
}

export async function insertOrder(db: D1, order: OrderRow): Promise<void> {
  await db
    .prepare(
      `INSERT INTO checkout_orders
         (order_id, project_id, reference, currency, amount, lines_json, shipping_amount,
          customer_email, customer_subject, state, expires_at_ms, created_at_ms)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      order.order_id,
      order.project_id,
      order.reference,
      order.currency,
      order.amount,
      order.lines_json,
      order.shipping_amount,
      order.customer_email,
      order.customer_subject,
      order.state,
      order.expires_at_ms,
      order.created_at_ms,
    )
    .run();
}

export function getOrder(db: D1, orderId: string): Promise<OrderRow | null> {
  return db
    .prepare('SELECT * FROM checkout_orders WHERE order_id = ?')
    .bind(orderId)
    .first<OrderRow>();
}

export function getOrderByReference(
  db: D1,
  projectId: string,
  reference: string,
): Promise<OrderRow | null> {
  return db
    .prepare('SELECT * FROM checkout_orders WHERE project_id = ? AND reference = ?')
    .bind(projectId, reference)
    .first<OrderRow>();
}

export async function listAttempts(db: D1, orderId: string): Promise<AttemptRow[]> {
  const rows = await db
    .prepare('SELECT * FROM checkout_attempts WHERE order_id = ? ORDER BY rowid')
    .bind(orderId)
    .all<AttemptRow>();
  return rows.results;
}

export function getAttempt(db: D1, attemptId: string): Promise<AttemptRow | null> {
  return db
    .prepare('SELECT * FROM checkout_attempts WHERE attempt_id = ?')
    .bind(attemptId)
    .first<AttemptRow>();
}

export function findAttemptByRef(db: D1, railId: string, ref: string): Promise<AttemptRow | null> {
  return db
    .prepare('SELECT * FROM checkout_attempts WHERE rail_id = ? AND rail_ref = ?')
    .bind(railId, ref)
    .first<AttemptRow>();
}

/**
 * Stores a new attempt before the rail call, only while the order can take a payment. One
 * statement checks the order and writes, so a cancel or an expiry cannot come between. Returns
 * false for an order that cannot, and fails when the order has an active or paid attempt.
 */
export async function insertAttempt(db: D1, attempt: AttemptRow): Promise<boolean> {
  const run = await db
    .prepare(
      `INSERT INTO checkout_attempts
         (attempt_id, order_id, method, rail_id, state, input_json, deadline_ms,
          created_at_ms, updated_at_ms)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8 FROM checkout_orders
       WHERE order_id = ?2 AND state = 'open' AND cancelled_at_ms IS NULL AND expires_at_ms > ?8`,
    )
    .bind(
      attempt.attempt_id,
      attempt.order_id,
      attempt.method,
      attempt.rail_id,
      attempt.state,
      attempt.input_json,
      attempt.deadline_ms,
      attempt.created_at_ms,
    )
    .run();
  return changedRows(run) === 1;
}

type AttemptChange = {
  readonly state: AttemptState;
  readonly railRef?: string;
  readonly startJson?: string;
  readonly failureJson?: string | null;
  readonly customerRef?: string;
  readonly deadlineMs?: number;
  readonly cancelDueMs?: number;
};

/**
 * Changes an attempt only if it still has the state and the provider payment that the caller
 * read. Two writers that read the same row cannot both change it. `then` runs in the same
 * transaction, also when this writer was not first, so each of its statements checks the row.
 * Returns false when another writer was first.
 */
export async function changeAttempt(
  db: D1,
  from: Pick<AttemptRow, 'attempt_id' | 'state' | 'rail_ref'>,
  change: AttemptChange,
  nowMs: number,
  then: readonly D1Statement[] = [],
): Promise<boolean> {
  const update = db
    .prepare(
      `UPDATE checkout_attempts SET
         state = ?,
         rail_ref = coalesce(?, rail_ref),
         start_json = coalesce(?, start_json),
         failure_json = CASE WHEN ? THEN ? ELSE failure_json END,
         customer_ref = coalesce(?, customer_ref),
         deadline_ms = coalesce(?, deadline_ms),
         cancel_due_ms = coalesce(?, cancel_due_ms),
         updated_at_ms = ?
       WHERE attempt_id = ? AND state = ? AND rail_ref IS ?`,
    )
    .bind(
      change.state,
      change.railRef ?? null,
      change.startJson ?? null,
      change.failureJson === undefined ? 0 : 1,
      change.failureJson ?? null,
      change.customerRef ?? null,
      change.deadlineMs ?? null,
      change.cancelDueMs ?? null,
      nowMs,
      from.attempt_id,
      from.state,
      from.rail_ref,
    );
  const [run] = await db.batch([update, ...then]);
  return changedRows(run) === 1;
}

/**
 * Adds what the answer of the rail call says of a payment that its webhook already moved: the
 * next step of the customer, the deadline and the provider's customer.
 */
export async function completeStart(
  db: D1,
  attemptId: string,
  ref: string,
  start: Pick<AttemptChange, 'startJson' | 'customerRef' | 'deadlineMs'>,
): Promise<void> {
  await db
    .prepare(
      `UPDATE checkout_attempts SET
         start_json = coalesce(start_json, ?),
         customer_ref = coalesce(customer_ref, ?),
         deadline_ms = coalesce(?, deadline_ms)
       WHERE attempt_id = ? AND rail_ref = ?`,
    )
    .bind(
      start.startJson ?? null,
      start.customerRef ?? null,
      start.deadlineMs ?? null,
      attemptId,
      ref,
    )
    .run();
}

/** Keeps the provider payment of an attempt that ended during its rail call, to cancel it. */
export async function keepForCancel(
  db: D1,
  attemptId: string,
  ref: string,
  nowMs: number,
): Promise<void> {
  await db
    .prepare(
      `UPDATE checkout_attempts SET rail_ref = ?, cancel_due_ms = ?
       WHERE attempt_id = ? AND rail_ref IS NULL AND state NOT IN (${ACTIVE_STATES_SQL}, 'succeeded')`,
    )
    .bind(ref, nowMs, attemptId)
    .run();
}

/** Sets when the provider payment of an ended attempt is cancelled again. Null: it is done. */
export async function setCancelDue(
  db: D1,
  attemptId: string,
  cancelDueMs: number | null,
): Promise<void> {
  await db
    .prepare(
      `UPDATE checkout_attempts SET cancel_due_ms = ?
       WHERE attempt_id = ? AND state NOT IN (${ACTIVE_STATES_SQL}, 'succeeded')`,
    )
    .bind(cancelDueMs, attemptId)
    .run();
}

/** The ended attempts whose provider payment is cancelled again now. */
export async function listDueCancels(db: D1, nowMs: number, limit: number): Promise<AttemptRow[]> {
  const rows = await db
    .prepare(
      'SELECT * FROM checkout_attempts WHERE cancel_due_ms <= ? ORDER BY cancel_due_ms LIMIT ?',
    )
    .bind(nowMs, limit)
    .all<AttemptRow>();
  return rows.results;
}

/**
 * What follows when the payment of an attempt is complete, in the transaction that stores it:
 * the order gets its customer, the customer keeps the card that this payment saved, and a part
 * of a transfer that waited in this payment is not unexpected any more.
 */
export function paidStatements(
  db: D1,
  attempt: Pick<AttemptRow, 'attempt_id' | 'order_id' | 'rail_id'>,
  customer: {
    readonly projectId: string;
    readonly issuer: string;
    readonly subject: string;
    readonly saves: boolean;
  } | null,
  nowMs: number,
): D1Statement[] {
  const paid = `EXISTS (
    SELECT 1 FROM checkout_attempts WHERE attempt_id = ?2 AND state = 'succeeded'
  )`;
  const { attempt_id: attemptId, order_id: orderId } = attempt;
  const unexpected = [
    db
      .prepare(
        `DELETE FROM checkout_unexpected_payments
         WHERE order_id = ?1 AND attempt_id = ?2 AND place = 'payment' AND ${paid}`,
      )
      .bind(orderId, attemptId),
    db
      .prepare(
        `UPDATE checkout_orders SET needs_review = 0
         WHERE order_id = ?1 AND ${paid} AND NOT EXISTS (
           SELECT 1 FROM checkout_unexpected_payments WHERE order_id = ?1
         )`,
      )
      .bind(orderId, attemptId),
  ];
  if (!customer) return unexpected;
  const { projectId, issuer, subject, saves } = customer;
  return [
    ...unexpected,
    db
      .prepare(
        `UPDATE checkout_orders SET customer_subject = coalesce(customer_subject, ?3)
         WHERE order_id = ?1 AND ${paid}`,
      )
      .bind(orderId, attemptId, subject),
    ...(saves
      ? [
          db
            .prepare(
              `INSERT OR IGNORE INTO checkout_customers
                 (project_id, issuer, subject, rail_id, rail_customer_ref, created_at_ms)
               SELECT ?1, ?3, ?4, rail_id, customer_ref, ?5 FROM checkout_attempts
               WHERE attempt_id = ?2 AND state = 'succeeded' AND customer_ref IS NOT NULL`,
            )
            .bind(projectId, attemptId, issuer, subject, nowMs),
        ]
      : []),
  ];
}

/** What must be true when an event is stored, in the transaction that makes it true. */
type EventGuard = { readonly sql: string; readonly values: readonly string[] };

/**
 * Adds an event. With a guard, the event is stored only if the guard is true, so a writer that
 * was not first adds no event.
 */
export function insertEventStatement(db: D1, event: NewEvent, guard?: EventGuard): D1Statement {
  return db
    .prepare(
      `INSERT OR IGNORE INTO checkout_events
         (event_id, project_id, order_id, type, cause, payload_json, created_at_ms,
          next_attempt_at_ms)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?${guard ? ` WHERE ${guard.sql}` : ''}`,
    )
    .bind(
      event.eventId,
      event.order.project_id,
      event.order.order_id,
      event.type,
      event.cause,
      event.payloadJson,
      event.nowMs,
      event.nowMs,
      ...(guard?.values ?? []),
    );
}

export function attemptHasState(attemptId: string, state: AttemptState): EventGuard {
  return {
    sql: 'EXISTS (SELECT 1 FROM checkout_attempts WHERE attempt_id = ? AND state = ?)',
    values: [attemptId, state],
  };
}

/**
 * Writes a new order state, only over the state that the caller read, with its event. An order
 * with an active or paid attempt cannot expire or be cancelled. Returns false when the order
 * changed since the caller read it.
 */
export async function changeOrderState(
  db: D1,
  order: OrderRow,
  state: OrderState,
  event: NewEvent | null,
): Promise<boolean> {
  const ends = state === 'expired' || state === 'cancelled';
  const [run] = await db.batch([
    db
      .prepare(
        `UPDATE checkout_orders SET state = ?2
         WHERE order_id = ?1 AND state = ?3 ${ends ? `AND NOT ${HAS_LIVE_ATTEMPT_SQL}` : ''}`,
      )
      .bind(order.order_id, state, order.state),
    ...(event
      ? [
          insertEventStatement(db, event, {
            sql: 'EXISTS (SELECT 1 FROM checkout_orders WHERE order_id = ? AND state = ?)',
            values: [order.order_id, state],
          }),
        ]
      : []),
  ]);
  return changedRows(run) === 1;
}

/** Cancels an order that has no active or paid attempt. Returns false when it has one. */
export async function cancelOrderRow(db: D1, orderId: string, nowMs: number): Promise<boolean> {
  const run = await db
    .prepare(
      `UPDATE checkout_orders SET cancelled_at_ms = ?2
       WHERE order_id = ?1 AND cancelled_at_ms IS NULL AND NOT ${HAS_LIVE_ATTEMPT_SQL}`,
    )
    .bind(orderId, nowMs)
    .run();
  return changedRows(run) === 1;
}

type UnexpectedPayment = {
  readonly paymentId: string;
  readonly attempt: AttemptRow;
  readonly railRef: string;
  readonly amount: number;
  readonly currency: string;
  readonly reason: 'attempt_not_active' | 'wrong_amount';
  /** Where money waits that can still change. Null for one payment. */
  readonly place: 'payment' | 'balance' | null;
};

/**
 * Records money that the order did not wait for, marks the order for review and adds the event.
 * A second record of the same provider payment changes nothing. Money that waits has one record
 * for each place: a new amount replaces it, and money in the balance left its payment.
 */
export async function recordUnexpectedPayment(
  db: D1,
  payment: UnexpectedPayment,
  event: NewEvent,
): Promise<void> {
  const { attempt } = payment;
  const recorded = 'EXISTS (SELECT 1 FROM checkout_unexpected_payments WHERE payment_id = ?)';
  await db.batch([
    ...(payment.place === 'balance'
      ? [
          db
            .prepare(
              `DELETE FROM checkout_unexpected_payments WHERE attempt_id = ? AND place = 'payment'`,
            )
            .bind(attempt.attempt_id),
        ]
      : []),
    db
      .prepare(
        `INSERT INTO checkout_unexpected_payments
           (payment_id, order_id, attempt_id, rail_id, rail_ref, amount, currency, reason, place,
            created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (order_id, rail_id, rail_ref) DO UPDATE SET
           payment_id = excluded.payment_id, amount = excluded.amount, reason = excluded.reason,
           created_at_ms = excluded.created_at_ms
         WHERE excluded.place IS NOT NULL AND excluded.amount <> amount`,
      )
      .bind(
        payment.paymentId,
        attempt.order_id,
        attempt.attempt_id,
        attempt.rail_id,
        payment.railRef,
        payment.amount,
        payment.currency,
        payment.reason,
        payment.place,
        event.nowMs,
      ),
    db
      .prepare(
        // Only a new record opens a review: a repeated webhook finds the first record.
        `UPDATE checkout_orders SET needs_review = 1 WHERE order_id = ? AND ${recorded}`,
      )
      .bind(attempt.order_id, payment.paymentId),
    insertEventStatement(db, event, { sql: recorded, values: [payment.paymentId] }),
  ]);
}

export async function listRefunds(db: D1, orderId: string): Promise<RefundRow[]> {
  const rows = await db
    .prepare('SELECT * FROM checkout_refunds WHERE order_id = ? ORDER BY rowid')
    .bind(orderId)
    .all<RefundRow>();
  return rows.results;
}

export function getRefund(db: D1, refundId: string): Promise<RefundRow | null> {
  return db
    .prepare('SELECT * FROM checkout_refunds WHERE refund_id = ?')
    .bind(refundId)
    .first<RefundRow>();
}

/**
 * Stores a refund before the rail call, only when the order has that much left. One statement
 * checks and writes, so two refunds at the same time cannot take the same money.
 */
export async function insertRefund(db: D1, refund: RefundRow): Promise<boolean> {
  const run = await db
    .prepare(
      `INSERT INTO checkout_refunds
         (refund_id, order_id, attempt_id, amount, state, created_at_ms, updated_at_ms, reference)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7 FROM checkout_orders
       WHERE order_id = ?2 AND amount >= ?4 + (
         SELECT coalesce(sum(amount), 0) FROM checkout_refunds
         WHERE order_id = ?2 AND state IN ('pending', 'succeeded')
       )`,
    )
    .bind(
      refund.refund_id,
      refund.order_id,
      refund.attempt_id,
      refund.amount,
      refund.state,
      refund.created_at_ms,
      refund.reference,
    )
    .run();
  return changedRows(run) === 1;
}

/** Stores that the rail has a pending refund, so it is not sent again. */
export async function acceptRefund(db: D1, refundId: string): Promise<void> {
  await db
    .prepare('UPDATE checkout_refunds SET accepted = 1 WHERE refund_id = ?')
    .bind(refundId)
    .run();
}

/**
 * Ends a refund, with its event. A bank can also give back the money of a complete refund: then
 * the refund failed after all, and the merchant has to look at the order.
 */
export async function endRefund(
  db: D1,
  refund: RefundRow,
  state: 'succeeded' | 'failed',
  event: NewEvent,
): Promise<void> {
  const ended = 'EXISTS (SELECT 1 FROM checkout_refunds WHERE refund_id = ? AND state = ?)';
  await db.batch([
    db
      .prepare(
        `UPDATE checkout_refunds SET state = ?, updated_at_ms = ?, accepted = 1
         WHERE refund_id = ? AND state = ?`,
      )
      .bind(state, event.nowMs, refund.refund_id, refund.state),
    ...(refund.state === 'succeeded'
      ? [
          db
            .prepare(`UPDATE checkout_orders SET needs_review = 1 WHERE order_id = ? AND ${ended}`)
            .bind(refund.order_id, refund.refund_id, state),
        ]
      : []),
    insertEventStatement(db, event, { sql: ended, values: [refund.refund_id, state] }),
  ]);
}

/** Marks an order as disputed and adds the event. A repeat of the same dispute adds nothing. */
export async function markDisputed(db: D1, orderId: string, event: NewEvent): Promise<void> {
  await db.batch([
    db.prepare('UPDATE checkout_orders SET disputed = 1 WHERE order_id = ?').bind(orderId),
    insertEventStatement(db, event),
  ]);
}

type OrderFilter = {
  readonly needsReview: boolean;
  /** Only the orders of this customer. */
  readonly customer?: string;
  readonly beforeMs: number;
  readonly limit: number;
};

/** The newest orders of a project, before a time: the operator's list, or a customer's history. */
export async function listProjectOrderIds(
  db: D1,
  projectId: string,
  filter: OrderFilter,
): Promise<string[]> {
  const rows = await db
    .prepare(
      `SELECT order_id FROM checkout_orders
       WHERE project_id = ?1 AND created_at_ms < ?2 AND (?3 = 0 OR needs_review = 1)
         AND (?5 IS NULL OR customer_subject = ?5)
       ORDER BY created_at_ms DESC, rowid DESC LIMIT ?4`,
    )
    .bind(
      projectId,
      filter.beforeMs,
      filter.needsReview ? 1 : 0,
      filter.limit,
      filter.customer ?? null,
    )
    .all<{ order_id: string }>();
  return rows.results.map((row) => row.order_id);
}

type UnexpectedPaymentRow = {
  readonly payment_id: string;
  readonly rail_id: string;
  readonly rail_ref: string;
  readonly amount: number;
  readonly currency: string;
  readonly reason: string;
  readonly created_at_ms: number;
};

export async function listUnexpectedPayments(
  db: D1,
  orderId: string,
): Promise<UnexpectedPaymentRow[]> {
  const rows = await db
    .prepare(
      `SELECT payment_id, rail_id, rail_ref, amount, currency, reason, created_at_ms
       FROM checkout_unexpected_payments WHERE order_id = ? ORDER BY rowid`,
    )
    .bind(orderId)
    .all<UnexpectedPaymentRow>();
  return rows.results;
}

/**
 * Ends the review of an order when the operator saw each of its unexpected payments. They stay in
 * the database. Returns false when the order has a payment that is not in `paymentIds`.
 */
export async function clearReview(
  db: D1,
  orderId: string,
  paymentIds: readonly string[],
): Promise<boolean> {
  const run = await db
    .prepare(
      `UPDATE checkout_orders SET needs_review = 0 WHERE order_id = ?1 AND NOT EXISTS (
         SELECT 1 FROM checkout_unexpected_payments
         WHERE order_id = ?1 AND payment_id NOT IN (SELECT value FROM json_each(?2))
       )`,
    )
    .bind(orderId, JSON.stringify(paymentIds))
    .run();
  return changedRows(run) === 1;
}

/** The open orders that are past their expiry, or that have an attempt past its deadline. */
export async function listDueOrderIds(db: D1, nowMs: number, limit: number): Promise<string[]> {
  const rows = await db
    .prepare(
      // In random order: orders that cannot settle now must not hold back the others.
      `SELECT order_id FROM (
         SELECT order_id FROM checkout_orders AS due
         WHERE state = 'open' AND expires_at_ms <= ?1 AND NOT EXISTS (
           SELECT 1 FROM checkout_attempts
           WHERE order_id = due.order_id AND state IN (${ACTIVE_STATES_SQL})
         )
         UNION
         SELECT order_id FROM checkout_attempts
         WHERE state IN (${ACTIVE_STATES_SQL}) AND deadline_ms <= ?1
       ) ORDER BY random() LIMIT ?2`,
    )
    .bind(nowMs, limit)
    .all<{ order_id: string }>();
  return rows.results.map((row) => row.order_id);
}

/**
 * The due events that are newer than `afterMs`, at most `projectLimit` of each project, with
 * the new ones first. So the events of a merchant whose server fails do not hold back the events
 * of the others. A project with no event URL gets none.
 */
export async function listDueEvents(
  db: D1,
  due: { nowMs: number; afterMs: number; projectLimit: number; limit: number },
): Promise<EventRow[]> {
  const rows = await db
    .prepare(
      `SELECT event_id, project_id, payload_json, delivery_attempts, next_attempt_at_ms FROM (
         SELECT event.*, row_number() OVER (
           PARTITION BY event.project_id
           ORDER BY event.delivery_attempts, event.next_attempt_at_ms
         ) AS place
         FROM checkout_events AS event JOIN checkout_projects USING (project_id)
         WHERE event.delivered_at_ms IS NULL AND event.next_attempt_at_ms <= ?1
           AND event.created_at_ms > ?4
           AND json_extract(config_json, '$.eventUrl') IS NOT NULL
       )
       WHERE place <= ?2 ORDER BY place, delivery_attempts, next_attempt_at_ms LIMIT ?3`,
    )
    .bind(due.nowMs, due.projectLimit, due.limit, due.afterMs)
    .all<EventRow>();
  return rows.results;
}

/** Takes a due event for one delivery. Returns false when another request or tick took it. */
export async function claimEvent(db: D1, event: EventRow, untilMs: number): Promise<boolean> {
  const run = await db
    .prepare(
      `UPDATE checkout_events SET next_attempt_at_ms = ?
       WHERE event_id = ? AND next_attempt_at_ms = ? AND delivered_at_ms IS NULL`,
    )
    .bind(untilMs, event.event_id, event.next_attempt_at_ms)
    .run();
  return changedRows(run) === 1;
}

/** Records the result of one delivery: `nextAttemptAtMs` is null after a 2xx answer. */
export async function recordEventDelivery(
  db: D1,
  eventId: string,
  nowMs: number,
  nextAttemptAtMs: number | null,
): Promise<void> {
  await db
    .prepare(
      `UPDATE checkout_events SET
         delivery_attempts = delivery_attempts + 1,
         delivered_at_ms = CASE WHEN ?1 IS NULL THEN ?2 ELSE NULL END,
         next_attempt_at_ms = coalesce(?1, next_attempt_at_ms)
       WHERE event_id = ?3`,
    )
    .bind(nextAttemptAtMs, nowMs, eventId)
    .run();
}

/** The newest provider customers of a subject at one rail. Each one holds one saved card. */
export async function listCustomerRefs(
  db: D1,
  customer: { projectId: string; issuer: string; subject: string; railId: string },
  limit: number,
): Promise<string[]> {
  const rows = await db
    .prepare(
      `SELECT rail_customer_ref FROM checkout_customers
       WHERE project_id = ? AND issuer = ? AND subject = ? AND rail_id = ?
       ORDER BY created_at_ms DESC, rowid DESC LIMIT ?`,
    )
    .bind(customer.projectId, customer.issuer, customer.subject, customer.railId, limit)
    .all<{ rail_customer_ref: string }>();
  return rows.results.map((row) => row.rail_customer_ref);
}

export async function insertChallenge(
  db: D1,
  challenge: { challenge: string; orderId: string; subject: string; expiresAtMs: number },
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO checkout_challenges (challenge, order_id, subject, expires_at_ms) VALUES (?, ?, ?, ?)',
    )
    .bind(challenge.challenge, challenge.orderId, challenge.subject, challenge.expiresAtMs)
    .run();
}

/** Uses a challenge of this order and customer once. Returns false for each other case. */
export async function useChallenge(
  db: D1,
  challenge: { challenge: string; orderId: string; subject: string },
  nowMs: number,
): Promise<boolean> {
  const run = await db
    .prepare(
      `UPDATE checkout_challenges SET used_at_ms = ?1
       WHERE challenge = ?2 AND order_id = ?3 AND subject = ?4 AND used_at_ms IS NULL
         AND expires_at_ms > ?1`,
    )
    .bind(nowMs, challenge.challenge, challenge.orderId, challenge.subject)
    .run();
  return changedRows(run) === 1;
}
