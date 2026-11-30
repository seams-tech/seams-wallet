import type { CheckoutMethod } from '../shared/methods';
import type { Currency } from '../shared/money';
import { ACTIVE_ATTEMPT_STATES, type AttemptState, type OrderState } from '../shared/orderState';
import { changedRows, type D1, type D1Statement } from './d1';

export type ProjectRow = {
  readonly project_id: string;
  readonly config_json: string;
  readonly event_secret_sealed: string;
  /** 1 for the first configuration, and one more for each change. */
  readonly config_version: number;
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
  /** Grows with each cause of a review. */
  readonly review_version: number;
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
  /** Past the deadline, and the provider did not end it: when to try again. */
  readonly retry_at_ms: number | null;
  /** Ended, and the provider payment can still be open: when to cancel it again. */
  readonly cancel_due_ms: number | null;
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
  /** How many times the rail was asked to make it, and when the last time was. */
  readonly calls: number;
  readonly called_at_ms: number | null;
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

/** What a new cause of a review writes to the order. */
const OPEN_REVIEW_SQL = 'needs_review = 1, review_version = review_version + 1';

export function getProject(db: D1, projectId: string): Promise<ProjectRow | null> {
  return db
    .prepare('SELECT * FROM checkout_projects WHERE project_id = ?')
    .bind(projectId)
    .first<ProjectRow>();
}

/** Makes a project with version 1 of its configuration. Returns false when it exists. */
export async function insertProject(
  db: D1,
  project: Omit<ProjectRow, 'config_version'>,
  nowMs: number,
): Promise<boolean> {
  const run = await db
    .prepare(
      `INSERT OR IGNORE INTO checkout_projects
         (project_id, config_json, event_secret_sealed, config_version, updated_at_ms)
       VALUES (?, ?, ?, 1, ?)`,
    )
    .bind(project.project_id, project.config_json, project.event_secret_sealed, nowMs)
    .run();
  return changedRows(run) === 1;
}

/** Gives a project another event secret. Returns false when there is no such project. */
export async function replaceEventSecret(
  db: D1,
  projectId: string,
  eventSecretSealed: string,
  nowMs: number,
): Promise<boolean> {
  const run = await db
    .prepare(
      'UPDATE checkout_projects SET event_secret_sealed = ?, updated_at_ms = ? WHERE project_id = ?',
    )
    .bind(eventSecretSealed, nowMs, projectId)
    .run();
  return changedRows(run) === 1;
}

/**
 * Replaces the configuration that has the version `read`, and gives it the next version. Returns
 * false when the project has another version, or no configuration.
 */
export async function updateProjectConfig(
  db: D1,
  projectId: string,
  configJson: string,
  read: number,
  nowMs: number,
): Promise<boolean> {
  const run = await db
    .prepare(
      `UPDATE checkout_projects
       SET config_json = ?, config_version = config_version + 1, updated_at_ms = ?
       WHERE project_id = ? AND config_version = ?`,
    )
    .bind(configJson, nowMs, projectId, read)
    .run();
  return changedRows(run) === 1;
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

/** Sets when the settle of the order tries again to end an attempt that is past its deadline. */
export async function setAttemptRetry(db: D1, attemptId: string, retryAtMs: number): Promise<void> {
  await db
    .prepare('UPDATE checkout_attempts SET retry_at_ms = ? WHERE attempt_id = ?')
    .bind(retryAtMs, attemptId)
    .run();
}

export type DueCancel = Pick<AttemptRow, 'attempt_id' | 'rail_id' | 'created_at_ms'> & {
  readonly project_id: string;
  readonly rail_ref: string;
};

/**
 * The ended attempts whose provider payment is cancelled again now: the first of each project,
 * then the second, so that an account that does not answer does not hold back the others.
 */
export async function listDueCancels(db: D1, nowMs: number, limit: number): Promise<DueCancel[]> {
  const rows = await db
    .prepare(
      `SELECT attempt_id, project_id, rail_id, rail_ref, created_at_ms FROM (
         SELECT attempt.*, project_id, row_number() OVER (
           PARTITION BY project_id ORDER BY cancel_due_ms
         ) AS place
         FROM checkout_attempts AS attempt JOIN checkout_orders USING (order_id)
         WHERE cancel_due_ms <= ?1 AND rail_ref IS NOT NULL
       )
       ORDER BY place LIMIT ?2`,
    )
    .bind(nowMs, limit)
    .all<DueCancel>();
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
type EventGuard = {
  readonly sql: string;
  readonly values: readonly (string | number | null)[];
};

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
         WHERE order_id = ?1 AND state = ?3 AND cancelled_at_ms IS ?4
           ${ends ? `AND NOT ${HAS_LIVE_ATTEMPT_SQL}` : ''}`,
      )
      .bind(order.order_id, state, order.state, order.cancelled_at_ms),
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

/** Cancels an open order that has no active or paid attempt. Returns false for another one. */
export async function cancelOrderRow(db: D1, orderId: string, nowMs: number): Promise<boolean> {
  const run = await db
    .prepare(
      `UPDATE checkout_orders SET cancelled_at_ms = ?2
       WHERE order_id = ?1 AND state = 'open' AND cancelled_at_ms IS NULL
         AND NOT ${HAS_LIVE_ATTEMPT_SQL}`,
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
  readonly waits: WaitingMoney | null;
};

/**
 * Money that waits at the provider, and that can still change. Each place has one record.
 * `payment`: a part of a transfer, which the payment keeps for the rest. A report has the sum of
 * all parts, so only a larger one is new. `balance`: the provider's balance of the customer. A
 * report has all that is there, so a newer one replaces it, also one with the same amount: the
 * first money can be back at the customer. `moved`: a late report of a part, whose payment ended
 * and gave it to the balance. A report of the balance that is newer has that money, so then no
 * report of a part is new.
 */
export type WaitingMoney = {
  readonly kind: 'payment' | 'balance' | 'moved';
  readonly report: { readonly id: string; readonly atMs: number };
};

/**
 * Records money that the order did not wait for, marks the order for review and adds the event.
 * A second record of the same provider payment changes nothing, and a report of money that waits
 * changes nothing when its attempt has another state than the caller read.
 */
export async function recordUnexpectedPayment(
  db: D1,
  payment: UnexpectedPayment,
  event: NewEvent,
): Promise<void> {
  const { attempt, waits } = payment;
  const recorded = 'EXISTS (SELECT 1 FROM checkout_unexpected_payments WHERE payment_id = ?)';
  await db.batch([
    db
      .prepare(
        `INSERT INTO checkout_unexpected_payments
           (payment_id, order_id, attempt_id, rail_id, rail_ref, amount, currency, reason, place,
            report, reported_at_ms, created_at_ms)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12
         WHERE (?9 IS NULL OR EXISTS (
           SELECT 1 FROM checkout_attempts WHERE attempt_id = ?3 AND state = ?14
         )) AND (?13 <> 'moved' OR NOT EXISTS (
           SELECT 1 FROM checkout_unexpected_payments
           WHERE attempt_id = ?3 AND place = 'payment' AND amount >= ?6
         )) AND (?13 <> 'payment' OR NOT EXISTS (
           SELECT 1 FROM checkout_unexpected_payments
           WHERE attempt_id = ?3 AND place = 'balance' AND reported_at_ms >= ?11
         ))
         ON CONFLICT (order_id, rail_id, rail_ref) DO UPDATE SET
           payment_id = excluded.payment_id, amount = excluded.amount, reason = excluded.reason,
           place = excluded.place, report = excluded.report,
           reported_at_ms = excluded.reported_at_ms, created_at_ms = excluded.created_at_ms
         WHERE CASE ?13
           -- The complete payment has the name of the payment that kept a part of it.
           WHEN 'none' THEN place IS NOT NULL
           WHEN 'balance' THEN excluded.report <> report
             AND excluded.reported_at_ms >= reported_at_ms
           ELSE excluded.amount > amount AND excluded.reported_at_ms >= reported_at_ms
         END`,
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
        waits && (waits.kind === 'payment' ? 'payment' : 'balance'),
        waits?.report.id ?? null,
        waits?.report.atMs ?? null,
        event.nowMs,
        waits?.kind ?? 'none',
        attempt.state,
      ),
    db
      .prepare(
        // Only a new record opens a review: a repeated webhook finds the first record.
        `UPDATE checkout_orders SET ${OPEN_REVIEW_SQL} WHERE order_id = ? AND ${recorded}`,
      )
      .bind(attempt.order_id, payment.paymentId),
    db
      .prepare(
        // Money in the balance left its payment.
        `DELETE FROM checkout_unexpected_payments
         WHERE ?2 IN ('balance', 'moved') AND attempt_id = ?1 AND place = 'payment'
           AND EXISTS (SELECT 1 FROM checkout_unexpected_payments WHERE payment_id = ?3)`,
      )
      .bind(attempt.attempt_id, waits?.kind ?? 'none', payment.paymentId),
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

/**
 * Counts one more call to the rail for a refund that waits. Returns how many there were, with this
 * one, or null when the refund ended: then the rail must not be asked.
 */
export async function countRefundCall(
  db: D1,
  refundId: string,
  nowMs: number,
): Promise<number | null> {
  const row = await db
    .prepare(
      `UPDATE checkout_refunds SET calls = calls + 1, called_at_ms = ?
       WHERE refund_id = ? AND state = 'pending' RETURNING calls`,
    )
    .bind(nowMs, refundId)
    .first<{ calls: number }>();
  return row?.calls ?? null;
}

/** Stores that the rail has a pending refund, so it is not sent again. */
export async function acceptRefund(db: D1, refundId: string): Promise<void> {
  await db
    .prepare('UPDATE checkout_refunds SET accepted = 1 WHERE refund_id = ?')
    .bind(refundId)
    .run();
}

/**
 * Ends a refund, with its event, only over the state that the caller read. A refund that had
 * another end changed after all, for example because a bank gave the money back: then the
 * merchant has to look at the order. `calls`: only when the rail was asked that many times.
 * Returns false when another writer was first.
 */
export async function endRefund(
  db: D1,
  refund: RefundRow,
  state: 'succeeded' | 'failed',
  event: NewEvent,
  calls?: number,
): Promise<boolean> {
  // Each statement checks the refund as the caller read it, so the last one changes it.
  const unchanged = `EXISTS (
    SELECT 1 FROM checkout_refunds WHERE refund_id = ? AND state = ?
      AND calls = coalesce(?, calls)
  )`;
  const read = [refund.refund_id, refund.state, calls ?? null] as const;
  const review =
    refund.state === 'pending'
      ? []
      : [
          db
            .prepare(
              `UPDATE checkout_orders SET ${OPEN_REVIEW_SQL} WHERE order_id = ? AND ${unchanged}`,
            )
            .bind(refund.order_id, ...read),
        ];
  const runs = await db.batch([
    ...review,
    insertEventStatement(db, event, { sql: unchanged, values: read }),
    db
      .prepare(
        `UPDATE checkout_refunds SET state = ?, updated_at_ms = ?, accepted = 1
         WHERE refund_id = ? AND state = ? AND calls = coalesce(?, calls)`,
      )
      .bind(state, event.nowMs, ...read),
  ]);
  return changedRows(runs.at(-1)) === 1;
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
  /**
   * Only the orders with money: paid or refunded, or open with a payment that waits at a store
   * or a bank.
   */
  readonly withPayment?: boolean;
  /** Not this order. */
  readonly except?: string;
  /** Only the orders that are older than this one. */
  readonly before: string | null;
  readonly limit: number;
};

/** The newest orders of a project: a page of the operator's list, or of a customer's history. */
export async function listProjectOrderIds(
  db: D1,
  projectId: string,
  filter: OrderFilter,
): Promise<string[]> {
  const rows = await db
    .prepare(
      `SELECT order_id FROM checkout_orders
       WHERE project_id = ?1 AND (?3 = 0 OR needs_review = 1)
         AND (?2 IS NULL OR (created_at_ms, rowid) < (
           SELECT created_at_ms, rowid FROM checkout_orders
           WHERE order_id = ?2 AND project_id = ?1
         ))
         AND (?5 IS NULL OR customer_subject = ?5)
         AND (?6 = 0 OR state IN ('paid', 'partially_refunded', 'refunded') OR (
           state = 'open' AND EXISTS (
             SELECT 1 FROM checkout_attempts AS a
             WHERE a.order_id = checkout_orders.order_id AND a.state = 'pending_offline'
           )
         ))
         AND (?7 IS NULL OR order_id <> ?7)
       ORDER BY created_at_ms DESC, rowid DESC LIMIT ?4`,
    )
    .bind(
      projectId,
      filter.before,
      filter.needsReview ? 1 : 0,
      filter.limit,
      filter.customer ?? null,
      filter.withPayment ? 1 : 0,
      filter.except ?? null,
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
  /** Where money waits that is not a payment of its own: in its payment, or in the balance. */
  readonly place: 'payment' | 'balance' | null;
  readonly created_at_ms: number;
};

export async function listUnexpectedPayments(
  db: D1,
  orderId: string,
): Promise<UnexpectedPaymentRow[]> {
  const rows = await db
    .prepare(
      `SELECT payment_id, rail_id, rail_ref, amount, currency, reason, place, created_at_ms
       FROM checkout_unexpected_payments WHERE order_id = ? ORDER BY rowid`,
    )
    .bind(orderId)
    .all<UnexpectedPaymentRow>();
  return rows.results;
}

/**
 * Ends the review of an order that the operator read with this version. The records stay in the
 * database. Returns false when the review has a newer cause.
 */
export async function clearReview(
  db: D1,
  orderId: string,
  reviewVersion: number,
): Promise<boolean> {
  const run = await db
    .prepare(
      'UPDATE checkout_orders SET needs_review = 0 WHERE order_id = ? AND review_version = ?',
    )
    .bind(orderId, reviewVersion)
    .run();
  return changedRows(run) === 1;
}

/**
 * The open orders that are past their expiry, or that have an attempt past its deadline: one of
 * each project, then a second, so that a project whose orders cannot settle now does not hold back
 * the others.
 */
export async function listDueOrderIds(db: D1, nowMs: number, limit: number): Promise<string[]> {
  const rows = await db
    .prepare(
      `SELECT order_id FROM (
         SELECT order_id, row_number() OVER (PARTITION BY project_id ORDER BY random()) AS place
         FROM (
           SELECT order_id, project_id FROM checkout_orders AS due
           WHERE state = 'open' AND expires_at_ms <= ?1 AND NOT EXISTS (
             SELECT 1 FROM checkout_attempts
             WHERE order_id = due.order_id AND state IN (${ACTIVE_STATES_SQL})
           )
           UNION
           SELECT order_id, project_id
           FROM checkout_attempts JOIN checkout_orders USING (order_id)
           WHERE checkout_attempts.state IN (${ACTIVE_STATES_SQL}) AND deadline_ms <= ?1
             AND coalesce(retry_at_ms, 0) <= ?1
         )
       )
       ORDER BY place, random() LIMIT ?2`,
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
