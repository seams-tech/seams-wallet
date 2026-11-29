import { AsyncLocalStorage } from 'node:async_hooks';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { CheckoutMethod } from '../../packages/checkout/src/shared/methods';
import type { D1, D1Statement } from '../../packages/checkout/src/worker/d1';
import { RailError, type RailModule } from '../../packages/checkout/src/worker/rails/rail';
import { FakeProvider, fakeRail } from './fakeRail';
import { SECRET_KEY, migrationsDirectory, openCheckout } from './harness';
import { IDENTITY, createIssuer, readProof } from './identityKeys';

// One order under many requests at the same time. Each query of the Worker and each call of the
// provider is a step, and a seed decides which waiting step goes next. At the end, every webhook
// is delivered, the schedule runs, and the rules of the money are checked.

const MINUTE = 60_000;
const ACTIVE = ['created', 'requires_action', 'pending_offline', 'awaiting_chain'];
const METHODS: readonly CheckoutMethod[] = ['card', 'konbini', 'paypay', 'bank_transfer'];
const SCHEMA = readdirSync(migrationsDirectory)
  .sort()
  .map((name) => readFileSync(`${migrationsDirectory}/${name}`, 'utf8'))
  .join('\n');

/** How often a call of the provider fails: 0 never, 1 always. */
export type ProviderFaults = {
  /** The answer of a start is lost. The provider has the payment. */
  readonly start?: number;
  /** The answer of a cancel is lost, before or after the provider acted. */
  readonly cancel?: number;
  /** A charge of a saved card is declined, or its answer is lost. */
  readonly charge?: number;
  /** A refund waits, is refused, or its answer is lost. */
  readonly refund?: number;
};

type Row = Record<string, string | number | null>;

/** Pseudo-random numbers from 0 to 1 that a seed repeats (mulberry32). */
function randomOf(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 2 ** 32;
  };
}

/**
 * Holds each step until it is its turn. Outside `run`, a step goes at once. One task runs until the
 * seed moves the turn to another one, so that a whole request can come between two steps of a
 * request. With steps that are all mixed, that is rare.
 */
class Steps {
  readonly trace: string[] = [];
  private readonly waiting: { task: number; name: string; go: () => void }[] = [];
  private readonly task = new AsyncLocalStorage<number>();

  constructor(private readonly random: () => number) {}

  async pass(name: string): Promise<void> {
    const task = this.task.getStore();
    if (task !== undefined) await new Promise<void>((go) => this.waiting.push({ task, name, go }));
  }

  /** Runs the tasks together, one step at a time. */
  async run(tasks: readonly (() => Promise<void>)[]): Promise<void> {
    let running = tasks.length;
    const all = tasks.map((task, index) =>
      this.task.run(index, task).finally(() => (running -= 1)),
    );
    const change = 0.05 + this.random() * 0.45;
    let turn = 0;
    for (let idle = 0; running > 0 && idle < 20_000; idle++) {
      if (this.random() < change) turn = Math.floor(this.random() * tasks.length);
      const own = this.waiting.findIndex(({ task }) => task === turn);
      // A task that ended, or that waits for something else, gives its turn to another one.
      const next = own >= 0 ? own : Math.floor(this.random() * this.waiting.length);
      const [step] = this.waiting.splice(next, 1);
      if (step) {
        idle = 0;
        turn = step.task;
        this.trace.push(`  ${step.task} ${step.name}`);
        step.go();
      }
      await new Promise((resolve) => setImmediate(resolve));
    }
    if (running > 0) throw new Error('A task waits for ever');
    await Promise.all(all);
  }
}

/** A D1 database on SQLite in memory, where each query is a step. */
function sqliteDatabase(steps: Steps) {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA);
  type Bound = { readonly query: string; readonly values: (string | number | null)[] };
  const bound = new Map<D1Statement, Bound>();
  const label = ({ query }: Bound): string => query.trim().replace(/\s+/g, ' ').slice(0, 48);
  const write = ({ query, values }: Bound) => ({
    meta: { changes: Number(sqlite.prepare(query).run(...values).changes) },
  });
  function statement(of: Bound): D1Statement {
    const read = async () => {
      await steps.pass(label(of));
      return sqlite.prepare(of.query).all(...of.values) as Row[];
    };
    const made: D1Statement = {
      bind: (...values) => statement({ query: of.query, values: [...values] }),
      first: async <T>() => ((await read())[0] ?? null) as T | null,
      all: async <T>() => ({ results: (await read()) as T[] }),
      run: async () => {
        await steps.pass(label(of));
        return write(of);
      },
    };
    bound.set(made, of);
    return made;
  }
  const db: D1 = {
    prepare: (query) => statement({ query, values: [] }),
    async batch(statements) {
      const all = statements.map((made) => bound.get(made)!);
      await steps.pass(`batch: ${label(all[0]!)}`);
      sqlite.exec('BEGIN');
      try {
        const runs = all.map(write);
        sqlite.exec('COMMIT');
        return runs;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
  const rows = (query: string): Row[] => sqlite.prepare(query).all() as Row[];
  return { db, rows, close: async () => sqlite.close() };
}

const noAnswer = () => new RailError('unavailable', 'no_answer', 'No answer');
const fault = () => new RailError('broken', 'api_error', 'A fault');

/** The fake rail with each call as steps, and with the faults of a run. */
function slowRail(
  provider: FakeProvider,
  steps: Steps,
  random: () => number,
  faults: ProviderFaults,
) {
  /** The payments whose start had no answer: no customer can pay them, and no row names them. */
  const lostStarts = new Set<string>();
  const { refunds } = provider;
  /** The payments and refunds that changed and whose event the Worker did not take yet. */
  const owed = { payments: new Set<string>(), refunds: new Set<string>() };
  /** The money of each bank transfer: what its payment keeps for the rest, and the balance. */
  const money = new Map<string, { part: number; balance: number }>();
  const faulty = { on: true };
  const fails = (kind: keyof ProviderFaults) => faulty.on && random() < (faults[kind] ?? 0);
  const base = fakeRail(provider, 'fake', METHODS);
  const module: RailModule = {
    ...base,
    connect(account, context) {
      const rail = base.connect(account, context);
      return {
        ...rail,
        async start(attempt) {
          await steps.pass(`start ${attempt.method}`);
          const started = await rail.start(attempt);
          await steps.pass(`answer of start ${started.ref}`);
          if (fails('start')) {
            lostStarts.add(started.ref);
            throw random() < 0.5 ? noAnswer() : fault();
          }
          lostStarts.delete(started.ref);
          return started;
        },
        async charge(ref, attempt) {
          await steps.pass(`charge ${ref}`);
          if (fails('charge')) {
            provider.calls.push(`declined:${ref}`);
            provider.decline(ref);
            throw new RailError('refused', 'card_declined', 'Your card was declined.');
          }
          const charged = await rail.charge!(ref, attempt);
          owed.payments.add(ref);
          await steps.pass(`answer of charge ${ref}`);
          if (fails('charge')) throw noAnswer();
          return charged;
        },
        async cancel(ref) {
          await steps.pass(`cancel ${ref}`);
          if (fails('cancel')) throw noAnswer();
          const answer = await rail.cancel(ref);
          if (answer.kind === 'cancelled') owed.payments.add(ref);
          // The balance gets the money of an ended payment. The provider sends no event for it.
          const own = money.get(ref);
          if (own && answer.kind === 'cancelled')
            money.set(ref, { part: 0, balance: own.balance + own.part });
          await steps.pass(`answer of cancel ${ref}: ${answer.kind}`);
          if (fails('cancel')) throw noAnswer();
          return answer;
        },
        async read(ref) {
          await steps.pass(`read ${ref}`);
          const payment = structuredClone(await rail.read(ref));
          await steps.pass(`answer of read ${ref}: ${payment.state}`);
          return payment;
        },
        async refund(_ref, amount, refundId) {
          await steps.pass(`refund ${amount}`);
          const known = refunds.get(refundId);
          // A repeat can be refused, for example after a change of the key.
          if (fails('refund')) throw new RailError('refused', 'unauthorized', 'Refused');
          const state = known?.state ?? (fails('refund') ? 'pending' : 'succeeded');
          if (!known) {
            refunds.set(refundId, { amount, state });
            owed.refunds.add(refundId);
          }
          await steps.pass(`answer of refund ${amount}: ${state}`);
          if (fails('refund')) throw random() < 0.5 ? noAnswer() : fault();
          if (state === 'failed') throw new RailError('refused', 'failed', 'The refund failed');
          return { kind: 'refunded', state: state === 'pending' ? 'pending' : 'succeeded' };
        },
        async readRefund(ref, amount, refundId) {
          await steps.pass(`read refund ${amount}`);
          const state = await rail.readRefund(ref, amount, refundId);
          await steps.pass(`answer of read refund ${amount}: ${state}`);
          return state;
        },
      };
    },
  };
  return { module, lostStarts, owed, money, faulty };
}

const issuer = createIssuer();

/** One run. `problems` is empty when each rule holds. `trace` says what happened, step by step. */
export async function runOrder(seed: number, faults: ProviderFaults = {}) {
  const random = randomOf(seed);
  const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)]!;
  const steps = new Steps(random);
  const { trace } = steps;
  const problems: string[] = [];
  const provider = new FakeProvider();
  const database = sqliteDatabase(steps);
  const { refunds } = provider;
  const { module, lostStarts, owed, money, faulty } = slowRail(provider, steps, random, faults);
  const identity = await issuer;
  const checkout = await openCheckout({
    database,
    rails: [module],
    proofs: readProof,
    fetch: (url) => identity.serve(url),
  });
  const { clock, webhook } = checkout;
  await checkout.setUp(Object.fromEntries(METHODS.map((method) => [method, 'fake'])), null, {
    identity: IDENTITY,
  });
  const { body: order } = await checkout.createOrder();
  const login = await identity.loginToken('alice', clock.nowMs);
  // Alice saved a card before.
  database.db
    .prepare(`INSERT INTO checkout_customers VALUES ('project-1', ?, 'alice', 'fake', 'cus_a', 0)`)
    .bind(IDENTITY.issuer)
    .run();
  provider.cardOwners.set('pm_alice', 'cus_a');

  /** A request. An error that is not an answer of the checkout is a fault. */
  async function answered<T>(name: string, request: Promise<{ status: number; body: T }>) {
    const { status, body } = await request;
    trace.push(`${name} -> ${status} ${JSON.stringify(body).slice(0, 110)}`);
    if (status >= 500 && status !== 503) problems.push(`${name} answered ${status}`);
    return { status, body };
  }
  const payments = (states: readonly string[] = ACTIVE) =>
    [...provider.payments.values()].filter(({ state }) => states.includes(state));
  /** The payments that a customer can pay: the customer got the answer, and no card is charged. */
  const payable = () =>
    payments().filter(({ ref, attempt }) => seen.has(ref) && !attempt.customer?.savedCard);
  const seen = new Set<string>();
  const deliver = async (ref: string) => {
    // A webhook that the Worker could not apply comes again, and one that it took does not.
    owed.payments.add(ref);
    for (let round = 0; round < 3; round++) {
      owed.payments.delete(ref);
      const { status } = await answered(`webhook ${ref}`, webhook(ref, 'fake', provider));
      if (status < 500) return;
      owed.payments.add(ref);
    }
  };
  const deliverRefund = async (refundId: string) => {
    owed.refunds.delete(refundId);
    const event = checkout.providerEventOf(provider, { refund: { refundId } });
    const { status } = await answered('refund event', event);
    if (status >= 500) owed.refunds.add(refundId);
  };
  const start = async (body: object, name: string, loginToken?: string) => {
    const before = provider.payments.size;
    type Started = { id?: string };
    const request = checkout.start<Started>(order.clientToken, body, loginToken);
    const { body: attempt } = await answered(name, request);
    if (provider.payments.size === before && !attempt.id) return;
    for (const payment of provider.payments.values())
      if (payment.attempt.id === attempt.id) seen.add(payment.ref);
  };
  /** The reports of money that waits. Each one reaches the Worker at any time, or twice. */
  const reports: (() => Promise<void>)[] = [];
  async function reportMoney(ref: string, place: 'payment' | 'balance'): Promise<void> {
    const { part, balance } = money.get(ref)!;
    const event = await provider.fundsWebhook(ref, place === 'payment' ? part : balance, place);
    trace.push(`in the ${place} of ${ref} are ${place === 'payment' ? part : balance}`);
    const report = async () => {
      const { status } = await answered(`report of ${place} ${ref}`, checkout.send(event));
      if (status >= 500) reports.push(report);
    };
    if (random() < 0.5) reports.push(report);
    else await report();
    if (random() < 0.3) reports.push(report);
  }
  /** The customer sends a transfer for a payment that waits, or for one that ended. */
  async function transfer(states: readonly string[], amount: number): Promise<void> {
    await pause(10);
    const open = payments(states).filter(
      ({ ref, attempt }) => seen.has(ref) && attempt.method === 'bank_transfer',
    );
    if (open.length === 0) return;
    const { ref, state } = pick(open);
    const { part, balance } = money.get(ref) ?? { part: 0, balance: 0 };
    trace.push(`the customer sends ${amount} for ${ref}`);
    if (state !== 'pending_offline') {
      money.set(ref, { part, balance: balance + amount });
      return await reportMoney(ref, 'balance');
    }
    if (part + amount < order.amount) {
      money.set(ref, { part: part + amount, balance });
      return await reportMoney(ref, 'payment');
    }
    // The payment is complete, and the rest of a transfer that was too large goes to the balance.
    money.set(ref, { part: 0, balance: balance + part + amount - order.amount });
    provider.pay(ref);
    await deliver(ref);
    if (money.get(ref)!.balance > 0) await reportMoney(ref, 'balance');
  }
  /** Waits for some steps of the others. */
  const pause = async (most: number) => {
    for (let left = Math.floor(random() * most); left > 0; left--) await steps.pass('wait');
  };
  const merchant = (path: string, body: object = {}) =>
    checkout.call('POST', `/checkout/orders/${order.id}${path}`, { bearer: SECRET_KEY, body });
  let references = 0;
  const refund = async (reference: string, amount?: number) => {
    await pause(20);
    const body = { reference, ...(amount ? { amount } : {}) };
    await answered(`refund ${reference} ${amount ?? 'all'}`, merchant('/refunds', body));
  };
  /** The refunds that were complete before the bank gave their money back. */
  const returned = new Set<string>();
  const endRefund = async (from: readonly string[], state: 'succeeded' | 'failed') => {
    await pause(25);
    const ids = [...refunds].filter(([, { state: now }]) => from.includes(now)).map(([id]) => id);
    if (ids.length === 0) return;
    const refundId = pick(ids);
    if (refunds.get(refundId)!.state === 'succeeded') returned.add(refundId);
    trace.push(`the bank: refund ${state}`);
    provider.endRefund(refundId, state);
    await deliverRefund(refundId);
  };
  async function pay(states?: readonly string[]): Promise<void> {
    await pause(12);
    const list = states
      ? payments(states).filter(({ ref, attempt }) => seen.has(ref) && attempt.method === 'konbini')
      : payable();
    if (list.length === 0) return;
    const { ref } = pick(list);
    trace.push(`the customer pays ${ref}`);
    // The rest of a transfer takes the part that waits for it.
    const own = money.get(ref);
    if (own) money.set(ref, { ...own, part: 0 });
    provider.pay(ref);
    await deliver(ref);
  }

  const actions: Readonly<Record<string, () => Promise<void>>> = {
    card: () => start({ method: 'card' }, 'card'),
    konbini: () => start({ method: 'konbini', details: { konbini_store: 'lawson' } }, 'konbini'),
    paypay: () => start({ method: 'paypay' }, 'paypay'),
    saveCard: () => start({ method: 'card', saveMethod: true }, 'card, saved', login),
    async oneTap() {
      const request = checkout.oneTap(order.clientToken, login);
      const { status, body } = await answered('one tap', request);
      if (status !== 200) return;
      const proof = await identity.proof('alice', body.challenge, clock.nowMs);
      await start({ method: 'card', oneTap: { savedCard: 'pm_alice', proof } }, 'one tap', login);
    },
    pay: () => pay(),
    payAgain: () => pay(),
    /** A store takes a voucher that the checkout cancelled, before the store knows it. */
    payLate: () => pay(['cancelled']),
    payLateAgain: () => pay(['cancelled']),
    /** 3-D Secure, which fails or stays open. */
    async challenge() {
      await pause(8);
      const cards = payable().filter(
        ({ attempt, state }) => attempt.method === 'card' && state === 'created',
      );
      if (cards.length === 0) return;
      const { ref } = pick(cards);
      provider.set(ref, 'requires_action');
      await deliver(ref);
      if (provider.payments.get(ref)!.state !== 'requires_action' || random() < 0.5) return;
      provider.set(ref, 'created');
      provider.decline(ref);
      await deliver(ref);
    },
    async repeatedWebhook() {
      await pause(10);
      const refs = [...provider.payments.keys()];
      if (refs.length > 0) await deliver(pick(refs));
    },
    bank: () => start({ method: 'bank_transfer' }, 'bank transfer'),
    transferPart: () => transfer(['pending_offline'], 1000),
    transferRest: () => transfer(['pending_offline'], 3600),
    transferLate: () => transfer(['cancelled'], 500),
    async lateReport() {
      await pause(15);
      await reports.shift()?.();
    },
    cancel: async () => void (await answered('cancel', merchant('/cancel'))),
    async session() {
      await answered('session', checkout.session(order.clientToken, undefined, 'refresh'));
    },
    tick: () => checkout.tick(),
    async expire() {
      await pause(10);
      clock.nowMs = Math.max(clock.nowMs, order.expiresAtMs + 1);
      trace.push('the order is past its expiry');
    },
    async afterGrace() {
      await pause(10);
      clock.nowMs = Math.max(clock.nowMs, order.expiresAtMs + 20 * MINUTE);
      trace.push('the order is past the time of a payment in flight');
    },
    refundAll: () => refund(`refund-${++references}`),
    refundPart: () => refund(`refund-${++references}`, 2000),
    /** The merchant repeats a request that had no answer. */
    refundAgain: () => refund('refund-1', 2000),
    refundEnds: () => endRefund(['pending'], random() < 0.5 ? 'succeeded' : 'failed'),
    /** A bank gives the money of a complete refund back. */
    refundReturned: () => endRefund(['succeeded'], 'failed'),
  };
  const starts = ['card', 'konbini', 'paypay', 'saveCard', 'oneTap'];
  // Each run has some starts and a payment, and some of everything.
  const chosen =
    random() < 0.2
      ? ['konbini', 'card', 'payLate', 'pay', 'refundPart']
      : random() < 0.2
        ? ['bank', 'transferPart', 'transferPart', pick(starts), 'lateReport', 'lateReport']
        : [pick(starts), pick(starts), 'pay'];
  for (let more = 1 + Math.floor(random() * 5); more > 0; more--)
    chosen.push(pick(Object.keys(actions)));
  if (random() < 0.6) await actions[chosen[0]!]!();
  if (random() < 0.3) await pay();
  trace.push(`together: ${chosen.join(', ')}`);
  await steps.run(chosen.map((name) => actions[name]!));

  // Now the provider works, each webhook arrives, and the schedule runs.
  faulty.on = false;
  while (reports.length > 0) await reports.pop()!();
  for (const ref of owed.payments) await deliver(ref);
  for (const refundId of owed.refunds) await deliverRefund(refundId);
  for (let round = 0; round < 3; round++) {
    clock.nowMs += 11 * MINUTE;
    await checkout.tick();
  }

  const { rows } = database;
  const attempts = rows('SELECT * FROM checkout_attempts ORDER BY rowid');
  const end = rows('SELECT * FROM checkout_orders')[0]!;
  const unexpected = rows('SELECT * FROM checkout_unexpected_payments');
  const events = rows('SELECT type FROM checkout_events ORDER BY rowid').map(({ type }) => type);
  const refundRows = rows('SELECT * FROM checkout_refunds');
  const active = attempts.filter(({ state }) => ACTIVE.includes(String(state)));
  const paid = attempts.filter(({ state }) => state === 'succeeded');
  const rule = (holds: boolean, text: string) => void (holds || problems.push(text));
  const count = (type: string) => events.filter((event) => event === type).length;

  rule(active.length + paid.length <= 1, 'one active or paid attempt');
  for (const { ref } of payments())
    rule(
      active.some(({ rail_ref: own }) => own === ref) || lostStarts.has(ref),
      `the open payment ${ref} belongs to the active attempt`,
    );
  for (const { ref } of payments(['succeeded'])) {
    const own = paid.some(({ rail_ref: of }) => of === ref);
    const recorded = unexpected.some(({ rail_ref: of, place }) => of === ref && place === null);
    rule(
      own !== recorded,
      `the money of ${ref} pays the order (${own}) or is recorded (${recorded})`,
    );
  }
  for (const [ref, { part, balance }] of money) {
    const own = unexpected.filter(
      ({ rail_ref: of, place }) =>
        (of === ref && place === 'payment') || of === `balance_of_${ref}`,
    );
    const recorded = own.reduce((sum, row) => sum + Number(row.amount), 0);
    rule(
      recorded === part + balance,
      `of ${ref}, ${part + balance} waits and ${recorded} is recorded`,
    );
  }
  for (const attempt of active) {
    const state = provider.payments.get(String(attempt.rail_ref))?.state;
    rule(state !== 'cancelled', 'no active attempt has a cancelled payment');
    rule(Number(attempt.deadline_ms) > clock.nowMs, 'no active attempt is past its deadline');
  }
  for (const { customer_ref: ref, input_json: input, rail_ref: of } of paid) {
    const { customer } = JSON.parse(String(input)).rail as { customer: { subject: string } | null };
    const own = customer?.subject ?? null;
    rule(end.customer_subject === own, `the order of ${of} (${ref}) belongs to the payer`);
  }
  const back = (states: readonly string[]) =>
    [...refunds.values()].reduce(
      (sum, { state, amount }) => sum + (states.includes(state) ? amount : 0),
      0,
    );
  const amount = Number(end.amount);
  rule(back(['pending', 'succeeded']) <= amount, 'no more is refunded than was paid');
  for (const [id, { state }] of refunds)
    rule(
      refundRows.some(({ refund_id: of, state: stored }) => of === id && stored === state),
      `the refund ${id} is ${state}`,
    );
  const refunded = back(['succeeded']);
  const states = { none: 'paid', part: 'partially_refunded', all: 'refunded' };
  const paidState = states[refunded === 0 ? 'none' : refunded < amount ? 'part' : 'all'];
  if (paid.length > 0) rule(end.state === paidState, `the paid order is ${end.state}`);
  else rule(['open', 'cancelled', 'expired'].includes(String(end.state)), 'no payment, not paid');
  if (end.state !== 'open') rule(active.length === 0, `the ${end.state} order takes no payment`);
  rule(count('order.paid') === paid.length, 'one event for a paid order');
  if (paid.length > 0)
    rule(count('order.expired') + count('order.cancelled') === 0, 'a paid order has not ended');
  rule(count('order.expired') + count('order.cancelled') <= 1, 'an order ends once');
  rule(unexpected.length === 0 || end.needs_review === 1, 'unexpected money needs a review');
  rule(
    returned.size > 0 || unexpected.length > 0 || end.needs_review === 0,
    'no review without a cause',
  );
  const charges = provider.calls.filter((call) => call.startsWith('charge:'));
  rule(new Set(charges).size === charges.length, 'a saved card is charged once for each payment');
  await checkout.close();
  return { problems, trace, paid: paid.length > 0, refunded, unexpected: unexpected.length };
}
