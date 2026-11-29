import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody } from '../../packages/checkout/src/shared/api';
import { RailError } from '../../packages/checkout/src/worker/rails/rail';
import { FakeProvider, fakeRail } from './fakeRail';
import { SECRET_KEY, openCheckout, type TestCheckout } from './harness';
import { beforeNext } from './races';

// Two requests of one order at the same time: two tabs, the merchant's cancel, the schedule and
// the webhook. Each test forces one order of the two writes.

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const KONBINI = { method: 'konbini', details: { konbini_store: 'lawson' } };
const CARD = { method: 'card' };
const PAYPAY = { method: 'paypay' };

let checkout: TestCheckout;
let provider: FakeProvider;

test.beforeEach(async () => {
  provider = new FakeProvider();
  checkout = await openCheckout({
    rails: [fakeRail(provider, 'fake', ['card', 'konbini', 'paypay'])],
  });
  await checkout.setUp({ card: 'fake', konbini: 'fake', paypay: 'fake' });
});
test.afterEach(async () => {
  await checkout.close();
});

const errorCode = (body: unknown): string => (body as CheckoutErrorBody).error.code;
const webhook = (ref: string) => checkout.webhook(ref, 'fake', provider);
const cancel = (orderId: string) =>
  checkout.call('POST', `/checkout/orders/${orderId}/cancel`, { bearer: SECRET_KEY, body: {} });

async function pay(ref: string): Promise<void> {
  provider.pay(ref);
  await webhook(ref);
}

/** The payments at the provider that a customer can still pay. */
const openPayments = (): string[] =>
  [...provider.payments.values()]
    .filter((payment) => ['created', 'requires_action', 'pending_offline'].includes(payment.state))
    .map((payment) => payment.ref);

test.describe('two tabs', () => {
  test('a start does not add a payment to an order that another tab paid', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken, CARD);
    // Tab 1 changes to konbini and waits for the cancel. Tab 2 starts PayPay and pays.
    provider.during.cancel = async () => {
      await checkout.db
        .prepare(`UPDATE checkout_attempts SET state = 'cancelled' WHERE rail_ref = 'fp_1'`)
        .run();
      await checkout.start(order.clientToken, PAYPAY);
      await pay(provider.last.ref);
    };
    const late = await checkout.start(order.clientToken, KONBINI);
    expect(errorCode(late.body)).toBe('order_not_open');
    const paid = await checkout.getOrder(order.id);
    expect(paid.state).toBe('paid');
    expect(paid.attempts.map((attempt) => attempt.state)).toEqual(['cancelled', 'succeeded']);
    expect(openPayments()).toEqual([]);
  });

  test('a change of method during a start leaves no open payment at the provider', async () => {
    const { body: order } = await checkout.createOrder();
    provider.during.start = () => checkout.start(order.clientToken, KONBINI);
    const first = await checkout.start(order.clientToken, CARD);
    expect(errorCode(first.body)).toBe('order_not_open');
    expect(openPayments()).toEqual([provider.last.ref]);
    expect(provider.last.attempt.method).toBe('konbini');
  });

  test('a start that stores its payment while another request ends it is cancelled too', async () => {
    const { body: order } = await checkout.createOrder();
    // Tab 2 reads the attempt without a payment. The payment is stored before its write.
    let first: Promise<unknown> | null = null;
    let release = (): void => {};
    provider.during.start = () => new Promise<void>((resolve) => (release = resolve));
    first = checkout.start(order.clientToken, CARD);
    await expect.poll(() => provider.payments.size).toBe(1);
    beforeNext(checkout, 'UPDATE checkout_attempts SET', async () => {
      release();
      await first;
    });
    await checkout.start(order.clientToken, KONBINI);
    expect(provider.payments.get('fp_1')?.state).toBe('cancelled');
    expect(openPayments()).toEqual([provider.last.ref]);
  });

  test('a cancel that the provider did not answer is made again by the schedule', async () => {
    const { body: order } = await checkout.createOrder();
    provider.during.start = async () => {
      await checkout.start(order.clientToken, CARD);
      provider.cancelAnswer = 'no_answer';
    };
    await checkout.start(order.clientToken, KONBINI);
    const voucher = provider.payments.get('fp_1')!;
    expect(voucher.state).toBe('pending_offline');
    provider.cancelAnswer = 'cancelled';
    checkout.clock.nowMs += 20 * MINUTE;
    await checkout.tick();
    expect(voucher.state).toBe('cancelled');
    const calls = provider.calls.length;
    checkout.clock.nowMs += 20 * MINUTE;
    await checkout.tick();
    expect(provider.calls).toHaveLength(calls);
  });
});

test('a cancel that the provider never answers is not tried for ever', async () => {
  const { body: order } = await checkout.createOrder();
  provider.during.start = async () => {
    await checkout.start(order.clientToken, CARD);
    provider.cancelAnswer = 'no_answer';
  };
  await checkout.start(order.clientToken, KONBINI);
  checkout.clock.nowMs += 61 * DAY;
  await checkout.tick();
  const calls = provider.calls.length;
  checkout.clock.nowMs += DAY;
  await checkout.tick();
  // Only the card payment that is past its deadline is tried again.
  expect(provider.calls.slice(calls)).toEqual(['cancel:fp_2']);
});

test('a start that is refused after its webhook moved it leaves no open payment', async () => {
  const { body: order } = await checkout.createOrder();
  const start = provider.start.bind(provider);
  provider.start = (attempt) => {
    provider.start = start;
    start(attempt);
    provider.startAnswer = 'no_answer';
    try {
      return start(attempt);
    } finally {
      provider.startAnswer = 'ok';
    }
  };
  await checkout.start(order.clientToken, KONBINI);
  await webhook(provider.last.ref);
  provider.startAnswer = 'refused';
  expect((await checkout.start(order.clientToken, KONBINI)).status).toBe(402);
  expect(openPayments()).toEqual([]);
});

test.describe('the end of an order', () => {
  test('a cancel that comes before the attempt is stored: no payment starts', async () => {
    const { body: order } = await checkout.createOrder();
    const race = beforeNext(checkout, 'INTO checkout_attempts', () => cancel(order.id));
    const late = await checkout.start(order.clientToken, KONBINI);
    expect(race.happened()).toBe(true);
    expect(errorCode(late.body)).toBe('order_not_open');
    expect(provider.payments.size).toBe(0);
    expect((await checkout.getOrder(order.id)).state).toBe('cancelled');
  });

  test('a cancel during the rail call: the voucher is cancelled at the provider', async () => {
    const { body: order } = await checkout.createOrder();
    provider.during.start = () => cancel(order.id);
    const late = await checkout.start(order.clientToken, KONBINI);
    expect(errorCode(late.body)).toBe('order_not_open');
    expect(openPayments()).toEqual([]);
    // The store took the money before the cancel. The order does not become paid.
    await pay(provider.last.ref);
    expect(await checkout.getOrder(order.id)).toMatchObject({
      state: 'cancelled',
      needsReview: true,
    });
  });

  test('a cancel that read the attempt before its payment was stored cancels the payment', async () => {
    const { body: order } = await checkout.createOrder();
    let release = (): void => {};
    provider.during.start = () => new Promise<void>((resolve) => (release = resolve));
    const starting = checkout.start(order.clientToken, KONBINI);
    await expect.poll(() => provider.payments.size).toBe(1);
    beforeNext(checkout, 'UPDATE checkout_attempts SET', async () => {
      release();
      await starting;
    });
    expect((await cancel(order.id)).status).toBe(200);
    expect(openPayments()).toEqual([]);
    expect((await checkout.getOrder(order.id)).state).toBe('cancelled');
  });

  test('a payment that starts during the cancel is ended before the order is cancelled', async () => {
    const { body: order } = await checkout.createOrder();
    const race = beforeNext(checkout, 'SET cancelled_at_ms', () =>
      checkout.start(order.clientToken, KONBINI),
    );
    expect((await cancel(order.id)).status).toBe(200);
    expect(race.happened()).toBe(true);
    expect(openPayments()).toEqual([]);
    expect((await checkout.getOrder(order.id)).attempts[0]?.state).toBe('cancelled');
  });

  test('an order that expires while a payment starts: no payment starts', async () => {
    const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
    const race = beforeNext(checkout, 'INTO checkout_attempts', async () => {
      const row = 'UPDATE checkout_orders SET expires_at_ms = ? WHERE order_id = ?';
      await checkout.db.prepare(row).bind(checkout.clock.nowMs, order.id).run();
      await checkout.tick();
    });
    const late = await checkout.start(order.clientToken, KONBINI);
    expect(race.happened()).toBe(true);
    expect(errorCode(late.body)).toBe('order_not_open');
    expect((await checkout.getOrder(order.id)).state).toBe('expired');
  });

  test('the schedule does not expire an order whose payment started after its read', async () => {
    const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
    checkout.clock.nowMs += 5 * MINUTE;
    const race = beforeNext(checkout, 'UPDATE checkout_orders SET state', async () => {
      checkout.clock.nowMs -= 1;
      await checkout.start(order.clientToken, KONBINI);
      checkout.clock.nowMs += 1;
    });
    await checkout.tick();
    expect(race.happened()).toBe(true);
    expect((await checkout.getOrder(order.id)).state).toBe('open');
    expect(checkout.eventTypes()).toEqual(['order.pending']);
    await pay(provider.last.ref);
    expect((await checkout.getOrder(order.id)).state).toBe('paid');
  });
});

test.describe('the webhook before the answer of the start', () => {
  const MOVED = 'order.pending';

  test('the voucher keeps its own deadline, and a reload shows it', async () => {
    const { body: order } = await checkout.createOrder({ expiresInMinutes: 30 });
    provider.during.start = () => webhook(provider.last.ref);
    const started = await checkout.start(order.clientToken, KONBINI);
    expect(started.body).toMatchObject({ state: 'pending_offline', start: { kind: 'voucher' } });
    checkout.clock.nowMs += 2 * DAY;
    await checkout.tick();
    const { body: session } = await checkout.session(order.clientToken);
    expect(session.attempt).toMatchObject({ state: 'pending_offline', start: { kind: 'voucher' } });
    expect(openPayments()).toHaveLength(1);
    expect(checkout.eventTypes()).toEqual([MOVED]);
    await pay(provider.last.ref);
    expect((await checkout.getOrder(order.id)).state).toBe('paid');
  });

  test('a repeat of a start with no answer also keeps the deadline of the voucher', async () => {
    const { body: order } = await checkout.createOrder({ expiresInMinutes: 30 });
    const start = provider.start.bind(provider);
    provider.start = (attempt) => {
      provider.start = start;
      start(attempt);
      provider.startAnswer = 'no_answer';
      try {
        return start(attempt);
      } finally {
        provider.startAnswer = 'ok';
      }
    };
    expect((await checkout.start(order.clientToken, KONBINI)).status).toBe(503);
    await webhook(provider.last.ref);
    expect((await checkout.start(order.clientToken, KONBINI)).status).toBe(201);
    checkout.clock.nowMs += 2 * DAY;
    await checkout.tick();
    expect((await checkout.session(order.clientToken)).body.attempt).toMatchObject({
      start: { kind: 'voucher' },
    });
    expect(provider.payments.size).toBe(1);
  });
});

test('a start that the provider answered with a fault can be made again at once', async () => {
  // A provider can keep the fault for the idempotency key, so the next start has a new attempt.
  const { body: order } = await checkout.createOrder();
  provider.startAnswer = 'broken';
  expect((await checkout.start(order.clientToken, CARD)).status).toBe(503);
  provider.startAnswer = 'ok';
  expect((await checkout.start(order.clientToken, CARD)).status).toBe(201);
  const { attempts } = await checkout.getOrder(order.id);
  expect(attempts.map((attempt) => attempt.state)).toEqual(['failed', 'created']);
});

test('the schedule takes a due order although many orders only wait for vouchers', async () => {
  const { body: due } = await checkout.createOrder({ reference: 'due', expiresInMinutes: 5 });
  const { db, clock } = checkout;
  const order = db.prepare(
    `INSERT INTO checkout_orders (order_id, project_id, reference, currency, amount, lines_json,
       shipping_amount, state, expires_at_ms, created_at_ms)
     VALUES (?1, 'project-1', ?1, 'JPY', 100, '[]', 0, 'open', ?2, ?2)`,
  );
  const voucher = db.prepare(
    `INSERT INTO checkout_attempts (attempt_id, order_id, method, rail_id, state, input_json,
       deadline_ms, created_at_ms, updated_at_ms)
     VALUES (?1, ?1, 'konbini', 'fake', 'pending_offline', '{}', ?3, ?2, ?2)`,
  );
  const waiting = Array.from({ length: 2000 }, (_, index) => `voucher-${index}`);
  await db.batch(waiting.map((id) => order.bind(id, clock.nowMs)));
  await db.batch(waiting.map((id) => voucher.bind(id, clock.nowMs, clock.nowMs + 3 * DAY)));
  checkout.clock.nowMs += 30 * MINUTE;
  await checkout.tick();
  const row = await checkout.db
    .prepare('SELECT state FROM checkout_orders WHERE order_id = ?')
    .bind(due.id)
    .first();
  expect(row).toEqual({ state: 'expired' });
});

test('a failed 3-D Secure check is kept, and the same payment takes another card', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken, CARD);
  const { ref } = provider.last;
  provider.set(ref, 'requires_action');
  await webhook(ref);
  provider.set(ref, 'created');
  provider.decline(ref);
  await webhook(ref);
  expect((await checkout.session(order.clientToken)).body.attempt).toMatchObject({
    state: 'created',
    failure: { code: 'card_declined' },
    start: { kind: 'card_form' },
  });
  await pay(ref);
  expect((await checkout.getOrder(order.id)).state).toBe('paid');
});

test('an order that is cancelled while it expires ends once', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken, KONBINI);
  // The customer's frame reads the order. Before it writes the expiry, the merchant cancels.
  checkout.clock.nowMs += 10 * MINUTE;
  await checkout.db.prepare(`UPDATE checkout_attempts SET state = 'cancelled'`).run();
  const race = beforeNext(checkout, 'SET state = ?2', async () => {
    await checkout.db
      .prepare('UPDATE checkout_orders SET cancelled_at_ms = ? WHERE order_id = ?')
      .bind(checkout.clock.nowMs, order.id)
      .run();
  });
  await checkout.session(order.clientToken);
  expect(race.happened()).toBe(true);
  expect((await checkout.getOrder(order.id)).state).toBe('cancelled');
  await checkout.tick();
  expect(checkout.eventTypes()).toEqual(['order.pending', 'order.cancelled']);
});

test('an order that expired meanwhile cannot be cancelled', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  const race = beforeNext(checkout, 'SET cancelled_at_ms', async () => {
    checkout.clock.nowMs += 10 * MINUTE;
    await checkout.session(order.clientToken);
  });
  expect(errorCode((await cancel(order.id)).body)).toBe('order_not_open');
  expect(race.happened()).toBe(true);
  await checkout.tick();
  expect(checkout.eventTypes()).toEqual(['order.expired']);
});

test('card fields that end before the order give way to new ones', async () => {
  const sessions = new FakeProvider();
  const rail = fakeRail(sessions, 'fake', ['card'], [], 'komoju');
  const DAY_LONG = 24 * 60;
  const dayLong = await openCheckout({
    rails: [
      {
        ...rail,
        connect: (...account) => {
          const connected = rail.connect(...account);
          return {
            ...connected,
            async start(attempt) {
              const started = await connected.start(attempt);
              return { ...started, deadlineMs: attempt.createdAtMs + DAY_LONG * MINUTE };
            },
          };
        },
      },
    ],
  });
  try {
    await dayLong.setUp();
    const { body: order } = await dayLong.createOrder({ expiresInMinutes: 3 * DAY_LONG });
    const first = await dayLong.start(order.clientToken, CARD);
    dayLong.clock.nowMs += DAY_LONG * MINUTE;
    const second = await dayLong.start(order.clientToken, CARD);
    expect(second.status).toBe(201);
    expect(second.body?.id).not.toBe(first.body?.id);
    expect(sessions.payments.get('fp_1')!.state).toBe('cancelled');
    // An order that ends first still ends its payment.
    const { body: short } = await dayLong.createOrder({ reference: 'short', expiresInMinutes: 5 });
    await dayLong.start(short.clientToken, CARD);
    dayLong.clock.nowMs += 30 * MINUTE;
    expect((await dayLong.getOrder(short.id)).state).toBe('expired');
  } finally {
    await dayLong.close();
  }
});

test.describe('what the provider says of the payment now', () => {
  test('a refusal and the end of a payment show before their webhooks', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken, CARD);
    const { ref } = provider.last;
    const read = async (kind: 'poll' | 'refresh') =>
      (await checkout.session(order.clientToken, undefined, kind)).body;
    provider.decline(ref);
    expect((await read('poll')).attempt?.failure).toBeNull();
    expect((await read('refresh')).attempt).toMatchObject({
      state: 'created',
      received: false,
      failure: { code: 'card_declined' },
    });
    provider.set(ref, 'expired');
    expect((await read('refresh')).attempt).toBeNull();
    expect((await checkout.getOrder(order.id)).attempts[0]?.state).toBe('expired');
  });

  test('money that arrived is reported, and only the webhook pays the order', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken, CARD);
    const { ref } = provider.last;
    provider.pay(ref);
    for (const kind of ['poll', 'refresh'] as const) {
      const { body } = await checkout.session(order.clientToken, undefined, kind);
      expect(body.attempt?.received).toBe(kind === 'refresh');
      expect(body.order.state).toBe('open');
    }
    await webhook(ref);
    expect((await checkout.getOrder(order.id)).state).toBe('paid');
  });

  test('a provider that hangs does not hold back the customer', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken, CARD);
    provider.hangs = true;
    const started = Date.now();
    const { status, body } = await checkout.session(order.clientToken);
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(status).toBe(200);
    expect(body).toMatchObject({ providerAnswered: false, attempt: { state: 'created' } });
  });

  test('with no answer of the provider, the customer sees what the Worker knows', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken, CARD);
    provider.read = () => {
      throw new RailError('unavailable', 'no_answer', 'No answer');
    };
    const { status, body } = await checkout.session(order.clientToken, undefined, 'refresh');
    expect(status).toBe(200);
    expect(body.providerAnswered).toBe(false);
    expect(body.attempt).toMatchObject({ state: 'created', received: false });
  });
});
