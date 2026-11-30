import { expect, test } from '@playwright/test';
import { PROJECT, SECRET_KEY, openCheckout, type TestCheckout } from './harness';

// The delivery of the order events to the merchants' servers.

const MINUTE = 60_000;
const OTHER_URL = 'https://other.example.test/events';

let checkout: TestCheckout;
/** The answer of the other merchant's server, and what reached it. */
let other: { answer: () => Promise<Response>; received: string[] };

test.beforeEach(async () => {
  other = { answer: async () => new Response(null, { status: 500 }), received: [] };
  checkout = await openCheckout({
    fetch(url, init) {
      if (!url.startsWith('https://other.example.test')) return null;
      other.received.push(`${init.method} ${url} ${init.redirect}`);
      return other.answer();
    },
  });
  await checkout.setUp();
});
test.afterEach(async () => {
  await checkout.close();
});

/** Adds `count` due events of a second project. */
async function otherEvents(count: number, eventUrl: string | null): Promise<void> {
  await checkout.configure('project-2', { routing: {}, eventUrl });
  const { db } = checkout;
  const nowMs = checkout.clock.nowMs - MINUTE;
  await db
    .prepare(
      `INSERT INTO checkout_orders (order_id, project_id, reference, currency, amount, lines_json,
         shipping_amount, state, expires_at_ms, created_at_ms)
       VALUES ('ord-other', 'project-2', 'r', 'JPY', 100, '[]', 0, 'paid', ?1, ?1)`,
    )
    .bind(nowMs)
    .run();
  const insert = db.prepare(
    `INSERT INTO checkout_events (event_id, project_id, order_id, type, cause, payload_json,
       created_at_ms, next_attempt_at_ms)
     VALUES (?1, 'project-2', 'ord-other', 'order.paid', ?1, '{}', ?2, ?2)`,
  );
  await db.batch(Array.from({ length: count }, (_, index) => insert.bind(`evt-${index}`, nowMs)));
}

async function pay(): Promise<void> {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  checkout.provider.pay(checkout.provider.last.ref);
  await checkout.webhook(checkout.provider.last.ref);
}

test('one event is sent once, however many requests come while the merchant is slow', async () => {
  await otherEvents(1, OTHER_URL);
  let release = (): void => {};
  other.answer = () =>
    new Promise((resolve) => (release = () => resolve(new Response(null, { status: 200 }))));
  const first = checkout.tick();
  await expect.poll(() => other.received.length).toBe(1);
  const create = (reference: string) =>
    checkout.call('POST', '/checkout/orders', {
      bearer: SECRET_KEY,
      body: { reference, currency: 'JPY', lines: [{ name: 'Cake', unitAmount: 1, quantity: 1 }] },
    });
  for (let index = 0; index < 5; index++) await create(`order-${index}`);
  await checkout.tick();
  release();
  await first;
  expect(other.received).toHaveLength(1);
});

test('a read, and a request that the Worker refuses, send no event', async () => {
  await otherEvents(1, OTHER_URL);
  await checkout.call('GET', '/checkout/anything');
  await checkout.call('POST', '/checkout/anything');
  await checkout.call('POST', '/checkout/orders', { bearer: 'wrong', body: {} });
  expect(other.received).toEqual([]);
});

test('an event that a stopped delivery took is due again', async () => {
  await otherEvents(1, OTHER_URL);
  other.answer = () => new Promise(() => {});
  void checkout.tick();
  await expect.poll(() => other.received.length).toBe(1);
  other.answer = async () => new Response(null, { status: 200 });
  await checkout.tick();
  expect(other.received).toHaveLength(1);
  checkout.clock.nowMs += MINUTE;
  await checkout.tick();
  expect(other.received).toHaveLength(2);
});

test('the events of a merchant whose server fails do not hold back the others', async () => {
  await otherEvents(300, OTHER_URL);
  await pay();
  expect(checkout.eventTypes()).toEqual(['order.paid']);
});

test('a project with no event URL has no due event', async () => {
  await otherEvents(300, null);
  await checkout.tick();
  const tried = await checkout.db
    .prepare('SELECT count(*) AS tried FROM checkout_events WHERE delivery_attempts > 0')
    .first();
  expect(tried).toEqual({ tried: 0 });
});

test('a redirect is not an answer of the merchant', async () => {
  await otherEvents(1, OTHER_URL);
  other.answer = async () => new Response(null, { status: 302, headers: { location: '/login' } });
  await checkout.tick();
  expect(other.received).toEqual([`POST ${OTHER_URL} manual`]);
  const row = await checkout.db
    .prepare(`SELECT delivered_at_ms, delivery_attempts FROM checkout_events`)
    .first();
  expect(row).toEqual({ delivered_at_ms: null, delivery_attempts: 1 });
});

test('the event URL is never a URL of the checkout', async () => {
  const answer = await checkout.configure(PROJECT, {
    routing: {},
    eventUrl: 'https://checkout.example.test/checkout/orders',
  });
  expect(answer.status).toBe(400);
});

test('two first configurations at the same time give one event secret', async () => {
  const put = () =>
    checkout.operator<{ eventSecret: string | null }>('PUT', '/checkout/projects/project-9', {
      routing: {},
      eventUrl: null,
      configVersion: 0,
    });
  const answers = await Promise.all([put(), put(), put()]);
  expect(answers.filter((answer) => answer.body.eventSecret)).toHaveLength(1);
  // The others read no configuration either, so each could undo the first one.
  expect(answers.map((answer) => answer.status).sort()).toEqual([200, 409, 409]);
});

test('an event is sent again for 30 days, and then no more', async () => {
  await otherEvents(1, OTHER_URL);
  checkout.clock.nowMs += 30 * 24 * 60 * MINUTE - 2 * MINUTE;
  await checkout.tick();
  expect(other.received).toHaveLength(1);
  checkout.clock.nowMs += 2 * MINUTE;
  await checkout.tick();
  expect(other.received).toHaveLength(1);
});
