import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody, CheckoutOrder } from '../../packages/checkout/src/shared/api';
import { verifyTimestamped } from '../../packages/checkout/src/shared/signature';
import { PROJECT, SECRET_KEY, openCheckout, type TestCheckout } from './harness';

let checkout: TestCheckout;
let firstSecret: string;

test.beforeEach(async () => {
  checkout = await openCheckout();
  firstSecret = await checkout.setUp();
});
test.afterEach(async () => {
  await checkout.close();
});

const base = `/checkout/projects/${PROJECT}`;

test.describe('the operator routes', () => {
  const webhookUrl = `https://checkout.example.test/checkout/webhooks/fake/${PROJECT}`;

  test('the project view has the configuration and each webhook URL, and no provider key', async () => {
    const { status, body } = await checkout.operator<Record<string, unknown>>('GET', base);
    expect(status).toBe(200);
    expect(body).toEqual({
      projectId: PROJECT,
      config: { routing: { card: 'fake' }, eventUrl: 'https://shop.example.test/seams-events' },
      rails: [{ rail: 'fake', methods: ['card'], webhookUrl }],
      accounts: [{ rail: 'fake', public: { publishableKey: 'fake_pk' } }],
    });
    expect(JSON.stringify(body)).not.toContain('fake-webhook-secret');
  });

  test('a project that is not made yet shows what it can use, and the first change makes it', async () => {
    const path = '/checkout/projects/new';
    const before = await checkout.operator('GET', path);
    expect(before.body).toEqual({
      projectId: 'new',
      config: null,
      // The merchant gives this URL to the provider before the account can be connected.
      rails: [{ rail: 'fake', methods: ['card'], webhookUrl: webhookUrl.replace(PROJECT, 'new') }],
      accounts: [],
    });
    expect((await checkout.operator('GET', `${path}/orders`)).body).toEqual({ orders: [] });
    expect((await checkout.operator('POST', `${path}/event-secret`, {})).status).toBe(404);
    const config = { routing: {}, eventUrl: null };
    const made = await checkout.operator<{ eventSecret: string }>('PUT', path, config);
    expect(made.body.eventSecret).toMatch(/^ces_/);
    expect((await checkout.operator('GET', path)).body).toMatchObject({ config });
  });

  test('a new event secret signs each event from then on, also one that waited', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken);
    checkout.merchant.status = 500;
    checkout.provider.pay(checkout.provider.last.ref);
    await checkout.webhook(checkout.provider.last.ref);
    const replaced = await checkout.operator<{ eventSecret: string }>(
      'POST',
      `${base}/event-secret`,
      {},
    );
    const { eventSecret: secret } = replaced.body;
    checkout.merchant.status = 200;
    checkout.clock.nowMs += 60_000;
    await checkout.tick();
    const { body, signature: header } = checkout.merchant.events.at(-1)!;
    const check = { body, header, nowMs: checkout.clock.nowMs, toleranceSeconds: 300 };
    expect(await verifyTimestamped({ ...check, secret })).toBe(true);
    expect(await verifyTimestamped({ ...check, secret: firstSecret })).toBe(false);
  });

  test('a project ID with a reserved character works in each path', async () => {
    // A Console environment ID can have a colon.
    const path = `/checkout/projects/${encodeURIComponent('acme:prod')}`;
    await checkout.operator('PUT', path, { routing: { card: 'fake' }, eventUrl: null });
    await checkout.operator('PUT', `${path}/rails/fake`, {});
    const { body } = await checkout.operator<{
      projectId: string;
      rails: { webhookUrl: string }[];
    }>('GET', path);
    expect(body.projectId).toBe('acme:prod');
    const webhook = new URL(body.rails[0]?.webhookUrl ?? '');
    const { body: event, signature } = await checkout.provider.webhook('none');
    const answer = await checkout.call('POST', webhook.pathname, {
      raw: event,
      headers: { 'fake-signature': signature },
    });
    expect(answer).toMatchObject({ status: 200, body: { received: true } });
    expect((await checkout.operator('GET', '/checkout/projects/%zz')).status).toBe(404);
  });

  test('only the operator reads a project, and only its own orders', async () => {
    expect((await checkout.call('GET', base, { bearer: SECRET_KEY })).status).toBe(401);
    const { body: order } = await checkout.createOrder();
    await checkout.operator('PUT', '/checkout/projects/project-2', { routing: {}, eventUrl: null });
    expect(
      (await checkout.operator('GET', `/checkout/projects/project-2/orders/${order.id}`)).status,
    ).toBe(404);
  });

  test('the order list is newest first, and can show only the orders to review', async () => {
    const first = (await checkout.createOrder({ reference: 'a' })).body;
    // Orders of the same moment have an order too, so a page leaves none of them out.
    const second = (await checkout.createOrder({ reference: 'b' })).body;
    const all = await checkout.operator<{ orders: CheckoutOrder[] }>('GET', `${base}/orders`);
    expect(all.body.orders.map((order) => order.reference)).toEqual(['b', 'a']);
    const older = await checkout.operator<{ orders: CheckoutOrder[] }>(
      'GET',
      `${base}/orders?before=${second.id}`,
    );
    expect(older.body.orders.map((order) => order.id)).toEqual([first.id]);
    // The order of another project is the place of no page.
    const other = '/checkout/projects/project-2';
    await checkout.operator('PUT', other, { routing: {}, eventUrl: null });
    const foreign = await checkout.operator('GET', `${other}/orders?before=${second.id}`);
    expect(foreign.body).toEqual({ orders: [] });
    const review = await checkout.operator<{ orders: CheckoutOrder[] }>(
      'GET',
      `${base}/orders?needsReview=1`,
    );
    expect(review.body.orders).toEqual([]);
  });

  test('the operator sees an unexpected payment, refunds the order and ends the review', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken);
    const { ref } = checkout.provider.last;
    checkout.provider.pay(ref, 5000);
    await checkout.webhook(ref);

    const review = await checkout.operator<{ orders: CheckoutOrder[] }>(
      'GET',
      `${base}/orders?needsReview=1`,
    );
    expect(review.body.orders.map((listed) => listed.id)).toEqual([order.id]);
    const detail = await checkout.operator<{
      order: CheckoutOrder;
      unexpectedPayments: unknown[];
      refundsToDecide: string[];
      reviewVersion: number;
    }>('GET', `${base}/orders/${order.id}`);
    expect(detail.body.unexpectedPayments).toMatchObject([
      { rail_id: 'fake', rail_ref: ref, amount: 5000, currency: 'JPY', reason: 'wrong_amount' },
    ]);

    const path = `${base}/orders/${order.id}/review`;
    expect((await checkout.operator('POST', path, {})).status).toBe(400);
    const { reviewVersion } = detail.body;
    const old = { reviewVersion: reviewVersion - 1 };
    const unseen = await checkout.operator<CheckoutErrorBody>('POST', path, old);
    expect(unseen.body.error.code).toBe('review_outdated');
    expect((await checkout.getOrder(order.id)).needsReview).toBe(true);

    const reviewed = await checkout.operator<CheckoutOrder>('POST', path, { reviewVersion });
    expect(reviewed.body.needsReview).toBe(false);
    // The record of the payment stays.
    const after = await checkout.operator<{ unexpectedPayments: unknown[] }>(
      'GET',
      `${base}/orders/${order.id}`,
    );
    expect(after.body.unexpectedPayments).toHaveLength(1);
  });

  test('the operator registers a domain for the device wallets at each rail that needs it', async () => {
    const answer = await checkout.operator('POST', `${base}/wallet-domains`, {
      domain: 'Shop.Example.com',
    });
    expect(answer.body).toEqual({ domain: 'shop.example.com', rails: ['fake'] });
    expect(checkout.provider.walletDomains).toEqual(['shop.example.com']);
    expect(
      (await checkout.operator('POST', `${base}/wallet-domains`, { domain: 'https://x/y' })).status,
    ).toBe(400);
  });

  test('the operator refunds a paid order through its rail', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken);
    checkout.provider.pay(checkout.provider.last.ref);
    await checkout.webhook(checkout.provider.last.ref);
    const refunded = await checkout.operator<CheckoutOrder>(
      'POST',
      `${base}/orders/${order.id}/refunds`,
      { reference: 'return-1', amount: 600 },
    );
    expect(refunded.body).toMatchObject({ state: 'partially_refunded', refundedAmount: 600 });
  });
});
