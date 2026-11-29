import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody, CheckoutOrder } from '../../packages/checkout/src/shared/api';
import { SECRET_KEY, openCheckout, type TestCheckout } from './harness';
import { failNext } from './races';

let checkout: TestCheckout;
let orderId: string;
let ref: string;

test.beforeEach(async () => {
  checkout = await openCheckout();
  await checkout.setUp();
  const { body } = await checkout.createOrder();
  orderId = body.id;
  await checkout.start(body.clientToken);
  ref = checkout.provider.last.ref;
});
test.afterEach(async () => {
  await checkout.close();
});

async function pay(): Promise<void> {
  checkout.provider.pay(ref);
  await checkout.webhook(ref);
}

let references = 0;
/** A refund with a reference of its own, unless the test gives one. */
const refund = (body: Record<string, unknown> = {}) =>
  checkout.call<CheckoutOrder>('POST', `/checkout/orders/${orderId}/refunds`, {
    bearer: SECRET_KEY,
    body: { reference: `refund-${++references}`, ...body },
  });
const errorCode = (body: unknown): string => (body as CheckoutErrorBody).error.code;

test.describe('refunds', () => {
  test('a full refund goes through the rail of the payment, and the order is refunded', async () => {
    await pay();
    const answer = await refund();
    expect(answer.status).toBe(201);
    expect(answer.body).toMatchObject({
      state: 'refunded',
      refundedAmount: 4600,
      refunds: [{ amount: 4600, state: 'succeeded' }],
    });
    expect(checkout.provider.calls.at(-1)).toMatch(new RegExp(`^refund:${ref}:4600:ref-`));
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refunded']);
    expect(checkout.merchant.events[1]?.event).toMatchObject({
      refund: { amount: 4600, state: 'succeeded' },
      order: { state: 'refunded', refundedAmount: 4600 },
    });
  });

  test('partial refunds add up, and no refund sends back more than was paid', async () => {
    await pay();
    expect((await refund({ amount: 600 })).body).toMatchObject({
      state: 'partially_refunded',
      refundedAmount: 600,
    });
    const tooMuch = await refund({ amount: 4001 });
    expect(tooMuch.status).toBe(409);
    expect(errorCode(tooMuch.body)).toBe('refund_not_possible');
    expect((await refund({ amount: 4000 })).body).toMatchObject({
      state: 'refunded',
      refundedAmount: 4600,
    });
    expect(errorCode((await refund()).body)).toBe('refund_not_possible');
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refunded', 'order.refunded']);
    for (const amount of [0, -5, 1.5, '600']) {
      expect((await refund({ amount })).status, String(amount)).toBe(409);
    }
  });

  test('an order that is not paid has nothing to refund', async () => {
    expect(errorCode((await refund()).body)).toBe('refund_not_possible');
    expect(checkout.provider.calls).not.toContain('refund');
  });

  test('a refund that waits at the provider keeps its amount, and the rail event completes it', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const waiting = await refund({ amount: 4000 });
    expect(waiting.body).toMatchObject({
      state: 'paid',
      refundedAmount: 0,
      refunds: [{ amount: 4000, state: 'pending' }],
    });
    // The pending refund holds its amount.
    expect((await refund({ amount: 601 })).status).toBe(409);
    const refundId = waiting.body.refunds[0]!.id;
    await checkout.providerEvent({ refund: { refundId, state: 'succeeded' } });
    await checkout.providerEvent({ refund: { refundId, state: 'succeeded' } });
    expect(await checkout.getOrder(orderId)).toMatchObject({
      state: 'partially_refunded',
      refundedAmount: 4000,
    });
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refunded']);
  });

  test('a refund that fails at the provider frees its amount, and the merchant learns it', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const refundId = (await refund()).body.refunds[0]!.id;
    await checkout.providerEvent({ refund: { refundId, state: 'failed' } });
    expect(await checkout.getOrder(orderId)).toMatchObject({
      state: 'paid',
      refunds: [{ state: 'failed' }],
    });
    checkout.provider.refundAnswer = 'succeeded';
    expect((await refund()).body.state).toBe('refunded');
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refund_failed', 'order.refunded']);
    expect(checkout.merchant.events[1]?.event).toMatchObject({
      refund: { amount: 4600, state: 'failed' },
      order: { state: 'paid', needsReview: false },
    });
  });

  test('a repeat with the same reference is the same refund, also after no answer', async () => {
    await pay();
    const request = { reference: 'return-7', amount: 1000 };
    checkout.provider.refundAnswer = 'no_answer';
    expect((await refund(request)).status).toBe(503);
    const [pending] = (await checkout.getOrder(orderId)).refunds;
    expect(pending).toMatchObject({ reference: 'return-7', amount: 1000, state: 'pending' });
    checkout.provider.refundAnswer = 'succeeded';
    const refunded = { state: 'partially_refunded', refundedAmount: 1000 };
    expect((await refund(request)).body).toMatchObject(refunded);
    // The merchant did not get that answer, and sends the request a third time.
    expect((await refund(request)).body).toMatchObject(refunded);
    const calls = checkout.provider.calls.filter((call) => call.startsWith('refund:'));
    expect(calls).toEqual([
      `refund:${ref}:1000:${pending!.id}`,
      `refund:${ref}:1000:${pending!.id}`,
    ]);
    const other = await refund({ ...request, amount: 999 });
    expect(errorCode(other.body)).toBe('reference_reused');
    expect((await refund({ reference: ' ' })).status).toBe(400);
  });

  test('a refund that the provider has is not sent again, however old it is', async () => {
    await pay();
    const request = { reference: 'konbini-return', amount: 1000 };
    checkout.provider.refundAnswer = 'pending';
    await refund(request);
    checkout.clock.nowMs += 48 * 60 * 60_000;
    const again = await refund(request);
    expect(again.body.refunds).toMatchObject([{ state: 'pending' }]);
    expect(checkout.provider.calls.filter((call) => call.startsWith('refund:'))).toHaveLength(1);
  });

  test('a bank gives back the money of a complete refund: the order needs a look', async () => {
    await pay();
    const refundId = (await refund()).body.refunds[0]!.id;
    const failed = { refund: { refundId, state: 'failed' } };
    await checkout.providerEvent(failed);
    await checkout.providerEvent(failed);
    expect(await checkout.getOrder(orderId)).toMatchObject({
      state: 'paid',
      needsReview: true,
      refundedAmount: 0,
      refunds: [{ state: 'failed' }],
    });
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refunded', 'order.refund_failed']);
    expect(checkout.merchant.events[2]?.event).toMatchObject({ order: { needsReview: true } });
    // The customer does not have the money, so the merchant can refund again.
    expect((await refund()).body.state).toBe('refunded');
    // A late report of the first result changes nothing.
    await checkout.providerEvent({ refund: { refundId, state: 'succeeded' } });
    expect((await checkout.getOrder(orderId)).refundedAmount).toBe(4600);
  });

  test('a refund event of another project changes nothing', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const refundId = (await refund()).body.refunds[0]!.id;
    await checkout.operator('PUT', '/checkout/projects/project-2', { routing: {}, eventUrl: null });
    await checkout.operator('PUT', '/checkout/projects/project-2/rails/fake', {});
    for (const state of ['succeeded', 'failed']) {
      const event = await checkout.provider.sign({ refund: { refundId, state } });
      await checkout.call('POST', '/checkout/webhooks/fake/project-2', {
        raw: event.body,
        headers: { 'fake-signature': event.signature },
      });
    }
    expect((await checkout.getOrder(orderId)).refunds).toMatchObject([{ state: 'pending' }]);
  });

  test('the refund and its event are one write, so a failed write does not lose the event', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const refundId = (await refund()).body.refunds[0]!.id;
    const event = { refund: { refundId, state: 'succeeded' } };
    failNext(checkout, 'INTO checkout_events');
    await expect(checkout.providerEvent(event)).rejects.toThrow();
    await checkout.providerEvent(event);
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refunded']);
  });

  test('a rail that cannot refund, or that refuses, says so, and the order stays paid', async () => {
    await pay();
    for (const answer of ['not_supported', 'refused'] as const) {
      checkout.provider.refundAnswer = answer;
      const refused = await refund();
      expect(errorCode(refused.body)).toBe(
        answer === 'refused' ? 'rail_refused' : 'refund_not_possible',
      );
    }
    expect(await checkout.getOrder(orderId)).toMatchObject({ state: 'paid', refundedAmount: 0 });
    const failed = 'order.refund_failed';
    expect(checkout.eventTypes()).toEqual(['order.paid', failed, failed]);
  });
});

test.describe('disputes', () => {
  test('a dispute marks the order and sends order.disputed once', async () => {
    await pay();
    await checkout.providerEvent({ dispute: { ref, disputeRef: 'dp_1' } });
    await checkout.providerEvent({ dispute: { ref, disputeRef: 'dp_1' } });
    expect(await checkout.getOrder(orderId)).toMatchObject({ state: 'paid', disputed: true });
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.disputed']);
    expect(checkout.merchant.events[1]?.event).toMatchObject({
      dispute: { rail: 'fake', ref: 'dp_1' },
      order: { disputed: true },
    });
  });

  test('a dispute of a payment that the checkout did not make is ignored', async () => {
    const answer = await checkout.providerEvent({
      dispute: { ref: 'fp_unknown', disputeRef: 'dp_2' },
    });
    expect(answer.status).toBe(200);
    expect(checkout.eventTypes()).toEqual([]);
  });
});
