import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody, CheckoutOrder } from '../../packages/checkout/src/shared/api';
import { RailError } from '../../packages/checkout/src/worker/rails/rail';
import { SECRET_KEY, openCheckout, type TestCheckout } from './harness';
import { beforeNext, failNext } from './races';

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
    await checkout.endRefund(refundId, 'succeeded');
    await checkout.endRefund(refundId, 'succeeded');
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
    await checkout.endRefund(refundId, 'failed');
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
    await checkout.endRefund(refundId, 'failed');
    await checkout.endRefund(refundId, 'failed');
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
    // A late event of the first result changes nothing: the Worker reads the refund.
    await checkout.providerEvent({ refund: { refundId } });
    expect((await checkout.getOrder(orderId)).refundedAmount).toBe(4600);
  });

  test('a refund event of another project changes nothing', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const refundId = (await refund()).body.refunds[0]!.id;
    await checkout.operator('PUT', '/checkout/projects/project-2', { routing: {}, eventUrl: null });
    await checkout.operator('PUT', '/checkout/projects/project-2/rails/fake', {});
    for (const state of ['succeeded', 'failed'] as const) {
      checkout.provider.endRefund(refundId, state);
      const event = await checkout.provider.sign({ refund: { refundId } });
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
    failNext(checkout, 'INTO checkout_events');
    await expect(checkout.endRefund(refundId, 'succeeded')).rejects.toThrow();
    await checkout.endRefund(refundId, 'succeeded');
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

test.describe('a refund whose result is not sure', () => {
  const DAY = 24 * 60 * 60_000;
  const request = { reference: 'return-1', amount: 1000 };
  /** The money that the provider sent back. */
  const sentBack = () =>
    [...checkout.provider.refunds.values()].reduce(
      (sum, { amount, state }) => sum + (state === 'failed' ? 0 : amount),
      0,
    );
  const refundOf = async (reference = request.reference) =>
    (await checkout.getOrder(orderId)).refunds.find((other) => other.reference === reference);

  test('a refusal of a repeat does not end a refund whose first answer was lost', async () => {
    await pay();
    checkout.provider.refundAnswer = 'lost';
    expect((await refund(request)).status).toBe(503);
    // The account's key changed, so the provider refuses the repeat. The read finds the refund.
    checkout.provider.refundAnswer = 'refused';
    expect((await refund(request)).body.refunds).toMatchObject([{ state: 'succeeded' }]);
    expect(sentBack()).toBe(1000);
  });

  test('a refund of which the provider says nothing keeps its amount for a day', async () => {
    await pay();
    checkout.provider.refundAnswer = 'no_answer';
    await refund(request);
    checkout.provider.refundAnswer = 'refused';
    expect(errorCode((await refund(request)).body)).toBe('rail_refused');
    // The first call can still run at the provider.
    expect(await refundOf()).toMatchObject({ state: 'pending' });
    expect((await refund({ reference: 'return-2', amount: 3601 })).status).toBe(409);
    checkout.clock.nowMs += DAY;
    const late = await refund(request);
    expect(errorCode(late.body)).toBe('refund_not_possible');
    expect(await refundOf()).toMatchObject({ state: 'failed' });
    checkout.provider.refundAnswer = 'succeeded';
    expect((await refund({ reference: 'return-3' })).body.state).toBe('refunded');
    expect(sentBack()).toBe(4600);
  });

  test('a fault of the provider does not lock the amount for ever', async () => {
    await pay();
    checkout.provider.refundAnswer = 'broken';
    expect((await refund(request)).status).toBe(503);
    expect(await refundOf()).toMatchObject({ state: 'pending' });
    checkout.clock.nowMs += DAY;
    await refund(request);
    expect(await refundOf()).toMatchObject({ state: 'failed' });
    checkout.provider.refundAnswer = 'succeeded';
    expect((await refund({ reference: 'return-2' })).body.state).toBe('refunded');
  });

  test('a lost refund is found at the provider after a day', async () => {
    await pay();
    checkout.provider.refundAnswer = 'lost';
    await refund(request);
    checkout.clock.nowMs += DAY;
    expect((await refund(request)).body).toMatchObject({ refundedAmount: 1000 });
    expect(checkout.provider.calls.filter((call) => call.startsWith('refund:'))).toHaveLength(1);
    expect(checkout.eventTypes()).toEqual(['order.paid', 'order.refunded']);
  });

  test('the operator decides a refund that the rail cannot find', async () => {
    await pay();
    const path = `/checkout/projects/project-1/orders/${orderId}/refund-result`;
    const decide = (state: string) =>
      checkout.operator<CheckoutOrder>('POST', path, { reference: request.reference, state });
    checkout.provider.refundAnswer = 'no_answer';
    await refund(request);
    const { id } = (await refundOf())!;
    checkout.provider.refunds.set(id, { amount: 1000, state: 'unknown' });
    const toDecide = async () =>
      (
        await checkout.operator<{ refundsToDecide: string[] }>(
          'GET',
          `/checkout/projects/project-1/orders/${orderId}`,
        )
      ).body.refundsToDecide;
    // A call of today can still run.
    expect((await decide('failed')).status).toBe(409);
    expect(await toDecide()).toEqual([]);
    checkout.clock.nowMs += DAY;
    expect(await toDecide()).toEqual([request.reference]);
    expect((await refund(request)).status).toBe(409);
    expect(await refundOf()).toMatchObject({ state: 'pending' });
    expect((await decide('maybe')).status).toBe(400);
    expect((await decide('succeeded')).body).toMatchObject({ refundedAmount: 1000 });
    expect(await toDecide()).toEqual([]);
    expect((await decide('failed')).status).toBe(409);
  });

  test('a call of the last minutes keeps the refund, also at the end of the day', async () => {
    await pay();
    checkout.provider.refundAnswer = 'no_answer';
    await refund(request);
    checkout.clock.nowMs += 23 * 60 * 60_000 - 1000;
    // This call is still on its way to the provider.
    await refund(request);
    checkout.clock.nowMs += 2000;
    expect((await refund(request)).status).toBe(503);
    expect(await refundOf()).toMatchObject({ state: 'pending' });
    expect((await refund({ reference: 'return-2' })).body.refunds ?? []).not.toContainEqual(
      expect.objectContaining({ amount: 4600 }),
    );
    checkout.clock.nowMs += 10 * 60_000;
    await refund(request);
    expect(await refundOf()).toMatchObject({ state: 'failed' });
  });

  test('the operator decides a refund whose account gives no answer any more', async () => {
    await pay();
    checkout.provider.refundAnswer = 'no_answer';
    await refund(request);
    checkout.clock.nowMs += 60 * DAY;
    await checkout.db
      .prepare(`UPDATE checkout_rail_accounts SET secrets_sealed = ?`)
      .bind(`v1.${'A'.repeat(16)}.${'A'.repeat(32)}`)
      .run();
    expect((await refund(request)).status).toBe(503);
    const path = `/checkout/projects/project-1/orders/${orderId}/refund-result`;
    const body = { reference: request.reference, state: 'failed' };
    expect((await checkout.operator('POST', path, body)).status).toBe(200);
    expect(await refundOf()).toMatchObject({ state: 'failed' });
  });

  test('a repeat of a refund that the provider has reads its result, when the event was lost', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const { id } = (await refund(request)).body.refunds[0]!;
    checkout.provider.endRefund(id, 'failed');
    checkout.clock.nowMs += 60 * DAY;
    await refund(request);
    expect(await refundOf()).toMatchObject({ state: 'failed' });
  });

  test('a rail that cannot refund this payment ends the refund, also after a lost answer', async () => {
    await pay();
    checkout.provider.refundAnswer = 'no_answer';
    await refund(request);
    checkout.provider.refundAnswer = 'not_supported';
    expect(errorCode((await refund(request)).body)).toBe('refund_not_possible');
    expect(await refundOf()).toMatchObject({ state: 'failed' });
  });

  test('a refund that the provider made after its refusal is complete, and needs a look', async () => {
    await pay();
    checkout.provider.refundAnswer = 'refused';
    await refund(request);
    const { id, state } = (await refundOf())!;
    expect(state).toBe('failed');
    checkout.provider.refunds.set(id, { amount: 1000, state: 'succeeded' });
    await checkout.endRefund(id, 'succeeded');
    expect(await checkout.getOrder(orderId)).toMatchObject({
      state: 'partially_refunded',
      refundedAmount: 1000,
      needsReview: true,
    });
  });

  test('two repeats at the same time: the refusal of one does not end the refund of the other', async () => {
    await pay();
    const { provider } = checkout;
    provider.refundAnswer = 'lost';
    const make = provider.refund.bind(provider);
    // The second call is refused while the first one is at the provider.
    let second: Promise<unknown> | null = null;
    provider.refund = (...call) => {
      provider.refund = () => {
        throw new RailError('refused', 'unauthorized', 'The key is not valid');
      };
      second = refund(request);
      return make(...call);
    };
    await refund(request);
    await second;
    const { id } = (await refundOf())!;
    await checkout.endRefund(id, 'succeeded');
    expect(await refundOf()).toMatchObject({ state: 'succeeded' });
    expect((await checkout.getOrder(orderId)).refundedAmount).toBe(1000);
  });

  test('a refund that failed meanwhile is not sent again by a second request', async () => {
    await pay();
    checkout.provider.refundAnswer = 'refused';
    // The first request fails between the read and the call of the second one.
    const race = beforeNext(checkout, 'SET calls = calls + 1', async () => {
      await refund(request);
      checkout.provider.refundAnswer = 'succeeded';
    });
    const second = await refund(request);
    expect(race.happened()).toBe(true);
    expect(errorCode(second.body)).toBe('refund_not_possible');
    expect(sentBack()).toBe(0);
    expect(await refundOf()).toMatchObject({ state: 'failed' });
  });

  test('a result that comes between the read and the write of another one is not lost', async () => {
    await pay();
    checkout.provider.refundAnswer = 'pending';
    const { id } = (await refund()).body.refunds[0]!;
    const race = beforeNext(checkout, 'INTO checkout_events', () =>
      checkout.endRefund(id, 'failed'),
    );
    await checkout.endRefund(id, 'succeeded');
    expect(race.happened()).toBe(true);
    expect(await checkout.getOrder(orderId)).toMatchObject({ state: 'paid', refundedAmount: 0 });
  });

  test('the review of a refund that came back is not ended by an older look', async () => {
    await pay();
    const base = `/checkout/projects/project-1/orders/${orderId}`;
    await checkout.webhook(ref, 'fake', checkout.provider, 400);
    const { id } = (await refund(request)).body.refunds[0]!;
    const { body } = await checkout.operator<{ reviewVersion: number }>('GET', base);
    await checkout.endRefund(id, 'failed');
    const { reviewVersion } = body;
    expect((await checkout.operator('POST', `${base}/review`, { reviewVersion })).status).toBe(409);
    expect((await checkout.getOrder(orderId)).needsReview).toBe(true);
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
