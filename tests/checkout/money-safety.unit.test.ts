import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody, CheckoutOrder } from '../../packages/checkout/src/shared/api';
import { RailError } from '../../packages/checkout/src/worker/rails/rail';
import { FakeProvider, fakeRail } from './fakeRail';
import { PROJECT, SECRET_KEY, openCheckout, type TestCheckout } from './harness';
import { IDENTITY, createIssuer, readProof, type TestIssuer } from './identityKeys';

let checkout: TestCheckout;
let provider: FakeProvider;
let issuer: TestIssuer;

test.beforeEach(async () => {
  provider = new FakeProvider();
  issuer = await createIssuer();
  checkout = await openCheckout({
    rails: [fakeRail(provider)],
    fetch: (url) => issuer.serve(url),
    proofs: readProof,
  });
  await checkout.setUp({ card: 'fake' }, undefined, { identity: IDENTITY });
});
test.afterEach(async () => {
  await checkout.close();
});

const errorCode = (body: unknown): string => (body as CheckoutErrorBody).error.code;
const webhook = (ref: string) => checkout.webhook(ref, 'fake', provider);

/** The provider makes the payment, and its answer is lost on the way back. */
function loseNextAnswer(): void {
  const start = provider.start.bind(provider);
  provider.start = (attempt) => {
    start(attempt);
    provider.start = start;
    throw new RailError('unavailable', 'no_answer', 'No answer');
  };
}

test('a payment whose start had no answer is still recorded when the money arrives', async () => {
  const { body: order } = await checkout.createOrder();
  loseNextAnswer();
  expect(errorCode((await checkout.start(order.clientToken)).body)).toBe('rail_unavailable');
  const lost = provider.last.ref;
  await checkout.start(order.clientToken, { method: 'card', details: { email: 'x@example.com' } });
  provider.pay(lost);
  await webhook(lost);
  expect(await checkout.getOrder(order.id)).toMatchObject({ needsReview: true });
  expect(checkout.eventTypes()).toContain('order.unexpected_payment');
});

test('a repeat of a start with no answer uses the same attempt, so the provider makes one payment', async () => {
  const { body: order } = await checkout.createOrder();
  loseNextAnswer();
  await checkout.start(order.clientToken);
  expect((await checkout.start(order.clientToken)).status).toBe(201);
  expect(provider.payments.size).toBe(1);
  expect((await checkout.getOrder(order.id)).attempts).toHaveLength(1);
});

test('a payment that races with a change of method is recorded', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.pay(ref);
  // The attempt is cancelled after the webhook read it and before the webhook writes it.
  const prepare = checkout.db.prepare;
  let raced = false;
  checkout.db.prepare = (query) => {
    const statement = prepare(query);
    if (raced || !query.includes('UPDATE checkout_attempts SET')) return statement;
    const race = async () => {
      raced = true;
      await prepare(`UPDATE checkout_attempts SET state = 'cancelled' WHERE rail_ref = ?`)
        .bind(ref)
        .run();
    };
    return {
      ...statement,
      bind: (...values) => {
        const bound = statement.bind(...values);
        return { ...bound, run: async () => (await race(), bound.run()) };
      },
    };
  };
  await webhook(ref);
  expect(raced).toBe(true);
  expect(await checkout.getOrder(order.id)).toMatchObject({ needsReview: true });
});

test('a repeated webhook does not reopen a review that the operator ended', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.pay(ref, 5000);
  await webhook(ref);
  await checkout.operator('POST', `/checkout/projects/${PROJECT}/orders/${order.id}/review`, {});
  await webhook(ref);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(false);
});

test('two refunds at the same time do not send back more than was paid', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  provider.pay(provider.last.ref);
  await webhook(provider.last.ref);
  const refund = () =>
    checkout.call<CheckoutOrder>('POST', `/checkout/orders/${order.id}/refunds`, {
      bearer: SECRET_KEY,
      body: { amount: 4000 },
    });
  const answers = await Promise.all([refund(), refund()]);
  expect(answers.map((answer) => answer.status).sort()).toEqual([201, 409]);
  expect((await checkout.getOrder(order.id)).refundedAmount).toBe(4000);
});

test('a refund is not sent again after the idempotency key of the provider is gone', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  provider.pay(provider.last.ref);
  await webhook(provider.last.ref);
  provider.refundAnswer = 'no_answer';
  await checkout.call('POST', `/checkout/orders/${order.id}/refunds`, {
    bearer: SECRET_KEY,
    body: {},
  });
  const refundId = (await checkout.getOrder(order.id)).refunds[0]!.id;
  checkout.clock.nowMs += 25 * 60 * 60_000;
  const calls = provider.calls.length;
  const late = await checkout.call('POST', `/checkout/orders/${order.id}/refunds`, {
    bearer: SECRET_KEY,
    body: { refundId },
  });
  expect(errorCode(late.body)).toBe('refund_not_possible');
  expect(provider.calls).toHaveLength(calls);
});

test('one project with no account does not stop the schedule for the others', async () => {
  const { body: broken } = await checkout.createOrder({ reference: 'broken', expiresInMinutes: 5 });
  await checkout.start(broken.clientToken);
  const { body: healthy } = await checkout.createOrder({
    reference: 'healthy',
    expiresInMinutes: 5,
  });
  await checkout.db.prepare('DELETE FROM checkout_rail_accounts').run();
  checkout.clock.nowMs += 60 * 60_000;
  await checkout.tick();
  const row = await checkout.db
    .prepare('SELECT state FROM checkout_orders WHERE order_id = ?')
    .bind(healthy.id)
    .first();
  expect(row).toEqual({ state: 'expired' });
  expect(checkout.eventTypes()).toContain('order.expired');
});

test.describe('a saved card', () => {
  async function saveCard(): Promise<string> {
    const login = await issuer.loginToken('alice', checkout.clock.nowMs);
    const { body: order } = await checkout.createOrder({ reference: 'first' });
    await checkout.start(order.clientToken, { method: 'card', saveMethod: true }, login);
    provider.pay(provider.last.ref);
    await webhook(provider.last.ref);
    return login;
  }

  test('a login token alone never gets a payment of the customer that holds the saved card', async () => {
    const login = await saveCard();
    const holder = [...provider.cardOwners.values()][0];
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    // With the client secret of such a payment, a browser can confirm it with the saved card.
    await checkout.start(order.clientToken, { method: 'card' }, login);
    expect(provider.last.customerRef).not.toBe(holder);
    await checkout.start(order.clientToken, { method: 'card', saveMethod: true }, login);
    expect(provider.last.customerRef).not.toBe(holder);
  });

  test('one tap: only the webhook moves the attempt to succeeded', async () => {
    const login = await saveCard();
    const card = [...provider.cardOwners.keys()][0]!;
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    const { body: tap } = await checkout.oneTap(order.clientToken, login);
    const proof = await issuer.proof('alice', tap.challenge, checkout.clock.nowMs);
    await checkout.start(
      order.clientToken,
      { method: 'card', oneTap: { savedCard: card, proof } },
      login,
    );
    expect((await checkout.getOrder(order.id)).state).toBe('open');
    await webhook(provider.last.ref);
    expect((await checkout.getOrder(order.id)).state).toBe('paid');
  });

  test('one tap with no answer is not charged a second time', async () => {
    const login = await saveCard();
    const card = [...provider.cardOwners.keys()][0]!;
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    const before = provider.payments.size;
    for (let round = 0; round < 2; round++) {
      const { body: tap } = await checkout.oneTap(order.clientToken, login);
      const proof = await issuer.proof('alice', tap.challenge, checkout.clock.nowMs);
      if (round === 0) loseNextAnswer();
      await checkout.start(
        order.clientToken,
        { method: 'card', oneTap: { savedCard: card, proof } },
        login,
      );
    }
    expect(provider.payments.size).toBe(before + 1);
  });
});
