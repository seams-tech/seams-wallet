import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody, CheckoutOrder } from '../../packages/checkout/src/shared/api';
import { RailError } from '../../packages/checkout/src/worker/rails/rail';
import { FakeProvider, fakeRail } from './fakeRail';
import { PROJECT, SECRET_KEY, openCheckout, type TestCheckout } from './harness';
import { IDENTITY, createIssuer, readProof, type TestIssuer } from './identityKeys';
import { beforeNext } from './races';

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

async function operatorRead(orderId: string) {
  const path = `/checkout/projects/${PROJECT}/orders/${orderId}`;
  type Detail = { unexpectedPayments: { amount: number }[]; reviewVersion: number };
  return (await checkout.operator<Detail>('GET', path)).body;
}
const unexpected = async (orderId: string) => (await operatorRead(orderId)).unexpectedPayments;
/** The operator ends the review that they read. */
async function endReview(orderId: string, reviewVersion: number) {
  const path = `/checkout/projects/${PROJECT}/orders/${orderId}/review`;
  return await checkout.operator('POST', path, { reviewVersion });
}
async function reviewNow(orderId: string): Promise<void> {
  const { reviewVersion } = await operatorRead(orderId);
  expect((await endReview(orderId, reviewVersion)).status).toBe(200);
}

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
  const race = beforeNext(checkout, 'UPDATE checkout_attempts SET', () =>
    checkout.db
      .prepare(`UPDATE checkout_attempts SET state = 'cancelled' WHERE rail_ref = ?`)
      .bind(ref)
      .run(),
  );
  await webhook(ref);
  expect(race.happened()).toBe(true);
  expect(await checkout.getOrder(order.id)).toMatchObject({ needsReview: true });
});

test('a repeated webhook does not reopen a review that the operator ended', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.pay(ref, 5000);
  await webhook(ref);
  await reviewNow(order.id);
  await webhook(ref);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(false);
});

test('two refunds at the same time do not send back more than was paid', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  provider.pay(provider.last.ref);
  await webhook(provider.last.ref);
  let refunds = 0;
  const refund = () =>
    checkout.call<CheckoutOrder>('POST', `/checkout/orders/${order.id}/refunds`, {
      bearer: SECRET_KEY,
      body: { reference: `refund-${++refunds}`, amount: 4000 },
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
  const refund = () =>
    checkout.call('POST', `/checkout/orders/${order.id}/refunds`, {
      bearer: SECRET_KEY,
      body: { reference: 'return-1' },
    });
  await refund();
  checkout.clock.nowMs += 25 * 60 * 60_000;
  const calls = provider.calls.length;
  const late = await refund();
  expect(errorCode(late.body)).toBe('refund_not_possible');
  expect(provider.calls).toHaveLength(calls);
});

test('a payment whose start had no answer is cancelled when its event names it', async () => {
  const { body: order } = await checkout.createOrder();
  loseNextAnswer();
  await checkout.start(order.clientToken);
  const lost = provider.last;
  await checkout.start(order.clientToken, { method: 'card', details: { email: 'x@example.com' } });
  await webhook(lost.ref);
  expect(lost.state).toBe('cancelled');
  expect(provider.last.state).toBe('created');
});

test('a cancel of such a payment that had no answer is made again', async () => {
  const { body: order } = await checkout.createOrder();
  loseNextAnswer();
  await checkout.start(order.clientToken);
  const lost = provider.last;
  await checkout.start(order.clientToken, { method: 'card', details: { email: 'x@example.com' } });
  provider.cancelAnswer = 'no_answer';
  await webhook(lost.ref);
  provider.cancelAnswer = 'cancelled';
  expect(lost.state).toBe('created');
  checkout.clock.nowMs += 11 * 60_000;
  await checkout.tick();
  expect(lost.state).toBe('cancelled');
});

test('a second payment for an attempt that has one is recorded', async () => {
  const { body: order } = await checkout.createOrder();
  const started = await checkout.start(order.clientToken);
  const { ref, attempt } = provider.last;
  provider.pay(ref);
  await webhook(ref);
  // The provider made two payments for one attempt, and the customer paid both.
  const second = provider.start({ ...attempt, id: 'att-second' });
  provider.pay(second.ref);
  const named = { ref: second.ref, attempt: (started.body as { id: string }).id };
  await checkout.providerEventOf(provider, named);
  await checkout.providerEventOf(provider, named);
  expect(await checkout.getOrder(order.id)).toMatchObject({ state: 'paid', needsReview: true });
  expect(await unexpected(order.id)).toMatchObject([{ rail_ref: second.ref, amount: 4600 }]);
});

test('a part of a transfer is recorded once, and not any more when the rest came', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  const amounts = async () => (await unexpected(order.id)).map((payment) => payment.amount);
  for (const amount of [1000, 1000, 3000]) {
    await checkout.webhook(ref, 'fake', provider, amount, 'payment');
  }
  expect(await amounts()).toEqual([3000]);
  expect(checkout.eventTypes().filter((type) => type === 'order.unexpected_payment')).toHaveLength(
    2,
  );
  provider.pay(ref);
  await webhook(ref);
  expect(await amounts()).toEqual([]);
  expect(await checkout.getOrder(order.id)).toMatchObject({ state: 'paid', needsReview: false });
});

test('money that moves from a payment to the balance is recorded once', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  await checkout.webhook(ref, 'fake', provider, 1000, 'payment');
  await checkout.webhook(ref, 'fake', provider, 1000, 'balance');
  expect(await unexpected(order.id)).toMatchObject([{ amount: 1000 }]);
  // The rest of a transfer that was too large stays, although its payment is complete.
  provider.pay(ref);
  await webhook(ref);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 1000 }]);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(true);
});

test('a late report of a part of a transfer is not a second record of money in the balance', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  // The customer sent a part, and the delivery of its event failed. Then they take another card.
  const part = await provider.fundsWebhook(ref, 1000, 'payment');
  await checkout.start(order.clientToken, { method: 'card', details: { email: 'x@example.com' } });
  await checkout.webhook(ref, 'fake', provider, 1000, 'balance');
  await checkout.send(part);
  await checkout.send(part);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 1000 }]);
  expect(checkout.eventTypes()).toEqual(['order.unexpected_payment']);
});

test('a part of a transfer whose payment ended first is recorded once', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  const first = await provider.fundsWebhook(ref, 1000, 'payment');
  const second = await provider.fundsWebhook(ref, 3000, 'payment');
  await checkout.send(first);
  await checkout.start(order.clientToken, { method: 'card', details: { email: 'x@example.com' } });
  // The provider sends no event for the move to the balance.
  await checkout.send(first);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 1000 }]);
  await checkout.send(second);
  await checkout.send(first);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 3000 }]);
});

test('two late reports of parts, after the payment ended, record the whole money', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  const first = await provider.fundsWebhook(ref, 1000, 'payment');
  const second = await provider.fundsWebhook(ref, 3000, 'payment');
  await checkout.start(order.clientToken, { method: 'card', details: { email: 'x@example.com' } });
  await checkout.send(first);
  await checkout.send(second);
  await checkout.send(first);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 3000 }]);
});

test('a late report of a part is not added to a newer report of the balance', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  // The provider cancelled the payment, and the Worker did not write that yet.
  const part = await provider.fundsWebhook(ref, 1000, 'payment');
  await checkout.webhook(ref, 'fake', provider, 1500, 'balance');
  await checkout.send(part);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 1500 }]);
});

test('a report of a part that comes while the rest pays the order records nothing', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  const part = await provider.fundsWebhook(ref, 1000, 'payment');
  const race = beforeNext(checkout, 'INTO checkout_unexpected_payments', async () => {
    provider.pay(ref);
    await webhook(ref);
  });
  await checkout.send(part);
  expect(race.happened()).toBe(true);
  expect(await unexpected(order.id)).toEqual([]);
  expect(await checkout.getOrder(order.id)).toMatchObject({ state: 'paid', needsReview: false });
});

test('a second late transfer of the same amount is new money', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.pay(ref);
  await webhook(ref);
  const report = await provider.fundsWebhook(ref, 4600);
  await checkout.send(report);
  await reviewNow(order.id);
  // The merchant sent the money back. A repeat of the first report is not new.
  await checkout.send(report);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(false);
  await checkout.webhook(ref, 'fake', provider, 4600);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(true);
  // An old report that comes late is not new either.
  await reviewNow(order.id);
  await checkout.send(report);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(false);
});

test('a project cannot hide an unexpected payment of another project', async () => {
  const second = await openSecondProject();
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  // The other merchant signs an event of its own with the name of this payment.
  await second.report(ref, 1);
  await checkout.webhook(ref, 'fake', provider, 3000, 'payment');
  expect(await unexpected(order.id)).toMatchObject([{ amount: 3000 }]);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(true);
});

test('a new payment keeps a review open that the operator ends', async () => {
  const { body: order } = await checkout.createOrder();
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.pay(ref, 5000);
  await webhook(ref);
  const { reviewVersion } = await operatorRead(order.id);
  await checkout.webhook(ref, 'fake', provider, 700);
  expect(errorCode((await endReview(order.id, reviewVersion)).body)).toBe('review_outdated');
  expect((await checkout.getOrder(order.id)).needsReview).toBe(true);
  await reviewNow(order.id);
});

/** A second project of the same rail, with its own order and attempt. */
async function openSecondProject() {
  const path = '/checkout/projects/project-2';
  await checkout.configure('project-2', { routing: { card: 'fake' }, eventUrl: null });
  await checkout.operator('PUT', `${path}/rails/fake`, {});
  const nowMs = checkout.clock.nowMs;
  await checkout.db.batch([
    checkout.db
      .prepare(
        `INSERT INTO checkout_orders (order_id, project_id, reference, currency, amount, lines_json,
           shipping_amount, state, expires_at_ms, created_at_ms)
         VALUES ('ord-2', 'project-2', 'r', 'JPY', 100, '[]', 0, 'open', ?1, ?1)`,
      )
      .bind(nowMs),
    checkout.db
      .prepare(
        `INSERT INTO checkout_attempts (attempt_id, order_id, method, rail_id, state, input_json,
           deadline_ms, created_at_ms, updated_at_ms)
         VALUES ('att-2', 'ord-2', 'card', 'fake', 'created', '{}', ?1, ?1, ?1)`,
      )
      .bind(nowMs),
  ]);
  return {
    async report(ref: string, amount: number) {
      const funds = { attempt: 'att-2', place: 'payment', ref, balanceRef: 'b', currency: 'JPY' };
      const report = { id: 'evt_other', atMs: 1 };
      const event = await provider.sign({ funds: { ...funds, amount, report } });
      const answer = await checkout.call('POST', '/checkout/webhooks/fake/project-2', {
        raw: event.body,
        headers: { 'fake-signature': event.signature },
      });
      expect(answer.status).toBe(200);
    },
  };
}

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

/** The account of the project cannot be opened any more, as after a change of the key. */
const breakAccount = () =>
  checkout.db
    .prepare(`UPDATE checkout_rail_accounts SET secrets_sealed = ? WHERE project_id = ?`)
    .bind(`v1.${'A'.repeat(16)}.${'A'.repeat(32)}`, PROJECT)
    .run();
const stateOf = async (orderId: string) =>
  (
    await checkout.db
      .prepare('SELECT state FROM checkout_orders WHERE order_id = ?')
      .bind(orderId)
      .first<{ state: string }>()
  )?.state;

test('an account that cannot be opened does not stop the schedule', async () => {
  const { body: first } = await checkout.createOrder();
  await checkout.start(first.clientToken);
  provider.cancelAnswer = 'no_answer';
  provider.during.start = async () => {
    provider.cancelAnswer = 'cancelled';
    await checkout.start(first.clientToken, { method: 'card', details: { email: 'x@y.example' } });
    provider.cancelAnswer = 'no_answer';
  };
  provider.cancelAnswer = 'cancelled';
  await checkout.start(first.clientToken, { method: 'card', details: { email: 'z@y.example' } });
  const due = await checkout.db
    .prepare('SELECT count(*) AS due FROM checkout_attempts WHERE cancel_due_ms IS NOT NULL')
    .first();
  expect(due).toEqual({ due: 1 });
  const { body: second } = await checkout.createOrder({ reference: 'two', expiresInMinutes: 5 });
  await breakAccount();
  checkout.clock.nowMs += 20 * 60_000;
  await checkout.tick();
  expect(await stateOf(second.id)).toBe('expired');
  expect(checkout.eventTypes()).toEqual(['order.expired']);
});

test('an order whose account cannot be opened can still be read', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken);
  await breakAccount();
  checkout.clock.nowMs += 60 * 60_000;
  expect((await checkout.getOrder(order.id)).state).toBe('open');
  expect((await checkout.session(order.clientToken)).status).toBe(200);
});

test('an attempt of an account that never answers ends after a week', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.cancelAnswer = 'no_answer';
  checkout.clock.nowMs += 60 * 60_000;
  const cancels = () => provider.calls.filter((call) => call.startsWith('cancel:')).length;
  await checkout.tick();
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('open');
  // The provider is not asked again at each tick.
  expect(cancels()).toBe(1);
  checkout.clock.nowMs += 7 * 24 * 60 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('expired');
  // Its payment is cancelled when the provider answers again.
  provider.cancelAnswer = 'cancelled';
  checkout.clock.nowMs += 11 * 60_000;
  await checkout.tick();
  expect(provider.payments.get(ref)!.state).toBe('cancelled');
});

test('a payment that came while the account gave no answer is recorded when it answers again', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  // The key of the account does not work, so the webhook of the payment cannot be applied.
  const read = provider.read.bind(provider);
  provider.read = () => {
    throw new RailError('refused', 'unauthorized', 'The key is not valid');
  };
  provider.cancelAnswer = 'no_answer';
  provider.pay(ref);
  expect((await webhook(ref)).status).toBe(402);
  checkout.clock.nowMs += 60 * 60_000;
  await checkout.tick();
  checkout.clock.nowMs += 7 * 24 * 60 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('expired');
  provider.read = read;
  provider.cancelAnswer = 'cancelled';
  checkout.clock.nowMs += 11 * 60_000;
  await checkout.tick();
  expect(await unexpected(order.id)).toMatchObject([{ amount: 4600 }]);
  expect((await checkout.getOrder(order.id)).needsReview).toBe(true);
});

test('the rest of a transfer, after the order ended, is recorded with the whole amount', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  await checkout.webhook(ref, 'fake', provider, 1000, 'payment');
  provider.cancelAnswer = 'no_answer';
  checkout.clock.nowMs += 8 * 24 * 60 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('expired');
  // A later part, and then the rest. The provider did not cancel the payment.
  await checkout.webhook(ref, 'fake', provider, 2000, 'payment');
  expect(await unexpected(order.id)).toMatchObject([{ amount: 2000 }]);
  provider.pay(ref);
  await webhook(ref);
  await webhook(ref);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 4600 }]);
  expect(checkout.eventTypes().filter((type) => type === 'order.unexpected_payment')).toHaveLength(
    3,
  );
});

test('a payment that stays in its last step does not hold the order for ever', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken);
  const { ref } = provider.last;
  provider.set(ref, 'requires_action');
  provider.cancelAnswer = 'too_late';
  checkout.clock.nowMs += 60 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('open');
  checkout.clock.nowMs += 7 * 24 * 60 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('expired');
  // Money that still comes is recorded.
  provider.pay(ref);
  await webhook(ref);
  expect(await unexpected(order.id)).toMatchObject([{ amount: 4600 }]);
});

test('a paid order whose webhook is missing does not expire', async () => {
  const { body: order } = await checkout.createOrder({ expiresInMinutes: 5 });
  await checkout.start(order.clientToken);
  provider.pay(provider.last.ref);
  checkout.clock.nowMs += 30 * 24 * 60 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('open');
  await webhook(provider.last.ref);
  expect(await stateOf(order.id)).toBe('paid');
});

test('many orders of a merchant whose provider is silent do not hold back the others', async () => {
  await openSecondProject();
  const { db, clock } = checkout;
  const { body: order } = await checkout.createOrder({ reference: 'healthy', expiresInMinutes: 5 });
  const ids = Array.from({ length: 500 }, (_, index) => `silent-${index}`);
  const orders = db.prepare(
    `INSERT INTO checkout_orders (order_id, project_id, reference, currency, amount, lines_json,
       shipping_amount, state, expires_at_ms, created_at_ms)
     VALUES (?1, 'project-2', ?1, 'JPY', 100, '[]', 0, 'open', ?2, ?2)`,
  );
  const attempts = db.prepare(
    `INSERT INTO checkout_attempts (attempt_id, order_id, method, rail_id, state, input_json,
       rail_ref, deadline_ms, created_at_ms, updated_at_ms)
     VALUES (?1, ?1, 'card', 'fake', 'created', '{}', ?1, ?2, ?2, ?2)`,
  );
  await db.batch(ids.map((id) => orders.bind(id, clock.nowMs)));
  await db.batch(ids.map((id) => attempts.bind(id, clock.nowMs)));
  provider.cancelAnswer = 'no_answer';
  clock.nowMs += 10 * 60_000;
  await checkout.tick();
  expect(await stateOf(order.id)).toBe('expired');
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

  /** Alice pays an order with the saved card. */
  async function tap(clientToken: string, login: string) {
    const card = [...provider.cardOwners.keys()][0]!;
    const { body } = await checkout.oneTap(clientToken, login);
    const proof = await issuer.proof('alice', body.challenge, checkout.clock.nowMs);
    return checkout.start(
      clientToken,
      { method: 'card', oneTap: { savedCard: card, proof } },
      login,
    );
  }
  const charges = () => provider.calls.filter((call) => call.startsWith('charge:'));

  test('a charge with no answer is not made a second time', async () => {
    const login = await saveCard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    provider.chargeAnswer = 'lost';
    expect((await tap(order.clientToken, login)).status).toBe(503);
    provider.chargeAnswer = 'ok';
    // The card is charged, so each new start has to wait for the webhook.
    expect(errorCode((await tap(order.clientToken, login)).body)).toBe('order_not_open');
    expect(errorCode((await checkout.start(order.clientToken)).body)).toBe('order_not_open');
    expect(charges()).toHaveLength(1);
    await webhook(provider.last.ref);
    expect((await checkout.getOrder(order.id)).state).toBe('paid');
  });

  test('a charge that never reached the provider is cancelled, and another method can pay', async () => {
    const login = await saveCard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    provider.chargeAnswer = 'no_answer';
    await tap(order.clientToken, login);
    const { ref } = provider.last;
    provider.chargeAnswer = 'ok';
    // A guest with the client token selects another payment. It must not charge the saved card.
    expect((await checkout.start(order.clientToken)).status).toBe(201);
    expect(provider.payments.get(ref)?.state).toBe('cancelled');
    expect(charges()).toHaveLength(1);
  });

  test('a start with no answer never charges the saved card, however long it takes', async () => {
    const login = await saveCard();
    const { body: order } = await checkout.createOrder({
      reference: 'second',
      expiresInMinutes: 60 * 24 * 7,
    });
    loseNextAnswer();
    expect((await tap(order.clientToken, login)).status).toBe(503);
    checkout.clock.nowMs += 25 * 60 * 60_000;
    expect((await checkout.start(order.clientToken)).status).toBe(201);
    expect(charges()).toEqual([]);
  });

  test('a declined saved card ends the attempt, and the payment is cancelled', async () => {
    const login = await saveCard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    provider.chargeAnswer = 'refused';
    expect(errorCode((await tap(order.clientToken, login)).body)).toBe('rail_refused');
    expect(provider.last.state).toBe('cancelled');
    expect((await checkout.getOrder(order.id)).attempts).toMatchObject([
      { state: 'failed', failure: { code: 'card_declined' } },
    ]);
    provider.chargeAnswer = 'ok';
    expect((await tap(order.clientToken, login)).status).toBe(201);
  });

  test('the next step of a payment that saves a card goes only to its own customer', async () => {
    const { body: order } = await checkout.createOrder();
    const eve = await issuer.loginToken('eve', checkout.clock.nowMs);
    await checkout.start(order.clientToken, { method: 'card', saveMethod: true }, eve);
    const payment = provider.last.ref;
    const alice = await issuer.loginToken('alice', checkout.clock.nowMs);
    for (const login of [undefined, alice]) {
      const { body } = await checkout.session(order.clientToken, login);
      expect(body.attempt).toMatchObject({ start: null, savesCard: false });
    }
    expect((await checkout.session(order.clientToken, eve)).body.attempt).toMatchObject({
      start: { kind: 'card_form' },
      savesCard: true,
    });
    // Alice pays with a payment of her own, and Eve gets no card.
    await checkout.start(order.clientToken, { method: 'card' });
    expect(provider.payments.get(payment)?.state).toBe('cancelled');
    provider.pay(provider.last.ref);
    await webhook(provider.last.ref);
    expect([...provider.cardOwners.values()]).toEqual([]);
  });

  test('the next step of a one-tap payment goes only to its own customer', async () => {
    const login = await saveCard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    await tap(order.clientToken, login);
    expect((await checkout.session(order.clientToken)).body.attempt?.start).toBeNull();
    expect((await checkout.session(order.clientToken, login)).body.attempt?.start).toMatchObject({
      kind: 'card_action',
    });
  });

  test('a customer who does not pay gets no provider customer and no order', async () => {
    const login = await issuer.loginToken('eve', checkout.clock.nowMs);
    const { body: order } = await checkout.createOrder();
    for (let round = 0; round < 8; round++) {
      await checkout.start(
        order.clientToken,
        { method: 'card', saveMethod: round % 2 === 0 },
        login,
      );
    }
    const kept = 'SELECT count(*) AS kept FROM checkout_customers';
    expect(await checkout.db.prepare(kept).first()).toEqual({ kept: 0 });
    // Alice, who got the order from the merchant, can still pay it.
    const alice = await issuer.loginToken('alice', checkout.clock.nowMs);
    expect((await checkout.start(order.clientToken, { method: 'card' }, alice)).status).toBe(201);
    provider.pay(provider.last.ref);
    await webhook(provider.last.ref);
    const list = (subject: string) =>
      checkout.call<{ orders: CheckoutOrder[] }>('GET', `/checkout/orders?customer=${subject}`, {
        bearer: SECRET_KEY,
      });
    expect((await list('eve')).body.orders).toEqual([]);
    expect((await list('alice')).body.orders.map((listed) => listed.id)).toEqual([order.id]);
  });

  test('a poll reads no saved card, and a full read asks for a limited number', async () => {
    const login = await issuer.loginToken('alice', checkout.clock.nowMs);
    for (let index = 0; index < 8; index++) {
      const { body: order } = await checkout.createOrder({ reference: `card-${index}` });
      await checkout.start(order.clientToken, { method: 'card', saveMethod: true }, login);
      provider.pay(provider.last.ref);
      await webhook(provider.last.ref);
    }
    let reads = 0;
    const read = provider.savedCards.bind(provider);
    provider.savedCards = (ref) => ((reads += 1), read(ref));
    const { body: order } = await checkout.createOrder({ reference: 'next' });
    expect((await checkout.session(order.clientToken, login, 'poll')).body.customer).toMatchObject({
      kind: 'signed_in',
      savedCards: [],
    });
    expect(reads).toBe(0);
    const { body } = await checkout.session(order.clientToken, login);
    expect(body.customer).toMatchObject({ kind: 'signed_in' });
    expect(reads).toBe(5);
  });

  test('a saved card belongs to one login: another issuer has other people', async () => {
    const login = await saveCard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    expect((await checkout.session(order.clientToken, login)).body.customer).toMatchObject({
      savedCards: [{ last4: '4242' }],
    });
    await checkout.db
      .prepare(`UPDATE checkout_customers SET issuer = 'https://old-login.example.test'`)
      .run();
    expect((await checkout.session(order.clientToken, login)).body.customer).toMatchObject({
      savedCards: [],
    });
  });
});
