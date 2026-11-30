import { expect, test } from '@playwright/test';
import type { CheckoutErrorBody, CheckoutOrder } from '../../packages/checkout/src/shared/api';
import { FakeProvider, fakeRail } from './fakeRail';
import { PROJECT, SECRET_KEY, openCheckout, type TestCheckout } from './harness';
import { IDENTITY, createIssuer, readProof, type TestIssuer } from './identityKeys';

let checkout: TestCheckout;
let issuer: TestIssuer;
let provider: FakeProvider;

test.beforeEach(async () => {
  issuer = await createIssuer();
  provider = new FakeProvider();
  checkout = await openCheckout({
    // The routing of most cases names only cards. The case of the customer's list adds konbini.
    rails: [fakeRail(provider, 'fake', ['card', 'konbini'])],
    fetch: (url) => issuer.serve(url),
    proofs: readProof,
  });
  await checkout.setUp({ card: 'fake' }, undefined, { identity: IDENTITY });
});
test.afterEach(async () => {
  await checkout.close();
});

const token = (subject = 'alice', change = {}) =>
  issuer.loginToken(subject, checkout.clock.nowMs, change);
const errorCode = (body: unknown): string => (body as CheckoutErrorBody).error.code;

/** Alice pays one order and saves the card. */
async function aliceSavesACard(): Promise<string> {
  const { body: order } = await checkout.createOrder({ reference: 'first' });
  const login = await token();
  await checkout.start(order.clientToken, { method: 'card', saveMethod: true }, login);
  provider.pay(provider.last.ref);
  await checkout.webhook(provider.last.ref, 'fake', provider);
  return login;
}

test.describe('returning customers', () => {
  test('a project with no login has no customer, and a guest has no saved card', async () => {
    const plain = await openCheckout();
    try {
      await plain.setUp();
      const { body } = await plain.createOrder();
      expect((await plain.session(body.clientToken)).body.customer).toEqual({ kind: 'none' });
    } finally {
      await plain.close();
    }
    const { body } = await checkout.createOrder();
    expect((await checkout.session(body.clientToken)).body.customer).toEqual({ kind: 'guest' });
  });

  test('a valid login token signs the customer in', async () => {
    const { body } = await checkout.createOrder();
    const session = await checkout.session(body.clientToken, await token());
    expect(session.body.customer).toEqual({
      kind: 'signed_in',
      email: 'alice@example.com',
      savedCards: [],
      oneTap: true,
    });
  });

  test('a token that is not valid for the identity gives a guest, who can still pay', async () => {
    const { body } = await checkout.createOrder();
    const nowSeconds = Math.floor(checkout.clock.nowMs / 1000);
    const other = await createIssuer();
    const bad = [
      await token('alice', { claims: { aud: 'project-2' } }),
      await token('alice', { claims: { iss: 'https://other.example.test' } }),
      await token('alice', { claims: { exp: nowSeconds - 1 } }),
      await token('alice', { header: { typ: 'seams-proof+jwt' } }),
      await other.loginToken('alice', checkout.clock.nowMs),
      'not-a-token',
    ];
    for (const login of bad) {
      expect((await checkout.session(body.clientToken, login)).body.customer, login).toEqual({
        kind: 'guest',
      });
    }
    expect((await checkout.start(body.clientToken, { method: 'card' }, 'not-a-token')).status).toBe(
      201,
    );
  });

  test('a login of another environment of the same project is a guest', async () => {
    // A Seams project has one audience for all its environments, and a test login must not count
    // in production.
    await checkout.configure(PROJECT, {
      routing: { card: 'fake' },
      eventUrl: null,
      identity: { ...IDENTITY, environment: 'env-prod' },
    });
    const { body } = await checkout.createOrder();
    const kind = async (env?: string): Promise<string> => {
      const login = await token('alice', { claims: { env } });
      return (await checkout.session(body.clientToken, login)).body.customer.kind;
    };
    expect(await kind('env-prod')).toBe('signed_in');
    expect(await kind('env-test')).toBe('guest');
    expect(await kind()).toBe('guest');
  });

  test('an order that names its customer takes no other signed-in customer', async () => {
    const { body } = await checkout.createOrder({ customer: 'alice' });
    const bob = await checkout.start(body.clientToken, { method: 'card' }, await token('bob'));
    expect(bob.status).toBe(401);
    expect(errorCode(bob.body)).toBe('unauthorized');
    expect((await checkout.session(body.clientToken, await token('bob'))).body.customer).toEqual({
      kind: 'guest',
    });
    expect(
      (await checkout.start(body.clientToken, { method: 'card' }, await token('alice'))).status,
    ).toBe(201);
    // A repeat of the merchant's request is the same order. Another customer is another order.
    expect((await checkout.createOrder({ customer: 'alice' })).body.id).toBe(body.id);
    expect(errorCode((await checkout.createOrder({ customer: 'bob' })).body)).toBe(
      'reference_reused',
    );
  });

  test('the customer who pays becomes the customer of the order', async () => {
    const { body } = await checkout.createOrder();
    await checkout.start(body.clientToken, { method: 'card' }, await token('bob'));
    await checkout.start(body.clientToken, { method: 'card' }, await token('alice'));
    provider.pay(provider.last.ref);
    await checkout.webhook(provider.last.ref, 'fake', provider);
    expect((await checkout.session(body.clientToken, await token('bob'))).body.order.state).toBe(
      'paid',
    );
    const list = await checkout.call<{ orders: CheckoutOrder[] }>(
      'GET',
      '/checkout/orders?customer=alice',
      { bearer: SECRET_KEY },
    );
    expect(list.body.orders.map((order) => order.id)).toEqual([body.id]);
    expect((await checkout.createOrder()).body.id).toBe(body.id);
  });

  test("the merchant's server lists one customer's orders", async () => {
    const first = (await checkout.createOrder({ reference: 'a' })).body;
    checkout.clock.nowMs += 1000;
    const second = (await checkout.createOrder({ reference: 'b' })).body;
    await checkout.createOrder({ reference: 'c' });
    for (const order of [first, second]) {
      await checkout.start(order.clientToken, { method: 'card' }, await token('alice'));
      provider.pay(provider.last.ref);
      await checkout.webhook(provider.last.ref, 'fake', provider);
    }
    const list = await checkout.call<{ orders: CheckoutOrder[] }>(
      'GET',
      '/checkout/orders?customer=alice',
      { bearer: SECRET_KEY },
    );
    expect(list.body.orders.map((order) => order.reference)).toEqual(['b', 'a']);
    expect((await checkout.call('GET', '/checkout/orders?customer=alice')).status).toBe(401);
  });

  test("the frame lists the signed-in customer's own orders with money, and a voucher that waits", async () => {
    await checkout.configure(PROJECT, {
      routing: { card: 'fake', konbini: 'fake' },
      eventUrl: null,
      identity: IDENTITY,
    });
    const alice = await token('alice');
    const order = async (reference: string, customer?: string) => {
      checkout.clock.nowMs += 1000;
      return (await checkout.createOrder({ reference, ...(customer ? { customer } : {}) })).body;
    };
    const payByCard = async (clientToken: string, login: string) => {
      await checkout.start(clientToken, { method: 'card' }, login);
      provider.pay(provider.last.ref);
      await checkout.webhook(provider.last.ref, 'fake', provider);
    };
    const paid = await order('paid');
    await payByCard(paid.clientToken, alice);
    const refunded = await order('refunded');
    await payByCard(refunded.clientToken, alice);
    await checkout.call('POST', `/checkout/orders/${refunded.id}/refunds`, {
      bearer: SECRET_KEY,
      body: { reference: 'return-1', amount: 300 },
    });
    // A voucher waits on an order that the merchant named for alice.
    const voucher = await order('voucher', 'alice');
    const konbini = { method: 'konbini', details: { konbini_store: 'lawson' } };
    await checkout.start(voucher.clientToken, konbini, alice);
    const others = await order('of-bob');
    await payByCard(others.clientToken, await token('bob'));
    await order('not-paid', 'alice');
    const cancelled = await order('cancelled', 'alice');
    await checkout.call('POST', `/checkout/orders/${cancelled.id}/cancel`, { bearer: SECRET_KEY });
    const frame = await order('the-frame');

    const page = await checkout.customerOrders(frame.clientToken, alice);
    expect(page.status).toBe(200);
    expect(page.body.next).toBeNull();
    expect(page.body.orders.map(({ reference }) => reference)).toEqual([
      'voucher',
      'refunded',
      'paid',
    ]);
    const [waits, back, done] = page.body.orders;
    expect(waits).toMatchObject({ state: 'open', waiting: { method: 'konbini' } });
    expect(waits!.waiting!.step.kind).toBe('voucher');
    expect(back).toMatchObject({ state: 'partially_refunded', refundedAmount: 300, waiting: null });
    expect(done).toMatchObject({ state: 'paid', waiting: null });
    expect(Object.keys(done!).sort()).toEqual([
      'amount',
      'createdAtMs',
      'currency',
      'id',
      'reference',
      'refundedAmount',
      'state',
      'waiting',
    ]);
    // The frame of an order does not list that order.
    const fromVoucher = await checkout.customerOrders(voucher.clientToken, alice);
    expect(fromVoucher.body.orders.map(({ reference }) => reference)).toEqual(['refunded', 'paid']);
    // Bob sees only his own order, and a guest gets no list.
    const bob = await checkout.customerOrders(frame.clientToken, await token('bob'));
    expect(bob.body.orders.map(({ reference }) => reference)).toEqual(['of-bob']);
    const guest = await checkout.customerOrders(frame.clientToken);
    expect(errorCode(guest.body)).toBe('unauthorized');
    // As the session read: on an order that the merchant named for alice, bob is a guest.
    const named = await checkout.customerOrders(voucher.clientToken, await token('bob'));
    expect(errorCode(named.body)).toBe('unauthorized');
    // The voucher lapses, and nobody read its order since. It is not in the list, and no ended
    // order shows as paid.
    checkout.clock.nowMs += 5 * 24 * 60 * 60_000;
    const later = await checkout.customerOrders(frame.clientToken, await token('alice'));
    expect(later.body.orders.map(({ reference, state }) => [reference, state])).toEqual([
      ['refunded', 'partially_refunded'],
      ['paid', 'paid'],
    ]);
    expect((await checkout.getOrder(voucher.id)).state).toBe('expired');
  });

  test('the frame lists the customer orders ten at a time, from the newest', async () => {
    const alice = await token('alice');
    const references: string[] = [];
    for (let index = 0; index < 11; index += 1) {
      checkout.clock.nowMs += 1000;
      const { body } = await checkout.createOrder({ reference: `order-${index}` });
      await checkout.start(body.clientToken, { method: 'card' }, alice);
      provider.pay(provider.last.ref);
      await checkout.webhook(provider.last.ref, 'fake', provider);
      references.unshift(body.reference);
    }
    const frame = (await checkout.createOrder({ reference: 'the-frame' })).body;
    const first = await checkout.customerOrders(frame.clientToken, alice);
    expect(first.body.orders.map(({ reference }) => reference)).toEqual(references.slice(0, 10));
    expect(first.body.next).toBe(first.body.orders.at(-1)!.id);
    const second = await checkout.customerOrders(frame.clientToken, alice, first.body.next!);
    expect(second.body.orders.map(({ reference }) => reference)).toEqual(references.slice(10));
    expect(second.body.next).toBeNull();
    // A path below a browser route is no route.
    const below = await checkout.call('GET', '/checkout/session/orders', {
      bearer: frame.clientToken,
    });
    expect(below.status).toBe(404);
  });

  test('a saved card stays with the provider customer, and only a signed-in customer saves one', async () => {
    await aliceSavesACard();
    expect(provider.last.attempt.customer).toMatchObject({
      subject: 'alice',
      refs: [],
      save: true,
      savedCard: null,
    });
    const { body } = await checkout.createOrder({ reference: 'second' });
    const session = await checkout.session(body.clientToken, await token());
    expect(session.body.customer).toMatchObject({
      kind: 'signed_in',
      savedCards: [{ id: 'pm_fp_1_4242', rail: 'fake', brand: 'Visa', last4: '4242' }],
    });
    const guest = await checkout.start(body.clientToken, { method: 'card', saveMethod: true });
    expect(errorCode(guest.body)).toBe('unauthorized');
  });
});

test.describe('one-tap payment', () => {
  test('a person with the same name at another login gets no card next step of this one', async () => {
    const { body: order } = await checkout.createOrder();
    await checkout.start(order.clientToken, { method: 'card', saveMethod: true }, await token());
    const OTHER = 'https://other.example.test';
    const identity = { ...IDENTITY, issuer: OTHER };
    await checkout.setUp({ card: 'fake' }, undefined, { identity });
    const login = await token('alice', { claims: { iss: OTHER } });
    const { body } = await checkout.session(order.clientToken, login);
    expect(body.customer.kind).toBe('signed_in');
    expect(body.attempt).toMatchObject({ start: null, savesCard: false });
  });

  test('the proof for the order challenge charges the saved card, and the order is paid once', async () => {
    const login = await aliceSavesACard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    const { body: tap } = await checkout.oneTap(order.clientToken, login);
    const proof = await issuer.proof('alice', tap.challenge, checkout.clock.nowMs);
    const started = await checkout.start(
      order.clientToken,
      { method: 'card', oneTap: { savedCard: 'pm_fp_1_4242', proof } },
      login,
    );
    expect(started.status).toBe(201);
    expect(started.body).toMatchObject({
      state: 'requires_action',
      start: { kind: 'card_action' },
    });
    expect(provider.last.attempt.customer).toMatchObject({
      subject: 'alice',
      refs: ['cus_2'],
      savedCard: 'pm_fp_1_4242',
    });
    await checkout.webhook(provider.last.ref, 'fake', provider);
    const paid = await checkout.getOrder(order.id);
    expect(paid.state).toBe('paid');
    expect(checkout.eventTypes().filter((type) => type === 'order.paid')).toHaveLength(2);

    // The challenge is used.
    const again = await checkout.start(
      order.clientToken,
      { method: 'card', oneTap: { savedCard: 'pm_fp_1_4242', proof } },
      login,
    );
    expect(again.status).toBeGreaterThanOrEqual(400);
  });

  test('a proof of another customer, of another challenge or with no login does not charge', async () => {
    const login = await aliceSavesACard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    const { body: tap } = await checkout.oneTap(order.clientToken, login);
    const tries = [
      { proof: await issuer.proof('bob', tap.challenge, checkout.clock.nowMs), login },
      { proof: await issuer.proof('alice', 'chk-other', checkout.clock.nowMs), login },
      { proof: await issuer.proof('alice', tap.challenge, checkout.clock.nowMs), login: undefined },
    ];
    for (const { proof, login: header } of tries) {
      const answer = await checkout.start(
        order.clientToken,
        { method: 'card', oneTap: { savedCard: 'pm_fp_1_4242', proof } },
        header,
      );
      expect(errorCode(answer.body)).toBe('unauthorized');
    }
    expect((await checkout.getOrder(order.id)).state).toBe('open');
    expect((await checkout.oneTap(order.clientToken)).status).toBe(401);
  });

  test('a challenge expires, and a card of another customer is refused by the rail', async () => {
    const login = await aliceSavesACard();
    const { body: order } = await checkout.createOrder({ reference: 'second' });
    const { body: tap } = await checkout.oneTap(order.clientToken, login);
    checkout.clock.nowMs += 6 * 60_000;
    const late = await checkout.start(
      order.clientToken,
      {
        method: 'card',
        oneTap: {
          savedCard: 'pm_fp_1_4242',
          proof: await issuer.proof('alice', tap.challenge, checkout.clock.nowMs),
        },
      },
      await token(),
    );
    expect(errorCode(late.body)).toBe('unauthorized');

    provider.cardOwners.set('pm_bob_9999', 'cus_bob');
    const { body: fresh } = await checkout.oneTap(order.clientToken, await token());
    const stolen = await checkout.start(
      order.clientToken,
      {
        method: 'card',
        oneTap: {
          savedCard: 'pm_bob_9999',
          proof: await issuer.proof('alice', fresh.challenge, checkout.clock.nowMs),
        },
      },
      await token(),
    );
    expect(errorCode(stolen.body)).toBe('rail_refused');
  });

  test('without the proof check of the host, there is no one-tap payment', async () => {
    const plain = await openCheckout({ fetch: (url) => issuer.serve(url) });
    try {
      await plain.setUp({ card: 'fake' }, undefined, { identity: IDENTITY });
      const { body } = await plain.createOrder();
      const login = await issuer.loginToken('alice', plain.clock.nowMs);
      expect((await plain.session(body.clientToken, login)).body.customer).toMatchObject({
        kind: 'signed_in',
        oneTap: false,
      });
      expect((await plain.oneTap(body.clientToken, login)).status).toBe(401);
    } finally {
      await plain.close();
    }
  });

  test('the identity of a project is https, with an audience', async () => {
    for (const identity of [
      { ...IDENTITY, jwksUrl: 'http://auth.example.test/jwks' },
      { ...IDENTITY, audience: '' },
    ]) {
      const answer = await checkout.configure(PROJECT, {
        routing: {},
        eventUrl: null,
        identity,
      });
      expect(answer.status).toBe(400);
    }
  });
});
