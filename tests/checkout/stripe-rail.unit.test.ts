import { expect, test } from '@playwright/test';
import { signTimestamped } from '../../packages/checkout/src/shared/signature';
import { RailError } from '../../packages/checkout/src/worker/rails/rail';
import { stripeRail } from '../../packages/checkout/src/worker/rails/stripe';
import { CARD_ATTEMPT as ATTEMPT, NOW_MS, fakeProviderApi } from './railApi';

const KEYS = {
  publishableKey: 'pk_test_123',
  restrictedKey: 'rk_test_456',
  webhookSecret: 'whsec_789',
};
function fakeStripe(answers: Parameters<typeof fakeProviderApi>[0]) {
  const { context, sent } = fakeProviderApi(answers);
  return { rail: stripeRail.connect(stripeRail.parseAccount(KEYS), context), sent };
}

const intent = (change: Record<string, unknown> = {}) => ({
  id: 'pi_1',
  client_secret: 'pi_1_secret_abc',
  status: 'requires_payment_method',
  amount: 4600,
  amount_received: 0,
  currency: 'jpy',
  last_payment_error: null,
  metadata: { seams_attempt: 'att-1', seams_method: 'card' },
  ...change,
});

test.describe('the Stripe account of a merchant', () => {
  test('the checkout accepts a restricted key and refuses a secret key', () => {
    expect(stripeRail.parseAccount(KEYS)).toEqual({
      public: { publishableKey: 'pk_test_123' },
      secrets: { restrictedKey: 'rk_test_456', webhookSecret: 'whsec_789' },
    });
    expect(() => stripeRail.parseAccount({ ...KEYS, restrictedKey: 'sk_test_456' })).toThrow(
      /restricted key/,
    );
    expect(() => stripeRail.parseAccount({ ...KEYS, restrictedKey: 'sk_live_456' })).toThrow(
      /restricted key/,
    );
  });

  test('the keys have the same mode, and each has its own form', () => {
    expect(() => stripeRail.parseAccount({ ...KEYS, restrictedKey: 'rk_live_456' })).toThrow(
      /same mode/,
    );
    expect(() => stripeRail.parseAccount({ ...KEYS, publishableKey: 'rk_test_1' })).toThrow(
      /pk_test_/,
    );
    expect(() => stripeRail.parseAccount({ ...KEYS, webhookSecret: 'secret' })).toThrow(/whsec_/);
    expect(() => stripeRail.parseAccount({ ...KEYS, extra: 'x' })).toThrow();
    expect(() => stripeRail.parseAccount({ publishableKey: 'pk_test_123' })).toThrow();
  });
});

test.describe('the Stripe rail', () => {
  test('a card start makes a card-only PaymentIntent with the attempt as the idempotency key', async () => {
    const { rail, sent } = fakeStripe([{ body: intent() }]);
    const started = await rail.start(ATTEMPT);
    expect(started).toEqual({
      ref: 'pi_1',
      payment: { state: 'created', paid: null, failure: null },
      start: {
        kind: 'card_form',
        fields: 'stripe',
        publishableKey: 'pk_test_123',
        clientSecret: 'pi_1_secret_abc',
      },
    });
    const [request] = sent;
    expect(request?.url).toBe('https://api.stripe.com/v1/payment_intents');
    expect(request?.method).toBe('POST');
    expect(request?.headers.get('authorization')).toBe('Bearer rk_test_456');
    expect(request?.headers.get('idempotency-key')).toBe('att-1');
    expect(request?.headers.get('stripe-version')).toBeTruthy();
    expect(Object.fromEntries(new URLSearchParams(request!.text))).toEqual({
      amount: '4600',
      currency: 'jpy',
      'allowed_payment_method_types[0]': 'card',
      'metadata[seams_attempt]': 'att-1',
      'metadata[seams_method]': 'card',
      'metadata[seams_order]': 'order-1042',
      receipt_email: 'buyer@example.com',
    });
  });

  test('each PaymentIntent status maps to one attempt state', async () => {
    const cases = [
      [intent(), { state: 'created', paid: null, failure: null }],
      [
        intent({ status: 'requires_action' }),
        { state: 'requires_action', paid: null, failure: null },
      ],
      [intent({ status: 'processing' }), { state: 'requires_action', paid: null, failure: null }],
      [intent({ status: 'canceled' }), { state: 'cancelled', paid: null, failure: null }],
      [
        intent({ status: 'succeeded', amount_received: 4600 }),
        { state: 'succeeded', paid: { amount: 4600, currency: 'JPY' }, failure: null },
      ],
      [
        intent({
          last_payment_error: {
            code: 'card_declined',
            decline_code: 'insufficient_funds',
            message: 'No funds.',
          },
        }),
        {
          state: 'created',
          paid: null,
          failure: { code: 'insufficient_funds', message: 'No funds.' },
        },
      ],
    ] as const;
    for (const [body, expected] of cases) {
      const { rail, sent } = fakeStripe([{ body }]);
      expect(await rail.read('pi_1')).toEqual(expected);
      expect(sent[0]?.url).toBe('https://api.stripe.com/v1/payment_intents/pi_1');
    }
  });

  test('a refusal and a missing answer are different errors, and neither holds the key', async () => {
    const refused = fakeStripe([
      {
        status: 400,
        body: { error: { code: 'parameter_invalid_integer', message: 'Invalid integer' } },
      },
    ]);
    const refusal = await refused.rail.start(ATTEMPT).catch((error: unknown) => error);
    expect(refusal).toBeInstanceOf(RailError);
    expect(refusal).toMatchObject({ kind: 'refused', code: 'parameter_invalid_integer' });

    // Stripe keeps an answer 500 for the idempotency key, so a repeat of the call is of no use.
    for (const [status, kind] of [
      [409, 'unavailable'],
      [429, 'unavailable'],
      [500, 'broken'],
      [404, 'refused'],
    ] as const) {
      const busy = fakeStripe([
        { status, body: { error: { code: 'lock_timeout', message: 'Busy' } } },
      ]);
      expect(await busy.rail.start(ATTEMPT).catch((error: unknown) => error)).toMatchObject({
        kind,
      });
    }
    // The text of an error can hold a part of the key. A card error is for the customer.
    const text = (error: Record<string, unknown>) =>
      fakeStripe([{ status: 402, body: { error } }])
        .rail.start(ATTEMPT)
        .catch((failure: unknown) => (failure as Error).message);
    const message = 'Invalid API Key provided: rk_test_***456';
    expect(await text({ type: 'invalid_request_error', message })).toBe(
      'Stripe refused the request',
    );
    const declined = 'Your card was declined.';
    expect(await text({ type: 'card_error', message: declined })).toBe(declined);
    const offline = await fakeStripe([])
      .rail.start(ATTEMPT)
      .catch((error: unknown) => error);
    expect(offline).toMatchObject({ kind: 'unavailable', code: 'no_answer' });
    expect(String((offline as Error).message)).not.toContain('rk_test_456');
  });

  test('a cancel that comes too late says so', async () => {
    const ok = fakeStripe([{ body: intent({ status: 'canceled' }) }]);
    expect(await ok.rail.cancel('pi_1')).toEqual({ kind: 'cancelled' });
    expect(ok.sent[0]?.url).toBe('https://api.stripe.com/v1/payment_intents/pi_1/cancel');

    const unexpectedState = {
      status: 400,
      body: { error: { code: 'payment_intent_unexpected_state', message: 'No' } },
    };
    const paid = fakeStripe([
      unexpectedState,
      { body: intent({ status: 'succeeded', amount_received: 4600 }) },
    ]);
    expect(await paid.rail.cancel('pi_1')).toEqual({ kind: 'too_late' });
    const already = fakeStripe([unexpectedState, { body: intent({ status: 'canceled' }) }]);
    expect(await already.rail.cancel('pi_1')).toEqual({ kind: 'cancelled' });
    // After a change of the account, the new account has no such payment.
    const gone = fakeStripe([
      { status: 404, body: { error: { code: 'resource_missing', message: 'No such intent' } } },
    ]);
    expect(await gone.rail.cancel('pi_1')).toEqual({ kind: 'cancelled' });
  });
});

test.describe('the Stripe webhook', () => {
  const { rail } = fakeStripe([]);
  const event = (type: string, object: unknown) =>
    JSON.stringify({ id: 'evt_1', type, data: { object } });
  const verify = (body: string, signature: string | null, nowMs = NOW_MS) =>
    rail.events.verify({
      body,
      header: (name) => (name === 'stripe-signature' ? signature : null),
      nowMs,
    });

  test('a signed PaymentIntent event names its attempt', async () => {
    const body = event('payment_intent.succeeded', intent({ status: 'succeeded' }));
    const signature = await signTimestamped(KEYS.webhookSecret, body, NOW_MS);
    expect(await verify(body, signature)).toEqual({
      kind: 'payment',
      attemptId: 'att-1',
      ref: 'pi_1',
    });
  });

  test('a wrong secret, a changed body, an old timestamp and a missing header are refused', async () => {
    const body = event('payment_intent.succeeded', intent());
    const good = await signTimestamped(KEYS.webhookSecret, body, NOW_MS);
    expect(await verify(body, await signTimestamped('whsec_other', body, NOW_MS))).toBeNull();
    expect(await verify(body.replace('pi_1', 'pi_2'), good)).toBeNull();
    expect(await verify(body, good, NOW_MS + 301_000)).toBeNull();
    expect(await verify(body, null)).toBeNull();
    expect(await verify(body, 't=abc,v1=00')).toBeNull();
  });

  test('a second signature of a rolled secret is accepted', async () => {
    const body = event('payment_intent.succeeded', intent());
    const good = await signTimestamped(KEYS.webhookSecret, body, NOW_MS);
    const [timestamp, signature] = good.split(',');
    expect(await verify(body, `${timestamp},v1=${'0'.repeat(64)},${signature}`)).not.toBeNull();
  });

  test('an event of a payment that the checkout did not make is ignored', async () => {
    const foreign = event('payment_intent.succeeded', intent({ metadata: {} }));
    const other = event('customer.created', { id: 'cus_1', metadata: { seams_attempt: 'att-1' } });
    for (const body of [foreign, other]) {
      expect(await verify(body, await signTimestamped(KEYS.webhookSecret, body, NOW_MS))).toEqual({
        kind: 'ignored',
      });
    }
  });
});

test.describe('the Stripe rail: konbini, bank transfer and PayPay', () => {
  const body = (sent: { text: string }) => Object.fromEntries(new URLSearchParams(sent.text));
  const konbiniIntent = intent({
    status: 'requires_action',
    metadata: { seams_attempt: 'att-1', seams_method: 'konbini' },
    next_action: {
      type: 'konbini_display_details',
      konbini_display_details: {
        expires_at: 1_800_000_000,
        hosted_voucher_url: 'https://payments.stripe.com/konbini/voucher/x',
        stores: {
          familymart: { payment_code: '123456', confirmation_number: '11111111110' },
          lawson: { payment_code: '654321' },
          ministop: null,
        },
      },
    },
  });

  test('konbini: the server confirms, and the voucher has a code for each store', async () => {
    const { rail, sent } = fakeStripe([{ body: konbiniIntent }]);
    const started = await rail.start({
      ...ATTEMPT,
      method: 'konbini',
      details: { full_name: '山田 太郎', email: 'buyer@example.com' },
    });
    expect(started).toMatchObject({
      ref: 'pi_1',
      payment: { state: 'pending_offline' },
      deadlineMs: 1_800_000_000_000,
      start: {
        kind: 'voucher',
        deadlineMs: 1_800_000_000_000,
        instructionsUrl: 'https://payments.stripe.com/konbini/voucher/x',
        codes: [
          { stores: ['family_mart'], paymentCode: '123456', confirmationCode: '11111111110' },
          { stores: ['lawson'], paymentCode: '654321', confirmationCode: null },
        ],
      },
    });
    expect(body(sent[0]!)).toMatchObject({
      'allowed_payment_method_types[0]': 'konbini',
      confirm: 'true',
      'payment_method_data[type]': 'konbini',
      'payment_method_data[billing_details][name]': '山田 太郎',
      'payment_method_data[billing_details][email]': 'buyer@example.com',
      'payment_method_options[konbini][expires_after_days]': '3',
    });
  });

  test('a voucher that expired is expired, and a refused wallet payment is failed', async () => {
    const error = (code: string) => ({
      status: 'requires_payment_method',
      last_payment_error: { code, message: 'No' },
    });
    const konbini = { seams_attempt: 'att-1', seams_method: 'konbini' };
    const cases = [
      [{ ...error('payment_intent_payment_attempt_expired'), metadata: konbini }, 'expired'],
      [
        {
          ...error('payment_intent_authentication_failure'),
          metadata: { ...konbini, seams_method: 'paypay' },
        },
        'failed',
      ],
      // A declined card can be tried again in the same PaymentIntent.
      [error('card_declined'), 'created'],
    ] as const;
    for (const [change, state] of cases) {
      expect((await fakeStripe([{ body: intent(change) }]).rail.read('pi_1')).state).toBe(state);
    }
  });

  test('bank transfer: one customer for the attempt, and the bank details as data', async () => {
    const bankIntent = intent({
      status: 'requires_action',
      next_action: {
        type: 'display_bank_transfer_instructions',
        display_bank_transfer_instructions: {
          amount_remaining: 4600,
          hosted_instructions_url: 'https://payments.stripe.com/bank/x',
          financial_addresses: [
            {
              type: 'zengin',
              zengin: {
                bank_name: 'みずほ銀行',
                branch_name: '東京',
                account_type: 'futsu',
                account_number: '1234567',
                account_holder_name: 'ｾ-ﾑｽﾞ',
              },
            },
          ],
        },
      },
    });
    const { rail, sent } = fakeStripe([{ body: { id: 'cus_1' } }, { body: bankIntent }]);
    const started = await rail.start({
      ...ATTEMPT,
      method: 'bank_transfer',
      details: { full_name: '山田 太郎', email: 'buyer@example.com' },
    });
    expect(started.payment.state).toBe('pending_offline');
    // Stripe's bank details have no end, so the checkout gives them the voucher days.
    const deadlineMs = NOW_MS + 3 * 24 * 60 * 60_000;
    expect(started.deadlineMs).toBe(deadlineMs);
    expect(started.start).toEqual({
      kind: 'bank_details',
      deadlineMs,
      instructionsUrl: 'https://payments.stripe.com/bank/x',
      bankName: 'みずほ銀行',
      branchName: '東京',
      accountType: 'futsu',
      accountNumber: '1234567',
      accountHolder: 'ｾ-ﾑｽﾞ',
    });
    expect(sent[0]?.url).toBe('https://api.stripe.com/v1/customers');
    expect(sent[0]?.headers.get('idempotency-key')).toBe('att-1-customer');
    expect(body(sent[0]!)).toMatchObject({
      'metadata[seams_attempt]': 'att-1',
      email: 'buyer@example.com',
    });
    expect(body(sent[1]!)).toMatchObject({
      customer: 'cus_1',
      'allowed_payment_method_types[0]': 'customer_balance',
      'payment_method_data[type]': 'customer_balance',
      'payment_method_options[customer_balance][funding_type]': 'bank_transfer',
      'payment_method_options[customer_balance][bank_transfer][type]': 'jp_bank_transfer',
    });
  });

  test('PayPay: the customer goes to the URL that Stripe gives', async () => {
    const paypay = intent({
      status: 'requires_action',
      next_action: {
        type: 'redirect_to_url',
        redirect_to_url: { url: 'https://hooks.stripe.com/redirect/x' },
      },
    });
    const { rail, sent } = fakeStripe([{ body: paypay }]);
    const started = await rail.start({ ...ATTEMPT, method: 'paypay', details: {} });
    expect(started.payment.state).toBe('requires_action');
    expect(started.start).toEqual({ kind: 'redirect', url: 'https://hooks.stripe.com/redirect/x' });
    expect(body(sent[0]!)).toMatchObject({
      'payment_method_data[type]': 'paypay',
      return_url: 'https://checkout.example.test/return',
    });
  });

  test('money in a cash balance that paid no payment is reported for its attempt', async () => {
    const { rail, sent } = fakeStripe([
      { body: { id: 'cus_1', metadata: { seams_attempt: 'att-1' } } },
      { body: { id: 'cus_2', metadata: {} } },
    ]);
    const event = (customer: string) =>
      JSON.stringify({
        id: 'evt_9',
        created: 1795824000,
        type: 'cash_balance.funds_available',
        data: { object: { object: 'cash_balance', customer, available: { jpy: 4000 } } },
      });
    const verify = async (text: string) =>
      rail.events.verify({
        body: text,
        header: () => null,
        nowMs: NOW_MS,
      });
    expect(await verify(event('cus_1'))).toBeNull();
    const signed = async (text: string) => {
      const signature = await signTimestamped(KEYS.webhookSecret, text, NOW_MS);
      return rail.events.verify({ body: text, header: () => signature, nowMs: NOW_MS });
    };
    expect(await signed(event('cus_1'))).toEqual({
      kind: 'unmatched_funds',
      attemptId: 'att-1',
      place: 'balance',
      ref: 'cus_1',
      balanceRef: 'cus_1',
      amount: 4000,
      currency: 'JPY',
      report: { id: 'evt_9', atMs: 1795824000000 },
    });
    expect(sent[0]?.url).toBe('https://api.stripe.com/v1/customers/cus_1');
    // A customer that the checkout did not make.
    expect(await signed(event('cus_2'))).toEqual({ kind: 'ignored' });
  });

  test('each method but the card takes yen only, inside the limits of Stripe', () => {
    expect(stripeRail.accepts('card', 'USD', 100)).toBe(true);
    expect(stripeRail.accepts('konbini', 'USD', 1000)).toBe(false);
    expect(stripeRail.accepts('konbini', 'JPY', 119)).toBe(false);
    expect(stripeRail.accepts('konbini', 'JPY', 300_000)).toBe(true);
    expect(stripeRail.accepts('konbini', 'JPY', 300_001)).toBe(false);
    expect(stripeRail.accepts('paypay', 'JPY', 49)).toBe(false);
    expect(stripeRail.fields('konbini')).toEqual(['full_name', 'email']);
  });
});

test('Stripe does not take the methods that only KOMOJU has', async () => {
  for (const method of [
    'rakuten_pay',
    'merpay',
    'au_pay',
    'd_barai',
    'paidy',
    'pay_easy',
  ] as const) {
    expect(stripeRail.accepts(method, 'JPY', 1000)).toBe(false);
  }
});

test.describe('the Stripe rail: refunds and disputes', () => {
  const signed = async (
    rail: ReturnType<typeof fakeStripe>['rail'],
    type: string,
    object: unknown,
  ) => {
    const text = JSON.stringify({ id: 'evt_1', type, data: { object } });
    const signature = await signTimestamped(KEYS.webhookSecret, text, NOW_MS);
    return rail.events.verify({ body: text, header: () => signature, nowMs: NOW_MS });
  };

  test('a refund names the PaymentIntent, and a store refund stays pending', async () => {
    const done = fakeStripe([{ body: { id: 're_1', status: 'succeeded' } }]);
    expect(await done.rail.refund('pi_1', 600, 'ref-1')).toEqual({
      kind: 'refunded',
      state: 'succeeded',
    });
    expect(done.sent[0]?.url).toBe('https://api.stripe.com/v1/refunds');
    expect(done.sent[0]?.headers.get('idempotency-key')).toBe('ref-1');
    expect(Object.fromEntries(new URLSearchParams(done.sent[0]!.text))).toEqual({
      payment_intent: 'pi_1',
      amount: '600',
      'metadata[seams_refund]': 'ref-1',
    });
    const waiting = fakeStripe([{ body: { id: 're_2', status: 'requires_action' } }]);
    expect(await waiting.rail.refund('pi_1', 600, 'ref-2')).toEqual({
      kind: 'refunded',
      state: 'pending',
    });
    const failed = fakeStripe([{ body: { id: 're_3', status: 'failed' } }]);
    await expect(failed.rail.refund('pi_1', 600, 'ref-3')).rejects.toMatchObject({
      kind: 'refused',
    });
  });

  test('a refund is found in the refunds of its payment', async () => {
    const other = { id: 're_0', status: 'succeeded', metadata: {} };
    for (const [status, state] of [
      ['succeeded', 'succeeded'],
      ['failed', 'failed'],
      ['canceled', 'failed'],
      ['requires_action', 'pending'],
      ['pending', 'pending'],
    ]) {
      const own = { id: 're_1', status, metadata: { seams_refund: 'ref-1' } };
      const { rail, sent } = fakeStripe([{ body: { data: [other, own], has_more: false } }]);
      expect(await rail.readRefund('pi_1', 600, 'ref-1')).toBe(state);
      expect(sent[0]?.url).toBe('https://api.stripe.com/v1/refunds?payment_intent=pi_1&limit=100');
    }
    const noList = fakeStripe([{ body: {} }]);
    expect(await noList.rail.readRefund('pi_1', 600, 'ref-1')).toBe('unknown');
    for (const [more, state] of [
      [false, 'none'],
      [true, 'unknown'],
    ] as const) {
      const { rail } = fakeStripe([{ body: { data: [other], has_more: more } }]);
      expect(await rail.readRefund('pi_1', 600, 'ref-1')).toBe(state);
    }
  });

  test('refund events and a dispute event name what they act on', async () => {
    const { rail } = fakeStripe([]);
    const refund = (status: string) => ({
      id: 're_1',
      status,
      metadata: { seams_refund: 'ref-1' },
    });
    // The event only names the refund: events can come in another order.
    for (const status of ['succeeded', 'failed', 'pending']) {
      const event = await signed(rail, 'refund.updated', refund(status));
      expect(event).toEqual({ kind: 'refund', refundId: 'ref-1' });
    }
    expect(
      await signed(rail, 'charge.dispute.created', { id: 'dp_1', payment_intent: 'pi_1' }),
    ).toEqual({
      kind: 'dispute',
      attemptId: null,
      ref: 'pi_1',
      disputeRef: 'dp_1',
    });
  });
});

test.describe('the Stripe rail: Apple Pay and Google Pay', () => {
  test('a device wallet has the PaymentIntent of a card and the button of its wallet', async () => {
    const { rail, sent } = fakeStripe([
      { body: intent({ metadata: { seams_attempt: 'att-1', seams_method: 'apple_pay' } }) },
    ]);
    const started = await rail.start({ ...ATTEMPT, method: 'apple_pay', details: {} });
    expect(started.start).toEqual({
      kind: 'wallet_button',
      wallet: 'apple_pay',
      publishableKey: 'pk_test_123',
      clientSecret: 'pi_1_secret_abc',
    });
    const body = Object.fromEntries(new URLSearchParams(sent[0]!.text));
    expect(body['allowed_payment_method_types[0]']).toBe('card');
    expect(body['metadata[seams_method]']).toBe('apple_pay');
    expect(body.confirm).toBeUndefined();
  });

  test('a refused wallet payment can be tried again, as a declined card can', async () => {
    const refused = intent({
      metadata: { seams_attempt: 'att-1', seams_method: 'google_pay' },
      last_payment_error: { code: 'card_declined', message: 'Declined' },
    });
    expect((await fakeStripe([{ body: refused }]).rail.read('pi_1')).state).toBe('created');
  });

  test('a wallet domain is registered at the merchant account', async () => {
    const { rail, sent } = fakeStripe([{ body: { id: 'pmd_1' } }]);
    await rail.registerWalletDomain?.('checkout.example.com');
    expect(sent[0]?.url).toBe('https://api.stripe.com/v1/payment_method_domains');
    expect(sent[0]?.text).toBe('domain_name=checkout.example.com');
  });
});

test.describe('the Stripe rail: returning customers', () => {
  const customer = {
    issuer: 'https://auth.example.test',
    subject: 'alice',
    refs: ['cus_1'],
    save: true,
    savedCard: null,
  };
  const body = (sent: { text: string }) => Object.fromEntries(new URLSearchParams(sent.text));

  test('each saved card gets a new Stripe customer, and a payment with no consent has none', async () => {
    const { rail, sent } = fakeStripe([{ body: { id: 'cus_2' } }, { body: intent() }]);
    const started = await rail.start({ ...ATTEMPT, customer });
    expect(started.customerRef).toBe('cus_2');
    expect(sent[0]?.url).toBe('https://api.stripe.com/v1/customers');
    expect(body(sent[0]!)).toEqual({ 'metadata[seams_subject]': 'alice' });
    expect(body(sent[1]!)).toMatchObject({ customer: 'cus_2', setup_future_usage: 'on_session' });

    const plain = fakeStripe([{ body: intent() }]);
    await plain.rail.start({ ...ATTEMPT, customer: { ...customer, save: false } });
    expect(plain.sent).toHaveLength(1);
    expect(body(plain.sent[0]!).customer).toBeUndefined();
  });

  test('a saved card is charged only when it belongs to the customer', async () => {
    const owned = fakeStripe([
      { body: { id: 'pm_1', customer: 'cus_1' } },
      { body: intent({ status: 'requires_confirmation' }) },
      { body: intent({ status: 'requires_action', next_action: { type: 'use_stripe_sdk' } }) },
    ]);
    const attempt = { ...ATTEMPT, customer: { ...customer, savedCard: 'pm_1' } };
    const started = await owned.rail.start(attempt);
    // The start only makes the payment. The Worker stores it before the charge.
    expect(started).toMatchObject({ ref: 'pi_1', start: null, payment: { state: 'created' } });
    expect(owned.sent[0]?.url).toBe('https://api.stripe.com/v1/payment_methods/pm_1');
    expect(body(owned.sent[1]!)).toMatchObject({ customer: 'cus_1', payment_method: 'pm_1' });
    expect(body(owned.sent[1]!).confirm).toBeUndefined();

    expect(await owned.rail.charge?.('pi_1', attempt)).toEqual({
      payment: { state: 'requires_action', paid: null, failure: null },
      start: {
        kind: 'card_action',
        publishableKey: 'pk_test_123',
        clientSecret: 'pi_1_secret_abc',
        actionNeeded: true,
      },
    });
    expect(owned.sent[2]?.url).toBe('https://api.stripe.com/v1/payment_intents/pi_1/confirm');
    expect(owned.sent[2]?.headers.get('idempotency-key')).toBe('att-1-confirm');
    expect(body(owned.sent[2]!)).toEqual({ return_url: 'https://checkout.example.test/return' });

    const other = fakeStripe([{ body: { id: 'pm_2', customer: 'cus_bob' } }]);
    const refused = await other.rail
      .start({ ...ATTEMPT, customer: { ...customer, savedCard: 'pm_2' } })
      .catch((error: unknown) => error);
    expect(refused).toMatchObject({ kind: 'refused', code: 'saved_card_not_found' });
    expect(other.sent).toHaveLength(1);
  });

  test("the saved cards are the customer's card payment methods", async () => {
    const { rail, sent } = fakeStripe([
      {
        body: {
          data: [
            { id: 'pm_1', card: { brand: 'jcb', last4: '0000', exp_month: 3, exp_year: 2031 } },
          ],
        },
      },
    ]);
    expect(await rail.savedCards?.('cus_1')).toEqual([
      { id: 'pm_1', brand: 'JCB', last4: '0000', expMonth: 3, expYear: 2031 },
    ]);
    expect(sent[0]?.url).toBe(
      'https://api.stripe.com/v1/customers/cus_1/payment_methods?type=card&limit=10',
    );
  });
});

test('an underpaid bank transfer is reported as money that paid nothing yet', async () => {
  const { rail } = fakeStripe([]);
  const object = intent({
    amount: 4600,
    customer: 'cus_1',
    next_action: { display_bank_transfer_instructions: { amount_remaining: 600 } },
  });
  const text = JSON.stringify({
    id: 'evt_5',
    created: 1795824000,
    type: 'payment_intent.partially_funded',
    data: { object },
  });
  const signature = await signTimestamped(KEYS.webhookSecret, text, NOW_MS);
  expect(await rail.events.verify({ body: text, header: () => signature, nowMs: NOW_MS })).toEqual({
    kind: 'unmatched_funds',
    attemptId: 'att-1',
    place: 'payment',
    ref: 'pi_1',
    balanceRef: 'cus_1',
    amount: 4000,
    currency: 'JPY',
    report: { id: 'evt_5', atMs: 1795824000000 },
  });
});
