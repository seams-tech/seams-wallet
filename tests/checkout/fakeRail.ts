import type {
  CheckoutMethod,
  CustomerField,
  RailStart,
} from '../../packages/checkout/src/shared/methods';
import type { AttemptState } from '../../packages/checkout/src/shared/orderState';
import { hmacSha256Hex } from '../../packages/checkout/src/shared/signature';
import {
  RailError,
  type RailAttempt,
  type RailStarted,
  type RailCancel,
  type RailFailure,
  type RailModule,
  type RailRefund,
  type RailRefundState,
  type RailPaymentState,
} from '../../packages/checkout/src/worker/rails/rail';

type FakePayment = {
  readonly ref: string;
  readonly attempt: RailAttempt;
  state: AttemptState;
  paidAmount: number | null;
  failure: RailFailure | null;
  customerRef: string | null;
};

const WEBHOOK_SECRET = 'fake-webhook-secret';

const DAY_MS = 24 * 60 * 60_000;
/** The state of a payment right after its start: a voucher waits, a wallet asks for approval. */
function startState(method: CheckoutMethod): AttemptState {
  if (method === 'card' || method === 'apple_pay' || method === 'google_pay') return 'created';
  return method === 'konbini' || method === 'bank_transfer' ? 'pending_offline' : 'requires_action';
}

/**
 * A provider in memory. A test moves a payment as a customer or a provider does, and then sends
 * the signed webhook. Each call of the rail is recorded.
 */
export class FakeProvider {
  readonly payments = new Map<string, FakePayment>();
  readonly calls: string[] = [];
  startAnswer: 'ok' | 'refused' | 'no_answer' | 'broken' = 'ok';
  cancelAnswer: RailCancel['kind'] | 'no_answer' = 'cancelled';
  /** `lost`: the provider charges the card, and its answer is lost on the way back. */
  chargeAnswer: 'ok' | 'no_answer' | 'lost' | 'refused' = 'ok';
  /** A saved card needs the issuer's check, such as 3-D Secure, before it pays. */
  chargeNeedsAction = false;
  /** `lost`: the provider makes the refund, and its answer is lost. `broken`: it makes none. */
  refundAnswer:
    | 'succeeded'
    | 'pending'
    | 'not_supported'
    | 'no_answer'
    | 'lost'
    | 'broken'
    | 'refused' = 'succeeded';
  /** The reads of this provider never answer. */
  hangs = false;
  /** The refunds that this provider made, by the ID of the checkout. */
  readonly refunds = new Map<string, { amount: number; state: RailRefundState }>();
  readonly walletDomains: string[] = [];
  private nextRef = 1;
  /** Work of a test that runs once while a call of the rail is in flight, before its answer. */
  readonly during: Partial<Record<'start' | 'cancel', () => Promise<unknown>>> = {};

  async interrupt(call: 'start' | 'cancel'): Promise<void> {
    const work = this.during[call];
    delete this.during[call];
    await work?.();
  }

  /** The payment of the newest attempt. */
  get last(): FakePayment {
    const payment = [...this.payments.values()].at(-1);
    if (!payment) throw new Error('The fake provider has no payment');
    return payment;
  }

  start(attempt: RailAttempt): FakePayment {
    this.calls.push(`start:${attempt.method}`);
    if (this.startAnswer === 'no_answer')
      throw new RailError('unavailable', 'no_answer', 'No answer');
    if (this.startAnswer === 'refused') throw new RailError('refused', 'bad_request', 'Refused');
    if (this.startAnswer === 'broken') throw new RailError('broken', 'api_error', 'A fault');
    // An idempotent provider gives the same payment to a repeat of the same attempt.
    const existing = [...this.payments.values()].find(
      (payment) => payment.attempt.id === attempt.id,
    );
    if (existing) return existing;
    const { customer } = attempt;
    const owner = customer?.savedCard ? this.cardOwners.get(customer.savedCard) : null;
    if (customer?.savedCard && !(owner && customer.refs.includes(owner))) {
      throw new RailError('refused', 'saved_card_not_found', 'The customer has no such card');
    }
    const payment: FakePayment = {
      ref: `fp_${this.nextRef++}`,
      attempt,
      state: startState(attempt.method),
      paidAmount: null,
      failure: null,
      customerRef: owner ?? (customer?.save ? `cus_${this.nextRef}` : null),
    };
    this.payments.set(payment.ref, payment);
    return payment;
  }

  /** Charges a saved card. Unless `chargeNeedsAction`, the card needs no 3-D Secure. */
  charge(ref: string): FakePayment {
    this.calls.push(`charge:${ref}`);
    const payment = this.payments.get(ref)!;
    if (this.chargeAnswer === 'no_answer')
      throw new RailError('unavailable', 'no_answer', 'No answer');
    if (this.chargeAnswer === 'refused' || payment.state === 'cancelled')
      throw new RailError('refused', 'card_declined', 'Your card was declined.');
    if (this.chargeNeedsAction) {
      payment.state = 'requires_action';
      return payment;
    }
    payment.state = 'succeeded';
    payment.paidAmount = payment.attempt.amount;
    if (this.chargeAnswer === 'lost') throw new RailError('unavailable', 'no_answer', 'No answer');
    return payment;
  }

  /** The cards of each customer, and the customer of each card. */
  readonly cardOwners = new Map<string, string | null>();

  savedCards(customerRef: string) {
    return [...this.cardOwners.entries()]
      .filter(([, owner]) => owner === customerRef)
      .map(([id]) => ({ id, brand: 'Visa', last4: id.slice(-4), expMonth: 12, expYear: 2030 }));
  }

  read(ref: string): RailPaymentState {
    const payment = this.payments.get(ref);
    if (!payment) throw new RailError('refused', 'not_found', 'No such payment');
    return {
      state: payment.state,
      paid:
        payment.paidAmount === null
          ? null
          : { amount: payment.paidAmount, currency: payment.attempt.currency },
      failure: payment.failure,
    };
  }

  cancel(ref: string): RailCancel {
    this.calls.push(`cancel:${ref}`);
    if (this.cancelAnswer === 'no_answer')
      throw new RailError('unavailable', 'no_answer', 'No answer');
    const payment = this.payments.get(ref);
    if (payment?.state === 'succeeded') return { kind: 'too_late' };
    if (this.cancelAnswer === 'cancelled' && payment) payment.state = 'cancelled';
    return { kind: this.cancelAnswer };
  }

  refund(ref: string, amount: number, refundId: string): RailRefund {
    this.calls.push(`refund:${ref}:${amount}:${refundId}`);
    const noAnswer = new RailError('unavailable', 'no_answer', 'No answer');
    switch (this.refundAnswer) {
      case 'no_answer':
        throw noAnswer;
      case 'broken':
        throw new RailError('broken', 'api_error', 'A fault');
      case 'refused':
        throw new RailError('refused', 'not_refundable', 'Refused');
      case 'not_supported':
        return { kind: 'not_supported' };
    }
    const state = this.refundAnswer === 'pending' ? 'pending' : 'succeeded';
    // A repeat with the same ID is the same refund.
    if (!this.refunds.has(refundId)) this.refunds.set(refundId, { amount, state });
    if (this.refundAnswer === 'lost') throw noAnswer;
    return { kind: 'refunded', state };
  }

  /** The bank ends a refund, or gives its money back. */
  endRefund(refundId: string, state: 'succeeded' | 'failed'): void {
    this.refunds.get(refundId)!.state = state;
  }

  /** A signed webhook with any event of the fake provider. */
  async sign(event: Record<string, unknown>): Promise<{ body: string; signature: string }> {
    const body = JSON.stringify(event);
    return { body, signature: await hmacSha256Hex(WEBHOOK_SECRET, body) };
  }

  /** The customer pays. `amount` is the order amount unless the test gives another one. */
  pay(ref: string, amount?: number): void {
    const payment = this.payments.get(ref)!;
    payment.state = 'succeeded';
    payment.paidAmount = amount ?? payment.attempt.amount;
    // A card that the customer chose to save stays with the customer.
    if (payment.attempt.customer?.save) this.cardOwners.set(`pm_${ref}_4242`, payment.customerRef);
  }

  decline(ref: string): void {
    this.payments.get(ref)!.failure = { code: 'card_declined', message: 'Your card was declined.' };
  }

  set(ref: string, state: AttemptState): void {
    this.payments.get(ref)!.state = state;
  }

  private reports = 0;

  /**
   * The signed webhook for money that waits at the provider: in the customer's balance, or in its
   * payment, where it waits for the rest. `amount` is all that waits there. Each call is a new
   * report. A test sends one again when it keeps the answer.
   */
  async fundsWebhook(
    ref: string,
    amount: number,
    place: 'payment' | 'balance' = 'balance',
  ): Promise<{ body: string; signature: string }> {
    const attempt = this.payments.get(ref)!.attempt;
    const report = ++this.reports;
    const funds = {
      attempt: attempt.id,
      place,
      // As Stripe: a part has the name of its payment.
      ref: place === 'payment' ? ref : `balance_of_${ref}`,
      balanceRef: `balance_of_${ref}`,
      amount,
      currency: attempt.currency,
      report: { id: `evt_${report}`, atMs: report },
    };
    const body = JSON.stringify({ funds });
    return { body, signature: await hmacSha256Hex(WEBHOOK_SECRET, body) };
  }

  /** The signed webhook for a payment, as the provider sends it. */
  async webhook(
    ref: string,
    secret = WEBHOOK_SECRET,
  ): Promise<{ body: string; signature: string }> {
    const body = JSON.stringify({ ref, attempt: this.payments.get(ref)?.attempt.id ?? null });
    return { body, signature: await hmacSha256Hex(secret, body) };
  }
}

/** A rail of the fake provider. Its account has one public value and one webhook secret. */
export function fakeRail(
  provider: FakeProvider,
  id = 'fake',
  methods: readonly CheckoutMethod[] = ['card'],
  fields: readonly CustomerField[] = [],
  cardFields: 'stripe' | 'komoju' = 'stripe',
  /** The methods whose payments only the provider refunds, as KOMOJU's konbini. */
  refundsAtProviderOnly: readonly CheckoutMethod[] = [],
): RailModule {
  return {
    id,
    methods: new Set(methods),
    refundsAtProviderOnly: new Set(refundsAtProviderOnly),
    // As the real rails: each method but the card takes yen only.
    accepts: (method, currency) =>
      methods.includes(method) && (method === 'card' || currency === 'JPY'),
    fields: (method) => (method === 'konbini' ? ['konbini_store', ...fields] : fields),
    parseAccount: () => ({
      public: { publishableKey: `${id}_pk` },
      secrets: { webhookSecret: WEBHOOK_SECRET },
    }),
    connect: (account) => ({
      events: {
        kind: 'webhook',
        async verify(webhook) {
          const expected = await hmacSha256Hex(account.secrets.webhookSecret ?? '', webhook.body);
          if (webhook.header('fake-signature') !== expected) return null;
          const event = JSON.parse(webhook.body);
          if (event.refund) return { kind: 'refund', ...event.refund };
          if (event.dispute) return { kind: 'dispute', attemptId: null, ...event.dispute };
          if (event.funds) {
            const { attempt, ...funds } = event.funds;
            return { kind: 'unmatched_funds', attemptId: attempt, ...funds };
          }
          return { kind: 'payment', attemptId: event.attempt, ref: event.ref };
        },
      },
      async start(attempt): Promise<RailStarted> {
        const payment = provider.start(attempt);
        await provider.interrupt('start');
        const publishableKey = account.public.publishableKey ?? '';
        const deadlineMs = attempt.createdAtMs + attempt.offlineDays * DAY_MS;
        const redirect: RailStart = {
          kind: 'redirect',
          url: `https://provider.example.test/${attempt.method}/${payment.ref}`,
        };
        const wallet = (name: 'apple_pay' | 'google_pay'): RailStart => ({
          kind: 'wallet_button',
          wallet: name,
          publishableKey,
          clientSecret: `${payment.ref}_secret`,
        });
        const starts: Partial<Record<CheckoutMethod, RailStart>> = {
          apple_pay: wallet('apple_pay'),
          google_pay: wallet('google_pay'),
          card:
            cardFields === 'stripe'
              ? {
                  kind: 'card_form',
                  fields: 'stripe',
                  publishableKey,
                  clientSecret: `${payment.ref}_secret`,
                }
              : { kind: 'card_form', fields: 'komoju', publishableKey, sessionId: payment.ref },
          konbini: {
            kind: 'voucher',
            deadlineMs,
            instructionsUrl: `https://provider.example.test/voucher/${payment.ref}`,
            codes: [
              {
                stores: ['lawson', 'family_mart'],
                paymentCode: '123456',
                confirmationCode: '98765432101',
              },
            ],
          },
          bank_transfer: {
            kind: 'bank_details',
            deadlineMs,
            instructionsUrl: null,
            bankName: 'Seams Bank',
            branchName: 'Tokyo',
            accountType: 'futsu',
            accountNumber: '1234567',
            accountHolder: 'SEAMS SHOP',
          },
        };
        const offline = attempt.method === 'konbini' || attempt.method === 'bank_transfer';
        return {
          ref: payment.ref,
          payment: provider.read(payment.ref),
          start: attempt.customer?.savedCard ? null : (starts[attempt.method] ?? redirect),
          ...(offline ? { deadlineMs } : {}),
          ...(payment.customerRef ? { customerRef: payment.customerRef } : {}),
        };
      },
      async charge(ref) {
        provider.charge(ref);
        return {
          payment: provider.read(ref),
          start: {
            kind: 'card_action',
            publishableKey: account.public.publishableKey ?? '',
            clientSecret: `${ref}_secret`,
            actionNeeded: provider.chargeNeedsAction,
          },
        };
      },
      read: async (ref) =>
        provider.hangs ? await new Promise<never>(() => {}) : provider.read(ref),
      async cancel(ref) {
        const answer = provider.cancel(ref);
        await provider.interrupt('cancel');
        return answer;
      },
      refund: async (ref, amount, refundId) => provider.refund(ref, amount, refundId),
      readRefund: async (_ref, _amount, refundId) =>
        provider.refunds.get(refundId)?.state ?? 'none',
      savedCards: async (customerRef) => provider.savedCards(customerRef),
      async registerWalletDomain(domain) {
        provider.walletDomains.push(domain);
      },
    }),
  };
}
