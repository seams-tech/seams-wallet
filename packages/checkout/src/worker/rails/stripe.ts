import { hasExactKeys } from '@shared/utils/exactKeys';
import { asRecord, isArray, isString, requireNonEmptyString } from '@shared/utils/validation';
import type { CheckoutMethod, CustomerField, KonbiniStore } from '../../shared/methods';
import { verifyTimestamped } from '../../shared/signature';
import type { AttemptState } from '../../shared/orderState';
import { NOT_FOUND, createRailHttp, optionalText, type RailBody, type RailHttp } from './http';
import {
  RailError,
  acceptsOrder,
  type PaymentRail,
  type RailAccount,
  type RailAttempt,
  type RailEvent,
  type RailFailure,
  type RailModule,
  type RailPaymentState,
  type RailStarted,
  type RailWebhook,
} from './rail';

const STRIPE_API = 'https://api.stripe.com';
/** The API version that this rail was written against. Stripe keeps old versions working. */
const STRIPE_API_VERSION = '2026-11-18.endive';
/** Stripe's own tolerance for the age of a webhook. */
const WEBHOOK_TOLERANCE_SECONDS = 300;
/** The metadata key that marks a PaymentIntent of the checkout, with the attempt ID. */
const ATTEMPT_METADATA = 'seams_attempt';

/** A device wallet pays with a card, so it has the PaymentIntent of a card. */
const CARD_METHODS: readonly unknown[] = ['card', 'apple_pay', 'google_pay'];
const METHODS: ReadonlySet<CheckoutMethod> = new Set([
  'card',
  'apple_pay',
  'google_pay',
  'konbini',
  'bank_transfer',
  'paypay',
]);
/** The metadata key that marks a refund of the checkout, with the refund ID. */
const REFUND_METADATA = 'seams_refund';
/** The metadata key with the method of the attempt. */
const METHOD_METADATA = 'seams_method';
/** Stripe's limits for each method that takes yen only. */
const YEN_LIMITS = {
  konbini: [120, 300_000],
  bank_transfer: [1, Number.MAX_SAFE_INTEGER],
  paypay: [50, 1_000_000],
} as const;
const DAY_MS = 24 * 60 * 60_000;
const EXPIRED_CODE = 'payment_intent_payment_attempt_expired';
/** The names of card brands for a person. */
const CARD_BRANDS: Readonly<Record<string, string>> = {
  visa: 'Visa',
  mastercard: 'Mastercard',
  amex: 'American Express',
  jcb: 'JCB',
  diners: 'Diners Club',
  discover: 'Discover',
};
const STORES: Readonly<Record<string, KonbiniStore>> = {
  familymart: 'family_mart',
  lawson: 'lawson',
  ministop: 'ministop',
  seicomart: 'seicomart',
};
const FIELDS: Readonly<Partial<Record<CheckoutMethod, readonly CustomerField[]>>> = {
  card: ['email'],
  konbini: ['full_name', 'email'],
  bank_transfer: ['full_name', 'email'],
  paypay: [],
};

function failureOf(error: Record<string, unknown>, message: string | null): RailFailure {
  return {
    code: optionalText(error.decline_code ?? error.code) ?? 'stripe_error',
    message: message ?? 'Stripe refused the request',
  };
}

/** Only the text of a card error is for the customer. Another text can name a key. */
function readFailure(body: Record<string, unknown>): RailFailure {
  const error = asRecord(body.error) ?? {};
  return failureOf(error, error.type === 'card_error' ? optionalText(error.message) : null);
}

function intentState(intent: Record<string, unknown>): AttemptState {
  const card = CARD_METHODS.includes(asRecord(intent.metadata)?.[METHOD_METADATA]);
  const nextAction = asRecord(intent.next_action)?.type;
  switch (intent.status) {
    case 'requires_payment_method':
    case 'requires_confirmation': {
      // A declined card can be tried again in the same PaymentIntent. A voucher that expired,
      // or a wallet payment that the customer refused, cannot.
      const error = asRecord(intent.last_payment_error);
      if (card || !error) return 'created';
      return error.code === EXPIRED_CODE ? 'expired' : 'failed';
    }
    case 'requires_action':
      return nextAction === 'konbini_display_details' ||
        nextAction === 'display_bank_transfer_instructions'
        ? 'pending_offline'
        : 'requires_action';
    case 'processing':
      return 'requires_action';
    case 'succeeded':
      return 'succeeded';
    case 'canceled':
      return 'cancelled';
    default:
      throw new RailError(
        'unavailable',
        'unknown_status',
        `Unknown PaymentIntent status ${intent.status}`,
      );
  }
}

function paymentState(intent: Record<string, unknown>): RailPaymentState {
  const state = intentState(intent);
  const paid =
    state === 'succeeded'
      ? { amount: Number(intent.amount_received), currency: String(intent.currency).toUpperCase() }
      : null;
  const error = asRecord(intent.last_payment_error);
  if (!error) return { state, paid, failure: null };
  const id = optionalText(error.charge) ?? optionalText(asRecord(error.payment_method)?.id);
  const failure = failureOf(error, optionalText(error.message));
  return { state, paid, failure: id ? { ...failure, id } : failure };
}

/** A refund of a konbini payment or a bank transfer waits for the customer's bank details. */
function refundState(refund: Record<string, unknown>): 'pending' | 'succeeded' | 'failed' {
  if (refund.status === 'succeeded') return 'succeeded';
  return refund.status === 'failed' || refund.status === 'canceled' ? 'failed' : 'pending';
}

function intentPath(ref: string): string {
  return `/v1/payment_intents/${encodeURIComponent(ref)}`;
}

/** Stripe's bank details have no end. The checkout cancels the payment after the voucher days. */
function bankDeadline(attempt: RailAttempt): number {
  return attempt.createdAtMs + attempt.offlineDays * DAY_MS;
}

/** The next step of a PaymentIntent that the server confirmed, as the browser gets it. */
function nextStep(
  intent: Record<string, unknown>,
  bankDeadlineMs: number,
): Pick<RailStarted, 'start' | 'deadlineMs'> {
  const next = asRecord(intent.next_action) ?? {};
  const konbini = asRecord(next.konbini_display_details);
  if (konbini) {
    const deadlineMs = Number(konbini.expires_at) * 1000;
    const codes = Object.entries(asRecord(konbini.stores) ?? {}).flatMap(([name, value]) => {
      const store = STORES[name];
      const code = asRecord(value);
      if (!store || !code) return [];
      return {
        stores: [store],
        paymentCode: optionalText(code.payment_code),
        confirmationCode: optionalText(code.confirmation_number),
      };
    });
    const instructionsUrl = optionalText(konbini.hosted_voucher_url);
    return { start: { kind: 'voucher', deadlineMs, instructionsUrl, codes }, deadlineMs };
  }
  const bank = asRecord(next.display_bank_transfer_instructions);
  const address = isArray(bank?.financial_addresses) ? asRecord(bank.financial_addresses[0]) : null;
  const zengin = asRecord(address?.zengin);
  if (bank && zengin) {
    return {
      start: {
        kind: 'bank_details',
        deadlineMs: bankDeadlineMs,
        instructionsUrl: optionalText(bank.hosted_instructions_url),
        bankName: optionalText(zengin.bank_name) ?? '',
        branchName: optionalText(zengin.branch_name) ?? '',
        accountType: optionalText(zengin.account_type) ?? '',
        accountNumber: optionalText(zengin.account_number) ?? '',
        accountHolder: optionalText(zengin.account_holder_name) ?? '',
      },
      deadlineMs: bankDeadlineMs,
    };
  }
  const redirect = asRecord(next.redirect_to_url);
  if (redirect)
    return {
      start: { kind: 'redirect', url: requireNonEmptyString(redirect.url, 'redirect URL') },
    };
  throw new RailError('unavailable', 'no_next_action', 'Stripe gave no next step for the payment');
}

function connectStripe(account: RailAccount, fetcher: typeof fetch): PaymentRail {
  const http: RailHttp = createRailHttp({
    fetch: fetcher,
    baseUrl: STRIPE_API,
    authorization: `Bearer ${account.secrets.restrictedKey}`,
    idempotencyHeader: 'idempotency-key',
    encoding: 'form',
    headers: { 'stripe-version': STRIPE_API_VERSION },
    readError: readFailure,
  });

  async function read(ref: string): Promise<RailPaymentState> {
    return paymentState(await http.get(intentPath(ref)));
  }

  /** The parameters that confirm a PaymentIntent of one method on the server. */
  async function confirmBody(attempt: RailAttempt): Promise<RailBody> {
    const { details } = attempt;
    const billing = { name: details.full_name ?? '', email: details.email ?? '' };
    switch (attempt.method) {
      case 'card':
      case 'apple_pay':
      case 'google_pay':
        return details.email ? { receipt_email: details.email } : {};
      case 'konbini':
        return {
          confirm: true,
          payment_method_data: { type: 'konbini', billing_details: billing },
          payment_method_options: { konbini: { expires_after_days: attempt.offlineDays } },
        };
      case 'paypay':
        return {
          confirm: true,
          payment_method_data: { type: 'paypay' },
          return_url: attempt.returnUrl,
        };
      case 'bank_transfer': {
        // Stripe gives each customer one bank account for transfers. A customer for each
        // attempt makes the account name the attempt, so its money is never mixed up.
        const customer = await http.post(
          '/v1/customers',
          { ...billing, metadata: { [ATTEMPT_METADATA]: attempt.id } },
          `${attempt.id}-customer`,
        );
        return {
          confirm: true,
          customer: requireNonEmptyString(customer.id, 'customer id'),
          payment_method_data: { type: 'customer_balance' },
          payment_method_options: {
            customer_balance: {
              funding_type: 'bank_transfer',
              bank_transfer: { type: 'jp_bank_transfer' },
            },
          },
        };
      }
      default:
        throw new RailError(
          'refused',
          'method_not_supported',
          `Stripe does not take ${attempt.method}`,
        );
    }
  }

  /**
   * The Stripe customer of a signed-in customer, and what the card PaymentIntent needs of it:
   * the customer, the consent to save the card, or the saved card that `charge` then confirms.
   */
  async function customerBody(
    attempt: RailAttempt,
  ): Promise<{ ref: string; body: RailBody } | null> {
    const { customer } = attempt;
    if (customer?.savedCard) {
      // A card ID from the browser charges only a card of this customer.
      const { customer: ref } = await http.get(
        `/v1/payment_methods/${encodeURIComponent(customer.savedCard)}`,
      );
      if (!isString(ref) || !customer.refs.includes(ref)) {
        throw new RailError('refused', 'saved_card_not_found', 'The customer has no such card');
      }
      return {
        ref,
        body: {
          customer: ref,
          payment_method: customer.savedCard,
        },
      };
    }
    // Without consent the payment has no Stripe customer. A saved card gets a new one: with the
    // client secret of a payment, a browser can charge each card of that payment's customer.
    if (!customer?.save) return null;
    const made = await http.post(
      '/v1/customers',
      { metadata: { seams_subject: customer.subject } },
      `${attempt.id}-customer`,
    );
    const ref = requireNonEmptyString(made.id, 'customer id');
    return { ref, body: { customer: ref, setup_future_usage: 'on_session' } };
  }

  async function verify(webhook: RailWebhook): Promise<RailEvent | null> {
    const valid = await verifyTimestamped({
      secret: account.secrets.webhookSecret ?? '',
      body: webhook.body,
      header: webhook.header('stripe-signature'),
      nowMs: webhook.nowMs,
      toleranceSeconds: WEBHOOK_TOLERANCE_SECONDS,
    });
    if (!valid) return null;
    const event = asRecord(JSON.parse(webhook.body)) ?? {};
    const object = asRecord(asRecord(event.data)?.object) ?? {};
    const report = { id: String(event.id), atMs: Number(event.created) * 1000 || 0 };
    if (event.type === 'cash_balance.funds_available' && isString(object.customer)) {
      // Money is in the customer's cash balance, and Stripe applied it to no payment.
      const customer = await http.get(`/v1/customers/${encodeURIComponent(object.customer)}`);
      const attemptId = asRecord(customer.metadata)?.[ATTEMPT_METADATA];
      const [currency, amount] = Object.entries(asRecord(object.available) ?? {})[0] ?? [];
      if (!isString(attemptId) || !currency || !(Number(amount) > 0)) return { kind: 'ignored' };
      return {
        kind: 'unmatched_funds',
        attemptId,
        place: 'balance',
        ref: object.customer,
        balanceRef: object.customer,
        amount: Number(amount),
        currency: currency.toUpperCase(),
        report,
      };
    }
    if (event.type === 'payment_intent.partially_funded') {
      // The customer sent less than the amount. Stripe keeps the payment open for the rest.
      const next = asRecord(asRecord(object.next_action)?.display_bank_transfer_instructions);
      const amount = Number(object.amount) - Number(next?.amount_remaining);
      const underpaid = asRecord(object.metadata)?.[ATTEMPT_METADATA];
      if (!isString(underpaid) || !(amount > 0)) return { kind: 'ignored' };
      return {
        kind: 'unmatched_funds',
        attemptId: underpaid,
        place: 'payment',
        ref: String(object.id),
        balanceRef: optionalText(object.customer) ?? String(object.id),
        amount,
        currency: String(object.currency).toUpperCase(),
        report,
      };
    }
    const refundId = asRecord(object.metadata)?.[REFUND_METADATA];
    if (String(event.type).startsWith('refund.') && isString(refundId))
      return { kind: 'refund', refundId };
    if (event.type === 'charge.dispute.created' && isString(object.payment_intent)) {
      const disputeRef = requireNonEmptyString(object.id, 'dispute id');
      return { kind: 'dispute', attemptId: null, ref: object.payment_intent, disputeRef };
    }
    const attemptId = asRecord(object.metadata)?.[ATTEMPT_METADATA];
    // The merchant's Stripe account also has payments that the checkout did not make.
    if (!String(event.type).startsWith('payment_intent.') || !isString(attemptId)) {
      return { kind: 'ignored' };
    }
    return {
      kind: 'payment',
      attemptId,
      ref: requireNonEmptyString(object.id, 'PaymentIntent id'),
    };
  }

  return {
    events: { kind: 'webhook', verify },
    read,
    async start(attempt: RailAttempt): Promise<RailStarted> {
      const { method } = attempt;
      const wallet = method === 'apple_pay' || method === 'google_pay';
      const type = method === 'bank_transfer' ? 'customer_balance' : wallet ? 'card' : method;
      const body: RailBody = {
        amount: attempt.amount,
        currency: attempt.currency.toLowerCase(),
        allowed_payment_method_types: [type],
        metadata: {
          [ATTEMPT_METADATA]: attempt.id,
          [METHOD_METADATA]: attempt.method,
          seams_order: attempt.orderReference,
        },
        ...(await confirmBody(attempt)),
      };
      const customer = method === 'card' ? await customerBody(attempt) : null;
      const intent = await http.post(
        '/v1/payment_intents',
        { ...body, ...customer?.body },
        attempt.id,
      );
      const ref = requireNonEmptyString(intent.id, 'PaymentIntent id');
      const payment = paymentState(intent);
      if (method !== 'card' && !wallet) {
        return { ref, payment, ...nextStep(intent, bankDeadline(attempt)) };
      }
      if (customer && attempt.customer?.savedCard) {
        return { ref, payment, customerRef: customer.ref, start: null };
      }
      const publishableKey = account.public.publishableKey ?? '';
      const clientSecret = requireNonEmptyString(
        intent.client_secret,
        'PaymentIntent client secret',
      );
      return {
        ref,
        payment,
        ...(customer ? { customerRef: customer.ref } : {}),
        start: wallet
          ? { kind: 'wallet_button', wallet: method, publishableKey, clientSecret }
          : { kind: 'card_form', fields: 'stripe', publishableKey, clientSecret },
      };
    },
    async charge(ref, attempt) {
      const intent = await http.post(
        `${intentPath(ref)}/confirm`,
        { return_url: attempt.returnUrl },
        `${attempt.id}-confirm`,
      );
      return {
        payment: paymentState(intent),
        start: {
          kind: 'card_action',
          publishableKey: account.public.publishableKey ?? '',
          clientSecret: requireNonEmptyString(intent.client_secret, 'PaymentIntent client secret'),
          actionNeeded: intent.status === 'requires_action',
        },
      };
    },
    async savedCards(customerRef) {
      const list = await http.get(
        `/v1/customers/${encodeURIComponent(customerRef)}/payment_methods?type=card&limit=10`,
      );
      return (isArray(list.data) ? list.data : []).flatMap((item) => {
        const card = asRecord(asRecord(item)?.card);
        const id = asRecord(item)?.id;
        if (!card || !isString(id)) return [];
        return {
          id,
          brand: CARD_BRANDS[String(card.brand)] ?? String(card.brand),
          last4: String(card.last4),
          expMonth: Number(card.exp_month),
          expYear: Number(card.exp_year),
        };
      });
    },
    async registerWalletDomain(domain) {
      // Apple Pay and Google Pay work only on a domain that the merchant's account names.
      await http.post('/v1/payment_method_domains', { domain_name: domain });
    },
    async refund(ref, amount, refundId) {
      const refund = await http.post(
        '/v1/refunds',
        { payment_intent: ref, amount, metadata: { [REFUND_METADATA]: refundId } },
        refundId,
      );
      const state = refundState(refund);
      if (state === 'failed')
        throw new RailError('refused', 'refund_failed', 'Stripe did not make the refund');
      return { kind: 'refunded', state };
    },
    async readRefund(ref, _amount, refundId) {
      const list = await http.get(
        `/v1/refunds?payment_intent=${encodeURIComponent(ref)}&limit=100`,
      );
      if (!isArray(list.data)) return 'unknown';
      const refund = list.data
        .map(asRecord)
        .find((item) => asRecord(item?.metadata)?.[REFUND_METADATA] === refundId);
      if (refund) return refundState(refund);
      return list.has_more === true ? 'unknown' : 'none';
    },
    async cancel(ref) {
      try {
        await http.post(`${intentPath(ref)}/cancel`, {});
        return { kind: 'cancelled' };
      } catch (error) {
        // This account has no such payment, for example after a change of the account.
        if (error instanceof RailError && error.code === NOT_FOUND) return { kind: 'cancelled' };
        // Stripe refuses a cancel of a PaymentIntent that is paid or already cancelled.
        if (error instanceof RailError && error.code === 'payment_intent_unexpected_state') {
          return { kind: (await read(ref)).state === 'cancelled' ? 'cancelled' : 'too_late' };
        }
        throw error;
      }
    },
  };
}

function isLiveKey(key: string): boolean {
  return key.includes('_live_');
}

export const stripeRail: RailModule = {
  id: 'stripe',
  methods: METHODS,
  accepts: (method, currency, amount) =>
    acceptsOrder(METHODS, YEN_LIMITS, method, currency, amount),
  fields: (method) => FIELDS[method] ?? [],
  // Stripe refunds each method, also konbini and bank transfer.
  refundsAtProviderOnly: new Set(),
  parseAccount(input) {
    if (!hasExactKeys(input, ['publishableKey', 'restrictedKey', 'webhookSecret'])) {
      throw new Error('A Stripe account has a publishableKey, a restrictedKey and a webhookSecret');
    }
    const publishableKey = requireNonEmptyString(input.publishableKey, 'publishableKey');
    const restrictedKey = requireNonEmptyString(input.restrictedKey, 'restrictedKey');
    const webhookSecret = requireNonEmptyString(input.webhookSecret, 'webhookSecret');
    if (!/^pk_(test|live)_/.test(publishableKey)) {
      throw new Error('The Stripe publishableKey starts with pk_test_ or pk_live_');
    }
    // A restricted key can only do what the merchant allowed. A secret key (sk_) can pay out
    // and read all data, so the checkout never stores one.
    if (!/^rk_(test|live)_/.test(restrictedKey)) {
      throw new Error('The checkout accepts only a Stripe restricted key (rk_test_ or rk_live_)');
    }
    if (isLiveKey(publishableKey) !== isLiveKey(restrictedKey)) {
      throw new Error('The Stripe keys are not of the same mode: one is live and one is test');
    }
    if (!webhookSecret.startsWith('whsec_')) {
      throw new Error('The Stripe webhookSecret starts with whsec_');
    }
    return { public: { publishableKey }, secrets: { restrictedKey, webhookSecret } };
  },
  connect: (account, context) => connectStripe(account, context.fetch),
};
