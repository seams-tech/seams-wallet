import type { CheckoutLocale } from '../../shared/api';
import type {
  CheckoutMethod,
  CustomerDetails,
  CustomerField,
  RailStart,
  SavedCard,
} from '../../shared/methods';
import type { Currency, MinorUnits } from '../../shared/money';
import type { AttemptState } from '../../shared/orderState';

/** One payment attempt, as a rail gets it. The amount and the currency come from the order. */
export type RailAttempt = {
  /** Also the idempotency key of the rail call and the Seams reference at the provider. */
  readonly id: string;
  readonly orderReference: string;
  readonly method: CheckoutMethod;
  readonly amount: MinorUnits;
  readonly currency: Currency;
  readonly details: CustomerDetails;
  readonly locale: CheckoutLocale;
  /** The page of the checkout origin that the provider sends the customer back to. */
  readonly returnUrl: string;
  /** A signed-in customer: the provider's customer, and the saved card of a one-tap payment. */
  readonly customer: RailCustomer | null;
  /** How many days a voucher or bank details stay payable. */
  readonly offlineDays: number;
  readonly createdAtMs: number;
};

export type RailCustomer = {
  /** The issuer and the subject of the customer's login token. */
  readonly issuer: string;
  readonly subject: string;
  /** The provider's customers that hold this customer's saved cards. */
  readonly refs: readonly string[];
  /** Keep the card for the next order. */
  readonly save: boolean;
  /** Charge this saved card. The rail checks that it belongs to one of `refs`. */
  readonly savedCard: string | null;
};

/** The provider's name for the payment of one attempt. */
export type RailPaymentRef = string;

/** `id`: the provider's name for this refusal, so that a second one is not taken for the first. */
export type RailFailure = {
  readonly code: string;
  readonly message: string;
  readonly id?: string;
};

/** The state of a provider payment, in the states of an attempt. */
export type RailPaymentState = {
  readonly state: AttemptState;
  /** The money that arrived, for `succeeded`. */
  readonly paid: { readonly amount: MinorUnits; readonly currency: string } | null;
  /** The last refusal, such as a declined card. The payment can still be open. */
  readonly failure: RailFailure | null;
};

export type RailStarted = {
  readonly ref: RailPaymentRef;
  readonly payment: RailPaymentState;
  /** The next step of the customer. Null for a saved card: `charge` gives it. */
  readonly start: RailStart | null;
  /** When the provider stops taking the money of a voucher or bank details. */
  readonly deadlineMs?: number;
  /** The provider's customer that the rail made for the attempt's customer. */
  readonly customerRef?: string;
};

export type RailCancel =
  | { readonly kind: 'cancelled' }
  /** The rail cannot cancel this payment. Money can still arrive. */
  | { readonly kind: 'not_supported' }
  /** The payment is past the point where a cancel works, for example because it is paid. */
  | { readonly kind: 'too_late' };

/**
 * The state of a refund at the provider. `none`: the provider has no such refund. `unknown`: it
 * has one that can be this one, and the rail cannot tell.
 */
export type RailRefundState = 'pending' | 'succeeded' | 'failed' | 'none' | 'unknown';

export type RailRefund =
  /** The rail took the refund. `pending`: the money is not back yet, and an event follows. */
  | { readonly kind: 'refunded'; readonly state: 'succeeded' | 'pending' }
  /** The rail cannot refund this payment. The merchant refunds it at the provider. */
  | { readonly kind: 'not_supported' };

/** What a verified webhook says. The Worker then reads the payment before it changes a state. */
export type RailEvent =
  | {
      readonly kind: 'payment';
      readonly attemptId: string | null;
      readonly ref: RailPaymentRef | null;
      /** Other names of the same payment, when the provider has more than one. */
      readonly aliases?: readonly RailPaymentRef[];
    }
  /**
   * Money that waits at the provider and paid no payment. `payment`: a part of a transfer, which
   * waits in its payment for the rest. `balance`: money in the customer's balance, such as a
   * transfer after a cancel. `amount` is all that waits there, so a new report replaces the old.
   */
  | {
      readonly kind: 'unmatched_funds';
      readonly attemptId: string;
      readonly place: 'payment' | 'balance';
      /** The provider's name for the place. */
      readonly ref: string;
      /** The provider's name for the balance that gets the money when the payment ends. */
      readonly balanceRef: string;
      readonly amount: MinorUnits;
      readonly currency: string;
      /** The provider's name for this report, and its time. A repeat of it is not new money. */
      readonly report: { readonly id: string; readonly atMs: number };
    }
  /** A refund changed. The Worker reads its state. */
  | { readonly kind: 'refund'; readonly refundId: string }
  /** The customer disputes a payment. `attemptId` or `ref` names the payment. */
  | {
      readonly kind: 'dispute';
      readonly attemptId: string | null;
      readonly ref: RailPaymentRef | null;
      readonly disputeRef: string;
    }
  | { readonly kind: 'ignored' };

export type RailWebhook = {
  readonly body: string;
  readonly header: (name: string) => string | null;
  readonly nowMs: number;
};

export type RailEvents = {
  readonly kind: 'webhook';
  /** The event of a webhook with a valid signature, or null when the signature is not valid. */
  verify(webhook: RailWebhook): Promise<RailEvent | null>;
};

/** One way to move money, connected to one merchant's account. */
export type PaymentRail = {
  readonly events: RailEvents;
  start(attempt: RailAttempt): Promise<RailStarted>;
  /**
   * Charges the saved card of a started payment. The Worker stores the payment before this call,
   * so a payment with no answer can be read and cancelled as each other one.
   */
  charge?(
    ref: RailPaymentRef,
    attempt: RailAttempt,
  ): Promise<{ readonly payment: RailPaymentState; readonly start: RailStart }>;
  read(ref: RailPaymentRef): Promise<RailPaymentState>;
  cancel(ref: RailPaymentRef): Promise<RailCancel>;
  /** Sends `amount` of a paid payment back. `refundId` makes a repeat of the call safe. */
  refund(ref: RailPaymentRef, amount: MinorUnits, refundId: string): Promise<RailRefund>;
  /** Reads what the provider made of a refund of this payment. */
  readRefund(ref: RailPaymentRef, amount: MinorUnits, refundId: string): Promise<RailRefundState>;
  /** The cards that a customer saved at this provider. A rail with none omits it. */
  savedCards?(customerRef: string): Promise<readonly Omit<SavedCard, 'rail'>[]>;
  /** Registers a domain for the device wallets, when the provider needs that. */
  registerWalletDomain?(domain: string): Promise<void>;
};

export type RailAccount = {
  /** What the browser can see, such as a publishable key. */
  readonly public: Readonly<Record<string, string>>;
  readonly secrets: Readonly<Record<string, string>>;
};

export type RailContext = {
  readonly fetch: typeof fetch;
  readonly now: () => number;
};

/**
 * A rail that the Worker can load. The Worker's configuration is a list of these, so a
 * deployment loads only the rails that it names.
 */
export type RailModule = {
  readonly id: string;
  readonly methods: ReadonlySet<CheckoutMethod>;
  /** True when the rail takes this method for an order of this currency and amount. */
  accepts(method: CheckoutMethod, currency: Currency, amount: MinorUnits): boolean;
  /** The customer details that the provider needs for a method. */
  fields(method: CheckoutMethod): readonly CustomerField[];
  /**
   * The methods whose payments only the provider can refund, by hand in its dashboard. The
   * operator then records the refund in the checkout.
   */
  readonly refundsAtProviderOnly: ReadonlySet<CheckoutMethod>;
  /** Checks the keys that a merchant gives, and refuses a key with more access than needed. */
  parseAccount(input: unknown): RailAccount;
  connect(account: RailAccount, context: RailContext): PaymentRail;
};

type YenLimits = Readonly<Partial<Record<CheckoutMethod, readonly [min: number, max: number]>>>;

/**
 * True when `method` is one of `methods` and the order is inside the provider's limits. A
 * method with limits takes yen only.
 */
export function acceptsOrder(
  methods: ReadonlySet<CheckoutMethod>,
  yenLimits: YenLimits,
  method: CheckoutMethod,
  currency: Currency,
  amount: MinorUnits,
): boolean {
  const limits = yenLimits[method];
  if (!limits) return methods.has(method);
  return currency === 'JPY' && amount >= limits[0] && amount <= limits[1];
}

type RailErrorKind = 'refused' | 'unavailable' | 'broken';

/**
 * A rail call that failed. `refused`: the provider answered and said no. `unavailable`: no
 * answer, or an answer that a retry can change. `broken`: the provider answered with a fault of
 * its own, and it can keep that answer for the idempotency key of the call.
 */
export class RailError extends Error {
  readonly kind: RailErrorKind;
  readonly code: string;

  constructor(kind: RailErrorKind, code: string, message: string) {
    super(message);
    this.name = 'RailError';
    this.kind = kind;
    this.code = code;
  }
}

/** How long a customer's read waits for the provider. The frame waits longer than this. */
const READ_WAIT_MS = 5000;

/** The value of a rail call, when it comes in a short time. A customer waits for it. */
export async function soon<T>(work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    const error = new RailError('unavailable', 'no_answer', 'The provider is slow');
    timer = setTimeout(() => reject(error), READ_WAIT_MS);
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
}
