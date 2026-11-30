import type {
  CheckoutMethod,
  CustomerDetails,
  CustomerField,
  OfflineStep,
  RailStart,
  SavedCard,
} from './methods';
import type { Currency, MinorUnits } from './money';
import type { AttemptState, OrderState } from './orderState';
import type { CheckoutTheme } from './protocol';

/** The routes of the checkout Worker. The merchant backend, the frame and the tests share them. */
export const CHECKOUT_ROUTES = {
  orders: '/checkout/orders',
  session: '/checkout/session',
  oneTap: '/checkout/one-tap',
  customerOrders: '/checkout/customer-orders',
  attempts: '/checkout/attempts',
  webhooks: '/checkout/webhooks',
  projects: '/checkout/projects',
} as const;

export type OrderLine = {
  readonly name: string;
  readonly unitAmount: MinorUnits;
  readonly quantity: number;
};

export type CreateOrderInput = {
  /** The merchant's own name for the order. One project has one order for each reference. */
  readonly reference: string;
  readonly currency: Currency;
  readonly lines: readonly OrderLine[];
  readonly shipping?: { readonly amount: MinorUnits };
  /** A guest's address, or the address of the signed-in account. */
  readonly customerEmail?: string;
  /**
   * The signed-in customer of the order: the subject of the login token. Then another signed-in
   * customer cannot pay it. Without it, the customer who pays becomes the customer of the order.
   */
  readonly customer?: string;
  /** How long the customer can start a payment. The default is 60 minutes. */
  readonly expiresInMinutes?: number;
};

/** `id`: the provider's name for the refusal. A second refusal of a card has another one. */
export type AttemptFailure = {
  readonly code: string;
  readonly message: string;
  readonly id?: string;
};

export type AttemptView = {
  readonly id: string;
  readonly method: CheckoutMethod;
  readonly rail: string;
  readonly state: AttemptState;
  /** The last refusal of the rail, such as a declined card. The attempt can still be open. */
  readonly failure: AttemptFailure | null;
  readonly createdAtMs: number;
};

export type RefundInput = {
  /**
   * The merchant's own name for the refund. A repeat with the same reference is the same refund,
   * so the merchant can send a request with no answer again.
   */
  readonly reference: string;
  /** The default is all that is left. */
  readonly amount?: MinorUnits;
};

export type RefundView = {
  readonly id: string;
  readonly reference: string;
  readonly amount: MinorUnits;
  /** `pending`: the provider has the refund, and the money is not back yet. */
  readonly state: 'pending' | 'succeeded' | 'failed';
  readonly createdAtMs: number;
};

/** An order as the merchant's backend reads it. */
export type CheckoutOrder = {
  readonly id: string;
  readonly reference: string;
  readonly state: OrderState;
  readonly currency: Currency;
  readonly amount: MinorUnits;
  readonly lines: readonly OrderLine[];
  readonly shippingAmount: MinorUnits;
  readonly customerEmail: string | null;
  /** The sum of the refunds that are complete. */
  readonly refundedAmount: MinorUnits;
  readonly refunds: readonly RefundView[];
  /**
   * Money arrived that the order did not wait for, or a bank gave back the money of a refund. The
   * merchant has to look at the order.
   */
  readonly needsReview: boolean;
  readonly disputed: boolean;
  readonly expiresAtMs: number;
  readonly createdAtMs: number;
  readonly attempts: readonly AttemptView[];
};

/** One order of the signed-in customer, as the frame lists them. */
export type CustomerOrder = Pick<
  CheckoutOrder,
  'id' | 'reference' | 'state' | 'currency' | 'amount' | 'refundedAmount' | 'createdAtMs'
> & {
  /** A voucher or bank details that wait for the customer's payment at a store or a bank. */
  readonly waiting: { readonly method: CheckoutMethod; readonly step: OfflineStep } | null;
};

/** A page of the customer's orders. `next` names the last order of the page, when more follow. */
export type CustomerOrderPage = {
  readonly orders: readonly CustomerOrder[];
  readonly next: string | null;
};

/** A new order. The ID and the client token go to the browser. */
export type CreatedOrder = CheckoutOrder & { readonly clientToken: string };

export type MethodOption = {
  readonly method: CheckoutMethod;
  /** The customer details that the method needs before it starts. */
  readonly fields: readonly CustomerField[];
};

export type StartedAttempt = AttemptView & { readonly start: RailStart | null };

/** What the checkout frame reads with a client token: one order and how it can be paid. */
export type CheckoutSession = {
  readonly order: Pick<
    CheckoutOrder,
    'id' | 'state' | 'currency' | 'amount' | 'lines' | 'shippingAmount' | 'customerEmail'
  >;
  readonly methods: readonly MethodOption[];
  /**
   * The active attempt, when the order has one. It has a next step only for the customer who can
   * continue it. `savesCard`: the customer chose to keep the card of this payment. `received`: the
   * provider has the money, and its webhook follows. Only a read of the provider can say that.
   */
  readonly attempt:
    | (StartedAttempt & { readonly savesCard: boolean; readonly received: boolean })
    | null;
  /** False: this read asked the provider of the payment, and it gave no answer. */
  readonly providerAnswered: boolean;
  /** The project's theme. The theme of the page wins for each value that it gives. */
  readonly theme: CheckoutTheme;
  /**
   * `guest`: the project has a login, and the customer is not signed in. `signed_in`: the login
   * token is valid. `none`: the project has no login.
   */
  readonly customer:
    | { readonly kind: 'none' | 'guest' }
    | {
        readonly kind: 'signed_in';
        readonly email: string | null;
        readonly savedCards: readonly SavedCard[];
        /** A saved card can pay in one tap, with a proof of the customer's login method. */
        readonly oneTap: boolean;
      };
};

export type StartAttemptInput = {
  readonly method: CheckoutMethod;
  readonly details?: CustomerDetails;
  readonly locale?: CheckoutLocale;
  /** A signed-in customer keeps the card at the provider for the next order. */
  readonly saveMethod?: boolean;
  /** One tap: a saved card, with the proof for the challenge of `POST /checkout/one-tap`. */
  readonly oneTap?: { readonly savedCard: string; readonly proof: string };
};

export type CheckoutLocale = 'en' | 'ja';

export const CHECKOUT_ERROR_CODES = [
  'invalid_request',
  'unauthorized',
  'not_found',
  'reference_reused',
  'order_not_open',
  'refund_not_possible',
  'review_outdated',
  'config_outdated',
  'method_not_available',
  'details_required',
  'rail_refused',
  'rail_unavailable',
  'invalid_signature',
] as const;

export type CheckoutErrorCode = (typeof CHECKOUT_ERROR_CODES)[number];

export type CheckoutErrorBody = {
  readonly error: { readonly code: CheckoutErrorCode; readonly message: string };
};
