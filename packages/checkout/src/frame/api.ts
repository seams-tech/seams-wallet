import { isObject, isString } from '@shared/utils/validation';
import {
  CHECKOUT_ROUTES,
  type CheckoutErrorCode,
  type CheckoutSession,
  type CustomerOrderPage,
  type StartAttemptInput,
  type StartedAttempt,
} from '../shared/api';

/** A request that the checkout Worker refused. */
export class FrameApiError extends Error {
  readonly code: CheckoutErrorCode | 'bad_answer';

  constructor(code: CheckoutErrorCode | 'bad_answer') {
    super(code);
    this.name = 'FrameApiError';
    this.code = code;
  }
}

type FrameCredentials = {
  readonly clientToken: string;
  readonly publishableKey: string;
  /** The origin of the page that embeds the frame, as the browser reports it. */
  readonly parentOrigin: string;
  readonly environmentId: string | null;
};

/**
 * A poll reads what the Worker knows. `refresh` also reads the payment at the provider, which
 * knows a refusal, the end of the payment or its money before the webhook comes. `full` reads the
 * customer's saved cards too.
 */
export type SessionRead = 'poll' | 'refresh' | 'full';

const READS: Readonly<Record<SessionRead, string>> = {
  poll: '?cards=0',
  refresh: '?cards=0&refresh=1',
  full: '',
};
/** After this time the customer gets an answer of the frame. A start calls the provider. */
const READ_WAIT_MS = 30_000;
const START_WAIT_MS = 45_000;

export type FrameApi = {
  /** The order and its payment. */
  session(read: SessionRead): Promise<CheckoutSession>;
  start(input: StartAttemptInput): Promise<StartedAttempt>;
  /** The challenge of a one-tap payment, for a signed-in customer. */
  oneTap(): Promise<{ readonly challenge: string }>;
  /** A page of the signed-in customer's orders, older than `before` when it is given. */
  customerOrders(before: string | null): Promise<CustomerOrderPage>;
  /** The customer signed in: each later call names the customer. */
  setLoginToken(token: string | null): void;
};

/** The frame's client of the checkout Worker, which has the same origin as the frame. */
export function createFrameApi(
  credentials: FrameCredentials & { readonly loginToken: string | null },
): FrameApi {
  let loginToken = credentials.loginToken;
  async function call<T>(
    method: 'GET' | 'POST',
    path: string,
    waitMs: number,
    body?: unknown,
  ): Promise<T> {
    const response = await fetch(path, {
      method,
      headers: {
        authorization: `Bearer ${credentials.clientToken}`,
        'seams-publishable-key': credentials.publishableKey,
        'seams-parent-origin': credentials.parentOrigin,
        ...(loginToken ? { 'seams-login-token': loginToken } : {}),
        ...(credentials.environmentId ? { 'seams-environment-id': credentials.environmentId } : {}),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(waitMs),
    }).catch(() => {
      // Not the error of the browser: its `code` is not a code of the checkout.
      throw new Error('The checkout gave no answer');
    });
    const answer: unknown = await response.json().catch(() => null);
    if (response.ok && isObject(answer)) return answer as T;
    const code = isObject(answer) && isObject(answer.error) ? answer.error.code : null;
    throw new FrameApiError(isString(code) ? (code as CheckoutErrorCode) : 'bad_answer');
  }
  return {
    session: (read) => call('GET', `${CHECKOUT_ROUTES.session}${READS[read]}`, READ_WAIT_MS),
    start: (input) => call('POST', CHECKOUT_ROUTES.attempts, START_WAIT_MS, input),
    oneTap: () => call('POST', CHECKOUT_ROUTES.oneTap, READ_WAIT_MS, {}),
    customerOrders: (before) =>
      call(
        'GET',
        `${CHECKOUT_ROUTES.customerOrders}${before ? `?before=${encodeURIComponent(before)}` : ''}`,
        READ_WAIT_MS,
      ),
    setLoginToken(token) {
      loginToken = token;
    },
  };
}
