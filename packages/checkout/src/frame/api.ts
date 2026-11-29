import { isObject, isString } from '@shared/utils/validation';
import {
  CHECKOUT_ROUTES,
  type CheckoutErrorCode,
  type CheckoutSession,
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

export type FrameApi = {
  /** The order and its payment. `poll`: without the saved cards, which the provider has. */
  session(poll?: 'poll'): Promise<CheckoutSession>;
  start(input: StartAttemptInput): Promise<StartedAttempt>;
  /** The challenge of a one-tap payment, for a signed-in customer. */
  oneTap(): Promise<{ readonly challenge: string }>;
  /** The customer signed in: each later call names the customer. */
  setLoginToken(token: string | null): void;
};

/** The frame's client of the checkout Worker, which has the same origin as the frame. */
export function createFrameApi(
  credentials: FrameCredentials & { readonly loginToken: string | null },
): FrameApi {
  let loginToken = credentials.loginToken;
  async function call<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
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
    });
    const answer: unknown = await response.json().catch(() => null);
    if (response.ok && isObject(answer)) return answer as T;
    const code = isObject(answer) && isObject(answer.error) ? answer.error.code : null;
    throw new FrameApiError(isString(code) ? (code as CheckoutErrorCode) : 'bad_answer');
  }
  return {
    session: (poll) => call('GET', `${CHECKOUT_ROUTES.session}${poll ? '?cards=0' : ''}`),
    start: (input) => call('POST', CHECKOUT_ROUTES.attempts, input),
    oneTap: () => call('POST', CHECKOUT_ROUTES.oneTap, {}),
    setLoginToken(token) {
      loginToken = token;
    },
  };
}
