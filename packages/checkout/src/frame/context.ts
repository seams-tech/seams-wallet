import type { CheckoutSession, CheckoutErrorCode } from '../shared/api';
import type { CheckoutMethod } from '../shared/methods';
import type { CheckoutStatus, FrameMessage, OpenMessage, PageCommand } from '../shared/protocol';
import type { FrameApi } from './api';
import type { Shell } from './shell';
import type { StartQueue } from './startQueue';
import type { FrameTexts } from './texts';

/** What the next method list shows. */
export type ListOptions = {
  readonly error?: string;
  /** Selects this method, for example after a refusal of it. */
  readonly select?: CheckoutMethod;
  /** Selects nothing: another payment of the order has to end first, and the customer waits. */
  readonly hold?: boolean;
};

/** What each screen of the checkout gets. */
export type FrameContext = {
  /** The page's message. Its theme becomes the project's theme under the page's at the first read. */
  open: OpenMessage;
  readonly texts: FrameTexts;
  readonly api: FrameApi;
  readonly starts: StartQueue;
  readonly shell: Shell;
  /** Tells the page where the checkout stands. */
  report(status: CheckoutStatus): void;
  close(): void;
  /** Questions to the page. Each answer is null when the customer or the page gave none. */
  readonly ask: {
    /** The customer signs in, in the dialog of the page. */
    signIn(): Promise<string | null>;
    /** A fresh login token. The page shows nothing. */
    token(): Promise<string | null>;
    proof(challenge: string): Promise<string | null>;
  };
  /** Reads the order and shows the screen of its state. */
  boot(list?: ListOptions): Promise<void>;
  /** Shows the method list, with the payment that is active. */
  chooseAgain(list?: ListOptions): Promise<void>;
  route(session: CheckoutSession, list?: ListOptions): void;
  /** Waits for the rail's event. `known`: the refusal that the customer already saw. */
  confirm(known: string | null): void;
};

/**
 * The questions of the frame to the page, and their answers: `login` answers `sign_in` and
 * `token`, and `proof` answers `prove`. `answer` takes a command of the page, and is false when
 * the command is not an answer.
 */
export function pageQuestions(send: (message: FrameMessage) => void): {
  readonly ask: FrameContext['ask'];
  answer(command: PageCommand): boolean;
} {
  const answers: {
    login?: (token: string | null) => void;
    proof?: (statement: string | null) => void;
  } = {};
  const ask = <K extends keyof typeof answers>(key: K, message: FrameMessage) =>
    new Promise<string | null>((resolve) => {
      answers[key] = resolve;
      send(message);
    });
  return {
    ask: {
      signIn: () => ask('login', { type: 'sign_in' }),
      token: () => ask('login', { type: 'token' }),
      proof: (challenge) => ask('proof', { type: 'prove', challenge }),
    },
    answer(command) {
      if (command.type === 'login') answers.login?.(command.token);
      else if (command.type === 'proof') answers.proof?.(command.statement);
      else return false;
      return true;
    },
  };
}

/** Runs a call of a signed-in customer again with a fresh token, when the token was too old. */
export async function withFreshToken<T>(
  { api, ask }: Pick<FrameContext, 'api' | 'ask'>,
  call: () => Promise<T>,
): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (errorCodeOf(error) !== 'unauthorized') throw error;
    const token = await ask.token();
    if (!token) throw error;
    api.setLoginToken(token);
    return await call();
  }
}

/** The code of an error that the Worker answered, or null for another error. */
export function errorCodeOf(error: unknown): CheckoutErrorCode | 'bad_answer' | null {
  return error instanceof Error && 'code' in error
    ? (error.code as CheckoutErrorCode | 'bad_answer')
    : null;
}
