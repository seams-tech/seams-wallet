import type { CheckoutSession } from '../shared/api';
import { isNextStep } from '../shared/methods';
import { formatAmount } from '../shared/money';
import {
  parsePageCommand,
  type CheckoutStatus,
  type FrameMessage,
  type OpenMessage,
} from '../shared/protocol';
import { createFrameApi } from './api';
import { errorCodeOf, type FrameContext, type ListOptions } from './context';
import type { Details } from './detailFields';
import { showMethodForm } from './methodForm';
import { isInFlight, keptRefusal, refusalOf } from './progress';
import {
  showClosed,
  showConfirming,
  showLoading,
  showNextStep,
  showOffline,
  showPaid,
} from './screens';
import { createShell } from './shell';
import { themeOf } from './view';
import { createStartQueue } from './startQueue';
import { textsFor } from './texts';

/** One checkout in the frame: it reads the order, shows the methods and runs one payment. */
export function runCheckout(open: OpenMessage, port: MessagePort, parentOrigin: string): void {
  const texts = textsFor(open.locale);
  const send = (message: FrameMessage): void => port.postMessage(message);
  const api = createFrameApi({
    clientToken: open.clientToken,
    publishableKey: open.publishableKey,
    parentOrigin,
    loginToken: open.loginToken,
    environmentId: open.environmentId,
  });
  /** The answers of the page to `sign_in`, `token` and `prove`. */
  const answers: {
    login?: (token: string | null) => void;
    proof?: (statement: string | null) => void;
  } = {};
  port.onmessage = (event: MessageEvent) => {
    const command = parsePageCommand(event.data);
    if (command?.type === 'login') answers.login?.(command.token);
    if (command?.type === 'proof') answers.proof?.(command.statement);
  };
  const ask = <K extends keyof typeof answers>(key: K, message: FrameMessage) =>
    new Promise<string | null>((resolve) => {
      answers[key] = resolve;
      send(message);
    });
  const close = (): void => send({ type: 'close' });
  /** What the customer entered, for each list of this checkout. */
  const details: Details = {};
  let status: CheckoutStatus = 'open';
  /** True until the first screen: the customer comes back from a provider in this document. */
  let returned = location.pathname === '/return';

  const context: FrameContext = {
    open,
    texts,
    api,
    starts: createStartQueue(api),
    shell: createShell(open, texts, send, close, () => {
      if (status !== 'submitting') close();
    }),
    report(next) {
      status = next;
      send({ type: 'status', status });
    },
    close,
    ask: {
      signIn: () => ask('login', { type: 'sign_in' }),
      token: () => ask('login', { type: 'token' }),
      proof: (challenge) => ask('proof', { type: 'prove', challenge }),
    },
    boot: (list = {}) => {
      showLoading(context);
      return read(list, (session) => route(session, list));
    },
    chooseAgain: (list = {}) =>
      read(list, (session) => {
        if (session.order.state === 'open' && !session.attempt?.received)
          showMethodForm(context, session, list, details);
        else route(session, list);
      }),
    route: (session, list = {}) => route(session, list),
    confirm: (known) => showConfirming(context, known),
  };

  /**
   * Reads the order for a screen. Only an answer of the Worker says that it cannot be paid. A read
   * that comes after another screen is older than that screen.
   */
  async function read(list: ListOptions, show: (session: CheckoutSession) => void): Promise<void> {
    context.starts.drop();
    const screen = context.shell.current();
    try {
      const session = await api.session('full');
      if (!screen.isCurrent()) return;
      // The provider's fields of the next screen take this theme too.
      context.open = { ...context.open, theme: themeOf(session.theme, open) };
      context.shell.theme(context.open.theme);
      // The login is of no use for this order, for example because another customer has it.
      if (session.customer.kind === 'guest') api.setLoginToken(null);
      show(session);
    } catch (error) {
      if (!screen.isCurrent()) return;
      const code = errorCodeOf(error);
      if (code === 'unauthorized' || code === 'not_found') showClosed(context, 'unavailable');
      else showOffline(context, list);
    }
  }

  /** Shows the screen of the order's state. */
  function route(session: CheckoutSession, list: ListOptions): void {
    const { order, attempt } = session;
    const back = returned;
    returned = false;
    if (order.state === 'expired' || order.state === 'cancelled')
      return showClosed(context, order.state);
    if (order.state !== 'open') return showPaid(context);
    if (attempt?.received) return showConfirming(context, refusalOf(attempt), 'received');
    const start = attempt?.start;
    if (attempt && start && isNextStep(start) && !(back && start.kind === 'redirect')) {
      const amount = formatAmount(order.amount, order.currency, open.locale);
      return showNextStep(context, attempt, start, amount);
    }
    if (isInFlight(attempt)) return showConfirming(context, refusalOf(attempt));
    const known = keptRefusal();
    const refused = refusalOf(attempt);
    if (back && attempt && (refused === null || refused === known))
      return showConfirming(context, known, 'returned');
    const declined = back ? (attempt?.failure?.message ?? null) : null;
    showMethodForm(context, session, declined ? { error: declined, ...list } : list, details);
  }

  void context.boot();
}
