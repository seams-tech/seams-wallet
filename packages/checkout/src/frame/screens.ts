import type { CheckoutSession } from '../shared/api';
import type { CheckoutMethod, NextStep, OfflineStep } from '../shared/methods';
import type { FrameContext, ListOptions } from './context';
import { outcomeOf, poll, POLL_MS } from './progress';
import type { FrameTexts } from './texts';
import { el, type Child } from './view';

/** How often a screen that waits for the provider asks it, in reads of the screen. */
const REFRESH_EVERY = 4;
const SLOW_REFRESH_EVERY = 6;
/** How long the frame shows that it confirms a payment, before it says that this takes longer. */
const CONFIRM_POLLS = 40;
/** A provider that sent the customer back with no payment: the customer can try again. */
const RETURN_POLLS = 8;
/** After this time on the screen, the customer can choose another method. */
const OTHER_METHOD_AFTER_MS = 8000;
const WALLET_POLL_MS = 2500;
/** A store or a bank takes hours. The screen still changes by itself when the money comes. */
const OFFLINE_POLL_MS = 10_000;

function screenOf(
  context: FrameContext,
  mark: Child,
  heading: string,
  text: string | null,
  ...actions: Child[]
) {
  const title = el('h2', { textContent: heading, tabIndex: -1 });
  return context.shell.show(
    [
      el(
        'section',
        { className: 'co-screen' },
        mark,
        title,
        text ? el('p', { textContent: text }) : null,
        ...actions,
      ),
    ],
    { focus: title, announce: heading },
  );
}

const spinner = (): HTMLElement =>
  el('div', { className: 'co-spinner', attrs: { 'aria-hidden': 'true' } });

function doneButton(context: FrameContext): HTMLElement | null {
  return context.open.presentation === 'modal'
    ? el('button', {
        className: 'co-pay',
        type: 'button',
        textContent: context.texts.done,
        onclick: () => context.close(),
      })
    : null;
}

function otherMethodButton(context: FrameContext): HTMLButtonElement {
  return el('button', {
    className: 'co-link',
    type: 'button',
    textContent: context.texts.otherMethod,
    onclick: () => void context.chooseAgain(),
  });
}

function link(
  url: string | null,
  text: string,
  className: string,
  onclick?: () => void,
): HTMLElement | null {
  return url?.startsWith('https://')
    ? el('a', {
        className,
        href: url,
        target: '_blank',
        rel: 'noopener',
        textContent: text,
        onclick: onclick ?? null,
      })
    : null;
}

export function showLoading(context: FrameContext): void {
  screenOf(context, spinner(), context.texts.loading, null);
}

export function showPaid(context: FrameContext): void {
  const { texts } = context;
  context.report('paid');
  const mark = el('div', {
    className: 'co-mark',
    textContent: '✓',
    attrs: { 'aria-hidden': 'true' },
  });
  screenOf(context, mark, texts.paidTitle, texts.paidBody, doneButton(context));
}

export function showClosed(context: FrameContext, reason: keyof FrameTexts['closedTitle']): void {
  context.report('failed');
  screenOf(context, null, context.texts.closedTitle[reason], null, doneButton(context));
}

/** The order could not be read. It can still be open, or paid, so the result stays as it is. */
export function showOffline(context: FrameContext, list: ListOptions): void {
  const { texts } = context;
  const retry = el('button', {
    className: 'co-pay',
    type: 'button',
    textContent: texts.retry,
    onclick: () => void context.boot(list),
  });
  screenOf(context, null, texts.offlineTitle, texts.offlineBody, retry);
}

/** Follows the payment of the screen until it ends, or until the customer chooses again. */
function follow(
  context: FrameContext,
  screen: ReturnType<FrameContext['shell']['show']>,
  everyMs: number,
  onSession: (session: CheckoutSession, round: number) => boolean,
  refreshEvery?: number,
): void {
  const polling = poll(
    context.api,
    everyMs,
    (session, round) => screen.isCurrent() && onSession(session, round),
    refreshEvery,
  );
  screen.onLeave(() => polling.stop());
}

/**
 * Waits for the rail's event. The provider's answer in the browser is only a hint. `received`: the
 * provider has the money, so there is nothing that the customer can choose.
 */
export function showConfirming(
  context: FrameContext,
  known: string | null,
  start: 'submitted' | 'returned' | 'received' = 'submitted',
): void {
  const { texts } = context;
  context.report('confirming');
  const other = otherMethodButton(context);
  other.hidden = true;
  let received = start === 'received';
  const screen = screenOf(context, spinner(), texts.confirming, null, other);
  const timer = setTimeout(() => {
    other.hidden = received;
  }, OTHER_METHOD_AFTER_MS);
  screen.onLeave(() => clearTimeout(timer));
  const onSession = (session: CheckoutSession, round: number): boolean => {
    if (session.attempt?.received) {
      received = true;
      other.hidden = true;
    }
    // Only a read that asked the provider knows that it has the money, and that stays true.
    const outcome =
      received && session.order.state === 'open' ? 'waiting' : outcomeOf(session, known);
    if (outcome === 'ended') {
      context.route(session);
      return true;
    }
    if (outcome === 'refused') {
      void context.chooseAgain({
        error: session.attempt?.failure?.message ?? texts.errorDeclined,
        ...(session.attempt ? { select: session.attempt.method } : {}),
      });
      return true;
    }
    const noPayment = start === 'returned' && !received && session.attempt?.state === 'created';
    if (noPayment && round >= RETURN_POLLS) {
      void context.chooseAgain();
      return true;
    }
    if (round < CONFIRM_POLLS) return false;
    showPending(context, known, received);
    return true;
  };
  follow(context, screen, POLL_MS, onSession, REFRESH_EVERY);
}

/** The confirmation takes longer. The screen still changes when the rail reports the payment. */
export function showPending(context: FrameContext, known: string | null, received: boolean): void {
  const { texts } = context;
  context.report('pending');
  const screen = screenOf(
    context,
    spinner(),
    texts.pendingTitle,
    texts.pendingBody,
    doneButton(context),
    received ? null : otherMethodButton(context),
  );
  const onSession = (session: CheckoutSession): boolean => {
    if (session.attempt?.received) received = true;
    const outcome =
      received && session.order.state === 'open' ? 'waiting' : outcomeOf(session, known);
    if (outcome === 'waiting') return false;
    if (outcome === 'ended') context.route(session);
    else void context.chooseAgain({ error: texts.errorDeclined });
    return true;
  };
  follow(context, screen, OFFLINE_POLL_MS, onSession, SLOW_REFRESH_EVERY);
}

const fact = (label: string, value: string | null): HTMLElement | null =>
  value ? el('div', {}, el('dt', { textContent: label }), el('dd', { textContent: value })) : null;

/** What the customer needs to pay a voucher or a bank transfer: its title, deadline and facts. */
export function paymentFacts(
  context: FrameContext,
  method: CheckoutMethod,
  start: OfflineStep,
  amount: string,
): {
  readonly heading: string;
  readonly deadline: string | null;
  readonly facts: HTMLElement;
  readonly instructions: HTMLElement | null;
} {
  const { texts, open } = context;
  const facts =
    start.kind === 'voucher'
      ? start.codes.flatMap((code) => [
          fact(
            texts.fields.konbini_store,
            code.stores.map((store) => texts.stores[store]).join(', '),
          ),
          fact(texts.paymentCode, code.paymentCode),
          fact(texts.confirmationCode, code.confirmationCode),
        ])
      : (Object.keys(texts.bank) as (keyof FrameTexts['bank'])[]).map((key) =>
          fact(
            texts.bank[key],
            key === 'accountType'
              ? (texts.accountTypes[start.accountType] ?? start.accountType)
              : start[key],
          ),
        );
  const voucherTitle = method === 'pay_easy' ? texts.payEasyTitle : texts.voucherTitle;
  return {
    heading: start.kind === 'bank_details' ? texts.bankTitle : voucherTitle,
    deadline:
      start.deadlineMs === null
        ? null
        : texts.payBy(
            new Intl.DateTimeFormat(open.locale, { dateStyle: 'long', timeStyle: 'short' }).format(
              start.deadlineMs,
            ),
          ),
    facts: el('dl', { className: 'co-facts' }, fact(texts.total, amount), ...facts),
    instructions: link(start.instructionsUrl, texts.instructions, 'co-link'),
  };
}

/** The next step of a payment without card fields: a voucher, bank details or a wallet app. */
export function showNextStep(
  context: FrameContext,
  attempt: { readonly id: string; readonly method: CheckoutMethod },
  start: NextStep,
  amount: string,
): void {
  const { texts } = context;
  const { method } = attempt;
  const other = otherMethodButton(context);
  // The payment can be approved or paid while the customer is away.
  context.report(start.kind === 'redirect' ? 'confirming' : 'pending');
  const changed = (session: CheckoutSession): boolean => {
    if (session.order.state !== 'open') context.route(session);
    else if (session.attempt?.id !== attempt.id)
      void context.chooseAgain(session.attempt ? {} : { error: texts.errorDeclined });
    else return false;
    return true;
  };
  if (start.kind === 'redirect') {
    const name = texts.methods[method];
    const openLink = link(start.url, texts.redirectOpen(name), 'co-pay', () =>
      showApproving(context, attempt, start, amount),
    );
    const panel = el('div', { className: 'co-panel' }, openLink, other);
    const screen = screenOf(context, null, texts.redirectTitle(name), texts.redirectBody, panel);
    follow(context, screen, WALLET_POLL_MS, changed);
    return;
  }
  const { heading, deadline, facts, instructions } = paymentFacts(context, method, start, amount);
  const screen = screenOf(
    context,
    null,
    heading,
    deadline,
    facts,
    instructions,
    doneButton(context),
    other,
  );
  follow(context, screen, OFFLINE_POLL_MS, changed);
}

/** The customer is at the wallet app, in another tab. */
function showApproving(
  context: FrameContext,
  attempt: { readonly id: string; readonly method: CheckoutMethod },
  start: NextStep & { readonly kind: 'redirect' },
  amount: string,
): void {
  const { texts } = context;
  const again = el('button', {
    className: 'co-link',
    type: 'button',
    textContent: texts.redirectOpen(texts.methods[attempt.method]),
    onclick: () => showNextStep(context, attempt, start, amount),
  });
  const screen = screenOf(
    context,
    spinner(),
    texts.confirming,
    null,
    again,
    otherMethodButton(context),
  );
  follow(context, screen, POLL_MS, (session) => {
    if (session.order.state !== 'open') context.route(session);
    else if (session.attempt?.id !== attempt.id)
      void context.chooseAgain({ error: texts.errorDeclined, select: attempt.method });
    else return false;
    return true;
  });
}
