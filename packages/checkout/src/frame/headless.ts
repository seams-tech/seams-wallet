import type { CheckoutSession } from '../shared/api';
import {
  isNextStep,
  type CheckoutMethod,
  type CustomerDetails,
  type RailStart,
} from '../shared/methods';
import {
  parsePageCommand,
  type CheckoutStatus,
  type FrameMessage,
  type OpenMessage,
  type PageCommand,
} from '../shared/protocol';
import { createFrameApi } from './api';
import { errorCodeOf, pageQuestions, withFreshToken } from './context';
import {
  isInFlight,
  keepRefusal,
  keptRefusal,
  outcomeOf,
  poll,
  POLL_MS,
  refusalOf,
} from './progress';
import { handleCardAction, mountCardFields, mountWalletButton, type CardSubmit } from './providers';
import { createStartQueue } from './startQueue';
import { applyTheme, el, offeredMethods, showRoot, themeOf } from './view';

/** A wallet app or a store can take long. Then the frame asks less often. */
const SLOW_POLL_MS = 10_000;
const FAST_POLLS = 240;
/** A provider that sent the customer back with no payment: the page can try again. */
const RETURN_POLLS = 8;
/** After this time, the frame reads an order again that it could not read. */
const RETRY_MS = 3000;
/** How often the frame asks the provider while it waits for a payment, in reads. */
const REFRESH_EVERY = 4;
/** The methods whose provider part opens when the page selects them. */
const EAGER_METHODS: readonly CheckoutMethod[] = ['card', 'apple_pay', 'google_pay'];

/**
 * Headless mode. The page draws the list of methods, the vouchers and the status. The frame
 * holds only the provider's card fields or wallet button, and it makes each call to the
 * checkout Worker. So the provider's script still never runs on the page.
 */
export function runHeadless(open: OpenMessage, port: MessagePort, parentOrigin: string): void {
  const api = createFrameApi({
    clientToken: open.clientToken,
    publishableKey: open.publishableKey,
    parentOrigin,
    loginToken: open.loginToken,
    environmentId: open.environmentId,
  });
  const starts = createStartQueue(api);
  const send = (message: FrameMessage): void => port.postMessage(message);
  const report = (status: CheckoutStatus): void => send({ type: 'status', status });
  const fail = (code: string, message: string | null = null): void =>
    send({ type: 'error', code, message });
  const questions = pageQuestions(send);
  const provider = el('div', { className: 'co-provider' });
  const root = el(
    'main',
    { className: 'co', attrs: { 'data-presentation': 'headless' } },
    provider,
  );
  showRoot(root, open, send);
  /** The page's theme, and from the first read the project's theme under it. */
  let theme = open.theme;

  let selected: { readonly method: CheckoutMethod; readonly details: CustomerDetails } | null =
    null;
  let part: { destroy(): void; readonly submit: (() => Promise<CardSubmit>) | null } | null = null;
  /** The part of the selected method loads. `pay` waits for it. */
  let loading: Promise<void> = Promise.resolve();
  /** A payment is at the provider, so a second `pay` does nothing. */
  let busy = false;
  /** A voucher, bank details or a wallet app wait for the customer. Only `pay` replaces them. */
  let waits = false;
  let ended = false;
  let turn = 0;
  /** The payment that the part belongs to, and its last refusal. */
  let attemptId: string | null = null;
  let known: string | null = null;
  /** The provider refused, and the frame could not read which refusal that was. */
  let unsure = false;
  let polling: { stop(): void } | null = null;
  /** The saved cards that pay in one tap, as the `methods` message named them. */
  let oneTapCards: readonly string[] = [];
  /** A payment is at the provider, and the frame waits for the rail's event. */
  let confirming = false;

  function clear(): void {
    turn += 1;
    part?.destroy();
    part = null;
    polling?.stop();
    confirming = false;
    provider.replaceChildren();
  }

  /** The order ended, or it can still be paid. Returns true when it ended. */
  function reportEnd({ order }: CheckoutSession): boolean {
    if (order.state === 'open') return false;
    if (!ended)
      report(order.state === 'expired' || order.state === 'cancelled' ? 'failed' : 'paid');
    ended = true;
    clear();
    return true;
  }

  /** Waits for the rail's event. The provider's answer in the browser is only a hint. */
  function waitForRail(status: CheckoutStatus, returned = false): void {
    report(status);
    polling?.stop();
    confirming = status === 'confirming';
    const own = turn;
    let received = false;
    const onSession = (session: CheckoutSession, round: number): boolean => {
      if (own !== turn || reportEnd(session)) return true;
      if (session.attempt?.received) received = true;
      // Only a read that asked the provider knows that it has the money, and that stays true.
      const outcome = received ? 'waiting' : outcomeOf(session, known);
      const noPayment =
        returned && !received && session.attempt?.state === 'created' && round >= RETURN_POLLS;
      if (outcome === 'refused' || noPayment) {
        known = refusalOf(session.attempt);
        waits = false;
        confirming = false;
        report('open');
        if (outcome === 'refused') fail('declined', session.attempt?.failure?.message ?? null);
        showSelectedAgain();
        return true;
      }
      if (round < FAST_POLLS) return false;
      report('pending');
      return true;
    };
    // A store payment takes hours, and the provider does not have to be asked for it.
    polling = poll(api, POLL_MS, onSession, status === 'pending' ? undefined : REFRESH_EVERY);
  }

  /**
   * Reads the refusal that the provider has now. Its webhook can come much later, and then it must
   * not be taken for the answer to the customer's next card.
   */
  async function readRefusal(): Promise<CheckoutSession | null> {
    const session = await api.session('refresh').catch(() => null);
    unsure = session?.providerAnswered !== true;
    if (session) known = refusalOf(session.attempt);
    return session;
  }

  async function settle(work: () => Promise<CardSubmit>): Promise<void> {
    const own = turn;
    busy = true;
    report('submitting');
    if (unsure) await readRefusal();
    if (unsure || own !== turn) {
      busy = false;
      if (own !== turn) return;
      // The answer to this card could not be told from the refusal before it.
      report('open');
      return fail('unavailable');
    }
    keepRefusal(known);
    const result = await work().catch((): CardSubmit => ({ kind: 'refused', message: null }));
    const refused = result.kind === 'refused' ? await readRefusal() : null;
    busy = false;
    if (own !== turn || (refused && reportEnd(refused))) return;
    // The browser can lose the answer of a charge that was made.
    if (result.kind === 'submitted' || refused?.attempt?.received) return waitForRail('confirming');
    report('open');
    if (result.kind !== 'refused') return;
    fail('declined', result.message);
    // The payment ended, so its fields can pay no more.
    if (refused && refused.attempt?.id !== attemptId && selected) {
      clear();
      loading = start(selected);
    } else showSelectedAgain();
  }

  async function showStart(method: CheckoutMethod, start: RailStart, own: number): Promise<void> {
    const options = {
      container: provider,
      theme,
      locale: open.locale,
      returnUrl: `${location.origin}/return`,
    };
    const keep = (mounted: NonNullable<typeof part>): void => {
      if (own === turn) part = mounted;
      else mounted.destroy();
    };
    if (start.kind === 'card_form') {
      const onLoadError = (): void => fail('unavailable');
      return keep(await mountCardFields(start, { ...options, onReady: () => {}, onLoadError }));
    }
    if (start.kind === 'wallet_button') {
      const button = await mountWalletButton(start, {
        ...options,
        onUnavailable: () => fail('wallet_unavailable'),
        onConfirm() {
          if (own !== turn) return;
          busy = true;
          report('submitting');
        },
        onSubmit: (result) => void (own === turn && settle(async () => result)),
      });
      return keep({ destroy: button.destroy, submit: null });
    }
    if (start.kind === 'card_action') {
      if (!start.actionNeeded) return waitForRail('confirming');
      return await settle(() => handleCardAction(start, open.locale));
    }
    waits = true;
    send({ type: 'next_step', method, step: start });
    waitForRail(start.kind === 'redirect' ? 'confirming' : 'pending');
  }

  async function start({ method, details }: NonNullable<typeof selected>): Promise<void> {
    const own = turn;
    try {
      const attempt = await starts.start({ method, details, locale: open.locale });
      if (!attempt?.start || own !== turn) return;
      // The payment that waited is cancelled, and the new one needs the customer.
      if (waits) report('open');
      waits = false;
      attemptId = attempt.id;
      known = refusalOf({ ...attempt, savesCard: false, received: false });
      await showStart(method, attempt.start, own);
    } catch (error) {
      if (own !== turn) return;
      const code = errorCodeOf(error) ?? 'unavailable';
      fail(code);
      // Another payment cannot be cancelled any more. It decides the order.
      if (code === 'order_not_open') waitForRail('confirming');
    }
  }

  /**
   * One tap: the page proves the customer's login method for this order, and a saved card pays.
   * Nothing changes before the customer approves, so the selected method and a voucher stay. The
   * start then ends the payment of the selected method, whose part shows again when this payment
   * does not happen.
   */
  async function payWithSaved(savedCard: string): Promise<void> {
    if (busy) return;
    // A payment is at the provider: a second one would only ask the customer again.
    if (confirming) return fail('order_not_open');
    if (!oneTapCards.includes(savedCard)) return fail('no_method');
    busy = true;
    const asked = turn;
    let proof: string | null;
    try {
      const { challenge } = await withFreshToken({ api, ask: questions.ask }, () => api.oneTap());
      proof = await questions.ask.proof(challenge);
    } catch (failure) {
      busy = false;
      if (asked === turn) fail(errorCodeOf(failure) ?? 'unavailable');
      return;
    }
    if (asked !== turn) return;
    if (!proof) {
      busy = false;
      return fail('not_approved');
    }
    clear();
    starts.drop();
    loading = Promise.resolve();
    const own = turn;
    report('submitting');
    try {
      const attempt = await starts.start({
        method: 'card',
        details: selected?.details ?? {},
        locale: open.locale,
        oneTap: { savedCard, proof },
      });
      busy = false;
      if (!attempt || own !== turn) return;
      attemptId = attempt.id;
      known = refusalOf({ ...attempt, savesCard: false, received: false });
      if (attempt.start?.kind === 'card_action') return await showStart('card', attempt.start, own);
      waitForRail('confirming');
    } catch (failure) {
      if (own !== turn) return;
      // A charge with no answer can be made. Then the order follows the payment.
      const session = await api.session('refresh').catch(() => null);
      busy = false;
      if (own !== turn || (session && reportEnd(session))) return;
      const attempt = session?.attempt ?? null;
      if (attempt && (attempt.received || attempt.state !== 'created')) {
        return waitForRail('confirming');
      }
      report('open');
      const refusal = refusalOf(attempt);
      if (refusal && refusal !== known) {
        known = refusal;
        fail('declined', attempt?.failure?.message ?? null);
      } else {
        const code = errorCodeOf(failure);
        fail(code === 'rail_refused' ? 'declined' : (code ?? 'unavailable'));
      }
      showSelectedAgain();
    }
  }

  /** A payment with no part of its own, such as one tap, ended: the selected method shows again. */
  function showSelectedAgain(): void {
    if (!part && selected && startsAtSelect(selected.method)) loading = start(selected);
  }

  const startsAtSelect = (method: CheckoutMethod): boolean =>
    EAGER_METHODS.includes(method) && !waits;

  async function pay(): Promise<void> {
    if (!selected) return fail('no_method');
    if (busy) return;
    const own = turn;
    await loading;
    if (own !== turn || busy) return;
    if (part?.submit) return await settle(part.submit);
    // A method without card fields starts at pay, because a start issues a voucher. A start also
    // ends the payment before it, so over a payment that waits each method starts at pay.
    if (!startsAtSelect(selected.method)) await start(selected);
    else if (!part) fail('unavailable');
  }

  function command(message: PageCommand): void {
    if (message.type === 'login' || message.type === 'proof') return;
    if (ended) return fail('order_not_open');
    if (message.type === 'pay') return void pay();
    if (message.type === 'pay_saved') return void payWithSaved(message.savedCard);
    if (busy) return fail('order_not_open');
    clear();
    selected = { method: message.method, details: message.details };
    loading = startsAtSelect(message.method) ? start(selected) : Promise.resolve();
  }

  /** The commands of the page that came before the order was read. */
  let early: PageCommand[] | null = [];
  port.onmessage = (event: MessageEvent) => {
    const message = parsePageCommand(event.data);
    if (!message || questions.answer(message)) return;
    if (early) early.push(message);
    else command(message);
  };

  /** Reads the order. Only an answer of the Worker says that it cannot be paid: null. */
  async function firstSession(): Promise<CheckoutSession | null> {
    for (;;) {
      try {
        return await api.session('full');
      } catch (error) {
        const code = errorCodeOf(error);
        if (code === 'unauthorized' || code === 'not_found') return null;
        await new Promise((resolve) => setTimeout(resolve, RETRY_MS));
      }
    }
  }

  async function boot(): Promise<void> {
    const session = await firstSession();
    if (!session) return report('failed');
    theme = themeOf(session.theme, open);
    applyTheme(root, theme);
    if (reportEnd(session)) return;
    // The login is of no use for this order, for example because another customer has it.
    if (session.customer.kind === 'guest') api.setLoginToken(null);
    const { customer } = session;
    const savedCards = customer.kind === 'signed_in' && customer.oneTap ? customer.savedCards : [];
    oneTapCards = savedCards.map((card) => card.id);
    send({
      type: 'methods',
      order: session.order,
      methods: offeredMethods(session.methods, open),
      savedCards,
    });
    const { attempt } = session;
    const resume = attempt?.start;
    const returned = location.pathname === '/return';
    known = returned ? keptRefusal() : refusalOf(attempt);
    const waiting = early ?? [];
    early = null;
    if (attempt?.received) {
      waitForRail('confirming');
    } else if (attempt && resume && isNextStep(resume)) {
      waits = true;
      send({ type: 'next_step', method: attempt.method, step: resume });
      waitForRail(resume.kind === 'redirect' ? 'confirming' : 'pending');
    } else if (isInFlight(attempt) || (returned && attempt)) {
      waitForRail('confirming', returned);
    }
    for (const message of waiting) command(message);
    // Another tab, or a late event of an earlier payment, can end the order at any time.
    poll(api, SLOW_POLL_MS, (now) => ended || reportEnd(now));
  }
  void boot();
}
