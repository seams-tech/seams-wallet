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
import { errorCodeOf } from './context';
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
import { el, offeredMethods, showRoot } from './view';

/** A wallet app or a store can take long. Then the frame asks less often. */
const SLOW_POLL_MS = 10_000;
const FAST_POLLS = 240;
/** A provider that sent the customer back with no payment: the page can try again. */
const RETURN_POLLS = 8;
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
  const provider = el('div', { className: 'co-provider' });
  showRoot(
    el('main', { className: 'co', attrs: { 'data-presentation': 'headless' } }, provider),
    open,
    send,
  );

  let selected: { readonly method: CheckoutMethod; readonly details: CustomerDetails } | null =
    null;
  let part: { destroy(): void; readonly submit: (() => Promise<CardSubmit>) | null } | null = null;
  /** The part of the selected method loads. `pay` waits for it. */
  let loading: Promise<void> = Promise.resolve();
  /** A payment is at the provider, so a second `pay` does nothing. */
  let busy = false;
  let turn = 0;
  let known: string | null = null;
  let polling: { stop(): void } | null = null;

  function clear(): void {
    turn += 1;
    part?.destroy();
    part = null;
    polling?.stop();
    provider.replaceChildren();
  }

  /** The order ended, or it can still be paid. Returns true when it ended. */
  function reportEnd({ order }: CheckoutSession): boolean {
    if (order.state === 'open') return false;
    report(order.state === 'expired' || order.state === 'cancelled' ? 'failed' : 'paid');
    return true;
  }

  /** Waits for the rail's event. The provider's answer in the browser is only a hint. */
  function waitForRail(status: CheckoutStatus, returned = false): void {
    report(status);
    polling?.stop();
    const own = turn;
    let settled = false;
    const onSession = (session: CheckoutSession, round: number): boolean => {
      if (own !== turn) return true;
      if (reportEnd(session)) return true;
      const outcome = outcomeOf(session, known);
      const noPayment = returned && session.attempt?.state === 'created' && round >= RETURN_POLLS;
      if (!settled && (outcome === 'refused' || noPayment)) {
        settled = true;
        known = refusalOf(session.attempt);
        report('open');
        if (outcome === 'refused') fail('declined', session.attempt?.failure?.message ?? null);
      } else if (!settled && round === FAST_POLLS) {
        settled = true;
        report('pending');
      } else return false;
      // A late event, also of an earlier payment, can still end the order.
      polling = poll(api, SLOW_POLL_MS, (later) => onSession(later, 0));
      return true;
    };
    polling = poll(api, POLL_MS, onSession);
  }

  async function settle(work: () => Promise<CardSubmit>): Promise<void> {
    const own = turn;
    keepRefusal(known);
    busy = true;
    report('submitting');
    const result = await work().catch((): CardSubmit => ({ kind: 'refused', message: null }));
    busy = false;
    if (own !== turn) return;
    if (result.kind === 'submitted') return waitForRail('confirming');
    report('open');
    if (result.kind === 'invalid') return;
    fail('declined', result.message);
    const session = await api.session('poll').catch(() => null);
    if (own === turn && session) known = refusalOf(session.attempt);
  }

  async function showStart(method: CheckoutMethod, start: RailStart, own: number): Promise<void> {
    const options = {
      container: provider,
      theme: open.theme,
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
    send({ type: 'next_step', method, step: start });
    waitForRail(start.kind === 'redirect' ? 'confirming' : 'pending');
  }

  async function start({ method, details }: NonNullable<typeof selected>): Promise<void> {
    const own = turn;
    try {
      const attempt = await starts.start({ method, details, locale: open.locale });
      if (!attempt?.start || own !== turn) return;
      known = refusalOf({ ...attempt, savesCard: false });
      await showStart(method, attempt.start, own);
    } catch (error) {
      if (own === turn) fail(errorCodeOf(error) ?? 'unavailable');
    }
  }

  async function pay(): Promise<void> {
    if (!selected) return fail('no_method');
    if (busy) return;
    const own = turn;
    await loading;
    if (own !== turn || busy) return;
    if (part?.submit) return await settle(part.submit);
    // A method without card fields starts at pay, because a start issues a voucher.
    if (!EAGER_METHODS.includes(selected.method)) await start(selected);
    else if (!part) fail('unavailable');
  }

  function command(message: PageCommand): void {
    if (message.type === 'pay') return void pay();
    if (message.type !== 'select') return;
    if (busy) return fail('order_not_open');
    clear();
    selected = { method: message.method, details: message.details };
    loading = EAGER_METHODS.includes(message.method) ? start(selected) : Promise.resolve();
  }

  /** The commands of the page that came before the order was read. */
  let early: PageCommand[] | null = [];
  port.onmessage = (event: MessageEvent) => {
    const message = parsePageCommand(event.data);
    if (!message) return;
    if (early) early.push(message);
    else command(message);
  };

  async function boot(): Promise<void> {
    let session: CheckoutSession;
    try {
      session = await api.session();
    } catch {
      return report('failed');
    }
    if (reportEnd(session)) return;
    send({ type: 'methods', order: session.order, methods: offeredMethods(session.methods, open) });
    const { attempt } = session;
    const resume = attempt?.start;
    const returned = location.pathname === '/return';
    known = returned ? keptRefusal() : refusalOf(attempt);
    const waiting = early ?? [];
    early = null;
    if (attempt && resume && isNextStep(resume)) {
      send({ type: 'next_step', method: attempt.method, step: resume });
      waitForRail(resume.kind === 'redirect' ? 'confirming' : 'pending');
    } else if (isInFlight(attempt) || (returned && attempt)) {
      waitForRail('confirming', returned);
    }
    for (const message of waiting) command(message);
  }
  void boot();
}
