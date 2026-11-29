import { acceptFrameConnection } from '../../../frame-kit/src/index';
import type { CheckoutSession } from '../shared/api';
import {
  KONBINI_STORES,
  type CheckoutMethod,
  type CustomerDetails,
  type CustomerField,
  isNextStep,
  type NextStep,
  type RailStart,
} from '../shared/methods';
import { formatAmount } from '../shared/money';
import {
  CHECKOUT_PROTOCOL,
  parseOpenMessage,
  parsePageCommand,
  type CheckoutStatus,
  type FrameMessage,
  type OpenMessage,
} from '../shared/protocol';
import { createFrameApi, FrameApiError, type FrameApi } from './api';
import { handleCardAction, mountCardFields, mountWalletButton, type CardFields } from './providers';
import { FRAME_CSS } from './styles';
import { runHeadless } from './headless';
import { textsFor, type FrameTexts } from './texts';
import { el, offeredMethods, showRoot } from './view';

const POLL_MS = 1500;
/** How long the frame waits for the rail's event after the provider took the payment. */
const CONFIRM_POLLS = 40;
/** A wallet app can take some minutes. */
const REDIRECT_POLLS = 240;

const INPUT_TYPES: Readonly<Partial<Record<CustomerField, string>>> = {
  email: 'email',
  phone: 'tel',
};
const AUTOCOMPLETE: Readonly<Partial<Record<CustomerField, AutoFill>>> = {
  email: 'email',
  full_name: 'name',
  family_name: 'family-name',
  given_name: 'given-name',
  phone: 'tel',
};

/** The methods whose provider part opens when the customer selects them. */
const EAGER_METHODS: readonly CheckoutMethod[] = ['card', 'apple_pay', 'google_pay'];

type Child = Node | string | null;

/** One checkout in the frame: it reads the order, shows the methods and runs one payment. */
function runCheckout(open: OpenMessage, port: MessagePort, parentOrigin: string): void {
  const texts: FrameTexts = textsFor(open.locale);
  const api: FrameApi = createFrameApi({
    clientToken: open.clientToken,
    publishableKey: open.publishableKey,
    parentOrigin,
    loginToken: open.loginToken,
    environmentId: open.environmentId,
  });
  /** The answers of the page to `sign_in` and `prove`. One question is open at a time. */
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
  const send = (message: FrameMessage): void => port.postMessage(message);
  const modal = open.presentation === 'modal';

  const title = el('h1', { className: 'co-title', textContent: texts.title });
  const closeButton = el('button', {
    className: 'co-close',
    type: 'button',
    textContent: '×',
    attrs: { 'aria-label': texts.close },
    onclick: () => send({ type: 'close' }),
  });
  const body = el('div');
  const status = el('p', {
    className: 'co-status',
    attrs: { role: 'status', 'aria-live': 'polite' },
  });
  const root = el(
    'main',
    {
      className: 'co',
      lang: open.locale,
      attrs: { 'data-layout': open.layout, 'data-presentation': open.presentation },
    },
    el('div', { className: 'co-head' }, title, modal ? closeButton : null),
    body,
    status,
  );

  const { theme } = open;
  document.title = texts.title;
  showRoot(root, open, send);
  // The focus is inside the frame, so the page's dialog does not see the Escape key.
  if (modal) {
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !event.defaultPrevented) send({ type: 'close' });
    });
  }

  let cardFields: Pick<CardFields, 'destroy'> | null = null;
  let submitFields: CardFields['submit'] | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  const report = (next: CheckoutStatus): void => send({ type: 'status', status: next });

  function show(...children: Child[]): void {
    cardFields?.destroy();
    cardFields = null;
    if (pollTimer !== null) clearTimeout(pollTimer);
    body.replaceChildren(...children.filter((child) => child !== null));
    status.textContent = '';
  }

  function showScreen(
    mark: Child,
    heading: string,
    text: string | null,
    action: Child = null,
  ): void {
    show(
      el(
        'section',
        { className: 'co-screen' },
        mark,
        el('h2', { textContent: heading }),
        text ? el('p', { textContent: text }) : null,
        action,
      ),
    );
  }

  const spinner = (): HTMLElement =>
    el('div', { className: 'co-spinner', attrs: { 'aria-hidden': 'true' } });
  const doneButton = (): HTMLElement | null =>
    modal
      ? el('button', {
          className: 'co-pay',
          type: 'button',
          textContent: texts.done,
          onclick: () => send({ type: 'close' }),
        })
      : null;

  function showPaid(): void {
    report('paid');
    showScreen(
      el('div', { className: 'co-mark', textContent: '✓', attrs: { 'aria-hidden': 'true' } }),
      texts.paidTitle,
      texts.paidBody,
      doneButton(),
    );
  }

  function showClosed(reason: keyof FrameTexts['closedTitle']): void {
    report('failed');
    showScreen(null, texts.closedTitle[reason], null, doneButton());
  }

  /** Waits for the rail's event. The provider's answer in the browser is only a hint. */
  function showConfirming(polls = CONFIRM_POLLS): void {
    report('confirming');
    showScreen(spinner(), texts.confirming, null);
    const poll = async (left: number): Promise<void> => {
      const session = await api.session('poll').catch(() => null);
      // The attempt ended and the order is open: the payment was refused.
      const refused =
        session?.order.state === 'open' &&
        (!session.attempt || (session.attempt.state === 'created' && session.attempt.failure));
      if (session && session.order.state !== 'open') return route(session, true);
      if (refused) return chooseAgain(true);
      if (left <= 0) {
        report('pending');
        return showScreen(spinner(), texts.pendingTitle, texts.pendingBody, doneButton());
      }
      pollTimer = setTimeout(() => void poll(left - 1), POLL_MS);
    };
    pollTimer = setTimeout(() => void poll(polls), POLL_MS);
  }

  const fact = (label: string, value: string | null): HTMLElement | null =>
    value
      ? el('div', {}, el('dt', { textContent: label }), el('dd', { textContent: value }))
      : null;
  const link = (
    url: string | null,
    text: string,
    className: string,
    onclick?: () => void,
  ): HTMLElement | null =>
    url?.startsWith('https://')
      ? el('a', {
          className,
          href: url,
          target: '_blank',
          rel: 'noopener',
          textContent: text,
          onclick: onclick ?? null,
        })
      : null;
  const deadline = (deadlineMs: number | null): HTMLElement | null =>
    deadlineMs === null
      ? null
      : el('p', {
          textContent: texts.payBy(
            new Intl.DateTimeFormat(open.locale, { dateStyle: 'long', timeStyle: 'short' }).format(
              deadlineMs,
            ),
          ),
        });

  /** Shows the method list again. A start of another method cancels the payment on screen. */
  async function chooseAgain(refused = false): Promise<void> {
    try {
      showMethods(await api.session(), refused);
    } catch {
      showClosed('unavailable');
    }
  }

  /** The next step of a payment without card fields: a voucher, bank details or a wallet app. */
  function showNextStep(method: CheckoutMethod, start: NextStep, amount: string): void {
    const other = el('button', {
      className: 'co-link',
      type: 'button',
      textContent: texts.otherMethod,
      onclick: () => void chooseAgain(),
    });
    if (start.kind === 'redirect') {
      report('open');
      const name = texts.methods[method];
      const openLink = link(start.url, texts.redirectOpen(name), 'co-pay', () =>
        showConfirming(REDIRECT_POLLS),
      );
      showScreen(
        null,
        texts.redirectTitle(name),
        texts.redirectBody,
        el('div', { className: 'co-panel' }, openLink, other),
      );
      return;
    }
    report('pending');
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
            fact(texts.bank[key], start[key]),
          );
    show(
      el(
        'section',
        { className: 'co-screen' },
        el('h2', {
          textContent:
            start.kind === 'bank_details'
              ? texts.bankTitle
              : method === 'pay_easy'
                ? texts.payEasyTitle
                : texts.voucherTitle,
        }),
        deadline(start.deadlineMs),
        el('dl', { className: 'co-facts' }, fact(texts.total, amount), ...facts),
        link(start.instructionsUrl, texts.instructions, 'co-link'),
        doneButton(),
        other,
      ),
    );
  }

  function showMethods(session: CheckoutSession, refused: boolean): void {
    report('open');
    const { order } = session;
    const amount = formatAmount(order.amount, order.currency, open.locale);
    const ordered = offeredMethods(session.methods, open);
    const details: { -readonly [K in keyof CustomerDetails]: string } = order.customerEmail
      ? { email: order.customerEmail }
      : {};

    const summary = el(
      'details',
      { className: 'co-summary' },
      el(
        'summary',
        {},
        el('span', { textContent: texts.orderSummary }),
        el('span', { className: 'co-amount', textContent: amount }),
      ),
      el(
        'ul',
        { className: 'co-lines' },
        ...order.lines.map((line) =>
          el(
            'li',
            {},
            el('span', {
              textContent: line.quantity > 1 ? `${line.name} × ${line.quantity}` : line.name,
            }),
            el('span', {
              className: 'co-amount',
              textContent: formatAmount(
                line.unitAmount * line.quantity,
                order.currency,
                open.locale,
              ),
            }),
          ),
        ),
        order.shippingAmount > 0
          ? el(
              'li',
              {},
              el('span', { textContent: texts.shipping }),
              el('span', {
                className: 'co-amount',
                textContent: formatAmount(order.shippingAmount, order.currency, open.locale),
              }),
            )
          : null,
      ),
    );
    if (ordered.length === 0) {
      show(
        summary,
        el('p', { className: 'co-error', textContent: texts.noMethods, attrs: { role: 'alert' } }),
      );
      return;
    }

    const error = el('p', { className: 'co-error', attrs: { role: 'alert' } });
    const provider = el('div', { className: 'co-provider' });
    const inputs = el('div', { className: 'co-panel' });
    const panel = el('div', { className: 'co-panel' }, inputs, provider, error);
    const button = el('button', {
      className: 'co-pay',
      type: 'submit',
      textContent: texts.pay(amount),
      disabled: true,
    });
    const rows = new Map<CheckoutMethod, HTMLElement>();
    const methods = el(
      'fieldset',
      { className: 'co-methods' },
      el('legend', { textContent: texts.methodsLabel }),
    );
    for (const option of ordered) {
      const radio = el('input', { type: 'radio', name: 'method', value: option.method });
      radio.onchange = () => void select(option.method);
      const row = el(
        'div',
        { className: 'co-method' },
        el('label', {}, radio, el('span', { textContent: texts.methods[option.method] })),
      );
      rows.set(option.method, row);
      methods.append(row);
    }
    const form = el('form', { className: 'co-form', noValidate: false }, methods, panel, button);
    show(summary, form);
    if (refused) error.textContent = texts.errorDeclined;

    const { customer } = session;
    const signedIn = customer.kind === 'signed_in' ? customer : null;
    if (customer.kind === 'guest' && open.signIn) {
      const offer = el('button', {
        className: 'co-link',
        type: 'button',
        textContent: texts.signInOffer,
      });
      offer.onclick = async () => {
        const token = await ask('login', { type: 'sign_in' });
        if (!token) return;
        api.setLoginToken(token);
        await boot();
      };
      form.before(el('div', { className: 'co-account' }, offer));
    }
    if (signedIn) {
      const label = signedIn.email ? texts.signedInAs(signedIn.email) : texts.signedIn;
      form.before(el('p', { className: 'co-account', textContent: label }));
    }
    const active = session.attempt;
    /** A signed-in customer keeps the card at the provider. A change starts a new attempt. */
    let saveCard = active?.savesCard === true;
    const saveBox = el('input', { type: 'checkbox', name: 'save_card', checked: saveCard });
    saveBox.onchange = () => {
      saveCard = saveBox.checked;
      if (selected === 'card') void startMethod('card');
    };
    const saveRow = signedIn
      ? el('label', { className: 'co-check' }, saveBox, el('span', { textContent: texts.saveCard }))
      : null;

    /** One tap: the customer proves a login method for this order, and the saved card pays. */
    async function payWithSaved(savedCard: string): Promise<void> {
      error.textContent = '';
      status.textContent = texts.preparing;
      try {
        const { challenge } = await api.oneTap();
        const proof = await ask('proof', { type: 'prove', challenge });
        if (!proof) {
          status.textContent = '';
          return;
        }
        const attempt = await api.start({
          method: 'card',
          details,
          locale: open.locale,
          oneTap: { savedCard, proof },
        });
        const start = attempt.start;
        if (start?.kind === 'card_action' && start.actionNeeded) {
          const result = await handleCardAction(start, open.locale);
          if (result.kind === 'refused') {
            status.textContent = '';
            error.textContent = result.message ?? texts.errorDeclined;
            return;
          }
        }
        showConfirming();
      } catch {
        status.textContent = '';
        error.textContent = texts.errorGeneric;
      }
    }
    const saved =
      signedIn?.oneTap && signedIn.savedCards.length > 0
        ? el(
            'div',
            { className: 'co-saved', attrs: { role: 'group', 'aria-label': texts.savedCards } },
            ...signedIn.savedCards.map((card) =>
              el('button', {
                className: 'co-pay',
                type: 'button',
                textContent: texts.payWithSaved(card.brand, card.last4),
                onclick: () => void payWithSaved(card.id),
              }),
            ),
          )
        : null;

    /** What the pay button does next: ask for details, or submit the provider's fields. */
    let step: 'details' | 'fields' | 'busy' = 'busy';
    let selected: CheckoutMethod | null = null;

    function placePanel(method: CheckoutMethod): void {
      // In an accordion, the panel opens inside the row of its method.
      if (open.layout === 'accordion') rows.get(method)?.append(panel);
    }

    async function mount(method: CheckoutMethod, start: RailStart | null): Promise<void> {
      if (!start) throw new Error('The attempt has no next step');
      if (start.kind === 'wallet_button') {
        // The wallet's own button replaces the Seams pay button.
        const mountedButton = await mountWalletButton(start, {
          container: provider,
          theme,
          locale: open.locale,
          returnUrl: `${location.origin}/return`,
          onUnavailable() {
            if (selected === method)
              error.textContent = texts.walletUnavailable(texts.methods[method]);
          },
          onSubmit(result) {
            if (selected !== method) return;
            if (result.kind === 'submitted') return showConfirming();
            error.textContent = result.message ?? texts.errorDeclined;
          },
        });
        if (selected !== method) return mountedButton.destroy();
        cardFields = mountedButton;
        button.hidden = true;
        status.textContent = '';
        return;
      }
      if (start.kind === 'card_action') return showConfirming();
      if (start.kind !== 'card_form') return showNextStep(method, start, amount);
      let ready = false;
      const mounted = await mountCardFields(start, {
        container: provider,
        theme,
        locale: open.locale,
        returnUrl: `${location.origin}/return`,
        onReady(next) {
          ready = next;
          if (selected === method && step === 'fields') button.disabled = !ready;
        },
      });
      if (selected !== method) return mounted.destroy();
      cardFields = mounted;
      submitFields = mounted.submit;
      if (method === 'card') provider.after(...[saveRow].filter((row) => row !== null));
      step = 'fields';
      button.disabled = !ready;
      status.textContent = '';
    }

    async function startMethod(method: CheckoutMethod): Promise<void> {
      // A new attempt replaces the provider part of the old one.
      cardFields?.destroy();
      cardFields = null;
      submitFields = null;
      provider.replaceChildren();
      step = 'busy';
      button.disabled = true;
      button.textContent = texts.pay(amount);
      inputs.replaceChildren();
      status.textContent = texts.preparing;
      try {
        const save = method === 'card' && signedIn ? { saveMethod: saveCard } : {};
        const attempt = await api.start({ method, details, locale: open.locale, ...save });
        if (selected === method) await mount(method, attempt.start);
      } catch (failure) {
        if (selected !== method) return;
        status.textContent = '';
        if (failure instanceof FrameApiError && failure.code === 'order_not_open')
          return void boot();
        error.textContent = texts.errorGeneric;
        step = 'details';
        button.textContent = texts.retry;
        button.disabled = false;
      }
    }

    async function select(method: CheckoutMethod, resume: RailStart | null = null): Promise<void> {
      selected = method;
      cardFields?.destroy();
      cardFields = null;
      submitFields = null;
      button.hidden = false;
      provider.replaceChildren();
      saveRow?.remove();
      saved?.remove();
      if (method === 'card' && saved) provider.before(saved);
      if (!refused) error.textContent = '';
      placePanel(method);
      const option = ordered.find((candidate) => candidate.method === method)!;
      const missing = option.fields.filter((field) => !details[field]);
      if (resume) return mount(method, resume).catch(() => startMethod(method));
      // Card fields open at once. Each other method starts when the customer selects the
      // button, because a start issues a voucher or opens a wallet payment.
      const eager = EAGER_METHODS.includes(method);
      if (missing.length === 0 && eager) return startMethod(method);
      step = 'details';
      button.textContent = eager ? texts.continue : texts.pay(amount);
      button.disabled = false;
      inputs.replaceChildren(
        ...missing.map((field) => {
          const input =
            field === 'konbini_store'
              ? el(
                  'select',
                  { name: field, required: true },
                  el('option', { value: '', textContent: '' }),
                  ...KONBINI_STORES.map((store) =>
                    el('option', { value: store, textContent: texts.stores[store] }),
                  ),
                )
              : el('input', {
                  type: INPUT_TYPES[field] ?? 'text',
                  name: field,
                  required: true,
                  autocomplete: AUTOCOMPLETE[field] ?? 'off',
                });
          input.oninput = () => {
            details[field] = input.value.trim();
          };
          return el(
            'label',
            { className: 'co-field' },
            el('span', { textContent: texts.fields[field] }),
            input,
          );
        }),
      );
    }

    form.onsubmit = (event) => {
      event.preventDefault();
      if (!selected || step === 'busy') return;
      if (step === 'details') {
        if (form.reportValidity()) void startMethod(selected);
        return;
      }
      const submit = submitFields;
      if (!submit) return;
      step = 'busy';
      button.disabled = true;
      error.textContent = '';
      void submit().then(
        (result) => {
          if (result.kind === 'submitted') return showConfirming();
          error.textContent = result.message ?? texts.errorDeclined;
          step = 'fields';
          button.disabled = false;
        },
        () => {
          error.textContent = texts.errorGeneric;
          step = 'fields';
          button.disabled = false;
        },
      );
    };

    // Card fields of an open attempt come back after a reload. A voucher does not: the customer
    // came here to choose again.
    const resumable =
      active?.start?.kind === 'card_form' || active?.start?.kind === 'wallet_button';
    const resume = active && resumable && rows.has(active.method) ? active : null;
    const first = resume?.method ?? (ordered.length === 1 ? ordered[0]!.method : null);
    if (first) {
      rows.get(first)!.querySelector('input')!.checked = true;
      void select(first, resume?.start ?? null);
    }
  }

  /** Shows the screen of the order's state. `returned`: the customer comes back from a provider. */
  function route(session: CheckoutSession, returned: boolean): void {
    const { state } = session.order;
    if (state === 'expired' || state === 'cancelled') return showClosed(state);
    if (state !== 'open') return showPaid();
    const attempt = session.attempt;
    const start = attempt?.start;
    const offline = start && isNextStep(start) ? start : null;
    if (attempt && offline && !(returned && offline.kind === 'redirect')) {
      const { order } = session;
      return showNextStep(
        attempt.method,
        offline,
        formatAmount(order.amount, order.currency, open.locale),
      );
    }
    const inFlight = attempt !== null && attempt.state !== 'created';
    if (inFlight || (returned && attempt !== null && !attempt.failure)) {
      return showConfirming(start?.kind === 'redirect' ? REDIRECT_POLLS : CONFIRM_POLLS);
    }
    showMethods(session, returned && Boolean(attempt?.failure));
  }

  async function boot(): Promise<void> {
    showScreen(spinner(), texts.loading, null);
    try {
      route(await api.session(), location.pathname === '/return');
    } catch {
      showClosed('unavailable');
    }
  }
  void boot();
}

const sheet = new CSSStyleSheet();
sheet.replaceSync(FRAME_CSS);
document.adoptedStyleSheets = [sheet];

if (window.parent === window) {
  // A provider sent the customer back in a tab of its own. The checkout is in the shop's tab.
  const texts = [textsFor('ja').returned, textsFor('en').returned];
  document.body.append(
    el('main', { className: 'co' }, ...texts.map((text) => el('p', { textContent: text }))),
  );
}

acceptFrameConnection({
  protocol: CHECKOUT_PROTOCOL,
  // Each web page can ask. The Worker then checks the page's origin against the project of the
  // publishable key, and the frame shows nothing for a page that the project does not allow.
  isAllowedParent: (origin) => /^https?:\/\//.test(origin),
  onConnect({ port, parentOrigin }) {
    let started = false;
    port.onmessage = (event: MessageEvent) => {
      const open = parseOpenMessage(event.data);
      if (!open || started) return;
      started = true;
      if (open.presentation === 'headless') runHeadless(open, port, parentOrigin);
      else runCheckout(open, port, parentOrigin);
    };
  },
});
