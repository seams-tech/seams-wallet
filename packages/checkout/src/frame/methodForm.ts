import type { CheckoutSession } from '../shared/api';
import type { CheckoutMethod, RailStart } from '../shared/methods';
import { isNextStep } from '../shared/methods';
import { formatAmount } from '../shared/money';
import type { CheckoutStatus } from '../shared/protocol';
import { errorCodeOf, withFreshToken, type FrameContext, type ListOptions } from './context';
import { detailFields, isValidDetail, type DetailFields, type Details } from './detailFields';
import { isInFlight, keepRefusal, poll, refusalOf } from './progress';
import { handleCardAction, mountCardFields, mountWalletButton, type CardSubmit } from './providers';
import { showOrders } from './orders';
import { showNextStep } from './screens';
import { el, offeredMethods } from './view';

/** The methods whose provider part opens when the customer selects them. */
const EAGER_METHODS: readonly CheckoutMethod[] = ['card', 'apple_pay', 'google_pay'];
/** The list follows the order too: a payment of another tab, or a late event, can end it. */
const LIST_POLL_MS = 6000;
const EXIT_AFTER_MS = 8000;
const FORM_ID = 'co-form';

function orderSummary({ open, texts }: FrameContext, order: CheckoutSession['order']) {
  const price = (amount: number) => formatAmount(amount, order.currency, open.locale);
  const line = (name: string, amount: number) =>
    el(
      'li',
      {},
      el('span', { textContent: name }),
      el('span', { className: 'co-amount', textContent: price(amount) }),
    );
  return el(
    'details',
    { className: 'co-summary' },
    el(
      'summary',
      {},
      el('span', { textContent: texts.orderSummary }),
      el('span', { className: 'co-amount', textContent: price(order.amount) }),
    ),
    el(
      'ul',
      { className: 'co-lines' },
      ...order.lines.map(({ name, quantity, unitAmount }) =>
        line(quantity > 1 ? `${name} × ${quantity}` : name, unitAmount * quantity),
      ),
      order.shippingAmount > 0 ? line(texts.shipping, order.shippingAmount) : null,
    ),
  );
}

/** The provider's part of the screen: card fields, or the button of a device wallet. */
type Part = { destroy(): void; readonly submit: (() => Promise<CardSubmit>) | null };

/** The method list, with the details and the provider's part of the selected method. */
export function showMethodForm(
  context: FrameContext,
  session: CheckoutSession,
  list: ListOptions,
  /** What the customer entered. It stays for each list of this checkout. */
  details: Details,
): void {
  const { open, texts, api, ask, starts, shell } = context;
  const { order, customer } = session;
  const active = session.attempt;
  const signedIn = customer.kind === 'signed_in' ? customer : null;
  const amount = formatAmount(order.amount, order.currency, open.locale);
  const ordered = offeredMethods(session.methods, open);
  const summary = orderSummary(context, order);
  // A payment that waits somewhere else is still the result, until the customer starts another.
  let idle: CheckoutStatus = isInFlight(active) ? 'pending' : 'open';
  context.report(idle);
  if (ordered.length === 0) {
    const none = { className: 'co-error', textContent: texts.noMethods, attrs: { role: 'alert' } };
    shell.show([summary, el('p', none)]);
    return;
  }
  if (order.customerEmail) details.email = order.customerEmail;
  else if (signedIn?.email) details.email ??= signedIn.email;

  const error = el('p', { className: 'co-error', attrs: { role: 'alert' } });
  const provider = el('div', { className: 'co-provider' });
  const inputs = el('div', { className: 'co-panel' });
  const edit = el('button', {
    className: 'co-link',
    type: 'button',
    textContent: texts.editDetails,
  });
  const exit = el('button', {
    className: 'co-link',
    type: 'button',
    textContent: texts.otherMethod,
    hidden: true,
    onclick() {
      // What the form waits for, such as a proof, counts no more: the customer left it.
      turn += 1;
      void context.chooseAgain();
    },
  });
  const panel = el('div', { className: 'co-panel' }, inputs, provider, error, exit);
  const button = el('button', {
    className: 'co-pay',
    type: 'submit',
    textContent: texts.pay(amount),
    disabled: true,
    attrs: { form: FORM_ID },
  });
  const form = el('form', { id: FORM_ID, noValidate: true });
  const body = el('div', { className: 'co-form' }, form);
  const rows = new Map<CheckoutMethod, HTMLElement>();
  const radios = new Map<CheckoutMethod, HTMLInputElement>();
  const methods = el(
    'fieldset',
    { className: 'co-methods' },
    el('legend', { textContent: texts.methodsLabel }),
  );
  for (const { method } of ordered) {
    const radio = el('input', { type: 'radio', name: 'method', value: method });
    radio.onchange = () => select(method);
    const label = el('label', {}, radio, el('span', { textContent: texts.methods[method] }));
    const row = el('div', { className: 'co-method' }, label);
    radios.set(method, radio);
    rows.set(method, row);
    methods.append(row);
  }

  /**
   * Puts the screen into the form, so that Enter in Stripe's fields pays: in Safari, the Tab key
   * does not reach a button. KOMOJU's fields take over the submit of a form that they are in, so
   * with them the form is empty, and the controls name it.
   */
  function place(inForm: boolean): void {
    const parent = inForm ? form : body;
    if (button.parentElement === parent) return;
    const focused = document.activeElement;
    parent.append(methods, panel, button);
    if (focused instanceof HTMLElement && parent.contains(focused)) focused.focus();
  }
  place(true);

  /** The provider's part on the screen, and what the pay button does next. */
  let part: Part | null = null;
  let step: 'details' | 'fields' | 'busy' = 'busy';
  let fields: DetailFields | null = null;
  let selected: CheckoutMethod | null = null;
  let saveCard = active?.savesCard === true;
  /** The payment that the part belongs to, and its last refusal that the customer saw. */
  let attemptId = active?.id ?? null;
  let known = refusalOf(active);
  /** The time of the request that `known` comes from. */
  let knownAt = performance.now();
  /** The provider refused, and the frame could not read which refusal that was. */
  let unsure = false;
  /** A payment is at the provider. */
  let busy = false;
  let exitTimer: ReturnType<typeof setTimeout> | null = null;
  /** Counts the selections and starts. What an old one waited for counts no more. */
  let turn = 0;

  const saveBox = el('input', { type: 'checkbox', name: 'save_card', checked: saveCard });
  const saveRow = signedIn
    ? el('label', { className: 'co-check' }, saveBox, el('span', { textContent: texts.saveCard }))
    : null;
  // A change of the consent is a change of the payment at the provider.
  saveBox.onchange = () => {
    saveCard = saveBox.checked;
    if (selected === 'card' && step !== 'details') void startMethod('card');
  };
  const savedButtons = (signedIn?.oneTap ? signedIn.savedCards : []).map((card) =>
    el('button', {
      className: 'co-pay',
      type: 'button',
      textContent: texts.payWithSaved(card.brand, card.last4),
      onclick: () => void payWithSaved(card.id),
    }),
  );
  const saved =
    savedButtons.length > 0
      ? el(
          'div',
          { className: 'co-saved', attrs: { role: 'group', 'aria-label': texts.savedCards } },
          ...savedButtons,
        )
      : null;
  const signInButton =
    customer.kind === 'guest' && open.signIn
      ? el('button', { className: 'co-link', type: 'button', textContent: texts.signInOffer })
      : null;
  const ordersButton = signedIn
    ? el('button', {
        className: 'co-link',
        type: 'button',
        textContent: texts.yourOrders,
        onclick: () => showOrders(context, signedIn.email),
      })
    : null;
  const account = signInButton
    ? el('div', { className: 'co-account' }, signInButton)
    : signedIn
      ? el(
          'div',
          { className: 'co-account' },
          el('span', {
            textContent: signedIn.email ? texts.signedInAs(signedIn.email) : texts.signedIn,
          }),
          ordersButton,
        )
      : null;

  const screen = shell.show([summary, account, body], {
    focus: list.select ? null : (radios.values().next().value ?? null),
  });
  screen.onLeave(() => {
    part?.destroy();
    if (exitTimer !== null) clearTimeout(exitTimer);
  });
  const isCurrent = (own: number): boolean => screen.isCurrent() && own === turn;
  const say = (text: string): void => {
    shell.status.textContent = text;
  };
  const report = (status: CheckoutStatus): void => {
    if (screen.isCurrent()) context.report(status);
  };

  /** While a payment is at the provider, nothing on the screen can start another one. */
  function lock(locked: boolean): void {
    busy = locked;
    const controls = [
      ...radios.values(),
      saveBox,
      ...savedButtons,
      edit,
      signInButton,
      ordersButton,
    ];
    for (const control of controls) if (control) control.disabled = locked;
    if (locked) button.disabled = true;
    exit.hidden = true;
    if (exitTimer !== null) clearTimeout(exitTimer);
    // A provider can leave the payment with no answer, such as a closed 3-D Secure dialog.
    exitTimer = locked ? setTimeout(() => (exit.hidden = false), EXIT_AFTER_MS) : null;
  }

  function clearPart(): void {
    part?.destroy();
    part = null;
    provider.replaceChildren();
    button.hidden = false;
    say('');
  }

  /**
   * Reads the refusal that the provider has now. Its webhook can come much later, and then it must
   * not be taken for the answer to the customer's next card.
   */
  async function readRefusal(): Promise<CheckoutSession | null> {
    const askedAt = performance.now();
    const now = await api.session('refresh').catch(() => null);
    unsure = now?.providerAnswered !== true;
    if (now) {
      known = refusalOf(now.attempt);
      knownAt = askedAt;
    }
    return now;
  }

  /** What the customer sees of a payment that the provider refused. */
  async function afterRefusal(message: string | null): Promise<void> {
    const own = turn;
    const now = await readRefusal();
    if (!isCurrent(own)) return;
    lock(false);
    // The browser lost the answer of a charge that was made.
    if (now?.attempt?.received) return context.route(now);
    report(idle);
    error.textContent = message ?? texts.errorDeclined;
    if (step === 'fields') button.disabled = false;
    if (!now) return;
    // The order or its payment ended meanwhile, so the fields on the screen can pay no more.
    if (now.order.state !== 'open') context.route(now);
    else if (now.attempt?.id !== attemptId)
      void context.chooseAgain({
        error: message ?? texts.errorDeclined,
        ...(selected ? { select: selected } : {}),
      });
  }

  async function mount(method: CheckoutMethod, start: RailStart, own: number): Promise<void> {
    const common = {
      container: provider,
      theme: open.theme,
      locale: open.locale,
      returnUrl: `${location.origin}/return`,
    };
    const keep = (mounted: Part): boolean => {
      if (isCurrent(own)) part = mounted;
      else mounted.destroy();
      return part === mounted;
    };
    if (start.kind === 'wallet_button') {
      const button_ = await mountWalletButton(start, {
        ...common,
        onUnavailable() {
          if (!isCurrent(own)) return;
          error.textContent = texts.walletUnavailable(texts.methods[method]);
        },
        onConfirm() {
          if (!isCurrent(own)) return;
          lock(true);
          report('submitting');
        },
        onSubmit(result) {
          if (!isCurrent(own)) return;
          if (result.kind === 'submitted') context.confirm(known);
          else void afterRefusal(result.kind === 'refused' ? result.message : null);
        },
      });
      // The wallet's own button replaces the Seams pay button.
      if (!keep({ destroy: button_.destroy, submit: null })) return;
      button.hidden = true;
      say('');
      return;
    }
    if (start.kind === 'card_action') {
      if (start.actionNeeded) {
        report('submitting');
        const result = await handleCardAction(start, open.locale);
        if (!isCurrent(own)) return;
        if (result.kind !== 'submitted')
          return void context.chooseAgain({ error: texts.errorDeclined, select: 'card' });
      }
      return context.confirm(known);
    }
    if (start.kind !== 'card_form')
      return showNextStep(context, { id: attemptId ?? '', method }, start, amount);
    let ready = false;
    place(start.fields !== 'komoju');
    const mounted = await mountCardFields(start, {
      ...common,
      onReady(next) {
        ready = next;
        if (isCurrent(own) && step === 'fields' && !busy) button.disabled = !ready;
      },
      onLoadError() {
        if (isCurrent(own)) showStartError(method, null);
      },
    });
    if (!keep(mounted)) return;
    if (method === 'card' && saveRow) provider.after(saveRow);
    step = 'fields';
    button.textContent = texts.pay(amount);
    button.disabled = !ready;
    say('');
  }

  /** A start did not work: the details stay, and the customer can try again. */
  function showStartError(method: CheckoutMethod, failure: unknown): void {
    const code = errorCodeOf(failure);
    const wrongDetails = code === 'details_required' || code === 'rail_refused';
    clearPart();
    error.textContent = wrongDetails ? texts.errorDetails : texts.errorGeneric;
    askDetails(method, texts.retry, wrongDetails);
  }

  /** Shows the inputs of the method. `all`: also those that have a valid value. */
  function askDetails(method: CheckoutMethod, action: string, all: boolean): void {
    const needed = neededFields(method).filter(
      (field) => all || !isValidDetail(field, details[field]),
    );
    fields = detailFields(needed, details, texts, FORM_ID);
    inputs.replaceChildren(...fields.elements);
    step = 'details';
    button.hidden = false;
    button.textContent = action;
    button.disabled = false;
  }

  /** The details of the method that the merchant did not give. */
  function neededFields(method: CheckoutMethod) {
    const option = ordered.find((candidate) => candidate.method === method);
    return (option?.fields ?? []).filter((field) => field !== 'email' || !order.customerEmail);
  }

  async function startMethod(method: CheckoutMethod): Promise<void> {
    const own = ++turn;
    clearPart();
    error.textContent = '';
    step = 'busy';
    button.disabled = true;
    button.textContent = texts.pay(amount);
    fields = null;
    inputs.replaceChildren(...(neededFields(method).length > 0 ? [edit] : []));
    edit.onclick = () => {
      turn += 1;
      starts.drop();
      clearPart();
      askDetails(method, texts.continue, true);
    };
    say(texts.preparing);
    try {
      const save = method === 'card' && signedIn ? { saveMethod: saveCard } : {};
      const attempt = await withFreshToken(context, () =>
        starts.start({ method, details, locale: open.locale, ...save }),
      );
      if (!attempt || !isCurrent(own)) return;
      attemptId = attempt.id;
      known = refusalOf({ ...attempt, savesCard: false, received: false });
      knownAt = performance.now();
      idle = 'open';
      report(idle);
      if (!attempt.start) throw new Error('The attempt has no next step');
      await mount(method, attempt.start, own);
    } catch (failure) {
      if (!isCurrent(own)) return;
      // Another payment cannot be cancelled any more. A method that selects itself would ask again.
      if (errorCodeOf(failure) === 'order_not_open')
        return void context.boot({ error: texts.errorLastStep, hold: true });
      showStartError(method, failure);
    }
  }

  function select(method: CheckoutMethod, resume: RailStart | null = null): void {
    const own = ++turn;
    starts.drop();
    selected = method;
    clearPart();
    error.textContent = '';
    saveRow?.remove();
    saved?.remove();
    inputs.replaceChildren();
    // In an accordion, the panel opens inside the row of its method.
    if (open.layout === 'accordion') rows.get(method)?.append(panel);
    if (method === 'card' && saved) provider.before(saved);
    if (resume) {
      step = 'busy';
      void mount(method, resume, own).catch(() => {
        if (isCurrent(own)) void startMethod(method);
      });
      return;
    }
    // Card fields open at once. Each other method starts when the customer selects the button,
    // because a start issues a voucher or opens a wallet payment. A payment that waits at a
    // store or a bank also ends only at the button: the arrow keys move over each method.
    const eager = EAGER_METHODS.includes(method);
    const complete = neededFields(method).every((field) => isValidDetail(field, details[field]));
    if (eager && complete && !isInFlight(active)) return void startMethod(method);
    askDetails(method, eager ? texts.continue : texts.pay(amount), !eager);
  }

  /** One tap: the customer proves a login method for this order, and the saved card pays. */
  async function payWithSaved(savedCard: string): Promise<void> {
    if (step === 'details' && fields && !fields.accept()) return;
    const own = ++turn;
    starts.drop();
    error.textContent = '';
    lock(true);
    say(texts.preparing);
    /** Each end but a payment starts the card again: a one-tap start ends the one before it. */
    const again = (text: string | null): void => {
      if (isCurrent(own))
        void context.chooseAgain({ ...(text ? { error: text } : {}), select: 'card' });
    };
    try {
      const { challenge } = await withFreshToken(context, () => api.oneTap());
      const proof = await ask.proof(challenge);
      if (!isCurrent(own)) return;
      if (!proof) return again(null);
      report('submitting');
      const attempt = await starts.start({
        method: 'card',
        details,
        locale: open.locale,
        oneTap: { savedCard, proof },
      });
      if (!attempt || !isCurrent(own)) return;
      attemptId = attempt.id;
      const { start } = attempt;
      if (start?.kind === 'card_action' && start.actionNeeded) {
        const result = await handleCardAction(start, open.locale);
        if (!isCurrent(own)) return;
        if (result.kind === 'refused') return again(result.message ?? texts.errorDeclined);
      }
      context.confirm(null);
    } catch (failure) {
      const refused = errorCodeOf(failure) === 'rail_refused';
      // A charge with no answer can be made. The list then follows the payment.
      again(refused ? texts.errorDeclined : texts.errorGeneric);
    }
  }

  async function submitFields(): Promise<void> {
    const submit = part?.submit;
    if (!submit) return;
    const own = turn;
    error.textContent = '';
    lock(true);
    report('submitting');
    if (unsure) await readRefusal();
    if (!isCurrent(own)) return;
    if (unsure) {
      // The answer to this card could not be told from the refusal before it.
      lock(false);
      button.disabled = false;
      error.textContent = texts.errorGeneric;
      return report(idle);
    }
    keepRefusal(known);
    const result = await submit().catch((): CardSubmit => ({ kind: 'refused', message: null }));
    if (!isCurrent(own)) return;
    if (result.kind === 'submitted') return context.confirm(known);
    if (result.kind === 'refused') return void (await afterRefusal(result.message));
    button.disabled = false;
    lock(false);
    report(idle);
  }

  form.onsubmit = (event) => {
    event.preventDefault();
    if (!selected || button.disabled) return;
    if (step === 'fields') return void submitFields();
    if (step === 'details' && fields?.accept()) void startMethod(selected);
  };
  if (signInButton) {
    signInButton.onclick = async () => {
      signInButton.disabled = true;
      const token = await ask.signIn();
      if (!screen.isCurrent()) return;
      signInButton.disabled = false;
      if (!token) return;
      api.setLoginToken(token);
      starts.drop();
      await context.boot(selected ? { select: selected } : {});
    };
  }

  const polling = poll(api, LIST_POLL_MS, (now, _round, askedAt) => {
    if (busy) return false;
    if (now.order.state === 'open') {
      // A refusal of another tab, or the webhook of one that the customer saw before.
      if (now.attempt?.id === attemptId && askedAt > knownAt) known = refusalOf(now.attempt);
      return false;
    }
    context.route(now);
    return true;
  });
  screen.onLeave(() => polling.stop());

  // Card fields of an open payment come back after a reload. A voucher does not: the customer
  // came here to choose again.
  const start = active?.start ?? null;
  const resumable =
    start && !isNextStep(start) && start.kind !== 'card_action' && !isInFlight(active);
  const resume = active && resumable && rows.has(active.method) ? active : null;
  const wanted = list.select && rows.has(list.select) ? list.select : null;
  const only = ordered.length === 1 && !list.hold ? ordered[0]!.method : null;
  const first = wanted ?? resume?.method ?? only;
  if (first) {
    radios.get(first)!.checked = true;
    select(first, resume?.method === first ? start : null);
  }
  if (list.error) error.textContent = list.error;
}
