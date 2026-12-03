import { iconElement, type CardIconName } from '../../../card-kit/src/icons';
import { CARD_SUCCESS_FADE_MS, CARD_SUCCESS_HOLD_MS } from '../../../card-kit/src/motion';
import {
  SEAMS_STANDARD_WORDMARK_PATH,
  SEAMS_WALLET_SITE_URL,
} from '../../../card-kit/src/wordmark';
import type { AuthMenuText } from '../shared/copy';
import type { MenuOptions } from '../shared/protocol';

// The auth menu: one Seams card in the account frame that shows one view at a time. It draws
// the same markup as the wallet's card, so the card kit's styles apply. A flow asks the menu for
// the user's choice and waits. The menu knows no route of the Auth Worker.

type Child = Node | string | null | false | undefined;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> & {
    readonly attrs?: Readonly<Record<string, string>>;
  } = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const { attrs, ...rest } = props;
  const element = Object.assign(document.createElement(tag), rest);
  for (const [name, value] of Object.entries(attrs ?? {})) element.setAttribute(name, value);
  element.append(...children.filter((child): child is Node | string => Boolean(child)));
  return element;
}

/** The user closed the menu, or the page closed its dialog. */
export class MenuClosedError extends Error {}

/** The ID of the card's element. The appearance rule and the height rule select it. */
export const CARD_ID = 'seams-auth-card';
const TITLE_ID = 'seams-auth-menu-title';

export type MenuView = {
  /** The name of the view in an error report. */
  readonly name: string;
  readonly title: string;
  /** The small line above the title. It is left out when it repeats the title. */
  readonly eyebrow?: string;
  readonly subtitle?: string;
  /**
   * `prompt`: the centred layout of a step with a back button, as the wallet's code view. The
   * eyebrow is left out.
   */
  readonly layout?: 'menu' | 'prompt';
  /** Shows the card's back button. */
  readonly onBack?: () => void;
  readonly content: readonly Child[];
};

type ButtonKind = 'primary' | 'plain' | 'quiet';

export class Menu {
  private readonly root: HTMLElement;
  private readonly origin: HTMLElement;
  private readonly closeButton: HTMLButtonElement;
  private readonly backButton: HTMLButtonElement;
  private readonly sizer = el('div', { className: 'seams-content-sizer' });
  private readonly footer: HTMLElement;
  private readonly footerText = el('span', {
    className: 'seams-auth-footer-text',
    attrs: { 'aria-hidden': 'true' },
  });
  private readonly alert = el('p', { className: 'sr-only', attrs: { role: 'alert' } });
  private viewName = '';
  private back: (() => void) | null = null;
  private closed: ((error: MenuClosedError) => void) | null = null;
  /** Called when the user presses the close button. The owner ends the open request. */
  onClose: () => void = () => {};

  constructor(
    /** The card's element, `.seams-wallet-ui.seams-auth-menu-surface`. */
    readonly surface: HTMLElement,
    readonly text: AuthMenuText,
    appHost: string,
    private readonly reportError: (detail: { code: string; message: string; view: string }) => void,
    /** Sets the height of the content switcher, so that the card eases to each view. */
    private readonly setSwitcherHeight: (heightCssPx: number) => void,
  ) {
    this.closeButton = this.chrome('close', text.closeCta, () => this.onClose());
    this.origin = el(
      'div',
      { className: 'seams-menu-origin' },
      iconElement('padlock'),
      ' ',
      el('span', { textContent: appHost }),
      this.closeButton,
    );
    this.backButton = el(
      'button',
      {
        className: 'seams-back-button',
        type: 'button',
        attrs: { 'aria-label': text.backCta },
      },
      iconElement('back'),
    );
    this.backButton.addEventListener('click', () => this.back?.());
    const wordmark = el(
      'a',
      {
        className: 'seams-wordmark-link',
        href: SEAMS_WALLET_SITE_URL,
        target: '_blank',
        rel: 'noopener noreferrer',
      },
      wordmarkElement(),
    );
    this.footer = el(
      'div',
      { className: 'seams-auth-footer', attrs: { 'data-state': 'brand' } },
      el(
        'div',
        { className: 'seams-auth-footer-brand' },
        el('span', { textContent: text.securedBy }),
        ' ',
        wordmark,
      ),
      el('div', { className: 'seams-auth-footer-notice' }, iconElement('alert'), this.footerText),
      this.alert,
    );
    this.root = el(
      'div',
      {
        className: 'seams-signup-menu-root auth-menu-root',
        tabIndex: -1,
        attrs: { 'aria-labelledby': TITLE_ID },
      },
      this.origin,
      el(
        'div',
        { className: 'seams-content-switcher' },
        this.backButton,
        el('div', { className: 'seams-content-area' }, this.sizer),
      ),
      this.footer,
    );
    this.setState({ waiting: false, otpPrompt: false });
    this.surface.hidden = true;
    this.surface.append(this.root);
    new ResizeObserver(() => {
      if (!this.surface.hidden) this.setSwitcherHeight(this.sizer.scrollHeight);
    }).observe(this.sizer);
  }

  /** A card in the app's page has no close button. A card in a dialog has one. */
  setInPage(inPage: boolean): void {
    this.closeButton.hidden = inPage;
  }

  /** Ends the open view: its `ask` rejects with MenuClosedError. */
  cancelView(): void {
    this.closed?.(new MenuClosedError());
    this.closed = null;
  }

  hide(): void {
    this.surface.hidden = true;
  }

  private chrome(kind: 'close', label: string, onClick: () => void): HTMLButtonElement {
    const button = el(
      'button',
      {
        className: `seams-menu-chrome is-${kind}`,
        type: 'button',
        title: label,
        attrs: { 'aria-label': label, 'data-auth-menu-chrome': kind },
      },
      iconElement(kind),
    );
    button.addEventListener('click', onClick);
    return button;
  }

  private setState(state: {
    readonly waiting: boolean;
    readonly otpPrompt: boolean;
    readonly success?: 'shown' | 'leaving';
  }): void {
    const { dataset } = this.root;
    dataset.waiting = String(state.waiting);
    dataset.otpPrompt = String(state.otpPrompt);
    dataset.scanDevice = 'false';
    dataset.registrationPrompt = 'false';
    dataset.recovery = 'false';
    if (state.success) dataset.success = state.success;
    else delete dataset.success;
    this.root.setAttribute('aria-busy', String(state.waiting && !state.success));
  }

  private show(content: Node, state: Parameters<Menu['setState']>[0], back?: () => void): void {
    this.surface.hidden = false;
    this.setState(state);
    this.back = back ?? null;
    this.backButton.classList.toggle('is-visible', Boolean(back));
    this.backButton.disabled = !back;
    this.sizer.replaceChildren(content);
    this.setSwitcherHeight(this.sizer.scrollHeight);
  }

  private render(view: MenuView): void {
    this.viewName = view.name;
    this.surface.dataset.view = view.name;
    const title = el('div', {
      className: view.layout === 'prompt' ? 'seams-otp-title' : 'seams-title',
      id: TITLE_ID,
      textContent: view.title,
      attrs: { role: 'heading', 'aria-level': '1' },
    });
    const content = view.content.filter((child): child is Node | string => Boolean(child));
    if (view.layout === 'prompt') {
      this.show(
        el(
          'div',
          { className: 'seams-otp-prompt', attrs: { 'aria-live': 'polite' } },
          el(
            'div',
            { className: 'seams-otp-prompt-copy' },
            title,
            view.subtitle &&
              el('p', { className: 'seams-otp-description', textContent: view.subtitle }),
          ),
          ...content,
        ),
        { waiting: false, otpPrompt: true },
        view.onBack,
      );
    } else {
      const eyebrow = view.eyebrow && view.eyebrow !== view.title ? view.eyebrow : '';
      this.show(
        el(
          'div',
          { className: 'seams-signin-menu' },
          el(
            'div',
            { className: 'seams-menu-header' },
            eyebrow && el('div', { className: 'seams-menu-eyebrow', textContent: eyebrow }),
            title,
            view.subtitle && el('div', { className: 'seams-subhead', textContent: view.subtitle }),
          ),
          el('fieldset', { className: 'seams-connection-controls' }, ...content),
        ),
        { waiting: false, otpPrompt: false },
        view.onBack,
      );
    }
    this.sizer.querySelector<HTMLElement>('[autofocus]')?.focus();
  }

  /** Shows an error in the footer of the open view and reports its raw text to the app page. */
  showError(code: string, shown: string, raw = shown): void {
    this.footer.dataset.state = 'notice';
    this.footerText.textContent = shown;
    this.footerText.title = shown;
    this.alert.textContent = shown;
    this.reportError({ code, message: raw, view: this.viewName });
  }

  private clearError(): void {
    // The text stays while the strip fades back to the brand line.
    this.footer.dataset.state = 'brand';
    this.alert.textContent = '';
  }

  private setBusy(busy: boolean): void {
    for (const control of this.sizer.querySelectorAll<HTMLButtonElement | HTMLInputElement>(
      'button, input',
    )) {
      control.disabled = busy;
    }
  }

  /** Shows a view and waits for one choice of the user. The error of the last step stays. */
  ask<Choice>(build: (choose: (choice: Choice) => void) => MenuView): Promise<Choice> {
    return new Promise<Choice>((resolve, reject) => {
      this.closed = reject;
      this.render(
        build((choice) => {
          this.clearError();
          this.setBusy(true);
          resolve(choice);
        }),
      );
      this.setBusy(false);
    });
  }

  /** The waiting view. A passkey wait shows the ring and asks for the prompt of the device. */
  wait(kind: 'passkey' | 'busy'): void {
    const message = el(
      'div',
      { className: 'seams-waiting-message' },
      el('span', {
        className: 'seams-waiting-text',
        textContent: kind === 'passkey' ? this.text.passkeyWaiting : this.text.working,
      }),
      kind === 'passkey' &&
        el('span', {
          className: 'seams-passkey-instruction',
          textContent: this.text.passkeyInstruction,
        }),
    );
    this.show(
      el(
        'div',
        { className: 'seams-waiting', attrs: { role: 'status', 'aria-live': 'polite' } },
        kind === 'passkey' &&
          el(
            'span',
            {
              className: 'seams-passkey-prompt',
              attrs: { role: 'img', 'aria-label': this.text.passkeyLabel },
            },
            iconElement('passkeyRing'),
          ),
        message,
        kind === 'busy' &&
          el('div', { className: 'seams-spinner', attrs: { 'aria-label': this.text.working } }),
      ),
      { waiting: true, otpPrompt: false },
    );
  }

  /** The success view: the ring closes into a check, holds, and the card fades out. */
  async succeed(headline: string): Promise<void> {
    this.clearError();
    this.show(
      el(
        'div',
        {
          className: 'seams-waiting seams-success',
          attrs: { role: 'status', 'aria-live': 'polite' },
        },
        el(
          'span',
          { className: 'seams-passkey-prompt seams-success-prompt' },
          iconElement('passkeySuccess'),
        ),
        el(
          'div',
          { className: 'seams-waiting-message seams-success-message' },
          el('span', { className: 'seams-waiting-text', textContent: headline }),
        ),
      ),
      { waiting: true, otpPrompt: false, success: 'shown' },
    );
    await delay(CARD_SUCCESS_HOLD_MS);
    this.setState({ waiting: true, otpPrompt: false, success: 'leaving' });
    await delay(CARD_SUCCESS_FADE_MS);
  }

  button(
    label: string,
    onClick: () => void,
    kind: ButtonKind = 'plain',
    icon?: CardIconName,
  ): HTMLButtonElement {
    const quiet = kind === 'quiet';
    const button = el(
      'button',
      {
        className: quiet
          ? 'seams-otp-resend'
          : `seams-auth-method-btn${kind === 'primary' ? ' seams-auth-method-btn-primary' : ''}`,
        type: 'button',
        attrs: kind === 'primary' ? { 'data-auth-menu-primary': '' } : {},
      },
      icon && iconElement(icon),
      quiet ? label : el('span', { textContent: label }),
    );
    button.addEventListener('click', onClick);
    return button;
  }

  /** The column of method buttons. */
  methods(...buttons: Child[]): HTMLElement {
    return el('div', { className: 'seams-auth-methods' }, ...buttons);
  }

  /** "Don't have an account? Create an account": the switch to the other intent. */
  intentSwitch(prompt: string, action: string, onClick: () => void): HTMLElement {
    const button = el('button', { type: 'button', textContent: action });
    button.addEventListener('click', onClick);
    return el(
      'div',
      { className: 'seams-auth-intent-switch' },
      el('span', { textContent: prompt }),
      ' ',
      button,
    );
  }

  /** The app's rows, as the wallet draws its recovery rows. */
  options(options: MenuOptions, onChoose: (id: string) => void): HTMLElement {
    const rows = el(
      'div',
      { className: 'seams-menu-options' },
      ...options.items.map((item) => {
        const row = el(
          'button',
          {
            className: 'seams-menu-option',
            type: 'button',
            attrs: { 'data-menu-option': item.id },
          },
          item.icon &&
            el(
              'span',
              { className: 'seams-menu-option-icon' },
              iconElement(item.icon === 'link_device' ? 'linkDevice' : 'recovery'),
            ),
          el(
            'span',
            { className: 'seams-menu-option-text' },
            item.title,
            item.detail && el('small', { textContent: item.detail }),
          ),
          iconElement('chevron'),
        );
        row.addEventListener('click', () => onChoose(item.id));
        return row;
      }),
    );
    if (options.display === 'expanded') {
      return el(
        'section',
        {},
        el('div', { className: 'seams-menu-options-label', textContent: options.label }),
        rows,
      );
    }
    return el(
      'details',
      { className: 'seams-menu-expander' },
      el('summary', {}, options.label, iconElement('chevron')),
      rows,
    );
  }

  /** A form with one field and one button. It gives the trimmed value of the field. */
  form(input: {
    readonly label: string;
    readonly cta: string;
    readonly field: Partial<HTMLInputElement>;
    readonly onSubmit: (value: string) => void;
  }): HTMLFormElement {
    const id = `seams-auth-field-${input.field.name ?? 'value'}`;
    const field = el('input', { className: 'seams-input', id, required: true, ...input.field });
    const form = el(
      'form',
      { className: 'seams-auth-methods', noValidate: false },
      el('label', { className: 'seams-field-label', htmlFor: id, textContent: input.label }),
      el(
        'div',
        { className: 'seams-passkey-row' },
        el(
          'div',
          { className: 'seams-input-pill' },
          el('div', { className: 'seams-input-wrap' }, field),
        ),
      ),
      el(
        'button',
        {
          className: 'seams-auth-method-btn seams-auth-method-btn-primary',
          type: 'submit',
          attrs: { 'data-auth-menu-primary': '' },
        },
        el('span', { textContent: input.cta }),
      ),
    );
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      if (field.value.trim()) input.onSubmit(field.value.trim());
    });
    return form;
  }

  /** The 6-digit code: one transparent input over six slots, as the wallet draws it. */
  codeForm(input: {
    readonly label: string;
    readonly cta: string;
    readonly onSubmit: (code: string) => void;
  }): HTMLFormElement {
    const id = 'seams-auth-email-code';
    const slots = el('div', { className: 'seams-otp-slots', attrs: { 'aria-hidden': 'true' } });
    const field = el('input', {
      className: 'seams-otp-input',
      id,
      type: 'text',
      inputMode: 'numeric',
      autocomplete: 'one-time-code',
      pattern: '[0-9]{6}',
      maxLength: 6,
      required: true,
      autofocus: true,
      attrs: { 'data-auth-menu-input': '' },
    });
    const drawSlots = (): void => {
      const digits = field.value.replace(/\D/g, '').slice(0, 6);
      if (digits !== field.value) field.value = digits;
      slots.replaceChildren(
        ...digits
          .padEnd(6, ' ')
          .split('')
          .map((digit) =>
            el('span', {
              className: `seams-otp-slot${digit.trim() ? ' is-filled' : ''}`,
              textContent: digit,
            }),
          ),
      );
    };
    field.addEventListener('input', drawSlots);
    drawSlots();
    const form = el(
      'form',
      { className: 'seams-otp-code-form' },
      el('label', { className: 'seams-field-label', htmlFor: id, textContent: input.label }),
      el('div', { className: 'seams-otp-code-field' }, field, slots),
      el(
        'button',
        {
          className: 'seams-auth-method-btn seams-auth-method-btn-primary',
          type: 'submit',
          attrs: { 'data-auth-menu-primary': '' },
        },
        el('span', { textContent: input.cta }),
      ),
    );
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      if (field.value.length === 6) input.onSubmit(field.value);
    });
    return form;
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function wordmarkElement(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', 'seams-receipt-wordmark');
  svg.setAttribute('viewBox', '0 0 1428 285');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'seams');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', SEAMS_STANDARD_WORDMARK_PATH);
  path.setAttribute('stroke', 'none');
  path.setAttribute('fill', 'currentColor');
  path.setAttribute('fill-rule', 'evenodd');
  svg.append(path);
  return svg;
}
