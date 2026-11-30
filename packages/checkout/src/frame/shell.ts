import type { CheckoutTheme, OpenMessage } from '../shared/protocol';
import type { FrameTexts } from './texts';
import { applyTheme, el, showRoot, type Child, type SendMessage } from './view';

/** One screen of the checkout. What an old screen started must not change the one after it. */
export type Screen = {
  isCurrent(): boolean;
  /** Runs when another screen replaces this one. */
  onLeave(work: () => void): void;
};

export type Shell = {
  /**
   * Replaces the screen. `focus` gets the focus when it is in the frame, so that a keyboard and
   * a screen reader continue on the new screen. `announce` is read to the customer.
   */
  show(
    children: readonly Child[],
    next?: { readonly focus?: HTMLElement | null; readonly announce?: string },
  ): Screen;
  /** The screen that is shown now. */
  current(): Pick<Screen, 'isCurrent'>;
  /** The visible status line of the current screen. */
  readonly status: HTMLElement;
  /** Gives the frame another theme, such as the project's theme under the page's. */
  theme(theme: CheckoutTheme): void;
};

/** The frame's title, its close button and its place for the screens. */
export function createShell(
  open: OpenMessage,
  texts: FrameTexts,
  send: SendMessage,
  close: () => void,
  /** The Escape key. While the provider takes the payment, it belongs to the provider's dialog. */
  escape: () => void,
): Shell {
  const modal = open.presentation === 'modal';
  const body = el('div');
  const status = el('p', {
    className: 'co-status',
    attrs: { role: 'status', 'aria-live': 'polite' },
  });
  // It stays in the document, so each new text is announced.
  const announcer = el('p', { className: 'co-hidden', attrs: { 'aria-live': 'polite' } });
  const root = el(
    'main',
    {
      className: 'co',
      lang: open.locale,
      attrs: { 'data-layout': open.layout, 'data-presentation': open.presentation },
    },
    el(
      'div',
      { className: 'co-head' },
      el('h1', { className: 'co-title', textContent: texts.title }),
      modal
        ? el('button', {
            className: 'co-close',
            type: 'button',
            textContent: '×',
            attrs: { 'aria-label': texts.close },
            onclick: close,
          })
        : null,
    ),
    body,
    status,
    announcer,
  );
  document.title = texts.title;
  showRoot(root, open, send);
  // The focus is inside the frame, so the page's dialog does not see the Escape key.
  if (modal) {
    document.addEventListener('keydown', (event) => {
      // Escape also ends the conversion of an input method, which is not a close.
      const composing = event.isComposing || event.keyCode === 229;
      if (event.key === 'Escape' && !event.defaultPrevented && !composing) escape();
    });
  }

  let current = 0;
  let leave: (() => void)[] = [];
  return {
    status,
    theme: (theme) => applyTheme(root, theme),
    current() {
      const own = current;
      return { isCurrent: () => own === current };
    },
    show(children, next = {}) {
      const own = ++current;
      const work = leave;
      leave = [];
      for (const end of work) end();
      const hadFocus = document.hasFocus();
      body.replaceChildren(...children.filter((child) => child !== null));
      status.textContent = '';
      announcer.textContent = next.announce ?? '';
      if (hadFocus) next.focus?.focus();
      return {
        isCurrent: () => own === current,
        onLeave(end) {
          if (own === current) leave.push(end);
          else end();
        },
      };
    },
  };
}
