import type { CspStylesheetManager } from '@/core/browser/walletIframe/csp-stylesheet';

type CardBehaviorDependencies = {
  readonly element: HTMLElement;
  readonly styles: CspStylesheetManager;
  /** The view takes neither Back nor Close now. */
  readonly locked: () => boolean;
  readonly escapeGoesBack: () => boolean;
  readonly onBack: () => void;
  /** Escape while the card has the focus. */
  readonly onEscape: () => void;
};

/** What each wallet card does: its height follows its view, and it keeps the keyboard focus. */
export class CardBehavior {
  private previouslyFocusedElement: HTMLElement | null = null;
  private shouldFocusInitialControl = true;
  private contentResizeObserver: ResizeObserver | null = null;
  private contentHeightFrame: number | null = null;

  constructor(private readonly deps: CardBehaviorDependencies) {}

  attach(): void {
    const active = document.activeElement;
    if (active instanceof HTMLElement && !this.deps.element.contains(active)) {
      this.previouslyFocusedElement = active;
    }
    document.addEventListener('keydown', this.onKeyDown, true);
  }

  /** The first draw of the card focuses its first control. */
  focusFirst(): void {
    if (this.shouldFocusInitialControl) this.focusInitialControl();
  }

  followHeight(): void {
    this.observeContentSize();
    this.queueContentHeightSync();
  }

  detach(): void {
    this.contentResizeObserver?.disconnect();
    this.contentResizeObserver = null;
    if (this.contentHeightFrame !== null) cancelAnimationFrame(this.contentHeightFrame);
    this.contentHeightFrame = null;
    window.removeEventListener('resize', this.queueContentHeightSync);
    document.removeEventListener('keydown', this.onKeyDown, true);
    this.deps.styles.deleteDynamicRule(this.deps.element.id + '-height');
    this.restoreFocus();
  }

  private observeContentSize(): void {
    if (this.contentResizeObserver) return;
    const sizer = this.deps.element.querySelector<HTMLElement>('.seams-content-sizer');
    if (!sizer) return;
    this.contentResizeObserver = new ResizeObserver(this.queueContentHeightSync);
    this.contentResizeObserver.observe(sizer);
    window.addEventListener('resize', this.queueContentHeightSync);
  }

  private readonly queueContentHeightSync = (): void => {
    if (this.contentHeightFrame !== null) cancelAnimationFrame(this.contentHeightFrame);
    this.contentHeightFrame = requestAnimationFrame(this.syncContentHeight);
  };

  private readonly syncContentHeight = (): void => {
    this.contentHeightFrame = null;
    const switcher = this.deps.element.querySelector<HTMLElement>('.seams-content-switcher');
    const sizer = this.deps.element.querySelector<HTMLElement>('.seams-content-sizer');
    if (!switcher || !sizer) return;
    // A hidden menu measures zero. Keeping its last height lets it return at its
    // own size instead of growing again from the minimum.
    if (this.deps.element.hidden) return;
    this.deps.styles.setDynamicDeclarations(
      this.deps.element.id + '-height',
      '#' + this.deps.element.id + ' .seams-content-switcher',
      { height: sizer.scrollHeight + 'px' },
    );
  };

  private focusInitialControl(): void {
    if (!this.deps.element.isConnected || !this.shouldFocusInitialControl) return;
    this.shouldFocusInitialControl = false;
    const activeElement = document.activeElement;
    if (activeElement instanceof HTMLElement && this.deps.element.contains(activeElement)) return;
    this.deps.element
      .querySelector<HTMLElement>('[data-auth-menu-input], [data-auth-menu-primary]')
      ?.focus();
  }

  private restoreFocus(): void {
    const target = this.previouslyFocusedElement;
    this.previouslyFocusedElement = null;
    if (!target?.isConnected) return;
    target.focus();
  }

  /** Tab stays inside the card. */
  readonly onKeydown = (event: KeyboardEvent): void => {
    if (event.key === 'Escape') {
      event.preventDefault();
      if (!this.deps.locked()) this.deps.onEscape();
      return;
    }
    if (event.key !== 'Tab') return;
    const focusable = this.focusableElements();
    if (focusable.length === 0) return;
    const active = document.activeElement;
    const activeIndex = focusable.indexOf(active instanceof HTMLElement ? active : focusable[0]);
    if (event.shiftKey && activeIndex <= 0) {
      event.preventDefault();
      focusable[focusable.length - 1]?.focus();
    } else if (!event.shiftKey && activeIndex === focusable.length - 1) {
      event.preventDefault();
      focusable[0]?.focus();
    }
  };

  private focusableElements(): HTMLElement[] {
    return Array.from(
      this.deps.element.querySelectorAll<HTMLElement>(
        'button, input, select, textarea, summary, a[href], [tabindex]:not([tabindex="-1"])',
      ),
    ).filter(isAvailableControl);
  }

  /**
   * Escape backs out of the in-progress views the back arrow already serves.
   * The host dialog is opened non-modally, so it never receives the UA's
   * `cancel` event — without this the key does nothing while a ceremony is
   * pending. Deliberately scoped to those views: from the menu itself Escape
   * belongs to the embedding page, not to us.
   */
  private readonly onKeyDown = (event: KeyboardEvent): void => {
    if (event.key !== 'Escape' || event.defaultPrevented) return;
    if (!this.deps.escapeGoesBack()) return;
    event.preventDefault();
    event.stopPropagation();
    if (!this.deps.locked()) this.deps.onBack();
  };
}

function isAvailableControl(element: HTMLElement): boolean {
  return !element.matches(':disabled') && element.getClientRects().length > 0;
}
