import { render, type ComponentChildren } from 'preact';
import type { AppearanceConfig } from '@/core/types/seams';
import { withWalletLocale } from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import {
  createCspStylesheetManager,
  getDefaultCspNonce,
  type CspStylesheetManager,
} from '@/core/browser/walletIframe/csp-stylesheet';
import { appearanceTokenCssRule } from '@/core/signingEngine/uiConfirm/ui/appearance-token-vars';

const documentStyles = new WeakMap<Document, CspStylesheetManager>();
let nextCardId = 0;

function cardStyles(document: Document): CspStylesheetManager {
  let styles = documentStyles.get(document);
  if (!styles) {
    styles = createCspStylesheetManager({
      doc: document,
      baseCss: '',
      dynamicStyleDataAttr: 'data-seams-auth-menu-dynamic',
      nonce: getDefaultCspNonce,
    });
    documentStyles.set(document, styles);
  }
  return styles;
}

/** The element of a wallet card in the document of the wallet host. */
export class WalletCardMount {
  readonly element: HTMLElement;
  readonly styles: CspStylesheetManager;
  private disposed = false;

  constructor(
    parent: HTMLElement,
    className: string,
    /** The page cancelled the request that shows the card. */
    private readonly onCancel: () => void,
  ) {
    const document = parent.ownerDocument;
    this.styles = cardStyles(document);
    this.element = document.createElement('div');
    this.element.className = `seams-wallet-ui ${className}`;
    this.element.id = `seams-auth-menu-${++nextCardId}`;
    // The host's generic PM_CANCEL boundary can dismiss the card without loading a renderer.
    this.element.addEventListener('cancel', this.onCancel);
    parent.appendChild(this.element);
  }

  draw(appearance: AppearanceConfig, content: ComponentChildren): void {
    if (this.disposed) return;
    this.element.lang = appearance.locale ?? 'en';
    this.element.dataset.theme = appearance.theme.mode;
    this.styles.setDynamicRule(
      this.element.id + '-appearance',
      appearanceTokenCssRule(this.element.id, appearance),
    );
    render(withWalletLocale(appearance.locale ?? 'en', content), this.element);
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.element.removeEventListener('cancel', this.onCancel);
    render(null, this.element);
    this.styles.deleteDynamicRule(this.element.id + '-appearance');
    this.element.remove();
  }
}
