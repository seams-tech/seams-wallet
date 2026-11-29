import { acceptFrameConnection } from '../../../frame-kit/src/index';
import { CHECKOUT_PROTOCOL, parseOpenMessage } from '../shared/protocol';
import { runCheckout } from './checkout';
import { runHeadless } from './headless';
import { FRAME_CSS } from './styles';
import { textsFor } from './texts';
import { el } from './view';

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
