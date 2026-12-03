import authMenuCss from '../../../card-kit/src/styles/auth-menu.css';
import menuViewCss from '../../../card-kit/src/styles/menu-view.css';
import { cardThemeCss } from '../../../card-kit/src/themeCss';

/**
 * The styles of the account frame: the Seams card of the card kit, its default tokens, and the
 * frame's own rules. The page's dialog clips the frame to the card's radius and draws its shadow.
 */
const FRAME_CSS = `
html, body { margin: 0; padding: 0; background: transparent; }
/* The code form only groups its controls. They lay out as the wallet's code view does. */
.seams-otp-code-form { display: contents; }
.surface[hidden] { display: none; }
`;

export const ACCOUNT_FRAME_CSS = [cardThemeCss(), authMenuCss, menuViewCss, FRAME_CSS].join('\n');
