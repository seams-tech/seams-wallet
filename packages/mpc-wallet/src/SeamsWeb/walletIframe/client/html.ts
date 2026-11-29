// Helper to generate a minimal wallet service HTML. This allows hosting
// a service page at `${walletOrigin}${servicePath}` without copying files.
// Serve the returned string as text/html from your server route. `@seams/host` publishes it as
// `/wallet-origin-html`, so its imports are relative: the host build has no `@/` alias.

import { WALLET_GATEWAY_META } from '../shared/gatewayPin';
import { sanitizeSdkBasePath, escapeHtmlAttribute } from '../sanitization';
import {
  normalizeWalletHostVariant,
  walletHostScriptFileForVariant,
  type WalletHostVariant,
} from '../../../core/browser/walletIframe/hostVariant';

export function getWalletServiceHtml(
  sdkBasePath: string = '/sdk',
  walletHostVariant: WalletHostVariant = 'runtime',
  /** The only Gateway that this document talks to. Without it the app page names the Gateway. */
  gatewayOrigin?: string,
): string {
  const sanitizedBasePath = sanitizeSdkBasePath(sdkBasePath);
  const hostScriptFile = walletHostScriptFileForVariant(
    normalizeWalletHostVariant(walletHostVariant),
  );
  // Serve bundles directly under `${sdkBasePath}/*` for uniform dev/prod
  const serviceHostPath = `${sanitizedBasePath}/${hostScriptFile}`;
  const escapedPath = escapeHtmlAttribute(serviceHostPath);
  const pin = gatewayOrigin
    ? `
    <meta name="${WALLET_GATEWAY_META}" content="${escapeHtmlAttribute(new URL(gatewayOrigin).origin)}" />`
    : '';
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />${pin}
    <title>Seams Wallet Service</title>
  </head>
  <body>
    <script type="module" src="${escapedPath}"></script>
  </body>
</html>`;
}
