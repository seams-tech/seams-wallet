import { isPlainObject } from '@shared/utils/validation';

// The app page names the Gateway in its configuration. A page that names a server of its own could
// relay the owner's proofs to the real Gateway. So an operator can pin the Gateway in the wallet
// document, and the wallet then refuses each other one.

export const WALLET_GATEWAY_META = 'seams-gateway-origin';

/** Throws when the request names another Gateway than the pinned one. */
export function assertGatewayAllowed(page: ParentNode, request: unknown): void {
  const pin = page.querySelector(`meta[name="${WALLET_GATEWAY_META}"]`)?.getAttribute('content');
  const gatewayUrl = isPlainObject(request) ? request.relayUrl : undefined;
  if (!pin || gatewayUrl === undefined) return;
  if (new URL(String(gatewayUrl)).origin !== pin) {
    throw new Error('The wallet document does not allow this Gateway');
  }
}
