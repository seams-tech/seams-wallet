import { expect, test } from '@playwright/test';
import { getWalletServiceHtml } from '../../packages/mpc-wallet/src/SeamsWeb/walletIframe/client/html';
import { assertGatewayAllowed } from '../../packages/mpc-wallet/src/SeamsWeb/walletIframe/shared/gatewayPin';

// The operator pins the Gateway in the wallet document. A page that embeds the document cannot
// send the owner's proofs to a server of its own.

/** The wallet document, as far as the pin reads it. */
function pageOf(html: string): ParentNode {
  const pin = html.match(/<meta name="seams-gateway-origin" content="([^"]*)" \/>/)?.[1];
  const element = pin === undefined ? null : { getAttribute: () => pin };
  return { querySelector: () => element } as unknown as ParentNode;
}

test('a pinned wallet document refuses each other Gateway', () => {
  const page = pageOf(getWalletServiceHtml('/sdk', 'runtime', 'https://api.example.test/'));
  for (const request of [
    { relayUrl: 'https://api.example.test' },
    { relayUrl: 'https://api.example.test/v1' },
    { walletId: 'wallet-1' },
    undefined,
  ]) {
    expect(() => assertGatewayAllowed(page, request)).not.toThrow();
  }
  for (const relayUrl of [
    'https://api.example.test.evil.test',
    'http://api.example.test',
    'https://evil.test',
    'not a url',
    '',
  ]) {
    expect(() => assertGatewayAllowed(page, { relayUrl })).toThrow();
  }
});

test('a document with no pin takes the Gateway of the page', () => {
  const page = pageOf(getWalletServiceHtml('/sdk'));
  expect(() => assertGatewayAllowed(page, { relayUrl: 'https://any.test' })).not.toThrow();
});
