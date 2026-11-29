import { expect, test, type Page } from '@playwright/test';
import { build } from 'esbuild';
import path from 'node:path';
import { checkoutProofCheck } from '../../packages/host/src/checkoutService';
import { ACCOUNT_ORIGIN, APP_ORIGIN, openAuthApp, type AuthApp } from '../auth/browserHarness';
import { GOOD_CARD, openShop } from './browser';
import { FakeProvider, fakeRail } from './fakeRail';
import { openCheckout, type TestCheckout } from './harness';

// The real login and the real checkout in one page: the auth client, the account frame and the
// Auth Worker with the checkout SDK, frame and Worker. Only the payment provider is a fake.

const root = path.resolve(import.meta.dirname, '../..');
let auth: AuthApp;
let checkout: TestCheckout;
let cards: FakeProvider;

declare global {
  // The result of the checkout of this test.
  var realAuthResult: string | undefined;
}

// Chromium only: the passkey is a virtual authenticator of the DevTools protocol.
test.skip(({ browserName }) => browserName !== 'chromium');

test.afterEach(async () => {
  await checkout.close();
  await auth.close();
});

async function openPage(page: Page): Promise<void> {
  auth = await openAuthApp(page);
  cards = new FakeProvider();
  checkout = await openCheckout({
    rails: [fakeRail(cards)],
    // The key set of the real Auth Worker.
    fetch: (url) => (url.startsWith(ACCOUNT_ORIGIN) ? auth.worker.handler(new Request(url)) : null),
    proofs: checkoutProofCheck,
    shopOrigin: APP_ORIGIN,
  });
  // The real Auth Worker signs with the time of now.
  checkout.clock.nowMs = Date.now();
  await checkout.setUp({ card: 'fake' }, undefined, {
    identity: {
      issuer: ACCOUNT_ORIGIN,
      jwksUrl: `${ACCOUNT_ORIGIN}/.well-known/jwks.json`,
      audience: 'project-1',
      tokenType: 'seams-login+jwt',
    },
  });
  const bundle = await build({
    stdin: {
      contents: `
        import { createCheckout } from './packages/checkout/src/client/index';
        import { createStageDialog } from './packages/frame-kit/src/index';
        globalThis.openReal = (clientToken, shared) => {
          const { createSeamsAuth, passkey } = globalThis.seamsAuthClient;
          const stageHost = shared ? (globalThis.sharedDialog ??= createStageDialog()) : undefined;
          const identity = (globalThis.realAuth ??= createSeamsAuth({
            accountOrigin: '${ACCOUNT_ORIGIN}', publishableKey: 'pk_test_auth_1',
            environmentId: 'project-1:production', methods: [passkey()],
            ...(stageHost ? { stageHost } : {}),
          }));
          const checkout = createCheckout({
            checkoutOrigin: 'https://checkout.example.test', publishableKey: 'pk_project_1', identity,
            ...(stageHost ? { stageHost } : {}),
          });
          globalThis.realAuthResult = undefined;
          void checkout.open({ clientToken }).then((result) => { globalThis.realAuthResult = result.kind; });
        };`,
      resolveDir: root,
      loader: 'ts',
    },
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    tsconfig: path.join(root, 'packages/checkout/tsconfig.json'),
  });
  await page.route(`${APP_ORIGIN}/real.js`, (route) =>
    route.fulfill({
      status: 200,
      contentType: 'text/javascript',
      body: bundle.outputFiles[0]!.text,
    }),
  );
  await openShop(
    page,
    { ...checkout, provider: cards },
    { frameAncestors: [APP_ORIGIN], opensPage: false },
  );
  await page.addScriptTag({ type: 'module', url: '/real.js' });
  await page.waitForFunction(() => 'openReal' in globalThis);
}

const open = (page: Page, clientToken: string, shared: boolean) =>
  page.evaluate(
    ([token, share]) =>
      (globalThis as unknown as { openReal(t: string, s: boolean): void }).openReal(token, share),
    [clientToken, shared] as const,
  );

for (const shared of [false, true]) {
  test(`a customer makes a passkey from the checkout, saves a card and pays in one tap (${shared ? 'one shared dialog' : 'two dialogs'})`, async ({
    page,
  }) => {
    await openPage(page);
    const frame = page.frameLocator('iframe[title="Checkout"]');

    const first = (await checkout.createOrder({ reference: 'first' })).body;
    await open(page, first.clientToken, shared);
    await frame.getByRole('button', { name: 'Sign in for saved cards and order history' }).click();
    await signUp(page);
    await expect(frame.getByText(/^Signed in/)).toBeVisible();
    await frame.getByLabel('Save this card for next time').check();
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await frame.getByRole('button', { name: /^Pay ¥/ }).click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    await frame.getByRole('button', { name: 'Done' }).click();
    await expect.poll(() => page.evaluate(() => globalThis.realAuthResult)).toBe('paid');

    const second = (await checkout.createOrder({ reference: 'second' })).body;
    await open(page, second.clientToken, shared);
    await frame.getByRole('button', { name: /^Pay with Visa ending/ }).click();
    await approve(page);
    // The checkout is on screen again, and it waits for the webhook.
    await expect(frame.getByRole('heading', { name: 'Confirming your payment' })).toBeVisible();
    await checkout.webhook(cards.last.ref, 'fake', cards);
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    expect((await checkout.getOrder(second.id)).state).toBe('paid');
    expect(cards.last.attempt.customer?.savedCard).toBeTruthy();
  });
}

/** The account frame that is on screen. Auth makes one for each dialog that it uses. */
function accountFrame(page: Page) {
  return page.frameLocator('iframe[src^="http://localhost:4611/account/"]:visible');
}

async function signUp(page: Page): Promise<void> {
  await accountFrame(page)
    .getByRole('button', { name: 'Create an account with a passkey' })
    .click();
}

async function approve(page: Page): Promise<void> {
  await accountFrame(page)
    .getByRole('button', { name: /passkey/i })
    .click();
}
