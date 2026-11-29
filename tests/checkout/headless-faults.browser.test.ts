import { expect, test, type Page } from '@playwright/test';
import { DECLINED_CARD, GOOD_CARD } from './browser';
import { CHECKOUT_ORIGIN, PUBLISHABLE_KEY, type TestCheckout } from './harness';
import { cardShop, mixedShop } from './shops';

let checkout: TestCheckout | null = null;
test.afterEach(async () => {
  await checkout?.close();
  checkout = null;
});

const frameOf = (page: Page) => page.frameLocator('iframe[title="Checkout"]');
const events = (page: Page) => page.evaluate(() => globalThis.headlessSeen.events);
const result = (page: Page) => page.evaluate(() => globalThis.checkoutDone);
const paid = { kind: 'status', status: 'paid' };

/** Opens a headless checkout. `first` runs at once, before the frame is ready. */
async function openHeadless(
  page: Page,
  clientToken: string,
  first: { readonly select?: string; readonly pay?: boolean } = {},
): Promise<void> {
  await page.evaluate(
    ({ config, token, commands }) => {
      const client = globalThis.checkoutClient.createCheckout(config);
      const element = document.getElementById('inline')!;
      const seen: typeof globalThis.headlessSeen = { ready: null, events: [] };
      globalThis.headlessSeen = seen;
      globalThis.headless = client.headless(element, { clientToken: token });
      globalThis.headless.on((event) => seen.events.push(event));
      globalThis.checkoutDone = undefined;
      void globalThis.headless.ready.then(
        (ready) => (seen.ready = ready),
        (error: Error) => seen.events.push(`not ready: ${error.message}`),
      );
      void globalThis.headless.result.then((done) => (globalThis.checkoutDone = done.kind));
      if (commands.select) globalThis.headless.select(commands.select as 'card');
      if (commands.pay) globalThis.headless.pay();
    },
    {
      config: { checkoutOrigin: CHECKOUT_ORIGIN, publishableKey: PUBLISHABLE_KEY },
      token: clientToken,
      commands: first,
    },
  );
}

test('a select before the frame is ready is not lost', async ({ page }) => {
  const shop = await cardShop(page);
  ({ checkout } = shop);
  await openHeadless(page, shop.order.clientToken, { select: 'card' });
  await frameOf(page).getByLabel('Card number').fill(GOOD_CARD);
  await page.evaluate(() => globalThis.headless.pay());
  await expect.poll(() => result(page)).toBe('paid');
});

test('two selects mount one form, and two pays make one payment', async ({ page }) => {
  const shop = await cardShop(page);
  ({ checkout } = shop);
  const confirmed: string[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/fake/confirm')) confirmed.push(request.url());
  });
  await openHeadless(page, shop.order.clientToken);
  await page.evaluate(() => {
    globalThis.headless.select('card');
    globalThis.headless.select('card');
  });
  const input = frameOf(page).getByLabel('Card number');
  await expect(input).toHaveCount(1);
  await input.fill(GOOD_CARD);
  await page.evaluate(() => {
    globalThis.headless.pay();
    globalThis.headless.pay();
  });
  await expect.poll(() => result(page)).toBe('paid');
  expect(confirmed).toHaveLength(1);
});

test('a late event after a refusal ends the checkout', async ({ page }) => {
  const shop = await cardShop(page);
  ({ checkout } = shop);
  const { provider } = shop;
  await openHeadless(page, shop.order.clientToken, { select: 'card' });
  const input = frameOf(page).getByLabel('Card number');
  await input.fill(DECLINED_CARD);
  await page.evaluate(() => globalThis.headless.pay());
  await expect
    .poll(() => events(page))
    .toContainEqual({ kind: 'error', code: 'declined', message: 'Your card was declined.' });
  await page.route('https://api.stripe.com/fake/confirm', (route) => {
    provider.pay('fp_1');
    return route.fulfill({
      contentType: 'application/json',
      headers: { 'access-control-allow-origin': '*' },
      body: '{}',
    });
  });
  await input.fill(GOOD_CARD);
  await page.evaluate(() => globalThis.headless.pay());
  await page.waitForTimeout(3500);
  const declined = (await events(page)).filter(
    (event) => (event as { code?: string }).code === 'declined',
  );
  expect(declined).toHaveLength(1);
  provider.payments.get('fp_1')!.failure = null;
  await shop.checkout.webhook('fp_1', 'fake', provider);
  await expect.poll(() => result(page), { timeout: 15_000 }).toBe('paid');
});

test('KOMOJU: the event that comes after the return ends the checkout', async ({ page }) => {
  const shop = await cardShop(page, { cardFields: 'komoju' });
  ({ checkout } = shop);
  await page.route('https://komoju.com/fake/pay', (route) => {
    shop.provider.pay('fp_1');
    return route.fulfill({
      contentType: 'application/json',
      headers: { 'access-control-allow-origin': '*' },
      body: JSON.stringify({ redirect_url: `${CHECKOUT_ORIGIN}/return?session_id=fp_1` }),
    });
  });
  await openHeadless(page, shop.order.clientToken, { select: 'card' });
  await frameOf(page).getByLabel('Card number').fill(GOOD_CARD);
  await page.evaluate(() => globalThis.headless.pay());
  await page.waitForTimeout(2500);
  expect(await result(page)).toBeUndefined();
  await shop.checkout.webhook('fp_1', 'fake', shop.provider);
  await expect.poll(() => result(page), { timeout: 15_000 }).toBe('paid');
  expect(await events(page)).toContainEqual(paid);
});

test('a reload during a wallet payment follows it to the end', async ({ page }) => {
  const shop = await mixedShop(page);
  ({ checkout } = shop);
  await shop.checkout.start(shop.order.clientToken, { method: 'paypay' });
  await openHeadless(page, shop.order.clientToken);
  await expect
    .poll(() => events(page))
    .toContainEqual(expect.objectContaining({ kind: 'next_step', method: 'paypay' }));
  shop.japan.pay('fp_1');
  await shop.checkout.webhook('fp_1', 'fake2', shop.japan);
  await expect.poll(() => result(page), { timeout: 15_000 }).toBe('paid');
});

test('an order that is already paid is not ready, and the result says so', async ({ page }) => {
  const shop = await cardShop(page);
  ({ checkout } = shop);
  await shop.checkout.start(shop.order.clientToken, { method: 'card' });
  shop.provider.pay('fp_1');
  await shop.checkout.webhook('fp_1', 'fake', shop.provider);
  await openHeadless(page, shop.order.clientToken);
  await expect.poll(() => result(page)).toBe('paid');
  expect(await events(page)).toContainEqual('not ready: The order cannot be paid any more');
});

test('pay with no method says so', async ({ page }) => {
  const shop = await cardShop(page);
  ({ checkout } = shop);
  await openHeadless(page, shop.order.clientToken, { pay: true });
  await expect
    .poll(() => events(page))
    .toContainEqual({ kind: 'error', code: 'no_method', message: null });
});
