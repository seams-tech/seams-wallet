import { expect, test, type Page } from '@playwright/test';
import { DECLINED_CARD, GOOD_CARD, checkoutResult, openCheckoutInPage } from './browser';
import { CHECKOUT_ORIGIN, type TestCheckout } from './harness';
import { RailError } from '../../packages/checkout/src/worker/rails/rail';
import { cardShop, lateWebhooks, loginShop, mixedShop, shortLimits } from './shops';

// A provider answers the browser at once, and its webhook reaches the Worker later or never.

let checkout: TestCheckout | null = null;
test.afterEach(async () => {
  await checkout?.close();
  checkout = null;
});

const frameOf = (page: Page) => page.frameLocator('iframe[title="Checkout"]');
const open = (page: Page, order: { clientToken: string }, rest: Record<string, unknown> = {}) =>
  openCheckoutInPage(page, { clientToken: order.clientToken, ...rest });
const button = (page: Page, name: RegExp | string) => frameOf(page).getByRole('button', { name });
const radio = (page: Page, name: string) => frameOf(page).getByRole('radio', { name });
const cardInput = (page: Page) => frameOf(page).getByLabel('Card number');
const confirming = (page: Page) =>
  frameOf(page).getByRole('heading', { name: 'Confirming your payment' });
const receipt = (page: Page) => frameOf(page).getByRole('heading', { name: 'Payment complete' });
const alertOf = (page: Page) => frameOf(page).getByRole('alert');
const OTHER = 'Use another payment method';

async function payWith(page: Page, card: string): Promise<void> {
  await cardInput(page).fill(card);
  await button(page, /^Pay ¥/).click();
}

/** Counts the requests of the frame to a route. */
function requests(page: Page, path: string): { count: number } {
  const seen = { count: 0 };
  page.on('request', (request) => {
    if (request.url().startsWith(`${CHECKOUT_ORIGIN}${path}`)) seen.count += 1;
  });
  return seen;
}

test.describe('a refusal whose webhook is late', () => {
  /** The webhook of the first refusal comes after the frame showed it, and before the next card. */
  async function lateRefusal(page: Page, shop: Awaited<ReturnType<typeof cardShop>>) {
    await page.waitForTimeout(800);
    await shop.checkout.webhook('fp_1', 'fake', shop.provider);
  }

  for (const [name, cardFields] of [
    ['Stripe', 'stripe'],
    ['KOMOJU', 'komoju'],
  ] as const) {
    test(`${name}: the card after it is charged, and is not shown as declined`, async ({
      page,
    }) => {
      const shop = await cardShop(page, { cardFields });
      ({ checkout } = shop);
      await lateWebhooks(page, shop.provider);
      await open(page, shop.order);
      await payWith(page, DECLINED_CARD);
      await expect(alertOf(page)).toHaveText(/declined/);
      await lateRefusal(page, shop);
      await payWith(page, GOOD_CARD);
      await expect(confirming(page)).toBeVisible();
      // Long enough for the polls that would still see the first refusal.
      await page.waitForTimeout(4000);
      await expect(confirming(page)).toBeVisible();
      await shop.checkout.webhook('fp_1', 'fake', shop.provider);
      await expect(receipt(page)).toBeVisible();
    });
  }

  test('a poll that was asked before the refusal does not hide it', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await lateWebhooks(page, shop.provider);
    // The list asks before the customer pays, and the answer comes after the refusal.
    await page.route(
      `${CHECKOUT_ORIGIN}/checkout/session?cards=0`,
      async (route) => {
        const fulfill = route.fulfill.bind(route);
        route.fulfill = async (answer) => {
          await new Promise((resolve) => setTimeout(resolve, 4000));
          return fulfill(answer);
        };
        await route.fallback();
      },
      { times: 1 },
    );
    await open(page, shop.order);
    await cardInput(page).waitFor();
    await page.waitForRequest(/session\?cards=0$/, { timeout: 15_000 });
    await page.waitForTimeout(500);
    await payWith(page, DECLINED_CARD);
    await expect(alertOf(page)).toHaveText(/declined/);
    await page.waitForTimeout(4500);
    // The provider takes the next card, and answers no read.
    shop.provider.read = () => {
      throw new RailError('unavailable', 'no_answer', 'No answer');
    };
    await payWith(page, GOOD_CARD);
    await expect(confirming(page)).toBeVisible();
    await page.waitForTimeout(4000);
    expect(await confirming(page).isVisible()).toBe(true);
  });

  test('a refusal that the frame could not read is read before the next card', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await lateWebhooks(page, shop.provider);
    await open(page, shop.order);
    await cardInput(page).waitFor();
    const read = shop.provider.read.bind(shop.provider);
    const down = () => {
      throw new RailError('unavailable', 'no_answer', 'No answer');
    };
    shop.provider.read = down;
    await payWith(page, DECLINED_CARD);
    await expect(alertOf(page)).toHaveText(/declined/);
    // No card is sent while its answer could not be told from the refusal.
    await payWith(page, GOOD_CARD);
    await expect(alertOf(page)).toHaveText('The payment did not start. Try again.');
    expect(shop.provider.payments.get('fp_1')?.state).toBe('created');
    shop.provider.read = read;
    await shop.checkout.webhook('fp_1', 'fake', shop.provider);
    await payWith(page, GOOD_CARD);
    await expect(confirming(page)).toBeVisible();
    await page.waitForTimeout(4000);
    expect(await confirming(page).isVisible()).toBe(true);
  });

  test('a wallet button: the approval after it is charged', async ({ page }) => {
    const shop = await cardShop(page, { methods: ['apple_pay'] });
    ({ checkout } = shop);
    await lateWebhooks(page, shop.provider);
    await open(page, shop.order);
    const card = (value: string) =>
      frameOf(page)
        .locator('main')
        .evaluate((_, next) => ((window as any).fakeStripe.walletCard = next), value);
    await button(page, 'Apple Pay').waitFor();
    await card(DECLINED_CARD);
    await button(page, 'Apple Pay').click();
    await expect(alertOf(page)).toHaveText(/declined/);
    await lateRefusal(page, shop);
    await card(GOOD_CARD);
    await button(page, 'Apple Pay').click();
    await page.waitForTimeout(4000);
    await expect(confirming(page)).toBeVisible();
  });

  test('the customer sees a refusal that only the provider knows', async ({ page }) => {
    const shop = await cardShop(page, { cardFields: 'komoju' });
    ({ checkout } = shop);
    await open(page, shop.order);
    await cardInput(page).waitFor();
    // The customer fails the 3-D Secure check at the provider, and comes back.
    shop.provider.decline('fp_1');
    await frameOf(page)
      .locator('main')
      .evaluate(() => {
        location.href = '/return?session_id=fp_1';
      });
    await expect(alertOf(page)).toHaveText('Your card was declined.');
    await expect(cardInput(page)).toBeVisible();
  });
});

test.describe('money that the provider has, and whose webhook is late', () => {
  test('KOMOJU: after the return, the frame waits and gives no card form', async ({ page }) => {
    const shop = await cardShop(page, { cardFields: 'komoju' });
    ({ checkout } = shop);
    await lateWebhooks(page, shop.provider);
    await open(page, shop.order);
    await payWith(page, GOOD_CARD);
    await expect(confirming(page)).toBeVisible();
    await page.waitForTimeout(14_000);
    await expect(confirming(page)).toBeVisible();
    // Another payment would only be refused.
    await expect(button(page, OTHER)).toBeHidden();
    await page.keyboard.press('Escape');
    expect(await checkoutResult(page)).toBe('pending');
  });

  test('a charge whose answer the browser lost is not shown as declined', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await page.route('https://api.stripe.com/fake/confirm', (route) => {
      shop.provider.pay('fp_1');
      return route.abort();
    });
    await open(page, shop.order);
    await payWith(page, GOOD_CARD);
    await expect(confirming(page)).toBeVisible();
    await shop.checkout.webhook('fp_1', 'fake', shop.provider);
    await expect(receipt(page)).toBeVisible();
  });

  test('Escape while the frame reads what became of the charge is pending', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await page.route('https://api.stripe.com/fake/confirm', (route) => {
      shop.provider.pay('fp_1');
      return route.abort();
    });
    await page.route(`${CHECKOUT_ORIGIN}/checkout/session?cards=0&refresh=1`, async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 3000));
      await route.fallback();
    });
    await open(page, shop.order);
    await payWith(page, GOOD_CARD);
    await page.waitForTimeout(1000);
    await expect(frameOf(page).locator('.co-error')).toHaveText('');
    await button(page, 'Close').click();
    expect(await checkoutResult(page)).toBe('pending');
  });

  test('one tap: a charge whose answer was lost does not start a loop', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.saveCard();
    await shop.useLogin(true);
    await open(page, await shop.order());
    await cardInput(page).waitFor();
    const starts = requests(page, '/checkout/attempts');
    shop.provider.chargeAnswer = 'lost';
    await button(page, /^Pay with Visa/).click();
    await expect(confirming(page)).toBeVisible();
    await page.waitForTimeout(3000);
    expect(starts.count).toBeLessThanOrEqual(2);
    await shop.checkout.webhook(shop.provider.last.ref, 'fake', shop.provider);
    await expect(receipt(page)).toBeVisible();
  });

  test('a payment in its last step: a shop with one method does not ask again and again', async ({
    page,
  }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    // Another browser started the payment, and the provider does not cancel it any more.
    await shop.checkout.start(shop.order.clientToken, { method: 'card', locale: 'ja' });
    shop.provider.cancelAnswer = 'too_late';
    const starts = requests(page, '/checkout/attempts');
    // This browser has no form of the first one.
    await shop.checkout.db.prepare('UPDATE checkout_attempts SET start_json = NULL').run();
    await open(page, shop.order);
    await expect(alertOf(page)).toHaveText(/in its last step/);
    await page.waitForTimeout(2500);
    expect(starts.count).toBe(1);
    await expect(radio(page, 'Card')).not.toBeChecked();
    shop.provider.cancelAnswer = 'cancelled';
    await radio(page, 'Card').check();
    await expect(cardInput(page)).toBeVisible();
  });
});

test.describe('an answer that comes late', () => {
  /** The reads of the list reach the frame `delayMs` after the Worker answered. */
  async function slowReads(page: Page, delayMs: number): Promise<void> {
    await page.route(`${CHECKOUT_ORIGIN}/checkout/session`, async (route) => {
      const fulfill = route.fulfill.bind(route);
      route.fulfill = async (answer) => {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        return fulfill(answer);
      };
      await route.fallback();
    });
  }

  test('a read of the list does not replace the receipt', async ({ page }) => {
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await open(page, shop.order);
    await radio(page, 'PayPay').check();
    await button(page, /^Pay ¥/).click();
    await slowReads(page, 5000);
    await button(page, OTHER).click();
    // The Worker answered the read before the money came.
    await page.waitForTimeout(800);
    shop.japan.pay('fp_1');
    await shop.checkout.webhook('fp_1', 'fake2', shop.japan);
    await expect(receipt(page)).toBeVisible();
    await page.waitForTimeout(5000);
    // At once: the list would find the receipt again later.
    expect(await receipt(page).isVisible()).toBe(true);
    await page.keyboard.press('Escape');
    expect(await checkoutResult(page)).toBe('paid');
  });

  test('a proof that is approved after the customer left charges nothing', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.saveCard();
    await shop.useLogin(true);
    await page.evaluate(() => {
      const identity = (globalThis as any).testIdentity;
      const prove = identity.prove.bind(identity);
      identity.prove = (request: unknown) =>
        new Promise((resolve) => {
          (globalThis as any).approve = async () => resolve(await prove(request));
        });
    });
    await open(page, await shop.order());
    await cardInput(page).waitFor();
    await button(page, /^Pay with Visa/).click();
    await button(page, OTHER).waitFor({ timeout: 15_000 });
    await slowReads(page, 2000);
    await button(page, OTHER).click();
    await page.evaluate(() => (globalThis as any).approve());
    await page.waitForTimeout(3500);
    expect(shop.provider.calls.filter((call) => call.startsWith('charge:'))).toEqual([]);
  });

  test('a start that never answers does not hold back the next one', async ({ page }) => {
    await shortLimits(page, 1500);
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await page.route(`${CHECKOUT_ORIGIN}/checkout/attempts`, () => {}, { times: 1 });
    await open(page, shop.order);
    await radio(page, 'Card').check();
    await expect(alertOf(page)).toHaveText('The payment did not start. Try again.');
    await radio(page, 'PayPay').check();
    await button(page, /^Pay ¥/).click();
    await expect(
      frameOf(page).getByRole('heading', { name: 'Approve the payment with PayPay' }),
    ).toBeVisible();
  });

  test('a poll that never answers does not end the polls', async ({ page }) => {
    await shortLimits(page, 1500);
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await open(page, shop.order);
    await cardInput(page).waitFor();
    await page.route(`${CHECKOUT_ORIGIN}/checkout/session?**`, () => {}, { times: 1 });
    await payWith(page, GOOD_CARD);
    await expect(receipt(page)).toBeVisible({ timeout: 10_000 });
  });

  test('an inline frame that answers after the limit takes no payment', async ({ page }) => {
    await shortLimits(page, 1000);
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await page.route(`${CHECKOUT_ORIGIN}/checkout-frame.js`, async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 2000));
      await route.fallback();
    });
    await open(page, shop.order, { inline: true });
    expect(await checkoutResult(page)).toBe('failed');
    await page.waitForTimeout(2500);
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(0);
  });

  test('an unmount while the provider takes the payment is pending', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await page.route('https://api.stripe.com/fake/confirm', () => {});
    await page.evaluate((clientToken) => {
      const client = globalThis.checkoutClient.createCheckout({
        checkoutOrigin: 'https://checkout.example.test',
        publishableKey: 'pk_project_1',
      });
      const mounted = client.mount(document.getElementById('inline')!, { clientToken });
      (globalThis as any).mounted = mounted;
      void mounted.result.then(({ kind }) => (globalThis.checkoutDone = kind));
    }, shop.order.clientToken);
    await payWith(page, GOOD_CARD);
    await page.waitForTimeout(500);
    await page.evaluate(() => (globalThis as any).mounted.unmount());
    expect(await checkoutResult(page)).toBe('pending');
  });
});

test('a signed-in customer pays the order of another customer as a guest', async ({ page }) => {
  const shop = await loginShop(page, { order: { customer: 'bob' } });
  ({ checkout } = shop);
  await shop.useLogin(true);
  const order = await shop.order();
  await open(page, order);
  await payWith(page, GOOD_CARD);
  await expect(receipt(page)).toBeVisible();
  const { body } = await shop.checkout.session(order.clientToken);
  expect(body.order.state).toBe('paid');
});
