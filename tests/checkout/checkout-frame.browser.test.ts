import { expect, test, type Page } from '@playwright/test';
import type { CheckoutMethod } from '../../packages/checkout/src/shared/methods';
import { FakeProvider, fakeRail } from './fakeRail';
import {
  CHALLENGE_CARD,
  DECLINED_CARD,
  GOOD_CARD,
  checkoutResult,
  openCheckoutInPage,
  openShop,
} from './browser';
import { openCheckout, type TestCheckout } from './harness';
import { cardShop, mixedShop } from './shops';

let checkout: TestCheckout;

test.afterEach(async () => {
  await checkout.close();
});

async function shopWithOrder(
  page: Page,
  order: Record<string, unknown> = {},
  project: Record<string, unknown> = {},
) {
  checkout = await openCheckout();
  await checkout.setUp(undefined, undefined, project);
  const violations = await openShop(page, checkout);
  const { body } = await checkout.createOrder(order);
  return { order: body, violations };
}

const frameOf = (page: Page, title = 'Checkout') => page.frameLocator(`iframe[title="${title}"]`);

test.describe('the checkout frame, in a dialog', () => {
  test('a card payment: the receipt comes after the rail event, and the result is paid', async ({
    page,
  }) => {
    const { order, violations } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await expect(page.locator('dialog.seams-stage-dialog')).toHaveAttribute(
      'aria-label',
      'Checkout',
    );
    // One method and a known email address: the card fields open at once.
    await expect(frame.getByRole('radio', { name: 'Card' })).toBeChecked();
    const pay = frame
      .getByRole('button', { name: 'Pay ￥4,600' })
      .or(frame.getByRole('button', { name: 'Pay ¥4,600' }));
    await expect(pay).toBeDisabled();
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await expect(pay).toBeEnabled();
    await pay.click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    expect((await checkout.getOrder(order.id)).state).toBe('paid');

    await frame.getByRole('button', { name: 'Done' }).click();
    expect(await checkoutResult(page)).toBe('paid');
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(0);
    expect(violations).toEqual([]);
  });

  test('a declined card shows the provider text, and a second card pays the same attempt', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await frame.getByLabel('Card number').fill(DECLINED_CARD);
    await frame.getByRole('button', { name: /^Pay/ }).click();
    await expect(frame.getByRole('alert')).toHaveText('Your card was declined.');
    expect((await checkout.getOrder(order.id)).state).toBe('open');

    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await frame.getByRole('button', { name: /^Pay/ }).click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    expect((await checkout.getOrder(order.id)).attempts).toHaveLength(1);
  });

  test('3-D Secure: the frame waits, and then shows the receipt', async ({ page }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await frame.getByLabel('Card number').fill(CHALLENGE_CARD);
    await frame.getByRole('button', { name: /^Pay/ }).click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
  });

  test('a guest gives an email address, and then pays', async ({ page }) => {
    checkout = await openCheckout({
      rails: [fakeRail(new FakeProvider(), 'fake', ['card'], ['email'])],
    });
    await checkout.setUp();
    await openShop(page, checkout);
    const { body: order } = await checkout.createOrder({ customerEmail: undefined });
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await expect(frame.getByLabel('Card number')).toHaveCount(0);
    await frame.getByLabel('Email address').fill('guest@example.com');
    await frame.getByRole('button', { name: 'Continue' }).click();
    await expect(frame.getByLabel('Card number')).toBeVisible();
    const attempts = await checkout.db
      .prepare('SELECT input_json FROM checkout_attempts')
      .all<{ input_json: string }>();
    expect(attempts.results[0]?.input_json).toContain('guest@example.com');
  });

  test('the customer closes the dialog before a payment: the result is cancelled', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    await expect(frameOf(page).getByLabel('Card number')).toBeVisible();
    await frameOf(page).getByRole('button', { name: 'Close' }).click();
    expect(await checkoutResult(page)).toBe('cancelled');
    expect((await checkout.getOrder(order.id)).state).toBe('open');

    await openCheckoutInPage(page, { clientToken: order.clientToken });
    await expect(frameOf(page).getByLabel('Card number')).toBeVisible();
    await page.keyboard.press('Escape');
    expect(await checkoutResult(page)).toBe('cancelled');
  });

  test('the keyboard alone pays: the fields and the button are in the tab order', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await frame.getByLabel('Card number').focus();
    await page.keyboard.type(GOOD_CARD);
    await page.keyboard.press('Enter');
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    await expect(frame.getByRole('status')).toHaveCount(1);
  });

  test('an expired order cannot be paid: the result is failed', async ({ page }) => {
    const { order } = await shopWithOrder(page, { expiresInMinutes: 5 });
    checkout.clock.nowMs += 6 * 60_000;
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await expect(frame.getByRole('heading', { name: 'This order expired' })).toBeVisible();
    await frame.getByRole('button', { name: 'Done' }).click();
    expect(await checkoutResult(page)).toBe('failed');
  });

  test('Japanese: the Seams texts and the provider fields get the same locale', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken, options: { locale: 'ja' } });
    const frame = frameOf(page, 'お支払い');
    await expect(frame.getByRole('radio', { name: 'クレジットカード' })).toBeChecked();
    await expect(frame.getByRole('button', { name: /を支払う$/ })).toBeVisible();
    await expect(frame.locator('main')).toHaveAttribute('lang', 'ja');
    await expect(frame.getByLabel('Card number')).toBeVisible();
    const locale = await frame
      .locator('main')
      .evaluate(() => (window as any).fakeStripe.elements.locale);
    expect(locale).toBe('ja');
  });
});

test.describe('the theme and the layout', () => {
  test('one theme object styles the Seams button and becomes a Stripe appearance', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    const theme = { accent: '#2b7a52', radius: 12, buttonHeight: 52, fontFamily: 'Noto Sans JP' };
    await openCheckoutInPage(page, {
      clientToken: order.clientToken,
      options: { theme, layout: 'accordion' },
    });
    const frame = frameOf(page);
    const button = frame.getByRole('button', { name: /^Pay/ });
    await expect(button).toHaveCSS('background-color', 'rgb(43, 122, 82)');
    await expect(button).toHaveCSS('height', '52px');
    await expect(button).toHaveCSS('border-radius', '12px');
    await expect(frame.locator('main')).toHaveAttribute('data-layout', 'accordion');
    // In an accordion the card fields open inside the row of the method.
    await expect(frame.locator('.co-method .co-provider')).toHaveCount(1);
    const stripe = await frame.locator('main').evaluate(() => (window as any).fakeStripe);
    expect(stripe.elements.appearance).toEqual({
      theme: 'stripe',
      variables: {
        colorPrimary: '#2b7a52',
        borderRadius: '12px',
        fontFamily: 'Noto Sans JP, system-ui, sans-serif',
      },
    });
    expect(stripe.create).toEqual({
      type: 'payment',
      createOptions: {
        layout: 'tabs',
        wallets: { applePay: 'never', googlePay: 'never', link: 'never' },
      },
    });
  });

  test("the project's theme is the default, and each value of the page's theme wins", async ({
    page,
  }) => {
    const project = { theme: { accent: '#2b7a52', radius: 4, buttonHeight: 56 } };
    const { order } = await shopWithOrder(page, {}, project);
    await openCheckoutInPage(page, {
      clientToken: order.clientToken,
      options: { theme: { radius: 20 } },
    });
    const button = frameOf(page).getByRole('button', { name: /^Pay/ });
    await expect(button).toHaveCSS('background-color', 'rgb(43, 122, 82)');
    await expect(button).toHaveCSS('height', '56px');
    await expect(button).toHaveCSS('border-radius', '20px');
    // The card fields come after the button.
    await expect(frameOf(page).getByLabel('Card number')).toBeVisible();
    const stripe = await frameOf(page)
      .locator('main')
      .evaluate(() => (window as any).fakeStripe);
    expect(stripe.elements.appearance.variables).toEqual({
      colorPrimary: '#2b7a52',
      borderRadius: '20px',
    });
  });

  test('a theme value that is not a colour, a number or a font name is dropped', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    const theme = {
      accent: 'red;background:url(https://evil.example)',
      radius: 400,
      fontFamily: 'x"; } body { display:none',
    };
    await openCheckoutInPage(page, { clientToken: order.clientToken, options: { theme } });
    const frame = frameOf(page);
    await expect(frame.getByRole('button', { name: /^Pay/ })).toHaveCSS(
      'background-color',
      'rgb(31, 41, 55)',
    );
    await expect(frame.getByLabel('Card number')).toBeVisible();
    const stripe = await frame.locator('main').evaluate(() => (window as any).fakeStripe);
    expect(stripe.elements.appearance).toEqual({ theme: 'stripe', variables: {} });
  });

  test('the page can hide a method, and never add one', async ({ page }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken, options: { methods: [] } });
    await expect(frameOf(page).getByRole('alert')).toHaveText(
      'No payment method is available for this order.',
    );
  });
});

test.describe('the checkout frame, inline', () => {
  test('the frame takes the height of its content, and the result settles when the order is paid', async ({
    page,
  }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken, inline: true });
    const frame = frameOf(page);
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    const box = await page.locator('#inline iframe').boundingBox();
    expect(box?.width).toBe(420);
    expect(box?.height).toBeGreaterThan(200);
    // An inline checkout has no close button: the page owns its place.
    await expect(frame.getByRole('button', { name: 'Close' })).toHaveCount(0);
    await frame.getByRole('button', { name: /^Pay/ }).click();
    expect(await checkoutResult(page)).toBe('paid');
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
  });
});

test.describe('KOMOJU card fields', () => {
  test('the fields pay the session, the frame comes back at the return page and shows the receipt', async ({
    page,
  }) => {
    const shop = await cardShop(page, { cardFields: 'komoju' });
    const { order, violations } = shop;
    checkout = shop.checkout;
    const theme = { accent: '#2b7a52', radius: 12 };
    await openCheckoutInPage(page, { clientToken: order.clientToken, options: { theme } });
    const frame = frameOf(page);
    const fields = frame.locator('komoju-fields');
    await expect(fields).toHaveAttribute('session-id', 'fp_1');
    await expect(fields).toHaveAttribute('payment-type', 'credit_card');
    const themeUrl = await fields.getAttribute('theme');
    expect(decodeURIComponent(themeUrl ?? '')).toBe(
      'data:text/css,:root,:host{--selected-color:#2b7a52}.field input,.radio{border-radius:12px}',
    );
    // KOMOJU's fields report no state, so the pay button is on from the start.
    const pay = frame.getByRole('button', { name: /^Pay/ });
    await expect(pay).toBeEnabled();
    // The fields themselves show what is missing. The frame does not say that a card was declined.
    await pay.click();
    await expect(pay).toBeEnabled();
    await expect(frame.locator('.co-error')).toHaveText('');

    await frame.getByLabel('Card number').fill(DECLINED_CARD);
    await pay.click();
    await expect(frame.getByRole('alert')).toHaveText('KOMOJU declined the card.');
    expect(await frame.locator('main').evaluate(() => (window as any).komojuReporting)).toBe(false);

    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await pay.click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    await frame.getByRole('button', { name: 'Done' }).click();
    expect(await checkoutResult(page)).toBe('paid');
    expect(violations).toEqual([]);
  });
});

test.describe('who can embed the frame', () => {
  test('a page that the project does not allow gets no order', async ({ page }) => {
    checkout = await openCheckout();
    await checkout.setUp();
    await openShop(page, checkout);
    const { body: order } = await checkout.createOrder();
    await page.evaluate(
      ({ clientToken }) => {
        const other = globalThis.checkoutClient.createCheckout({
          checkoutOrigin: 'https://checkout.example.test',
          publishableKey: 'pk_other_project',
        });
        globalThis.checkoutDone = undefined;
        void other.open({ clientToken }).then((result) => {
          globalThis.checkoutDone = result.kind;
        });
      },
      { clientToken: order.clientToken },
    );
    const frame = frameOf(page);
    await expect(
      frame.getByRole('heading', { name: 'This order cannot be paid here' }),
    ).toBeVisible();
    await expect(frame.getByText('4,600')).toHaveCount(0);
    await frame.getByRole('button', { name: 'Done' }).click();
    expect(await checkoutResult(page)).toBe('failed');
  });

  test('the browser refuses the frame in a page that the policy does not name', async ({
    page,
  }) => {
    checkout = await openCheckout();
    await checkout.setUp();
    await openShop(page, checkout, { frameAncestors: ['https://another-shop.example.test'] });
    const { body: order } = await checkout.createOrder();
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    await page.waitForTimeout(1500);
    const frame = page.frames().find((candidate) => candidate.parentFrame() === page.mainFrame());
    expect(
      await frame
        ?.locator('main.co')
        .count()
        .catch(() => 0),
    ).toBe(0);
  });
});

test.describe('konbini, bank transfer and PayPay in the frame', () => {
  /** The shared shop of two providers, in this file's `checkout`. */
  async function mixed(page: Page) {
    const shop = await mixedShop(page);
    checkout = shop.checkout;
    return shop;
  }

  test('konbini: the voucher is a Seams screen, the result is pending, and another method cancels it', async ({
    page,
  }) => {
    const { order, japan } = await mixed(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await expect(frame.getByRole('radio')).toHaveCount(4);
    // No method is selected at the start, and nothing is issued.
    await expect(frame.getByRole('radio', { checked: true })).toHaveCount(0);
    await frame.getByRole('radio', { name: 'Convenience store' }).check();
    await frame.getByRole('combobox', { name: 'Store' }).selectOption('lawson');
    expect(japan.calls).toEqual([]);
    await frame.getByRole('button', { name: /^Pay/ }).click();

    await expect(frame.getByRole('heading', { name: 'Pay at the store' })).toBeVisible();
    await expect(frame.getByText('123456')).toBeVisible();
    await expect(frame.getByText('Lawson, FamilyMart')).toBeVisible();
    await expect(frame.getByText(/^Pay by /)).toBeVisible();
    await expect(
      frame.getByRole('link', { name: 'Open the payment instructions' }),
    ).toHaveAttribute('href', 'https://provider.example.test/voucher/fp_1');
    await frame.getByRole('button', { name: 'Done' }).click();
    expect(await checkoutResult(page)).toBe('pending');

    // The voucher comes back when the customer opens the checkout again.
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    await expect(frame.getByText('123456')).toBeVisible();
    await frame.getByRole('button', { name: 'Use another payment method' }).click();
    await frame.getByRole('radio', { name: 'Card' }).check();
    // A selection alone, such as with the arrow keys, does not cancel the voucher.
    expect(japan.calls).toEqual(['start:konbini']);
    await frame.getByRole('button', { name: 'Continue' }).click();
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    expect(japan.calls).toEqual(['start:konbini', 'cancel:fp_1']);
    await frame.getByRole('button', { name: /^Pay/ }).click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
  });

  test('bank transfer: the account details are a Seams screen', async ({ page }) => {
    const { order } = await mixed(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken, options: { locale: 'ja' } });
    const frame = frameOf(page, 'お支払い');
    await frame.getByRole('radio', { name: '銀行振込' }).check();
    await frame.getByRole('button', { name: /を支払う$/ }).click();
    await expect(frame.getByRole('heading', { name: '銀行振込でお支払いください' })).toBeVisible();
    await expect(frame.getByText('Seams Bank')).toBeVisible();
    await expect(frame.getByText('1234567')).toBeVisible();
  });

  test('PayPay: the wallet opens in its own tab, and the frame shows the receipt after the approval', async ({
    page,
  }) => {
    const { order, japan } = await mixed(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await frame.getByRole('radio', { name: 'PayPay' }).check();
    await frame.getByRole('button', { name: /^Pay/ }).click();
    await expect(
      frame.getByRole('heading', { name: 'Approve the payment with PayPay' }),
    ).toBeVisible();
    const [wallet] = await Promise.all([
      page.waitForEvent('popup'),
      frame.getByRole('link', { name: 'Open PayPay' }).click(),
    ]);
    await wallet.waitForURL('https://provider.example.test/paypay/fp_1');
    await expect(frame.getByRole('heading', { name: 'Confirming your payment' })).toBeVisible();
    // The shop's page is still there, under the dialog.
    await expect(page.getByRole('heading', { name: 'Baumkuchen shop' })).toBeAttached();

    japan.pay('fp_1');
    await checkout.webhook('fp_1', 'fake2', japan);
    // The customer comes back to the shop's tab. A page in the background reads nothing, and
    // Firefox puts the shop's tab there while the wallet's tab is in front.
    await page.bringToFront();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
  });

  test('the return page in a tab of its own tells the customer to go back to the shop', async ({
    page,
  }) => {
    await mixed(page);
    await page.goto('https://checkout.example.test/return?session_id=x');
    await expect(
      page.getByText('You can close this window and go back to the shop.'),
    ).toBeVisible();
  });
});

test.describe('Apple Pay and Google Pay in the frame', () => {
  test('the frame has the payment permission for its own origin only', async ({ page }) => {
    const { order } = await shopWithOrder(page);
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    await expect(page.locator('iframe[title="Checkout"]')).toHaveAttribute(
      'allow',
      'payment https://checkout.example.test',
    );
    await expect(frameOf(page).getByLabel('Card number')).toBeVisible();
  });

  test('the button of the wallet replaces the Seams pay button, and the approval pays the order', async ({
    page,
  }) => {
    const cards = new FakeProvider();
    checkout = await openCheckout({
      rails: [fakeRail(cards, 'fake', ['card', 'apple_pay', 'google_pay'])],
    });
    await checkout.setUp({ apple_pay: 'fake', google_pay: 'fake', card: 'fake' });
    await openShop(page, { ...checkout, provider: cards });
    const { body: order } = await checkout.createOrder();
    await openCheckoutInPage(page, {
      clientToken: order.clientToken,
      options: { theme: { buttonHeight: 60 } },
    });
    const frame = frameOf(page);
    await frame.getByRole('radio', { name: 'Apple Pay' }).check();
    const applePay = frame.getByRole('button', { name: 'Apple Pay' });
    await expect(applePay).toBeVisible();
    await expect(frame.getByRole('button', { name: /^Pay ¥/ })).toBeHidden();
    const created = await frame.locator('main').evaluate(() => (window as any).fakeStripe.create);
    expect(created).toEqual({
      type: 'expressCheckout',
      createOptions: {
        paymentMethods: {
          applePay: 'always',
          googlePay: 'never',
          link: 'never',
          paypal: 'never',
          amazonPay: 'never',
          klarna: 'never',
        },
        buttonHeight: 55,
      },
    });
    await applePay.click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    const paid = await checkout.getOrder(order.id);
    expect(paid.attempts.map((attempt) => [attempt.method, attempt.state])).toEqual([
      ['apple_pay', 'succeeded'],
    ]);
  });

  test('a browser with no such wallet says so, and the card still works', async ({ page }) => {
    const cards = new FakeProvider();
    checkout = await openCheckout({ rails: [fakeRail(cards, 'fake', ['card', 'google_pay'])] });
    await checkout.setUp({ google_pay: 'fake', card: 'fake' });
    await openShop(page, { ...checkout, provider: cards });
    const { body: order } = await checkout.createOrder();
    await openCheckoutInPage(page, { clientToken: order.clientToken });
    const frame = frameOf(page);
    await frame.getByRole('radio', { name: 'Card' }).check();
    await frame.getByLabel('Card number').waitFor();
    await frame.locator('main').evaluate(() => {
      (window as any).fakeStripe.noWallet = true;
    });
    await frame.getByRole('radio', { name: 'Google Pay' }).check();
    await expect(frame.getByRole('alert')).toHaveText(
      /Google Pay is not available in this browser/,
    );
    await frame.getByRole('radio', { name: 'Card' }).check();
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await frame.getByRole('button', { name: /^Pay ¥/ }).click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
  });
});

/** A headless checkout in the inline element, with `globalThis.testIdentity` when a test made one. */
async function openHeadless(page: Page, clientToken: string): Promise<void> {
  await page.evaluate(
    async ({ clientToken: token }) => {
      const identity = (globalThis as { testIdentity?: unknown }).testIdentity;
      const checkout = globalThis.checkoutClient.createCheckout({
        checkoutOrigin: 'https://checkout.example.test',
        publishableKey: 'pk_project_1',
        ...(identity ? { identity: identity as never } : {}),
      });
      globalThis.headlessSeen = { ready: null, events: [] };
      globalThis.headless = checkout.headless(document.getElementById('inline')!, {
        clientToken: token,
      });
      globalThis.headless.on((event) => globalThis.headlessSeen.events.push(event));
      globalThis.headlessSeen.ready = await globalThis.headless.ready;
      globalThis.checkoutDone = undefined;
      void globalThis.headless.result.then((result) => {
        globalThis.checkoutDone = result.kind;
      });
    },
    { clientToken },
  );
}

const events = (page: Page) => page.evaluate(() => globalThis.headlessSeen.events);

test.describe('headless mode', () => {
  test("the card fields of the page's own list take the project's theme", async ({ page }) => {
    const project = { theme: { accent: '#2b7a52', fontFamily: 'Georgia' } };
    const { order } = await shopWithOrder(page, {}, project);
    await openHeadless(page, order.clientToken);
    await page.evaluate(() => globalThis.headless.select('card'));
    const frame = frameOf(page);
    await expect(frame.getByLabel('Card number')).toBeVisible();
    const stripe = await frame.locator('main').evaluate(() => (window as any).fakeStripe);
    expect(stripe.elements.appearance.variables).toEqual({
      colorPrimary: '#2b7a52',
      fontFamily: 'Georgia, system-ui, sans-serif',
    });
  });

  test('the page draws the methods, the frame holds only the card fields, and pay() pays', async ({
    page,
  }) => {
    const { order, violations } = await shopWithOrder(page);
    await openHeadless(page, order.clientToken);
    const ready = await page.evaluate(() => globalThis.headlessSeen.ready);
    expect(ready?.order.amount).toBe(4600);
    expect(ready?.methods.map((option) => option.method)).toEqual(['card']);

    const frame = frameOf(page);
    await page.evaluate(() => globalThis.headless.select('card'));
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    // No Seams list, no Seams button: the page draws them.
    await expect(frame.getByRole('radio')).toHaveCount(0);
    await expect(frame.getByRole('button')).toHaveCount(0);
    await page.evaluate(() => globalThis.headless.pay());
    expect(await checkoutResult(page)).toBe('paid');
    expect(violations).toEqual([]);
  });

  test('a declined card is an error event, and a second card pays', async ({ page }) => {
    const { order } = await shopWithOrder(page);
    await openHeadless(page, order.clientToken);
    const frame = frameOf(page);
    await page.evaluate(() => globalThis.headless.select('card'));
    await frame.getByLabel('Card number').fill(DECLINED_CARD);
    await page.evaluate(() => globalThis.headless.pay());
    await expect
      .poll(() => events(page))
      .toContainEqual({ kind: 'error', code: 'declined', message: 'Your card was declined.' });
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await page.evaluate(() => globalThis.headless.pay());
    expect(await checkoutResult(page)).toBe('paid');
  });

  test('konbini: the details go with select, and pay() gives the voucher to the page', async ({
    page,
  }) => {
    const japan = new FakeProvider();
    checkout = await openCheckout({
      rails: [fakeRail(new FakeProvider()), fakeRail(japan, 'fake2', ['konbini'])],
    });
    await checkout.setUp({ card: 'fake', konbini: 'fake2' });
    await openShop(page, checkout);
    const { body: order } = await checkout.createOrder();
    await openHeadless(page, order.clientToken);

    await page.evaluate(() => globalThis.headless.select('konbini'));
    await page.evaluate(() => globalThis.headless.pay());
    await expect
      .poll(() => events(page))
      .toContainEqual({ kind: 'error', code: 'details_required', message: null });
    expect(japan.calls).toEqual([]);

    await page.evaluate(() =>
      globalThis.headless.select('konbini', { konbini_store: 'lawson', unknown: 'x' } as never),
    );
    await page.evaluate(() => globalThis.headless.pay());
    await expect
      .poll(() => events(page))
      .toContainEqual(
        expect.objectContaining({
          kind: 'next_step',
          method: 'konbini',
          step: expect.objectContaining({ kind: 'voucher' }),
        }),
      );
    await expect.poll(() => events(page)).toContainEqual({ kind: 'status', status: 'pending' });
    expect(japan.last.attempt.details).toEqual({
      email: 'buyer@example.com',
      konbini_store: 'lawson',
    });
  });
});

test.describe('returning customers in the frame', () => {
  /**
   * A project with a login, and a page whose identity signs alice in, at once with `signedIn`,
   * and signs each proof in Node. A proof is refused while `globalThis.refuseProof` is true.
   */
  async function shopWithLogin(
    page: Page,
    signedIn: boolean,
    methods: readonly CheckoutMethod[] = ['card'],
  ): Promise<{ readonly cards: FakeProvider; readonly login: string }> {
    const { createIssuer, IDENTITY, readProof } = await import('./identityKeys');
    const issuer = await createIssuer();
    const cards = new FakeProvider();
    checkout = await openCheckout({
      rails: [fakeRail(cards, 'fake', methods)],
      fetch: (url) => issuer.serve(url),
      proofs: readProof,
    });
    const routing = Object.fromEntries(methods.map((method) => [method, 'fake']));
    await checkout.setUp(routing, undefined, { identity: IDENTITY });
    await openShop(page, { ...checkout, provider: cards });
    const login = await issuer.loginToken('alice', checkout.clock.nowMs);
    await page.exposeFunction('signProof', (challenge: string) =>
      issuer.proof('alice', challenge, checkout.clock.nowMs),
    );
    await page.evaluate(
      ({ token, signedIn: now }) => {
        let current: string | null = now ? token : null;
        const page = globalThis as unknown as {
          signProof(c: string): Promise<string>;
          refuseProof?: boolean;
        };
        (globalThis as Record<string, unknown>).testIdentity = {
          token: async () => current,
          async signIn() {
            current = token;
            return token;
          },
          prove: async ({ challenge }: { challenge: string }) =>
            page.refuseProof
              ? { kind: 'cancelled' }
              : { kind: 'proved', statement: await page.signProof(challenge) },
        };
      },
      { token: login, signedIn },
    );
    return { cards, login };
  }

  /** Alice pays an order in the dialog and saves the card. With `signIn`, she signs in first. */
  async function saveCard(page: Page, cards: FakeProvider, signIn: boolean): Promise<void> {
    const first = (await checkout.createOrder({ reference: 'first' })).body;
    await openCheckoutInPage(page, { clientToken: first.clientToken });
    const frame = frameOf(page);
    if (signIn) {
      const offer = frame.getByRole('button', {
        name: 'Sign in for saved cards and order history',
      });
      await offer.click();
    }
    await expect(frame.getByText('Signed in as alice@example.com')).toBeVisible();
    await frame.getByLabel('Save this card for next time').check();
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await frame.getByRole('button', { name: /^Pay ¥/ }).click();
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    await frame.getByRole('button', { name: 'Done' }).click();
    expect(await checkoutResult(page)).toBe('paid');
    expect(cards.last.attempt.customer).toMatchObject({ subject: 'alice', save: true });
  }

  test('a guest signs in from the frame, saves the card, and the next order pays in one tap', async ({
    page,
  }) => {
    const { cards } = await shopWithLogin(page, false);
    await saveCard(page, cards, true);
    const frame = frameOf(page);

    const second = (await checkout.createOrder({ reference: 'second' })).body;
    await openCheckoutInPage(page, { clientToken: second.clientToken });
    await frame.getByRole('button', { name: /^Pay with Visa ending/ }).click();
    await expect(frame.getByRole('heading', { name: 'Confirming your payment' })).toBeVisible();
    await checkout.webhook(cards.last.ref, 'fake', cards);
    await expect(frame.getByRole('heading', { name: 'Payment complete' })).toBeVisible();
    expect((await checkout.getOrder(second.id)).state).toBe('paid');
  });

  test("headless: the page's own button pays in one tap, after a refused approval", async ({
    page,
  }) => {
    const { cards } = await shopWithLogin(page, true);
    await saveCard(page, cards, false);
    const second = (await checkout.createOrder({ reference: 'second' })).body;
    await openHeadless(page, second.clientToken);
    const ready = await page.evaluate(() => globalThis.headlessSeen.ready!);
    expect(ready.savedCards).toMatchObject([{ brand: 'Visa', last4: '4242' }]);
    const savedCard = ready.savedCards[0]!.id;
    // The card fields of the page's list show. The customer does not approve the one tap, and
    // the fields come back.
    await page.evaluate(() => globalThis.headless.select('card'));
    const frame = frameOf(page);
    await expect(frame.getByLabel('Card number')).toBeVisible();
    await page.evaluate(() => {
      (globalThis as { refuseProof?: boolean }).refuseProof = true;
    });
    await page.evaluate((id) => globalThis.headless.payWithSaved(id), savedCard);
    await expect
      .poll(() => events(page))
      .toContainEqual({ kind: 'error', code: 'not_approved', message: null });
    await expect(frame.getByLabel('Card number')).toBeVisible();
    // A card that the customer does not have is not a method.
    await page.evaluate(() => globalThis.headless.payWithSaved('pm_of_another'));
    await expect
      .poll(() => events(page))
      .toContainEqual({ kind: 'error', code: 'no_method', message: null });
    // The approval: the saved card pays, and only the rail's event completes the order.
    await page.evaluate(() => {
      (globalThis as { refuseProof?: boolean }).refuseProof = false;
    });
    await page.evaluate((id) => globalThis.headless.payWithSaved(id), savedCard);
    await expect.poll(() => cards.last.attempt.customer?.savedCard).toBe(savedCard);
    await expect.poll(() => events(page)).toContainEqual({ kind: 'status', status: 'pending' });
    expect((await checkout.getOrder(second.id)).state).toBe('open');
    // While the payment is at the provider, a second one tap asks the customer nothing.
    const charges = cards.calls.filter((call) => call.startsWith('charge:')).length;
    await page.evaluate((id) => globalThis.headless.payWithSaved(id), savedCard);
    await expect
      .poll(() => events(page))
      .toContainEqual({ kind: 'error', code: 'order_not_open', message: null });
    expect(cards.calls.filter((call) => call.startsWith('charge:'))).toHaveLength(charges);
    await checkout.webhook(cards.last.ref, 'fake', cards);
    await expect.poll(() => page.evaluate(() => globalThis.checkoutDone)).toBe('paid');
    expect((await checkout.getOrder(second.id)).state).toBe('paid');
  });

  test('headless: a saved card whose 3-D Secure check fails gives back the card fields', async ({
    page,
  }) => {
    const { cards } = await shopWithLogin(page, true);
    await saveCard(page, cards, false);
    const second = (await checkout.createOrder({ reference: 'second' })).body;
    await openHeadless(page, second.clientToken);
    const savedCard = await page.evaluate(() => globalThis.headlessSeen.ready!.savedCards[0]!.id);
    await page.evaluate(() => globalThis.headless.select('card'));
    const frame = frameOf(page);
    await expect(frame.getByLabel('Card number')).toBeVisible();
    cards.chargeNeedsAction = true;
    await frame.locator('main').evaluate(() => {
      (
        window as unknown as { fakeStripe: { failNextAction?: boolean } }
      ).fakeStripe.failNextAction = true;
    });
    await page.evaluate((id) => globalThis.headless.payWithSaved(id), savedCard);
    await expect
      .poll(() => events(page))
      .toContainEqual({ kind: 'error', code: 'declined', message: 'The check failed' });
    const checked = () =>
      frame
        .locator('main')
        .evaluate(() => (window as unknown as { fakeStripe: { nextAction?: string } }).fakeStripe);
    expect((await checked()).nextAction).toBeTruthy();
    // The card fields of the selected method come back, and a new card pays.
    await frame.getByLabel('Card number').fill(GOOD_CARD);
    await page.evaluate(() => globalThis.headless.pay());
    expect(await checkoutResult(page)).toBe('paid');
  });

  test('headless: a guest, or a page whose identity cannot prove, gets no saved cards', async ({
    page,
  }) => {
    const { cards } = await shopWithLogin(page, true);
    await saveCard(page, cards, false);
    const second = (await checkout.createOrder({ reference: 'second' })).body;
    // The identity of this page signs in, but it has no `prove`.
    await page.evaluate(() => {
      const holder = globalThis as { testIdentity?: { prove?: unknown } };
      delete holder.testIdentity!.prove;
    });
    await openHeadless(page, second.clientToken);
    expect(await page.evaluate(() => globalThis.headlessSeen.ready!.savedCards)).toEqual([]);
    await page.evaluate(() => {
      delete (globalThis as { testIdentity?: unknown }).testIdentity;
    });
    await openHeadless(page, second.clientToken);
    expect(await page.evaluate(() => globalThis.headlessSeen.ready!.savedCards)).toEqual([]);
  });

  test('a signed-in customer reads her orders in the frame, and a voucher that waits', async ({
    page,
  }) => {
    const { cards, login } = await shopWithLogin(page, true, ['card', 'konbini']);
    const paid = (await checkout.createOrder({ reference: 'order-paid' })).body;
    await checkout.start(paid.clientToken, { method: 'card' }, login);
    cards.pay(cards.last.ref);
    await checkout.webhook(cards.last.ref, 'fake', cards);
    checkout.clock.nowMs += 60_000;
    // The merchant named alice, so the voucher that waits is in her list.
    const voucher = (await checkout.createOrder({ reference: 'order-voucher', customer: 'alice' }))
      .body;
    const konbini = { method: 'konbini', details: { konbini_store: 'lawson' } };
    await checkout.start(voucher.clientToken, konbini, login);
    checkout.clock.nowMs += 60_000;
    const now = (await checkout.createOrder({ reference: 'order-now' })).body;
    await openCheckoutInPage(page, { clientToken: now.clientToken });
    const frame = frameOf(page);
    await frame.getByRole('button', { name: 'Your orders' }).click();
    await expect(frame.getByRole('heading', { name: 'Your orders' })).toBeVisible();
    await expect(frame.getByText('Signed in as alice@example.com')).toBeVisible();
    const rows = frame.locator('.co-order');
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(0)).toContainText('order-voucher');
    await expect(rows.nth(0)).toContainText('Waiting for payment');
    await expect(rows.nth(1)).toContainText('order-paid');
    await expect(rows.nth(1)).toContainText('Paid');
    await expect(frame.getByText('order-now')).toHaveCount(0);
    await expect(frame.getByRole('button', { name: 'Show older orders' })).toHaveCount(0);

    // The voucher of the other order shows again, and nothing of it changes.
    await frame.getByRole('button', { name: 'Show the voucher' }).click();
    await expect(frame.getByRole('heading', { name: 'Pay at the store' })).toBeVisible();
    await expect(frame.getByText('123456')).toBeVisible();
    await expect(frame.getByText('order-voucher')).toBeVisible();
    expect(await page.evaluate(() => globalThis.checkoutDone)).toBeUndefined();
    await frame.getByRole('button', { name: 'Back to your orders' }).click();
    await expect(rows).toHaveCount(2);
    await frame.getByRole('button', { name: 'Back to the payment' }).click();
    await expect(frame.getByRole('button', { name: 'Your orders' })).toBeVisible();
    expect((await checkout.getOrder(voucher.id)).state).toBe('open');
  });
});
