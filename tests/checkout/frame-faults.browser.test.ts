import { expect, test, type Page } from '@playwright/test';
import { DECLINED_CARD, GOOD_CARD, checkoutResult, openCheckoutInPage } from './browser';
import { CHECKOUT_ORIGIN, type TestCheckout } from './harness';
import { attemptsOf, cardShop, loginShop, mixedShop, slowCalls } from './shops';

// What goes wrong in a real checkout: a slow network, a second click, a late event, a customer
// who changes the method, closes the dialog or comes back.

let checkout: TestCheckout | null = null;
test.afterEach(async () => {
  await checkout?.close();
  checkout = null;
});

const frameOf = (page: Page) => page.frameLocator('iframe[title="Checkout"]');
const open = (page: Page, order: { clientToken: string }, rest: Record<string, unknown> = {}) =>
  openCheckoutInPage(page, { clientToken: order.clientToken, ...rest });
const radio = (page: Page, name: string) => frameOf(page).getByRole('radio', { name });
const pay = (page: Page) => frameOf(page).getByRole('button', { name: /^Pay ¥/ });
const cardInput = (page: Page) => frameOf(page).getByLabel('Card number');
const heading = (page: Page, name: string) => frameOf(page).getByRole('heading', { name });
const alertOf = (page: Page) => frameOf(page).getByRole('alert');

/** The provider takes the card, and its webhook comes later. `answer` is of the browser call. */
async function slowProvider(page: Page, answer: () => Promise<object> | object): Promise<string[]> {
  const confirmed: string[] = [];
  await page.route('https://api.stripe.com/fake/confirm', async (route) => {
    confirmed.push(JSON.parse(route.request().postData() ?? '{}').clientSecret);
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { 'access-control-allow-origin': '*' },
      body: JSON.stringify(await answer()),
    });
  });
  return confirmed;
}

test.describe('starts and selections', () => {
  test('card, konbini, card during a slow start: one card form, and it pays', async ({ page }) => {
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await open(page, shop.order);
    await slowCalls(page, '/checkout/attempts', [500, 500]);
    await radio(page, 'Card').check();
    await radio(page, 'Convenience store').check();
    await radio(page, 'Card').check();
    await expect(cardInput(page)).toBeVisible();
    await page.waitForTimeout(1200);
    await expect(cardInput(page)).toHaveCount(1);
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Payment complete')).toBeVisible();
  });

  test('the starts reach the Worker in the order of the customer', async ({ page }) => {
    const shop = await cardShop(page, { methods: ['card', 'apple_pay'] });
    ({ checkout } = shop);
    await open(page, shop.order);
    await slowCalls(page, '/checkout/attempts', [1000, 0]);
    await radio(page, 'Apple Pay').check();
    await page.waitForTimeout(100);
    await radio(page, 'Card').check();
    await expect(cardInput(page)).toBeVisible();
    expect(await attemptsOf(shop.checkout, shop.order.id)).toEqual([
      'apple_pay:cancelled',
      'card:created',
    ]);
  });

  test('the save box decides, however fast the customer changes it', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.useLogin(true);
    await open(page, await shop.order());
    await cardInput(page).waitFor();
    await slowCalls(page, '/checkout/attempts', [800, 0]);
    const box = frameOf(page).getByLabel('Save this card for next time');
    await box.check();
    await box.uncheck();
    await page.waitForTimeout(1500);
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Payment complete')).toBeVisible();
    expect([...shop.provider.cardOwners.keys()]).toEqual([]);
  });

  test('a payment of another customer does not come back, and no card is saved for that one', async ({
    page,
  }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    const order = await shop.order();
    await shop.useLogin(true);
    await open(page, order);
    await cardInput(page).waitFor();
    await frameOf(page).getByLabel('Save this card for next time').check();
    await expect.poll(() => shop.provider.last.attempt.customer?.save).toBe(true);
    await cardInput(page).waitFor();
    await frameOf(page).getByRole('button', { name: 'Close' }).click();
    expect(await checkoutResult(page)).toBe('cancelled');

    // Alice's own payment comes back with the consent that she gave.
    await open(page, order);
    await cardInput(page).waitFor();
    await expect(frameOf(page).getByLabel('Save this card for next time')).toBeChecked();
    await frameOf(page).getByRole('button', { name: 'Close' }).click();
    await checkoutResult(page);

    await shop.useLogin(false);
    await open(page, order);
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Payment complete')).toBeVisible();
    expect([...shop.provider.cardOwners.values()]).toEqual([]);
  });

  test('a sign-in during a slow start ends with one form, of the signed-in customer', async ({
    page,
  }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    const order = await shop.order();
    await shop.useLogin(false);
    await slowCalls(page, '/checkout/attempts', [800, 0]);
    await open(page, order);
    await frameOf(page)
      .getByRole('button', { name: /^Sign in/ })
      .dblclick();
    await expect(frameOf(page).getByText('Signed in as alice@example.com')).toBeVisible();
    expect(await page.evaluate(() => globalThis.loginSeen.signIns)).toBe(1);
    await expect(cardInput(page)).toBeVisible();
    await page.waitForTimeout(1200);
    await expect(cardInput(page)).toHaveCount(1);
    expect(shop.provider.last.attempt.customer?.subject).toBe('alice');
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Payment complete')).toBeVisible();
  });
});

test.describe('a payment at the provider', () => {
  test('nothing on the screen starts another payment while one is confirmed', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.useLogin(true);
    await open(page, await shop.order());
    await cardInput(page).fill(GOOD_CARD);
    let release = (): void => {};
    const confirmed = await slowProvider(
      page,
      () => new Promise((resolve) => (release = () => resolve({}))),
    );
    await pay(page).click();
    await expect.poll(() => confirmed.length).toBe(1);
    await expect(pay(page)).toBeDisabled();
    await expect(radio(page, 'Card')).toBeDisabled();
    await expect(frameOf(page).getByLabel('Save this card for next time')).toBeDisabled();
    // The dialog of the provider can be open, so Escape does not close the checkout.
    await page.keyboard.press('Escape');
    await expect(pay(page)).toBeVisible();
    release();
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    await page.keyboard.press('Escape');
    expect(await checkoutResult(page)).toBe('pending');
  });

  test('a second card that succeeds is not shown as the first refusal', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    const { provider } = shop;
    await open(page, shop.order);
    await cardInput(page).fill(DECLINED_CARD);
    await pay(page).click();
    await expect(alertOf(page)).toHaveText('Your card was declined.');
    await slowProvider(page, () => (provider.pay('fp_1'), {}));
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    await page.waitForTimeout(4000);
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    provider.payments.get('fp_1')!.failure = null;
    await shop.checkout.webhook('fp_1', 'fake', provider);
    await expect(heading(page, 'Payment complete')).toBeVisible();
  });

  test('a late event of an order that another tab paid ends the list', async ({ page }) => {
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await open(page, shop.order);
    await radio(page, 'Card').waitFor();
    await shop.checkout.start(shop.order.clientToken, { method: 'paypay' });
    shop.japan.pay('fp_1');
    await shop.checkout.webhook('fp_1', 'fake2', shop.japan);
    await expect(heading(page, 'Payment complete')).toBeVisible({ timeout: 12_000 });
  });

  test('an abandoned 3-D Secure check does not lock the order', async ({ page }) => {
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await shop.checkout.start(shop.order.clientToken, { method: 'card' });
    shop.cards.set('fp_1', 'requires_action');
    await shop.checkout.webhook('fp_1', 'fake', shop.cards);
    await open(page, shop.order);
    const other = frameOf(page).getByRole('button', { name: 'Use another payment method' });
    await other.click({ timeout: 15_000 });
    await radio(page, 'Card').check();
    await frameOf(page).getByRole('button', { name: 'Continue' }).click();
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Payment complete')).toBeVisible();
    expect(shop.cards.payments.get('fp_1')?.state).toBe('cancelled');
  });

  test('a refusal after the order expired shows the end of the order', async ({ page }) => {
    const shop = await cardShop(page, { order: { expiresInMinutes: 5 } });
    ({ checkout } = shop);
    await open(page, shop.order);
    await cardInput(page).fill(GOOD_CARD);
    await slowProvider(page, () => {
      shop.checkout.clock.nowMs += 60 * 60_000;
      return { error: { message: "This PaymentIntent's status is canceled." } };
    });
    await pay(page).click();
    await expect(heading(page, 'This order expired')).toBeVisible();
  });

  test('a wallet confirm that fails answers the sheet and shows the refusal', async ({ page }) => {
    const shop = await cardShop(page, { methods: ['apple_pay'] });
    ({ checkout } = shop);
    const errors: Error[] = [];
    page.on('pageerror', (error) => errors.push(error));
    await page.route('https://api.stripe.com/fake/confirm', (route) => route.abort());
    await open(page, shop.order);
    await frameOf(page).getByRole('button', { name: 'Apple Pay' }).click();
    await expect(alertOf(page)).toHaveText(/declined/);
    const failed = () =>
      frameOf(page)
        .locator('main')
        .evaluate(() => (window as any).fakeStripe);
    expect((await failed()).walletFailed).toEqual({ reason: 'fail' });
    expect(errors).toEqual([]);
  });

  test('fields that cannot load say so, and the customer can try again', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await page.route('https://js.stripe.com/**', (route) =>
      route.fulfill({
        contentType: 'text/javascript',
        body: `window.Stripe = () => ({ elements: () => ({ create() {
          const handlers = {};
          return {
            on(event, handler) { handlers[event] = handler; },
            mount() { setTimeout(() => handlers.loaderror?.({}), 20); },
            destroy() {},
          };
        } }) });`,
      }),
    );
    await open(page, shop.order);
    await expect(alertOf(page)).toHaveText('The payment did not start. Try again.');
    await expect(frameOf(page).getByRole('button', { name: 'Try again' })).toBeEnabled();
  });
});

test.describe('one tap', () => {
  const savedCard = (page: Page) => frameOf(page).getByRole('button', { name: /^Pay with Visa/ });

  test('a refused saved card leaves a card form that works', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.saveCard();
    await shop.useLogin(true);
    const order = await shop.order();
    await open(page, order);
    shop.provider.chargeAnswer = 'refused';
    await savedCard(page).dblclick();
    await expect(alertOf(page)).toHaveText(/declined/);
    // Two clicks ask for one proof.
    expect(await page.evaluate(() => globalThis.loginSeen.proofs)).toBe(1);
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Payment complete')).toBeVisible();
    expect((await shop.checkout.getOrder(order.id)).needsReview).toBe(false);
  });

  test('a missing detail is asked for before the proof', async ({ page }) => {
    const shop = await loginShop(page, {
      order: { customerEmail: undefined },
      fields: ['email', 'phone'],
    });
    ({ checkout } = shop);
    await shop.checkout.start(
      (await shop.checkout.createOrder({ reference: 'zero' })).body.clientToken,
      {
        method: 'card',
        saveMethod: true,
        details: { email: 'a@example.com', phone: '0312345678' },
      },
      shop.login,
    );
    shop.provider.pay(shop.provider.last.ref);
    await shop.checkout.webhook(shop.provider.last.ref, 'fake', shop.provider);
    await shop.useLogin(true);
    await open(page, await shop.order());
    await savedCard(page).click();
    await expect(frameOf(page).getByText('Enter a valid value: Phone number')).toBeVisible();
    expect(await page.evaluate(() => globalThis.loginSeen.proofs)).toBe(0);
    await frameOf(page).getByLabel('Phone number').fill('0312345678');
    await savedCard(page).click();
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    // The address of the login is the address of the order.
    expect(shop.provider.last.attempt.details.email).toBe('alice@example.com');
  });

  test('a login token that is too old is renewed without a new sign-in', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.saveCard();
    await shop.useLogin(true);
    await open(page, await shop.order());
    await cardInput(page).waitFor();
    shop.checkout.clock.nowMs += 20 * 60_000;
    await savedCard(page).click();
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    expect(await page.evaluate(() => globalThis.loginSeen.signIns)).toBe(0);
  });

  test('Close during the charge of a saved card is pending, not cancelled', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await shop.saveCard();
    await shop.useLogin(true);
    await open(page, await shop.order());
    await cardInput(page).waitFor();
    await slowCalls(page, '/checkout/attempts', [1500]);
    await savedCard(page).click();
    await page.waitForTimeout(700);
    await frameOf(page).getByRole('button', { name: 'Close' }).click();
    expect(await checkoutResult(page)).toBe('pending');
  });
});

test.describe('the details of the customer', () => {
  test('a detail that is not valid shows an error in the language of the checkout', async ({
    page,
  }) => {
    const shop = await mixedShop(page, ['full_name', 'phone']);
    ({ checkout } = shop);
    await open(page, shop.order);
    await radio(page, 'Convenience store').check();
    const frame = frameOf(page);
    await frame.getByLabel('Full name').fill('   ');
    await frame.getByLabel('Phone number').fill('03');
    await pay(page).click();
    await expect(frame.getByText('Enter a valid value: Full name')).toBeVisible();
    await expect(frame.getByText('Enter a valid value: Phone number')).toBeVisible();
    await expect(frame.getByLabel('Full name')).toHaveAttribute('aria-invalid', 'true');
    expect(shop.japan.calls).toEqual([]);
  });

  test('the provider refuses a detail: the field is still there, with its value', async ({
    page,
  }) => {
    const shop = await mixedShop(page, ['phone']);
    ({ checkout } = shop);
    await open(page, shop.order);
    const frame = frameOf(page);
    await radio(page, 'Convenience store').check();
    await frame.getByRole('combobox', { name: 'Store' }).selectOption('lawson');
    await frame.getByLabel('Phone number').fill('0000000000');
    shop.japan.startAnswer = 'refused';
    await pay(page).click();
    await expect(alertOf(page)).toHaveText(/did not accept the details/);
    await expect(frame.getByLabel('Phone number')).toHaveValue('0000000000');
    shop.japan.startAnswer = 'ok';
    await frame.getByLabel('Phone number').fill('0312345678');
    await frame.getByRole('button', { name: 'Try again' }).click();
    await expect(heading(page, 'Pay at the store')).toBeVisible();
    expect(shop.japan.last.attempt.details.phone).toBe('0312345678');
  });

  test('half of an address does not start a card payment', async ({ page }) => {
    const shop = await cardShop(page, {
      methods: ['card', 'konbini'],
      fields: ['email'],
      order: { customerEmail: undefined },
    });
    ({ checkout } = shop);
    await open(page, shop.order);
    await radio(page, 'Convenience store').check();
    await frameOf(page).getByLabel('Email address').fill('bu');
    await radio(page, 'Card').check();
    await expect(frameOf(page).getByLabel('Email address')).toBeVisible();
    expect(shop.provider.calls).toEqual([]);
    await frameOf(page).getByLabel('Email address').fill('guest@example.com');
    await frameOf(page).getByRole('button', { name: 'Continue' }).click();
    await expect(cardInput(page)).toBeVisible();
    // The customer can correct it, and the payment starts again with the new one.
    await frameOf(page).getByRole('button', { name: 'Change your details' }).click();
    await frameOf(page).getByLabel('Email address').fill('right@example.com');
    await frameOf(page).getByRole('button', { name: 'Continue' }).click();
    await expect(cardInput(page)).toHaveCount(1);
    expect(shop.provider.last.attempt.details.email).toBe('right@example.com');
  });
});

test.describe('the dialog and the page', () => {
  test('a network fault at the start can be tried again', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    let faults = 1;
    await page.route(`${CHECKOUT_ORIGIN}/checkout/session**`, (route) =>
      faults-- > 0 ? route.abort() : route.fallback(),
    );
    await open(page, shop.order);
    await expect(heading(page, 'The checkout has no connection')).toBeVisible();
    await frameOf(page).getByRole('button', { name: 'Try again' }).click();
    await expect(cardInput(page)).toBeVisible();
  });

  test('a login that never answers gives a guest, who can pay', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await page.evaluate(() => {
      (globalThis as Record<string, unknown>).testIdentity = {
        token: () => new Promise(() => {}),
        signIn: () => new Promise(() => {}),
      };
    });
    await open(page, await shop.order());
    await expect(cardInput(page)).toBeVisible({ timeout: 15_000 });
  });

  test('a login that throws gives a guest', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    await page.evaluate(() => {
      (globalThis as Record<string, unknown>).testIdentity = {
        token() {
          throw new Error('The login failed');
        },
        signIn: async () => null,
      };
    });
    await open(page, await shop.order());
    await expect(cardInput(page)).toBeVisible();
  });

  test('a checkout origin that does not answer ends the checkout as failed', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await page.route(`${CHECKOUT_ORIGIN}/`, (route) => route.abort());
    await open(page, shop.order);
    await expect
      .poll(() => page.evaluate(() => globalThis.checkoutDone), { timeout: 25_000 })
      .toBe('failed');
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(0);
  });

  test('options that the frame cannot use are an error for the developer', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    const errorOf = (options: Record<string, unknown>) =>
      page.evaluate(
        ({ clientToken, options: change }) =>
          globalThis.checkoutClient
            .createCheckout({
              checkoutOrigin: 'https://checkout.example.test',
              publishableKey: 'pk_project_1',
            })
            .open({ clientToken, ...change } as never)
            .then(
              () => null,
              (error: Error) => error.message,
            ),
        { clientToken: shop.order.clientToken, options },
      );
    expect(await errorOf({ locale: 'ja-JP' })).toContain('locale');
    expect(await errorOf({ layout: 'grid' })).toContain('layout');
    expect(await errorOf({ clientToken: '' })).toContain('client token');
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(0);
    // A method that this version does not know is left out.
    await open(page, shop.order, { options: { methods: ['jpyc', 'card'] } });
    await expect(cardInput(page)).toBeVisible();
  });

  test('a double click on the pay button of the shop opens one checkout', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    const results = page.evaluate(async (clientToken) => {
      const client = globalThis.checkoutClient.createCheckout({
        checkoutOrigin: 'https://checkout.example.test',
        publishableKey: 'pk_project_1',
      });
      const both = await Promise.all([client.open({ clientToken }), client.open({ clientToken })]);
      return both.map((result) => result.kind);
    }, shop.order.clientToken);
    await cardInput(page).waitFor();
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(1);
    await frameOf(page).getByRole('button', { name: 'Close' }).click();
    expect(await results).toEqual(['cancelled', 'cancelled']);
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(0);
  });

  test('a sign-in that ends after the close brings nothing back', async ({ page }) => {
    const shop = await loginShop(page);
    ({ checkout } = shop);
    const errors: Error[] = [];
    page.on('pageerror', (error) => errors.push(error));
    await page.evaluate(() => {
      (globalThis as Record<string, unknown>).testIdentity = {
        token: async () => null,
        signIn: () => new Promise((resolve) => setTimeout(() => resolve('late'), 800)),
      };
    });
    await open(page, await shop.order());
    await frameOf(page)
      .getByRole('button', { name: /^Sign in/ })
      .click();
    await page.keyboard.press('Escape');
    expect(await checkoutResult(page)).toBe('cancelled');
    await page.waitForTimeout(1200);
    expect(errors).toEqual([]);
    await expect(page.locator('iframe[title="Checkout"]')).toHaveCount(0);
  });

  test('Escape that ends a conversion of an input method does not close', async ({ page }) => {
    const shop = await mixedShop(page, ['full_name']);
    ({ checkout } = shop);
    await open(page, shop.order);
    await radio(page, 'Convenience store').check();
    const name = frameOf(page).getByLabel('Full name');
    await name.focus();
    await name.evaluate((input) =>
      input.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', isComposing: true, bubbles: true }),
      ),
    );
    await page.waitForTimeout(300);
    await expect(name).toBeVisible();
  });

  test('each new screen gets the focus and is announced', async ({ page }) => {
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await open(page, shop.order);
    await radio(page, 'Convenience store').check();
    await frameOf(page).getByRole('combobox', { name: 'Store' }).selectOption('lawson');
    await pay(page).click();
    await expect(heading(page, 'Pay at the store')).toBeFocused();
    await expect(frameOf(page).locator('.co-hidden')).toHaveText('Pay at the store');
    await frameOf(page).getByRole('button', { name: 'Use another payment method' }).click();
    await expect(frameOf(page).getByRole('radio').first()).toBeFocused();
    // The voucher is still valid, so the result is not `cancelled`.
    await frameOf(page).getByRole('button', { name: 'Close' }).click();
    expect(await checkoutResult(page)).toBe('pending');
  });

  test('the font and the text colour of the theme reach the Seams texts', async ({ page }) => {
    const shop = await cardShop(page);
    ({ checkout } = shop);
    await open(page, shop.order, {
      options: { theme: { fontFamily: 'Georgia', accent: '#ffee00' } },
    });
    await expect(frameOf(page).locator('h1')).toHaveCSS('font-family', /^Georgia/);
    await expect(pay(page)).toHaveCSS('color', 'rgb(0, 0, 0)');
  });

  test('seven methods as tabs fit on a phone', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 700 });
    const shop = await cardShop(page, {
      methods: [
        'card',
        'apple_pay',
        'google_pay',
        'konbini',
        'bank_transfer',
        'pay_easy',
        'paypay',
      ],
    });
    ({ checkout } = shop);
    await open(page, shop.order, { options: { layout: 'tabs' } });
    await radio(page, 'PayPay').waitFor({ state: 'attached' });
    const fits = await frameOf(page)
      .locator('main')
      .evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
    expect(fits).toBe(true);
  });
});

test.describe('a wallet app and the return page', () => {
  async function atTheWallet(page: Page, rest: Record<string, unknown> = {}) {
    const shop = await mixedShop(page);
    ({ checkout } = shop);
    await open(page, shop.order, rest);
    await radio(page, 'PayPay').check();
    await pay(page).click();
    await heading(page, 'Approve the payment with PayPay').waitFor();
    return shop;
  }

  test('the receipt comes also when the customer never used the link of the screen', async ({
    page,
  }) => {
    const shop = await atTheWallet(page);
    shop.japan.pay('fp_1');
    await shop.checkout.webhook('fp_1', 'fake2', shop.japan);
    await expect(heading(page, 'Payment complete')).toBeVisible();
  });

  test('a closed wallet tab: the customer opens it again, or takes another method', async ({
    page,
  }) => {
    await atTheWallet(page, { inline: true });
    const [wallet] = await Promise.all([
      page.waitForEvent('popup'),
      frameOf(page).getByRole('link', { name: 'Open PayPay' }).click(),
    ]);
    await wallet.close();
    const frame = frameOf(page);
    await frame.getByRole('button', { name: 'Open PayPay' }).click();
    await expect(frame.getByRole('link', { name: 'Open PayPay' })).toBeVisible();
    await frame.getByRole('button', { name: 'Use another payment method' }).click();
    await expect(radio(page, 'Card')).toBeVisible();
  });

  test('Escape at the wallet is pending, not cancelled', async ({ page }) => {
    await atTheWallet(page);
    await page.keyboard.press('Escape');
    expect(await checkoutResult(page)).toBe('pending');
  });

  test('a return page with no payment goes back to the list', async ({ page }) => {
    const shop = await cardShop(page, { cardFields: 'komoju' });
    ({ checkout } = shop);
    await open(page, shop.order);
    await cardInput(page).waitFor();
    // KOMOJU also sends the customer back when the customer stops.
    await frameOf(page)
      .locator('main')
      .evaluate(() => {
        location.href = '/return?session_id=fp_1';
      });
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    await expect(cardInput(page)).toBeVisible({ timeout: 25_000 });
  });

  test('KOMOJU: the second card pays, and the first refusal does not come back', async ({
    page,
  }) => {
    const shop = await cardShop(page, { cardFields: 'komoju' });
    ({ checkout } = shop);
    await open(page, shop.order);
    await cardInput(page).fill(DECLINED_CARD);
    await pay(page).click();
    await expect(alertOf(page)).toHaveText('KOMOJU declined the card.');
    await page.route('https://komoju.com/fake/pay', (route) => {
      shop.provider.pay('fp_1');
      return route.fulfill({
        contentType: 'application/json',
        headers: { 'access-control-allow-origin': '*' },
        body: JSON.stringify({ redirect_url: `${CHECKOUT_ORIGIN}/return?session_id=fp_1` }),
      });
    });
    await cardInput(page).fill(GOOD_CARD);
    await pay(page).click();
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    await page.waitForTimeout(3000);
    await expect(heading(page, 'Confirming your payment')).toBeVisible();
    await shop.checkout.webhook('fp_1', 'fake', shop.provider);
    await expect(heading(page, 'Payment complete')).toBeVisible();
  });
});
