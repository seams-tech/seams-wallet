import { expect, test, type Page } from '@playwright/test';
import { build } from 'esbuild';
import path from 'node:path';
import { GOOD_CARD, openShop } from './browser';
import { openCheckout, SHOP_ORIGIN, type TestCheckout } from './harness';

const root = path.resolve(import.meta.dirname, '../..');
let checkout: TestCheckout;
test.afterEach(async () => {
  await checkout.close();
});

declare global {
  // What the React page offers to a test.
  var reactPage: {
    render(props: Record<string, unknown>): void;
    unmount(): void;
    results: string[];
    mounts: number;
  };
}

async function openReactShop(page: Page): Promise<string> {
  checkout = await openCheckout();
  await checkout.setUp();
  await openShop(page, checkout);
  const bundle = await build({
    stdin: {
      contents: `
        import { createElement, StrictMode } from 'react';
        import { createRoot } from 'react-dom/client';
        import { createCheckout } from './packages/checkout/src/client/index';
        import { CheckoutHost } from './packages/checkout/src/react/index';
        const real = createCheckout({ checkoutOrigin: 'https://checkout.example.test', publishableKey: 'pk_project_1' });
        const root = createRoot(document.getElementById('inline'));
        const page = { results: [], mounts: 0 };
        const checkout = { ...real, mount(element, options) { page.mounts += 1; return real.mount(element, options); } };
        page.render = (props) => root.render(createElement(StrictMode, null,
          createElement(CheckoutHost, { checkout, onResult: (result) => page.results.push(result.kind), ...props })));
        page.unmount = () => root.unmount();
        globalThis.reactPage = page;`,
      resolveDir: root,
      loader: 'ts',
    },
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    define: { 'process.env.NODE_ENV': '"development"' },
    // An app has one React, and the checkout takes it as a peer. A fresh install also keeps the
    // checkout's own React beside the root's, and two copies of React render nothing.
    alias: {
      react: path.join(root, 'node_modules/react'),
      'react-dom': path.join(root, 'node_modules/react-dom'),
    },
    tsconfig: path.join(root, 'packages/checkout/tsconfig.json'),
  });
  await page.route(`${SHOP_ORIGIN}/react-page.js`, (route) =>
    route.fulfill({
      status: 200,
      contentType: 'text/javascript',
      body: bundle.outputFiles[0]!.text,
    }),
  );
  await page.addScriptTag({ type: 'module', url: '/react-page.js' });
  await page.waitForFunction(() => globalThis.reactPage !== undefined);
  return (await checkout.createOrder()).body.clientToken;
}

test('CheckoutHost pays inline, under Strict Mode, and gives one result', async ({ page }) => {
  const clientToken = await openReactShop(page);
  await page.evaluate((token) => globalThis.reactPage.render({ clientToken: token }), clientToken);
  const frame = page.frameLocator('#inline iframe');
  await expect(page.locator('#inline iframe')).toHaveCount(1);
  await frame.getByLabel('Card number').fill(GOOD_CARD);
  await frame.getByRole('button', { name: /^Pay/ }).click();
  await expect.poll(() => page.evaluate(() => globalThis.reactPage.results)).toEqual(['paid']);
});

test('a render with equal values keeps the frame, and a new value starts again', async ({
  page,
}) => {
  const clientToken = await openReactShop(page);
  const render = (props: Record<string, unknown>) =>
    page.evaluate((all) => globalThis.reactPage.render(all), {
      clientToken,
      theme: { radius: 8 },
      ...props,
    });
  await render({});
  await expect(page.frameLocator('#inline iframe').getByLabel('Card number')).toBeVisible();
  const mounts = await page.evaluate(() => globalThis.reactPage.mounts);
  await render({ theme: { radius: 8 }, className: 'shop' });
  expect(await page.evaluate(() => globalThis.reactPage.mounts)).toBe(mounts);
  await render({ locale: 'ja' });
  await expect(
    page.frameLocator('#inline iframe').getByRole('radio', { name: 'クレジットカード' }),
  ).toBeVisible();
  await expect(page.locator('#inline iframe')).toHaveCount(1);
});

test('a component that goes away removes the frame and reports no result', async ({ page }) => {
  const clientToken = await openReactShop(page);
  await page.evaluate((token) => globalThis.reactPage.render({ clientToken: token }), clientToken);
  await expect(page.locator('#inline iframe')).toHaveCount(1);
  await page.evaluate(() => globalThis.reactPage.unmount());
  await expect(page.locator('#inline iframe')).toHaveCount(0);
  expect(await page.evaluate(() => globalThis.reactPage.results)).toEqual([]);
});
