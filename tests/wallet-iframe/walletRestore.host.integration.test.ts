import { expect, test, type Page } from '@playwright/test';
import type { WalletIframeRouter } from '@/SeamsWeb/walletIframe/client/router';
import type { WalletRestoreRequest } from '@/SeamsWeb/walletIframe/shared/walletRestore';
import { buildWalletServiceHtml } from '@/plugins/plugin-utils';
import { setupBasicPasskeyTest } from '../setup';
import { injectImportMap } from '../setup/bootstrap';
import { registerWalletServiceRoute } from './harness';

// `wallet.restore` of a page: its card is in the page's own modal, drawn by the wallet origin.

const WALLET_ORIGIN = 'https://wallet.example.localhost';
const WALLET_SERVICE_ROUTE = '**://wallet.example.localhost/wallet-service*';
const OWNER_TAG = 'wallet-restore-test';
const HOST_HTML = buildWalletServiceHtml('/_test-sdk/esm/sdk', undefined, 'runtime');
const CODE = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

type RestoreWindow = Window & {
  __restoreRouter?: WalletIframeRouter;
  __restoreResult?: Promise<unknown>;
};

async function openRestore(page: Page, method: WalletRestoreRequest['with']): Promise<void> {
  await page.evaluate(
    async ({ walletOrigin, ownerTag, method }) => {
      const { WalletIframeRouter } = await import(
        '/_test-sdk/esm/SeamsWeb/walletIframe/client/router.js'
      );
      const testWindow = window as RestoreWindow;
      testWindow.__restoreRouter ??= new WalletIframeRouter({
        hostConfig: (window as any).__SEAMS_TEST_HOST_CONFIG__,
        walletOrigin,
        servicePath: '/wallet-service',
        sdkBasePath: '/sdk',
        testOptions: { ownerTag },
      });
      testWindow.__restoreResult = testWindow.__restoreRouter
        .restoreWallet({ with: method })
        .catch((error: unknown) => ({ kind: 'test_error', message: String(error) }));
    },
    { walletOrigin: WALLET_ORIGIN, ownerTag: OWNER_TAG, method },
  );
}

const card = (page: Page) =>
  page.frameLocator(`iframe[data-seams-owner="${OWNER_TAG}"]`).locator('.seams-restore-surface');

const result = (page: Page) => page.evaluate(() => (window as RestoreWindow).__restoreResult);

test.beforeEach(async ({ page }) => {
  await setupBasicPasskeyTest(page, { skipSeamsWebInit: true, injectWalletServiceImportMap: true });
  await page.goto('/');
  await injectImportMap(page);
  await registerWalletServiceRoute(page, HOST_HTML, WALLET_SERVICE_ROUTE);
});

test.afterEach(async ({ page }) => {
  await page.evaluate(() => (window as RestoreWindow).__restoreRouter?.dispose());
});

test('recovery shows the code entry only, and Back ends it', async ({ page }) => {
  await openRestore(page, 'recovery_code');
  const code = card(page).locator('[data-recovery-code]');
  await expect(code).toBeVisible({ timeout: 30_000 });
  await expect(card(page).getByText('Recover or link wallet')).toHaveCount(0);
  await expect(card(page).locator('[data-auth-menu-mode], [data-auth-menu-provider]')).toHaveCount(
    0,
  );
  // The card is in a modal of the page, and the page has no part of it.
  const dialog = page.locator('dialog.seams-wallet-overlay-dialog');
  await expect(dialog).toHaveJSProperty('open', true);
  expect(await dialog.evaluate((element) => element.matches(':modal'))).toBe(true);
  await expect(page.locator('.seams-restore-surface')).toHaveCount(0);

  await code.fill(CODE);
  await card(page).getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(card(page).locator('[data-recovery-target="passkey"]')).toBeVisible();
  // Google stays with the auth menu.
  await expect(card(page).locator('[data-recovery-target]')).toHaveCount(1);
  // The box of the modal takes the height of the new view.
  await expect
    .poll(async () => {
      const [box, drawn] = await Promise.all([dialog.boundingBox(), card(page).boundingBox()]);
      return Math.abs((box?.height ?? 0) - (drawn?.height ?? -100));
    })
    .toBeLessThan(2);

  await card(page).getByRole('button', { name: 'Back to recovery code' }).click();
  await expect(code).toHaveValue(CODE);
  await card(page).getByRole('button', { name: 'Back', exact: true }).click();
  expect(await result(page)).toEqual({ kind: 'cancelled' });
  await expect(card(page)).toHaveCount(0);
  await expect(dialog).not.toBeVisible();
});

test('a linked device shows the choice of its method, and Close ends it', async ({ page }) => {
  await openRestore(page, 'linked_device');
  await expect(card(page).locator('input[name="linked-device-factor"]').first()).toBeVisible({
    timeout: 30_000,
  });
  await card(page).getByRole('button', { name: 'Close', exact: true }).click();
  expect(await result(page)).toEqual({ kind: 'cancelled' });
  await expect(card(page)).toHaveCount(0);
});

test('Escape ends the card, and a second restore opens a new one', async ({ page }) => {
  await openRestore(page, 'recovery_code');
  await expect(card(page).locator('[data-recovery-code]')).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
  expect(await result(page)).toEqual({ kind: 'cancelled' });

  await openRestore(page, 'linked_device');
  await expect(card(page).locator('input[name="linked-device-factor"]').first()).toBeVisible();
  await expect(card(page)).toHaveCount(1);
  await expect(card(page).locator('[data-recovery-code]')).toHaveCount(0);
});

test('a page that cancels its requests ends the card', async ({ page }) => {
  await openRestore(page, 'recovery_code');
  await expect(card(page).locator('[data-recovery-code]')).toBeVisible({ timeout: 30_000 });
  await page.evaluate(() => (window as RestoreWindow).__restoreRouter?.cancelAll());
  expect(await result(page)).toEqual({ kind: 'cancelled' });
  await expect(card(page)).toHaveCount(0);
});

test('the wallet host refuses another way to restore', async ({ page }) => {
  await openRestore(page, 'google' as WalletRestoreRequest['with']);
  expect(await result(page)).toEqual({
    kind: 'test_error',
    message: 'Error: The wallet cannot be restored this way.',
  });
  await expect(card(page)).toHaveCount(0);
});

test('a cancel of an answered request locks what the request opened', async ({ page }) => {
  await openRestore(page, 'recovery_code');
  await expect(card(page).locator('[data-recovery-code]')).toBeVisible({ timeout: 30_000 });
  const host = page.frames().find((frame) => frame.url().startsWith(WALLET_ORIGIN));
  if (!host) throw new Error('The wallet host has no frame');
  // The module that the running host loaded, whatever its build named it.
  await host.evaluate(async () => {
    const loaded = performance.getEntriesByType('resource').map(({ name }) => name);
    const url = loaded.find((name) => /\/openedWallet[^/]*\.js$/.test(name));
    if (!url) throw new Error('The host did not load the module');
    const module: Record<string, unknown> = await import(url);
    // `rememberOpenedWallet` takes two values. The build gave it another name.
    const remember = Object.values(module).find(
      (value) => typeof value === 'function' && value.length === 2,
    ) as (requestId: string, lock: () => Promise<void>) => void;
    remember('answered', async () => {
      document.documentElement.dataset.locked = 'true';
    });
  });
  await page.evaluate(() => (window as RestoreWindow).__restoreRouter?.cancelRequest('other'));
  await page.evaluate(() => (window as RestoreWindow).__restoreRouter?.cancelRequest('answered'));
  await expect(host.locator('html[data-locked]')).toHaveCount(1);
});

test('the sign-in menu opens after a restore that the page cancelled', async ({ page }) => {
  await openRestore(page, 'recovery_code');
  await expect(card(page).locator('[data-recovery-code]')).toBeVisible({ timeout: 30_000 });
  await page.evaluate(() => (window as RestoreWindow).__restoreRouter?.cancelAll());
  await expect(card(page)).toHaveCount(0);
  await page.evaluate(async () => {
    const { buildHostedAuthMenuOpenRequest } = await import(
      '/_test-sdk/esm/SeamsWeb/walletIframe/shared/messages.js'
    );
    const authMenuSessionId = 'menu-after-restore' as never;
    void (window as RestoreWindow).__restoreRouter?.openHostedAuthMenu(
      buildHostedAuthMenuOpenRequest({ authMenuSessionId }),
    );
  });
  const host = page.frameLocator(`iframe[data-seams-owner="${OWNER_TAG}"]`);
  await expect(host.locator('[data-auth-menu-mode]')).toBeVisible({ timeout: 30_000 });
  await expect(card(page)).toHaveCount(0);
});
