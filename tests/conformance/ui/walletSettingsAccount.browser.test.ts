import { expect, test, type Page } from '@playwright/test';
import { renderFixture } from './accountMenuFixture';
import type { SettingsCall, SettingsOutcome } from './walletSettingsAccount.fixture';

/**
 * The settings page of a locked wallet below `MpcWalletProvider` (row G8 of step 8). The account
 * names the wallet, so the page shows no sign-in menu: it unlocks or restores through the wallet
 * of `createMpcWallet`, and then reads the session of the wallet that opened.
 */

const WALLET_ID = 'acct_0123456789abcdefABCDEF';

async function renderPage(page: Page, baseURL: string | undefined, outcome: SettingsOutcome) {
  const fixture = new URL('./walletSettingsAccount.fixture.ts', import.meta.url);
  await renderFixture(page, baseURL, fixture, '__settings', {
    outcome,
    walletId: WALLET_ID,
    calls: [],
  });
}

function calls(page: Page): Promise<SettingsCall[]> {
  return page.evaluate(() => Reflect.get(window, '__settings').calls as SettingsCall[]);
}

test('the locked page unlocks through the account, with no sign-in menu', async ({
  page,
  baseURL,
}) => {
  await renderPage(page, baseURL, 'opened');
  await expect(page.getByRole('heading', { name: 'Wallet settings' })).toBeVisible();
  await expect(page.locator('iframe')).toHaveCount(0);
  await page.getByRole('button', { name: 'Unlock wallet', exact: true }).click();
  await expect.poll(() => calls(page)).toEqual([['unlock'], ['refreshSession', WALLET_ID]]);
});

test('a browser with no method of the wallet restores it with a code or another device', async ({
  page,
  baseURL,
}) => {
  await renderPage(page, baseURL, 'opened');
  const restore = page.getByRole('region', { name: 'Recover or link wallet' });
  await restore.getByRole('button', { name: 'Recovery code', exact: true }).click();
  await expect(restore.getByRole('button', { name: 'Link this device' })).toBeEnabled();
  await restore.getByRole('button', { name: 'Link this device', exact: true }).click();
  await expect
    .poll(() => calls(page))
    .toEqual([
      ['restore', { with: 'recovery_code' }],
      ['refreshSession', WALLET_ID],
      ['restore', { with: 'linked_device' }],
      ['refreshSession', WALLET_ID],
    ]);
});

test('a closed sign-in reads no session, and a failed unlock shows its error', async ({
  page,
  baseURL,
}) => {
  await renderPage(page, baseURL, 'cancelled');
  const unlock = page.getByRole('button', { name: 'Unlock wallet', exact: true });
  await unlock.click();
  await expect(unlock).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveCount(0);
  expect(await calls(page)).toEqual([['unlock']]);

  await renderPage(page, baseURL, 'failed');
  await page.getByRole('button', { name: 'Unlock wallet', exact: true }).click();
  await expect(page.getByRole('alert')).toHaveText('The passkey prompt was closed.');
  await expect(page.getByRole('button', { name: 'Unlock wallet', exact: true })).toBeEnabled();
  expect(await calls(page)).toEqual([['unlock']]);
});
