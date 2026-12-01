import { expect, test, type Page } from '@playwright/test';
import { setupBasicPasskeyTest } from '../setup';
import { injectImportMap } from '../setup/bootstrap';

// The wallet of a page and the account of the page. A wallet is open only for its own account.

const ACCOUNT = 'acct_0123456789abcdefABCDEF';
const OTHER = 'acct_ABCDEFabcdef0123456789';

test.beforeEach(async ({ page }) => {
  await setupBasicPasskeyTest(page, { skipSeamsWebInit: true });
  await page.goto('/');
  await injectImportMap(page);
});

/** The locks of a wallet that is open for `open`, after the login of the page is `accountId`. */
async function locksAfter(
  page: Page,
  login: { readonly open: string | null; readonly accountId: string | null },
): Promise<number> {
  return await page.evaluate(async ({ open, accountId }) => {
    const module = await import('/_test-sdk/esm/mpcWallet/createMpcWallet.js');
    const { defineSeamsConfig } = await import('/_test-sdk/esm/client.js');
    let changed: (next: string | null) => void = () => {};
    const config = defineSeamsConfig({
      relayerUrl: 'https://api.example.test',
      walletOrigin: 'https://sign.example.test',
      projectEnvironmentId: 'project:dev',
      publishableKey: 'pk_test_1',
      chains: [{ network: 'near-testnet' }],
    });
    const wallet = module.createMpcWallet({
      ...config,
      auth: {
        token: async () => null,
        signIn: async () => null,
        onSessionChange: (listener: typeof changed) => {
          changed = listener;
          return () => {};
        },
      },
    });
    let locks = 0;
    const authentication = open
      ? { kind: 'authenticated', walletId: open }
      : { kind: 'unauthenticated' };
    Object.defineProperty(module.walletInternals(wallet).client, 'auth', {
      value: {
        getSession: async () => ({ authentication }),
        lock: async () => {
          locks += 1;
        },
      },
    });
    changed(accountId);
    await new Promise((resolve) => setTimeout(resolve, 0));
    return locks;
  }, login);
}

test('a sign-out and the sign-in of another account lock the wallet, and nothing else does', async ({
  page,
}) => {
  expect(await locksAfter(page, { open: ACCOUNT, accountId: null })).toBe(1);
  expect(await locksAfter(page, { open: ACCOUNT, accountId: OTHER })).toBe(1);
  expect(await locksAfter(page, { open: ACCOUNT, accountId: ACCOUNT })).toBe(0);
  expect(await locksAfter(page, { open: null, accountId: OTHER })).toBe(0);
});

test('an unlock names only VoiceID, and it needs the login of the account', async ({ page }) => {
  const unlocks = await page.evaluate(async (accountId) => {
    const module = await import('/_test-sdk/esm/mpcWallet/createMpcWallet.js');
    const { defineSeamsConfig } = await import('/_test-sdk/esm/client.js');
    let token: string | null = null;
    const wallet = module.createMpcWallet({
      ...defineSeamsConfig({
        relayerUrl: 'https://api.example.test',
        walletOrigin: 'https://sign.example.test',
        projectEnvironmentId: 'project:dev',
        publishableKey: 'pk_test_1',
        chains: [{ network: 'near-testnet' }],
      }),
      auth: {
        token: async () => token,
        signIn: async () => null,
        onSessionChange: () => () => {},
      },
    });
    const asked: unknown[] = [];
    Object.defineProperty(module.walletInternals(wallet).client, 'auth', {
      value: {
        unlockAccount: async (options: unknown) => {
          asked.push(options);
          return { walletId: accountId };
        },
      },
    });
    const cancelled = await wallet.unlock({ with: 'voiceid' });
    token = 'login-token';
    const unlocked = [await wallet.unlock({ with: 'voiceid' }), await wallet.unlock()];
    return { cancelled, unlocked, asked };
  }, ACCOUNT);
  const unlocked = { kind: 'unlocked', walletId: ACCOUNT };
  expect(unlocks).toEqual({
    cancelled: { kind: 'cancelled' },
    unlocked: [unlocked, unlocked],
    asked: [{ with: 'voiceid' }, {}],
  });
});
