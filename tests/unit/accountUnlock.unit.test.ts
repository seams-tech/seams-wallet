import { expect, test } from '@playwright/test';
import { IndexedDBManager } from '@/core/indexedDB';
import { unlockAccountWallet } from '@/SeamsWeb/walletIframe/host/accountUnlock';
import { createAuthWalletIframeHandlers } from '@/SeamsWeb/walletIframe/host/handlers/auth';
import type { HandlerDeps } from '@/SeamsWeb/walletIframe/host/handlers/walletIframeHandler.types';

// The Wallet host unlocks with VoiceID only the wallet of the account that is signed in on its
// origin. The page names neither the wallet nor the method, and another wallet of this browser
// does not change the answer.

const ACCOUNT = 'acct_0123456789abcdefABCDEF';
const OTHER = 'acct_ABCDEFabcdef0123456789';
const SESSION = 'seams-auth:v1:session:project:dev';
const unlocked = { success: true, walletId: ACCOUNT };

type Unlock = Parameters<typeof unlockAccountWallet>[0]['unlockWithAuthMethod'];

/** A browser with VoiceID of two wallets. The answers of the Auth Worker name the account. */
function browser(input: {
  readonly login: boolean;
  readonly answer: object;
  readonly enrolled?: readonly string[];
}) {
  const enrolled = input.enrolled ?? [ACCOUNT, OTHER];
  const storage = new Map<string, string>();
  if (input.login) {
    const session = { sessionToken: 'session', accountId: OTHER, authApiUrl: 'https://auth.test' };
    storage.set(SESSION, JSON.stringify(session));
  }
  const asked: { url: string; headers: Record<string, string> }[] = [];
  const methods = enrolled.map((walletId) => ({
    walletId,
    walletAuthorityId: `authority:${walletId}`,
    walletAuthMethodId: `voiceid:${walletId}`,
    kind: 'voiceid',
    status: 'active',
  }));
  const replaced: [object, string, unknown][] = [
    [globalThis, 'localStorage', { getItem: (key: string) => storage.get(key) ?? null }],
    [
      globalThis,
      'fetch',
      async (url: string, init: { headers: Record<string, string> }) => {
        asked.push({ url, headers: init.headers });
        return { status: 200, json: async () => input.answer };
      },
    ],
    [
      IndexedDBManager,
      'resolveSelectedWalletAuthority',
      async (walletId: string) => ({
        kind: 'resolved',
        authority: { authorityId: `authority:${walletId}` },
      }),
    ],
    [
      IndexedDBManager,
      'listWalletAuthMethodsV2ForWallet',
      async (walletId: string) => methods.filter((method) => method.walletId === walletId),
    ],
    [IndexedDBManager, 'getAppState', async () => undefined],
  ];
  const before = replaced.map(([target, name]) => Object.getOwnPropertyDescriptor(target, name));
  for (const [target, name, value] of replaced) {
    Object.defineProperty(target, name, { value, configurable: true, writable: true });
  }
  const restore = () =>
    replaced.forEach(([target, name], index) => {
      const descriptor = before[index];
      if (descriptor) Object.defineProperty(target, name, descriptor);
      else Reflect.deleteProperty(target, name);
    });
  return { asked, restore };
}

function dependencies(unlockWithAuthMethod: Unlock) {
  const unused = async () => {
    throw new Error('VoiceID used another unlock');
  };
  return {
    configs: { registration: { publishableKey: 'pk_1', projectEnvironmentId: 'project:dev' } },
    appOrigin: 'https://app.test',
    unlock: unused,
    syncAccount: unused,
    startEmailUnlock: unused,
    unlockWithAuthMethod,
    surface: {},
  } as unknown as Parameters<typeof unlockAccountWallet>[0];
}

async function unlockWithVoice(input: Parameters<typeof browser>[0]) {
  const { asked, restore } = browser(input);
  const unlocks: unknown[] = [];
  const assertActive = () => {};
  const unlock = (async (args, active) => {
    unlocks.push({ args, active: active === assertActive });
    return unlocked;
  }) as Unlock;
  try {
    const result = await unlockAccountWallet(
      dependencies(unlock),
      { with: 'voiceid' },
      assertActive,
    ).catch((error: Error) => error.message);
    return { result, unlocks, asked };
  } finally {
    restore();
  }
}

const account = { ok: true, accountId: ACCOUNT, methodId: null, methods: [] };

test('VoiceID unlocks the wallet that the Auth Worker names, with its method on this device', async () => {
  const { result, unlocks, asked } = await unlockWithVoice({ login: true, answer: account });
  expect(result).toEqual({ walletId: ACCOUNT });
  const args = {
    walletId: ACCOUNT,
    walletAuthMethodId: `voiceid:${ACCOUNT}`,
    method: 'voiceid',
  };
  expect(unlocks).toEqual([{ args, active: true }]);
  // The Auth Worker checks the app that asks.
  expect(asked).toHaveLength(1);
  expect(asked[0]).toMatchObject({
    url: 'https://auth.test/v1/account',
    headers: {
      authorization: 'Bearer pk_1',
      'x-seams-environment-id': 'project:dev',
      'x-seams-app-origin': 'https://app.test',
      'x-seams-session': 'session',
    },
  });
});

test('no login, an ended login and a wallet without VoiceID open no VoiceID', async () => {
  const none = await unlockWithVoice({ login: false, answer: account });
  expect(none.result).toBe('Sign in before you use the wallet of the account.');
  expect(none.asked).toEqual([]);

  const answer = { ok: false, code: 'unauthorized', message: 'The session ended.' };
  const ended = await unlockWithVoice({ login: true, answer });
  expect(ended.result).toBe('The session ended.');

  const other = await unlockWithVoice({ login: true, answer: account, enrolled: [OTHER] });
  expect(other.result).toBe('Activate VoiceID on this device before unlocking this wallet.');

  for (const attempt of [none, ended, other]) expect(attempt.unlocks).toEqual([]);
});

/** One PM_UNLOCK_ACCOUNT of a page. */
async function post(payload: unknown, cancelledAfter = false, cancelledInRead = false) {
  const calls: unknown[] = [];
  let cancelled = false;
  const runtime = {
    auth: {
      unlockAccount: async ({ with: method }: { with?: string }, assertActive: () => void) => {
        calls.push(['unlock', method]);
        cancelled = cancelledAfter;
        if (cancelled) expect(assertActive).toThrow('cancelled');
        else assertActive();
        return { walletId: ACCOUNT };
      },
      lock: async () => void calls.push(['lock']),
    },
  };
  const deps = {
    getWalletRuntime: () => runtime,
    isCancelled: () => cancelled,
    respondIfCancelled: () => cancelled,
    publishCurrentSession: async () => {
      cancelled ||= cancelledInRead;
      calls.push(['publish']);
    },
    post: ({ type }: { type: string }) => void calls.push([type]),
    postProgress: () => {},
  } as unknown as HandlerDeps;
  const handle = createAuthWalletIframeHandlers(deps).PM_UNLOCK_ACCOUNT;
  const request = { type: 'PM_UNLOCK_ACCOUNT', requestId: 'request-1', payload };
  await handle?.(request as Parameters<NonNullable<typeof handle>>[0]);
  return calls;
}

test('the page names VoiceID or nothing', async () => {
  const end = [['publish'], ['PM_RESULT']];
  expect(await post({ with: 'voiceid' })).toEqual([['unlock', 'voiceid'], ...end]);
  expect(await post({})).toEqual([['unlock', undefined], ...end]);
  expect(await post(undefined)).toEqual([['unlock', undefined], ...end]);
  for (const method of ['passkey', 'email_otp', '', null, 1]) {
    await expect(post({ with: method })).rejects.toThrow('cannot unlock with this method');
  }
});

test('a wallet that opens after the page cancelled the request is locked', async () => {
  expect(await post({}, false, true)).toEqual([
    ['unlock', undefined],
    ['publish'],
    ['lock'],
    ['publish'],
  ]);
  expect(await post({ with: 'voiceid' }, true)).toEqual([
    ['unlock', 'voiceid'],
    ['lock'],
    ['publish'],
  ]);
});
