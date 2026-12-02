import { createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { WalletSettingsPage } from '../../../packages/mpc-wallet/src/react/components/AccountMenuButton';
import { provideSeams } from './seamsContextStub';

/**
 * A page module that renders the settings page of a locked wallet below `MpcWalletProvider`. The
 * check sets `window.__settings.outcome` before it loads the module; the fake wallet answers each
 * unlock and restore with it and records every call in `window.__settings.calls`.
 */

export type SettingsOutcome = 'opened' | 'cancelled' | 'failed';

export type SettingsCall = readonly [name: string, input?: unknown];

type SettingsWindow = Window & {
  __settings: { outcome: SettingsOutcome; walletId: string; calls: SettingsCall[] };
};

const state = (window as unknown as SettingsWindow).__settings;

async function answer(kind: 'unlocked' | 'restored') {
  if (state.outcome === 'failed') throw new Error('The passkey prompt was closed.');
  return state.outcome === 'cancelled' ? { kind: 'cancelled' } : { kind, walletId: state.walletId };
}

provideSeams({
  seams: { config: { setTheme: () => {} } },
  account: {
    unlock: async () => {
      state.calls.push(['unlock']);
      return await answer('unlocked');
    },
    restore: async (request: unknown) => {
      state.calls.push(['restore', request]);
      return await answer('restored');
    },
  },
  loginState: { isLoggedIn: false, walletId: null, currentAuthMethod: { kind: 'none' } },
  refreshSession: async (walletId: string) => {
    state.calls.push(['refreshSession', walletId]);
  },
});

const root = document.createElement('div');
document.body.append(root);
createRoot(root).render(createElement(WalletSettingsPage));
