import { WalletLocaleContext } from './WalletLocale';
import { normalizeWalletLocale } from '@/core/ui/locale';
/* `React.FC` below is a type-position reference to the namespace, which .tsx
   resolves globally but the emitted .d.ts does not — leaving `React`
   unresolvable there and degrading every consumer of `useSeams` to `any`.
   Importing the type explicitly makes the declaration self-contained. */
import type * as React from 'react';
import { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { useNearClient } from '../hooks/useNearClient';
import { useAccountInput } from '../hooks/useAccountInput';
import { useLoginStateRefresher } from './useLoginStateRefresher';
import { useNearProvisioningStateRefresh } from './useNearProvisioningStateRefresh';
import { useSeamsContextValue } from './useSeamsContextValue';
import { useWalletIframeLifecycle } from './useWalletIframeLifecycle';
import { getOrCreateSeamsManager } from './seamsManagerSingleton';
import { createBoundWallet } from '../boundWallet';
import { useTransactionReviewOwner } from '../transactionReview/TransactionReviewHost';
import { buildNoCurrentWalletAuthMethod } from '@shared/utils/walletCapabilityBindings';
import type {
  SeamsContextType,
  SeamsContextValue,
  SeamsWalletState,
  SeamsContextProviderProps,
  LoginState,
  AccountInputState,
} from '../types';

const SeamsContext = createContext<SeamsContextValue | undefined>(undefined);

export const SeamsContextProvider: React.FC<SeamsContextProviderProps> = ({
  children,
  config,
  client,
  theme,
}) => {
  const [loginState, setLoginState] = useState<LoginState>({
    isLoggedIn: false,
    walletId: null,
    nearAccountId: null,
    nearPublicKey: null,
    currentAuthMethod: buildNoCurrentWalletAuthMethod(),
    authMethods: [],
    thresholdEcdsaEthereumAddress: null,
    thresholdEcdsaPublicKeyB64u: null,
  });
  const [walletIframeConnected, setWalletIframeConnected] = useState<boolean>(false);

  const nearClient = useNearClient();
  const seams = useMemo(
    () => client ?? getOrCreateSeamsManager(config, nearClient),
    [client, config, nearClient],
  );

  useWalletIframeLifecycle({
    seams,
    setWalletIframeConnected,
    setLoginState,
  });

  const hasExplicitAccountDomainOverride = Boolean(
    typeof config?.relayerAccount === 'string' && String(config.relayerAccount).trim(),
  );

  const accountInputHook = useAccountInput({
    seams,
    // If the host app didn't explicitly provide a relayer account id/domain, allow the hook to
    // best-effort discover it from the Router API `/healthz` endpoint (prevents postfix mismatches).
    ...(hasExplicitAccountDomainOverride
      ? { accountDomain: seams.configs.network.relayer.accountId }
      : {}),
    currentWalletId: loginState.walletId,
    isLoggedIn: loginState.isLoggedIn,
  });

  const {
    inputUsername,
    lastLoggedInUsername,
    lastLoggedInDomain,
    targetAccountId,
    targetWalletId,
    displayPostfix,
    isUsingExistingAccount,
    accountExists,
    passkeyCredentialExists,
    indexDBAccounts,
    indexDBAccountOptions,
    setAccountName,
    refreshAccountData,
  } = accountInputHook;

  const accountInputState: AccountInputState = useMemo(
    () => ({
      inputUsername,
      lastLoggedInUsername,
      lastLoggedInDomain,
      targetAccountId,
      targetWalletId,
      displayPostfix,
      isUsingExistingAccount,
      accountExists,
      passkeyCredentialExists,
      indexDBAccounts,
      indexDBAccountOptions,
    }),
    [
      inputUsername,
      lastLoggedInUsername,
      lastLoggedInDomain,
      targetAccountId,
      targetWalletId,
      displayPostfix,
      isUsingExistingAccount,
      accountExists,
      passkeyCredentialExists,
      indexDBAccounts,
      indexDBAccountOptions,
    ],
  );

  const refreshSession = useLoginStateRefresher({
    seams,
    setLoginState,
    setAccountName,
  });

  useNearProvisioningStateRefresh({
    seams,
    currentWalletId: loginState.walletId,
    refreshSession,
    refreshAccountData,
  });

  /* This effect is a sync channel for the provider's own theme input, not an
     override channel. Parent effects run after child effects, so a redundant
     push here would clobber `seams.config.setAppearance` calls children make during
     mount (e.g. a demo theme switcher) — the manager was already constructed
     with `config.appearance`, so skip until the provider's input diverges from
     what the manager already has. */
  const lastAppearancePushKeyRef = useRef<string | null>(null);
  useEffect(() => {
    const nextAppearance = theme?.appearance
      ? theme.appearance
      : theme?.theme
        ? {
            theme: {
              id: 'react-provider',
              mode: theme.theme,
              colors: {},
            },
          }
        : null;
    if (!nextAppearance) return;
    const key = JSON.stringify(nextAppearance);
    if (lastAppearancePushKeyRef.current === key) return;
    if (
      lastAppearancePushKeyRef.current === null &&
      theme?.appearance &&
      key === JSON.stringify(config.appearance ?? null)
    ) {
      lastAppearancePushKeyRef.current = key;
      return;
    }
    lastAppearancePushKeyRef.current = key;
    seams.config.setAppearance(nextAppearance);
  }, [seams, config.appearance, theme?.appearance, theme?.theme]);

  const value = useSeamsContextValue({
    seams,
    loginState,
    setLoginState,
    walletIframeConnected,
    refreshSession,
    accountInputState,
    setAccountName,
    refreshAccountData,
    hostSetTheme: theme?.setTheme,
  });

  return (
    <WalletLocaleContext.Provider value={normalizeWalletLocale(config.appearance?.locale)}>
      <SeamsContext.Provider value={value}>{children}</SeamsContext.Provider>
    </WalletLocaleContext.Provider>
  );
};

/** Authentication, lifecycle state, and the current wallet's bound signers. */
export function useSeams(): SeamsContextType {
  const context = useContext(SeamsContext);
  if (context === undefined) {
    throw new Error('useSeams must be used within a SeamsContextProvider');
  }
  const { seams, loginState } = context;
  // Review ownership follows the wallet identity while NEAR provisioning completes.
  const { host, owner } = useTransactionReviewOwner(loginState.walletId);
  const walletState = useMemo(bindCurrentWallet.bind(null, seams, loginState, host, owner), [
    seams,
    loginState,
    host,
    owner,
  ]);
  return useMemo(buildSeamsContext.bind(null, context, walletState), [context, walletState]);
}

function bindCurrentWallet(
  seams: SeamsContextValue['seams'],
  loginState: LoginState,
  host: Parameters<typeof createBoundWallet>[2],
  owner: Parameters<typeof createBoundWallet>[3],
): SeamsWalletState {
  if (!loginState.isLoggedIn) return { loginState, wallet: null };
  return { loginState, wallet: createBoundWallet(seams, loginState, host, owner) };
}

function buildSeamsContext(
  context: SeamsContextValue,
  walletState: SeamsWalletState,
): SeamsContextType {
  return { ...context, ...walletState };
}

// Re-export types for convenience
export type { SeamsContextType, RegistrationResult, LoginResult } from '../types';
