import { ApplicationAuthPage } from './ApplicationAuthPage';
import { voiceIdAuthMethod } from '@seams/mpc-wallet/voiceid';
import React from 'react';
import { createRoot } from 'react-dom/client';
import {
  createMpcWallet,
  type MpcWalletAuth,
  type SpokenApprovalPlugin,
} from '@seams/mpc-wallet/client';
import {
  MpcWalletProvider,
  TransactionReviewHost,
  defineSeamsConfig,
} from '@seams/mpc-wallet/react';
import '@seams/mpc-wallet/styles.css';
import { IntendedBehaviourE2EPage } from './page';
import { EmailCodeUnlock } from './EmailCodeUnlock';
import { UnlockWallet } from './UnlockWallet';
import { AssetMenu } from './AssetMenu';
import { AccountMenu } from './AccountMenu';
import { LiveVoiceId } from './LiveVoiceId';
import { SpeakToSignHelpers } from './speakToSignHelpers';

function optionalEnvironmentValue(name: string): string {
  const environment = import.meta.env as Record<string, unknown>;
  return String(environment[name] || '').trim();
}

function requiredEnvironmentValue(name: string): string {
  const value = optionalEnvironmentValue(name);
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

// A live Speak-to-Sign run needs a named owner account, which the relayer creates.
const relayerAccount = optionalEnvironmentValue('VITE_SEAMS_INTENDED_RELAYER_ACCOUNT');
// `testnet` enables the Speak-to-Sign descriptor for a live run.
const speakToSignNetwork = optionalEnvironmentValue('VITE_SEAMS_INTENDED_SPEAK_TO_SIGN_NETWORK');
const speakToSignFeature: SpokenApprovalPlugin = { kind: 'spoken', network: 'testnet' };

function signingSessionDefaultsFromUrl(): { ttlMs: number; remainingUses: number } | undefined {
  const params = new URL(window.location.href).searchParams;
  const ttl =
    params.get('signingSessionTtlMs') ??
    (optionalEnvironmentValue('VITE_SEAMS_INTENDED_SIGNING_SESSION_TTL_MS') || null);
  const uses =
    params.get('signingSessionUses') ??
    (optionalEnvironmentValue('VITE_SEAMS_INTENDED_SIGNING_SESSION_USES') || null);
  if (ttl === null && uses === null) return undefined;
  const ttlMs = Number(ttl);
  const remainingUses = Number(uses);
  if (
    ttl === null ||
    uses === null ||
    !Number.isSafeInteger(ttlMs) ||
    !Number.isSafeInteger(remainingUses) ||
    ttlMs < 0 ||
    remainingUses < 0
  ) {
    throw new Error('Signing session test defaults require nonnegative integers');
  }
  return { ttlMs, remainingUses };
}

function signingSessionPersistenceModeFromUrl(): 'none' | 'sealed_refresh_v1' | undefined {
  const mode = new URL(window.location.href).searchParams.get('signingSessionPersistenceMode');
  switch (mode) {
    case null:
      return undefined;
    case 'none':
      return 'none';
    case 'sealed_refresh_v1':
      return 'sealed_refresh_v1';
    default:
      throw new Error('Invalid signing session persistence mode');
  }
}

const walletOrigin = requiredEnvironmentValue('VITE_WALLET_ORIGIN');
const signingSessionPersistenceMode = signingSessionPersistenceModeFromUrl();
const nearRpcUrl = new URL(window.location.href).searchParams.get('nearRpcUrl');
const config = defineSeamsConfig({
  walletOrigin,
  authMethods:
    new URL(window.location.href).searchParams.get('authMethod') === 'voiceid'
      ? [voiceIdAuthMethod()]
      : [],
  signingSessionDefaults: signingSessionDefaultsFromUrl(),
  relayerUrl: requiredEnvironmentValue('VITE_RELAYER_URL'),
  projectEnvironmentId: requiredEnvironmentValue('VITE_SEAMS_PROJECT_ENVIRONMENT_ID'),
  publishableKey: requiredEnvironmentValue('VITE_SEAMS_PUBLISHABLE_KEY'),
  ...(relayerAccount
    ? {
        relayerAccount,
        registration: { nearAccountProvisioning: { kind: 'relayer_named_subaccount' } },
      }
    : {}),
  ...(speakToSignNetwork === 'testnet' ? { approvals: [speakToSignFeature] } : {}),
  iframeWallet: {
    rpIdOverride: new URL(walletOrigin).hostname,
  },
  chains: [
    { network: 'near-testnet', ...(nearRpcUrl ? { rpcUrl: nearRpcUrl } : {}) },
    { network: 'tempo-testnet', chainId: 42_431 },
    {
      network: 'arc-testnet',
      chainId: 5_042_002,
      rpcUrl: 'https://rpc.testnet.arc.io',
      explorerUrl: 'https://testnet.arcscan.app',
    },
  ],
  ...(signingSessionPersistenceMode === undefined ? {} : { signingSessionPersistenceMode }),
  routerAb: {
    normalSigning: {
      mode: 'enabled',
      signingWorkerId: requiredEnvironmentValue('VITE_ROUTER_AB_NORMAL_SIGNING_WORKER_ID'),
    },
  },
  routerAbEcdsaDerivationPresignaturePool: {
    enabled: true,
    targetDepth: 1,
    lowWatermark: 0,
    maxRefillInFlight: 1,
    refillAttemptTimeoutMs: 30_000,
  },
});

const wallet = createMpcWallet({ ...config, auth: accountAuth() });

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root');

createRoot(root).render(
  <React.StrictMode>
    <MpcWalletProvider wallet={wallet}>
      <TransactionReviewHost>
        <IntendedRoutes />
      </TransactionReviewHost>
    </MpcWalletProvider>
  </React.StrictMode>,
);

/**
 * The account of the page. The harness finds the wallet's prompts in the last frame of the page,
 * so the account frame goes after each call.
 */
function accountAuth(): MpcWalletAuth {
  const call = async <T,>(run: (auth: MpcWalletAuth) => Promise<T>): Promise<T> => {
    const client = `${walletOrigin}/account/auth-client.js`;
    const { createSeamsAuth, passkey, emailCode } = await import(/* @vite-ignore */ client);
    const auth = createSeamsAuth({
      accountOrigin: walletOrigin,
      publishableKey: requiredEnvironmentValue('VITE_SEAMS_PUBLISHABLE_KEY'),
      environmentId: requiredEnvironmentValue('VITE_SEAMS_PROJECT_ENVIRONMENT_ID'),
      methods: [passkey(), emailCode()],
    });
    try {
      return await run(auth);
    } finally {
      document.querySelector('iframe[src*="/account/"]')?.remove();
    }
  };
  return {
    token: () => call((auth) => auth.token()),
    signIn: () => call((auth) => auth.signIn()),
    onSessionChange: () => () => {},
    methods: {
      list: () => call((auth) => auth.methods.list()),
      add: (request) => call((auth) => auth.methods.add(request)),
    },
  };
}

function IntendedRoutes(): React.ReactNode {
  if (window.location.pathname === '/application-auth') return <ApplicationAuthPage walletRpId={new URL(walletOrigin).hostname} />;
  if (window.location.pathname === '/voiceid') return <LiveVoiceId />;
  return <><IntendedBehaviourE2EPage /><UnlockWallet /><EmailCodeUnlock /><AssetMenu /><AccountMenu /><SpeakToSignHelpers /></>;
}
