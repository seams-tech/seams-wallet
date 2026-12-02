import type { ReactNode } from 'react';
import type { MpcWallet } from '../mpcWallet/createMpcWallet';
import type { BoundWallet } from './boundWallet';
import type { Variant } from '@shared/utils/variant';
import type {
  LoginHooksOptions,
  ActionHooksOptions,
  SignNEP413HooksOptions,
  SeamsWeb,
  SeamsConfigsInput,
  SignNEP413MessageParams,
  SignNEP413MessageResult,
  RegistrationCapability,
} from '../SeamsWeb';
import type { AppearanceConfigInput, ThemeMode, WalletAuthMethod } from '../core/types/seams';
import type {
  CurrentWalletAuthMethod,
  WalletAuthMethodBinding,
} from '@protocol/walletCapabilityBindings';
import type { ConfirmationConfig, ConfirmationBehavior } from '../core/types/signer-worker';
import type { ActionArgs } from '../core/types/actions';
import type { DelegateActionHooksOptions } from '../core/types/sdkSentEvents';
import type { DelegateActionInput } from '../core/types/delegate';
import type { WasmSignedDelegate } from '../core/types/signer-worker';
import type { ActionResult, WalletSession, LoginAndCreateSessionResult } from '../core/types/seams';
import type { StartDevice2LinkingFlowArgs } from '../core/types/linkDevice';
import type { QrLinkedDeviceSessionPayloadV5 } from '@protocol/device-linking';
import type {
  NearAccountRef,
  WalletSessionRef,
} from '../core/signingEngine/interfaces/ecdsaChainTarget';
export type {
  LinkedDeviceEmailOtpActivationStateV1,
  LinkedDeviceTargetEmailOtpActivationV1,
  LinkedDeviceTargetFactorActivationV1,
  LinkedDeviceTargetFactorV1,
  LinkedDeviceTargetPasskeyActivationV1,
  StartDeviceLinkingOptionsDevice2,
} from '../core/types/linkDevice';

// === React states types ===

export type LoginState =
  | {
      isLoggedIn: false;
      walletId: null;
      nearPublicKey: null;
      nearAccountId: null;
      authMethods: readonly [];
      currentAuthMethod: { kind: 'none' };
      access?: never;
      thresholdEcdsaEthereumAddress?: null;
      thresholdEcdsaPublicKeyB64u?: null;
    }
  | ({
      isLoggedIn: true;
      walletId: string;
      nearPublicKey: string | null;
      nearAccountId: string | null;
      authMethods: readonly WalletAuthMethodBinding[];
      thresholdEcdsaEthereumAddress?: string | null;
      thresholdEcdsaPublicKeyB64u?: string | null;
    } & (
      | { access: 'wallet'; currentAuthMethod: CurrentWalletAuthMethod; externalSettings?: never }
      | {
          access: 'external';
          currentAuthMethod: { kind: 'none' };
          externalSettings: import('@protocol/external-auth/externalAuth').ExternalWalletSettings;
        }
    ));

export type AuthenticatedLoginState = Variant<LoginState, 'isLoggedIn', true>;
type SignedOutLoginState = Variant<LoginState, 'isLoggedIn', false>;

export interface StoredAccountOption {
  walletId: string;
  displayName: string;
  nearAccountId?: string | null;
  signerSlot?: number;
  lastLogin?: number;
  authMethod: WalletAuthMethod;
}

// UI input state - tracks user input and form state
export interface AccountInputState {
  // The wallet/display name being typed by the user.
  inputUsername: string;
  // The display name from the last logged-in wallet.
  lastLoggedInUsername: string;
  // The domain from the last logged-in sponsored named NEAR account, when applicable.
  lastLoggedInDomain: string;
  // Sponsored named NEAR account target used only by named-account registration.
  targetAccountId: string;
  // The wallet identity used for login/session operations.
  targetWalletId: string;
  // The sponsored named NEAR account postfix to display, when applicable.
  displayPostfix: string;
  // Whether the current input was resolved from a locally saved wallet match.
  isUsingExistingAccount: boolean;
  // Whether the sponsored named NEAR account target currently exists on-chain.
  accountExists: boolean;
  // Whether the target wallet has a local passkey credential for passkey login
  passkeyCredentialExists: boolean;
  // NEAR account IDs stored in IndexedDB, used for sponsored named-account checks.
  indexDBAccounts: string[];
  // Stored wallets with signer auth method metadata, used by account picker UIs.
  indexDBAccountOptions: StoredAccountOption[];
}

// Account input hook types
export interface UseAccountInputReturn extends AccountInputState {
  setAccountName: (username: string) => void;
  refreshAccountData: () => Promise<void>;
}

type SDKFlowKind = 'login' | 'register' | 'sync' | null;
export type ActiveSDKFlowKind = Exclude<SDKFlowKind, null>;

type SDKFlowStateBase = {
  seq: number;
  eventsText: string;
};

export type SDKFlowState =
  | (SDKFlowStateBase & {
      status: 'idle';
      kind: null;
      accountId?: never;
      error?: never;
    })
  | (SDKFlowStateBase & {
      status: 'in-progress';
      kind: ActiveSDKFlowKind;
      accountId?: string;
      error?: never;
    })
  | (SDKFlowStateBase & {
      status: 'success';
      kind: ActiveSDKFlowKind;
      accountId?: string;
      error?: never;
    })
  | (SDKFlowStateBase & {
      status: 'error';
      kind: ActiveSDKFlowKind;
      error: string;
      accountId?: string;
    });

export type SDKFlowRuntime = SDKFlowState & {
  /**
   * Resolves when the flow `seq` completes successfully; rejects on error/timeout.
   */
  awaitCompletion: (seq: number, timeoutMs: number) => Promise<SDKFlowState>;
  /**
   * Resolves with the next started flow sequence number (or null if it doesn't start in time).
   */
  awaitNextStart: (
    kind: ActiveSDKFlowKind,
    seqAfter: number,
    timeoutMs: number,
  ) => Promise<number | null>;
  /**
   * Waits for the next started flow (after `seqAfter`) and then for its completion.
   * If no flow starts in `startTimeoutMs`, it returns without error.
   */
  awaitNextCompletion: (
    kind: ActiveSDKFlowKind,
    seqAfter: number,
    startTimeoutMs: number,
    completionTimeoutMs: number,
  ) => Promise<void>;
};

type WalletLockState = { readonly kind: 'idle' } | { readonly kind: 'cleaning_up' };

export type SeamsWalletState =
  | { readonly loginState: SignedOutLoginState; readonly wallet: null }
  | { readonly loginState: AuthenticatedLoginState; readonly wallet: BoundWallet };

export type SeamsContextType = Omit<SeamsContextValue, 'loginState'> & SeamsWalletState;

/** Shared provider state. Each consumer owns its bound wallet and transaction reviews. */
export interface SeamsContextValue {
  // Core SeamsWeb instance - provides all user-facing functionality
  seams: SeamsWeb;
  /**
   * The wallet of `MpcWalletProvider`, or null below `SeamsWebProvider`. With it the signed-in
   * account names the wallet: the account menu unlocks, restores and adds methods through it.
   */
  account: MpcWallet | null;

  /**
   * SDK progress state for the most recent flow (login/registration).
   * Used by UI components (e.g., HostedSeamsAuthMenu) to keep waiting screens visible
   * even when integrators do not return a Promise from their handlers.
   */
  sdkFlow: SDKFlowRuntime;
  walletLockState: WalletLockState;

  ////////////////////////////
  // SeamsWeb functions
  ////////////////////////////

  // Registration and wallet unlock functions
  addSigner: RegistrationCapability['addSigner'];
  registerWallet: RegistrationCapability['registerWallet'];
  unlock: (walletId: string, options?: LoginHooksOptions) => Promise<LoginAndCreateSessionResult>;
  lock: () => Promise<void>;

  // Sign and submit a NEAR transaction.
  signAndSendTransaction: (args: {
    walletSession: WalletSessionRef;
    nearAccount: NearAccountRef;
    receiverId: string;
    actions: ActionArgs[];
    options?: ActionHooksOptions;
  }) => Promise<ActionResult>;

  // NEP-413 message signing
  signMessage: (args: {
    walletSession: WalletSessionRef;
    nearAccount: NearAccountRef;
    params: SignNEP413MessageParams;
    options?: SignNEP413HooksOptions;
  }) => Promise<SignNEP413MessageResult>;

  // Delegate action signing (NEP-461)
  signDelegateAction: (args: {
    walletSession: WalletSessionRef;
    nearAccount: NearAccountRef;
    delegate: DelegateActionInput;
    options?: DelegateActionHooksOptions;
  }) => Promise<{
    signedDelegate: WasmSignedDelegate;
    hash: string;
    nearAccountId: string;
    logs?: string[];
  }>;

  // Device linking functions
  startLinking: (args: StartDevice2LinkingFlowArgs) => Promise<{
    qrData: QrLinkedDeviceSessionPayloadV5;
    qrCodeDataURL: string;
  }>;

  cancelLinking: () => Promise<void>;

  // Login State
  loginState: LoginState;
  // Wallet iframe connectivity (true when service client handshake completes)
  walletIframeConnected: boolean;

  getSession: (walletId?: string) => Promise<WalletSession>;
  refreshSession: (walletId?: string) => Promise<void>;

  // Account input management
  // UI account name input state (form/input tracking)
  accountInputState: AccountInputState;
  setAccountName: (username: string) => void;
  refreshAccountData: () => Promise<void>;

  // Confirmation configuration functions
  setConfirmationBehavior: (behavior: ConfirmationBehavior) => void;
  setConfirmationConfig: (config: Partial<ConfirmationConfig>) => void;
  getConfirmationConfig: () => ConfirmationConfig;

  // Linked-device management is exposed through the typed devices capability.

  // Theme capabilities (controlled by host app)
  themeCapabilities: {
    canSetHostTheme: boolean;
  };
}

/** Config options for SeamsContextProvider
 * @param children - ReactNode to render inside the provider
 * @param config - SeamsConfigsInput
 * @example
 * config: {
 *   chains: [
 *     {
 *       network: 'near-testnet',
 *       rpcUrl: 'https://rpc.testnet.fastnear.com',
 *       explorerUrl: 'https://testnet.nearblocks.io',
 *     },
 *   ],
 *   // Parent account used for new subaccount creation via the Router API server.
 *   // Must match server `RELAYER_ACCOUNT_ID` when using atomic registration.
 *   relayerAccount: 'seams-relayer.testnet',
 *   relayer: { url: 'https://router-api.example.com' },
 * }
 */
export interface SeamsContextProviderProps {
  children: ReactNode;
  // Config overrides; provider resolves defaults and validates required fields.
  // Includes optional `appearance` defaults (`theme`, `palette`).
  config: SeamsConfigsInput;
  /** The wallet of `createMpcWallet`. Without it the provider makes its own client. */
  wallet?: MpcWallet;
  // Controlled theme from host app (optional).
  theme?: {
    theme: ThemeMode;
    setTheme?: (theme: ThemeMode) => void;
    appearance?: AppearanceConfigInput;
  };
}

// === CONVENIENCE RE-EXPORTS ===
export type {
  // Core manager types
  RegistrationHooksOptions,
  LoginHooksOptions,
  ActionHooksOptions,
  SignNEP413HooksOptions,
} from '../core/types/sdkSentEvents';

export type {
  // Results
  AddedEvmFamilyEcdsaSignerCapability,
  AddedNearEd25519SignerCapability,
  RegisteredEvmFamilyEcdsaCapability,
  RegisteredNearEd25519Capability,
  RegistrationResult,
  LoginResult,
} from '../core/types/seams';
