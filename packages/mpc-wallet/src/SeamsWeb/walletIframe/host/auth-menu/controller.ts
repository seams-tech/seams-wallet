import type { WalletConnectionResolution } from '../../shared/walletAlternatives';
import type { AuthMenuAccountOption } from './domain';
import { IndexedDBManager } from '@/core/indexedDB';
import type { AppearanceConfig, GetRecentUnlocksResult } from '@/core/types/seams';
import type { WalletHostRuntime } from '@/SeamsWeb/walletIframe/host/WalletHostRuntime';
import type {
  ChildToParentEnvelope,
  HostedAuthMenuCancelPayload,
  HostedAuthMenuExternalAuthResolution,
  HostedAuthMenuLoginTarget,
  HostedAuthMenuOpenRequest,
} from '../../shared/messages';
import { AuthMenuSession } from './session';
import { prepareHostedPasskeyRegistration } from '@/SeamsWeb/operations/registration/registration';
import {
  buildNearWalletRegistrationSignerSetSelection,
  resolvePasskeyRegistrationAccountProvisioning,
} from '@/SeamsWeb/operations/registration/registrationSignerSet';
import { type WalletId } from '@protocol/registration/registrationIntent';
import { walletIdFromString } from '@protocol/registration/registrationIds';
import { parseWebAuthnRpId } from '@protocol/domainIds';
import {
  walletIframeRequestIdFromBoundary,
  type WalletIframeRequestId,
} from '@/core/types/walletIframeIdentity';
import type { WebAuthnPromptCancellation } from '@/core/signingEngine/stepUpConfirmation/passkeyPrompt/webauthnPromptCoordinator';
import {
  prepareHostedPasskeyAccountSync,
  createHostedPasskeyContext,
  prepareHostedPasskeyLogin,
  type HostedPasskeyPrepared,
} from './passkey';
import type { AuthMenuGoogleSignInResult } from './googleViewModels';
import { defaultLoginAccount, loginAccountOptions, passkeyRecentWalletId } from './account-options';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import type { LinkDeviceFlowEvent, RegistrationFlowEvent } from '@/core/types/sdkSentEvents';
import type {
  StartDevice2LinkingTargetV1,
  StartDevice2LinkingFlowArgs,
  StartDevice2LinkingFlowResults,
} from '@/core/types/linkDevice';
import {
  listLocalLoginAuthMethods,
  type LocalLoginAuthMethod,
} from '@/SeamsWeb/operations/auth/login';
import type {
  HostedRecoveryEmailOtpVerified,
  HostedRecoveryCredentialCreated,
  HostedRecoveryFailure,
  HostedRecoveryFinalizationOperation,
  HostedRecoveryGoogleVerified,
  HostedRecoveryPort,
  HostedRecoveryPrepared,
  HostedRecoveryTargetKind,
} from '../recovery-port';
import type { WalletRecoveryTargetV1 } from '@protocol/wallet-recovery/walletRecoveryTarget';

type GetWalletRuntime = () => WalletHostRuntime;

async function loadHostedRecoveryPort(
  getWalletRuntime: GetWalletRuntime,
): Promise<HostedRecoveryPort> {
  const recoveryEntrypoint = await import('../recovery-entrypoint');
  const walletRuntime = getWalletRuntime();
  return recoveryEntrypoint.createHostedRecoveryPort({
    context: walletRuntime.getContext(),
    relayUrl: String(walletRuntime.configs.network.relayer.url),
  });
}

class LazyHostedRecoveryPort implements HostedRecoveryPort {
  private portPromise: Promise<HostedRecoveryPort> | null = null;

  constructor(private readonly getWalletRuntime: GetWalletRuntime) {}

  targetFor(kind: HostedRecoveryTargetKind): WalletRecoveryTargetV1 {
    if (kind === 'google_email_otp') return { kind, googleProvider: 'google' };
    const rpId = parseWebAuthnRpId(this.getWalletRuntime().getContext().signingEngine.getRpId());
    if (!rpId.ok) throw new Error(`wallet recovery RP ID ${rpId.error.message}`);
    return { kind, rpId: rpId.value };
  }

  async prepare(input: {
    readonly recoveryCode: string;
    readonly target: WalletRecoveryTargetV1;
    readonly signal: AbortSignal;
  }): Promise<HostedRecoveryPrepared | HostedRecoveryFailure> {
    return await (await this.port()).prepare(input);
  }

  async createPasskey(
    operation: HostedRecoveryPrepared,
  ): Promise<HostedRecoveryCredentialCreated | HostedRecoveryFailure> {
    return await (await this.port()).createPasskey(operation);
  }

  async verifyGoogle(
    operation: HostedRecoveryPrepared,
    idToken: string,
  ): Promise<HostedRecoveryGoogleVerified | HostedRecoveryFailure> {
    return await (await this.port()).verifyGoogle(operation, idToken);
  }

  async verifyEmailOtp(
    operation: HostedRecoveryGoogleVerified,
    input: { readonly challengeId: string; readonly otpCode: string },
  ): Promise<HostedRecoveryEmailOtpVerified | HostedRecoveryFailure> {
    return await (await this.port()).verifyEmailOtp(operation, input);
  }

  async finalize(operation: HostedRecoveryFinalizationOperation): Promise<
    | {
        readonly kind: 'ready_for_sign_in';
        readonly walletId: HostedRecoveryCredentialCreated['walletId'];
      }
    | HostedRecoveryFailure
  > {
    return await (await this.port()).finalize(operation);
  }

  async cancel(
    operation:
      | HostedRecoveryPrepared
      | HostedRecoveryCredentialCreated
      | HostedRecoveryGoogleVerified
      | HostedRecoveryEmailOtpVerified,
  ): Promise<void> {
    await (await this.port()).cancel(operation);
  }

  private port(): Promise<HostedRecoveryPort> {
    this.portPromise ??= loadHostedRecoveryPort(this.getWalletRuntime);
    return this.portPromise;
  }
}

type AuthMenuControllerDeps = {
  readonly getWalletRuntime: () => WalletHostRuntime;
  readonly getAppearance: () => AppearanceConfig;
  readonly send: (message: ChildToParentEnvelope) => void;
};

function trustedHostHostname(): string {
  try {
    const referrer = document.referrer.trim();
    if (referrer) {
      const hostname = new URL(referrer).hostname.trim();
      if (hostname) return hostname;
    }
  } catch {}
  return window.location.hostname || 'Wallet';
}

function requestedWalletIdForLoginTarget(target: HostedAuthMenuLoginTarget): string | null {
  switch (target.kind) {
    case 'discoverable':
      return null;
    case 'wallet':
    case 'wallet_sync':
      return String(target.walletId);
  }
}

function resolveOnNextTask(resolve: () => void): void {
  window.setTimeout(resolve, 0);
}

function yieldAfterAuthMenuMount(): Promise<void> {
  return new Promise(resolveOnNextTask);
}

/* A menu painted before the saved wallets are read drops the wallet selector in
   later, and every control under it moves down. The first paint waits at most
   this long for them. The reads are local: in Chromium they took 1–9 ms, also
   at 6x CPU slowdown, and 37 ms at most (2026-10-24). */
const LOGIN_ACCOUNTS_FIRST_PAINT_WAIT_MS = 50;

type LocalLoginAccounts = {
  readonly recentUnlocks: GetRecentUnlocksResult | null;
  readonly localAuthMethods: readonly LocalLoginAuthMethod[];
  readonly voiceAccounts: readonly AuthMenuAccountOption[];
};

/** The value, if the promise fulfils within `ms`; null if it rejects or is late. */
function fulfilledWithin<T>(promise: Promise<T>, ms: number): Promise<T | null> {
  return new Promise((resolve) => {
    const timer = window.setTimeout(() => resolve(null), ms);
    promise.then(
      (value) => {
        window.clearTimeout(timer);
        resolve(value);
      },
      () => {
        window.clearTimeout(timer);
        resolve(null);
      },
    );
  });
}

export class AuthMenuController {
  private readonly sessions = new Map<
    HostedAuthMenuOpenRequest['authMenuSessionId'],
    AuthMenuSession
  >();

  constructor(private readonly deps: AuthMenuControllerDeps) {}

  async open(args: {
    request: HostedAuthMenuOpenRequest;
    requestId: string | undefined;
  }): Promise<import('../../shared/messages').HostedAuthMenuOutcome> {
    if (!args.requestId) throw new Error('Hosted auth-menu open request requires requestId');
    const requestId = walletIframeRequestIdFromBoundary(args.requestId);
    if (this.sessions.has(args.request.authMenuSessionId)) {
      throw new Error('Hosted auth-menu session is already active');
    }
    const session = new AuthMenuSession({
      request: args.request,
      requestId,
      appearance: this.deps.getAppearance(),
      hostname: trustedHostHostname(),
      beginGoogleEmailOtp: async ({ idToken, authTarget, signal }) =>
        await this.beginGoogleEmailOtp({ idToken, authTarget, signal }),
      startDeviceLinking: this.startDeviceLinking,
      cancelDeviceLinking: this.cancelDeviceLinking,
      recoveryPort: new LazyHostedRecoveryPort(this.deps.getWalletRuntime),
      prepareRecoveredLogin: this.prepareRecoveredLogin.bind(
        this,
        requestId,
        args.request.authMenuSessionId,
      ),
      sendToParent: this.deps.send,
    });
    const outcomePromise = session.waitForOutcome();
    const requestedWalletId = requestedWalletIdForLoginTarget(args.request.loginTarget);
    const loginAccounts = this.readLoginAccounts();
    this.sessions.set(args.request.authMenuSessionId, session);
    try {
      const loginAccountsBeforePaint = await fulfilledWithin(
        loginAccounts,
        LOGIN_ACCOUNTS_FIRST_PAINT_WAIT_MS,
      );
      // A cancel during the wait settles the session; it never shows.
      if (session.state.kind === 'complete') return await outcomePromise;
      if (loginAccountsBeforePaint) {
        this.applyLoginAccounts(
          session,
          requestId,
          args.request.loginTarget,
          loginAccountsBeforePaint,
        );
      }
      session.mount();
      await yieldAfterAuthMenuMount();
      session.setRegistrationPreparation((registrationValue, cancellation, onEvent) =>
        this.prepareRegistration(
          args.request,
          requestId,
          session.identity.authMenuSessionId,
          registrationValue,
          cancellation,
          onEvent,
        ),
      );
      // Saved wallets read before the mount are already applied.
      if (!loginAccountsBeforePaint && requestedWalletId) {
        await this.bootstrapLoginAccounts(
          session,
          requestId,
          args.request.loginTarget,
          loginAccounts,
        );
      } else if (!loginAccountsBeforePaint) {
        session.setLoginPreparation({
          accountOptions: [],
          selectedAccount: null,
          prepare: (walletId, cancellation) =>
            this.prepareLogin(
              requestId,
              session.identity.authMenuSessionId,
              cancellation,
              walletId,
              null,
              args.request.loginTarget,
            ),
        });
        void this.bootstrapLoginAccounts(
          session,
          requestId,
          args.request.loginTarget,
          loginAccounts,
        );
      }
      return await outcomePromise;
    } finally {
      session.cleanup();
      this.sessions.delete(args.request.authMenuSessionId);
    }
  }

  private async readLoginAccounts(): Promise<LocalLoginAccounts> {
    const [recentUnlocks, localAuthMethods] = await Promise.all([
      this.deps
        .getWalletRuntime()
        .auth.getRecentUnlocks()
        .catch(() => null),
      listLocalLoginAuthMethods().catch(() => []),
    ]);
    const voiceAccounts: AuthMenuAccountOption[] = [];
    const runtime = this.deps.getWalletRuntime();
    if (runtime.configs.authMethods.some(voiceIdConfigured)) {
      try {
        for (const walletId of await IndexedDBManager.listWalletSelectionWalletIds()) {
          try {
            const availability = await runtime.registration.getAuthMethodAvailability({
              walletId,
              method: 'voiceid',
            });
            if (availability.kind === 'enabled')
              voiceAccounts.push({
                walletId,
                authMethod: 'voiceid',
                walletAuthMethodId: availability.walletAuthMethodId,
              });
          } catch {
            // An unreadable optional method must not hide built-in login methods.
          }
        }
      } catch {
        // Keep discoverable passkey and email login when local discovery is unavailable.
      }
    }
    return { recentUnlocks, localAuthMethods, voiceAccounts };
  }

  private async bootstrapLoginAccounts(
    session: AuthMenuSession,
    requestId: WalletIframeRequestId,
    loginTarget: HostedAuthMenuLoginTarget,
    loginAccounts: Promise<LocalLoginAccounts>,
  ): Promise<void> {
    this.applyLoginAccounts(session, requestId, loginTarget, await loginAccounts);
  }

  private applyLoginAccounts(
    session: AuthMenuSession,
    requestId: WalletIframeRequestId,
    loginTarget: HostedAuthMenuLoginTarget,
    { recentUnlocks, localAuthMethods, voiceAccounts }: LocalLoginAccounts,
  ): void {
    if (session.state.kind === 'complete') return;
    const requestedWalletId = requestedWalletIdForLoginTarget(loginTarget);
    const discoveredOptions = [
      ...loginAccountOptions(recentUnlocks, localAuthMethods),
      ...voiceAccounts,
    ];
    const accountOptions = requestedWalletId
      ? discoveredOptions.filter((option) => option.walletId === requestedWalletId)
      : discoveredOptions;
    const resolvedAccountOptions =
      accountOptions.length > 0 || !requestedWalletId
        ? accountOptions
        : [
            {
              walletId: requestedWalletId,
              authMethod: WALLET_AUTH_METHODS.passkey,
            },
          ];
    session.setVoiceLogin(this.deps.getWalletRuntime().auth.unlockWithAuthMethod);
    session.setLoginPreparation({
      accountOptions: resolvedAccountOptions,
      selectedAccount: requestedWalletId
        ? (resolvedAccountOptions[0] ?? null)
        : defaultLoginAccount(recentUnlocks, resolvedAccountOptions),
      prepare: (walletId, cancellation) =>
        this.prepareLogin(
          requestId,
          session.identity.authMenuSessionId,
          cancellation,
          walletId,
          recentUnlocks,
          loginTarget,
        ),
    });
    if (localAuthMethods.length > 0) {
      session.defaultToLoginForDetectedLocalWallet();
    }
  }

  private async prepareLogin(
    requestId: WalletIframeRequestId,
    authMenuSessionId: HostedAuthMenuOpenRequest['authMenuSessionId'],
    cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
    walletId: string | null,
    recentUnlocks: GetRecentUnlocksResult | null,
    loginTarget: HostedAuthMenuLoginTarget,
  ): Promise<HostedPasskeyPrepared> {
    const context = createHostedPasskeyContext(this.deps.getWalletRuntime().getContext());
    const localUnlocks =
      recentUnlocks ??
      (await this.deps
        .getWalletRuntime()
        .auth.getRecentUnlocks()
        .catch(() => null));
    const localAuthMethods = await listLocalLoginAuthMethods().catch(() => []);
    const localPasskey = localAuthMethods.find(
      (method) => method.authMethod === WALLET_AUTH_METHODS.passkey,
    );
    const selectedWalletId =
      walletId || passkeyRecentWalletId(localUnlocks) || localPasskey?.walletId || null;
    if (loginTarget.kind === 'wallet_sync') {
      return await prepareHostedPasskeyAccountSync({
        context,
        walletId: String(loginTarget.walletId),
        authMenuSessionId,
        requestId,
        cancellation,
      });
    }
    if (selectedWalletId) {
      return await prepareHostedPasskeyLogin({
        context,
        walletId: selectedWalletId,
        authMenuSessionId,
        requestId,
        cancellation,
      });
    }
    return await prepareHostedPasskeyAccountSync({
      context,
      walletId: selectedWalletId,
      authMenuSessionId,
      requestId,
      cancellation,
    });
  }

  private async prepareRecoveredLogin(
    requestId: WalletIframeRequestId,
    authMenuSessionId: HostedAuthMenuOpenRequest['authMenuSessionId'],
    walletId: WalletId,
    cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
  ): Promise<HostedPasskeyPrepared> {
    return await prepareHostedPasskeyLogin({
      context: createHostedPasskeyContext(this.deps.getWalletRuntime().getContext()),
      walletId: String(walletId),
      authMenuSessionId,
      requestId,
      cancellation,
    });
  }

  private async beginGoogleEmailOtp(args: {
    idToken: string;
    authTarget:
      | { readonly mode: 'register' }
      | {
          readonly mode: 'login';
          readonly loginTarget: import('@/SeamsWeb/publicApi/types').GoogleEmailOtpWalletAuthLoginTarget;
        };
    signal: AbortSignal;
  }): Promise<AuthMenuGoogleSignInResult> {
    if (args.signal.aborted) throw new Error('Google sign-in was cancelled');
    const result = await this.deps.getWalletRuntime().auth.startGoogleSignIn({
      idToken: args.idToken,
      ...args.authTarget,
    });
    if (!result.ok) {
      const account = result.error.account;
      if (result.error.code !== 'email_otp_device_factor_missing' || !account) {
        throw new Error(result.error.message);
      }
      return { kind: 'device_factor_missing', ...account, walletId: String(account.walletId) };
    }
    const flow = result.value;
    if (args.signal.aborted) {
      await flow.cancel().catch(() => {});
      throw new Error('Google sign-in was cancelled');
    }
    return flow;
  }

  private startDeviceLinking = async (
    target: StartDevice2LinkingTargetV1,
    callbacks: {
      readonly onEvent: (event: LinkDeviceFlowEvent) => void;
      readonly onTargetFactorRequired: NonNullable<
        NonNullable<StartDevice2LinkingFlowArgs['options']>['onTargetFactorRequired']
      >;
    },
  ): Promise<StartDevice2LinkingFlowResults> =>
    await this.deps.getWalletRuntime().devices.startLinking({
      ...target,
      options: callbacks,
    });

  private cancelDeviceLinking = async (): Promise<void> =>
    await this.deps.getWalletRuntime().devices.cancelLinking();

  private async prepareRegistration(
    request: HostedAuthMenuOpenRequest,
    requestId: WalletIframeRequestId,
    authMenuSessionId: HostedAuthMenuOpenRequest['authMenuSessionId'],
    registrationValue: string,
    cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
    onEvent: (event: RegistrationFlowEvent) => void,
  ): Promise<
    import('@/SeamsWeb/operations/registration/registration').HostedPasskeyRegistrationPrepared
  > {
    const context = this.deps.getWalletRuntime().getContext();
    const parsedRpId = parseWebAuthnRpId(String(context.signingEngine.getRpId() || ''));
    if (!parsedRpId.ok) throw new Error(parsedRpId.error.message);
    const wallet = { kind: 'provided' as const, walletId: walletIdFromString(registrationValue) };
    const accountProvisioning = resolvePasskeyRegistrationAccountProvisioning({
      configs: context.configs,
      wallet,
      preference:
        request.registrationAccountInput === 'sponsored_named_near_account'
          ? { kind: 'relayer_named_subaccount' }
          : { kind: 'implicit_account' },
    });
    const signerSelection = buildNearWalletRegistrationSignerSetSelection({
      configs: context.configs,
      accountProvisioning,
      options: {},
    });
    return await prepareHostedPasskeyRegistration({
      context,
      wallet,
      signerSelection,
      authMethod: { kind: 'passkey', rpId: parsedRpId.value },
      authMenuSessionId,
      requestId,
      cancellation,
      options: { onEvent },
    });
  }

  cancel(payload: HostedAuthMenuCancelPayload): boolean {
    const session = this.sessions.get(payload.authMenuSessionId);
    if (!session || session.identity.requestId !== payload.requestId) return false;
    session.cancel(payload.reason);
    return true;
  }

  resolveWalletConnection(resolution: WalletConnectionResolution): boolean {
    const session = this.sessions.get(resolution.authMenuSessionId);
    if (!session || session.identity.requestId !== resolution.requestId) return false;
    return session.acceptWalletConnection(resolution);
  }

  resolveExternalAuth(resolution: HostedAuthMenuExternalAuthResolution): boolean {
    const session = this.sessions.get(resolution.authMenuSessionId);
    if (!session || session.identity.requestId !== resolution.requestId) return false;
    return session.acceptExternalAuthResolution(resolution);
  }
}

function voiceIdConfigured(plugin: { kind: string }): boolean {
  return plugin.kind === 'voiceid';
}
