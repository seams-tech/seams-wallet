import {
  type WalletConnectionState,
  type WalletConnectionResolution,
} from '../../shared/walletAlternatives';
import type { WalletHostSessionCommands } from '../createSessionCommands';
import { errorMessage, isUserCancellationError } from '@shared/utils/errors';
import type {
  AuthMethodCaptureMount,
  AuthMethodCaptureSettlement,
} from '@/core/authMethods/hostPlugin';
import type { AppearanceConfig } from '@/core/types/seams';
import type { RegistrationResult } from '@/core/types/seams';
import {
  type AuthMenuAccountOption,
  type AuthMenuIntent,
  type AuthMenuGoogleLoginViewModel,
  type AuthMenuGoogleRegistrationViewModel,
  type AuthMenuLoginViewModel,
  type AuthMenuRegisterViewModel,
  type AuthMenuViewModel,
  authMenuLoginAllowsEmailOtp,
  authMenuLoginAllowsPasskey,
  authMenuSuccessViewModel,
  resolveAuthMenuLoginAccount,
} from './domain';
import {
  passkeyCeremonyHeadline,
  walletCardFailureStatus,
  walletCardSuccessCopy,
  WALLET_CARD_SUCCESS_FADE_MS,
  WALLET_CARD_SUCCESS_HOLD_MS,
  type WalletCardSucceededStatus,
} from '../restore/domain';
import { LinkFlow, type StartDeviceLinking } from '../restore/linkFlow';
import {
  completeHostedPasskeyLogin,
  type HostedPasskeyLoginOutcome,
} from '../restore/passkeyLogin';
import type { PasskeyLogin } from '../restore/recoveryFlow';
import {
  createExternalAuthRequestId,
  GOOGLE_SIGN_IN_CANCELLED_STATUS,
  GOOGLE_SIGN_IN_WAITING_STATUS,
  GoogleRecoveryFlow,
} from './googleRecoveryFlow';
import {
  mountAuthMenuSurface,
  type AuthMenuSurfaceHandle,
} from '../ui/auth-menu/mountAuthMenuSurface';
import {
  parseHostedAuthMenuErrorEvent,
  type HostedAuthMenuExternalAuthRequest,
  type HostedAuthMenuExternalAuthResolution,
  type HostedAuthMenuMode,
  type HostedAuthMenuOpenRequest,
  type HostedAuthMenuOutcome,
  type HostedAuthMenuSessionId,
  type WalletIframeSurfaceMeasurement,
} from '../../shared/messages';
import type {
  GoogleEmailOtpWalletAuthLoginFlow,
  GoogleEmailOtpWalletAuthLoginTarget,
  GoogleEmailOtpWalletAuthRegistrationFlow,
} from '@/SeamsWeb/publicApi/types';
import {
  deviceFactorMissingViewModel,
  googleLoginViewModel,
  googleRegistrationViewModel,
  type AuthMenuGoogleSignInResult,
} from './googleViewModels';
import type { ChildToParentEnvelope } from '../../shared/messages';
import type { WalletIframeRequestId } from '@/core/types/walletIframeIdentity';
import {
  createWalletIframeSurfaceMeasurementReporter,
  type WalletIframeSurfaceMeasurementReporter,
} from '../surface-measurement-reporter';
import type { WebAuthnPromptCancellation } from '@/core/signingEngine/stepUpConfirmation/passkeyPrompt/webauthnPromptCoordinator';
import {
  cancelHostedPasskeyRegistration,
  registerPreparedHostedPasskeyRegistration,
  startHostedPasskeyRegistrationCredential,
  type HostedPasskeyRegistrationPrepared,
} from '@/SeamsWeb/operations/registration/registration';
import {
  cancelHostedPasskeyPreparation,
  completeHostedPasskeyAccountSync,
  startHostedPasskeyAccountSyncCredential,
  type HostedPasskeyAccountSyncPrepared,
  type HostedPasskeyPrepared,
} from './passkey';
import { parseWalletId } from '@protocol/domainIds';
import { createReadableWalletId } from '@protocol/registration/registrationIds';
import { RegistrationEventPhase, type RegistrationFlowEvent } from '@/core/types/sdkSentEvents';
import type { HostedRecoveryPort } from '../recovery-port';

type HostedPasskeyMenuPrepared = HostedPasskeyRegistrationPrepared | HostedPasskeyPrepared;

/**
 * Why a passkey attempt ended. `dismissed` re-arms the menu in silence; every
 * other failure is shown. Callers state which one it is from where the cause is
 * still structured, so no stage has to guess from an error message.
 */
type AuthMenuFailure =
  | { readonly kind: 'dismissed' }
  | { readonly kind: 'error'; readonly error: unknown };

type PresentedAuthMenuError = {
  readonly mode: HostedAuthMenuMode;
  readonly message: string;
};

function cancelHostedPasskeyMenuPreparation(prepared: HostedPasskeyMenuPrepared): void {
  if (prepared.kind === 'hosted_passkey_registration_prepared_v1') {
    cancelHostedPasskeyRegistration(prepared);
    return;
  }
  cancelHostedPasskeyPreparation(prepared);
}

type AuthMenuSessionIdentity = {
  readonly authMenuSessionId: HostedAuthMenuSessionId;
  readonly requestId: WalletIframeRequestId;
};

type GoogleEmailOtpAuthTarget =
  | { readonly mode: 'register' }
  | { readonly mode: 'login'; readonly loginTarget: GoogleEmailOtpWalletAuthLoginTarget };

type AuthMenuReturnState =
  | {
      readonly kind: 'preparing';
      readonly viewModel: AuthMenuViewModel;
    }
  | {
      readonly kind: 'awaiting_external_auth';
      readonly viewModel: AuthMenuViewModel;
      readonly request: HostedAuthMenuExternalAuthRequest;
      readonly authTarget: GoogleEmailOtpAuthTarget;
    }
  | {
      readonly kind: 'ready';
      readonly viewModel: AuthMenuViewModel;
      readonly prepared: HostedPasskeyMenuPrepared;
    }
  | {
      readonly kind: 'performing';
      readonly viewModel: AuthMenuLoginViewModel | AuthMenuRegisterViewModel;
      readonly prepared: HostedPasskeyMenuPrepared;
    }
  | {
      readonly kind: 'google_login';
      readonly viewModel: AuthMenuGoogleLoginViewModel;
      readonly flow: GoogleEmailOtpWalletAuthLoginFlow;
    }
  | {
      readonly kind: 'google_registration';
      readonly viewModel: AuthMenuGoogleRegistrationViewModel;
      readonly flow: GoogleEmailOtpWalletAuthRegistrationFlow;
    };

type AuthMenuSessionState =
  | AuthMenuReturnState
  | {
      readonly kind: 'recovery';
      readonly flow: GoogleRecoveryFlow;
      readonly returnState: AuthMenuReturnState;
    }
  | {
      readonly kind: 'link_device';
      readonly flow: LinkFlow;
      readonly returnState: AuthMenuReturnState;
    }
  | {
      readonly kind: 'complete';
      readonly outcome: HostedAuthMenuOutcome;
    };

type OutcomeResolver = (outcome: HostedAuthMenuOutcome) => void;
type AuthMenuSuccessOutcome = Extract<
  HostedAuthMenuOutcome,
  { readonly kind: 'authenticated' | 'registered' | 'account_synced' }
>;

function isAuthMenuSuccessOutcome(
  outcome: HostedAuthMenuOutcome,
): outcome is AuthMenuSuccessOutcome {
  return (
    outcome.kind === 'authenticated' ||
    outcome.kind === 'registered' ||
    outcome.kind === 'account_synced'
  );
}
type PreparePasskey = (
  cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
) => Promise<HostedPasskeyMenuPrepared>;
type PrepareRegistration = (
  registrationValue: string,
  cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
  onEvent: (event: RegistrationFlowEvent) => void,
) => Promise<HostedPasskeyMenuPrepared>;
type BeginGoogleEmailOtp = (args: {
  readonly idToken: string;
  readonly authTarget: GoogleEmailOtpAuthTarget;
  readonly signal: AbortSignal;
}) => Promise<AuthMenuGoogleSignInResult>;
type PrepareLoginPasskey = (
  walletId: string | null,
  cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
) => Promise<HostedPasskeyMenuPrepared>;
const AUTH_MENU_SELECTOR = '.seams-auth-menu-surface';
const AUTH_MENU_PASSKEY_PREPARATION_TIMEOUT_MS = 20_000;
/* A resend that returns in a few dozen ms flashes the busy state and reads as a
   glitch rather than as progress, so hold it for a legible beat. The request
   itself still starts immediately; only the settle is deferred. */
const AUTH_MENU_RESEND_MINIMUM_BUSY_MS = 500;
const AUTH_MENU_PASSKEY_PREPARATION_TIMEOUT_MESSAGE = 'Passkey preparation timed out';
function createPreparingViewModel(args: {
  request: HostedAuthMenuOpenRequest;
  appearance: AppearanceConfig;
  hostname: string;
  mode?: HostedAuthMenuMode;
}): AuthMenuViewModel {
  const mode = args.mode ?? args.request.initialMode;
  const modeCopy = args.request.copy[mode];
  const common = {
    kind: 'passkey' as const,
    appearance: args.appearance,
    hostname: args.hostname,
    closeLabel: args.request.copy.common.closeLabel,
    heading: modeCopy.title,
    subtitle: modeCopy.subtitle,
    ctaLabel: modeCopy.passkeyCta,
    showProgress: args.request.showProgress,
    enabledExternalProviders: args.request.enabledExternalProviders,
    status: {
      kind: 'idle' as const,
      interaction: 'arming' as const,
    },
  };
  return mode === 'register'
    ? {
        ...common,
        mode,
        showRegistrationInput:
          args.request.showRegistrationInput ||
          args.request.registrationAccountInput === 'sponsored_named_near_account',
        passkeyNameReadOnly: args.request.registrationAccountInput === 'implicit_wallet',
        passkeyName:
          args.request.registrationAccountInput === 'implicit_wallet'
            ? String(createReadableWalletId())
            : '',
        passkeyNameLabel: args.request.copy.register.passkeyNameLabel,
      }
    : { ...common, mode, accountOptions: [], selectedAccount: null };
}

function createLoginPreparingViewModel(args: {
  readonly request: HostedAuthMenuOpenRequest;
  readonly appearance: AppearanceConfig;
  readonly hostname: string;
}): AuthMenuLoginViewModel {
  const viewModel = createPreparingViewModel({ ...args, mode: 'login' });
  if (viewModel.kind !== 'passkey' || viewModel.mode !== 'login') {
    throw new Error('login view model construction failed');
  }
  return viewModel;
}

async function settleAfterMinimumBusy<T>(work: Promise<T>): Promise<T> {
  const [outcome] = await Promise.allSettled([
    work,
    new Promise<void>((resolve) => setTimeout(resolve, AUTH_MENU_RESEND_MINIMUM_BUSY_MS)),
  ]);
  /* allSettled so a rejection waits out the beat too — an error that flashes
     past is as unreadable as a success that does. */
  if (outcome.status === 'rejected') throw outcome.reason;
  return outcome.value;
}

function normalizeHostname(value: string): string {
  const trimmed = value.trim();
  return trimmed || 'Wallet';
}

function closeReasonForIntent(_intent: Extract<AuthMenuIntent, { kind: 'close' }>): 'close_button' {
  return 'close_button';
}

function presentedAuthMenuError(viewModel: AuthMenuViewModel): PresentedAuthMenuError | null {
  switch (viewModel.kind) {
    case 'passkey':
      return viewModel.status.kind === 'recoverable'
        ? { mode: viewModel.mode, message: viewModel.status.detail ?? viewModel.status.message }
        : null;
    case 'google_otp_login':
    case 'google_registration':
      if (viewModel.error) return { mode: viewModel.mode, message: viewModel.error };
      return viewModel.status.kind === 'recoverable'
        ? { mode: viewModel.mode, message: viewModel.status.message }
        : null;
    case 'link_device':
      return null;
    case 'recovery':
      return viewModel.stage === 'sign_in_ready' && viewModel.status.kind === 'recoverable'
        ? { mode: 'login', message: viewModel.status.detail ?? viewModel.status.message }
        : null;
    default: {
      const exhaustive: never = viewModel;
      throw new Error(`Unknown auth-menu view model: ${JSON.stringify(exhaustive)}`);
    }
  }
}

export class AuthMenuSession {
  private voiceLogin:
    | { kind: 'unavailable' }
    | { kind: 'ready' | 'running'; unlock: WalletHostSessionCommands['unlockWithAuthMethod'] } = {
    kind: 'unavailable',
  };
  private voiceCapture: HTMLElement | null = null;
  private menuLeaving: Animation | null = null;

  setVoiceLogin(unlock: WalletHostSessionCommands['unlockWithAuthMethod']): void {
    if (this.voiceLogin.kind === 'running') return;
    this.voiceLogin = { kind: 'ready', unlock };
  }

  private readonly assertVoiceLoginActive = (): void => {
    if (this.stateValue.kind === 'complete' || this.voiceLogin.kind !== 'running')
      throw new Error('VoiceID login was cancelled.');
  };

  private readonly mountVoiceCapture: AuthMethodCaptureMount = (element) => {
    this.assertVoiceLoginActive();
    this.measurementReporter?.disconnect();
    if (this.surface) {
      // The menu fades out where it is, above the VoiceID card, and is then hidden.
      const menu = this.surface.element;
      this.menuLeaving = fadeOutInPlace(menu, menu.getBoundingClientRect());
      this.menuLeaving.onfinish = this.finishMenuLeaving;
    }
    const origin = this.surface?.element.querySelector('.seams-menu-origin');
    if (origin)
      element.querySelector('.seams-voiceid-unlock-header')?.prepend(origin.cloneNode(true));
    document.body.append(element);
    this.voiceCapture = element;
    this.measurementReporter = createWalletIframeSurfaceMeasurementReporter({
      kind: 'auth_menu_surface',
      element,
      requestId: this.identity.requestId,
      authMenuSessionId: this.identity.authMenuSessionId,
      postMeasurement: this.postSurfaceMeasurement,
    });
    return this.restoreVoiceCapture.bind(this, element);
  };

  private restoreVoiceCapture(element: HTMLElement, settlement: AuthMethodCaptureSettlement): void {
    this.voiceCapture = null;
    this.measurementReporter?.disconnect();
    // An unlock that played its own success keeps the menu hidden; the session completes next.
    if (settlement === 'succeeded' || !this.menuHidden()) {
      element.remove();
      return;
    }
    // The menu returns at full opacity beneath the card, which fades out where it was.
    const leaving = fadeOutInPlace(element, element.getBoundingClientRect());
    const remove = element.remove.bind(element);
    leaving.onfinish = remove;
    leaving.oncancel = remove;
    this.revealMenu();
  }

  private readonly finishMenuLeaving = (): void => {
    if (!this.surface || !this.menuLeaving) return;
    this.surface.element.hidden = true;
    this.restoreMenuFlow();
  };

  /** Ends the menu's pinned fade, wherever it is, and puts the menu back in the flow. */
  private restoreMenuFlow(): void {
    const leaving = this.menuLeaving;
    this.menuLeaving = null;
    leaving?.cancel();
    this.surface?.element.classList.remove('seams-auth-card-leaving');
  }

  private menuHidden(): boolean {
    return (
      this.stateValue.kind !== 'complete' &&
      (this.menuLeaving !== null || this.surface?.element.hidden === true)
    );
  }

  private revealMenu(): void {
    if (!this.surface || !this.menuHidden()) return;
    this.restoreMenuFlow();
    this.surface.element.hidden = false;
    this.surface.element.inert = false;
    this.surface.element.querySelector<HTMLElement>('[data-auth-menu-voiceid]')?.focus();
    this.measurementReporter = createWalletIframeSurfaceMeasurementReporter({
      kind: 'auth_menu_surface',
      element: this.surface.element,
      requestId: this.identity.requestId,
      authMenuSessionId: this.identity.authMenuSessionId,
      postMeasurement: this.postSurfaceMeasurement,
    });
  }

  private async unlockWithVoice(): Promise<void> {
    if (
      this.voiceLogin.kind !== 'ready' ||
      (this.stateValue.kind !== 'ready' && this.stateValue.kind !== 'preparing')
    )
      return;
    const viewModel = this.currentViewModel();
    if (viewModel.kind !== 'passkey' || viewModel.mode !== 'login') return;
    const walletId = resolveAuthMenuLoginAccount(
      this.loginAccountOptions,
      this.selectedLoginAccount,
    ).selectedAccount?.walletId;
    const account = this.loginAccountOptions.find(voiceAccountForWallet.bind(null, walletId));
    if (!account || account.authMethod !== 'voiceid') return;
    const login = this.voiceLogin.unlock;
    this.invalidatePreparation();
    this.voiceLogin = { kind: 'running', unlock: login };
    try {
      const result = await login(
        {
          walletId: account.walletId,
          walletAuthMethodId: account.walletAuthMethodId,
          method: 'voiceid',
        },
        this.assertVoiceLoginActive,
        this.mountVoiceCapture,
      );
      this.assertVoiceLoginActive();
      if (!result.success) throw new Error(result.error);
      this.complete(
        {
          kind: 'authenticated',
          authMenuSessionId: this.identity.authMenuSessionId,
          walletId: result.walletId,
          method: 'voiceid',
        },
        'capture',
      );
    } catch (error) {
      this.revealMenu();
      if (this.state.kind !== 'complete') {
        this.stateValue = {
          kind: 'preparing',
          viewModel: { ...viewModel, status: walletCardFailureStatus(errorMessage(error)) },
        };
        this.updateElement();
      }
    } finally {
      this.voiceLogin = { kind: 'ready', unlock: login };
    }
  }

  readonly identity: AuthMenuSessionIdentity;
  readonly request: HostedAuthMenuOpenRequest;

  private stateValue: AuthMenuSessionState;
  private surface: AuthMenuSurfaceHandle | null = null;
  private walletConnection: WalletConnectionState = { kind: 'idle' };
  private outcomeResolver: OutcomeResolver | null = null;
  private outcomePromise: Promise<HostedAuthMenuOutcome> | null = null;
  private successTimers: ReturnType<typeof setTimeout>[] = [];
  private cleanedUp = false;
  private prepared: HostedPasskeyMenuPrepared | null = null;
  private preparePasskey: PreparePasskey | null = null;
  private registrationPreparation: PrepareRegistration | null = null;
  private preparationCancellation: AbortController | null = null;
  private googleCancellation: AbortController | null = null;
  private beginGoogleEmailOtp: BeginGoogleEmailOtp;
  private readonly startDeviceLinking: StartDeviceLinking;
  private readonly cancelDeviceLinking: () => Promise<void>;
  private loginPreparation: PrepareLoginPasskey | null = null;
  private loginAccountOptions: readonly AuthMenuAccountOption[] = [];
  private selectedLoginAccount: AuthMenuAccountOption | null = null;
  private modeSelectionSource: 'initial' | 'user' = 'initial';
  private readonly sendToParent: (message: ChildToParentEnvelope) => void;
  private measurementReporter: WalletIframeSurfaceMeasurementReporter | null = null;
  private preparationGeneration = 0;
  private googleGeneration = 0;
  private preparationDeadlineTimer: ReturnType<typeof setTimeout> | null = null;
  private preparationExpiryTimer: ReturnType<typeof setTimeout> | null = null;
  private lastReportedError: string | null = null;
  /** The recovery or link view that the menu shows. */
  private restoreFlow: GoogleRecoveryFlow | LinkFlow | null = null;
  private readonly recoveryPort: HostedRecoveryPort;
  private readonly passkeyLogin: PasskeyLogin;

  constructor(args: {
    request: HostedAuthMenuOpenRequest;
    requestId: WalletIframeRequestId;
    appearance: AppearanceConfig;
    hostname: string;
    beginGoogleEmailOtp: BeginGoogleEmailOtp;
    startDeviceLinking: StartDeviceLinking;
    cancelDeviceLinking: () => Promise<void>;
    recoveryPort: HostedRecoveryPort;
    passkeyLogin: PasskeyLogin;
    sendToParent: (message: ChildToParentEnvelope) => void;
  }) {
    this.identity = {
      authMenuSessionId: args.request.authMenuSessionId,
      requestId: args.requestId,
    };
    this.request = args.request;
    this.beginGoogleEmailOtp = args.beginGoogleEmailOtp;
    this.startDeviceLinking = args.startDeviceLinking;
    this.cancelDeviceLinking = args.cancelDeviceLinking;
    this.recoveryPort = args.recoveryPort;
    this.passkeyLogin = args.passkeyLogin;
    this.sendToParent = args.sendToParent;
    this.stateValue = {
      kind: 'preparing',
      viewModel: createPreparingViewModel({
        request: args.request,
        appearance: args.appearance,
        hostname: normalizeHostname(args.hostname),
      }),
    };
  }

  get state(): AuthMenuSessionState {
    return this.stateValue;
  }

  setRegistrationPreparation(prepare: PrepareRegistration): void {
    this.registrationPreparation = prepare;
    if (this.stateValue.kind !== 'complete' && this.currentViewModel().mode === 'register') {
      this.preparePasskey = null;
      this.startPasskeyPreparation();
    }
  }

  setPasskeyPreparation(prepare: PreparePasskey): void {
    this.preparePasskey = prepare;
    this.startPasskeyPreparation();
  }

  setLoginPreparation(args: {
    prepare: PrepareLoginPasskey;
    accountOptions: readonly AuthMenuAccountOption[];
    selectedAccount: AuthMenuAccountOption | null;
  }): void {
    const activeViewModel = this.stateValue.kind === 'complete' ? null : this.currentViewModel();
    if (
      activeViewModel?.kind === 'passkey' &&
      activeViewModel.mode === 'login' &&
      (this.stateValue.kind === 'preparing' || this.stateValue.kind === 'ready')
    ) {
      this.invalidatePreparation();
    }
    this.loginPreparation = args.prepare;
    this.loginAccountOptions = args.accountOptions;
    this.selectedLoginAccount = args.selectedAccount;
    this.updateLoginSelectionViewModel();
    if (
      (this.stateValue.kind === 'preparing' || this.stateValue.kind === 'ready') &&
      this.currentViewModel().mode === 'login'
    ) {
      this.activateSelectedLoginMethod();
    }
  }

  defaultToLoginForDetectedLocalWallet(): void {
    if (this.modeSelectionSource !== 'initial') return;
    if (this.stateValue.kind === 'complete') return;
    const viewModel = this.currentViewModel();
    if (viewModel.kind !== 'passkey' || viewModel.mode !== 'register') return;
    this.showPasskeyMode('login');
  }

  private prepareSelectedLogin = (
    cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>,
  ): Promise<HostedPasskeyMenuPrepared> => {
    if (!this.loginPreparation) throw new Error('Hosted login preparation is unavailable');
    const resolution = resolveAuthMenuLoginAccount(
      this.loginAccountOptions,
      this.selectedLoginAccount,
    );
    if (!authMenuLoginAllowsPasskey(resolution)) {
      throw new Error('Email OTP accounts require Google sign-in');
    }
    return this.loginPreparation(
      resolution.kind === 'discoverable' ? null : resolution.walletId,
      cancellation,
    );
  };

  private activateSelectedLoginMethod(): void {
    const resolution = resolveAuthMenuLoginAccount(
      this.loginAccountOptions,
      this.selectedLoginAccount,
    );
    if (authMenuLoginAllowsPasskey(resolution)) {
      this.setPasskeyPreparation(this.prepareSelectedLogin);
      return;
    }
    this.preparePasskey = null;
    const state = this.stateValue;
    if (
      (state.kind !== 'preparing' && state.kind !== 'ready') ||
      state.viewModel.kind !== 'passkey' ||
      state.viewModel.mode !== 'login'
    ) {
      return;
    }
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...state.viewModel,
        status: { kind: 'idle', interaction: 'actionable' },
      },
    };
    this.updateElement();
  }

  private updateLoginSelectionViewModel(): void {
    const state = this.stateValue;
    if (
      (state.kind !== 'preparing' && state.kind !== 'ready') ||
      state.viewModel.kind !== 'passkey' ||
      state.viewModel.mode !== 'login'
    ) {
      return;
    }
    this.stateValue = {
      ...state,
      viewModel: {
        ...state.viewModel,
        accountOptions: this.loginAccountOptions,
        selectedAccount: this.selectedLoginAccount,
      },
    };
  }

  mount(): void {
    if (this.surface || this.cleanedUp) {
      throw new Error('Hosted auth-menu session is already mounted');
    }
    const existing = document.querySelectorAll(AUTH_MENU_SELECTOR);
    if (existing.length > 0) {
      throw new Error('A hosted auth-menu surface is already mounted');
    }
    const root = document.body || document.documentElement;
    if (!root) throw new Error('Wallet host document has no mount root');
    this.surface = mountAuthMenuSurface({
      parent: root,
      viewModel: this.currentViewModel(),
      initialHeightCssPx: this.request.initialHeightCssPx,
      onIntent: this.onIntent,
      walletAlternatives: this.request.walletAlternatives,
      recoveryOptions: this.request.recoveryOptions,
      footerBrand: this.request.footerBrand,
      chrome: this.request.chrome,
    });
    this.measurementReporter = createWalletIframeSurfaceMeasurementReporter({
      kind: 'auth_menu_surface',
      element: this.surface.element,
      requestId: this.identity.requestId,
      authMenuSessionId: this.identity.authMenuSessionId,
      postMeasurement: this.postSurfaceMeasurement,
    });
  }

  waitForOutcome(): Promise<HostedAuthMenuOutcome> {
    if (this.stateValue.kind === 'complete') return Promise.resolve(this.stateValue.outcome);
    if (!this.outcomePromise) {
      this.outcomePromise = new Promise<HostedAuthMenuOutcome>((resolve) => {
        this.outcomeResolver = resolve;
      });
    }
    return this.outcomePromise;
  }

  cancel(reason: 'close_button' | 'component_unmounted' | 'connection_closed'): void {
    // The success view is still showing: the session has already succeeded.
    if (this.stateValue.kind === 'complete') {
      this.finish(this.stateValue.outcome);
      return;
    }
    if (this.stateValue.kind === 'recovery' && this.stateValue.flow.irreversible) {
      if (reason === 'close_button') return;
      this.complete({
        kind: 'cancelled',
        authMenuSessionId: this.identity.authMenuSessionId,
        reason,
      });
      return;
    }
    if (this.stateValue.kind === 'link_device') {
      console.error('[Device2Linking] auth menu cancelled', { reason });
    }
    this.invalidatePreparation();
    this.complete({
      kind: 'cancelled',
      authMenuSessionId: this.identity.authMenuSessionId,
      reason,
    });
  }

  private startPasskeyPreparation(): void {
    if (this.stateValue.kind === 'complete') return;
    const viewModel = this.currentViewModel();
    if (viewModel.kind !== 'passkey') return;
    const registrationPreparation =
      viewModel.mode === 'register' ? this.registrationPreparation : null;
    const prepare = viewModel.mode === 'login' ? this.preparePasskey : null;
    if (!prepare && !registrationPreparation) return;

    if (
      registrationPreparation &&
      viewModel.mode === 'register' &&
      viewModel.showRegistrationInput &&
      viewModel.passkeyName.trim().length === 0
    ) {
      this.invalidatePreparation();
      this.stateValue = {
        kind: 'preparing',
        viewModel: {
          ...viewModel,
          status: { kind: 'idle', interaction: 'awaiting_input' },
        },
      };
      this.updateElement();
      return;
    }

    this.clearPreparationExpiryTimer();
    const generation = ++this.preparationGeneration;
    const cancellationController = new AbortController();
    this.preparationCancellation = cancellationController;
    const cancellation = {
      kind: 'abort_signal' as const,
      signal: cancellationController.signal,
    };
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...viewModel,
        status: { kind: 'idle', interaction: 'arming' },
      },
    };
    this.updateElement();
    this.schedulePreparationDeadline(generation, cancellationController);
    const preparation = Promise.resolve().then(() =>
      registrationPreparation
        ? registrationPreparation(
            this.registrationValue(),
            cancellation,
            this.showRegistrationDelay,
          )
        : prepare!(cancellation),
    );
    void preparation.then(
      (prepared) => {
        if (generation !== this.preparationGeneration || this.stateValue.kind === 'complete') {
          cancelHostedPasskeyMenuPreparation(prepared);
          return;
        }
        this.clearPreparationDeadlineTimer();
        this.prepared = prepared;
        this.stateValue = {
          kind: 'ready',
          prepared,
          viewModel: {
            ...viewModel,
            status: { kind: 'idle', interaction: 'actionable' },
          },
        };
        this.schedulePreparationExpiry(prepared);
        this.updateElement();
      },
      (error: unknown) => {
        if (generation !== this.preparationGeneration || this.stateValue.kind === 'complete')
          return;
        this.clearPreparationDeadlineTimer();
        this.stateValue = {
          kind: 'preparing',
          viewModel: {
            ...viewModel,
            status: walletCardFailureStatus(errorMessage(error)),
          },
        };
        this.updateElement();
      },
    );
  }

  private invalidatePreparation(): void {
    this.closeRestoreFlow();
    this.clearPreparationDeadlineTimer();
    this.clearPreparationExpiryTimer();
    this.preparationGeneration += 1;
    this.preparationCancellation?.abort();
    this.preparationCancellation = null;
    this.googleGeneration += 1;
    this.googleCancellation?.abort();
    this.googleCancellation = null;
    const prepared = this.prepared;
    this.prepared = null;
    if (prepared) cancelHostedPasskeyMenuPreparation(prepared);
    if (this.stateValue.kind === 'performing') {
      cancelHostedPasskeyMenuPreparation(this.stateValue.prepared);
    }
    if (this.stateValue.kind === 'google_login' || this.stateValue.kind === 'google_registration') {
      void this.stateValue.flow.cancel().catch(() => {});
    }
  }

  private registrationValue(): string {
    const state = this.stateValue;
    if (
      (state.kind === 'preparing' || state.kind === 'ready') &&
      state.viewModel.kind === 'passkey' &&
      state.viewModel.mode === 'register'
    ) {
      return state.viewModel.passkeyName;
    }
    return '';
  }

  private clearPreparationExpiryTimer(): void {
    if (this.preparationExpiryTimer === null) return;
    clearTimeout(this.preparationExpiryTimer);
    this.preparationExpiryTimer = null;
  }

  private clearPreparationDeadlineTimer(): void {
    if (this.preparationDeadlineTimer === null) return;
    clearTimeout(this.preparationDeadlineTimer);
    this.preparationDeadlineTimer = null;
  }

  private schedulePreparationDeadline(generation: number, cancellation: AbortController): void {
    this.clearPreparationDeadlineTimer();
    this.preparationDeadlineTimer = setTimeout(
      this.expirePasskeyPreparation.bind(this, generation, cancellation),
      AUTH_MENU_PASSKEY_PREPARATION_TIMEOUT_MS,
    );
  }

  private expirePasskeyPreparation(generation: number, cancellation: AbortController): void {
    const state = this.stateValue;
    if (
      generation !== this.preparationGeneration ||
      cancellation !== this.preparationCancellation ||
      state.kind !== 'preparing' ||
      state.viewModel.kind !== 'passkey' ||
      state.viewModel.status.kind !== 'idle' ||
      state.viewModel.status.interaction !== 'arming'
    ) {
      return;
    }
    this.clearPreparationDeadlineTimer();
    this.preparationGeneration += 1;
    this.preparationCancellation = null;
    cancellation.abort();
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...state.viewModel,
        status: walletCardFailureStatus(AUTH_MENU_PASSKEY_PREPARATION_TIMEOUT_MESSAGE),
      },
    };
    this.updateElement();
  }

  private schedulePreparationExpiry(prepared: HostedPasskeyMenuPrepared): void {
    this.clearPreparationExpiryTimer();
    const delayMs = Math.max(0, prepared.expiresAtMs - Date.now());
    this.preparationExpiryTimer = setTimeout(() => {
      this.preparationExpiryTimer = null;
      if (
        this.stateValue.kind !== 'ready' ||
        this.stateValue.prepared !== prepared ||
        this.prepared !== prepared ||
        this.stateValue.viewModel.kind !== 'passkey'
      ) {
        return;
      }
      cancelHostedPasskeyMenuPreparation(prepared);
      this.prepared = null;
      this.stateValue = {
        kind: 'preparing',
        viewModel: {
          ...this.stateValue.viewModel,
          status: {
            kind: 'recoverable',
            reason: 'expired',
            message: 'Passkey preparation expired. Retry to continue.',
          },
        },
      };
      this.updateElement();
    }, delayMs);
  }

  private startGoogleFlow(
    idToken: string,
    authTarget:
      | { readonly mode: 'register' }
      | { readonly mode: 'login'; readonly loginTarget: GoogleEmailOtpWalletAuthLoginTarget },
  ): void {
    this.invalidatePreparation();
    const generation = ++this.googleGeneration;
    const cancellation = new AbortController();
    this.googleCancellation = cancellation;
    const baseViewModel = this.currentViewModel();
    if (baseViewModel.kind === 'recovery' || baseViewModel.kind === 'link_device') return;
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...baseViewModel,
        // Stay on the waiting view, under the same headline the external-auth
        // request already showed. 'preparing' is not a loading status, so it
        // dropped the surface back to the main menu for the whole
        // beginGoogleEmailOtp round trip — a visible flash between the SSO
        // prompt and the OTP form.
        status: {
          kind: 'busy',
          headline: 'Waiting for Google login…',
          illustration: 'google',
          detail: 'Starting Google sign-in',
        },
      },
    };
    this.updateElement();
    void this.beginGoogleEmailOtp({ idToken, authTarget, signal: cancellation.signal }).then(
      (flow) => {
        if (
          generation !== this.googleGeneration ||
          cancellation.signal.aborted ||
          this.stateValue.kind === 'complete'
        ) {
          if (flow.kind !== 'device_factor_missing') void flow.cancel().catch(() => {});
          return;
        }
        this.googleCancellation = null;
        if (flow.kind === 'device_factor_missing') {
          const viewModel = deviceFactorMissingViewModel(this.passkeyModeViewModel('login'), flow);
          this.stateValue = { kind: 'preparing', viewModel };
        } else if (flow.mode === 'login') {
          this.stateValue = {
            kind: 'google_login',
            flow,
            viewModel: googleLoginViewModel({ base: baseViewModel, flow }),
          };
        } else {
          this.stateValue = {
            kind: 'google_registration',
            flow,
            viewModel: googleRegistrationViewModel({ base: baseViewModel, flow }),
          };
        }
        this.updateElement();
      },
      (error: unknown) => {
        if (
          generation !== this.googleGeneration ||
          cancellation.signal.aborted ||
          this.stateValue.kind === 'complete'
        ) {
          return;
        }
        this.googleCancellation = null;
        this.stateValue = {
          kind: 'preparing',
          viewModel: {
            ...baseViewModel,
            status: walletCardFailureStatus(errorMessage(error)),
          },
        };
        this.updateElement();
      },
    );
  }

  requestExternalAuth(
    provider: HostedAuthMenuExternalAuthRequest['provider'],
  ): HostedAuthMenuExternalAuthRequest | null {
    if (this.stateValue.kind === 'complete') return null;
    if (this.stateValue.kind === 'recovery') return this.stateValue.flow.requestGoogle();
    const viewModel = this.currentViewModel();
    if (viewModel.kind !== 'passkey') return null;
    if (!this.request.enabledExternalProviders.includes(provider)) return null;
    if (this.stateValue.kind === 'awaiting_external_auth') return null;
    let authTarget: GoogleEmailOtpAuthTarget;
    if (viewModel.mode === 'register') {
      authTarget = { mode: 'register' };
    } else {
      const loginResolution = resolveAuthMenuLoginAccount(
        viewModel.accountOptions,
        viewModel.selectedAccount,
      );
      if (!authMenuLoginAllowsEmailOtp(loginResolution)) return null;
      authTarget = { mode: 'login', loginTarget: loginResolution.loginTarget };
    }
    this.invalidatePreparation();
    const request = this.createExternalAuthRequest(provider, viewModel.mode);
    if (!request) return null;
    this.stateValue = {
      kind: 'awaiting_external_auth',
      viewModel: {
        ...viewModel,
        // 'performing' is what drives the surface's waiting view; 'preparing'
        // left the menu sitting on the form with no feedback during the SSO
        // round trip.
        status: GOOGLE_SIGN_IN_WAITING_STATUS,
      },
      request,
      authTarget,
    };
    this.updateElement();
    this.sendExternalAuthRequest(request);
    return request;
  }

  /** Null: the app did not enable the provider. */
  private createExternalAuthRequest(
    provider: HostedAuthMenuExternalAuthRequest['provider'],
    mode: HostedAuthMenuMode,
  ): HostedAuthMenuExternalAuthRequest | null {
    if (!this.request.enabledExternalProviders.includes(provider)) return null;
    const externalAuthRequestId = createExternalAuthRequestId();
    return externalAuthRequestId
      ? {
          kind: 'hosted_auth_menu_external_auth_request_v1',
          authMenuSessionId: this.identity.authMenuSessionId,
          externalAuthRequestId,
          provider,
          mode,
        }
      : null;
  }

  private readonly sendExternalAuthRequest = (request: HostedAuthMenuExternalAuthRequest): void => {
    this.sendToParent({
      type: 'AUTH_MENU_EXTERNAL_AUTH_REQUEST',
      requestId: this.identity.requestId,
      payload: request,
    });
  };

  acceptExternalAuthResolution(resolution: HostedAuthMenuExternalAuthResolution): boolean {
    const state = this.stateValue;
    if (state.kind === 'recovery') {
      return (
        this.identity.authMenuSessionId === resolution.authMenuSessionId &&
        this.identity.requestId === resolution.requestId &&
        state.flow.accept(resolution)
      );
    }
    if (
      state.kind !== 'awaiting_external_auth' ||
      state.viewModel.kind !== 'passkey' ||
      state.request.authMenuSessionId !== resolution.authMenuSessionId ||
      state.request.externalAuthRequestId !== resolution.externalAuthRequestId ||
      this.identity.requestId !== resolution.requestId
    ) {
      return false;
    }
    switch (resolution.evidence.kind) {
      case 'google_id_token':
        this.startGoogleFlow(resolution.evidence.idToken, state.authTarget);
        return true;
      case 'cancelled':
      case 'failed': {
        const status =
          resolution.evidence.kind === 'cancelled'
            ? GOOGLE_SIGN_IN_CANCELLED_STATUS
            : walletCardFailureStatus(resolution.evidence.message);
        this.stateValue = { kind: 'preparing', viewModel: { ...state.viewModel, status } };
        this.updateElement();
        return true;
      }
      default:
        return assertNeverHostedExternalAuthEvidence(resolution.evidence);
    }
  }

  /** The recovered wallet has Google as its sign-in method: the menu's own sign-in opens it. */
  private readonly signInRecoveredWithGoogle = (walletId: string): void => {
    const request = this.createExternalAuthRequest('google', 'login');
    if (!request) return;
    const { appearance, hostname } = this.currentViewModel();
    this.closeRestoreFlow();
    this.stateValue = {
      kind: 'awaiting_external_auth',
      request,
      authTarget: { mode: 'login', loginTarget: { kind: 'wallet', walletId } },
      viewModel: {
        ...createLoginPreparingViewModel({ request: this.request, appearance, hostname }),
        status: GOOGLE_SIGN_IN_WAITING_STATUS,
      },
    };
    this.updateElement();
    this.sendExternalAuthRequest(request);
  };

  cleanup(): void {
    this.voiceCapture?.dispatchEvent(new Event('cancel', { cancelable: true }));
    if (this.cleanedUp) return;
    this.cleanedUp = true;
    for (const timer of this.successTimers) clearTimeout(timer);
    this.successTimers = [];
    this.invalidatePreparation();
    this.measurementReporter?.disconnect();
    this.measurementReporter = null;
    this.surface?.dispose();
    this.surface = null;
  }

  private postSurfaceMeasurement = (measurement: WalletIframeSurfaceMeasurement): void => {
    this.sendToParent({ type: 'SURFACE_MEASUREMENT', payload: measurement });
  };

  private currentViewModel(): AuthMenuViewModel {
    switch (this.stateValue.kind) {
      case 'preparing':
      case 'awaiting_external_auth':
      case 'ready':
      case 'performing':
        return this.stateValue.viewModel;
      case 'google_login':
      case 'google_registration':
        return this.stateValue.viewModel;
      case 'link_device':
      case 'recovery':
        return this.stateValue.flow.viewModel;
      case 'complete':
        throw new Error('Completed auth-menu session has no view model');
    }
  }

  private updateElement(): void {
    const viewModel = this.currentViewModel();
    this.reportPresentedError(viewModel);
    this.surface?.update(viewModel);
  }

  private reportPresentedError(viewModel: AuthMenuViewModel): void {
    const error = presentedAuthMenuError(viewModel);
    if (!error) {
      this.lastReportedError = null;
      return;
    }
    const errorKey = `${error.mode}:${error.message}`;
    if (errorKey === this.lastReportedError) return;
    this.lastReportedError = errorKey;
    const payload = parseHostedAuthMenuErrorEvent({
      kind: 'hosted_auth_menu_error_v1',
      authMenuSessionId: this.identity.authMenuSessionId,
      mode: error.mode,
      message: error.message,
    });
    if (!payload) throw new Error('Unable to emit hosted auth-menu error event');
    this.sendToParent({ type: 'AUTH_MENU_ERROR', requestId: this.identity.requestId, payload });
  }

  private requestWalletConnection(alternativeId: string): void {
    if (this.walletConnection.kind === 'pending') return;
    const state = this.stateValue;
    if (
      (state.kind !== 'ready' && state.kind !== 'preparing') ||
      state.viewModel.kind !== 'passkey'
    ) {
      return;
    }
    const alternatives = this.request.walletAlternatives;
    const alternative = [...alternatives.primary, ...alternatives.secondary].find(
      matchesAlternative.bind(null, alternativeId),
    );
    if (!alternative) return;
    const request = {
      authMenuSessionId: this.identity.authMenuSessionId,
      connectionRequestId: crypto.randomUUID(),
      alternativeId: alternative.id,
    };
    this.walletConnection = { kind: 'pending', request };
    this.surface?.updateWalletConnection(this.walletConnection);
    this.sendToParent({
      type: 'WALLET_CONNECTION_REQUEST',
      requestId: this.identity.requestId,
      payload: request,
    });
  }

  acceptWalletConnection(resolution: WalletConnectionResolution): boolean {
    const state = this.walletConnection;
    if (
      this.stateValue.kind === 'complete' ||
      state.kind !== 'pending' ||
      state.request.connectionRequestId !== resolution.connectionRequestId
    ) {
      return false;
    }
    switch (resolution.result.kind) {
      case 'connected':
        this.walletConnection = { kind: 'idle' };
        this.complete({
          kind: 'wallet_connected',
          authMenuSessionId: this.identity.authMenuSessionId,
          alternativeId: state.request.alternativeId,
        });
        break;
      case 'cancelled':
        this.walletConnection = { kind: 'idle' };
        this.surface?.updateWalletConnection(this.walletConnection);
        break;
      case 'failed':
        this.walletConnection = { kind: 'failed', message: resolution.result.message };
        this.surface?.updateWalletConnection(this.walletConnection);
        break;
      default:
        return assertNeverWalletConnectionResult(resolution.result);
    }
    return true;
  }

  private onIntent = (intent: AuthMenuIntent): void => {
    if (this.stateValue.kind === 'complete') return;
    if (this.voiceLogin.kind === 'running' && intent.kind !== 'close') return;
    if (this.walletConnection.kind === 'pending' && intent.kind !== 'close') return;
    if (this.walletConnection.kind === 'failed') {
      this.walletConnection = { kind: 'idle' };
      this.surface?.updateWalletConnection(this.walletConnection);
    }
    switch (intent.kind) {
      case 'mode_selected':
        this.selectMode(intent.mode);
        return;
      case 'back':
        this.back();
        return;
      case 'link_device_open':
        this.openLinkDevice();
        return;
      case 'recovery_open':
        this.openRecovery();
        return;
      case 'recovery_code_changed':
      case 'recovery_code_submit':
      case 'recovery_passkey_selected':
      case 'recovery_google_selected':
      case 'recovery_google_otp_code_changed':
      case 'recovery_google_otp_submit':
      case 'recovery_create_passkey':
      case 'recovery_sign_in':
        if (this.stateValue.kind === 'recovery') this.stateValue.flow.handle(intent);
        return;
      case 'link_device_factor_selected':
      case 'link_device_target_email_changed':
      case 'link_device_start':
      case 'link_device_create_passkey':
      case 'link_device_email_otp_code_changed':
      case 'link_device_email_otp_resend':
      case 'link_device_email_otp_submit':
        if (this.stateValue.kind === 'link_device') this.stateValue.flow.handle(intent);
        return;
      case 'registration_reroll':
        this.rerollRegistrationWallet();
        return;
      case 'close':
        this.cancel(closeReasonForIntent(intent));
        return;
      case 'passkey_name_changed': {
        const passkeyViewModel =
          this.stateValue.kind === 'preparing' || this.stateValue.kind === 'ready'
            ? this.stateValue.viewModel
            : null;
        if (
          passkeyViewModel?.kind === 'passkey' &&
          passkeyViewModel.mode === 'register' &&
          !passkeyViewModel.passkeyNameReadOnly
        ) {
          this.invalidatePreparation();
          this.stateValue = {
            kind: 'preparing',
            viewModel: {
              ...passkeyViewModel,
              passkeyName: intent.passkeyName,
              status: { kind: 'idle', interaction: 'arming' },
            },
          };
          this.updateElement();
          this.startPasskeyPreparation();
        }
        return;
      }
      case 'voiceid_selected':
        void this.unlockWithVoice();
        return;
      case 'login_account_selected':
        this.selectLoginAccount(intent.walletId, intent.authMethod);
        return;
      case 'submit':
        // A failed or expired preparation has no live credential to consume, so
        // the primary action re-prepares instead. This replaces the separate
        // Retry control the surface used to render.
        if (
          this.stateValue.kind === 'preparing' &&
          this.stateValue.viewModel.status.kind === 'recoverable'
        ) {
          this.retryPreparation();
          return;
        }
        if (this.stateValue.kind === 'ready' && this.prepared === this.stateValue.prepared) {
          if (
            (intent.mode === 'register' &&
              this.stateValue.prepared.kind === 'hosted_passkey_registration_prepared_v1') ||
            (intent.mode === 'login' &&
              (this.stateValue.prepared.kind === 'hosted_passkey_owner_login_prepared_v1' ||
                this.stateValue.prepared.kind ===
                  'hosted_passkey_linked_authority_login_prepared_v1' ||
                this.stateValue.prepared.kind === 'hosted_passkey_account_sync_prepared_v1'))
          ) {
            this.performPreparedPasskey(this.stateValue.prepared);
          }
        }
        return;
      case 'wallet_connection':
        this.requestWalletConnection(intent.alternativeId);
        return;
      case 'external_auth':
        this.requestExternalAuth(intent.provider);
        return;
      case 'google_otp_code_changed':
        this.updateGoogleOtpCode(intent.code);
        return;
      case 'google_otp_resend':
        this.resendGoogleOtp();
        return;
      case 'google_otp_submit':
        this.submitGoogleOtp();
        return;
      case 'google_registration_reroll':
        this.rerollGoogleRegistration();
        return;
      case 'google_registration_complete':
        this.completeGoogleRegistration();
        return;
      case 'retry':
        this.retryPreparation();
        return;
      default:
        return assertNeverAuthMenuIntent(intent);
    }
  };

  private selectMode(mode: HostedAuthMenuMode): void {
    const state = this.stateValue;
    if (state.kind === 'complete' || state.kind === 'performing' || state.kind === 'link_device') {
      return;
    }
    this.modeSelectionSource = 'user';
    const currentViewModel = this.currentViewModel();
    if (currentViewModel.mode === mode) return;
    this.showPasskeyMode(mode);
  }

  /** The main menu of a mode, with the login accounts this session knows. */
  private passkeyModeViewModel(mode: HostedAuthMenuMode): AuthMenuViewModel {
    const currentViewModel = this.currentViewModel();
    const nextViewModel = createPreparingViewModel({
      request: { ...this.request, initialMode: mode },
      appearance: currentViewModel.appearance,
      hostname: currentViewModel.hostname,
      mode,
    });
    return nextViewModel.kind === 'passkey' && nextViewModel.mode === 'login'
      ? {
          ...nextViewModel,
          accountOptions: this.loginAccountOptions,
          selectedAccount: this.selectedLoginAccount,
        }
      : nextViewModel;
  }

  private showPasskeyMode(mode: HostedAuthMenuMode): void {
    if (this.stateValue.kind === 'complete' || this.stateValue.kind === 'link_device') return;
    const viewModel = this.passkeyModeViewModel(mode);
    this.invalidatePreparation();
    this.stateValue = { kind: 'preparing', viewModel };
    this.updateElement();
    if (mode === 'login') {
      this.activateSelectedLoginMethod();
    } else {
      this.preparePasskey = null;
      this.startPasskeyPreparation();
    }
  }

  private back(): void {
    if (this.stateValue.kind === 'recovery') {
      const { flow } = this.stateValue;
      if (flow.signingIn) this.showPasskeyMode(flow.viewModel.mode);
      else if (flow.back() === 'leave') this.closeRestoreView();
      return;
    }
    if (this.stateValue.kind === 'link_device') {
      this.closeRestoreView();
      return;
    }
    if (this.stateValue.kind === 'complete') return;
    const viewModel = this.stateValue.viewModel;
    if (
      this.stateValue.kind === 'performing' ||
      this.stateValue.kind === 'awaiting_external_auth' ||
      this.stateValue.kind === 'google_login' ||
      this.stateValue.kind === 'google_registration' ||
      (viewModel.kind === 'passkey' && viewModel.mode === 'login' && viewModel.deviceFactorMissing)
    ) {
      this.showPasskeyMode(viewModel.mode);
    }
  }

  /** What the menu shows when the user leaves the recovery or link view. */
  private restoreReturnState(): AuthMenuReturnState | null {
    const state = this.stateValue;
    if (
      (state.kind !== 'preparing' && state.kind !== 'ready') ||
      state.viewModel.kind !== 'passkey'
    ) {
      return null;
    }
    return {
      kind: 'preparing',
      viewModel: { ...state.viewModel, status: { kind: 'idle', interaction: 'arming' } },
    };
  }

  private openRecovery(): void {
    const returnState = this.restoreReturnState();
    if (!returnState) return;
    this.invalidatePreparation();
    const flow = new GoogleRecoveryFlow({
      base: returnState.viewModel,
      port: this.recoveryPort,
      login: this.passkeyLogin,
      onChange: () => this.updateRestoreView(flow),
      onUnlocked: (walletId) =>
        this.complete({
          kind: 'authenticated',
          authMenuSessionId: this.identity.authMenuSessionId,
          walletId,
          method: 'passkey',
        }),
      createRequest: () => this.createExternalAuthRequest('google', 'login'),
      sendRequest: this.sendExternalAuthRequest,
      signInWithGoogle: this.signInRecoveredWithGoogle,
    });
    this.restoreFlow = flow;
    this.stateValue = { kind: 'recovery', flow, returnState };
    this.updateElement();
  }

  private openLinkDevice(): void {
    const returnState = this.restoreReturnState();
    if (!returnState) return;
    this.invalidatePreparation();
    const flow = new LinkFlow({
      base: returnState.viewModel,
      start: this.startDeviceLinking,
      cancel: this.cancelDeviceLinking,
      onChange: () => this.updateRestoreView(flow),
      onUnlocked: (walletId, method) => {
        if (this.restoreFlow !== flow) return;
        this.complete({
          kind: 'authenticated',
          authMenuSessionId: this.identity.authMenuSessionId,
          walletId,
          method: method === 'email_otp' ? 'google_email_otp' : 'passkey',
        });
      },
    });
    this.restoreFlow = flow;
    this.stateValue = { kind: 'link_device', flow, returnState };
    this.updateElement();
  }

  private updateRestoreView(flow: GoogleRecoveryFlow | LinkFlow): void {
    if (this.restoreFlow === flow && this.stateValue.kind !== 'complete') this.updateElement();
  }

  private closeRestoreFlow(): void {
    const flow = this.restoreFlow;
    this.restoreFlow = null;
    flow?.dispose();
  }

  private closeRestoreView(): void {
    const state = this.stateValue;
    if (state.kind !== 'recovery' && state.kind !== 'link_device') return;
    this.closeRestoreFlow();
    this.stateValue = state.returnState;
    this.updateElement();
    if (state.kind === 'recovery') {
      this.preparePasskey =
        state.returnState.viewModel.mode === 'login' ? this.prepareSelectedLogin : null;
    }
    this.startPasskeyPreparation();
  }

  private rerollRegistrationWallet(): void {
    const state = this.stateValue;
    if (state.kind !== 'ready' && state.kind !== 'preparing') {
      return;
    }
    if (
      state.viewModel.kind !== 'passkey' ||
      state.viewModel.mode !== 'register' ||
      !state.viewModel.passkeyNameReadOnly ||
      !state.viewModel.showRegistrationInput
    ) {
      return;
    }
    this.invalidatePreparation();
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...state.viewModel,
        passkeyName: String(createReadableWalletId()),
        status: { kind: 'idle', interaction: 'arming' },
      },
    };
    this.updateElement();
    this.startPasskeyPreparation();
  }

  private selectLoginAccount(
    walletId: string,
    authMethod: AuthMenuAccountOption['authMethod'],
  ): void {
    const selected = this.loginAccountOptions.find(
      (account) => account.walletId === walletId && account.authMethod === authMethod,
    );
    if (
      !selected ||
      (selected.walletId === this.selectedLoginAccount?.walletId &&
        selected.authMethod === this.selectedLoginAccount.authMethod)
    ) {
      return;
    }
    const state = this.stateValue;
    if (
      (state.kind !== 'preparing' && state.kind !== 'ready') ||
      state.viewModel.kind !== 'passkey' ||
      state.viewModel.mode !== 'login'
    ) {
      return;
    }
    const walletChanged = selected.walletId !== this.selectedLoginAccount?.walletId;
    this.selectedLoginAccount = selected;
    if (!walletChanged) {
      this.updateLoginSelectionViewModel();
      this.updateElement();
      return;
    }
    this.invalidatePreparation();
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...state.viewModel,
        selectedAccount: selected,
        status: { kind: 'idle', interaction: 'arming' },
      },
    };
    this.updateElement();
    this.activateSelectedLoginMethod();
  }

  private retryPreparation(): void {
    const state = this.stateValue;
    if (
      state.kind !== 'preparing' ||
      state.viewModel.kind !== 'passkey' ||
      state.viewModel.status.kind !== 'recoverable'
    ) {
      return;
    }
    this.invalidatePreparation();
    this.stateValue = {
      kind: 'preparing',
      viewModel: {
        ...state.viewModel,
        status: { kind: 'idle', interaction: 'arming' },
      },
    };
    this.updateElement();
    this.startPasskeyPreparation();
  }

  private updateGoogleOtpCode(value: string): void {
    const state = this.stateValue;
    if (state.kind !== 'google_login' || state.viewModel.submitBusy) return;
    const otpCode = value.replace(/\D/g, '').slice(0, 6);
    this.stateValue = {
      ...state,
      viewModel: { ...state.viewModel, otpCode, error: '' },
    };
    this.updateElement();
    // A complete code is an unambiguous intent — submit it rather than making
    // the user confirm what they just finished typing. submitGoogleOtp re-reads
    // state and no-ops while a submit is already in flight, so a paste that
    // lands the sixth digit cannot double-submit.
    if (/^\d{6}$/.test(otpCode)) this.submitGoogleOtp();
  }

  private resendGoogleOtp(): void {
    const state = this.stateValue;
    if (state.kind !== 'google_login' || state.viewModel.resendBusy) return;
    const flow = state.flow;
    this.stateValue = {
      ...state,
      viewModel: {
        ...state.viewModel,
        status: { kind: 'busy', headline: 'Sending a new email code' },
        resendBusy: true,
        error: '',
      },
    };
    this.updateElement();
    void settleAfterMinimumBusy(flow.resend()).then(
      (result) => {
        if (this.stateValue.kind !== 'google_login' || this.stateValue.flow !== flow) {
          if (result.ok) void result.value.cancel().catch(() => {});
          return;
        }
        if (!result.ok) {
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              resendBusy: false,
              error: result.error.message,
            },
          };
          this.updateElement();
          return;
        }
        if (result.value.mode !== 'login') {
          void result.value.cancel().catch(() => {});
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              resendBusy: false,
              error: 'Google returned an unexpected registration flow.',
            },
          };
          this.updateElement();
          return;
        }
        const nextFlow = result.value;
        this.stateValue = {
          kind: 'google_login',
          flow: nextFlow,
          viewModel: googleLoginViewModel({ base: state.viewModel, flow: nextFlow }),
        };
        this.updateElement();
      },
      (error: unknown) => {
        if (this.stateValue.kind !== 'google_login' || this.stateValue.flow !== flow) return;
        this.stateValue = {
          ...this.stateValue,
          viewModel: {
            ...this.stateValue.viewModel,
            status: { kind: 'idle', interaction: 'actionable' },
            resendBusy: false,
            error: errorMessage(error),
          },
        };
        this.updateElement();
      },
    );
  }

  private submitGoogleOtp(): void {
    const state = this.stateValue;
    // A resend replaces the challenge, so a submit waits for it.
    if (state.kind !== 'google_login' || state.viewModel.submitBusy || state.viewModel.resendBusy) {
      return;
    }
    const otpCode = state.viewModel.otpCode;
    if (!/^\d{6}$/.test(otpCode)) {
      this.stateValue = {
        ...state,
        viewModel: {
          ...state.viewModel,
          status: { kind: 'idle', interaction: 'actionable' },
          error: 'Enter the 6-digit code from your email.',
        },
      };
      this.updateElement();
      return;
    }
    const flow = state.flow;
    this.stateValue = {
      ...state,
      viewModel: {
        ...state.viewModel,
        status: { kind: 'busy', headline: 'Verifying your email code' },
        submitBusy: true,
        error: '',
      },
    };
    this.updateElement();
    void flow.submit({ otpCode }).then(
      (result) => {
        if (this.stateValue.kind !== 'google_login' || this.stateValue.flow !== flow) return;
        if (!result.ok) {
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              submitBusy: false,
              error: result.error.message,
            },
          };
          this.updateElement();
          return;
        }
        if (result.value.mode !== 'login') {
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              submitBusy: false,
              error: 'Google returned an unexpected registration result.',
            },
          };
          this.updateElement();
          return;
        }
        this.complete({
          kind: 'authenticated',
          authMenuSessionId: this.identity.authMenuSessionId,
          walletId: result.value.walletId,
          method: 'google_email_otp',
        });
      },
      (error: unknown) => {
        if (this.stateValue.kind !== 'google_login' || this.stateValue.flow !== flow) return;
        this.stateValue = {
          ...this.stateValue,
          viewModel: {
            ...this.stateValue.viewModel,
            status: { kind: 'idle', interaction: 'actionable' },
            submitBusy: false,
            error: errorMessage(error),
          },
        };
        this.updateElement();
      },
    );
  }

  private rerollGoogleRegistration(): void {
    const state = this.stateValue;
    // A reroll during completion would register the old wallet id and show the new one.
    if (
      state.kind !== 'google_registration' ||
      state.viewModel.rerollBusy ||
      state.viewModel.submitBusy
    ) {
      return;
    }
    const flow = state.flow;
    this.stateValue = {
      ...state,
      viewModel: {
        ...state.viewModel,
        status: { kind: 'busy', headline: 'Generating another wallet name' },
        rerollBusy: true,
        error: '',
      },
    };
    this.updateElement();
    void flow.rerollWalletId().then(
      (result) => {
        if (this.stateValue.kind !== 'google_registration' || this.stateValue.flow !== flow) {
          if (result.ok) void result.value.cancel().catch(() => {});
          return;
        }
        if (!result.ok) {
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              rerollBusy: false,
              error: result.error.message,
            },
          };
          this.updateElement();
          return;
        }
        if (result.value.mode !== 'register') {
          void result.value.cancel().catch(() => {});
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              rerollBusy: false,
              error: 'Google returned an unexpected login flow.',
            },
          };
          this.updateElement();
          return;
        }
        const nextFlow = result.value;
        this.stateValue = {
          kind: 'google_registration',
          flow: nextFlow,
          viewModel: googleRegistrationViewModel({ base: state.viewModel, flow: nextFlow }),
        };
        this.updateElement();
      },
      (error: unknown) => {
        if (this.stateValue.kind !== 'google_registration' || this.stateValue.flow !== flow) {
          return;
        }
        this.stateValue = {
          ...this.stateValue,
          viewModel: {
            ...this.stateValue.viewModel,
            status: { kind: 'idle', interaction: 'actionable' },
            rerollBusy: false,
            error: errorMessage(error),
          },
        };
        this.updateElement();
      },
    );
  }

  private completeGoogleRegistration(): void {
    const state = this.stateValue;
    if (state.kind !== 'google_registration' || state.viewModel.submitBusy) return;
    const flow = state.flow;
    this.stateValue = {
      ...state,
      viewModel: {
        ...state.viewModel,
        status: { kind: 'busy', headline: 'Creating your wallet' },
        submitBusy: true,
        error: '',
      },
    };
    this.updateElement();
    void flow.completeRegistration().then(
      (result) => {
        if (this.stateValue.kind !== 'google_registration' || this.stateValue.flow !== flow) {
          return;
        }
        if (!result.ok) {
          this.stateValue = {
            ...this.stateValue,
            viewModel: {
              ...this.stateValue.viewModel,
              status: { kind: 'idle', interaction: 'actionable' },
              submitBusy: false,
              error: result.error.message,
            },
          };
          this.updateElement();
          return;
        }
        this.complete({
          kind: 'registered',
          authMenuSessionId: this.identity.authMenuSessionId,
          walletId: result.value.walletId,
          method: 'google_email_otp',
        });
      },
      (error: unknown) => {
        if (this.stateValue.kind !== 'google_registration' || this.stateValue.flow !== flow) {
          return;
        }
        this.stateValue = {
          ...this.stateValue,
          viewModel: {
            ...this.stateValue.viewModel,
            status: { kind: 'idle', interaction: 'actionable' },
            submitBusy: false,
            error: errorMessage(error),
          },
        };
        this.updateElement();
      },
    );
  }

  /** `capture` means a capture surface already played the success, so the menu finishes at once. */
  private complete(outcome: HostedAuthMenuOutcome, successView: 'menu' | 'capture' = 'menu'): void {
    if (this.stateValue.kind === 'complete') return;
    const lastView = this.surface ? this.currentViewModel() : null;
    this.stateValue = { kind: 'complete', outcome };
    if (
      successView === 'menu' &&
      lastView &&
      isAuthMenuSuccessOutcome(outcome) &&
      this.showSuccess(lastView, outcome, 'shown')
    ) {
      // The session is complete from here, so no late result can change it.
      // Only the surface and the outcome wait for the success view to end.
      this.invalidatePreparation();
      this.successTimers = [
        setTimeout(
          this.showSuccess.bind(this, lastView, outcome, 'leaving'),
          WALLET_CARD_SUCCESS_HOLD_MS,
        ),
        setTimeout(
          this.finish.bind(this, outcome),
          WALLET_CARD_SUCCESS_HOLD_MS + WALLET_CARD_SUCCESS_FADE_MS,
        ),
      ];
      return;
    }
    this.finish(outcome);
  }

  private showSuccess(
    lastView: AuthMenuViewModel,
    outcome: AuthMenuSuccessOutcome,
    phase: WalletCardSucceededStatus['phase'],
  ): boolean {
    const view = authMenuSuccessViewModel(lastView, {
      kind: 'succeeded',
      ...walletCardSuccessCopy(outcome.kind),
      phase,
    });
    if (!view || !this.surface) return false;
    this.surface.update(view);
    return true;
  }

  private finish(outcome: HostedAuthMenuOutcome): void {
    this.cleanup();
    const resolver = this.outcomeResolver;
    this.outcomeResolver = null;
    resolver?.(outcome);
  }

  /** A slow registration request names the wait in the busy headline. */
  private readonly showRegistrationDelay = (event: RegistrationFlowEvent): void => {
    if (
      event.phase !== RegistrationEventPhase.STEP_05_ED25519_SIGNER_PROVISION_DELAYED &&
      event.phase !== RegistrationEventPhase.STEP_06_RELAY_BOOTSTRAP_DELAYED
    ) {
      return;
    }
    const state = this.stateValue;
    if (state.kind !== 'performing') return;
    const viewModel = state.viewModel;
    if (viewModel.kind !== 'passkey' || viewModel.status.kind !== 'busy') return;
    // The passkey prompt finished before respond was sent: the wait is now the network's.
    this.stateValue = {
      ...state,
      viewModel: { ...viewModel, status: { kind: 'busy', headline: event.message } },
    };
    this.updateElement();
  };

  private performPreparedPasskey(prepared: HostedPasskeyMenuPrepared): void {
    this.prepared = null;
    const viewModel = this.currentViewModel();
    if (viewModel.kind !== 'passkey') return;
    this.stateValue = {
      kind: 'performing',
      prepared,
      viewModel: {
        ...viewModel,
        status: {
          kind: 'busy',
          headline: passkeyCeremonyHeadline(viewModel.mode),
          illustration: 'passkey',
          detail: 'Continue with your passkey',
        },
      },
    };
    if (
      prepared.kind === 'hosted_passkey_owner_login_prepared_v1' ||
      prepared.kind === 'hosted_passkey_linked_authority_login_prepared_v1'
    ) {
      this.updateElement();
      void this.finishPreparedPasskey(prepared);
      return;
    }
    let authority: Promise<unknown>;
    try {
      // Start WebAuthn before rendering the busy state. The click's user
      // activation must reach navigator.credentials.get synchronously.
      authority = this.startPreparedCredential(prepared);
    } catch (error: unknown) {
      this.updateElement();
      this.failPreparedPasskey(prepared, error);
      return;
    }
    this.updateElement();
    void authority.then(
      () => this.finishPreparedPasskey(prepared),
      (error: unknown) => this.failPreparedPasskey(prepared, error),
    );
  }

  private startPreparedCredential(
    prepared: HostedPasskeyRegistrationPrepared | HostedPasskeyAccountSyncPrepared,
  ): Promise<unknown> {
    if (prepared.kind === 'hosted_passkey_registration_prepared_v1') {
      return startHostedPasskeyRegistrationCredential(prepared);
    }
    return startHostedPasskeyAccountSyncCredential(prepared);
  }

  private async finishPreparedPasskey(prepared: HostedPasskeyMenuPrepared): Promise<void> {
    try {
      switch (prepared.kind) {
        case 'hosted_passkey_registration_prepared_v1': {
          const result = await registerPreparedHostedPasskeyRegistration({ prepared });
          this.completeRegistrationResult(result);
          return;
        }
        case 'hosted_passkey_owner_login_prepared_v1':
        case 'hosted_passkey_linked_authority_login_prepared_v1': {
          const outcome = await completeHostedPasskeyLogin(prepared);
          this.completeLoginResult(outcome);
          return;
        }
        case 'hosted_passkey_account_sync_prepared_v1': {
          const result = await completeHostedPasskeyAccountSync(prepared);
          this.completeAccountSyncResult(result);
          return;
        }
        default:
          return assertNeverHostedPasskeyPrepared(prepared);
      }
    } catch (error: unknown) {
      this.failPreparedPasskey(prepared, error);
    }
  }

  private completeRegistrationResult(result: RegistrationResult): void {
    if (
      !result.success ||
      (result.kind !== 'wallet_registered' &&
        result.kind !== 'ecdsa_wallet_registered_near_pending')
    ) {
      this.fail({
        kind: 'error',
        error: new Error(
          result.success ? 'Hosted registration returned an unexpected result' : result.error,
        ),
      });
      return;
    }
    const walletId = parseWalletId(String(result.walletId));
    if (!walletId.ok) {
      this.fail({
        kind: 'error',
        error: new Error('Hosted registration returned an invalid wallet id'),
      });
      return;
    }
    this.complete({
      kind: 'registered',
      authMenuSessionId: this.identity.authMenuSessionId,
      walletId: walletId.value,
      method: 'passkey',
    });
  }

  private completeLoginResult(outcome: HostedPasskeyLoginOutcome): void {
    const result = outcome.result;
    if (!result.success) {
      // The unlock pipeline flattens a dismissed passkey sheet into a plain
      // failure message; it reports the cancellation on the event stream
      // instead, which the outcome latched while the cause was still typed.
      this.fail(
        outcome.cancelledByUser
          ? { kind: 'dismissed' }
          : { kind: 'error', error: new Error(result.error) },
      );
      return;
    }
    const walletId = parseWalletId(String(result.walletId));
    if (!walletId.ok) {
      this.fail({ kind: 'error', error: new Error('Hosted login returned an invalid wallet id') });
      return;
    }
    this.complete({
      kind: 'authenticated',
      authMenuSessionId: this.identity.authMenuSessionId,
      walletId: walletId.value,
      method: 'passkey',
    });
  }

  private completeAccountSyncResult(
    result: Awaited<ReturnType<typeof completeHostedPasskeyAccountSync>>,
  ): void {
    if (!result.success) {
      this.fail({ kind: 'error', error: new Error(result.error) });
      return;
    }
    const walletId = parseWalletId(String(result.walletId));
    if (!walletId.ok) {
      this.fail({
        kind: 'error',
        error: new Error('Hosted account sync returned an invalid wallet id'),
      });
      return;
    }
    this.complete({
      kind: 'account_synced',
      authMenuSessionId: this.identity.authMenuSessionId,
      walletId: walletId.value,
    });
  }

  private failPreparedPasskey(prepared: HostedPasskeyMenuPrepared, error: unknown): void {
    if (this.stateValue.kind !== 'performing' || this.stateValue.prepared !== prepared) return;
    // The prepared operation also aborts its signal during failure cleanup.
    // Only the menu's own cancellation represents a user leaving this flow.
    if (this.preparationCancellation?.signal.aborted) {
      this.fail({ kind: 'dismissed' });
      return;
    }
    if (isUserCancellationError(error)) {
      this.fail({ kind: 'dismissed' });
      return;
    }
    this.fail({ kind: 'error', error });
  }

  private fail(failure: AuthMenuFailure): void {
    if (this.stateValue.kind !== 'performing') return;
    const viewModel = this.stateValue.viewModel;
    cancelHostedPasskeyMenuPreparation(this.stateValue.prepared);
    this.prepared = null;
    if (failure.kind === 'dismissed') {
      this.invalidatePreparation();
      this.stateValue = {
        kind: 'preparing',
        viewModel: {
          ...viewModel,
          status: { kind: 'idle', interaction: 'arming' },
        },
      };
      this.updateElement();
      this.startPasskeyPreparation();
      return;
    }
    this.stateValue = {
      kind: 'preparing',
      viewModel: { ...viewModel, status: walletCardFailureStatus(errorMessage(failure.error)) },
    };
    this.updateElement();
  }
}

function assertNeverAuthMenuIntent(value: never): never {
  throw new Error(`Unhandled auth-menu intent: ${String(value)}`);
}

function assertNeverHostedPasskeyPrepared(value: never): never {
  throw new Error(`Unhandled hosted passkey preparation: ${String(value)}`);
}

function assertNeverHostedExternalAuthEvidence(value: never): never {
  throw new Error(`Unhandled hosted external-auth evidence: ${String(value)}`);
}

/**
 * Pins a card that is being replaced at `bounds`, above the card that replaces
 * it, and fades it out. Out of the flow, it changes no measured size.
 */
function fadeOutInPlace(element: HTMLElement, bounds: DOMRect): Animation {
  element.inert = true;
  element.classList.add('seams-auth-card-leaving');
  const place = {
    left: `${bounds.left}px`,
    top: `${bounds.top}px`,
    width: `${bounds.width}px`,
    height: `${bounds.height}px`,
    margin: '0px',
  };
  return element.animate(
    [
      { ...place, opacity: 1 },
      { ...place, opacity: 0 },
    ],
    {
      duration: 150,
      easing: 'ease-out',
      fill: 'both',
    },
  );
}

function voiceAccountForWallet(
  walletId: string | undefined,
  account: AuthMenuAccountOption,
): boolean {
  return account.walletId === walletId && account.authMethod === 'voiceid';
}

function matchesAlternative(alternativeId: string, alternative: { readonly id: string }): boolean {
  return alternative.id === alternativeId;
}

function assertNeverWalletConnectionResult(value: never): never {
  throw new Error(`Unexpected wallet connection result: ${String(value)}`);
}
