/** @jsxImportSource preact */
import type { WalletAlternatives, WalletConnectionState } from '../../../shared/walletAlternatives';
import { WalletAlternativesSection } from './WalletAlternativesSection';
import {
  WalletText,
  WalletLocaleContext,
} from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import { walletText, walletDisplayText } from '@/core/ui/messages';
import type { WalletLocale } from '@/core/ui/locale';
import {
  AUTH_MENU_ACCOUNT_LIST_ID,
  authViewKey,
  modeSwitchCopy,
  modeLabel,
  passkeyButtonLabel,
  menuNotice,
  selectedLoginAccount,
  selectedAccountPrimaryText,
  accountSecondaryText,
  savedAccountsTriggerLabel,
  accountGroups,
} from './presentation';
import { Component, Fragment, type ComponentChildren } from 'preact';
import type { CspStylesheetManager } from '@/core/browser/walletIframe/csp-stylesheet';
import {
  isAuthMenuActionReady,
  isAuthMenuGoogleActionReady,
  isAuthMenuGoogleShown,
  isAuthMenuReady,
  type AuthMenuAccountOption,
  type AuthMenuIntent,
  type AuthMenuLoginViewModel,
  type AuthMenuRegisterViewModel,
  type AuthMenuViewModel,
} from '../../auth-menu/domain';
import { isWalletCardLoading } from '../../restore/domain';
import type { DrawnWalletStepChrome } from '../../../shared/walletStep';
import { blinkMenuItem } from '@/utils/menuItemBlink';
import { RecoveryOptions } from './RecoveryOptions';
import { DeviceFactorMissingView } from './DeviceFactorMissingView';
import type {
  HostedAuthMenuFooterBrand,
  HostedAuthMenuRecoveryOptions,
} from '../../../shared/authMenuPresentation';
import { CardBehavior } from '../wallet-card/CardBehavior';
import { CardFooter } from '../wallet-card/CardFooter';
import { CardFrame } from '../wallet-card/CardFrame';
import { LinkDeviceScreen } from '../wallet-card/LinkDeviceScreen';
import { RecoveryScreen } from '../wallet-card/RecoveryScreen';
import {
  CARD_TITLE_ID,
  otpCodeDigits,
  recoveryNavigationLocked,
  renderDemoEmailCode,
  renderOtpCodeDigit,
  renderWaiting,
} from '../wallet-card/presentation';
import {
  accountDropdownIcon,
  fingerprintIcon,
  googleIcon,
  rerollIcon,
  voiceMethodIcon,
} from '../wallet-card/icons';

type AuthMenuSurfaceProps = {
  readonly walletAlternatives: WalletAlternatives;
  readonly recoveryOptions: HostedAuthMenuRecoveryOptions;
  readonly footerBrand: HostedAuthMenuFooterBrand;
  readonly walletConnection: WalletConnectionState;
  readonly viewModel: AuthMenuViewModel;
  readonly element: HTMLElement;
  readonly onIntent: (intent: AuthMenuIntent) => void;
  readonly styles: CspStylesheetManager;
  /** Back, Close or both for a menu that is a step of an app's dialog. */
  readonly chrome?: DrawnWalletStepChrome;
};

type AccountMenuState = 'closed' | 'open' | 'closing';

// Matches the account-menu-exit animation in auth-menu.css.
const ACCOUNT_MENU_EXIT_MS = 160;

type AuthMenuSurfaceState = {
  accountMenu: AccountMenuState;
};

export class AuthMenuSurface extends Component<AuthMenuSurfaceProps, AuthMenuSurfaceState> {
  static contextType = WalletLocaleContext;
  declare context: WalletLocale;

  state: AuthMenuSurfaceState = {
    accountMenu: 'closed',
  };
  private accountMenuExitTimer: ReturnType<typeof setTimeout> | null = null;
  // The account a click chose and the one selected before it. The list keeps
  // rendering both as they were at the click while it blinks and fades out.
  private accountMenuChoice: {
    readonly chosen: AuthMenuAccountOption;
    readonly previous: AuthMenuAccountOption;
  } | null = null;
  private readonly behavior = new CardBehavior({
    element: this.props.element,
    styles: this.props.styles,
    locked: () => this.viewModel.kind === 'recovery' && recoveryNavigationLocked(this.viewModel),
    // From the menu itself Escape belongs to the embedding page.
    escapeGoesBack: () =>
      this.viewModel.kind === 'recovery' || isWalletCardLoading(this.viewModel.status),
    onBack: () => this.onBackClick(),
    onEscape: () => {
      if (this.accountMenuOpen) this.closeAccountMenu();
      else this.emitIntent({ kind: 'close', reason: 'escape' });
    },
  });
  private readonly recoveryScreen = new RecoveryScreen({
    element: this.props.element,
    onIntent: (intent) => this.emitIntent(intent),
    onGoogle: () => this.onGoogleClick(),
    redraw: () => this.forceUpdate(),
  });
  private readonly linkDeviceScreen = new LinkDeviceScreen({
    element: this.props.element,
    onIntent: (intent) => this.emitIntent(intent),
    onBack: () => this.onBackClick(),
  });
  // The method the person last chose, which the footer's retry repeats.
  private lastMethod: 'passkey' | 'google' | 'voiceid' = 'passkey';
  // Whether the unlock view first painted without its saved-wallet row. A row
  // that arrives later in the same view opens with an animation.
  private walletRowEntry: {
    readonly viewKey: string;
    readonly shown: boolean;
    readonly entering: boolean;
  } | null = null;

  private get viewModel(): AuthMenuViewModel {
    return this.props.viewModel;
  }
  private get accountMenuOpen(): boolean {
    return this.state.accountMenu === 'open';
  }

  private openAccountMenu(): void {
    this.endAccountMenuExit();
    this.setState({ accountMenu: 'open' });
  }

  private closeAccountMenu(): void {
    if (!this.accountMenuOpen) return;
    this.setState({ accountMenu: 'closing' });
    this.accountMenuExitTimer = setTimeout(() => {
      this.endAccountMenuExit();
      this.setState({ accountMenu: 'closed' });
    }, ACCOUNT_MENU_EXIT_MS);
  }

  private endAccountMenuExit(): void {
    if (this.accountMenuExitTimer !== null) clearTimeout(this.accountMenuExitTimer);
    this.accountMenuExitTimer = null;
    this.accountMenuChoice = null;
  }

  componentDidMount(): void {
    this.behavior.attach();
    document.addEventListener('pointerdown', this.onDocumentPointerDown);
    this.afterRender();
  }

  componentDidUpdate(previous: AuthMenuSurfaceProps): void {
    this.afterRender(previous.viewModel);
  }

  componentWillUnmount(): void {
    this.endAccountMenuExit();
    this.recoveryScreen.dispose();
    document.removeEventListener('pointerdown', this.onDocumentPointerDown);
    this.behavior.detach();
  }

  private afterRender(previous?: AuthMenuViewModel): void {
    const current = this.viewModel;
    this.behavior.focusFirst();
    if (current.kind === 'recovery') {
      this.recoveryScreen.focus(current, previous?.kind === 'recovery' ? previous : undefined);
    } else if (previous?.kind === 'recovery') {
      this.focusRecoveryAction();
    }
    this.linkDeviceScreen.focus(current.kind === 'link_device' ? current.linkDevice.kind : null);
    this.behavior.followHeight();
  }

  /** The user left the recovery view: the action that opened it takes the focus. */
  private focusRecoveryAction(): void {
    this.recoveryScreen.leave();
    const action = this.props.element.querySelector<HTMLElement>('[data-recovery-action]');
    const expander = action?.closest('details');
    if (expander) expander.open = true;
    action?.focus();
  }

  private onChromeClick = (): void => {
    this.emitIntent({ kind: 'close', reason: 'close_button' });
  };

  private onBackClick = (): void => {
    this.emitIntent({ kind: 'back' });
  };

  private onIntentSwitchClick = (): void => {
    const viewModel = this.viewModel;
    if (!viewModel) return;
    this.emitIntent({ kind: 'mode_selected', mode: modeSwitchCopy(viewModel.mode).nextMode });
  };

  private onRegistrationReroll = (): void => {
    this.emitIntent({ kind: 'registration_reroll' });
  };

  private onPasskeyNameInput = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    this.emitIntent({ kind: 'passkey_name_changed', passkeyName: event.currentTarget.value });
  };

  private onLoginAccountSelect = (event: Event): void => {
    const option = event.currentTarget;
    if (!(option instanceof HTMLButtonElement)) return;
    const walletId = option.dataset.walletId;
    const authMethod = option.dataset.authMethod;
    const viewModel = this.viewModel;
    if (!walletId || viewModel.kind !== 'passkey' || viewModel.mode !== 'login') return;
    const selected = viewModel.accountOptions.find(
      (account) => account.walletId === walletId && account.authMethod === authMethod,
    );
    const previous = selectedLoginAccount(viewModel);
    if (!selected || !previous || this.accountMenuChoice) return;
    const blink = blinkMenuItem(option);
    if (!blink) return;
    const choice = { chosen: selected, previous };
    this.accountMenuChoice = choice;
    // The selection commits within the click; only the list's close waits for the blink.
    this.emitIntent({
      kind: 'login_account_selected',
      walletId: selected.walletId,
      authMethod: selected.authMethod,
    });
    void blink.then(() => {
      // Closing or reopening the list during the blink drops the choice.
      if (this.accountMenuChoice === choice) this.closeAccountMenu();
    });
  };

  private onAccountMenuToggle = (): void => {
    if (this.accountMenuOpen) this.closeAccountMenu();
    else this.openAccountMenu();
  };

  private onDocumentPointerDown = (event: PointerEvent): void => {
    if (!this.accountMenuOpen || !(event.target instanceof Node)) return;
    if (this.props.element.querySelector('.seams-account-menu')?.contains(event.target)) return;
    this.closeAccountMenu();
  };

  private onPrimaryClick = (): void => {
    const viewModel = this.viewModel;
    if (!viewModel || !isAuthMenuActionReady(viewModel)) return;
    if (viewModel.kind === 'link_device') return;
    if (viewModel.kind === 'google_otp_login') {
      this.emitIntent({ kind: 'google_otp_submit' });
      return;
    }
    if (viewModel.kind === 'google_registration') {
      this.emitIntent({ kind: 'google_registration_complete' });
      return;
    }
    const intent: AuthMenuIntent =
      viewModel.mode === 'register'
        ? { kind: 'submit', mode: 'register', passkeyName: viewModel.passkeyName }
        : { kind: 'submit', mode: 'login' };
    this.lastMethod = 'passkey';
    this.emitIntent(intent);
  };

  private onGoogleOtpCodeInput = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    this.emitIntent({ kind: 'google_otp_code_changed', code: event.currentTarget.value });
  };

  private onGoogleOtpKeydown = (event: KeyboardEvent): void => {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    this.emitIntent({ kind: 'google_otp_submit' });
  };

  private onGoogleOtpResend = (): void => {
    this.emitIntent({ kind: 'google_otp_resend' });
  };

  private onGoogleRegistrationReroll = (): void => {
    this.emitIntent({ kind: 'google_registration_reroll' });
  };

  private onVoiceClick = (): void => {
    this.lastMethod = 'voiceid';
    this.emitIntent({ kind: 'voiceid_selected' });
  };

  private onGoogleClick = (): void => {
    this.lastMethod = 'google';
    this.emitIntent({ kind: 'external_auth', provider: 'google' });
  };

  private onNoticeRetry = (): void => {
    if (this.lastMethod === 'voiceid') {
      this.onVoiceClick();
      return;
    }
    if (this.lastMethod === 'google' && isAuthMenuGoogleActionReady(this.viewModel)) {
      this.onGoogleClick();
    } else {
      this.onPrimaryClick();
    }
  };

  private onLinkDeviceOpen = (): void => {
    this.emitIntent({ kind: 'link_device_open' });
  };

  private onRecoveryOpen = (): void => {
    this.emitIntent({ kind: 'recovery_open' });
  };

  private emitIntent(intent: AuthMenuIntent): void {
    this.props.onIntent(intent);
  }

  render(): ComponentChildren {
    const viewModel = this.viewModel;
    if (!viewModel) return <></>;

    const factorMissing =
      viewModel.kind === 'passkey' && viewModel.mode === 'login'
        ? viewModel.deviceFactorMissing
        : undefined;
    const { kind } = viewModel.status;
    return (
      <CardFrame
        view={viewModel}
        recovery={viewModel.kind === 'recovery' ? viewModel : null}
        linkDevice={viewModel.kind === 'link_device'}
        // The no-key view after a sign-in uses the code prompt's layout and back arrow.
        otpPrompt={viewModel.kind === 'google_otp_login' || factorMissing !== undefined}
        registrationPrompt={viewModel.kind === 'google_registration'}
        chrome={this.props.chrome}
        onChrome={this.onChromeClick}
        onBack={this.onBackClick}
        onKeyDown={this.behavior.onKeydown}
        footer={
          <CardFooter
            notice={menuNotice(viewModel)}
            onRetry={this.onNoticeRetry}
            brand={this.props.footerBrand}
            connection={this.props.walletConnection}
          />
        }
      >
        {kind === 'busy' || kind === 'succeeded' ? (
          renderWaiting(this.context, viewModel)
        ) : (
          <div class="seams-signin-menu">
            <Fragment key={authViewKey(viewModel)}>{this.renderActiveView(viewModel)}</Fragment>
          </div>
        )}
      </CardFrame>
    );
  }

  private renderActiveView(viewModel: AuthMenuViewModel): ComponentChildren {
    if (viewModel.kind === 'recovery') return this.recoveryScreen.render(viewModel);
    if (viewModel.kind === 'link_device')
      return this.linkDeviceScreen.render(this.context, viewModel);
    if (viewModel.kind === 'google_otp_login') return this.renderGoogleOtp(viewModel);
    if (viewModel.kind === 'google_registration') return this.renderGoogleRegistration(viewModel);
    if (viewModel.mode === 'login' && viewModel.deviceFactorMissing) {
      return (
        <DeviceFactorMissingView
          account={viewModel.deviceFactorMissing}
          onLinkDevice={this.onLinkDeviceOpen}
          onRecovery={this.onRecoveryOpen}
          onBack={this.onBackClick}
        />
      );
    }
    return (
      <>
        {this.renderMenuHeader(viewModel)}
        <fieldset
          class="seams-connection-controls"
          disabled={this.props.walletConnection.kind === 'pending'}
        >
          {this.renderPasskeyInput(viewModel)}
          {this.renderAuthMethods(viewModel)}
          <WalletAlternativesSection
            alternatives={this.props.walletAlternatives}
            onIntent={this.props.onIntent}
          />
          <RecoveryOptions
            display={this.props.recoveryOptions}
            onLinkDevice={this.onLinkDeviceOpen}
            onRecovery={this.onRecoveryOpen}
          />
          {this.renderIntentSwitch(viewModel)}
        </fieldset>
      </>
    );
  }

  private renderMenuHeader(
    viewModel: AuthMenuLoginViewModel | AuthMenuRegisterViewModel,
  ): ComponentChildren {
    const eyebrow = modeLabel(viewModel.mode);
    return (
      <div class="seams-menu-header">
        {/* An app that titles the menu with the mode itself needs no second copy of it. */}
        {eyebrow === viewModel.heading ? null : (
          <div class="seams-menu-eyebrow">
            <WalletText copy={eyebrow} />
          </div>
        )}
        <div class="seams-title" id={CARD_TITLE_ID}>
          <WalletText copy={viewModel.heading} />
        </div>
        {viewModel.subtitle ? (
          <div class="seams-subhead">
            <WalletText copy={viewModel.subtitle} />
          </div>
        ) : null}
      </div>
    );
  }

  private walletRowEntering(viewModel: AuthMenuViewModel, shown: boolean): boolean {
    const viewKey = authViewKey(viewModel);
    const entry = this.walletRowEntry;
    if (entry?.viewKey !== viewKey) {
      this.walletRowEntry = { viewKey, shown, entering: false };
    } else if (shown && !entry.shown) {
      this.walletRowEntry = { viewKey, shown, entering: true };
    }
    return this.walletRowEntry?.entering ?? false;
  }

  // The row drops its clip once open, so the account list can extend below it.
  private readonly onWalletRowEntered = (event: AnimationEvent): void => {
    const entry = this.walletRowEntry;
    if (event.target !== event.currentTarget || !entry?.entering) return;
    this.walletRowEntry = { ...entry, entering: false };
    this.forceUpdate();
  };

  private renderPasskeyInput(
    viewModel: AuthMenuLoginViewModel | AuthMenuRegisterViewModel,
  ): ComponentChildren {
    if (viewModel.mode === 'login') {
      const selected = selectedLoginAccount(viewModel);
      const entering = this.walletRowEntering(viewModel, selected !== null);
      if (!selected) return <></>;

      const groups = accountGroups(viewModel.accountOptions);
      const accountMenu = this.state.accountMenu;
      const choice = this.accountMenuChoice;
      const listSelected = choice?.previous ?? selected;
      return (
        <>
          <div
            class={`seams-passkey-row ${entering ? 'is-entering' : ''}`}
            onAnimationEnd={this.onWalletRowEntered}
          >
            <div class="seams-input-pill">
              <div class="seams-input-wrap">
                <div class="seams-account-menu-account seams-selected-account" aria-hidden="true">
                  <span class="seams-account-menu-account-primary">
                    {selectedAccountPrimaryText(selected)}
                  </span>
                  {accountSecondaryText(selected) ? (
                    <>
                      <span class="seams-account-menu-account-secondary">
                        {accountSecondaryText(selected)}
                      </span>
                    </>
                  ) : null}
                </div>
              </div>
              <div class={`seams-account-menu ${accountMenu === 'closed' ? '' : 'is-open'}`}>
                <button
                  class="seams-account-menu-trigger"
                  type="button"
                  data-auth-menu-input
                  aria-label={walletDisplayText(this.context, savedAccountsTriggerLabel(selected))}
                  aria-haspopup="listbox"
                  aria-expanded={this.accountMenuOpen ? 'true' : 'false'}
                  aria-controls={AUTH_MENU_ACCOUNT_LIST_ID}
                  onClick={this.onAccountMenuToggle}
                >
                  {accountDropdownIcon()}
                </button>
                {accountMenu !== 'closed' ? (
                  <>
                    <div
                      id={AUTH_MENU_ACCOUNT_LIST_ID}
                      class={`seams-account-menu-popover ${
                        accountMenu === 'closing' ? 'is-closing' : ''
                      }`}
                      role="listbox"
                    >
                      {groups.map((group) => {
                        const groupLabelId = `${AUTH_MENU_ACCOUNT_LIST_ID}-${group.id}`;
                        return (
                          <>
                            <div
                              class="seams-account-menu-group"
                              role="group"
                              aria-labelledby={groupLabelId}
                            >
                              <div id={groupLabelId} class="seams-account-menu-group-label">
                                <WalletText copy={group.label} />
                              </div>
                              {group.accounts.map((account) => {
                                const isSelected = account.walletId === listSelected.walletId;
                                const isChosen =
                                  !isSelected && account.walletId === choice?.chosen.walletId;
                                const secondaryText = accountSecondaryText(account);
                                return (
                                  <>
                                    <button
                                      class={`seams-account-menu-option ${
                                        isSelected ? 'is-selected' : ''
                                      } ${isChosen ? 'is-chosen' : ''}`}
                                      type="button"
                                      role="option"
                                      aria-selected={isSelected ? 'true' : 'false'}
                                      title={walletDisplayText(
                                        this.context,
                                        secondaryText
                                          ? `${account.walletId} ${secondaryText}`
                                          : account.walletId,
                                      )}
                                      data-wallet-id={account.walletId}
                                      data-auth-method={account.authMethod}
                                      onClick={this.onLoginAccountSelect}
                                    >
                                      <span
                                        class="seams-account-menu-check"
                                        aria-hidden="true"
                                      ></span>
                                      <span class="seams-account-menu-account">
                                        <span class="seams-account-menu-account-primary">
                                          {account.walletId}
                                        </span>
                                        {secondaryText ? (
                                          <>
                                            <span class="seams-account-menu-account-secondary">
                                              <WalletText copy={secondaryText} />
                                            </span>
                                          </>
                                        ) : null}
                                      </span>
                                    </button>
                                  </>
                                );
                              })}
                            </div>
                          </>
                        );
                      })}
                    </div>
                  </>
                ) : null}
              </div>
            </div>
          </div>
        </>
      );
    }

    if (!viewModel.showRegistrationInput) return <></>;
    return (
      <>
        <div class="seams-passkey-row">
          <div class="seams-input-pill">
            <div class="seams-input-wrap">
              <input
                id="seams-auth-menu-passkey-name"
                class="seams-input"
                data-auth-menu-input
                type="text"
                autocomplete="nickname"
                placeholder={walletDisplayText(this.context, viewModel.passkeyNameLabel)}
                value={viewModel.passkeyName}
                readonly={viewModel.passkeyNameReadOnly}
                disabled={isWalletCardLoading(viewModel.status)}
                onInput={this.onPasskeyNameInput}
              />
            </div>
            {viewModel.passkeyNameReadOnly ? (
              <>
                <button
                  class="seams-input-action-trigger auth-menu-registration-reroll"
                  type="button"
                  title={walletText(this.context, 'Generate another name')}
                  aria-label={walletText(this.context, 'Generate another name')}
                  onClick={this.onRegistrationReroll}
                  disabled={!isAuthMenuReady(viewModel)}
                >
                  {rerollIcon()}
                </button>
              </>
            ) : null}
          </div>
        </div>
      </>
    );
  }

  private renderAuthMethods(
    viewModel: AuthMenuLoginViewModel | AuthMenuRegisterViewModel,
  ): ComponentChildren {
    return (
      <>
        <div class="seams-auth-methods">
          <button
            class="seams-auth-method-btn seams-auth-method-btn-primary"
            type="button"
            data-auth-menu-primary
            disabled={!isAuthMenuActionReady(viewModel)}
            onClick={this.onPrimaryClick}
          >
            {fingerprintIcon()}
            <span>
              <WalletText copy={passkeyButtonLabel(viewModel.mode)} />
            </span>
          </button>
          {isAuthMenuGoogleShown(viewModel) ? (
            <button
              class="seams-auth-method-btn"
              type="button"
              data-auth-menu-provider="google"
              disabled={!isAuthMenuGoogleActionReady(viewModel)}
              onClick={this.onGoogleClick}
            >
              {googleIcon()}
              <span>
                <WalletText
                  copy={
                    viewModel.mode === 'login' ? 'Unlock with email code' : 'Continue with Google'
                  }
                />
              </span>
            </button>
          ) : null}
          {viewModel.mode === 'login' &&
          viewModel.accountOptions.some(
            voiceAvailableForWallet.bind(null, selectedLoginAccount(viewModel)?.walletId),
          ) ? (
            <button
              type="button"
              class="seams-auth-method-btn"
              data-auth-menu-voiceid
              onClick={this.onVoiceClick}
            >
              {voiceMethodIcon()}
              <span>Unlock with VoiceID</span>
            </button>
          ) : null}
        </div>
      </>
    );
  }

  private renderIntentSwitch(viewModel: AuthMenuLoginViewModel | AuthMenuRegisterViewModel) {
    const copy = modeSwitchCopy(viewModel.mode);
    return (
      <>
        <div class="seams-auth-intent-switch">
          <span>
            <WalletText copy={copy.prompt} />
          </span>
          <button
            type="button"
            data-auth-menu-mode={copy.nextMode}
            onClick={this.onIntentSwitchClick}
          >
            <WalletText copy={copy.action} />
          </button>
        </div>
      </>
    );
  }

  private renderGoogleOtp(viewModel: Extract<AuthMenuViewModel, { kind: 'google_otp_login' }>) {
    const deliveryMessage =
      viewModel.delivery.status === 'reused'
        ? `Use the code already sent to ${viewModel.emailHint}.`
        : `A 6-digit code was sent to ${viewModel.emailHint}.`;
    const digits = otpCodeDigits(viewModel.otpCode);
    return (
      <>
        <div class="seams-otp-prompt" aria-live="polite">
          <div class="seams-otp-prompt-copy">
            <div class="seams-otp-title" id={CARD_TITLE_ID}>
              <WalletText copy={viewModel.heading} />
            </div>
            <p class="seams-otp-description">
              <WalletText copy={deliveryMessage} />
            </p>
            {renderDemoEmailCode(viewModel.delivery)}
            <div
              class="seams-otp-account"
              title={walletDisplayText(this.context, viewModel.walletId)}
            >
              <span class="seams-otp-account-label">
                <WalletText message="Wallet" />
              </span>
              <span class="seams-otp-account-value">{viewModel.walletId}</span>
            </div>
          </div>
          <label class="seams-field-label" for="seams-auth-menu-google-otp">
            <WalletText message="Email code" />
          </label>
          <div class="seams-otp-code-field" data-disabled={viewModel.submitBusy ? 'true' : 'false'}>
            <input
              class="seams-otp-input"
              id="seams-auth-menu-google-otp"
              data-auth-menu-input
              data-email-otp-challenge-id={viewModel.challengeId}
              data-email-otp-wallet-id={viewModel.walletId}
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              pattern="[0-9]*"
              maxLength={6}
              value={viewModel.otpCode}
              disabled={viewModel.submitBusy}
              onInput={this.onGoogleOtpCodeInput}
              onKeyDown={this.onGoogleOtpKeydown}
            />
            <div class="seams-otp-slots" aria-hidden="true">
              {digits.map(renderOtpCodeDigit)}
            </div>
          </div>
          <p class="seams-otp-helper">
            <WalletText copy={viewModel.prompt.helperText ?? ''} />
          </p>
          <button
            class="seams-auth-method-btn seams-auth-method-btn-primary"
            type="button"
            data-auth-menu-primary
            disabled={!isAuthMenuActionReady(viewModel)}
            onClick={this.onPrimaryClick}
          >
            {viewModel.submitBusy ? (
              <WalletText message="Unlocking…" />
            ) : (
              <WalletText copy={viewModel.ctaLabel} />
            )}
          </button>
          <button
            class="seams-otp-resend auth-menu-google-resend"
            type="button"
            disabled={viewModel.resendBusy || viewModel.submitBusy}
            onClick={this.onGoogleOtpResend}
          >
            {viewModel.resendBusy ? (
              <WalletText message="Sending…" />
            ) : (
              <WalletText message="Resend Code" />
            )}
          </button>
        </div>
      </>
    );
  }

  private renderGoogleRegistration(
    viewModel: Extract<AuthMenuViewModel, { kind: 'google_registration' }>,
  ) {
    return (
      <>
        <div class="seams-otp-prompt" aria-live="polite">
          <div class="seams-otp-prompt-copy">
            <div class="seams-otp-title" id={CARD_TITLE_ID}>
              <WalletText copy={viewModel.heading} />
            </div>
            <p class="seams-otp-description">
              <WalletText copy={viewModel.subtitle} />
            </p>
            <div
              class="seams-otp-account"
              title={walletDisplayText(this.context, viewModel.walletId)}
            >
              <span class="seams-otp-account-label">
                <WalletText message="Wallet" />
              </span>
              <span class="seams-otp-account-value">{viewModel.walletId}</span>
            </div>
            <button
              class="seams-otp-reroll"
              type="button"
              disabled={viewModel.rerollBusy || viewModel.submitBusy}
              onClick={this.onGoogleRegistrationReroll}
            >
              {viewModel.rerollBusy ? (
                <WalletText message="Generating…" />
              ) : (
                <WalletText message="Generate another name" />
              )}
            </button>
          </div>
          <button
            class="seams-auth-method-btn seams-auth-method-btn-primary"
            type="button"
            data-auth-menu-primary
            disabled={!isAuthMenuActionReady(viewModel)}
            onClick={this.onPrimaryClick}
          >
            {viewModel.submitBusy ? (
              <WalletText message="Creating..." />
            ) : (
              <WalletText copy={viewModel.ctaLabel} />
            )}
          </button>
        </div>
      </>
    );
  }
}

function voiceAvailableForWallet(
  walletId: string | undefined,
  account: import('../../auth-menu/domain').AuthMenuAccountOption,
): boolean {
  return account.walletId === walletId && account.authMethod === 'voiceid';
}
