/** @jsxImportSource preact */
import type { ComponentChildren } from 'preact';
import { WalletText } from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import { isLinkedDeviceTargetEmailAddressV1 } from '@/core/types/linkDevice';
import { walletDisplayText, walletText } from '@/core/ui/messages';
import type { WalletLocale } from '@/core/ui/locale';
import type { LinkDeviceIntent, LinkDeviceState, LinkDeviceViewModel } from '../../restore/domain';
import { fingerprintIcon, linkFailedIcon, mailIcon } from './icons';
import {
  linkDeviceDotRing,
  linkDeviceEmailOtpPresentation,
  type LinkDeviceEmailOtpState,
} from './linkDeviceBadge';
import { CARD_TITLE_ID, otpCodeDigits, renderOtpCodeDigit } from './presentation';

type LinkDeviceScreenDependencies = {
  readonly element: HTMLElement;
  readonly onIntent: (intent: LinkDeviceIntent) => void;
  readonly onBack: () => void;
  /** What `onBack` does after the link ended, for a card that has nothing to go back to. */
  readonly endLabel?: string;
};

/** Opens the wallet on this browser with another device of the user. */
export class LinkDeviceScreen {
  private previousKind: LinkDeviceState['kind'] | null = null;

  constructor(private readonly deps: LinkDeviceScreenDependencies) {}

  /** A passkey step that just came takes the focus. */
  focus(current: LinkDeviceState['kind'] | null): void {
    const arrived = current === 'passkey_required' && this.previousKind !== current;
    this.previousKind = current;
    if (arrived) {
      this.deps.element.querySelector<HTMLElement>('[data-link-device-passkey-action]')?.focus();
    }
  }

  render(locale: WalletLocale, viewModel: LinkDeviceViewModel): ComponentChildren {
    const linkDevice = viewModel.linkDevice;
    if (linkDevice.kind === 'select_factor') {
      return this.renderFactorSelection(locale, linkDevice);
    }
    if (linkDevice.kind === 'passkey_required' || linkDevice.kind === 'creating_passkey') {
      return this.renderPasskey(linkDevice);
    }
    if (linkDevice.kind === 'email_otp_required') {
      return this.renderEmailOtp(locale, linkDevice);
    }
    if (linkDevice.kind === 'activating') return this.renderActivation(linkDevice);
    if (linkDevice.kind === 'expired') {
      return this.renderFailurePanel({
        dismiss: 'expired',
        title: 'Linking expired',
        detail: linkDevice.message,
        action: 'Try again',
      });
    }
    if (linkDevice.kind === 'cancelled') {
      return this.renderFailurePanel({
        dismiss: 'cancelled',
        title: 'Linking cancelled',
        detail: linkDevice.message,
        action: 'Return to unlock wallet',
      });
    }
    if (linkDevice.kind === 'error' || linkDevice.kind === 'activation_error') {
      return this.renderFailure(linkDevice);
    }
    // The code plate keeps its box while the QR is still being generated, so the
    // title/instruction/status stack below it never shifts when the image lands —
    // the placeholder simply dissolves into the code.
    const ready = linkDevice.kind === 'ready';
    return (
      <>
        <div class="seams-scan-device-content">
          <div class="qr-code-container">
            <div class="qr-body">
              <div class="qr-code-section">
                <div class="qr-code-display">
                  {ready ? (
                    <>
                      <img
                        src={linkDevice.qrCodeDataURL}
                        alt="QR code to link this device"
                        class="qr-code-image"
                      />
                    </>
                  ) : (
                    <>
                      <div class="qr-code-placeholder">
                        <span class="seams-spinner" aria-hidden="true"></span>
                      </div>
                    </>
                  )}
                </div>
                <div class="qr-header">
                  <h2 class="qr-title" id={CARD_TITLE_ID}>
                    <WalletText copy={viewModel.heading} />
                  </h2>
                </div>
                <div class="qr-instruction">
                  {ready ? (
                    <WalletText copy={viewModel.subtitle} />
                  ) : (
                    <WalletText message="Preparing a one-time code for your other device." />
                  )}
                </div>
                <div class="qr-status" role="status" aria-live="polite">
                  {ready ? (
                    <WalletText copy={linkDevice.message} />
                  ) : (
                    <WalletText message="Generating QR code" />
                  )}
                  <span class="animated-ellipsis"></span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </>
    );
  }

  private renderFactorSelection(
    locale: WalletLocale,
    linkDevice: Extract<LinkDeviceState, { kind: 'select_factor' }>,
  ): ComponentChildren {
    const emailTargetSelected = linkDevice.targetFactor.kind === WALLET_AUTH_METHODS.emailOtp;
    const emailAddress =
      linkDevice.targetFactor.kind === WALLET_AUTH_METHODS.emailOtp &&
      typeof linkDevice.targetEmail === 'string'
        ? linkDevice.targetEmail
        : '';
    const canStart = !emailTargetSelected || isLinkedDeviceTargetEmailAddressV1(emailAddress);
    return (
      <>
        <div class="seams-link-device-confirmation">
          <h2 class="qr-title" id={CARD_TITLE_ID}>
            <WalletText message="Match your other device" />
          </h2>
          <p class="seams-link-device-confirmation-copy">
            <WalletText message="Choose the unlock method for Device 2. Email code sends a one-time code to the address you enter." />
          </p>
          <fieldset class="seams-link-device-factor-options">
            <legend class="sr-only">
              <WalletText message="Wallet unlock method" />
            </legend>
            <label>
              <span class="seams-auth-method-choice-icon">{fingerprintIcon()}</span>
              <span class="seams-auth-method-choice-label">
                <WalletText message="Passkey" />
              </span>
              <input
                type="radio"
                name="linked-device-factor"
                value="passkey_prf"
                checked={linkDevice.targetFactor.kind === 'passkey_prf'}
                onChange={this.onFactorChange}
              />
            </label>
            <label>
              <span class="seams-auth-method-choice-icon">{mailIcon()}</span>
              <span class="seams-auth-method-choice-label">
                <WalletText message="Email code" />
              </span>
              <input
                type="radio"
                name="linked-device-factor"
                value={WALLET_AUTH_METHODS.emailOtp}
                checked={linkDevice.targetFactor.kind === WALLET_AUTH_METHODS.emailOtp}
                onChange={this.onFactorChange}
              />
            </label>
          </fieldset>
          {emailTargetSelected ? (
            <>
              <label class="seams-link-device-target-email">
                <span class="seams-field-label">
                  <WalletText message="Email address" />
                </span>
                <input
                  type="email"
                  name="linked-device-target-email"
                  autocomplete="email"
                  value={emailAddress}
                  aria-label={walletText(locale, 'Email address')}
                  aria-invalid={emailAddress.length > 0 && !canStart ? 'true' : 'false'}
                  onInput={this.onTargetEmailInput}
                />
              </label>
            </>
          ) : null}
          {linkDevice.error ? (
            <>
              <p class="seams-link-device-inline-error" role="alert">
                <WalletText copy={linkDevice.error} />
              </p>
            </>
          ) : null}
          <button
            class="seams-link-device-btn seams-link-device-btn-primary"
            type="button"
            data-auth-menu-primary
            disabled={!canStart}
            onClick={this.onStart}
          >
            <WalletText message="Continue" />
          </button>
        </div>
      </>
    );
  }

  private renderEmailOtp(
    locale: WalletLocale,
    linkDevice: LinkDeviceEmailOtpState,
  ): ComponentChildren {
    const activation = linkDevice.state;
    const view = linkDeviceEmailOtpPresentation(activation);
    const busy =
      activation.kind === 'sending' ||
      activation.kind === 'submitting' ||
      activation.kind === 'resending';
    const canSubmit =
      linkDevice.otpCode.length === 6 &&
      (activation.kind === 'code_input' || activation.kind === 'incorrect');
    // The slots stay mounted through the busy phases so nothing under them
    // moves while a code is in flight; only the end states retire the field.
    const showCodeField =
      activation.kind !== 'completed' &&
      activation.kind !== 'expired' &&
      activation.kind !== 'unavailable';
    const hint = 'maskedEmailHint' in activation ? activation.maskedEmailHint : '';
    const digits = otpCodeDigits(linkDevice.otpCode);
    return (
      <>
        <div
          class="seams-link-device-confirmation seams-link-device-email-otp"
          data-tone={view.tone}
          data-otp-phase={activation.kind}
        >
          {linkDeviceDotRing(view.ring, mailIcon())}
          <h2 class="qr-title" id={CARD_TITLE_ID}>
            <WalletText copy={view.heading} />
          </h2>
          {hint ? (
            <>
              <div class="seams-link-device-email-chip" title={walletDisplayText(locale, hint)}>
                <span>{hint}</span>
              </div>
            </>
          ) : null}
          <p
            class="seams-link-device-email-status"
            id="seams-linked-device-otp-status"
            role="status"
            aria-live="polite"
          >
            <WalletText copy={view.status} />
            {view.pending ? (
              <>
                <span class="animated-ellipsis" aria-hidden="true"></span>
              </>
            ) : null}
          </p>
          {showCodeField ? (
            <>
              <label class="sr-only" for="seams-linked-device-email-otp">
                <WalletText message="Email code" />
              </label>
              <div class="seams-otp-code-field" data-disabled={busy ? 'true' : 'false'}>
                <input
                  class="seams-otp-input"
                  id="seams-linked-device-email-otp"
                  data-auth-menu-input
                  type="text"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  pattern="[0-9]*"
                  maxLength={6}
                  aria-label={walletText(locale, 'Email verification code')}
                  aria-describedby="seams-linked-device-otp-status"
                  aria-invalid={activation.kind === 'incorrect' ? 'true' : 'false'}
                  value={linkDevice.otpCode}
                  disabled={busy}
                  onInput={this.onEmailOtpCodeInput}
                  onKeyDown={this.onEmailOtpKeydown}
                />
                <div class="seams-otp-slots" aria-hidden="true">
                  {digits.map(renderOtpCodeDigit)}
                </div>
              </div>
            </>
          ) : null}
          {this.renderEmailOtpActions(activation, { busy, canSubmit })}
        </div>
      </>
    );
  }

  private renderEmailOtpActions(
    activation: LinkDeviceEmailOtpState['state'],
    input: { readonly busy: boolean; readonly canSubmit: boolean },
  ): ComponentChildren | null {
    // Verification hands straight over to activation, so the completed frame
    // owns no control — anything offered here would race the flow.
    if (activation.kind === 'completed') return null;
    if (activation.kind === 'unavailable') {
      return (
        <>
          <button
            class="seams-link-device-btn"
            type="button"
            data-link-device-error-dismiss
            onClick={this.deps.onBack}
          >
            <WalletText copy={this.deps.endLabel ?? 'Return to unlock wallet'} />
          </button>
        </>
      );
    }
    if (activation.kind === 'expired') {
      return (
        <>
          <button
            class="seams-link-device-btn seams-link-device-btn-primary"
            type="button"
            onClick={this.onEmailOtpResend}
          >
            <WalletText message="Send a new code" />
          </button>
        </>
      );
    }
    return (
      <>
        <button
          class="seams-link-device-btn seams-link-device-btn-primary"
          type="button"
          disabled={!input.canSubmit}
          onClick={this.onEmailOtpSubmit}
        >
          {activation.kind === 'submitting' ? (
            <WalletText message="Verifying" />
          ) : (
            <WalletText message="Verify code" />
          )}
        </button>
        <button
          class="seams-otp-resend"
          type="button"
          disabled={input.busy}
          onClick={this.onEmailOtpResend}
        >
          <WalletText message="Send another code" />
        </button>
      </>
    );
  }

  private renderFailure(
    linkDevice: Extract<LinkDeviceState, { kind: 'error' | 'activation_error' }>,
  ): ComponentChildren {
    const activationFailed = linkDevice.kind === 'activation_error';
    return this.renderFailurePanel({
      dismiss: 'error',
      title: activationFailed ? 'Device linked' : "Couldn't link device",
      detail: activationFailed ? (
        <>
          <WalletText message="Unable to open the wallet. Go back and try again." />{' '}
          <WalletText copy={linkDevice.message} />
        </>
      ) : (
        linkDevice.message
      ),
      action: 'Return to unlock wallet',
    });
  }

  // `dismiss` names the button's data-link-device-*-dismiss attribute.
  private renderFailurePanel(panel: {
    dismiss: 'error' | 'expired' | 'cancelled';
    title: string;
    detail: ComponentChildren;
    action: string;
  }): ComponentChildren {
    return (
      <>
        <div class="seams-link-device-confirmation seams-link-device-failure">
          <div class="seams-link-device-failure-icon">{linkFailedIcon()}</div>
          <h2 class="qr-title" id={CARD_TITLE_ID}>
            <WalletText copy={panel.title} />
          </h2>
          <p class="seams-link-device-failure-detail" role="alert">
            {typeof panel.detail === 'string' ? <WalletText copy={panel.detail} /> : panel.detail}
          </p>
          <button
            class="seams-link-device-btn"
            type="button"
            data-auth-menu-primary
            {...{ [`data-link-device-${panel.dismiss}-dismiss`]: true }}
            onClick={this.deps.onBack}
          >
            <WalletText copy={this.deps.endLabel ?? panel.action} />
          </button>
        </div>
      </>
    );
  }

  private renderActivation(
    linkDevice: Extract<LinkDeviceState, { kind: 'activating' }>,
  ): ComponentChildren {
    return (
      <>
        <div class="seams-link-device-confirmation">
          <span class="seams-spinner" aria-hidden="true"></span>
          <h2 class="qr-title" id={CARD_TITLE_ID}>
            <WalletText message="Opening linked wallet" />
          </h2>
          <p class="seams-link-device-confirmation-copy" role="status" aria-live="polite">
            <WalletText copy={linkDevice.message} />
          </p>
        </div>
      </>
    );
  }

  private renderPasskey(
    linkDevice: Extract<LinkDeviceState, { kind: 'passkey_required' | 'creating_passkey' }>,
  ): ComponentChildren {
    const creating = linkDevice.kind === 'creating_passkey';
    return (
      <>
        <div class="seams-link-device-confirmation">
          {linkDeviceDotRing(creating ? 'waiting' : 'approved')}
          <h2 class="qr-title" id={CARD_TITLE_ID} aria-live="polite">
            <WalletText copy={linkDevice.message} />
          </h2>
          <button
            class="seams-link-device-btn seams-link-device-btn-primary"
            type="button"
            data-auth-menu-primary
            data-link-device-passkey-action
            disabled={creating}
            onClick={this.onCreatePasskey}
          >
            {creating ? (
              <WalletText message="Waiting for passkey" />
            ) : (
              <WalletText message="Create passkey" />
            )}
          </button>
        </div>
      </>
    );
  }

  private onCreatePasskey = (): void => {
    this.deps.onIntent({ kind: 'link_device_create_passkey' });
  };

  private onFactorChange = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    const targetFactor =
      event.currentTarget.value === WALLET_AUTH_METHODS.emailOtp
        ? ({ kind: WALLET_AUTH_METHODS.emailOtp } as const)
        : ({ kind: 'passkey_prf' } as const);
    this.deps.onIntent({ kind: 'link_device_factor_selected', targetFactor });
  };

  private onTargetEmailInput = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    this.deps.onIntent({
      kind: 'link_device_target_email_changed',
      emailAddress: event.currentTarget.value,
    });
  };

  private onStart = (): void => {
    this.deps.onIntent({ kind: 'link_device_start' });
  };

  private onEmailOtpCodeInput = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    this.deps.onIntent({
      kind: 'link_device_email_otp_code_changed',
      code: event.currentTarget.value,
    });
  };

  private onEmailOtpKeydown = (event: KeyboardEvent): void => {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    this.deps.onIntent({ kind: 'link_device_email_otp_submit' });
  };

  private onEmailOtpResend = (): void => {
    this.deps.onIntent({ kind: 'link_device_email_otp_resend' });
  };

  private onEmailOtpSubmit = (): void => {
    this.deps.onIntent({ kind: 'link_device_email_otp_submit' });
  };
}
