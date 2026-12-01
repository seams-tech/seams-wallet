/** @jsxImportSource preact */
import type { ComponentChildren } from 'preact';
import { WalletText } from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import { WALLET_RECOVERY_CODE_CHAR_LENGTH } from '@protocol/wallet-recovery/recoveryCodes';
import type { RecoveryIntent, RecoveryStage, RecoveryViewModel } from '../../restore/domain';
import { fingerprintIcon, googleIcon } from './icons';
import {
  otpCodeDigits,
  recoveryCaretAtPoint,
  renderCardHeader,
  renderDemoEmailCode,
  renderOtpCodeDigit,
} from './presentation';
import {
  recoveryInputCharacters,
  rejectedRecoveryCharacters,
  renderRecoveryCodeGroups,
  type RecoveryCodeArrival,
  type RecoveryCodeSelection,
} from './recovery-code-input';

type RecoveryScreenDependencies = {
  readonly element: HTMLElement;
  readonly onIntent: (intent: RecoveryIntent) => void;
  /** The button that asks for the app's Google sign-in. Only the auth menu has it. */
  readonly onGoogle?: () => void;
  /** Draws the card again after a change of this screen's own state. */
  readonly redraw: () => void;
};

/**
 * Recovery with a recovery code. It lives as long as its card, so that a view that the card draws
 * afresh keeps the caret and the characters that it already drew.
 */
export class RecoveryScreen {
  // The code input's caret or selection, while the input has focus.
  private selection: RecoveryCodeSelection | null = null;
  // Characters the last keystroke or paste dropped; parity restarts the shake.
  private rejection: { readonly characters: readonly string[]; readonly parity: 0 | 1 } | null =
    null;
  // The code the slots last drew, so an edit knows which characters are new.
  private drawnCode = '';
  private arrival: RecoveryCodeArrival | null = null;
  private arrivalTimer: ReturnType<typeof setTimeout> | null = null;
  private rejectionTimer: ReturnType<typeof setTimeout> | null = null;
  private previousStage: RecoveryStage | null = null;

  constructor(private readonly deps: RecoveryScreenDependencies) {}

  dispose(): void {
    if (this.arrivalTimer !== null) clearTimeout(this.arrivalTimer);
    if (this.rejectionTimer !== null) clearTimeout(this.rejectionTimer);
  }

  /** The card shows another view. */
  leave(): void {
    this.previousStage = null;
  }

  /** `previous` is the recovery view that the card drew before, if it drew one. */
  focus(current: RecoveryViewModel, previous: RecoveryViewModel | undefined): void {
    const stageChanged = this.previousStage !== current.stage;
    this.previousStage = current.stage;
    if (current.stage === 'enter_code') {
      const invalid = this.deps.element.querySelector<HTMLElement>('[aria-invalid="true"]');
      if (invalid) {
        invalid.focus();
        return;
      }
      if (previous?.stage !== 'enter_code') {
        this.deps.element.querySelector<HTMLElement>('[data-recovery-code]')?.focus();
      }
      return;
    }
    if (current.stage === 'choose_method') {
      if (stageChanged) {
        this.deps.element.querySelector<HTMLElement>('[data-recovery-target]')?.focus();
      }
      return;
    }
    const becameRecoverable =
      current.status.kind === 'recoverable' &&
      previous !== undefined &&
      previous.status.kind !== 'recoverable';
    if (
      (stageChanged || becameRecoverable) &&
      (current.stage === 'passkey_ready' ||
        current.stage === 'finalizing' ||
        current.stage === 'sign_in_ready')
    ) {
      this.deps.element.querySelector<HTMLElement>('[data-auth-menu-primary]')?.focus();
    }
  }

  render(viewModel: RecoveryViewModel): ComponentChildren {
    if (viewModel.stage === 'enter_code') {
      const code = recoveryInputCharacters(viewModel.recoveryCode).slice(
        0,
        WALLET_RECOVERY_CODE_CHAR_LENGTH,
      );
      const arrival = this.codeArrival(code);
      const rejection = this.rejection;
      const statusMessage = viewModel.status.kind === 'recoverable' ? viewModel.status.message : '';
      const feedbackMessage = viewModel.recoveryCodeError ?? statusMessage;
      const feedbackIsError = feedbackMessage.length > 0;
      return (
        <>
          {renderCardHeader(viewModel)}
          <p
            id="seams-recovery-code-feedback"
            class={`seams-recovery-status ${feedbackIsError ? 'seams-recovery-error' : ''}`}
            aria-hidden={feedbackIsError ? 'false' : 'true'}
            role={feedbackIsError ? 'alert' : 'status'}
          >
            <WalletText copy={feedbackMessage} />
          </p>
          <form class="seams-recovery-form" novalidate onSubmit={this.onSubmit}>
            <div class="seams-recovery-field">
              <div class="seams-recovery-field-header">
                <label class="seams-field-label" for="seams-recovery-code">
                  <WalletText message="Recovery code" />
                </label>
                <span id="seams-recovery-code-count" class="seams-recovery-code-count">
                  {code.length}/{WALLET_RECOVERY_CODE_CHAR_LENGTH}
                </span>
              </div>
              <div
                class={`seams-otp-code-field seams-recovery-code-field ${
                  rejection ? `is-rejecting-${rejection.parity}` : ''
                }`}
              >
                <input
                  id="seams-recovery-code"
                  class="seams-otp-input"
                  data-recovery-code
                  name="recoveryCode"
                  type="text"
                  inputmode="text"
                  autocomplete="off"
                  autocapitalize="characters"
                  autocorrect="off"
                  spellcheck={false}
                  aria-invalid={viewModel.recoveryCodeError ? 'true' : 'false'}
                  aria-describedby={
                    viewModel.recoveryCodeError
                      ? 'seams-recovery-code-feedback seams-recovery-code-count seams-recovery-code-hint'
                      : 'seams-recovery-code-count seams-recovery-code-hint'
                  }
                  value={code}
                  onInput={this.onCodeInput}
                  onFocus={this.onSelectionMove}
                  onKeyUp={this.onSelectionMove}
                  onSelect={this.onSelectionMove}
                  onClick={this.onCodeClick}
                  onBlur={this.onCodeBlur}
                />
                <div
                  class={`seams-otp-slots seams-recovery-code-slots ${
                    arrival && arrival.end - arrival.start > 1 ? 'is-sweeping' : ''
                  }`}
                  aria-hidden="true"
                >
                  {renderRecoveryCodeGroups(code, this.selection, arrival)}
                </div>
              </div>
              <p
                id="seams-recovery-code-hint"
                class={`seams-recovery-code-hint ${rejection ? 'is-error' : ''}`}
                aria-live="polite"
              >
                {rejection ? (
                  `Recovery codes don’t use ${rejection.characters.join(', ')}.`
                ) : (
                  <WalletText message="You can paste the whole code." />
                )}
              </p>
            </div>
            {/* Continue stays enabled: the session names what a short code lacks. */}
            <button
              class="seams-auth-method-btn seams-auth-method-btn-primary"
              type="submit"
              data-auth-menu-primary
              data-recovery-continue
            >
              <WalletText message="Continue" />
            </button>
          </form>
        </>
      );
    }
    if (viewModel.stage === 'choose_method' || viewModel.stage === 'preparing') {
      const busyTarget = viewModel.stage === 'preparing' ? viewModel.target.kind : null;
      const statusMessage =
        viewModel.status.kind === 'recoverable'
          ? viewModel.status.message
          : viewModel.status.kind === 'busy'
            ? viewModel.status.headline
            : '';
      const googleEnabled = viewModel.enabledExternalProviders?.includes('google') ?? false;
      return (
        <>
          {renderCardHeader(viewModel)}
          {/* The menu's live region announces this status; the copy here is visual. */}
          <p
            class={`seams-recovery-status ${
              viewModel.status.kind === 'recoverable' ? 'seams-recovery-error' : ''
            }`}
            aria-hidden="true"
          >
            <WalletText copy={statusMessage} />
          </p>
          <div class="seams-auth-methods seams-recovery-methods">
            <button
              class="seams-auth-method-btn seams-auth-method-btn-primary"
              type="button"
              data-auth-menu-primary
              data-recovery-target={WALLET_AUTH_METHODS.passkey}
              disabled={busyTarget !== null}
              onClick={this.onPasskeySelected}
            >
              {busyTarget === WALLET_AUTH_METHODS.passkey ? (
                <span class="seams-spinner" aria-hidden="true"></span>
              ) : (
                fingerprintIcon()
              )}
              <span>
                <WalletText message="Create a passkey" />
              </span>
            </button>
            {googleEnabled ? (
              <button
                class="seams-auth-method-btn"
                type="button"
                data-recovery-target="google_email_otp"
                disabled={busyTarget !== null}
                onClick={this.onGoogleSelected}
              >
                {busyTarget === 'google_email_otp' ? (
                  <span class="seams-spinner" aria-hidden="true"></span>
                ) : (
                  googleIcon()
                )}
                <span>
                  <WalletText message="Continue with Google" />
                </span>
              </button>
            ) : null}
          </div>
          <p class="seams-recovery-method-note">
            <WalletText message="This adds a new sign-in method to your wallet." />
          </p>
        </>
      );
    }
    if (viewModel.stage === 'email_code_required') {
      const digits = otpCodeDigits(viewModel.otpCode);
      const canSubmit = /^\d{6}$/.test(viewModel.otpCode) && viewModel.status.kind !== 'busy';
      const deliveryMessage =
        viewModel.delivery.status === 'reused'
          ? `Use the code already sent to ${viewModel.emailHint}.`
          : `A 6-digit code was sent to ${viewModel.emailHint}.`;
      return (
        <>
          {renderCardHeader(viewModel)}
          <div class="seams-otp-prompt" aria-live="polite">
            <p class="seams-otp-description">
              <WalletText copy={deliveryMessage} />
            </p>
            {renderDemoEmailCode(viewModel.delivery)}
            <label class="seams-field-label" for="seams-recovery-google-otp">
              <WalletText message="Email code" />
            </label>
            <div
              class="seams-otp-code-field"
              data-disabled={viewModel.status.kind === 'busy' ? 'true' : 'false'}
            >
              <input
                class="seams-otp-input"
                id="seams-recovery-google-otp"
                data-auth-menu-input
                data-email-otp-challenge-id={viewModel.challengeId}
                data-email-otp-wallet-id={viewModel.walletId}
                name="recoveryEmailOtpCode"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                spellcheck={false}
                pattern="[0-9]*"
                maxLength={6}
                aria-invalid={viewModel.status.kind === 'recoverable' ? 'true' : 'false'}
                aria-describedby={
                  viewModel.status.kind === 'recoverable' ? 'seams-recovery-google-otp-error' : ''
                }
                value={viewModel.otpCode}
                disabled={viewModel.status.kind === 'busy'}
                onInput={this.onGoogleOtpCodeInput}
                onKeyDown={this.onGoogleOtpKeydown}
              />
              <div class="seams-otp-slots" aria-hidden="true">
                {digits.map(renderOtpCodeDigit)}
              </div>
            </div>
            {viewModel.status.kind === 'recoverable' ? (
              <>
                <p
                  id="seams-recovery-google-otp-error"
                  class="seams-recovery-status seams-recovery-error"
                  role="alert"
                >
                  <WalletText copy={viewModel.status.message} />
                </p>
              </>
            ) : null}
            <button
              class="seams-link-device-btn seams-link-device-btn-primary"
              type="button"
              data-auth-menu-primary
              disabled={!canSubmit}
              onClick={this.onGoogleOtpSubmit}
            >
              <WalletText message="Verify email code" />
            </button>
          </div>
        </>
      );
    }
    const finalizationRetry =
      viewModel.stage === 'finalizing' && viewModel.status.kind === 'recoverable';
    const signIn = viewModel.stage === 'sign_in_ready';
    const googleTarget = viewModel.target.kind === 'google_email_otp';
    const message =
      viewModel.status.kind === 'recoverable'
        ? viewModel.status.message
        : signIn
          ? null
          : viewModel.stage === 'google_ready'
            ? 'Continue with Google, then verify the code sent to your email.'
            : googleTarget
              ? 'Finishing recovery with Google…'
              : 'Create a new passkey to finish recovering this wallet.';
    const action = signIn
      ? this.onSignIn
      : googleTarget
        ? finalizationRetry
          ? this.onGoogleOtpSubmit
          : this.deps.onGoogle
        : this.onCreatePasskey;
    return (
      <>
        {renderCardHeader(viewModel)}
        <div class="seams-recovery-confirmation">
          {message === null ? null : (
            <>
              <p class="seams-recovery-status">
                <WalletText copy={message} />
              </p>
            </>
          )}
          <button
            class="seams-link-device-btn seams-link-device-btn-primary"
            type="button"
            data-auth-menu-primary
            onClick={action}
          >
            {googleTarget && !finalizationRetry ? googleIcon() : null}
            {signIn ? (
              googleTarget ? (
                <WalletText message="Unlock with Google" />
              ) : (
                <WalletText message="Unlock with new passkey" />
              )
            ) : finalizationRetry ? (
              <WalletText message="Retry finalization" />
            ) : googleTarget ? (
              <WalletText message="Continue with Google" />
            ) : (
              <WalletText message="Create new passkey" />
            )}
          </button>
        </div>
      </>
    );
  }

  private onCodeInput = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    const input = event.currentTarget;
    const raw = input.value;
    const rejected = rejectedRecoveryCharacters(raw);
    if (rejected.length > 0) this.showRejection(rejected);
    const caret = recoveryInputCharacters(raw.slice(0, input.selectionStart ?? raw.length)).length;
    const code = recoveryInputCharacters(raw).slice(0, WALLET_RECOVERY_CODE_CHAR_LENGTH);
    if (input.value !== code) {
      input.value = code;
      input.setSelectionRange(Math.min(caret, code.length), Math.min(caret, code.length));
    }
    this.syncSelection(input);
    this.deps.onIntent({ kind: 'recovery_code_changed', recoveryCode: code });
  };

  private onSelectionMove = (event: Event): void => {
    if (event.currentTarget instanceof HTMLInputElement) {
      this.syncSelection(event.currentTarget);
    }
  };

  private onCodeClick = (event: MouseEvent): void => {
    const input = event.currentTarget;
    if (!(input instanceof HTMLInputElement)) return;
    // A drag or double click made a selection; keep it.
    if (input.selectionStart === input.selectionEnd) {
      const caret = recoveryCaretAtPoint(
        this.deps.element,
        event.clientX,
        event.clientY,
        input.value.length,
      );
      if (caret !== null) input.setSelectionRange(caret, caret);
    }
    this.syncSelection(input);
  };

  private showRejection(characters: readonly string[]): void {
    const parity = this.rejection?.parity === 0 ? 1 : 0;
    this.rejection = { characters, parity };
    this.deps.redraw();
    if (this.rejectionTimer !== null) clearTimeout(this.rejectionTimer);
    this.rejectionTimer = setTimeout(this.clearRejection, 2000);
  }

  private clearRejection = (): void => {
    this.rejectionTimer = null;
    this.rejection = null;
    this.deps.redraw();
  };

  /* Marks the characters an edit added, so they settle in. The mark outlives
     the re-renders that follow one keystroke, and lapses after the motion. */
  private codeArrival(code: string): RecoveryCodeArrival | null {
    const drawn = this.drawnCode;
    if (code === drawn) return this.arrival;
    this.drawnCode = code;
    let start = 0;
    while (start < drawn.length && drawn[start] === code[start]) start += 1;
    const end = start + code.length - drawn.length;
    this.arrival = code.length > drawn.length ? { start, end } : null;
    if (this.arrivalTimer !== null) clearTimeout(this.arrivalTimer);
    this.arrivalTimer = setTimeout(this.endArrival, 600);
    return this.arrival;
  }

  private endArrival = (): void => {
    this.arrivalTimer = null;
    this.arrival = null;
  };

  private onCodeBlur = (): void => {
    this.selection = null;
    this.deps.redraw();
  };

  private syncSelection(input: HTMLInputElement): void {
    const length = input.value.length;
    const start = Math.min(input.selectionStart ?? length, length);
    const end = Math.min(Math.max(input.selectionEnd ?? start, start), length);
    const current = this.selection;
    if (current?.start === start && current.end === end) return;
    this.selection = { start, end };
    this.deps.redraw();
  }

  private onSubmit = (event: SubmitEvent): void => {
    event.preventDefault();
    this.deps.onIntent({ kind: 'recovery_code_submit' });
  };

  private onPasskeySelected = (): void => {
    this.deps.onIntent({ kind: 'recovery_passkey_selected' });
  };

  private onGoogleSelected = (): void => {
    this.deps.onIntent({ kind: 'recovery_google_selected' });
  };

  private onGoogleOtpCodeInput = (event: Event): void => {
    if (!(event.currentTarget instanceof HTMLInputElement)) return;
    this.deps.onIntent({
      kind: 'recovery_google_otp_code_changed',
      code: event.currentTarget.value,
    });
  };

  private onGoogleOtpKeydown = (event: KeyboardEvent): void => {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    this.deps.onIntent({ kind: 'recovery_google_otp_submit' });
  };

  private onGoogleOtpSubmit = (): void => {
    this.deps.onIntent({ kind: 'recovery_google_otp_submit' });
  };

  private onCreatePasskey = (): void => {
    this.deps.onIntent({ kind: 'recovery_create_passkey' });
  };

  private onSignIn = (): void => {
    this.deps.onIntent({ kind: 'recovery_sign_in' });
  };
}
