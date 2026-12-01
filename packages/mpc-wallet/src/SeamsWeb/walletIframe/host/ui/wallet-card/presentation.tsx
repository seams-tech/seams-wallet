/** @jsxImportSource preact */
import type { ComponentChildren } from 'preact';
import { WalletText } from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import { demoEmailOtpCodeFromDelivery } from '@/core/signingEngine/session/emailOtp/challengeDelivery';
import type { EmailOtpChallengeDelivery } from '@/core/signingEngine/session/emailOtp/publicTypes';
import { walletDisplayText, walletText } from '@/core/ui/messages';
import type { WalletLocale } from '@/core/ui/locale';
import {
  WAITING_PROMPTS,
  type RecoveryViewModel,
  type WalletCardCommon,
  type WalletCardSucceededStatus,
} from '../../restore/domain';
import { passkeyRingIcon, passkeySuccessIcon } from './icons';

export const CARD_TITLE_ID = 'seams-auth-menu-title';

export function renderDemoEmailCode(delivery: EmailOtpChallengeDelivery): ComponentChildren {
  const code = demoEmailOtpCodeFromDelivery(delivery);
  if (code === null) return null;
  return (
    <p class="seams-otp-description">
      <WalletText message="Demo email code:" /> <code>{code}</code>
    </p>
  );
}

export function otpCodeDigits(code: string, length = 6): readonly string[] {
  return code.padEnd(length, ' ').slice(0, length).split('');
}

/* The input lies over the slots and is transparent, so a click lands on its
   hidden text, not on the slot under the pointer. Map the pointer to the slot:
   its left half puts the caret before that character, its right half after. */
export function recoveryCaretAtPoint(
  root: HTMLElement,
  clientX: number,
  clientY: number,
  codeLength: number,
): number | null {
  let nearest: {
    readonly index: number;
    readonly distance: number;
    readonly after: boolean;
  } | null = null;
  for (const slot of root.querySelectorAll<HTMLElement>('[data-recovery-slot]')) {
    const index = Number(slot.dataset.recoverySlot);
    const box = slot.getBoundingClientRect();
    const dx = clientX < box.left ? box.left - clientX : Math.max(0, clientX - box.right);
    const dy = clientY < box.top ? box.top - clientY : Math.max(0, clientY - box.bottom);
    const distance = dx * dx + dy * dy;
    if (nearest === null || distance < nearest.distance) {
      nearest = { index, distance, after: clientX > box.left + box.width / 2 };
    }
  }
  if (nearest === null) return null;
  return Math.min(nearest.after ? nearest.index + 1 : nearest.index, codeLength);
}

export function renderOtpCodeDigit(digit: string): ComponentChildren {
  return (
    <>
      <span class={`seams-otp-slot ${digit.trim() ? 'is-filled' : ''}`}>{digit}</span>
    </>
  );
}

export function recoveryAnnouncement(viewModel: RecoveryViewModel): string {
  // The success view announces itself.
  if (viewModel.status.kind === 'succeeded') return '';
  if (viewModel.status.kind === 'busy') return viewModel.status.headline;
  if (viewModel.status.kind === 'recoverable') return viewModel.status.message;
  if (viewModel.stage === 'passkey_ready') return 'Recovery code accepted.';
  if (viewModel.stage === 'sign_in_ready') return 'Wallet recovered. Unlock it to continue.';
  return '';
}

export function recoveryBackLabel(viewModel: RecoveryViewModel): string {
  const choosing = viewModel.stage === 'choose_method';
  return choosing ? 'Back to recovery code' : 'Back';
}

export function recoveryNavigationLocked(viewModel: RecoveryViewModel): boolean {
  return viewModel.stage === 'finalizing';
}

export function renderCardHeader(
  viewModel: Pick<WalletCardCommon, 'heading' | 'subtitle'>,
): ComponentChildren {
  return (
    <>
      <div class="seams-header">
        <div>
          <div class="seams-title" id={CARD_TITLE_ID}>
            <WalletText copy={viewModel.heading} />
          </div>
          <div class="seams-subhead">
            <WalletText copy={viewModel.subtitle} />
          </div>
        </div>
      </div>
    </>
  );
}

export function renderWaiting(
  locale: WalletLocale,
  viewModel: Pick<WalletCardCommon, 'status' | 'showProgress'>,
): ComponentChildren {
  const status = viewModel.status;
  if (status.kind === 'succeeded') return renderSuccess(status);
  if (status.kind !== 'busy') return <></>;
  // `headline` is required on the busy status, so there is no fallback to
  // inherit here — every wait names itself.
  const waitingText = status.headline;
  const prompt = status.illustration ? WAITING_PROMPTS[status.illustration] : null;
  return (
    <>
      <div class="seams-waiting" role="status" aria-live="polite">
        {prompt ? (
          <span
            class="seams-passkey-prompt"
            role="img"
            aria-label={walletDisplayText(locale, prompt.label)}
          >
            {passkeyRingIcon()}
          </span>
        ) : null}
        <div class="seams-waiting-message">
          <span class="seams-waiting-text">
            <WalletText copy={waitingText} />
          </span>
          {prompt ? (
            <span class="seams-passkey-instruction">
              <WalletText copy={prompt.instruction} />
            </span>
          ) : null}
          {viewModel.showProgress && status.detail && status.detail !== waitingText ? (
            <>
              <span class="seams-waiting-sdk-events">
                <WalletText copy={status.detail} />
              </span>
            </>
          ) : null}
        </div>
        {prompt ? null : (
          <div aria-label={walletText(locale, 'Loading')} class="seams-spinner"></div>
        )}
      </div>
    </>
  );
}

// The ring of the wait closes into a check in the same place; new keys start
// its CSS timeline afresh when the view arrives.
function renderSuccess(status: WalletCardSucceededStatus): ComponentChildren {
  return (
    <div class="seams-waiting seams-success" role="status" aria-live="polite">
      <span key="success-prompt" class="seams-passkey-prompt seams-success-prompt">
        {passkeySuccessIcon()}
      </span>
      <div key="success-message" class="seams-waiting-message seams-success-message">
        <span class="seams-waiting-text">
          <WalletText copy={status.headline} />
        </span>
        <span class="seams-passkey-instruction">
          <WalletText copy={status.message} />
        </span>
      </div>
    </div>
  );
}
