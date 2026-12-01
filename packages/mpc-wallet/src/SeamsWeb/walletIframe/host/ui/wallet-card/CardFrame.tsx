/** @jsxImportSource preact */
import type { ComponentChildren } from 'preact';
import { useWalletLocale, WalletText } from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import { walletDisplayText } from '@/core/ui/messages';
import type { DrawnWalletStepChrome } from '../../../shared/walletStep';
import type { RecoveryViewModel, WalletCardCommon } from '../../restore/domain';
import { CardOrigin } from './CardOrigin';
import { backIcon } from './icons';
import {
  CARD_TITLE_ID,
  recoveryAnnouncement,
  recoveryBackLabel,
  recoveryNavigationLocked,
} from './presentation';

type CardFrameProps = {
  readonly view: WalletCardCommon & { readonly mode: 'login' | 'register' };
  /** The view, when it is a recovery view. */
  readonly recovery: RecoveryViewModel | null;
  readonly linkDevice: boolean;
  readonly otpPrompt?: boolean;
  readonly registrationPrompt?: boolean;
  /** Back, Close or both in the row that names the site. */
  readonly chrome: DrawnWalletStepChrome | undefined;
  readonly onChrome: () => void;
  readonly onBack: () => void;
  readonly onKeyDown: (event: KeyboardEvent) => void;
  readonly footer: ComponentChildren;
  readonly children: ComponentChildren;
};

/** The frame of a wallet card: the site, the back button, the view and the footer. */
export function CardFrame(props: CardFrameProps): ComponentChildren {
  const locale = useWalletLocale();
  const { view, recovery, linkDevice, otpPrompt = false, registrationPrompt = false } = props;
  const loading = view.status.kind === 'busy';
  // The success view keeps the waiting view's layout, so the ring holds still.
  const success = view.status.kind === 'succeeded' ? view.status.phase : null;
  const backVisible =
    !success && (loading || linkDevice || otpPrompt || registrationPrompt || recovery !== null);
  return (
    <div
      class="seams-signup-menu-root auth-menu-root"
      data-mode={view.mode}
      data-waiting={loading || success ? 'true' : 'false'}
      data-success={success ?? undefined}
      data-scan-device={linkDevice ? 'true' : 'false'}
      data-otp-prompt={otpPrompt ? 'true' : 'false'}
      data-registration-prompt={registrationPrompt ? 'true' : 'false'}
      data-recovery={recovery ? 'true' : 'false'}
      aria-labelledby={CARD_TITLE_ID}
      aria-busy={loading ? 'true' : 'false'}
      tabIndex={-1}
      onKeyDown={props.onKeyDown}
    >
      <CardOrigin
        hostname={view.hostname}
        chrome={props.chrome}
        closeLabel={view.closeLabel}
        backHidden={backVisible}
        disabled={success !== null}
        onChrome={props.onChrome}
      />
      <div class="seams-content-switcher">
        <button
          class={`seams-back-button ${backVisible ? 'is-visible' : ''}`}
          type="button"
          aria-label={walletDisplayText(locale, recovery ? recoveryBackLabel(recovery) : 'Back')}
          data-auth-menu-close
          disabled={success !== null || (recovery !== null && recoveryNavigationLocked(recovery))}
          onClick={props.onBack}
        >
          {backIcon()}
        </button>
        {recovery ? (
          <div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
            <WalletText copy={recoveryAnnouncement(recovery)} />
          </div>
        ) : null}
        <div class="seams-content-area">
          <div class="seams-content-sizer">{props.children}</div>
        </div>
      </div>
      {props.footer}
    </div>
  );
}
