import type { AppearanceConfig } from '@/core/types/seams';
import type { LinkedDeviceEmailOtpActivationStateV1 } from '@/core/types/linkDevice';
import type { EmailOtpChallengeDelivery } from '@/core/signingEngine/session/emailOtp/publicTypes';
import type { LinkedDeviceTargetFactorV1 } from '@protocol/device-linking';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import type { Variant } from '@shared/utils/variant';
import type { WalletRecoveryTargetV1 } from '@protocol/wallet-recovery/walletRecoveryTarget';
import {
  getUserFriendlyErrorMessage,
  isPasskeyUserVerificationRequiredError,
  isWebAuthnBrowserSecurityError,
} from '@shared/utils/errors';
import type { HostedAuthMenuExternalProvider } from '../../shared/messages';

// The views that open a wallet on this browser with a recovery code or with another device, and
// what they share with the other views of a wallet card. The restore card and the auth menu
// show them.

/**
 * Discriminated by PRESENTATION, not by which internal phase produced it.
 *
 * The surface can show the form, the waiting view, the form with a message,
 * or the success view that ends a session, so those are the kinds. An earlier
 * shape split the busy case in two ('preparing' vs 'performing'), a provenance
 * distinction the surface could not act on: it rendered the waiting view for
 * one and the form for the other, so every author who reached for the wrong
 * one silently got a form where they meant a spinner. That exact mistake
 * shipped four times. Here "busy but rendering the form" cannot be expressed.
 *
 * `headline` is required on `busy` so entering a wait forces naming what is
 * being waited on, rather than inheriting whatever copy the previous view had.
 */
type WalletCardStatus =
  | {
      /** Renders the form. */
      readonly kind: 'idle';
      /**
       * - `actionable`: primary control is live.
       * - `awaiting_input`: live once the required input is filled in.
       * - `arming`: background preparation in flight; control not yet usable.
       */
      readonly interaction: 'actionable' | 'awaiting_input' | 'arming';
    }
  | {
      /** Renders the waiting view. The only busy state there is. */
      readonly kind: 'busy';
      /** Names the wait, e.g. "Verifying your email code". */
      readonly headline: string;
      /** Optional prompt outside the menu: the device's passkey prompt or
       *  Google's account chooser. The waiting view shows its ring and copy. */
      readonly illustration?: keyof typeof WAITING_PROMPTS;
      /** Optional secondary line, shown only when the host opts into progress. */
      readonly detail?: string;
    }
  | {
      /** Renders the form plus a message; the primary control stays live. */
      readonly kind: 'recoverable';
      readonly reason: 'error' | 'expired';
      /** Written for the person signing in. */
      readonly message: string;
      /** The underlying error text. Reported to the host app, never rendered. */
      readonly detail?: string;
    }
  | {
      /** Renders the success view: the wait's ring closes into a check. The
       *  menu takes no input; the session reports its outcome when the view
       *  has faded out. */
      readonly kind: 'succeeded';
      readonly headline: string;
      readonly message: string;
      /** `leaving` fades the whole card out before the surface goes. */
      readonly phase: 'shown' | 'leaving';
    };

/** A wait on a prompt outside the menu shares one look: the ring, then the
 *  headline, then what to do in that prompt. */
export const WAITING_PROMPTS = {
  passkey: { label: 'Passkey authentication', instruction: 'Complete the prompt on your device.' },
  google: { label: 'Google sign-in', instruction: 'Choose your Google account.' },
} as const;

/* A successful card ends on the success view. The ring closes into a check on
   the CSS timeline, the view holds so the result can be read, and then the
   card fades out. Only then does the outcome reach the app, so the app's
   signed-in view arrives after the card has gone. The fade matches the
   card's opacity transition in auth-menu.css. */
export const WALLET_CARD_SUCCESS_HOLD_MS = 1300;
export const WALLET_CARD_SUCCESS_FADE_MS = 240;

/** The waiting headline for the passkey ceremony itself. */
export function passkeyCeremonyHeadline(mode: 'login' | 'register'): string {
  return mode === 'register' ? 'Creating passkey wallet…' : 'Unlocking wallet…';
}

/** What the success view says for each successful outcome. */
export function walletCardSuccessCopy(
  outcome: 'authenticated' | 'registered' | 'account_synced',
): Pick<WalletCardSucceededStatus, 'headline' | 'message'> {
  return outcome === 'registered'
    ? { headline: 'Wallet created', message: 'Your wallet is ready on this device.' }
    : { headline: 'You’re in', message: 'Your wallet is unlocked.' };
}

const RATE_LIMITED_FAILURE = /\bHTTP 429\b|too many requests|rate limit/i;
const UNREACHABLE_FAILURE =
  /\bHTTP 5\d\d\b|failed to fetch|load failed|networkerror|network request failed|connection ?closed/i;
const TIMED_OUT_FAILURE = /timed out|timeout/i;

function failureMessage(detail: string): string {
  if (isWebAuthnBrowserSecurityError(detail) || isPasskeyUserVerificationRequiredError(detail)) {
    return getUserFriendlyErrorMessage(detail);
  }
  if (RATE_LIMITED_FAILURE.test(detail)) return 'Too many attempts. Wait a moment.';
  if (UNREACHABLE_FAILURE.test(detail)) return 'Can’t reach Seams right now.';
  if (TIMED_OUT_FAILURE.test(detail)) return 'That took too long.';
  return 'Something went wrong.';
}

/**
 * The status for a failure the menu has no sentence of its own for. Thrown
 * text is written for developers, so the menu shows one of a few plain
 * sentences and keeps the original as `detail`.
 */
export function walletCardFailureStatus(detail: string): WalletCardRecoverableStatus {
  return { kind: 'recoverable', reason: 'error', message: failureMessage(detail), detail };
}

export function isWalletCardLoading(status: WalletCardStatus): boolean {
  return status.kind === 'busy';
}

/** What every view of a wallet card has. */
export interface WalletCardCommon {
  readonly appearance: AppearanceConfig;
  readonly hostname: string;
  readonly closeLabel: string;
  readonly heading: string;
  readonly subtitle: string;
  readonly ctaLabel: string;
  readonly showProgress: boolean;
  readonly enabledExternalProviders?: readonly HostedAuthMenuExternalProvider[];
  readonly status: WalletCardStatus;
}

/** What a restore view takes from the card that shows it. */
export type WalletCardBase = Pick<
  WalletCardCommon,
  'appearance' | 'hostname' | 'closeLabel' | 'showProgress' | 'enabledExternalProviders'
>;

export type LinkDeviceState =
  | {
      readonly kind: 'select_factor';
      readonly targetFactor: Extract<LinkedDeviceTargetFactorV1, { readonly kind: 'passkey_prf' }>;
      readonly targetEmail?: never;
      readonly error?: string;
    }
  | {
      readonly kind: 'select_factor';
      readonly targetFactor: Variant<
        LinkedDeviceTargetFactorV1,
        'kind',
        typeof WALLET_AUTH_METHODS.emailOtp
      >;
      readonly targetEmail: string;
      readonly error?: string;
    }
  | { readonly kind: 'loading'; readonly message: string }
  | {
      readonly kind: 'ready';
      readonly qrCodeDataURL: string;
      readonly message: string;
    }
  | {
      readonly kind: 'passkey_required';
      readonly message: string;
    }
  | {
      readonly kind: 'creating_passkey';
      readonly message: string;
    }
  | {
      readonly kind: 'email_otp_required';
      readonly state: LinkedDeviceEmailOtpActivationStateV1;
      readonly otpCode: string;
    }
  | { readonly kind: 'activating'; readonly message: string }
  | { readonly kind: 'expired'; readonly message: string }
  | { readonly kind: 'cancelled'; readonly message: string }
  | { readonly kind: 'error'; readonly message: string }
  | { readonly kind: 'activation_error'; readonly message: string };

export type LinkDeviceViewModel = WalletCardCommon & {
  readonly kind: 'link_device';
  readonly mode: 'login' | 'register';
  readonly linkDevice: LinkDeviceState;
  readonly passkeyName?: never;
  readonly passkeyNameLabel?: never;
};

/** The recovery makes a passkey for this browser. */
export type PasskeyRecoveryTarget = Variant<
  WalletRecoveryTargetV1,
  'kind',
  typeof WALLET_AUTH_METHODS.passkey
>;

export type RecoveryStage =
  | 'enter_code'
  | 'choose_method'
  | 'preparing'
  | 'passkey_ready'
  | 'google_ready'
  | 'email_code_required'
  | 'finalizing'
  | 'sign_in_ready';

type WalletCardIdleStatus = Extract<WalletCardStatus, { readonly kind: 'idle' }>;
type WalletCardBusyStatus = Extract<WalletCardStatus, { readonly kind: 'busy' }>;
type WalletCardRecoverableStatus = Extract<WalletCardStatus, { readonly kind: 'recoverable' }>;
export type WalletCardSucceededStatus = Extract<WalletCardStatus, { readonly kind: 'succeeded' }>;

export type RecoveryViewModel = WalletCardCommon & {
  readonly kind: 'recovery';
  readonly mode: 'login';
  readonly recoveryCode: string;
  readonly recoveryCodeError: string | null;
  readonly passkeyName?: never;
  readonly passkeyNameLabel?: never;
} & (
    | {
        readonly stage: 'enter_code';
        readonly walletId?: never;
        readonly status: WalletCardIdleStatus | WalletCardRecoverableStatus;
      }
    | {
        /* The code is well formed; the server has not seen it yet. The owner
           picks the sign-in method recovery will install, and that click is
           what sends the code. */
        readonly stage: 'choose_method';
        readonly walletId?: never;
        readonly status: WalletCardIdleStatus | WalletCardRecoverableStatus;
      }
    | {
        readonly stage: 'preparing';
        readonly target: WalletRecoveryTargetV1;
        readonly walletId?: never;
        readonly status: WalletCardBusyStatus;
      }
    | {
        readonly stage: 'passkey_ready';
        readonly target: PasskeyRecoveryTarget;
        readonly walletId: string;
        readonly status: WalletCardIdleStatus | WalletCardRecoverableStatus;
      }
    | {
        readonly stage: 'google_ready';
        readonly target: Extract<WalletRecoveryTargetV1, { readonly kind: 'google_email_otp' }>;
        readonly walletId: string;
        readonly status: WalletCardIdleStatus | WalletCardRecoverableStatus;
      }
    | {
        readonly stage: 'email_code_required';
        readonly target: Extract<WalletRecoveryTargetV1, { readonly kind: 'google_email_otp' }>;
        readonly walletId: string;
        readonly challengeId: string;
        readonly emailHint: string;
        readonly delivery: EmailOtpChallengeDelivery;
        readonly otpCode: string;
        readonly status: WalletCardIdleStatus | WalletCardRecoverableStatus | WalletCardBusyStatus;
      }
    | {
        readonly stage: 'finalizing';
        readonly target: WalletRecoveryTargetV1;
        readonly walletId: string;
        readonly status: WalletCardBusyStatus | WalletCardRecoverableStatus;
      }
    | {
        readonly stage: 'sign_in_ready';
        readonly target: WalletRecoveryTargetV1;
        readonly walletId: string;
        readonly status:
          | WalletCardIdleStatus
          | WalletCardBusyStatus
          | WalletCardRecoverableStatus
          | WalletCardSucceededStatus;
      }
  );

export type RecoveryIntent =
  | {
      readonly kind: 'recovery_code_changed';
      readonly recoveryCode: string;
    }
  | {
      readonly kind: 'recovery_code_submit';
    }
  | {
      readonly kind: 'recovery_passkey_selected';
    }
  | {
      readonly kind: 'recovery_google_selected';
    }
  | {
      readonly kind: 'recovery_google_otp_code_changed';
      readonly code: string;
    }
  | {
      readonly kind: 'recovery_google_otp_submit';
    }
  | {
      readonly kind: 'recovery_create_passkey';
    }
  | {
      readonly kind: 'recovery_sign_in';
    };

export type LinkDeviceIntent =
  | {
      readonly kind: 'link_device_create_passkey';
    }
  | {
      readonly kind: 'link_device_factor_selected';
      readonly targetFactor: LinkedDeviceTargetFactorV1;
    }
  | {
      readonly kind: 'link_device_target_email_changed';
      readonly emailAddress: string;
    }
  | {
      readonly kind: 'link_device_start';
    }
  | {
      readonly kind: 'link_device_email_otp_code_changed';
      readonly code: string;
    }
  | {
      readonly kind: 'link_device_email_otp_resend';
    }
  | {
      readonly kind: 'link_device_email_otp_submit';
    };

/** Null: recovery succeeds only from its sign-in stage. */
export function recoverySuccessView(
  viewModel: RecoveryViewModel,
  status: WalletCardSucceededStatus,
): RecoveryViewModel | null {
  return viewModel.stage === 'sign_in_ready' ? { ...viewModel, status } : null;
}
