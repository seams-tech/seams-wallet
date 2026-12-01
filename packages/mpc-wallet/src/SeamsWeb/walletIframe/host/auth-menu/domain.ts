import type { HostedAuthMenuExternalProvider } from '../../shared/messages';
import type {
  GoogleEmailOtpWalletAuthDelivery,
  GoogleEmailOtpWalletAuthLoginTarget,
  GoogleEmailOtpWalletAuthPromptCopy,
} from '@/SeamsWeb/publicApi/types';
import type { WalletAuthMethod } from '@protocol/signerDomain';
import {
  recoverySuccessView,
  type LinkDeviceIntent,
  type LinkDeviceViewModel,
  type RecoveryIntent,
  type RecoveryViewModel,
  type WalletCardCommon,
  type WalletCardSucceededStatus,
} from '../restore/domain';

/**
 * The view model is normalized by the wallet-host controller before it reaches
 * the element. Keeping the model here makes the component usable by a future
 * host controller without coupling it to a renderer or the message router.
 */
export type AuthMenuLoginViewModel = WalletCardCommon & {
  readonly kind: 'passkey';
  readonly mode: 'login';
  readonly accountOptions: readonly AuthMenuAccountOption[];
  readonly selectedAccount: AuthMenuAccountOption | null;
  /** Set after a sign-in found a wallet whose Email OTP key this device does not hold. The menu
   *  sent no code and offers device linking or the recovery code instead. */
  readonly deviceFactorMissing?: { readonly walletId: string; readonly emailHint: string };
  readonly passkeyName?: never;
  readonly passkeyNameLabel?: never;
};

export type AuthMenuRegisterViewModel = WalletCardCommon & {
  readonly kind: 'passkey';
  readonly mode: 'register';
  readonly showRegistrationInput: boolean;
  readonly passkeyNameReadOnly: boolean;
  readonly passkeyName: string;
  readonly passkeyNameLabel: string;
};

export type AuthMenuAccountOption =
  | Readonly<{
      walletId: string;
      authMethod: 'voiceid';
      walletAuthMethodId: string;
      emailAddress?: never;
    }>
  | Readonly<{
      readonly walletId: string;
      readonly authMethod: Extract<WalletAuthMethod, 'passkey'>;
      readonly emailAddress?: never;
    }>
  | Readonly<{
      readonly walletId: string;
      readonly authMethod: Extract<WalletAuthMethod, 'email_otp'>;
      readonly emailAddress: string | null;
    }>;

type ResolvedAuthMenuLoginAccount = Readonly<{
  selectedAccount: AuthMenuAccountOption;
  walletId: string;
  loginTarget: Extract<GoogleEmailOtpWalletAuthLoginTarget, { kind: 'wallet' }>;
}>;

export type AuthMenuLoginAccountResolution =
  | {
      readonly kind: 'discoverable';
      readonly selectedAccount: null;
      readonly loginTarget: Extract<GoogleEmailOtpWalletAuthLoginTarget, { kind: 'discoverable' }>;
    }
  | (ResolvedAuthMenuLoginAccount & { readonly kind: 'voiceid' })
  | (ResolvedAuthMenuLoginAccount & { readonly kind: 'passkey' })
  | (ResolvedAuthMenuLoginAccount & { readonly kind: 'email_otp' })
  | (ResolvedAuthMenuLoginAccount & { readonly kind: 'passkey_and_email_otp' });

export function resolveAuthMenuLoginAccount(
  accountOptions: readonly AuthMenuAccountOption[],
  selectedAccount: AuthMenuAccountOption | null,
): AuthMenuLoginAccountResolution {
  const exactSelection = selectedAccount
    ? accountOptions.find(
        (account) =>
          account.walletId === selectedAccount.walletId &&
          account.authMethod === selectedAccount.authMethod,
      )
    : null;
  const sameWalletSelection = selectedAccount
    ? accountOptions.find((account) => account.walletId === selectedAccount.walletId)
    : null;
  const selected = exactSelection ?? sameWalletSelection ?? accountOptions[0];
  if (!selected) {
    return {
      kind: 'discoverable',
      selectedAccount: null,
      loginTarget: { kind: 'discoverable' },
    };
  }
  const walletMethods = accountOptions.filter((account) => account.walletId === selected.walletId);
  const hasPasskey = walletMethods.some((account) => account.authMethod === 'passkey');
  const hasEmailOtp = walletMethods.some((account) => account.authMethod === 'email_otp');
  const resolved = {
    selectedAccount: selected,
    walletId: selected.walletId,
    loginTarget: { kind: 'wallet' as const, walletId: selected.walletId },
  };
  if (hasPasskey && hasEmailOtp) return { kind: 'passkey_and_email_otp', ...resolved };
  if (hasPasskey) return { kind: 'passkey', ...resolved };
  if (hasEmailOtp) return { kind: 'email_otp', ...resolved };
  if (walletMethods.some(isVoiceIdAccount)) return { kind: 'voiceid', ...resolved };
  throw new Error('Selected auth-menu account has no supported authentication method');
}

export function authMenuLoginAllowsPasskey(resolution: AuthMenuLoginAccountResolution): boolean {
  switch (resolution.kind) {
    case 'discoverable':
    case 'passkey':
    case 'passkey_and_email_otp':
      return true;
    case 'email_otp':
    case 'voiceid':
      return false;
  }
}

export function authMenuLoginAllowsEmailOtp(resolution: AuthMenuLoginAccountResolution): boolean {
  switch (resolution.kind) {
    case 'discoverable':
    case 'email_otp':
    case 'passkey_and_email_otp':
      return true;
    case 'passkey':
    case 'voiceid':
      return false;
  }
}

export type AuthMenuGoogleLoginViewModel = WalletCardCommon & {
  readonly kind: 'google_otp_login';
  readonly mode: 'login';
  readonly emailHint: string;
  readonly walletId: string;
  readonly challengeId: string;
  readonly prompt: GoogleEmailOtpWalletAuthPromptCopy;
  readonly delivery: GoogleEmailOtpWalletAuthDelivery;
  readonly otpCode: string;
  readonly resendBusy: boolean;
  readonly submitBusy: boolean;
  readonly error?: string;
  readonly passkeyName?: never;
  readonly passkeyNameLabel?: never;
};

export type AuthMenuGoogleRegistrationViewModel = WalletCardCommon & {
  readonly kind: 'google_registration';
  readonly mode: 'register';
  readonly emailHint: string;
  readonly walletId: string;
  readonly prompt: GoogleEmailOtpWalletAuthPromptCopy;
  readonly rerollBusy: boolean;
  readonly submitBusy: boolean;
  readonly error?: string;
  readonly passkeyName?: never;
  readonly passkeyNameLabel?: never;
};

export type AuthMenuViewModel =
  | AuthMenuLoginViewModel
  | AuthMenuRegisterViewModel
  | AuthMenuGoogleLoginViewModel
  | AuthMenuGoogleRegistrationViewModel
  | LinkDeviceViewModel
  | RecoveryViewModel;

type AuthMenuCloseReason = 'close_button' | 'escape';

export type AuthMenuIntent =
  | { readonly kind: 'wallet_connection'; readonly alternativeId: string }
  | {
      readonly kind: 'close';
      readonly reason: AuthMenuCloseReason;
    }
  | {
      readonly kind: 'mode_selected';
      readonly mode: 'login' | 'register';
    }
  | {
      readonly kind: 'back';
    }
  | {
      readonly kind: 'link_device_open';
    }
  | {
      readonly kind: 'recovery_open';
    }
  | RecoveryIntent
  | LinkDeviceIntent
  | {
      readonly kind: 'registration_reroll';
    }
  | {
      readonly kind: 'submit';
      readonly mode: 'login';
    }
  | {
      readonly kind: 'submit';
      readonly mode: 'register';
      readonly passkeyName: string;
    }
  | {
      readonly kind: 'passkey_name_changed';
      readonly passkeyName: string;
    }
  | {
      readonly kind: 'voiceid_selected';
    }
  | {
      readonly kind: 'login_account_selected';
      readonly walletId: string;
      readonly authMethod: WalletAuthMethod;
    }
  | {
      readonly kind: 'external_auth';
      readonly provider: HostedAuthMenuExternalProvider;
    }
  | {
      readonly kind: 'google_otp_code_changed';
      readonly code: string;
    }
  | {
      readonly kind: 'google_otp_resend';
    }
  | {
      readonly kind: 'google_otp_submit';
    }
  | {
      readonly kind: 'google_registration_reroll';
    }
  | {
      readonly kind: 'google_registration_complete';
    }
  | {
      readonly kind: 'retry';
    };

/** The view a session ends on, or null where the view cannot show success. */
export function authMenuSuccessViewModel(
  viewModel: AuthMenuViewModel,
  status: WalletCardSucceededStatus,
): AuthMenuViewModel | null {
  return viewModel.kind === 'recovery'
    ? recoverySuccessView(viewModel, status)
    : { ...viewModel, status };
}

export function isAuthMenuReady(viewModel: AuthMenuViewModel): boolean {
  const status = viewModel.status;
  return status.kind === 'idle' && status.interaction === 'actionable';
}

/**
 * A failed or expired preparation is recoverable by acting again, so the
 * primary control stays live and re-prepares on click. Only genuinely
 * in-flight work or a required input disables it.
 */
function isAuthMenuActionable(viewModel: AuthMenuViewModel): boolean {
  const status = viewModel.status;
  if (status.kind === 'recoverable') return true;
  return status.kind === 'idle' && status.interaction === 'actionable';
}

export function isAuthMenuActionReady(viewModel: AuthMenuViewModel): boolean {
  if (!isAuthMenuActionable(viewModel)) return false;
  switch (viewModel.kind) {
    case 'google_otp_login':
      return !viewModel.submitBusy && /^\d{6}$/.test(viewModel.otpCode);
    case 'google_registration':
      return !viewModel.rerollBusy && !viewModel.submitBusy;
    case 'link_device':
      return false;
    case 'recovery':
      return (
        viewModel.stage === 'passkey_ready' ||
        viewModel.stage === 'google_ready' ||
        viewModel.stage === 'sign_in_ready' ||
        (viewModel.stage === 'email_code_required' && /^\d{6}$/.test(viewModel.otpCode))
      );
    case 'passkey':
      return viewModel.mode === 'login'
        ? authMenuLoginAllowsPasskey(
            resolveAuthMenuLoginAccount(viewModel.accountOptions, viewModel.selectedAccount),
          )
        : !viewModel.showRegistrationInput || viewModel.passkeyName.trim().length > 0;
  }
}

export function isAuthMenuGoogleActionReady(viewModel: AuthMenuViewModel): boolean {
  if (!isAuthMenuActionable(viewModel)) return false;
  if (viewModel.kind !== 'passkey' || viewModel.mode !== 'login') return true;
  return authMenuLoginAllowsEmailOtp(
    resolveAuthMenuLoginAccount(viewModel.accountOptions, viewModel.selectedAccount),
  );
}

/**
 * Google shows in create mode. In login mode it shows only where the email code can unlock: for
 * a selected wallet with the email code, and on a device with no saved wallet, where Google finds
 * the wallet from the Google account. A passkey or VoiceID wallet does not see it.
 */
export function isAuthMenuGoogleShown(
  viewModel: AuthMenuLoginViewModel | AuthMenuRegisterViewModel,
): boolean {
  if (!(viewModel.enabledExternalProviders?.includes('google') ?? false)) return false;
  return (
    viewModel.mode === 'register' ||
    authMenuLoginAllowsEmailOtp(
      resolveAuthMenuLoginAccount(viewModel.accountOptions, viewModel.selectedAccount),
    )
  );
}

function isVoiceIdAccount(account: AuthMenuAccountOption): boolean {
  return account.authMethod === 'voiceid';
}
