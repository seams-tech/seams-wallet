import type { EmailOtpChallengeDelivery } from '@/core/signingEngine/session/emailOtp/publicTypes';
import {
  normalizeWalletRecoveryCode,
  WALLET_RECOVERY_CODE_CHAR_LENGTH,
} from '@protocol/wallet-recovery/recoveryCodes';
import type { WalletRecoveryTargetV1 } from '@protocol/wallet-recovery/walletRecoveryTarget';
import type { HostedRecoveryFailure } from '../recovery-port';
import type { PasskeyRecoveryTarget, RecoveryViewModel, WalletCardBase } from './domain';

const RECOVERY_REFUSAL_MESSAGE = 'That recovery code can’t be used. Check the code and try again.';
const RECOVERY_CODE_CONSUMED_MESSAGE =
  'That recovery code has already been used. Use another code.';

/** The device-side check before the method choice: the format only, never the code's validity. */
export function recoveryCodeFormatError(recoveryCode: string): string | null {
  const characters = recoveryCode.replace(/[\s-]/g, '');
  if (!characters) return 'Enter a recovery code.';
  if (characters.length !== WALLET_RECOVERY_CODE_CHAR_LENGTH) {
    return `Enter all ${WALLET_RECOVERY_CODE_CHAR_LENGTH} characters of the recovery code.`;
  }
  try {
    normalizeWalletRecoveryCode(characters);
    return null;
  } catch {
    return RECOVERY_REFUSAL_MESSAGE;
  }
}

type RecoveryViewModelArgsBase = {
  readonly base: WalletCardBase;
  readonly recoveryCode?: string;
  readonly recoveryCodeError?: string | null;
};

type RecoveryViewModelArgs = RecoveryViewModelArgsBase &
  (
    | {
        readonly stage?: 'enter_code';
        readonly walletId?: never;
        readonly status?: Extract<RecoveryViewModel, { readonly stage: 'enter_code' }>['status'];
      }
    | {
        readonly stage: 'choose_method';
        readonly walletId?: never;
        readonly status?: Extract<RecoveryViewModel, { readonly stage: 'choose_method' }>['status'];
      }
    | {
        readonly stage: 'preparing';
        readonly target: WalletRecoveryTargetV1;
        readonly walletId?: never;
        readonly status: Extract<RecoveryViewModel, { readonly stage: 'preparing' }>['status'];
      }
    | {
        readonly stage: 'passkey_ready';
        readonly target: PasskeyRecoveryTarget;
        readonly walletId: string;
        readonly status?: Extract<RecoveryViewModel, { readonly stage: 'passkey_ready' }>['status'];
      }
    | {
        readonly stage: 'google_ready';
        readonly target: Extract<WalletRecoveryTargetV1, { readonly kind: 'google_email_otp' }>;
        readonly walletId: string;
        readonly status?: Extract<RecoveryViewModel, { readonly stage: 'google_ready' }>['status'];
      }
    | {
        readonly stage: 'email_code_required';
        readonly target: Extract<WalletRecoveryTargetV1, { readonly kind: 'google_email_otp' }>;
        readonly walletId: string;
        readonly challengeId: string;
        readonly emailHint: string;
        readonly delivery: EmailOtpChallengeDelivery;
        readonly otpCode?: string;
        readonly status?: Extract<
          RecoveryViewModel,
          { readonly stage: 'email_code_required' }
        >['status'];
      }
    | {
        readonly stage: 'finalizing';
        readonly target: WalletRecoveryTargetV1;
        readonly walletId: string;
        readonly status: Extract<RecoveryViewModel, { readonly stage: 'finalizing' }>['status'];
      }
    | {
        readonly stage: 'sign_in_ready';
        readonly target: WalletRecoveryTargetV1;
        readonly walletId: string;
        readonly status?: Extract<RecoveryViewModel, { readonly stage: 'sign_in_ready' }>['status'];
      }
  );

export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage?: 'enter_code' }>,
): Extract<RecoveryViewModel, { readonly stage: 'enter_code' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'choose_method' }>,
): Extract<RecoveryViewModel, { readonly stage: 'choose_method' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'preparing' }>,
): Extract<RecoveryViewModel, { readonly stage: 'preparing' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'passkey_ready' }>,
): Extract<RecoveryViewModel, { readonly stage: 'passkey_ready' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'google_ready' }>,
): Extract<RecoveryViewModel, { readonly stage: 'google_ready' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'email_code_required' }>,
): Extract<RecoveryViewModel, { readonly stage: 'email_code_required' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'finalizing' }>,
): Extract<RecoveryViewModel, { readonly stage: 'finalizing' }>;
export function recoveryViewModel(
  args: Extract<RecoveryViewModelArgs, { readonly stage: 'sign_in_ready' }>,
): Extract<RecoveryViewModel, { readonly stage: 'sign_in_ready' }>;
export function recoveryViewModel(args: RecoveryViewModelArgs): RecoveryViewModel {
  const common = {
    kind: 'recovery',
    mode: 'login',
    appearance: args.base.appearance,
    hostname: args.base.hostname,
    closeLabel: args.base.closeLabel,
    heading: 'Recover wallet',
    subtitle:
      args.stage === 'sign_in_ready'
        ? args.target.kind === 'google_email_otp'
          ? 'Your Google account is ready to unlock your wallet.'
          : 'Your wallet is ready. Unlock it with your passkey.'
        : args.stage === 'choose_method' || args.stage === 'preparing'
          ? 'Choose how you will sign in to this wallet from now on.'
          : 'Enter a recovery code to recover your wallet.',
    ctaLabel:
      args.stage === 'passkey_ready'
        ? 'Create new passkey'
        : args.stage === 'google_ready'
          ? 'Continue with Google'
          : args.stage === 'email_code_required'
            ? 'Verify email code'
            : args.stage === 'sign_in_ready'
              ? args.target.kind === 'google_email_otp'
                ? 'Unlock with Google'
                : 'Unlock with new passkey'
              : args.stage === 'preparing' || args.stage === 'choose_method'
                ? 'Create a passkey'
                : 'Continue',
    showProgress: args.base.showProgress,
    enabledExternalProviders: args.base.enabledExternalProviders,
    recoveryCode: args.recoveryCode ?? '',
    recoveryCodeError: args.recoveryCodeError ?? null,
  } as const;
  switch (args.stage) {
    case undefined:
    case 'enter_code':
      return {
        ...common,
        stage: 'enter_code',
        status: args.status ?? { kind: 'idle', interaction: 'actionable' },
      };
    case 'choose_method':
      return {
        ...common,
        stage: 'choose_method',
        status: args.status ?? { kind: 'idle', interaction: 'actionable' },
      };
    case 'preparing':
      return { ...common, stage: args.stage, target: args.target, status: args.status };
    case 'passkey_ready':
      return {
        ...common,
        target: args.target,
        walletId: args.walletId,
        stage: args.stage,
        status: args.status ?? { kind: 'idle', interaction: 'actionable' },
      };
    case 'google_ready':
      return {
        ...common,
        target: args.target,
        walletId: args.walletId,
        stage: args.stage,
        status: args.status ?? { kind: 'idle', interaction: 'actionable' },
      };
    case 'email_code_required':
      return {
        ...common,
        target: args.target,
        walletId: args.walletId,
        stage: args.stage,
        challengeId: args.challengeId,
        emailHint: args.emailHint,
        delivery: args.delivery,
        otpCode: args.otpCode ?? '',
        status: args.status ?? { kind: 'idle', interaction: 'awaiting_input' },
      };
    case 'finalizing':
      return {
        ...common,
        target: args.target,
        walletId: args.walletId,
        stage: args.stage,
        status: args.status,
      };
    case 'sign_in_ready':
      return {
        ...common,
        target: args.target,
        walletId: args.walletId,
        stage: args.stage,
        status: args.status ?? { kind: 'idle', interaction: 'actionable' },
      };
  }
}

export function recoveryWalletId(viewModel: RecoveryViewModel): string {
  if (
    viewModel.stage === 'enter_code' ||
    viewModel.stage === 'choose_method' ||
    viewModel.stage === 'preparing'
  ) {
    throw new Error('recovery wallet id is unavailable before preparation');
  }
  return viewModel.walletId;
}

export function recoveryTarget(viewModel: RecoveryViewModel): WalletRecoveryTargetV1 {
  if (viewModel.stage === 'enter_code' || viewModel.stage === 'choose_method') {
    throw new Error('recovery target is unavailable before preparation');
  }
  return viewModel.target;
}

export function recoveryFailureStatus(
  failure: HostedRecoveryFailure,
): Extract<RecoveryViewModel['status'], { readonly kind: 'idle' | 'recoverable' }> {
  if (failure.kind === 'dismissed') return { kind: 'idle', interaction: 'actionable' };
  return {
    kind: 'recoverable',
    reason: 'error',
    message:
      failure.kind === 'consumed' ? RECOVERY_CODE_CONSUMED_MESSAGE : RECOVERY_REFUSAL_MESSAGE,
  };
}

export function recoveryRetryStatus(): Extract<
  RecoveryViewModel['status'],
  { readonly kind: 'recoverable' }
> {
  return {
    kind: 'recoverable',
    reason: 'error',
    message: 'Recovery couldn’t be completed. Try again.',
  };
}

export function recoveryPasskeyCreationFailureStatus(
  failure: HostedRecoveryFailure,
): Extract<RecoveryViewModel['status'], { readonly kind: 'idle' | 'recoverable' }> {
  if (failure.kind === 'dismissed') return { kind: 'idle', interaction: 'actionable' };
  return {
    kind: 'recoverable',
    reason: 'error',
    message: 'A passkey couldn’t be created. Try again.',
  };
}
