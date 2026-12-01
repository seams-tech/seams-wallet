import type {
  AuthMenuAccountOption,
  AuthMenuLoginViewModel,
  AuthMenuViewModel,
} from '../../auth-menu/domain';
import { resolveAuthMenuLoginAccount } from '../../auth-menu/domain';

export const AUTH_MENU_ACCOUNT_LIST_ID = 'seams-auth-menu-account-list';

export function authViewKey(viewModel: AuthMenuViewModel): string {
  const stage =
    viewModel.kind === 'recovery'
      ? `:${viewModel.stage}`
      : viewModel.kind === 'passkey' && viewModel.mode === 'login' && viewModel.deviceFactorMissing
        ? ':device_factor_missing'
        : '';
  return `${viewModel.kind}:${viewModel.mode}:${viewModel.status.kind}${stage}`;
}

export function modeSwitchCopy(mode: AuthMenuViewModel['mode']): {
  prompt: string;
  action: string;
  nextMode: 'login' | 'register';
} {
  return mode === 'register'
    ? { prompt: 'Already have a wallet?', action: 'Unlock wallet', nextMode: 'login' }
    : { prompt: "Don't have a wallet?", action: 'Create a wallet', nextMode: 'register' };
}

export function modeLabel(mode: AuthMenuViewModel['mode']): string {
  return mode === 'register' ? 'Create a wallet' : 'Unlock wallet';
}

export function passkeyButtonLabel(mode: AuthMenuViewModel['mode']): string {
  return mode === 'register' ? 'Create wallet with passkey' : 'Unlock with passkey';
}

/** The failure the footer strip reports. Only the menu itself reports there. */
export function menuNotice(viewModel: AuthMenuViewModel): string | null {
  if (viewModel.kind === 'google_otp_login' || viewModel.kind === 'google_registration') {
    return viewModel.error || null;
  }
  return viewModel.kind === 'passkey' &&
    viewModel.status.kind === 'recoverable' &&
    viewModel.status.reason === 'error'
    ? viewModel.status.message
    : null;
}

export function selectedLoginAccount(viewModel: AuthMenuLoginViewModel) {
  return resolveAuthMenuLoginAccount(viewModel.accountOptions, viewModel.selectedAccount)
    .selectedAccount;
}

export function selectedAccountPrimaryText(account: AuthMenuAccountOption): string {
  return account.walletId;
}

export function accountSecondaryText(account: AuthMenuAccountOption): string | null {
  return account.authMethod === 'email_otp' ? account.emailAddress : null;
}

export function savedAccountsTriggerLabel(account: AuthMenuAccountOption | null): string {
  if (!account) return 'Saved wallets';
  const emailAddress = accountSecondaryText(account);
  return emailAddress
    ? `Saved wallets. Selected wallet ID ${account.walletId}, email ${emailAddress}`
    : `Saved wallets. Selected ${account.walletId}`;
}

type AuthMenuAccountGroup = Readonly<{
  id: 'wallets';
  label: 'Saved wallets';
  accounts: readonly AuthMenuAccountOption[];
}>;

export function accountGroups(options: readonly AuthMenuAccountOption[]): AuthMenuAccountGroup[] {
  const wallets = new Map<string, AuthMenuAccountOption>();
  for (const option of options)
    if (!wallets.has(option.walletId)) wallets.set(option.walletId, option);
  return wallets.size
    ? [{ id: 'wallets', label: 'Saved wallets', accounts: [...wallets.values()] }]
    : [];
}
