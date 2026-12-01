import { parseWalletId, type WalletId } from '@protocol/domainIds';
import { isPlainObject } from '@shared/utils/validation';

// How a page opens a wallet on a browser that has no method of it.

export type WalletRestoreRequest = { readonly with: 'recovery_code' | 'linked_device' };

export type WalletRestoreOutcome =
  | { readonly kind: 'restored'; readonly walletId: WalletId }
  | { readonly kind: 'cancelled' };

export function parseWalletRestoreRequest(value: unknown): WalletRestoreRequest {
  const method = isPlainObject(value) && Object.keys(value).length === 1 ? value.with : undefined;
  if (method !== 'recovery_code' && method !== 'linked_device') {
    throw new Error('The wallet cannot be restored this way.');
  }
  return { with: method };
}

export function parseWalletRestoreOutcome(value: unknown): WalletRestoreOutcome {
  if (isPlainObject(value)) {
    if (value.kind === 'cancelled') return { kind: 'cancelled' };
    const walletId = parseWalletId(value.walletId);
    if (value.kind === 'restored' && walletId.ok) {
      return { kind: 'restored', walletId: walletId.value };
    }
  }
  throw new Error('The wallet host returned an invalid restore result');
}
