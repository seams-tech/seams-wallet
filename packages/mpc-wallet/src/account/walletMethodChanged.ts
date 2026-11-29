import { createAuthApi } from '../../../auth/src/origin/api';
import { ACCOUNT_CONFIG_ELEMENT_ID } from '../../../auth/src/origin/document';
import { ACCOUNT_FRAME_PATH } from '../../../auth/src/shared/protocol';

// A recovery and a linked device make a method in the wallet, with no login session. The wallet
// then tells the Auth Worker its ID, and the Auth Worker asks the wallet server about it. So the
// method also signs in to the account, and a method that the owner removes signs in no more.
// Nothing depends on the report: the wallet opens without it.

export type WalletMethod = { readonly walletId: string; readonly walletAuthMethodId: string };

let report: ((method: WalletMethod) => void) | null = null;

/** Called where the wallet made a method of its own, or removed a method. */
export function walletMethodChanged(method: WalletMethod): void {
  report?.(method);
}

export function reportWalletMethods(app: {
  readonly publishableKey: string;
  readonly environmentId: string;
  readonly appOrigin: string;
}): void {
  report = (method) => {
    void tellAccount(app, method).catch((error: unknown) => {
      console.warn('[SeamsWallet] the account did not get the changed method:', error);
    });
  };
}

async function tellAccount(
  app: Parameters<typeof reportWalletMethods>[0],
  method: WalletMethod,
): Promise<void> {
  const baseUrl = await readAuthApiUrl();
  if (baseUrl === null) return;
  const answer = await createAuthApi({ baseUrl, ...app }).post('/v1/methods/wallet', {
    accountId: method.walletId,
    methodId: method.walletAuthMethodId,
  });
  // `not_found`: this deployment does not let the wallet server answer for a method.
  if (!answer.ok && answer.code !== 'not_found') throw new Error(answer.message);
}

/** The Auth Worker that the account frame of this origin names. Null: there is no account frame. */
async function readAuthApiUrl(): Promise<string | null> {
  const response = await fetch(ACCOUNT_FRAME_PATH);
  if (!response.ok) return null;
  const page = new DOMParser().parseFromString(await response.text(), 'text/html');
  const config = page.getElementById(ACCOUNT_CONFIG_ELEMENT_ID)?.textContent;
  if (!config) return null;
  return String((JSON.parse(config) as { authApiUrl?: unknown }).authApiUrl ?? '');
}
