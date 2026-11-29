import { secureRandomId } from '@shared/utils/secureRandomId';
import { isPlainObject } from '@shared/utils/validation';
import { createAuthApi } from '../../../auth/src/origin/api';
import { ACCOUNT_CONFIG_ELEMENT_ID } from '../../../auth/src/origin/document';
import { ACCOUNT_FRAME_PATH } from '../../../auth/src/shared/protocol';

// A recovery and a linked device make a method in the wallet, with no login session. The wallet
// then tells the Auth Worker its ID, and the Auth Worker asks the wallet server about it. So the
// method also signs in to the account, and a method that the owner removes signs in no more.
// The report is kept until auth answers, because the next sign-in depends on it.

export type WalletMethod = { readonly walletId: string; readonly walletAuthMethodId: string };

/** One report. A method that is added and removed has two, and auth must answer each of them. */
type MethodReport = WalletMethod & { readonly reportId: string };

type App = {
  readonly publishableKey: string;
  readonly environmentId: string;
  readonly appOrigin: string;
};

/** The reports that auth did not answer yet. A page that closes early loses none. */
const PENDING_KEY = 'seams-wallet-method-reports';

let app: App | null = null;

/** Called where the wallet made a method of its own, or removed a method. */
export function walletMethodChanged(method: WalletMethod): void {
  const { walletId, walletAuthMethodId } = method;
  const reportId = secureRandomId('report', 16, 'wallet method report');
  writePending([...readPending(), { reportId, walletId, walletAuthMethodId }]);
  sendReports();
}

/** The wallet runtime starts. It also sends what an earlier page could not. */
export function reportWalletMethods(next: App): void {
  app = next;
  sendReports();
}

function sendReports(): void {
  const target = app;
  if (!target) return;
  for (const report of readPending()) {
    void tellAccount(target, report).then(
      () => writePending(readPending().filter((other) => other.reportId !== report.reportId)),
      (error: unknown) => {
        console.warn('[SeamsWallet] the account did not get the changed method:', error);
      },
    );
  }
}

function readPending(): readonly MethodReport[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(PENDING_KEY) ?? '[]');
    return Array.isArray(stored) ? stored.filter(isMethodReport) : [];
  } catch {
    return [];
  }
}

function isMethodReport(value: unknown): value is MethodReport {
  return (
    isPlainObject(value) &&
    typeof value.reportId === 'string' &&
    typeof value.walletId === 'string' &&
    typeof value.walletAuthMethodId === 'string'
  );
}

function writePending(reports: readonly MethodReport[]): void {
  try {
    if (reports.length === 0) localStorage.removeItem(PENDING_KEY);
    else localStorage.setItem(PENDING_KEY, JSON.stringify(reports));
  } catch {
    // Storage can be blocked. The report then depends on this page only.
  }
}

async function tellAccount(target: App, method: WalletMethod): Promise<void> {
  const baseUrl = await readAuthApiUrl();
  if (baseUrl === null) return;
  const answer = await createAuthApi({ baseUrl, ...target }).post('/v1/methods/wallet', {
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
