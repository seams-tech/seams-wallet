import { expect, type Page } from '@playwright/test';
import { SEAMS_WALLET_DB_NAME } from '../../../packages/mpc-wallet/src/core/indexedDB/walletDbName';

// The registrations that a browser holds between its recovery codes and its wallet. A test keeps
// them from one browser of the account, and puts them back when the user returns to that browser.

type StoredRow = { readonly key: string };

export async function readPendingRegistrations(
  page: Page,
  walletOrigin: string,
): Promise<readonly StoredRow[]> {
  const rows = await pendingRegistrations(page, walletOrigin, []);
  expect(rows.length).toBeGreaterThan(0);
  return rows;
}

/** Writes rows, and answers each row that the browser holds then. */
export async function pendingRegistrations(
  page: Page,
  walletOrigin: string,
  rows: readonly StoredRow[],
): Promise<readonly StoredRow[]> {
  await page.goto(`${new URL(walletOrigin).origin}/__storage-reset`, { waitUntil: 'commit' });
  return await page.evaluate(storeRows, { database: SEAMS_WALLET_DB_NAME, rows });
}

async function storeRows(input: {
  readonly database: string;
  readonly rows: readonly StoredRow[];
}): Promise<StoredRow[]> {
  return await new Promise((resolve, reject) => {
    const opened = indexedDB.open(input.database);
    opened.onerror = () => reject(opened.error);
    opened.onsuccess = () => {
      const transaction = opened.result.transaction('app_state', 'readwrite');
      const store = transaction.objectStore('app_state');
      for (const row of input.rows) store.put(row);
      const prefix = 'pending_wallet_registration_commit_v1:';
      const read = store.getAll(IDBKeyRange.bound(prefix, `${prefix}\uffff`));
      transaction.onerror = () => reject(transaction.error);
      transaction.oncomplete = () => {
        opened.result.close();
        resolve(read.result as StoredRow[]);
      };
    };
  });
}
