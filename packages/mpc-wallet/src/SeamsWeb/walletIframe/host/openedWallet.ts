// A page can cancel its request while the answer "the wallet is open" is on its way to it. The page
// then reads its own cancellation, so the host remembers the last such answer and takes it back.

let last: { readonly requestId: string; readonly lock: () => Promise<void> } | null = null;

export function rememberOpenedWallet(
  requestId: string | undefined,
  lock: () => Promise<void>,
): void {
  last = requestId ? { requestId, lock } : null;
}

/** The page cancelled a request. It does nothing for a request that opened no wallet. */
export async function lockWalletOfCancelledRequest(requestId: unknown): Promise<void> {
  const opened = last;
  if (opened?.requestId !== requestId) return;
  last = null;
  await opened?.lock();
}
