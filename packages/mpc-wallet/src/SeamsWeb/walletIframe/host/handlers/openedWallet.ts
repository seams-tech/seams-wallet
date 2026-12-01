import { clearHostedWalletSessions } from '../hostedWalletSeamsSession';
import { rememberOpenedWallet } from '../openedWallet';
import type { WalletHostRuntime } from '../WalletHostRuntime';
import type { HandlerDeps } from './walletIframeHandler.types';
import { respondOkResult } from './shared';

/**
 * Locks what a request opened and the page does not get. `runtime` is the one that opened it: after
 * a new configuration the request has no other.
 */
export async function lockUnclaimedWallet(
  deps: Pick<HandlerDeps, 'publishCurrentSession'>,
  runtime: Pick<WalletHostRuntime, 'auth'>,
): Promise<void> {
  clearHostedWalletSessions();
  await runtime.auth.lock();
  try {
    await deps.publishCurrentSession();
  } catch {
    // The page reads the session again when it needs it.
  }
}

/**
 * Answers the page whose request opened a wallet. A page that does not get this answer cannot lock
 * the wallet after a login change, so then the host locks it.
 */
export async function answerOpenedWallet(
  deps: HandlerDeps,
  runtime: Pick<WalletHostRuntime, 'auth'>,
  requestId: string | undefined,
  result: unknown,
): Promise<void> {
  const lock = (): Promise<void> => lockUnclaimedWallet(deps, runtime);
  if (!deps.isCancelled(requestId)) {
    try {
      await deps.publishCurrentSession();
    } catch (error) {
      await lock();
      throw error;
    }
  }
  if (deps.isCancelled(requestId)) {
    await lock();
    deps.respondIfCancelled(requestId);
    return;
  }
  rememberOpenedWallet(requestId, lock);
  respondOkResult(deps, requestId, result);
}
