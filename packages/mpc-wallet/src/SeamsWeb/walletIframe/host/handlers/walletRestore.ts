import {
  parseWalletRestoreRequest,
  type WalletRestoreOutcome,
  type WalletRestoreRequest,
} from '../../shared/walletRestore';
import { RestoreSession } from '../restore/restoreSession';
import {
  createPasskeyLogin,
  LazyHostedRecoveryPort,
  trustedHostHostname,
} from '../restore/runtime';
import { mountRestoreCard } from '../ui/wallet-card/mountRestoreCard';
import type { HandlerDeps, HandlerMap, Req } from './walletIframeHandler.types';
import { answerOpenedWallet, lockUnclaimedWallet } from './openedWallet';
import { respondOkResult } from './shared';

/** The one card of this host. The page has one surface, so a new card ends the old one. */
let shown: RestoreSession | null = null;

export function createWalletRestoreHandlers(deps: HandlerDeps, show = showRestoreCard): HandlerMap {
  return {
    PM_RESTORE_WALLET: async (req: Req<'PM_RESTORE_WALLET'>) => {
      const request = parseWalletRestoreRequest(req.payload);
      if (deps.respondIfCancelled(req.requestId)) return;
      const runtime = deps.getWalletRuntime();
      const outcome = await show(deps, runtime, request);
      if (outcome.kind === 'restored') {
        await answerOpenedWallet(deps, runtime, req.requestId, outcome);
        return;
      }
      if (deps.respondIfCancelled(req.requestId)) return;
      respondOkResult(deps, req.requestId, outcome);
    },
  };
}

async function showRestoreCard(
  deps: HandlerDeps,
  runtime: ReturnType<HandlerDeps['getWalletRuntime']>,
  request: WalletRestoreRequest,
): Promise<WalletRestoreOutcome> {
  shown?.close();
  const session = new RestoreSession(
    {
      base: {
        appearance: runtime.configs.ui.appearance,
        hostname: trustedHostHostname(),
        closeLabel: 'Close',
        showProgress: false,
      },
      port: new LazyHostedRecoveryPort(deps.getWalletRuntime),
      login: createPasskeyLogin(deps.getWalletRuntime),
      startDeviceLinking: async (target, options) =>
        await runtime.devices.startLinking({ ...target, options }),
      cancelDeviceLinking: async () => await runtime.devices.cancelLinking(),
      measurement: deps.surfaceMeasurementBinding(),
      mount: mountRestoreCard,
      lock: () => lockUnclaimedWallet(deps, runtime),
    },
    request,
  );
  shown = session;
  try {
    session.show(document.body);
    return await session.outcome;
  } finally {
    session.close();
    if (shown === session) shown = null;
  }
}
