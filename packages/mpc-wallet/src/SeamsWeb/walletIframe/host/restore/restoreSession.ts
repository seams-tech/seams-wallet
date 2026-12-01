import type { WalletId } from '@protocol/domainIds';
import type { WalletRestoreOutcome, WalletRestoreRequest } from '../../shared/walletRestore';
import type { UiConfirmSurfaceMeasurementBinding } from '@/core/signingEngine/uiConfirm/uiConfirm.types';
import {
  createWalletIframeSurfaceMeasurementReporter,
  type WalletIframeSurfaceMeasurementReporter,
} from '../surface-measurement-reporter';
import type { RestoreViewModel } from '../ui/wallet-card/RestoreCard';
import type { mountRestoreCard, RestoreCardHandle } from '../ui/wallet-card/mountRestoreCard';
import {
  recoverySuccessView,
  WALLET_CARD_SUCCESS_FADE_MS,
  WALLET_CARD_SUCCESS_HOLD_MS,
  walletCardSuccessCopy,
  type LinkDeviceIntent,
  type RecoveryIntent,
  type WalletCardBase,
  type WalletCardSucceededStatus,
} from './domain';
import { LinkFlow, type LinkFlowDependencies } from './linkFlow';
import { RecoveryFlow, type RecoveryFlowDependencies } from './recoveryFlow';

// The card that opens a wallet on this browser, with a recovery code or with another device of
// the user. It has no sign-in: Back and Close end it.

export type RestoreSessionDependencies = Pick<RecoveryFlowDependencies, 'port' | 'login'> & {
  readonly base: WalletCardBase;
  readonly startDeviceLinking: LinkFlowDependencies['start'];
  readonly cancelDeviceLinking: LinkFlowDependencies['cancel'];
  readonly measurement: UiConfirmSurfaceMeasurementBinding;
  readonly mount: typeof mountRestoreCard;
  /** Locks a wallet that opened after the card ended, which nobody waits for. */
  readonly lock: () => Promise<void>;
};

type RestoreSessionState =
  | { readonly kind: 'open' }
  | {
      readonly kind: 'succeeded';
      readonly outcome: WalletRestoreOutcome;
      readonly timers: readonly ReturnType<typeof setTimeout>[];
    }
  | { readonly kind: 'ended' };

export class RestoreSession {
  readonly outcome: Promise<WalletRestoreOutcome>;
  private resolveOutcome: (outcome: WalletRestoreOutcome) => void = () => {};
  private state: RestoreSessionState = { kind: 'open' };
  private readonly flow: RecoveryFlow | LinkFlow;
  private card: RestoreCardHandle | null = null;
  private reporter: WalletIframeSurfaceMeasurementReporter | null = null;

  constructor(
    private readonly deps: RestoreSessionDependencies,
    request: WalletRestoreRequest,
  ) {
    this.outcome = new Promise((resolve) => {
      this.resolveOutcome = resolve;
    });
    const onChange = (): void => this.onFlowChange();
    const onUnlocked = (walletId: WalletId): void => this.onUnlocked(walletId);
    this.flow =
      request.with === 'recovery_code'
        ? new RecoveryFlow({
            base: deps.base,
            port: deps.port,
            login: deps.login,
            onChange,
            onUnlocked,
          })
        : new LinkFlow({
            base: { ...deps.base, mode: 'login' },
            start: deps.startDeviceLinking,
            cancel: deps.cancelDeviceLinking,
            onChange,
            onUnlocked,
          });
  }

  show(parent: HTMLElement): void {
    this.card = this.deps.mount({
      parent,
      viewModel: this.flow.viewModel,
      onIntent: (intent) => this.handle(intent),
      onBack: () => this.back(),
      onClose: () => this.closeByUser(),
      onCancel: () => this.close(),
    });
    const { measurement } = this.deps;
    if (measurement.kind !== 'wallet_iframe') return;
    this.reporter = createWalletIframeSurfaceMeasurementReporter({
      kind: 'request_surface',
      element: this.card.element,
      requestId: measurement.requestId,
      postMeasurement: measurement.postMeasurement,
    });
  }

  /** The page cancelled the request, or it opened another card. Work that cannot stop goes on. */
  close(): void {
    this.end(this.state.kind === 'succeeded' ? this.state.outcome : { kind: 'cancelled' });
  }

  private handle(intent: RecoveryIntent | LinkDeviceIntent): void {
    if (this.state.kind !== 'open') return;
    if (this.flow instanceof RecoveryFlow) {
      if (isRecoveryIntent(intent)) this.flow.handle(intent);
    } else if (!isRecoveryIntent(intent)) {
      this.flow.handle(intent);
    }
  }

  private back(): void {
    if (this.state.kind !== 'open') return;
    if (this.flow instanceof RecoveryFlow && this.flow.back() === 'stayed') return;
    this.close();
  }

  private closeByUser(): void {
    // The server takes the new passkey now. The user can close the card when it has answered.
    const { flow } = this;
    const taking =
      flow instanceof RecoveryFlow && flow.irreversible && flow.viewModel.status.kind === 'busy';
    if (!taking) this.close();
  }

  private onFlowChange(): void {
    if (this.state.kind === 'open') this.card?.update(this.flow.viewModel);
  }

  private onUnlocked(walletId: WalletId): void {
    if (this.state.kind === 'open') {
      this.showSuccess({ kind: 'restored', walletId });
      return;
    }
    // The page was told that nothing was restored.
    void this.deps.lock().catch((error: unknown) => {
      console.error('[WalletHost] A wallet that opened late was not locked', error);
    });
  }

  private showSuccess(outcome: WalletRestoreOutcome): void {
    const { viewModel } = this.flow;
    const draw = (phase: WalletCardSucceededStatus['phase']): void => {
      const status = {
        kind: 'succeeded',
        ...walletCardSuccessCopy('authenticated'),
        phase,
      } as const;
      const view: RestoreViewModel | null =
        viewModel.kind === 'recovery'
          ? recoverySuccessView(viewModel, status)
          : { ...viewModel, status };
      if (view) this.card?.update(view);
    };
    draw('shown');
    this.state = {
      kind: 'succeeded',
      outcome,
      timers: [
        setTimeout(() => draw('leaving'), WALLET_CARD_SUCCESS_HOLD_MS),
        setTimeout(
          () => this.end(outcome),
          WALLET_CARD_SUCCESS_HOLD_MS + WALLET_CARD_SUCCESS_FADE_MS,
        ),
      ],
    };
  }

  private end(outcome: WalletRestoreOutcome): void {
    if (this.state.kind === 'ended') return;
    if (this.state.kind === 'succeeded') for (const timer of this.state.timers) clearTimeout(timer);
    this.state = { kind: 'ended' };
    this.flow.dispose();
    this.reporter?.disconnect();
    this.card?.dispose();
    this.resolveOutcome(outcome);
  }
}

function isRecoveryIntent(intent: RecoveryIntent | LinkDeviceIntent): intent is RecoveryIntent {
  return intent.kind.startsWith('recovery_');
}
