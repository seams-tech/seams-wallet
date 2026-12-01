import { errorMessage, isUserCancellationError } from '@shared/utils/errors';
import { parseWalletId, type WalletId } from '@protocol/domainIds';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import type { WalletRecoveryTargetV1 } from '@protocol/wallet-recovery/walletRecoveryTarget';
import type {
  HostedRecoveryFailure,
  HostedRecoveryFinalizationOperation,
  HostedRecoveryGoogleVerified,
  HostedRecoveryPort,
  HostedRecoveryPrepared,
  HostedRecoveryTargetKind,
} from '../recovery-port';
import {
  passkeyCeremonyHeadline,
  walletCardFailureStatus,
  type RecoveryIntent,
  type RecoveryViewModel,
  type WalletCardBase,
} from './domain';
import type {
  HostedPasskeyCancellation,
  HostedPasskeyLoginOutcome,
  HostedPasskeyLoginPrepared,
} from './passkeyLogin';
import {
  recoveryCodeFormatError,
  recoveryFailureStatus,
  recoveryPasskeyCreationFailureStatus,
  recoveryRetryStatus,
  recoveryTarget,
  recoveryViewModel,
  recoveryWalletId,
} from './recoveryViewModel';

// The recovery of a wallet with a recovery code. It makes a new passkey for this browser, and
// then unlocks the wallet with it. The card that shows it owns the surface and the outcome.

/** Null: this browser has no passkey that unlocks the wallet. */
export type PasskeyLogin = {
  prepare(
    walletId: WalletId,
    cancellation: HostedPasskeyCancellation,
  ): Promise<HostedPasskeyLoginPrepared | null>;
  complete(prepared: HostedPasskeyLoginPrepared): Promise<HostedPasskeyLoginOutcome>;
  cancel(prepared: HostedPasskeyLoginPrepared): void;
};

export type RecoveryFlowDependencies = {
  readonly base: WalletCardBase;
  readonly port: HostedRecoveryPort;
  readonly login: PasskeyLogin;
  /** The view changed. */
  readonly onChange: () => void;
  /** The wallet is open. It can come after `dispose`. */
  readonly onUnlocked: (walletId: WalletId) => void;
};

type PreparedFor<Kind extends HostedRecoveryTargetKind> = Extract<
  HostedRecoveryPrepared,
  { readonly target: { readonly kind: Kind } }
>;

type ViewOf<Stage extends RecoveryViewModel['stage']> = Extract<
  RecoveryViewModel,
  { readonly stage: Stage }
>;

export type RecoveryState =
  | {
      readonly stage: 'enter_code' | 'choose_method' | 'preparing';
      readonly viewModel: RecoveryViewModel;
      readonly operation?: never;
    }
  | {
      readonly stage: 'passkey_ready';
      readonly viewModel: ViewOf<'passkey_ready'>;
      readonly operation: PreparedFor<typeof WALLET_AUTH_METHODS.passkey>;
    }
  | {
      readonly stage: 'google_ready';
      readonly viewModel: ViewOf<'google_ready'>;
      readonly operation: PreparedFor<'google_email_otp'>;
    }
  | {
      readonly stage: 'google_external_auth';
      readonly viewModel: ViewOf<'finalizing'>;
      readonly operation: PreparedFor<'google_email_otp'>;
      readonly externalAuthRequestId: string;
    }
  | {
      readonly stage: 'email_code_required';
      readonly viewModel: ViewOf<'email_code_required'>;
      readonly operation: HostedRecoveryGoogleVerified;
    }
  | {
      readonly stage: 'finalizing';
      readonly viewModel: ViewOf<'finalizing'>;
      readonly operation: HostedRecoveryPrepared | HostedRecoveryFinalizationOperation;
    }
  | {
      readonly stage: 'sign_in_ready';
      readonly viewModel: ViewOf<'sign_in_ready'>;
      readonly operation?: never;
    };

/** `leave`: the card goes back to what it showed before, or closes. */
export type RecoveryBack = 'stayed' | 'leave';

function ignoreCancellationFailure(): void {}

function isPasskeyPrepared(
  operation: HostedRecoveryPrepared,
): operation is PreparedFor<typeof WALLET_AUTH_METHODS.passkey> {
  return operation.target.kind === WALLET_AUTH_METHODS.passkey;
}

function isFinalizationOperation(
  operation: RecoveryState['operation'],
): operation is HostedRecoveryFinalizationOperation {
  return (
    operation?.kind === 'hosted_recovery_credential_created' ||
    operation?.kind === 'hosted_recovery_email_otp_verified'
  );
}

export class RecoveryFlow {
  protected state: RecoveryState;
  /** A result of an earlier generation is late: its operation is cancelled. */
  protected generation = 0;
  private cancellation: AbortController | null = null;
  private preparedLogin: HostedPasskeyLoginPrepared | null = null;
  private loginInProgress = false;

  constructor(protected readonly deps: RecoveryFlowDependencies) {
    this.state = { stage: 'enter_code', viewModel: recoveryViewModel({ base: deps.base }) };
  }

  get viewModel(): RecoveryViewModel {
    return this.state.viewModel;
  }

  /** The new sign-in method exists, and the server can already have it. */
  get irreversible(): boolean {
    return this.state.stage === 'finalizing' && isFinalizationOperation(this.state.operation);
  }

  /** The passkey prompt or the unlock after it runs. */
  get signingIn(): boolean {
    return this.loginInProgress;
  }

  handle(intent: RecoveryIntent): void {
    switch (intent.kind) {
      case 'recovery_code_changed':
        this.changeCode(intent.recoveryCode);
        return;
      case 'recovery_code_submit':
        this.submitCode();
        return;
      case 'recovery_passkey_selected':
        this.prepare(WALLET_AUTH_METHODS.passkey);
        return;
      case 'recovery_create_passkey':
        this.createPasskey();
        return;
      case 'recovery_sign_in':
        this.signIn();
        return;
      case 'recovery_google_selected':
      case 'recovery_google_otp_code_changed':
      case 'recovery_google_otp_submit':
        return;
      default:
        return assertNever(intent);
    }
  }

  back(): RecoveryBack {
    if (this.state.stage === 'finalizing') return 'stayed';
    if (this.state.stage !== 'choose_method') return 'leave';
    this.show({
      stage: 'enter_code',
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        recoveryCode: this.state.viewModel.recoveryCode,
      }),
    });
    return 'stayed';
  }

  dispose(): void {
    this.generation += 1;
    this.cancellation?.abort();
    this.cancellation = null;
    if (this.preparedLogin) this.deps.login.cancel(this.preparedLogin);
    this.preparedLogin = null;
    const { operation } = this.state;
    if (operation && !this.irreversible) this.cancelOperation(operation);
  }

  protected show(state: RecoveryState): void {
    this.state = state;
    this.deps.onChange();
  }

  protected cancelOperation(operation: NonNullable<RecoveryState['operation']>): void {
    void this.deps.port.cancel(operation).catch(ignoreCancellationFailure);
  }

  private changeCode(recoveryCode: string): void {
    const state = this.state;
    if (state.stage !== 'enter_code') return;
    this.show({
      ...state,
      viewModel: { ...state.viewModel, recoveryCode, recoveryCodeError: null },
    });
  }

  private submitCode(): void {
    const state = this.state;
    if (state.stage !== 'enter_code') return;
    const { recoveryCode } = state.viewModel;
    const recoveryCodeError = recoveryCodeFormatError(recoveryCode);
    if (recoveryCodeError) {
      this.show({ ...state, viewModel: { ...state.viewModel, recoveryCodeError } });
      return;
    }
    this.show({
      stage: 'choose_method',
      viewModel: recoveryViewModel({
        base: state.viewModel,
        recoveryCode,
        stage: 'choose_method',
      }),
    });
  }

  protected prepare(targetKind: HostedRecoveryTargetKind): void {
    const state = this.state;
    if (state.stage !== 'choose_method') return;
    const { recoveryCode } = state.viewModel;
    let target: WalletRecoveryTargetV1;
    try {
      target = this.deps.port.targetFor(targetKind);
    } catch {
      this.show({
        stage: 'choose_method',
        viewModel: recoveryViewModel({
          base: state.viewModel,
          recoveryCode,
          stage: 'choose_method',
          status: recoveryFailureStatus({ kind: 'refused' }),
        }),
      });
      return;
    }
    const generation = ++this.generation;
    const cancellation = new AbortController();
    this.cancellation = cancellation;
    this.show({
      stage: 'preparing',
      viewModel: recoveryViewModel({
        base: state.viewModel,
        recoveryCode,
        stage: 'preparing',
        target,
        status: { kind: 'busy', headline: 'Checking recovery code…' },
      }),
    });
    let preparation: ReturnType<HostedRecoveryPort['prepare']>;
    try {
      preparation = this.deps.port.prepare({
        recoveryCode: recoveryCode.trim(),
        target,
        signal: cancellation.signal,
      });
    } catch {
      this.rejectPreparation(generation);
      return;
    }
    void preparation.then(
      this.completePreparation.bind(this, generation),
      this.rejectPreparation.bind(this, generation),
    );
  }

  private completePreparation(
    generation: number,
    result: Awaited<ReturnType<HostedRecoveryPort['prepare']>>,
  ): void {
    if (generation !== this.generation) {
      if (result.kind === 'hosted_recovery_prepared') this.cancelOperation(result);
      return;
    }
    this.cancellation = null;
    if (result.kind !== 'hosted_recovery_prepared') {
      this.showCodeEntry(this.state.viewModel.recoveryCode, result);
      return;
    }
    this.continuePrepared(result);
  }

  private rejectPreparation(generation: number): void {
    if (generation !== this.generation) return;
    this.cancellation = null;
    this.showCodeEntry(this.state.viewModel.recoveryCode, { kind: 'transport_uncertain' });
  }

  private showCodeEntry(recoveryCode: string, failure: HostedRecoveryFailure): void {
    this.show({
      stage: 'enter_code',
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        recoveryCode,
        status: recoveryFailureStatus(failure),
      }),
    });
  }

  /** The server accepted the code for this target. */
  protected continuePrepared(operation: HostedRecoveryPrepared): void {
    if (!isPasskeyPrepared(operation)) {
      this.cancelOperation(operation);
      this.showCodeEntry('', { kind: 'refused' });
      return;
    }
    this.state = {
      stage: 'passkey_ready',
      operation,
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        walletId: String(operation.walletId),
        recoveryCode: '',
        stage: 'passkey_ready',
        target: operation.target,
      }),
    };
    this.createPasskey();
  }

  private createPasskey(): void {
    const state = this.state;
    if (
      state.stage === 'finalizing' &&
      state.operation.kind === 'hosted_recovery_credential_created' &&
      state.viewModel.status.kind === 'recoverable'
    ) {
      this.finish(state.operation);
      return;
    }
    if (state.stage !== 'passkey_ready') return;
    const { operation } = state;
    const generation = ++this.generation;
    let creation: ReturnType<HostedRecoveryPort['createPasskey']>;
    try {
      creation = this.deps.port.createPasskey(operation);
    } catch {
      this.showCreateFailure(operation, { kind: 'refused' });
      return;
    }
    this.show({
      stage: 'finalizing',
      operation,
      viewModel: recoveryViewModel({
        base: state.viewModel,
        walletId: state.viewModel.walletId,
        stage: 'finalizing',
        target: operation.target,
        status: { kind: 'busy', headline: 'Creating new passkey…' },
      }),
    });
    void creation.then(
      this.completeCreation.bind(this, generation, operation),
      this.rejectCreation.bind(this, generation, operation),
    );
  }

  private completeCreation(
    generation: number,
    operation: PreparedFor<typeof WALLET_AUTH_METHODS.passkey>,
    result: Awaited<ReturnType<HostedRecoveryPort['createPasskey']>>,
  ): void {
    const created = result.kind === 'hosted_recovery_credential_created';
    if (generation !== this.generation) {
      if (created) this.cancelOperation(result);
    } else if (created) {
      this.finish(result);
    } else {
      this.showCreateFailure(operation, result);
    }
  }

  private rejectCreation(
    generation: number,
    operation: PreparedFor<typeof WALLET_AUTH_METHODS.passkey>,
  ): void {
    if (generation !== this.generation) return;
    this.showCreateFailure(operation, { kind: 'refused' });
  }

  private showCreateFailure(
    operation: PreparedFor<typeof WALLET_AUTH_METHODS.passkey>,
    failure: HostedRecoveryFailure,
  ): void {
    if (failure.kind === 'refused') {
      this.cancelOperation(operation);
      this.showCodeEntry('', failure);
      return;
    }
    this.show({
      stage: 'passkey_ready',
      operation,
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        walletId: String(operation.walletId),
        stage: 'passkey_ready',
        target: operation.target,
        status: recoveryPasskeyCreationFailureStatus(failure),
      }),
    });
  }

  protected finish(operation: HostedRecoveryFinalizationOperation): void {
    const generation = ++this.generation;
    this.showFinalizing(operation, { kind: 'busy', headline: 'Finishing recovery…' });
    let finalization: ReturnType<HostedRecoveryPort['finalize']>;
    try {
      finalization = this.deps.port.finalize(operation);
    } catch {
      this.rejectFinalization(generation, operation);
      return;
    }
    void finalization.then(
      this.completeFinalization.bind(this, generation, operation),
      this.rejectFinalization.bind(this, generation, operation),
    );
  }

  private showFinalizing(
    operation: HostedRecoveryFinalizationOperation,
    status: ViewOf<'finalizing'>['status'],
  ): void {
    this.show({
      stage: 'finalizing',
      operation,
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        walletId: recoveryWalletId(this.state.viewModel),
        stage: 'finalizing',
        target: recoveryTarget(this.state.viewModel),
        status,
      }),
    });
  }

  private completeFinalization(
    generation: number,
    operation: HostedRecoveryFinalizationOperation,
    result: Awaited<ReturnType<HostedRecoveryPort['finalize']>>,
  ): void {
    if (generation !== this.generation) return;
    switch (result.kind) {
      case 'ready_for_sign_in':
        this.continueFinalized(operation, result.walletId);
        return;
      case 'refused':
        this.cancelOperation(operation);
        this.showCodeEntry('', result);
        return;
      default:
        this.showFinalizing(operation, recoveryRetryStatus());
    }
  }

  private rejectFinalization(
    generation: number,
    operation: HostedRecoveryFinalizationOperation,
  ): void {
    if (generation !== this.generation) return;
    this.showFinalizing(operation, recoveryRetryStatus());
  }

  /** The wallet has the new sign-in method. */
  protected continueFinalized(
    _operation: HostedRecoveryFinalizationOperation,
    walletId: WalletId,
  ): void {
    this.prepareSignIn(walletId);
  }

  protected showSignIn(walletId: string, status?: ViewOf<'sign_in_ready'>['status']): void {
    this.show({
      stage: 'sign_in_ready',
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        walletId,
        stage: 'sign_in_ready',
        target: recoveryTarget(this.state.viewModel),
        ...(status ? { status } : {}),
      }),
    });
  }

  private prepareSignIn(walletId: WalletId): void {
    const generation = ++this.generation;
    const cancellation = new AbortController();
    this.cancellation = cancellation;
    const preparation = this.deps.login.prepare(walletId, {
      kind: 'abort_signal',
      signal: cancellation.signal,
    });
    this.showSignIn(String(walletId), { kind: 'busy', headline: 'Preparing to unlock…' });
    void preparation.then(
      (prepared) => {
        if (generation !== this.generation) {
          if (prepared) this.deps.login.cancel(prepared);
          return;
        }
        this.cancellation = null;
        if (!prepared) {
          this.rejectSignInPreparation(String(walletId));
          return;
        }
        this.preparedLogin = prepared;
        this.showSignIn(String(walletId));
      },
      () => {
        if (generation !== this.generation) return;
        this.cancellation = null;
        this.rejectSignInPreparation(String(walletId));
      },
    );
  }

  private rejectSignInPreparation(walletId: string): void {
    this.showSignIn(walletId, {
      kind: 'recoverable',
      reason: 'error',
      message: 'Your wallet was recovered. Unlock it again to continue.',
    });
  }

  protected signIn(): void {
    const state = this.state;
    if (state.stage !== 'sign_in_ready') return;
    const prepared = this.preparedLogin;
    if (!prepared) {
      if (state.viewModel.status.kind === 'busy') return;
      const walletId = parseWalletId(state.viewModel.walletId);
      if (walletId.ok) this.prepareSignIn(walletId.value);
      return;
    }
    this.preparedLogin = null;
    this.loginInProgress = true;
    this.showSignIn(state.viewModel.walletId, {
      kind: 'busy',
      headline: passkeyCeremonyHeadline('login'),
      illustration: WALLET_AUTH_METHODS.passkey,
      detail: 'Continue with your passkey',
    });
    void this.finishSignIn(this.generation, state.viewModel.walletId, prepared);
  }

  private async finishSignIn(
    generation: number,
    walletId: string,
    prepared: HostedPasskeyLoginPrepared,
  ): Promise<void> {
    let status: ViewOf<'sign_in_ready'>['status'];
    try {
      const { result, cancelledByUser } = await this.deps.login.complete(prepared);
      if (result.success) {
        const unlocked = parseWalletId(String(result.walletId));
        if (!unlocked.ok) throw new Error('Hosted login returned an invalid wallet id');
        this.loginInProgress = false;
        this.deps.onUnlocked(unlocked.value);
        return;
      }
      status = cancelledByUser
        ? { kind: 'idle', interaction: 'actionable' }
        : walletCardFailureStatus(errorMessage(result.error));
    } catch (error: unknown) {
      status = isUserCancellationError(error)
        ? { kind: 'idle', interaction: 'actionable' }
        : walletCardFailureStatus(errorMessage(error));
    }
    this.loginInProgress = false;
    this.deps.login.cancel(prepared);
    if (generation === this.generation) this.showSignIn(walletId, status);
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled recovery intent: ${String(value)}`);
}
