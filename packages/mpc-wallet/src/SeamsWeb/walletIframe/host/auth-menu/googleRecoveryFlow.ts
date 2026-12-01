import type { WalletId } from '@protocol/domainIds';
import {
  hostedAuthMenuExternalAuthRequestIdFromBoundary,
  type HostedAuthMenuExternalAuthRequest,
  type HostedAuthMenuExternalAuthResolution,
} from '../../shared/messages';
import type {
  HostedRecoveryFailure,
  HostedRecoveryFinalizationOperation,
  HostedRecoveryPort,
  HostedRecoveryPrepared,
} from '../recovery-port';
import {
  walletCardFailureStatus,
  type RecoveryIntent,
  type RecoveryViewModel,
} from '../restore/domain';
import {
  RecoveryFlow,
  type RecoveryFlowDependencies,
  type RecoveryState,
} from '../restore/recoveryFlow';
import { recoveryFailureStatus, recoveryViewModel } from '../restore/recoveryViewModel';

// The recovery of the auth menu, which can also make Google with an email code the sign-in method
// of the wallet. The restore card has only the passkey.

export const GOOGLE_SIGN_IN_CANCELLED_STATUS = {
  kind: 'recoverable',
  reason: 'error',
  message: 'Google sign-in was cancelled.',
} as const;

/** The wait for the sign-in that the app shows. */
export const GOOGLE_SIGN_IN_WAITING_STATUS = {
  kind: 'busy',
  headline: 'Waiting for Google login…',
  illustration: 'google',
  detail: 'Waiting for Google sign-in',
} as const;

export function createExternalAuthRequestId():
  | HostedAuthMenuExternalAuthRequest['externalAuthRequestId']
  | null {
  let id = `auth-menu-external-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  try {
    const uuid = globalThis.crypto?.randomUUID?.();
    if (uuid) id = `auth-menu-external-${uuid}`;
  } catch {}
  return hostedAuthMenuExternalAuthRequestIdFromBoundary(id);
}

type GoogleRecoveryDependencies = RecoveryFlowDependencies & {
  /** Null: the app did not enable Google. */
  readonly createRequest: () => HostedAuthMenuExternalAuthRequest | null;
  readonly sendRequest: (request: HostedAuthMenuExternalAuthRequest) => void;
  /** Leaves the recovery: the menu signs in with Google. */
  readonly signInWithGoogle: (walletId: string) => void;
};

type StateOf<Stage extends RecoveryState['stage']> = Extract<
  RecoveryState,
  { readonly stage: Stage }
>;

type GoogleReadyOperation = StateOf<'google_ready'>['operation'];

function isGooglePrepared(operation: HostedRecoveryPrepared): operation is GoogleReadyOperation {
  return operation.target.kind === 'google_email_otp';
}

export class GoogleRecoveryFlow extends RecoveryFlow {
  constructor(protected override readonly deps: GoogleRecoveryDependencies) {
    super(deps);
  }

  override handle(intent: RecoveryIntent): void {
    switch (intent.kind) {
      case 'recovery_google_selected':
        this.prepare('google_email_otp');
        return;
      case 'recovery_google_otp_code_changed':
        this.changeOtpCode(intent.code);
        return;
      case 'recovery_google_otp_submit':
        this.submitOtp();
        return;
      default:
        super.handle(intent);
    }
  }

  /** The click on the Google button, where this recovery waits for one. Null: it does not. */
  requestGoogle(): HostedAuthMenuExternalAuthRequest | null {
    const state = this.state;
    return state.stage === 'google_ready' ? this.requestVerification(state) : null;
  }

  accept(resolution: HostedAuthMenuExternalAuthResolution): boolean {
    const state = this.state;
    if (
      state.stage !== 'google_external_auth' ||
      state.externalAuthRequestId !== resolution.externalAuthRequestId
    ) {
      return false;
    }
    const { evidence } = resolution;
    if (evidence.kind === 'google_id_token') {
      this.verifyGoogle(state, evidence.idToken);
      return true;
    }
    this.showGoogleReady(
      state,
      evidence.kind === 'cancelled'
        ? GOOGLE_SIGN_IN_CANCELLED_STATUS
        : walletCardFailureStatus(evidence.message),
    );
    return true;
  }

  protected override continuePrepared(operation: HostedRecoveryPrepared): void {
    if (!isGooglePrepared(operation)) {
      super.continuePrepared(operation);
      return;
    }
    const ready: StateOf<'google_ready'> = {
      stage: 'google_ready',
      operation,
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        walletId: String(operation.walletId),
        recoveryCode: '',
        stage: 'google_ready',
        target: operation.target,
      }),
    };
    this.state = ready;
    if (this.requestVerification(ready)) return;
    this.showGoogleReady(ready, {
      kind: 'recoverable',
      reason: 'error',
      message: 'Google sign-in is unavailable. Try again.',
    });
  }

  protected override continueFinalized(
    operation: HostedRecoveryFinalizationOperation,
    walletId: WalletId,
  ): void {
    if (operation.target.kind === 'google_email_otp') this.showSignIn(String(walletId));
    else super.continueFinalized(operation, walletId);
  }

  protected override signIn(): void {
    const state = this.state;
    if (state.stage === 'sign_in_ready' && state.viewModel.target.kind === 'google_email_otp') {
      this.deps.signInWithGoogle(state.viewModel.walletId);
      return;
    }
    super.signIn();
  }

  private requestVerification(
    state: StateOf<'google_ready'>,
  ): HostedAuthMenuExternalAuthRequest | null {
    const request = this.deps.createRequest();
    if (!request) return null;
    this.show({
      stage: 'google_external_auth',
      operation: state.operation,
      externalAuthRequestId: request.externalAuthRequestId,
      viewModel: recoveryViewModel({
        base: state.viewModel,
        walletId: state.viewModel.walletId,
        stage: 'finalizing',
        target: state.operation.target,
        status: GOOGLE_SIGN_IN_WAITING_STATUS,
      }),
    });
    this.deps.sendRequest(request);
    return request;
  }

  private showGoogleReady(
    state: StateOf<'google_ready' | 'google_external_auth'>,
    status: Extract<RecoveryViewModel, { readonly stage: 'google_ready' }>['status'],
  ): void {
    this.show({
      stage: 'google_ready',
      operation: state.operation,
      viewModel: recoveryViewModel({
        base: state.viewModel,
        walletId: state.viewModel.walletId,
        stage: 'google_ready',
        target: state.operation.target,
        status,
      }),
    });
  }

  private verifyGoogle(state: StateOf<'google_external_auth'>, idToken: string): void {
    const generation = ++this.generation;
    // The app can answer its request again, and then this answer is late.
    const waiting = (): boolean =>
      generation === this.generation && this.state.stage === 'google_external_auth';
    const complete = (result: Awaited<ReturnType<HostedRecoveryPort['verifyGoogle']>>): void => {
      const verified = result.kind === 'hosted_recovery_google_verified';
      if (!waiting()) {
        if (verified) this.cancelOperation(result);
      } else if (verified) {
        this.showOtp(result, '');
      } else {
        this.showGoogleReady(state, recoveryFailureStatus(result));
      }
    };
    const reject = (): void => {
      if (!waiting()) return;
      this.showGoogleReady(state, recoveryFailureStatus({ kind: 'transport_uncertain' }));
    };
    void this.deps.port.verifyGoogle(state.operation, idToken).then(complete, reject);
  }

  private showOtp(
    operation: StateOf<'email_code_required'>['operation'],
    otpCode: string,
    status?: StateOf<'email_code_required'>['viewModel']['status'],
  ): void {
    this.show({
      stage: 'email_code_required',
      operation,
      viewModel: recoveryViewModel({
        base: this.state.viewModel,
        walletId: String(operation.walletId),
        stage: 'email_code_required',
        target: operation.target,
        challengeId: operation.challengeId,
        emailHint: operation.delivery.emailHint,
        delivery: operation.delivery,
        otpCode,
        ...(status ? { status } : {}),
      }),
    });
  }

  private changeOtpCode(code: string): void {
    const state = this.state;
    if (state.stage !== 'email_code_required') return;
    const otpCode = code.replace(/\D/g, '').slice(0, 6);
    this.showOtp(state.operation, otpCode);
    if (/^\d{6}$/.test(otpCode)) this.submitOtp();
  }

  private submitOtp(): void {
    const state = this.state;
    if (
      state.stage === 'finalizing' &&
      state.operation.kind === 'hosted_recovery_email_otp_verified' &&
      state.viewModel.status.kind === 'recoverable'
    ) {
      this.finish(state.operation);
      return;
    }
    if (state.stage !== 'email_code_required') return;
    const { operation } = state;
    const otpCode = state.viewModel.otpCode.trim();
    if (!/^\d{6}$/.test(otpCode)) return;
    const generation = ++this.generation;
    this.showOtp(operation, otpCode, { kind: 'busy', headline: 'Verifying email code…' });
    const complete = (result: Awaited<ReturnType<HostedRecoveryPort['verifyEmailOtp']>>): void => {
      const verified = result.kind === 'hosted_recovery_email_otp_verified';
      if (generation !== this.generation) {
        if (verified) this.cancelOperation(result);
      } else if (verified) {
        this.finish(result);
      } else {
        this.showOtpFailure(operation, result);
      }
    };
    const reject = (): void => {
      if (generation !== this.generation) return;
      this.showOtpFailure(operation, { kind: 'transport_uncertain' });
    };
    void this.deps.port
      .verifyEmailOtp(operation, { challengeId: operation.challengeId, otpCode })
      .then(complete, reject);
  }

  private showOtpFailure(
    operation: StateOf<'email_code_required'>['operation'],
    failure: HostedRecoveryFailure,
  ): void {
    const { viewModel } = this.state;
    const otpCode = viewModel.stage === 'email_code_required' ? viewModel.otpCode : '';
    this.showOtp(operation, otpCode, recoveryFailureStatus(failure));
  }
}
