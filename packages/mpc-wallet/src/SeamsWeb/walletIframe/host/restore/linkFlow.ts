import { classifyLinkDeviceFlowEvent, type LinkDeviceFlowEvent } from '@/core/types/sdkSentEvents';
import {
  DeviceLinkingErrorCode,
  normalizeLinkedDeviceTargetEmailAddressV1,
  type LinkedDeviceTargetEmailOtpActivationV1,
  type LinkedDeviceTargetFactorActivationV1,
  type LinkedDeviceTargetPasskeyActivationV1,
  type StartDevice2LinkingFlowResults,
  type StartDevice2LinkingTargetV1,
} from '@/core/types/linkDevice';
import type { WalletId } from '@protocol/domainIds';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import type { LinkedDeviceTargetFactorV1 } from '@protocol/device-linking';
import { errorMessage } from '@shared/utils/errors';
import type {
  LinkDeviceIntent,
  LinkDeviceState,
  LinkDeviceViewModel,
  WalletCardBase,
} from './domain';

// Opens a wallet on this browser with another device of the user, which scans a code and
// approves. The card that shows it owns the surface and the outcome.

export type StartDeviceLinking = (
  target: StartDevice2LinkingTargetV1,
  callbacks: {
    readonly onEvent: (event: LinkDeviceFlowEvent) => void;
    readonly onTargetFactorRequired: (activation: LinkedDeviceTargetFactorActivationV1) => void;
  },
) => Promise<StartDevice2LinkingFlowResults>;

export type LinkFlowDependencies = {
  readonly base: WalletCardBase & Pick<LinkDeviceViewModel, 'mode'>;
  readonly start: StartDeviceLinking;
  readonly cancel: () => Promise<void>;
  /** The view changed. */
  readonly onChange: () => void;
  /**
   * The wallet is open, with this new sign-in method. It can come after `dispose`, because a
   * device that has received the wallet cannot be cancelled.
   */
  readonly onUnlocked: (walletId: WalletId, method: LinkedDeviceTargetFactorV1['kind']) => void;
};

type FactorSelection = Extract<LinkDeviceState, { readonly kind: 'select_factor' }>;

function linkDeviceViewModel(
  base: LinkFlowDependencies['base'],
  linkDevice: LinkDeviceState,
): LinkDeviceViewModel {
  return {
    kind: 'link_device',
    appearance: base.appearance,
    hostname: base.hostname,
    closeLabel: base.closeLabel,
    heading: 'Scan and link device',
    subtitle: 'Scan this code with your other device.',
    ctaLabel: '',
    showProgress: base.showProgress,
    enabledExternalProviders: base.enabledExternalProviders,
    status: { kind: 'idle', interaction: 'actionable' },
    mode: base.mode,
    linkDevice,
  };
}

function linkingTarget(selection: FactorSelection): StartDevice2LinkingTargetV1 {
  if (selection.targetFactor.kind === WALLET_AUTH_METHODS.emailOtp) {
    if (typeof selection.targetEmail !== 'string') {
      throw new Error('linked-device target email address is unavailable');
    }
    return {
      targetFactor: selection.targetFactor,
      targetEmail: normalizeLinkedDeviceTargetEmailAddressV1(selection.targetEmail),
    };
  }
  return { targetFactor: selection.targetFactor };
}

export class LinkFlow {
  private view: LinkDeviceViewModel;
  private lifecycle: 'open' | 'linked' | 'disposed' = 'open';
  private passkeyActivation: LinkedDeviceTargetPasskeyActivationV1 | null = null;
  private emailActivation: LinkedDeviceTargetEmailOtpActivationV1 | null = null;
  private emailSendStarted = false;
  private targetFactor: LinkedDeviceTargetFactorV1 = { kind: 'passkey_prf' };
  private targetEmail = '';

  constructor(private readonly deps: LinkFlowDependencies) {
    this.view = linkDeviceViewModel(deps.base, {
      kind: 'select_factor',
      targetFactor: { kind: 'passkey_prf' },
    });
  }

  get viewModel(): LinkDeviceViewModel {
    return this.view;
  }

  handle(intent: LinkDeviceIntent): void {
    switch (intent.kind) {
      case 'link_device_factor_selected':
        this.selectFactor(intent.targetFactor);
        return;
      case 'link_device_target_email_changed':
        this.changeTargetEmail(intent.emailAddress);
        return;
      case 'link_device_start':
        this.start();
        return;
      case 'link_device_create_passkey':
        this.createPasskey();
        return;
      case 'link_device_email_otp_code_changed':
        this.changeEmailCode(intent.code);
        return;
      case 'link_device_email_otp_resend':
        void this.emailActivation?.resendCode().catch(this.showActivationError);
        return;
      case 'link_device_email_otp_submit':
        this.submitEmailCode();
        return;
      default:
        return assertNever(intent);
    }
  }

  /** Ends the request, unless the other device approved it already. */
  dispose(): void {
    if (this.lifecycle !== 'open') return;
    this.lifecycle = 'disposed';
    this.clearActivation();
    void this.deps.cancel().catch(() => {});
  }

  private show(linkDevice: LinkDeviceState): void {
    if (this.lifecycle !== 'open') return;
    this.view = { ...this.view, linkDevice };
    this.deps.onChange();
  }

  private clearActivation(): void {
    this.passkeyActivation = null;
    this.emailActivation = null;
    this.emailSendStarted = false;
  }

  private selectFactor(targetFactor: LinkedDeviceTargetFactorV1): void {
    if (this.view.linkDevice.kind !== 'select_factor') return;
    this.targetFactor = targetFactor;
    this.show(
      targetFactor.kind === WALLET_AUTH_METHODS.emailOtp
        ? { kind: 'select_factor', targetFactor, targetEmail: this.targetEmail }
        : { kind: 'select_factor', targetFactor },
    );
  }

  private changeTargetEmail(emailAddress: string): void {
    const { linkDevice } = this.view;
    if (
      linkDevice.kind !== 'select_factor' ||
      linkDevice.targetFactor.kind !== WALLET_AUTH_METHODS.emailOtp
    )
      return;
    this.targetEmail = emailAddress;
    this.show({
      kind: 'select_factor',
      targetFactor: linkDevice.targetFactor,
      targetEmail: emailAddress,
    });
  }

  private start(): void {
    const { linkDevice } = this.view;
    if (linkDevice.kind !== 'select_factor') return;
    let target: StartDevice2LinkingTargetV1;
    try {
      target = linkingTarget(linkDevice);
    } catch (error: unknown) {
      this.show({ ...linkDevice, error: errorMessage(error) });
      return;
    }
    this.show({ kind: 'loading', message: 'Generating QR code...' });
    void this.deps
      .start(target, {
        onEvent: this.onEvent.bind(this),
        onTargetFactorRequired: this.onFactorRequired.bind(this),
      })
      .then(this.completeStart.bind(this))
      .catch(this.failStart.bind(this));
  }

  private onEvent(event: LinkDeviceFlowEvent): void {
    const outcome = classifyLinkDeviceFlowEvent(event);
    if (outcome.kind === 'active') {
      if (this.lifecycle === 'linked') return;
      this.lifecycle = 'linked';
      this.deps.onUnlocked(outcome.walletId, this.targetFactor.kind);
      return;
    }
    if (this.lifecycle !== 'open') return;
    switch (outcome.kind) {
      case 'invalid_active':
        this.showActivationError(new Error('Linked-device activation omitted its wallet identity'));
        return;
      case 'failed':
        if (event.error?.code === DeviceLinkingErrorCode.SESSION_EXPIRED) {
          this.show({
            kind: 'expired',
            message: 'This linking request expired. Start again to link this device.',
          });
          return;
        }
        if (event.error?.code === DeviceLinkingErrorCode.DELIVERY_RECOVERY_REQUIRED) {
          this.showActivationError(
            new Error(event.message || 'Go back and unlock the new linked method to finish setup.'),
          );
          return;
        }
        break;
      case 'cancelled':
        this.clearActivation();
        this.show({
          kind: 'cancelled',
          message: 'The other device cancelled this linking request. Go back to try again.',
        });
        return;
      case 'pending':
        break;
      default:
        return assertNever(outcome);
    }
    const message = event.message?.trim();
    if (!message) return;
    const shown = this.view.linkDevice;
    switch (shown.kind) {
      case 'email_otp_required':
        this.show(shown);
        return;
      case 'ready':
      case 'passkey_required':
      case 'creating_passkey':
        this.show({ ...shown, message });
        return;
      default:
        this.show({ kind: 'loading', message });
    }
  }

  private readonly showActivationError = (error: unknown): void => {
    this.show({ kind: 'activation_error', message: errorMessage(error) });
  };

  private completeStart(result: StartDevice2LinkingFlowResults): void {
    if (this.view.linkDevice.kind !== 'loading') return;
    this.show(
      this.passkeyActivation
        ? { kind: 'passkey_required', message: 'Create a passkey to finish linking this device' }
        : {
            kind: 'ready',
            qrCodeDataURL: result.qrCodeDataURL,
            message: 'Waiting for device to scan',
          },
    );
  }

  private failStart(error: unknown): void {
    if (this.view.linkDevice.kind !== 'loading') return;
    this.show({ kind: 'error', message: errorMessage(error) });
  }

  private onFactorRequired(activation: LinkedDeviceTargetFactorActivationV1): void {
    if (this.lifecycle !== 'open') return;
    switch (activation.kind) {
      case 'linked_device_target_passkey_activation_v1':
        this.passkeyActivation = activation;
        if (this.view.linkDevice.kind !== 'ready') return;
        this.show({
          kind: 'passkey_required',
          message: 'Create a passkey to finish linking this device',
        });
        return;
      case 'linked_device_target_email_otp_activation_v1':
        this.showEmailActivation(activation);
        return;
      default:
        return assertNever(activation);
    }
  }

  private showEmailActivation(activation: LinkedDeviceTargetEmailOtpActivationV1): void {
    const { linkDevice } = this.view;
    this.emailActivation = activation;
    this.show({
      kind: 'email_otp_required',
      state: activation.state,
      otpCode: linkDevice.kind === 'email_otp_required' ? linkDevice.otpCode : '',
    });
    if (activation.state.kind === 'sending' && !this.emailSendStarted) {
      this.emailSendStarted = true;
      void activation.sendCode().catch(this.showActivationError);
    }
  }

  private changeEmailCode(code: string): void {
    const { linkDevice } = this.view;
    if (linkDevice.kind !== 'email_otp_required') return;
    const otpCode = code.replace(/\D/g, '').slice(0, 6);
    this.show({ ...linkDevice, otpCode });
    if (
      otpCode.length === 6 &&
      otpCode !== linkDevice.otpCode &&
      (linkDevice.state.kind === 'code_input' || linkDevice.state.kind === 'incorrect')
    ) {
      this.sendEmailCode(otpCode);
    }
  }

  private submitEmailCode(): void {
    const { linkDevice } = this.view;
    if (linkDevice.kind !== 'email_otp_required' || linkDevice.otpCode.length !== 6) return;
    this.sendEmailCode(linkDevice.otpCode);
  }

  private sendEmailCode(code: string): void {
    void this.emailActivation?.submitCode(code).catch(this.showActivationError);
  }

  private createPasskey(): void {
    const activation = this.passkeyActivation;
    if (!activation || this.view.linkDevice.kind !== 'passkey_required') return;
    this.passkeyActivation = null;
    this.show({
      kind: 'creating_passkey',
      message: 'Follow the passkey prompt on your screen',
    });
    void activation.createPasskey().catch((error: unknown) => {
      this.show({ kind: 'error', message: errorMessage(error) });
    });
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled link-device value: ${String(value)}`);
}
