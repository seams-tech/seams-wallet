import { parseWebAuthnRpId } from '@protocol/domainIds';
import type { WalletRecoveryTargetV1 } from '@protocol/wallet-recovery/walletRecoveryTarget';
import type {
  HostedRecoveryCredentialCreated,
  HostedRecoveryEmailOtpVerified,
  HostedRecoveryFailure,
  HostedRecoveryFinalizationOperation,
  HostedRecoveryGoogleVerified,
  HostedRecoveryPort,
  HostedRecoveryPrepared,
  HostedRecoveryTargetKind,
} from '../recovery-port';
import type { WalletHostRuntime } from '../WalletHostRuntime';
import {
  cancelHostedPasskeyLogin,
  completeHostedPasskeyLogin,
  prepareLocalPasskeyLogin,
} from './passkeyLogin';
import type { PasskeyLogin } from './recoveryFlow';

// What the restore views use of the wallet runtime.

type GetWalletRuntime = () => WalletHostRuntime;

export function createPasskeyLogin(getWalletRuntime: GetWalletRuntime): PasskeyLogin {
  return {
    prepare: async (walletId, cancellation) =>
      await prepareLocalPasskeyLogin({
        context: getWalletRuntime().getContext(),
        walletId: String(walletId),
        cancellation,
      }),
    complete: completeHostedPasskeyLogin,
    cancel: cancelHostedPasskeyLogin,
  };
}

async function loadHostedRecoveryPort(
  getWalletRuntime: GetWalletRuntime,
): Promise<HostedRecoveryPort> {
  const recoveryEntrypoint = await import('../recovery-entrypoint');
  const walletRuntime = getWalletRuntime();
  return recoveryEntrypoint.createHostedRecoveryPort({
    context: walletRuntime.getContext(),
    relayUrl: String(walletRuntime.configs.network.relayer.url),
  });
}

/** Loads the recovery code when the user sends a recovery code. */
export class LazyHostedRecoveryPort implements HostedRecoveryPort {
  private portPromise: Promise<HostedRecoveryPort> | null = null;

  constructor(private readonly getWalletRuntime: GetWalletRuntime) {}

  targetFor(kind: HostedRecoveryTargetKind): WalletRecoveryTargetV1 {
    if (kind === 'google_email_otp') return { kind, googleProvider: 'google' };
    const rpId = parseWebAuthnRpId(this.getWalletRuntime().getContext().signingEngine.getRpId());
    if (!rpId.ok) throw new Error(`wallet recovery RP ID ${rpId.error.message}`);
    return { kind, rpId: rpId.value };
  }

  async prepare(input: {
    readonly recoveryCode: string;
    readonly target: WalletRecoveryTargetV1;
    readonly signal: AbortSignal;
  }): Promise<HostedRecoveryPrepared | HostedRecoveryFailure> {
    return await (await this.port()).prepare(input);
  }

  async createPasskey(
    operation: HostedRecoveryPrepared,
  ): Promise<HostedRecoveryCredentialCreated | HostedRecoveryFailure> {
    return await (await this.port()).createPasskey(operation);
  }

  async verifyGoogle(
    operation: HostedRecoveryPrepared,
    idToken: string,
  ): Promise<HostedRecoveryGoogleVerified | HostedRecoveryFailure> {
    return await (await this.port()).verifyGoogle(operation, idToken);
  }

  async verifyEmailOtp(
    operation: HostedRecoveryGoogleVerified,
    input: { readonly challengeId: string; readonly otpCode: string },
  ): Promise<HostedRecoveryEmailOtpVerified | HostedRecoveryFailure> {
    return await (await this.port()).verifyEmailOtp(operation, input);
  }

  async finalize(operation: HostedRecoveryFinalizationOperation): Promise<
    | {
        readonly kind: 'ready_for_sign_in';
        readonly walletId: HostedRecoveryCredentialCreated['walletId'];
      }
    | HostedRecoveryFailure
  > {
    return await (await this.port()).finalize(operation);
  }

  async cancel(
    operation:
      | HostedRecoveryPrepared
      | HostedRecoveryCredentialCreated
      | HostedRecoveryGoogleVerified
      | HostedRecoveryEmailOtpVerified,
  ): Promise<void> {
    await (await this.port()).cancel(operation);
  }

  private port(): Promise<HostedRecoveryPort> {
    this.portPromise ??= loadHostedRecoveryPort(this.getWalletRuntime);
    return this.portPromise;
  }
}

/** The site that the card names. */
export function trustedHostHostname(): string {
  try {
    const referrer = document.referrer.trim();
    if (referrer) {
      const hostname = new URL(referrer).hostname.trim();
      if (hostname) return hostname;
    }
  } catch {}
  return window.location.hostname || 'Wallet';
}
