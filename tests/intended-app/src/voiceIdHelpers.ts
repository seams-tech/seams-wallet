import type { MpcWallet } from '@seams/mpc-wallet/client';

type VoiceIdContext = { walletId: string; wallet: MpcWallet };
type Activation = Awaited<ReturnType<MpcWallet['methods']['activateAuthMethod']>>;
type Unlock = Awaited<ReturnType<MpcWallet['unlock']>>;
type Session = Awaited<ReturnType<MpcWallet['session']>>;

declare global {
  interface Window {
    __seamsIntendedVoiceId?: {
      activate(): Promise<Activation>;
      unlock(): Promise<Unlock>;
      session(): Promise<Session>;
    };
  }
}

export class IntendedVoiceIdHelpers {
  constructor(private readonly readContext: () => VoiceIdContext) {}

  install(): void {
    window.__seamsIntendedVoiceId = {
      activate: this.activate.bind(this),
      unlock: this.unlock.bind(this),
      session: this.session.bind(this),
    };
  }

  private async activate(): Promise<Activation> {
    const { wallet, walletId } = this.readContext();
    return await wallet.methods.activateAuthMethod({ walletId, method: 'voiceid' });
  }

  /** The signed-in account names the wallet, and the wallet names its VoiceID method. */
  private async unlock(): Promise<Unlock> {
    return await this.readContext().wallet.unlock({ with: 'voiceid' });
  }

  private async session(): Promise<Session> {
    const { wallet, walletId } = this.readContext();
    return await wallet.session(walletId);
  }
}
