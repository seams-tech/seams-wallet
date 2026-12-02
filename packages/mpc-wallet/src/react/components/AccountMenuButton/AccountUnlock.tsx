import { useState } from 'react';
import type { MpcWallet } from '@/mpcWallet/createMpcWallet';
import { WalletText } from '@/react/context/WalletLocale';

type Action = 'unlock' | 'recovery_code' | 'linked_device';

type AccountUnlockProps = {
  readonly wallet: MpcWallet;
  readonly refreshSession: (walletId?: string) => Promise<void>;
  readonly onError: (message: string) => void;
};

/**
 * The settings page of a locked wallet, below `MpcWalletProvider`. The signed-in account names
 * the wallet, so the page shows no sign-in menu: the unlock asks the user to sign in when
 * nobody is, and a browser with no method of the wallet restores it.
 */
export function AccountUnlock(props: AccountUnlockProps) {
  const [running, setRunning] = useState<Action | null>(null);

  async function run(action: Action): Promise<void> {
    setRunning(action);
    props.onError('');
    try {
      const outcome =
        action === 'unlock'
          ? await props.wallet.unlock()
          : await props.wallet.restore({ with: action });
      if (outcome.kind !== 'cancelled') await props.refreshSession(String(outcome.walletId));
    } catch (error) {
      props.onError(error instanceof Error ? error.message : 'Try again.');
    } finally {
      setRunning(null);
    }
  }

  const busy = running !== null;
  return (
    <div className="seams-settings-unlock">
      <button
        type="button"
        className="seams-account-action primary"
        disabled={busy}
        onClick={() => void run('unlock')}
      >
        {running === 'unlock' ? (
          <WalletText message="Unlocking…" />
        ) : (
          <WalletText message="Unlock wallet" />
        )}
      </button>
      <section className="seams-settings-restore" aria-labelledby="seams-settings-restore-title">
        <h2 id="seams-settings-restore-title">
          <WalletText message="Recover or link wallet" />
        </h2>
        <button
          type="button"
          className="seams-account-action"
          disabled={busy}
          onClick={() => void run('recovery_code')}
        >
          <WalletText message="Recovery code" />
        </button>
        <button
          type="button"
          className="seams-account-action"
          disabled={busy}
          onClick={() => void run('linked_device')}
        >
          <WalletText message="Link this device" />
        </button>
      </section>
    </div>
  );
}
