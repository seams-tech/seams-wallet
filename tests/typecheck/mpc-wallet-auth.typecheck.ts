import type { SeamsAuth } from '../../packages/auth/src/client';
import type {
  MpcWallet,
  MpcWalletAuth,
  MpcWalletConfig,
} from '../../packages/mpc-wallet/src/mpcWallet/createMpcWallet';

// `createSeamsAuth` gives what `createMpcWallet` asks for, and the wallet names no account.

declare const auth: SeamsAuth;
auth satisfies MpcWalletAuth;

declare const config: Omit<MpcWalletConfig, 'auth'>;
({ ...config, auth }) satisfies MpcWalletConfig;
// @ts-expect-error A wallet needs the account.
config satisfies MpcWalletConfig;

declare const wallet: MpcWallet;
void wallet.create();
void wallet.unlock();
void wallet.methods.add({ id: 'passkey_0000000000000000000000' });
// @ts-expect-error The signed-in account names the wallet.
void wallet.unlock('wallet-1');
// @ts-expect-error The old sign-in calls are not part of the wallet.
void wallet.auth;
