import type { SeamsAuth } from '../../packages/auth/src/client';
import type { HostedAuthMenuOpenRequest } from '../../packages/mpc-wallet/src/SeamsWeb/walletIframe/shared/messages';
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
void wallet.unlock({ with: 'voiceid' });
// @ts-expect-error The login names the passkey or the email address.
void wallet.unlock({ with: 'passkey' });
void wallet.methods.add({ id: 'passkey_0000000000000000000000' });
// @ts-expect-error The signed-in account names the wallet.
void wallet.unlock('wallet-1');
// @ts-expect-error The old sign-in calls are not part of the wallet.
void wallet.auth;

// The app shows the wallet's cards in its own dialog. The sign-in is not one of them.
declare const anchor: HTMLElement;
declare const request: HostedAuthMenuOpenRequest;
void wallet.surfaces.mount(anchor, {
  surface: { kind: 'transaction_confirm', send: async (presentation) => presentation.kind },
});
// @ts-expect-error `createSeamsAuth` opens the sign-in.
void wallet.surfaces.mount(anchor, { surface: { kind: 'auth_menu', request } });
