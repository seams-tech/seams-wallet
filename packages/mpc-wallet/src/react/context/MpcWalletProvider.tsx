import * as React from 'react';
import { walletInternals, type MpcWallet } from '@/mpcWallet/createMpcWallet';
import { SeamsWebProvider, type SeamsWebProviderProps } from './SeamsWebProvider';

export type MpcWalletProviderProps = Omit<SeamsWebProviderProps, 'config' | 'wallet'> & {
  /** The wallet of `createMpcWallet`. */
  readonly wallet: MpcWallet;
};

/** Gives the wallet to the components below it, with its theme. */
export function MpcWalletProvider(props: MpcWalletProviderProps): React.ReactNode {
  const { wallet, ...shell } = props;
  return <SeamsWebProvider {...shell} config={walletInternals(wallet).config} wallet={wallet} />;
}
