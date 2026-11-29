import * as React from 'react';
import { walletInternals, type MpcWallet } from '@/mpcWallet/createMpcWallet';
import { SeamsWebProvider, type SeamsWebProviderProps } from './SeamsWebProvider';

export type MpcWalletProviderProps = Omit<SeamsWebProviderProps, 'config' | 'client'> & {
  /** The wallet of `createMpcWallet`. */
  readonly wallet: MpcWallet;
};

const WalletContext = React.createContext<MpcWallet | null>(null);

/** Gives the wallet to the components below it, with its theme. */
export function MpcWalletProvider(props: MpcWalletProviderProps): React.ReactNode {
  const { wallet, ...shell } = props;
  const { client, config } = walletInternals(wallet);
  return (
    <WalletContext.Provider value={wallet}>
      <SeamsWebProvider {...shell} config={config} client={client} />
    </WalletContext.Provider>
  );
}

/** The wallet of the nearest `MpcWalletProvider`. */
export function useMpcWallet(): MpcWallet {
  const wallet = React.useContext(WalletContext);
  if (!wallet) throw new Error('useMpcWallet needs an MpcWalletProvider above it');
  return wallet;
}
