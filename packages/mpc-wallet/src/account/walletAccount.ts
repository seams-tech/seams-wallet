import { createAuthApi } from '../../../auth/src/origin/api';
import { createSessionStore } from '../../../auth/src/origin/sessionStore';
import {
  parseWalletAuthMethodId,
  type WalletAuthMethodId,
  type WalletId,
} from '@shared/utils/domainIds';
import { walletIdFromString } from '@shared/utils/registrationIds';

// The signed-in account, as the wallet's document sees it. The document is on the account
// origin, so it reads the login session of the account frame. The app page cannot read it.

/** An audience of `auth.prove`. Only the wallet can ask for it. */
export const WALLET_AUDIENCE = 'wallet';

/** The proof that founds a wallet for an account, as the Gateway reads it. */
export type AccountProof = { readonly statement: string; readonly assertion: unknown };

export type WalletAccount = {
  readonly walletId: WalletId;
  readonly methodId: WalletAuthMethodId;
  /** The passkey that signed in. Null: the account signed in with another method. */
  readonly credentialIdB64u: string | null;
  /** The Auth Worker's statement for a passkey assertion that answers the challenge. */
  statePasskeyProof(challenge: string, assertion: unknown): Promise<string>;
};

type WireAccount = {
  readonly accountId: string;
  readonly methodId: string | null;
  readonly methods: readonly { readonly id: string; readonly credentialIdB64u: string | null }[];
};

/** Reads the account of the login session and the method that signed it in. */
export async function readWalletAccount(app: {
  readonly publishableKey: string;
  readonly environmentId: string;
  readonly appOrigin: string;
}): Promise<WalletAccount> {
  const session = createSessionStore(app.environmentId).read();
  if (!session) throw new Error('Sign in before the wallet is created.');
  const api = createAuthApi({ baseUrl: session.authApiUrl, ...app });
  const account = await api.post<WireAccount>('/v1/account', {}, session.sessionToken);
  if (!account.ok) throw new Error(account.message);
  const signedInWith = account.methods.find((method) => method.id === account.methodId);
  const methodId = parseWalletAuthMethodId(signedInWith?.id);
  if (!signedInWith || !methodId.ok) {
    throw new Error('Sign in with a method of the account before the wallet is created.');
  }
  return {
    walletId: walletIdFromString(account.accountId),
    methodId: methodId.value,
    credentialIdB64u: signedInWith.credentialIdB64u,
    async statePasskeyProof(challenge, assertion) {
      const proven = await api.post<{ statement: string }>(
        '/v1/proofs',
        { audience: WALLET_AUDIENCE, challenge, proof: { factor: 'webauthn', assertion } },
        session.sessionToken,
      );
      if (!proven.ok) throw new Error(proven.message);
      return proven.statement;
    },
  };
}
