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
export type AccountProof = { readonly statement: string; readonly assertion?: unknown };

export type WalletAccount = {
  readonly walletId: WalletId;
  readonly methodId: WalletAuthMethodId;
  /** The passkey that signed in. Null: the account signed in with another method. */
  readonly credentialIdB64u: string | null;
  /** The address of the email method that signed in. Null: another method signed in. */
  readonly email: string | null;
  /** Sends a code for the challenge. A server pins the email method only for this purpose. */
  sendEmailCode(challenge: string): Promise<AccountEmailCode>;
  /** The Auth Worker's statement for a passkey assertion that answers the challenge. */
  statePasskeyProof(challenge: string, assertion: unknown): Promise<string>;
};

/** A code that the Auth Worker sent for one challenge. */
export type AccountEmailCode = { state(code: string): Promise<string> };

/** The purpose of an email code that founds a wallet. */
const FOUNDING_PURPOSE = 'create_wallet';

type WireAccount = {
  readonly accountId: string;
  readonly methodId: string | null;
  readonly email: string | null;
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
  async function prove(challenge: string, proof: object): Promise<string> {
    const body = { audience: WALLET_AUDIENCE, challenge, proof };
    const proven = await api.post<{ statement: string }>('/v1/proofs', body, session?.sessionToken);
    if (!proven.ok) throw new Error(proven.message);
    return proven.statement;
  }
  return {
    walletId: walletIdFromString(account.accountId),
    methodId: methodId.value,
    credentialIdB64u: signedInWith.credentialIdB64u,
    email: account.email,
    statePasskeyProof: (challenge, assertion) =>
      prove(challenge, { factor: 'webauthn', assertion }),
    async sendEmailCode(challenge) {
      const sent = await api.post<{ codeId: string }>('/v1/email-codes', {
        audience: WALLET_AUDIENCE,
        challenge,
        purpose: FOUNDING_PURPOSE,
        methodId: methodId.value,
      });
      if (!sent.ok) throw new Error(sent.message);
      const { codeId } = sent;
      return { state: (code) => prove(challenge, { factor: 'email_code', codeId, code }) };
    },
  };
}
