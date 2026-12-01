import { createAuthApi } from '../../../auth/src/origin/api';
import { createSessionStore } from '../../../auth/src/origin/sessionStore';
import {
  parseWalletAuthMethodId,
  type WalletAuthMethodId,
  type WalletId,
} from '@protocol/domainIds';
import { walletIdFromString } from '@protocol/registration/registrationIds';
import { WALLET_AUDIENCE } from '@protocol/walletAudience';

// The signed-in account, as the wallet's document sees it. The document is on the account
// origin, so it reads the login session of the account frame. The app page cannot read it.

/** The proof that founds a wallet for an account, as the Gateway reads it. */
export type AccountProof = { readonly statement: string; readonly assertion?: unknown };

/** A code that the Auth Worker sent for one challenge. */
export type AccountEmailCode = { state(code: string): Promise<string> };

/** What a code for the wallet is for. The Gateway takes no other purpose in its place. */
export type AccountEmailPurpose = 'create_wallet' | 'add_to_wallet';

/** A method of the signed-in account. */
export type AccountMethod = {
  readonly walletId: WalletId;
  readonly methodId: WalletAuthMethodId;
  /** Null: the method is not a passkey. */
  readonly credentialIdB64u: string | null;
  /** Null: the method is not an email address. */
  readonly email: string | null;
  /** A login token of the account. The Gateway reserves the wallet ID for its account only. */
  loginToken(): Promise<string>;
  sendEmailCode(challenge: string, purpose: AccountEmailPurpose): Promise<AccountEmailCode>;
  /** The Auth Worker's statement for a passkey assertion that answers the challenge. */
  statePasskeyProof(challenge: string, assertion: unknown): Promise<string>;
};

type WireAccount = {
  readonly accountId: string;
  readonly methodId: string | null;
  readonly methods: readonly {
    readonly id: string;
    readonly credentialIdB64u: string | null;
    readonly email: string | null;
  }[];
};

type AccountApp = {
  readonly publishableKey: string;
  readonly environmentId: string;
  readonly appOrigin: string;
};

/** The Auth Worker answers only a live login, and only an app that the publishable key allows. */
async function readAccount(app: AccountApp) {
  const session = createSessionStore(app.environmentId).read();
  if (!session) throw new Error('Sign in before you use the wallet of the account.');
  const { sessionToken } = session;
  const api = createAuthApi({ baseUrl: session.authApiUrl, ...app });
  const account = await api.post<WireAccount>('/v1/account', {}, sessionToken);
  if (!account.ok) throw new Error(account.message);
  return { api, sessionToken, account };
}

/** The wallet of the account that is signed in on the account origin. */
export async function readAccountWalletId(app: AccountApp): Promise<WalletId> {
  return walletIdFromString((await readAccount(app)).account.accountId);
}

/**
 * Reads a method of the account that is signed in on the account origin. With no method ID it is
 * the method that signed in.
 */
export async function readAccountMethod(
  app: AccountApp,
  methodId?: string,
): Promise<AccountMethod> {
  const { api, sessionToken, account } = await readAccount(app);
  const id = methodId ?? account.methodId;
  const method = account.methods.find((candidate) => candidate.id === id);
  const parsedId = parseWalletAuthMethodId(method?.id);
  if (!method || !parsedId.ok) throw new Error('The account has no such sign-in method.');

  async function prove(challenge: string, proof: object): Promise<string> {
    const body = { audience: WALLET_AUDIENCE, challenge, proof };
    const proven = await api.post<{ statement: string }>('/v1/proofs', body, sessionToken);
    if (!proven.ok) throw new Error(proven.message);
    return proven.statement;
  }
  return {
    walletId: walletIdFromString(account.accountId),
    methodId: parsedId.value,
    credentialIdB64u: method.credentialIdB64u,
    email: method.email,
    async loginToken() {
      const token = await api.post<{ loginToken: string }>('/v1/session/token', {}, sessionToken);
      if (!token.ok) throw new Error(token.message);
      return token.loginToken;
    },
    statePasskeyProof: (challenge, assertion) =>
      prove(challenge, { factor: 'webauthn', assertion }),
    async sendEmailCode(challenge, purpose) {
      const body = { audience: WALLET_AUDIENCE, challenge, purpose, methodId: parsedId.value };
      const sent = await api.post<{ codeId: string }>('/v1/email-codes', body);
      if (!sent.ok) throw new Error(sent.message);
      const { codeId } = sent;
      return { state: (code) => prove(challenge, { factor: 'email_code', codeId, code }) };
    },
  };
}
