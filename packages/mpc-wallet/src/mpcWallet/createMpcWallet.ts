import type { RegistrationResult, SeamsConfigsInput, WalletSession } from '@/core/types/seams';
import type { RegistrationHooksOptions } from '@/core/types/sdkSentEvents';
import { SeamsWeb } from '@/SeamsWeb';
import type { WalletCardSurfaces } from '@/SeamsWeb/publicApi/surfaces';
import type { UnlockAccountOptions } from '@/SeamsWeb/publicApi/types';
import type { RegistrationCapability } from '@/SeamsWeb/signingSurface/types';
import type {
  WalletRestoreOutcome,
  WalletRestoreRequest,
} from '@/SeamsWeb/walletIframe/shared/walletRestore';
import type { RegistrationSignerSetSelection } from '@protocol/registration/registrationSignerPlan';
import type { WalletId } from '@protocol/domainIds';
import type { WALLET_AUTH_METHODS } from '@protocol/signerDomain';

// The MPC wallet of an app, for the account that is signed in to Seams Auth. The account names the
// wallet and the methods that open it, so a call names neither. The page gets only results: the
// wallet runs on the account origin.

/** A method of the account, as `createSeamsAuth` lists it. */
type AccountMethod = { readonly id: string; readonly method: string };

type AccountMethodChange =
  | { readonly kind: 'done'; readonly methods: readonly AccountMethod[] }
  | { readonly kind: 'cancelled' }
  | { readonly kind: 'unavailable'; readonly reason: string };

/** A new method that the account makes in its own dialog. */
export type NewAccountMethod = typeof WALLET_AUTH_METHODS.passkey | 'email_code';

/** What the wallet needs of `createSeamsAuth`. */
export type MpcWalletAuth = {
  /** The login token of the signed-in user, or null. It opens no dialog. */
  token(): Promise<string | null>;
  /** Opens the auth menu. Null: the user closed it. */
  signIn(): Promise<string | null>;
  onSessionChange(listener: (accountId: string | null) => void): () => void;
  readonly methods: {
    list(): Promise<
      | { readonly kind: 'methods'; readonly methods: readonly AccountMethod[] }
      | { readonly kind: 'unavailable'; readonly reason: string }
    >;
    add(request: { readonly method: NewAccountMethod }): Promise<AccountMethodChange>;
  };
};

export type MpcWalletConfig = SeamsConfigsInput & { readonly auth: MpcWalletAuth };

type Cancelled = { readonly kind: 'cancelled' };

type Methods = Pick<
  RegistrationCapability,
  'getAuthMethodAvailability' | 'setAuthMethodEnabled' | 'activateAuthMethod'
>;

export type MpcWallet = Pick<
  SeamsWeb,
  | 'configs'
  | 'theme'
  | 'near'
  | 'tempo'
  | 'evm'
  | 'assets'
  | 'keys'
  | 'recovery'
  | 'devices'
  | 'placement'
  | 'preferences'
  | 'config'
  | 'events'
  | 'connection'
> & {
  /** Wallet cards shown as steps of the app's own dialog. */
  readonly surfaces: WalletCardSurfaces;
  /**
   * Makes the wallet of the account. It asks the user to sign in when nobody is signed in. The
   * wallet's first method is the one that signed in.
   */
  create(options?: {
    /** Omit to use the configured chains. */
    readonly signers?: RegistrationSignerSetSelection;
    readonly onEvent?: RegistrationHooksOptions['onEvent'];
    readonly recoveryCodeBackup?: RegistrationHooksOptions['recoveryCodeBackup'];
  }): Promise<{ readonly kind: 'created'; readonly wallet: CreatedWallet } | Cancelled>;
  /**
   * Unlocks the wallet of the account. The wallet asks for a proof of the method that signed in.
   * The login itself unlocks nothing. With VoiceID in `with` the owner speaks instead, on a
   * device where the wallet has VoiceID. `cancelled`: the user closed the sign-in. The call
   * rejects when the user closes the proof. An email code and VoiceID send no `onEvent`.
   */
  unlock(
    options?: UnlockAccountOptions,
  ): Promise<{ readonly kind: 'unlocked'; readonly walletId: WalletId } | Cancelled>;
  /**
   * Opens the wallet on a browser that has no method of it, with a recovery code or with another
   * device of the user. The wallet makes a new passkey for this browser.
   */
  restore(request: WalletRestoreRequest): Promise<WalletRestoreOutcome>;
  lock(): Promise<void>;
  session(walletId?: string): Promise<WalletSession>;
  onSessionChange(listener: (session: WalletSession) => void): () => void;
  /** The methods that open the wallet. */
  readonly methods: Methods & {
    /** Gives the wallet to a method of the account. `id` is the ID that `auth.methods` gives. */
    add(request: { readonly id: string }): Promise<{ readonly walletAuthMethodId: string }>;
    /**
     * Makes a new method of the account in the auth dialog, and gives the wallet to it. The
     * owner then proves a method of the wallet, and the new one. `cancelled`: the user closed
     * the auth dialog, and nothing changed.
     */
    create(request: {
      readonly method: NewAccountMethod;
    }): Promise<{ readonly kind: 'added'; readonly walletAuthMethodId: string } | Cancelled>;
    /** Takes the wallet from a method. Another method of the wallet proves the removal. */
    remove(request: { readonly id: string }): Promise<void>;
  };
  readonly signers: { add: RegistrationCapability['addSigner'] };
  readonly nearAccount: {
    state: RegistrationCapability['getNearAccountState'];
    onChange: RegistrationCapability['onNearAccountChange'];
    wait: RegistrationCapability['waitForNearAccount'];
  };
  /** Closes the wallet frame. The object cannot be used after this. */
  dispose(): void;
};

type CreatedWallet = Extract<RegistrationResult, { success: true }>;

type WalletInternals = { readonly client: SeamsWeb; readonly config: SeamsConfigsInput };

/** What the React components of this package need of a wallet. */
const internals = new WeakMap<MpcWallet, WalletInternals>();

export function walletInternals(wallet: MpcWallet): WalletInternals {
  const found = internals.get(wallet);
  if (!found) throw new Error('The wallet was not made by createMpcWallet of this package');
  return found;
}

export function createMpcWallet(config: MpcWalletConfig): MpcWallet {
  const { auth, ...configs } = config;
  const client = new SeamsWeb(configs);
  const { registration } = client;

  /** False: the user closed the auth menu. */
  async function signedIn(): Promise<boolean> {
    return Boolean((await auth.token()) ?? (await auth.signIn()));
  }

  async function accountMethodIds(): Promise<ReadonlySet<string>> {
    const listed = await auth.methods.list();
    if (listed.kind !== 'methods') throw new Error(`The account methods: ${listed.reason}`);
    return new Set(listed.methods.map(({ id }) => id));
  }

  async function addToWallet(id: string): Promise<{ readonly walletAuthMethodId: string }> {
    const walletId = await currentWalletId();
    const added = await registration.addAccountMethod({ walletId, methodId: id });
    return { walletAuthMethodId: String(added.walletAuthMethodId) };
  }

  async function currentWalletId(): Promise<string> {
    const { authentication } = await client.auth.getSession();
    if (authentication.kind !== 'authenticated') throw new Error('Unlock the wallet first.');
    return String(authentication.walletId);
  }

  /** The login and the Wallet Session are separate. A wallet is open only for its own account. */
  async function lockOtherWallet(accountId: string | null): Promise<void> {
    if (accountId !== null) {
      const session = await client.auth.getSession().catch(() => null);
      if (session) {
        const { authentication } = session;
        const open = authentication.kind === 'authenticated' ? authentication.walletId : accountId;
        if (String(open) === accountId) return;
      }
    }
    await client.auth.lock();
  }
  /** The account of the last login that this page saw. Undefined: it saw no change yet. */
  let account: string | null | undefined;
  const stopSessionChange = auth.onSessionChange((accountId) => {
    account = accountId;
    void lockOtherWallet(accountId);
  });

  /** The login can change while a wallet opens. Then that wallet must not stay open. */
  async function requireSameAccount(walletId: WalletId): Promise<void> {
    if (account === undefined || account === String(walletId)) return;
    await client.auth.lock();
    throw new Error('Another account signed in. Unlock its wallet.');
  }

  const wallet: MpcWallet = {
    configs: client.configs,
    get theme() {
      return client.theme;
    },
    near: client.near,
    tempo: client.tempo,
    evm: client.evm,
    assets: client.assets,
    keys: client.keys,
    recovery: client.recovery,
    devices: client.devices,
    placement: client.placement,
    preferences: client.preferences,
    config: client.config,
    events: client.events,
    connection: client.connection,
    surfaces: client.surfaces,
    async create(options = {}) {
      if (!(await signedIn())) return { kind: 'cancelled' };
      const { signers, ...hooks } = options;
      const result = await registration.registerWallet({
        authMethod: { kind: 'account' },
        ...(signers ? { signerSelection: signers } : {}),
        options: hooks,
      });
      if (!result.success) throw new Error(result.error);
      await requireSameAccount(result.walletId);
      return { kind: 'created', wallet: result };
    },
    async unlock(options = {}) {
      if (!(await signedIn())) return { kind: 'cancelled' };
      const { walletId } = await client.auth.unlockAccount(options);
      await requireSameAccount(walletId);
      return { kind: 'unlocked', walletId };
    },
    async restore(request) {
      const outcome = await client.restoreWallet(request);
      // A restore needs no login. But it opens no wallet beside the login of another account.
      if (outcome.kind === 'restored' && account) await requireSameAccount(outcome.walletId);
      return outcome;
    },
    lock: () => client.auth.lock(),
    session: (walletId) => client.auth.getSession(walletId),
    onSessionChange: (listener) => client.auth.onSessionChange(listener),
    methods: {
      getAuthMethodAvailability: registration.getAuthMethodAvailability,
      setAuthMethodEnabled: registration.setAuthMethodEnabled,
      activateAuthMethod: registration.activateAuthMethod,
      add: ({ id }) => addToWallet(id),
      async create({ method }) {
        // The wallet must be open before the account changes, so that a locked wallet leaves
        // no new method that only signs in.
        await currentWalletId();
        const before = await accountMethodIds();
        const changed = await auth.methods.add({ method });
        if (changed.kind === 'cancelled') return { kind: 'cancelled' };
        if (changed.kind === 'unavailable') throw new Error(`The account: ${changed.reason}`);
        const made = changed.methods.filter(
          (added) => !before.has(added.id) && added.method === method,
        );
        if (made.length !== 1) throw new Error('The account did not add one new method.');
        return { kind: 'added', ...(await addToWallet(made[0].id)) };
      },
      async remove({ id }) {
        const walletId = await currentWalletId();
        await registration.removeAuthMethod({ walletId, walletAuthMethodId: id });
      },
    },
    signers: { add: registration.addSigner },
    nearAccount: {
      state: registration.getNearAccountState,
      onChange: registration.onNearAccountChange,
      wait: registration.waitForNearAccount,
    },
    dispose() {
      stopSessionChange();
      client.connection.dispose();
    },
  };
  internals.set(wallet, { client, config: configs });
  return wallet;
}
