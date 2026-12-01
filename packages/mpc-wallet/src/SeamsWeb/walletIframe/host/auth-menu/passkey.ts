import type { WebAuthnAuthenticationCredential } from '@/core/types/webauthn';
import type { WebAuthnAllowCredential } from '@/core/signingEngine/webauthnAuth/credentials/collectAuthenticationCredentialForChallengeB64u';
import type {
  AccountSyncSigningSurface,
  LoginUnlockSigningSurface,
  SeamsWebBaseContext,
} from '@/SeamsWeb/signingSurface/ports';
import {
  prepareSyncAccountChallenge,
  syncAccountWithPreparedCredential,
  type PreparedSyncAccountChallenge,
} from '@/SeamsWeb/operations/recovery/syncAccount';
import type { SyncAccountResult } from '@/core/types/sdkPublicResults';
import {
  cancelHostedPasskeyLogin,
  HOSTED_PASSKEY_PREPARATION_TTL_MS,
  prepareLocalPasskeyLogin,
  throwIfHostedPasskeyCancelled,
  type HostedPasskeyCancellation,
  type HostedPasskeyLoginContext,
  type HostedPasskeyLoginPrepared,
} from '../restore/passkeyLogin';

const hostedPasskeyAccountSyncPreparedBrand: unique symbol = Symbol(
  'hostedPasskeyAccountSyncPrepared',
);

type HostedPasskeySigningSurface = LoginUnlockSigningSurface & AccountSyncSigningSurface;

type HostedPasskeyContext = SeamsWebBaseContext<HostedPasskeySigningSurface> &
  HostedPasskeyLoginContext;
type HostedPasskeyContextInput = Pick<
  HostedPasskeyContext,
  'signingEngine' | 'nearClient' | 'configs' | 'theme' | 'resumePendingAcknowledgementsV1'
>;

export function createHostedPasskeyContext(input: HostedPasskeyContextInput): HostedPasskeyContext {
  return {
    signingEngine: input.signingEngine,
    nearClient: input.nearClient,
    configs: input.configs,
    theme: input.theme,
    resumePendingAcknowledgementsV1: input.resumePendingAcknowledgementsV1,
  };
}

export type HostedPasskeyAccountSyncPrepared = Readonly<{
  readonly kind: 'hosted_passkey_account_sync_prepared_v1';
  readonly challenge: PreparedSyncAccountChallenge;
  readonly expiresAtMs: number;
  readonly cancellation: HostedPasskeyCancellation;
  readonly [hostedPasskeyAccountSyncPreparedBrand]: true;
}>;

export type HostedPasskeyPrepared = HostedPasskeyLoginPrepared | HostedPasskeyAccountSyncPrepared;

type HostedPasskeyAccountSyncState = {
  readonly context: HostedPasskeyContext;
  lifecycle: 'ready' | 'consuming' | 'consumed' | 'completing' | 'finished' | 'cancelled';
  authority: Promise<WebAuthnAuthenticationCredential> | null;
};

const accountSyncStates = new WeakMap<
  HostedPasskeyAccountSyncPrepared,
  HostedPasskeyAccountSyncState
>();

function throwIfExpired(prepared: HostedPasskeyAccountSyncPrepared): void {
  if (Date.now() >= prepared.expiresAtMs) {
    cancelHostedPasskeyPreparation(prepared);
    throw new Error('Hosted auth-menu passkey preparation expired');
  }
}

function requireLivePreparation(
  prepared: HostedPasskeyAccountSyncPrepared,
): HostedPasskeyAccountSyncState {
  const state = accountSyncStates.get(prepared);
  if (!state) throw new Error('Hosted auth-menu passkey preparation is unknown');
  if (state.lifecycle !== 'ready') {
    throw new Error('Hosted auth-menu passkey preparation is no longer usable');
  }
  throwIfExpired(prepared);
  throwIfHostedPasskeyCancelled(prepared.cancellation);
  return state;
}

function passkeyAllowCredential(input: {
  credentialId: string;
  transports?: readonly string[];
}): WebAuthnAllowCredential {
  return {
    id: String(input.credentialId || '').trim(),
    type: 'public-key',
    transports: Array.isArray(input.transports) ? input.transports : [],
  };
}

/** A wallet that this browser does not know is synced with the passkey that the user picks. */
export async function prepareHostedPasskeyLogin(args: {
  context: HostedPasskeyContext;
  walletId: string;
  cancellation: HostedPasskeyCancellation;
}): Promise<HostedPasskeyPrepared> {
  const prepared = await prepareLocalPasskeyLogin(args);
  return prepared ?? (await prepareHostedPasskeyAccountSync({ ...args, walletId: null }));
}

export async function prepareHostedPasskeyAccountSync(args: {
  context: HostedPasskeyContext;
  walletId: string | null;
  cancellation: HostedPasskeyCancellation;
}): Promise<HostedPasskeyAccountSyncPrepared> {
  throwIfHostedPasskeyCancelled(args.cancellation);
  const challenge = await prepareSyncAccountChallenge(args.context, args.walletId);
  throwIfHostedPasskeyCancelled(args.cancellation);
  const prepared: HostedPasskeyAccountSyncPrepared = Object.freeze({
    kind: 'hosted_passkey_account_sync_prepared_v1',
    challenge,
    expiresAtMs: Date.now() + HOSTED_PASSKEY_PREPARATION_TTL_MS,
    cancellation: args.cancellation,
    [hostedPasskeyAccountSyncPreparedBrand]: true as const,
  });
  accountSyncStates.set(prepared, { context: args.context, lifecycle: 'ready', authority: null });
  return prepared;
}

export function startHostedPasskeyAccountSyncCredential(
  prepared: HostedPasskeyAccountSyncPrepared,
): Promise<WebAuthnAuthenticationCredential> {
  const state = requireLivePreparation(prepared);
  state.lifecycle = 'consuming';
  const args = {
    subjectId: prepared.challenge.walletId || 'account-sync',
    challengeB64u: prepared.challenge.syncOptions.challengeB64u,
    allowCredentials: prepared.challenge.syncOptions.credentialIds.map((credentialId) =>
      passkeyAllowCredential({ credentialId }),
    ),
  };
  let authority: Promise<WebAuthnAuthenticationCredential>;
  try {
    // Keep this call on the CTA stack. The signing surface invokes
    // navigator.credentials.get() before this function returns its promise.
    authority = state.context.signingEngine.getAuthenticationCredentialsSerialized({
      ...args,
      includeSecondPrfOutput: false,
    });
  } catch (error) {
    state.lifecycle = 'cancelled';
    throw error;
  }
  state.authority = authority;
  void authority.then(
    () => {
      if (state.lifecycle === 'consuming') state.lifecycle = 'consumed';
    },
    () => {
      if (state.lifecycle === 'consuming') state.lifecycle = 'cancelled';
    },
  );
  return authority;
}

function requireContinuationState(
  prepared: HostedPasskeyAccountSyncPrepared,
): HostedPasskeyAccountSyncState {
  const state = accountSyncStates.get(prepared);
  if (!state) throw new Error('Hosted auth-menu passkey preparation is unknown');
  if ((state.lifecycle !== 'consuming' && state.lifecycle !== 'consumed') || !state.authority) {
    throw new Error('Hosted auth-menu passkey credential must be started by its CTA');
  }
  state.lifecycle = 'completing';
  return state;
}

export async function completeHostedPasskeyAccountSync(
  prepared: HostedPasskeyAccountSyncPrepared,
): Promise<SyncAccountResult> {
  const state = requireContinuationState(prepared);
  const authority = state.authority;
  if (!authority) throw new Error('Hosted auth-menu passkey credential is missing');
  try {
    const credential = await authority;
    throwIfExpired(prepared);
    throwIfHostedPasskeyCancelled(prepared.cancellation);
    return await syncAccountWithPreparedCredential(
      state.context,
      prepared.challenge,
      credential,
      {},
    );
  } finally {
    state.lifecycle = 'finished';
  }
}

export function cancelHostedPasskeyPreparation(prepared: HostedPasskeyPrepared): void {
  if (prepared.kind !== 'hosted_passkey_account_sync_prepared_v1') {
    cancelHostedPasskeyLogin(prepared);
    return;
  }
  const state = accountSyncStates.get(prepared);
  if (!state || state.lifecycle === 'finished' || state.lifecycle === 'cancelled') return;
  state.lifecycle = 'cancelled';
}
