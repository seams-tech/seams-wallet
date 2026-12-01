import type { LoginAndCreateSessionResult } from '@/core/types/seams';
import { UnlockEventPhase } from '@/core/types/sdkSentEvents';
import type {
  LoginUnlockSigningSurface,
  SeamsWebBaseContext,
} from '@/SeamsWeb/signingSurface/ports';
import {
  resolveLinkedDevicePasskeyAuthoritySelection,
  resolveLinkedDeviceUnlockSubjectSet,
  unlockLinkedDevicePasskey,
  unlockResolvedWalletSubjectSet,
  type LinkedDevicePasskeyAuthoritySelection,
} from '@/SeamsWeb/operations/auth/login';
import {
  resolveWalletUnlockSubjectSet,
  type WalletUnlockSubjectSet,
} from '@/SeamsWeb/operations/auth/walletUnlockSubject';
import { clearHostedWalletSessions } from '@/SeamsWeb/walletIframe/host/hostedWalletSeamsSession';
import type { WebAuthnPromptCancellation } from '@/core/signingEngine/stepUpConfirmation/passkeyPrompt/webauthnPromptCoordinator';
import type { WalletId } from '@protocol/domainIds';
import { walletIdFromString } from '@protocol/registration/registrationIds';

// The unlock of a wallet whose passkey this browser has. What it unlocks is read before the
// click, and the click asks for the passkey.

const hostedPasskeyLoginPreparedBrand: unique symbol = Symbol('hostedPasskeyLoginPrepared');

export const HOSTED_PASSKEY_PREPARATION_TTL_MS = 5 * 60 * 1000;

export type HostedPasskeyCancellation = Extract<
  WebAuthnPromptCancellation,
  { kind: 'abort_signal' }
>;

export type HostedPasskeyLoginContext = SeamsWebBaseContext<LoginUnlockSigningSurface> & {
  readonly resumePendingAcknowledgementsV1: () => void;
};

type HostedPasskeyLoginPreparedBase = Readonly<{
  readonly walletId: WalletId;
  readonly expiresAtMs: number;
  readonly cancellation: HostedPasskeyCancellation;
  readonly [hostedPasskeyLoginPreparedBrand]: true;
}>;

export type HostedPasskeyLoginPrepared =
  | (HostedPasskeyLoginPreparedBase & {
      readonly kind: 'hosted_passkey_owner_login_prepared_v1';
      readonly subjectSet: WalletUnlockSubjectSet;
      readonly selection?: never;
    })
  | (HostedPasskeyLoginPreparedBase & {
      readonly kind: 'hosted_passkey_linked_authority_login_prepared_v1';
      readonly selection: LinkedDevicePasskeyAuthoritySelection;
      readonly subjectSet?: never;
    });

type HostedPasskeyLoginState = {
  readonly context: HostedPasskeyLoginContext;
  lifecycle: 'ready' | 'completing' | 'finished' | 'cancelled';
};

const loginStates = new WeakMap<HostedPasskeyLoginPrepared, HostedPasskeyLoginState>();

export function throwIfHostedPasskeyCancelled(cancellation: HostedPasskeyCancellation): void {
  if (cancellation.signal.aborted) {
    throw new Error('Hosted auth-menu passkey preparation was cancelled');
  }
}

/** Null: this browser has no record of a passkey that unlocks the wallet. */
export async function prepareLocalPasskeyLogin(args: {
  context: HostedPasskeyLoginContext;
  walletId: string;
  cancellation: HostedPasskeyCancellation;
}): Promise<HostedPasskeyLoginPrepared | null> {
  throwIfHostedPasskeyCancelled(args.cancellation);
  const walletId = walletIdFromString(args.walletId);
  const selection = await resolveLinkedDevicePasskeyAuthoritySelection(String(walletId));
  const common = {
    walletId,
    cancellation: args.cancellation,
    [hostedPasskeyLoginPreparedBrand]: true as const,
  };
  if (selection) {
    return rememberPrepared(args, {
      kind: 'hosted_passkey_linked_authority_login_prepared_v1',
      ...common,
      selection,
      expiresAtMs: Date.now() + HOSTED_PASSKEY_PREPARATION_TTL_MS,
    });
  }
  const resolution = await resolveWalletUnlockSubjectSet({
    walletId: String(walletId),
    requestedCapabilityFamilies: { kind: 'all_registered_mpc' },
  });
  const subjectSet =
    resolution.kind === 'resolved'
      ? resolution.subjectSet
      : await resolveLinkedDeviceUnlockSubjectSet(String(walletId));
  if (!subjectSet) return null;
  return rememberPrepared(args, {
    kind: 'hosted_passkey_owner_login_prepared_v1',
    ...common,
    subjectSet,
    expiresAtMs: Date.now() + HOSTED_PASSKEY_PREPARATION_TTL_MS,
  });
}

function rememberPrepared(
  args: Parameters<typeof prepareLocalPasskeyLogin>[0],
  prepared: HostedPasskeyLoginPrepared,
): HostedPasskeyLoginPrepared {
  throwIfHostedPasskeyCancelled(args.cancellation);
  Object.freeze(prepared);
  loginStates.set(prepared, { context: args.context, lifecycle: 'ready' });
  return prepared;
}

function requireLivePreparation(prepared: HostedPasskeyLoginPrepared): HostedPasskeyLoginState {
  const state = loginStates.get(prepared);
  if (!state) throw new Error('Hosted auth-menu passkey preparation is unknown');
  if (state.lifecycle !== 'ready') {
    throw new Error('Hosted auth-menu passkey preparation is no longer usable');
  }
  if (Date.now() >= prepared.expiresAtMs) {
    cancelHostedPasskeyLogin(prepared);
    throw new Error('Hosted auth-menu passkey preparation expired');
  }
  throwIfHostedPasskeyCancelled(prepared.cancellation);
  return state;
}

/**
 * The unlock pipeline flattens a thrown WebAuthn rejection into
 * `{ success: false, error: <message> }`, which loses the DOMException name the
 * caller needs to tell "the user dismissed the sheet" from "the unlock failed".
 * It does classify the cause while the structure still exists, and reports it
 * on the unlock event stream, so latch that instead of re-deriving it from the
 * message text downstream.
 */
export type HostedPasskeyLoginOutcome = {
  readonly result: LoginAndCreateSessionResult;
  readonly cancelledByUser: boolean;
};

export async function completeHostedPasskeyLogin(
  prepared: HostedPasskeyLoginPrepared,
): Promise<HostedPasskeyLoginOutcome> {
  const state = requireLivePreparation(prepared);
  state.lifecycle = 'completing';
  let cancelledByUser = false;
  const onEvent = (event: { phase: UnlockEventPhase }): void => {
    if (event.phase === UnlockEventPhase.CANCELLED) cancelledByUser = true;
  };
  try {
    const result =
      prepared.kind === 'hosted_passkey_linked_authority_login_prepared_v1'
        ? await unlockLinkedDevicePasskey(state.context, String(prepared.walletId), { onEvent })
        : await unlockResolvedWalletSubjectSet(state.context, prepared.subjectSet, { onEvent });
    if (!result.success) {
      clearHostedWalletSessions();
    } else {
      state.context.resumePendingAcknowledgementsV1();
    }
    return { result, cancelledByUser };
  } finally {
    state.lifecycle = 'finished';
  }
}

export function cancelHostedPasskeyLogin(prepared: HostedPasskeyLoginPrepared): void {
  const state = loginStates.get(prepared);
  if (!state || state.lifecycle === 'finished' || state.lifecycle === 'cancelled') return;
  state.lifecycle = 'cancelled';
}
