import { readAccountMethod, readAccountWalletId } from '@/account/walletAccount';
import { readVoiceIdAvailability } from '@/core/authMethods/availability';
import { IndexedDBManager } from '@/core/indexedDB';
import type { AuthCapability, UnlockAccountOptions } from '@/SeamsWeb/publicApi/types';
import type { RecoveryCapability } from '@/SeamsWeb/signingSurface/types';
import type { EmailOtpOwnerConfirmationSurface } from '@/SeamsWeb/signingSurface/ports';
import type { WalletId } from '@protocol/domainIds';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import type { WalletHostConfig } from '../shared/configuration';
import type { createWalletHostEmailOtpCommands } from './createEmailOtpCommands';
import type { WalletHostSessionCommands } from './createSessionCommands';

// The unlock of the account's wallet. The account that is signed in on the account origin names
// the wallet and the method, so the page names neither. The login session itself unlocks nothing:
// the owner proves the method again for the wallet. VoiceID is a method of the wallet on this
// device and not of the account, so the wallet's records name that method.

type AccountUnlockDependencies = {
  readonly configs: WalletHostConfig;
  readonly appOrigin: string;
  readonly unlock: AuthCapability['unlock'];
  readonly unlockWithAuthMethod: WalletHostSessionCommands['unlockWithAuthMethod'];
  readonly syncAccount: RecoveryCapability['syncAccount'];
  readonly startEmailUnlock: ReturnType<
    typeof createWalletHostEmailOtpCommands
  >['startEmailUnlock'];
  readonly surface: EmailOtpOwnerConfirmationSurface;
};

export async function unlockAccountWallet(
  deps: AccountUnlockDependencies,
  { with: method, ...options }: UnlockAccountOptions = {},
  assertActive?: () => void,
): ReturnType<AuthCapability['unlockAccount']> {
  const { publishableKey, projectEnvironmentId } = deps.configs.registration;
  const app = { publishableKey, environmentId: projectEnvironmentId, appOrigin: deps.appOrigin };
  if (method === WALLET_AUTH_METHODS.voiceId) {
    return await unlockWithVoiceId(deps, await readAccountWalletId(app), assertActive);
  }
  const account = await readAccountMethod(app);
  const { walletId, methodId, email } = account;
  if (account.credentialIdB64u) {
    // On a browser that has no record of the method, the wallet is restored with it.
    const known = await IndexedDBManager.listWalletAuthMethodsV2ForWallet(String(walletId));
    const result = known.some((record) => record.walletAuthMethodId === methodId)
      ? await deps.unlock(String(walletId), options)
      : await deps.syncAccount({ walletId: String(walletId) });
    if (!result.success) throw new Error(result.error || 'The wallet is still locked.');
    return { walletId };
  }
  if (!email) throw new Error('This sign-in method does not unlock the wallet.');
  await unlockWithEmail(deps, { method: 'email', walletId, email });
  return { walletId };
}

async function unlockWithVoiceId(
  deps: AccountUnlockDependencies,
  walletId: WalletId,
  assertActive?: () => void,
): ReturnType<AuthCapability['unlockAccount']> {
  const voiceId = await readVoiceIdAvailability(walletId);
  if (voiceId.kind === 'not_enrolled') {
    throw new Error('Activate VoiceID on this device before unlocking this wallet.');
  }
  const { walletAuthMethodId } = voiceId;
  const result = await deps.unlockWithAuthMethod(
    { walletId, walletAuthMethodId, method: WALLET_AUTH_METHODS.voiceId },
    assertActive,
  );
  if (!result.success) throw new Error(result.error || 'The wallet is still locked.');
  return { walletId };
}

async function unlockWithEmail(
  deps: AccountUnlockDependencies,
  input: Parameters<AccountUnlockDependencies['startEmailUnlock']>[0],
): Promise<void> {
  const start = async () => {
    const started = await deps.startEmailUnlock(input);
    if (!started.ok) throw new Error(started.error.message);
    return started.value;
  };
  let code = await start();
  const entered = await deps.surface.requestEmailOtpOwnerConfirmation({
    purpose: 'unlock_wallet',
    walletId: String(input.walletId),
    emailAddress: input.email,
    challengeId: code.challengeId,
    emailHint: code.flow.emailHint,
    onResend: async () => {
      code = await start();
      return { challengeId: code.challengeId, emailHint: code.flow.emailHint };
    },
  });
  const unlocked = await code.flow.submit({ otpCode: entered.otpCode });
  if (!unlocked.ok) throw new Error(unlocked.error.message);
}
