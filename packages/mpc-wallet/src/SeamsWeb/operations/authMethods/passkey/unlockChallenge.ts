import { webauthnChallengeB64u } from '../../../../../../auth/src/proofs/audience';
import { joinNormalizedUrl } from '@shared/utils/normalize';
import { isObject } from '@shared/utils/validation';

/** A passkey unlock is a proof of Seams Auth for this audience. */
const WALLET_AUDIENCE = 'wallet';

export type PasskeyUnlockChallenge = {
  readonly challengeId: string;
  /** The WebAuthn challenge: auth's challenge for the audience `wallet` and the server's nonce. */
  readonly challengeB64u: string;
  /** The credential IDs that the server lists for the wallet, as it sent them. */
  readonly credentialIds: unknown;
};

/**
 * Asks the Wallet Gateway for the challenge of a passkey unlock. The Gateway sends a nonce, and
 * the passkey signs the challenge that auth derives from the audience `wallet` and the nonce.
 * A Gateway that names another WebAuthn challenge is refused.
 */
export async function requestPasskeyUnlockChallenge(args: {
  readonly relayUrl: string;
  readonly walletId: string;
  readonly rpId: string;
}): Promise<PasskeyUnlockChallenge> {
  const response = await globalThis.fetch(
    joinNormalizedUrl(args.relayUrl, '/wallet/unlock/challenge'),
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ unlockBackend: 'passkey', userId: args.walletId, rpId: args.rpId }),
    },
  );
  const raw: unknown = await response.json().catch(() => ({}));
  const body = isObject(raw) ? raw : {};
  if (!response.ok || body.ok !== true) {
    throw new Error(
      typeof body.message === 'string' && body.message
        ? body.message
        : `wallet/unlock/challenge failed (HTTP ${response.status})`,
    );
  }
  const challengeId = typeof body.challengeId === 'string' ? body.challengeId.trim() : '';
  const nonce = typeof body.challenge === 'string' ? body.challenge : '';
  const challengeB64u = nonce ? await webauthnChallengeB64u(WALLET_AUDIENCE, nonce) : '';
  if (!challengeId || !challengeB64u || body.challengeB64u !== challengeB64u) {
    throw new Error('wallet/unlock/challenge returned an invalid challenge');
  }
  return { challengeId, challengeB64u, credentialIds: body.credentialIds };
}
