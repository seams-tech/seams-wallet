import { webauthnChallengeB64u } from '../../../auth/src/proofs/audience';

// The audience of the MPC wallet. A proof for the wallet names it in the bytes that the factor
// signs, so a proof for another audience (`login`, an app's own server) passes no wallet check,
// and a wallet proof passes no other.

/** The audience of `auth.prove` that only the wallet can ask for. */
export const WALLET_AUDIENCE = 'wallet';

/**
 * The WebAuthn challenge of a passkey proof for the wallet: the audience name and the challenge
 * of the wallet server, which is a nonce or the digest of one operation. The browser passes it
 * to the passkey, and the server derives it again to check the assertion. The email code and
 * VoiceID of the same operation keep the bare challenge, because they name the audience in
 * their own statement.
 */
export async function walletWebAuthnChallengeB64u(challengeB64u: string): Promise<string> {
  return await webauthnChallengeB64u(WALLET_AUDIENCE, challengeB64u);
}
