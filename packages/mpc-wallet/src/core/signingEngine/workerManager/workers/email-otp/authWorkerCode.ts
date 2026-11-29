/** The email code of the Auth Worker: this worker asks for it, and proves it to the Gateway. */
import type { WalletEmailOtpLoginOperation } from '@shared/utils/emailOtpDomain';
import { requireRecord, requireTrimmedString } from '@shared/utils/validation';
import { createAuthApi, type AuthApi } from '../../../../../../../auth/src/origin/api';
import type { EmailOtpAuthClient } from '../../workerTypes';
import { postEmailOtpJson } from './fetch';

/** A code is for this audience. The Gateway refuses a statement for another one. */
const WALLET_AUDIENCE = 'wallet';

type ProofScope = {
  readonly walletId: string;
  readonly walletAuthMethodId: string;
  readonly operation: WalletEmailOtpLoginOperation;
  readonly operationFingerprintDigest: string | null;
};

/** The codes that the Auth Worker sent, by the challenge of the Gateway. */
const sentCodes = new Map<
  string,
  { readonly api: AuthApi; readonly codeId: string; readonly scope: ProofScope }
>();

/**
 * Asks the Auth Worker to send a code for the challenge that the Gateway issued. The challenge
 * is the ID of the code for each later operation.
 */
export async function sendAuthWorkerCode(args: {
  readonly client: EmailOtpAuthClient;
  readonly proofChallenge: unknown;
  readonly scope: ProofScope;
}) {
  const issued = requireRecord(args.proofChallenge, 'proofChallenge');
  const challengeId = requireTrimmedString(issued.challenge, 'proofChallenge.challenge');
  const api = createAuthApi({
    baseUrl: requireTrimmedString(issued.authUrl, 'proofChallenge.authUrl'),
    ...args.client,
  });
  const { walletId, walletAuthMethodId: methodId, operation: purpose } = args.scope;
  const send = () =>
    api.post<{ codeId: string; expiresAtMs: number }>('/v1/email-codes', {
      audience: WALLET_AUDIENCE,
      challenge: challengeId,
      purpose,
      methodId,
    });
  let sent = await send();
  if (!sent.ok && sent.code === 'not_found') {
    // The report of a recovery or of a linked device was lost, so auth does not have the method.
    const followed = await api.post('/v1/methods/wallet', { accountId: walletId, methodId });
    if (followed.ok) sent = await send();
  }
  if (!sent.ok) throw new Error(sent.message);
  sentCodes.set(challengeId, { api, codeId: sent.codeId, scope: args.scope });
  return {
    challengeId,
    emailHint: requireTrimmedString(issued.emailHint, 'proofChallenge.emailHint'),
    ownerProofBindingDigest: requireTrimmedString(
      issued.ownerProofBindingDigest,
      'proofChallenge.ownerProofBindingDigest',
    ),
    expiresAtMs: Math.min(sent.expiresAtMs, Number(issued.expiresAtMs)),
  };
}

/**
 * Proves a code of the Auth Worker, and answers the login grant that the Gateway gives for the
 * statement. Null: the Gateway sent the code of this challenge itself.
 */
export async function authWorkerCodeGrant(args: {
  readonly relayUrl: string;
  readonly challengeId: string;
  readonly otpCode: string;
}): Promise<string | null> {
  const sent = sentCodes.get(args.challengeId);
  if (!sent) return null;
  const proven = await sent.api.post<{ statement: string }>('/v1/proofs', {
    audience: WALLET_AUDIENCE,
    challenge: args.challengeId,
    proof: { factor: 'email_code', codeId: sent.codeId, code: args.otpCode },
  });
  if (!proven.ok) throw new Error(proven.message);
  const granted = await postEmailOtpJson({
    relayUrl: args.relayUrl,
    route: '/wallet/email-otp/statement',
    body: { ...sent.scope, challenge: args.challengeId, statement: proven.statement },
  });
  sentCodes.delete(args.challengeId);
  return requireTrimmedString(granted.loginGrant, 'loginGrant');
}
