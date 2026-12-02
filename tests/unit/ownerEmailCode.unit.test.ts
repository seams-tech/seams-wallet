import { expect, test } from '@playwright/test';
import { confirmOwnerEmailCode } from '../../packages/mpc-wallet/src/SeamsWeb/operations/authMethods/emailOtp/ownerEmailCode';

// The email worker forgets a code of the Auth Worker once the Auth Worker proves it, or when the
// worker restarts. A typed code alone then proves nothing, so the owner is asked for a new code.

function surface(workerAnswer: Record<string, string>) {
  return {
    getEmailOtpAuthClient: () => null,
    requestEmailOtpOwnerConfirmation: async (params: { challengeId: string }) => ({
      challengeId: params.challengeId,
      otpCode: '123456',
    }),
    getSignerWorkerContext: () => ({ requestWorkerOperation: async () => workerAnswer }),
  } as never;
}

const args = { purpose: 'move_wallet', walletId: 'wallet-1' } as const;

test('a code of the Auth Worker is proved by its statement', async () => {
  const statement = { challengeId: 'challenge-1', statement: 'signed.statement' };
  expect(
    await confirmOwnerEmailCode(surface(statement), {
      ...args,
      challenge: { challengeId: 'challenge-1', fromAuthWorker: true },
    }),
  ).toEqual(statement);
});

test('a code of the Auth Worker that the worker forgot asks for a new code', async () => {
  const typed = { challengeId: 'challenge-1', otpCode: '123456' };
  await expect(
    confirmOwnerEmailCode(surface(typed), {
      ...args,
      challenge: { challengeId: 'challenge-1', fromAuthWorker: true },
    }),
  ).rejects.toThrow('Send a new code');
  // A code that the Gateway sent stays the proof.
  expect(
    await confirmOwnerEmailCode(surface(typed), {
      ...args,
      challenge: { challengeId: 'challenge-1' },
    }),
  ).toEqual(typed);
});
