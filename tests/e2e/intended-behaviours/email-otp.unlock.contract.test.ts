import { expect } from '@playwright/test';
import { intendedTest as test } from './harness';

test.use({ trace: 'off', screenshot: 'off', video: 'off' });

test('Email OTP registration and unlock lifecycle', async ({ harness }) => {
  await harness.registerEmailOtpWallet();
  await harness.signTempoTransaction('post_registration');
  await harness.signArcEvmTransaction('post_registration');
  await harness.exportEcdsaKey();
  await harness.awaitNearReady();
  await harness.signNearTransaction('post_registration');
  await harness.exportEd25519Key();

  await harness.unlockEmailOtpWallet();
  await harness.exportEd25519Key();
  await harness.exportEcdsaKey();
  await harness.refreshPagePreservingWalletStorage();
  await harness.signNearTransactionAfterRefresh();
  await harness.signTempoAndArcEvmConcurrently('after_refresh_recovery');
  await harness.refreshPagePreservingWalletStorage();
  await harness.signNearTransaction('step_up_required');
  await harness.signTempoTransaction('step_up_required');
  await harness.signArcEvmTransaction('step_up_required');
  await harness.exportEd25519Key();
  await harness.exportEcdsaKey();
});

test('a wallet of the old email sign-in unlocks and signs while the Gateway trusts an Auth Worker', async ({
  harness,
  context,
  page,
}) => {
  test.setTimeout(120_000);
  await harness.registerOldEmailOtpWallet();
  await harness.awaitNearReady();
  const walletId = await page.getByTestId('intended-e2e-page').getAttribute('data-wallet-id');
  if (!walletId) throw new Error('Registered wallet identity is missing');
  expect(walletId).not.toMatch(/^acct_/);
  await page.evaluate(async () => {
    await window.__seamsIntendedE2ELockWallet?.();
  });
  // The wallet asks for a code of the Auth Worker, which knows no account with this ID. The
  // Gateway answers with a code of its own.
  const asked: unknown[] = [];
  let challengeId = '';
  await context.route('**/wallet/email-otp/challenge', async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    asked.push(route.request().postDataJSON().codeSender);
    expect(body).not.toHaveProperty('proofChallenge');
    challengeId = body.challenge.challengeId;
    await route.fulfill({ response, json: body });
  });
  await page.getByLabel('Email wallet to unlock', { exact: true }).fill(walletId);
  await page.getByRole('button', { name: 'Request email code', exact: true }).click();
  const result = page.getByTestId('email-code-result');
  await expect(result).toHaveText('Code requested');
  expect(asked).toEqual(['auth_worker']);
  const code = await page.evaluate(
    async (input) => await window.__seamsIntendedE2EReadEmailOtpCode?.(input),
    { kind: 'challenge', walletId, challengeId } as const,
  );
  await page.getByLabel('Email unlock code', { exact: true }).fill(String(code));
  await page.getByRole('button', { name: 'Unlock with email code', exact: true }).click();
  await expect(result).toHaveAttribute('data-state', 'unlocked', { timeout: 60_000 });
  await harness.signArcEvmTransaction('post_unlock');
  await harness.signNearTransaction('post_unlock');
});
