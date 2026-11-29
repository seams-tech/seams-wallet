import {
  assertIndependentNearRegistration,
  assertLateNearCompletionKeepsWalletLocked,
} from './registration-near-gate';
import { ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1 } from '@protocol/router-ab/routerAbEd25519Yao';
import { intendedTest as test } from './harness';
import { assertResumedNearRegistration } from './registration-near-resume';

test('Passkey unlock resumes a lost NEAR execution response after reload', async ({
  harness,
  context,
}) => {
  await assertResumedNearRegistration({
    harness,
    context,
    factor: 'passkey',
    path: ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1,
    interruption: 'lost_response',
  });
});

test('passkey late NEAR completion respects a lock from another tab', async ({
  harness,
  context,
}) => {
  await assertLateNearCompletionKeepsWalletLocked({
    harness,
    context,
    factor: 'passkey',
    lockSource: 'other_tab',
  });
});

test('a passkey PRF with leading zeroes restores NEAR signing after refresh', async ({
  harness,
  context,
}) => {
  // A deterministic factor exercises integer encoding in the real session-seal round trip.
  await context.addInitScript({
    content: `
    const originalExtensions = PublicKeyCredential.prototype.getClientExtensionResults;
    function extensionsWithLeadingZeroPrf() {
      const extensions = originalExtensions.call(this);
      const first = extensions.prf?.results?.first;
      if (first) new Uint8Array(first).fill(0, 0, 3);
      return extensions;
    }
    PublicKeyCredential.prototype.getClientExtensionResults = extensionsWithLeadingZeroPrf;
  `,
  });
  await harness.registerPasskeyWallet();
  await harness.awaitNearReady();
  await harness.signNearTransaction('post_registration');
  await harness.refreshPagePreservingWalletStorage();
  await harness.signNearTransactionAfterRefresh();
});

test('a setup that stopped in one browser before its proof leaves the account its wallet', async ({
  harness,
}) => {
  await harness.leavePasskeySetupUnfinished('/wallets/register/respond');
  await harness.useAnotherBrowserOfAccount();
  await harness.registerPasskeyWalletOfAccount();
  await harness.awaitNearReady();
  await harness.signNearTransaction('post_registration');
  await harness.signTempoTransaction('post_registration');
});

test('a setup with no NEAR key that stopped after its proof leaves the account its wallet', async ({
  harness,
}) => {
  await harness.leavePasskeySetupUnfinished(
    '/wallets/register/activate',
    'registerPasskeyEcdsaOnlyWallet',
  );
  await harness.useAnotherBrowserOfAccount();
  await harness.registerPasskeyWalletOfAccount();
  await harness.awaitNearReady();
  await harness.signNearTransaction('post_registration');
  await harness.signTempoTransaction('post_registration');
});

test('a setup with a NEAR key keeps the wallet of its account for the browser that has it', async ({
  harness,
}) => {
  await harness.leavePasskeySetupUnfinished('/wallets/register/activate');
  await harness.useAnotherBrowserOfAccount();
  await harness.assertAccountWalletIsHeld();
});

test('a terminal NEAR execution remains failed under fresh unlock authority while EVM signs', async ({
  harness,
}) => {
  await harness.assertMixedNearTerminalFailureSurvivesUnlock();
});

test('passkey NEAR completion preserves an exhausted EVM signing budget', async ({
  harness,
  context,
}) => {
  await assertIndependentNearRegistration({
    harness,
    context,
    factor: 'passkey',
    path: ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1,
    exhaustBudget: true,
  });
});
