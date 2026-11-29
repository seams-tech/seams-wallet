import { expect, test } from '@playwright/test';
import { forgetReplacedRegistration } from '../../packages/mpc-wallet/src/SeamsWeb/operations/registration/pendingEcdsaRegistrationRecovery';

// A refused replay of a pending registration deletes its rows only when another setup replaced it.
// An expired setup (`invalid_grant`) can be a committed wallet whose answer was lost: its rows hold
// the only copy of the ECDSA material, so they stay. This test touches no IndexedDB, so a deletion
// would fail here.
test('a refused replay keeps its pending rows, unless another setup replaced it', async () => {
  for (const code of ['invalid_grant', 'registration_expired', 'registration_used', 'not_found']) {
    expect(await forgetReplacedRegistration('wrc_refused', { code })).toBe(false);
  }
  expect(await forgetReplacedRegistration('wrc_refused', new Error('network'))).toBe(false);
});
