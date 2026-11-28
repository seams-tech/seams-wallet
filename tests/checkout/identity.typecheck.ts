// The object of `createSeamsAuth` satisfies `CheckoutIdentity`, so a shop passes it to the
// checkout as it is. Neither package imports the other: only this test names both.
import type { createSeamsAuth } from '../../packages/auth/src/client/index';
import type { CheckoutIdentity } from '../../packages/checkout/src/client/index';

export function checkoutIdentityOf(auth: ReturnType<typeof createSeamsAuth>): CheckoutIdentity {
  return auth;
}
