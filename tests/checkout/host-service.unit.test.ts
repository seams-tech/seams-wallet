import { expect, test } from '@playwright/test';
import {
  generateTokenSigningJwk,
  importTokenSigner,
  issueProofStatement,
} from '../../packages/auth/src/proofs/tokens';
import {
  checkoutProofCheck,
  createCheckoutService,
  type CheckoutService,
} from '../../packages/host/src/checkoutService';
import { ORDER, openDatabase } from './harness';

const ORIGIN = 'https://checkout.example.test';
const SHOP = 'https://shop.example.test';
const ENVIRONMENT = 'env-test-1';
const OPERATOR = 'operator-token-of-at-least-32-characters';
const KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const DEPLOYMENT = {
  credential: {
    apiKeyId: 'key-1',
    publishableKey: 'pk_test_shop',
    secretKey: 'sk_test_shop',
    allowedOrigins: [SHOP],
    scopes: ['wallets.read'],
  },
  deployment: {
    orgId: 'org-1',
    projectId: 'project-1',
    environmentId: ENVIRONMENT,
    environmentKey: 'test',
    signingRootVersion: 'v1',
  },
  // The key store of the Wallet needs these. The checkout reads none of them.
  tenantRoot: {
    identityDigestB64u: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    custodyLineageB64u: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    signingRootId: 'root-1',
  },
};

let close: () => Promise<void>;
let service: CheckoutService;

function env(change: Record<string, unknown> = {}) {
  return {
    WALLET_LOCAL_DEPLOYMENT_JSON: JSON.stringify(DEPLOYMENT),
    CHECKOUT_ORIGIN: ORIGIN,
    CHECKOUT_CLIENT_TOKEN_KEY: 'client-token-key-of-at-least-32-characters',
    CHECKOUT_EVENTS_KEY: KEY,
    CHECKOUT_RAIL_KEYS_JSON: JSON.stringify({ stripe: KEY, komoju: KEY }),
    CHECKOUT_OPERATOR_TOKEN: OPERATOR,
    CHECKOUT_FRAME_ANCESTORS: SHOP,
    ...change,
  };
}

test.beforeEach(async () => {
  const opened = await openDatabase();
  close = opened.close;
  service = createCheckoutService({ CHECKOUT_DB: opened.db, ...env() } as never);
});
test.afterEach(async () => {
  await close();
});

const call = (path: string, init: RequestInit = {}) =>
  service.fetch(new Request(`${ORIGIN}${path}`, init));
const json = (body: unknown) => JSON.stringify(body);

test.describe('the checkout service of the host', () => {
  test('the frame document has the policy with the configured pages', async () => {
    const response = await call('/');
    expect(response.headers.get('content-type')).toContain('text/html');
    expect(response.headers.get('content-security-policy')).toContain(`frame-ancestors ${SHOP}`);
    expect(await response.text()).toContain('/checkout-frame.js');
    expect((await call('/return?session_id=x')).status).toBe(200);
  });

  test('the project is the environment of the key, checked by the key store', async () => {
    const operator = { authorization: `Bearer ${OPERATOR}` };
    expect(
      (
        await call(`/checkout/projects/${ENVIRONMENT}`, {
          method: 'PUT',
          body: json({ routing: {}, eventUrl: null, configVersion: 0 }),
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await call(`/checkout/projects/${ENVIRONMENT}`, {
          method: 'PUT',
          headers: { authorization: 'Bearer wrong' },
          body: json({ routing: {}, eventUrl: null, configVersion: 0 }),
        })
      ).status,
    ).toBe(401);
    const made = await call(`/checkout/projects/${ENVIRONMENT}`, {
      method: 'PUT',
      headers: operator,
      body: json({ routing: { card: 'stripe' }, eventUrl: null, configVersion: 0 }),
    });
    expect(made.status).toBe(200);

    const created = await call('/checkout/orders', {
      method: 'POST',
      headers: { authorization: 'Bearer sk_test_shop' },
      body: json(ORDER),
    });
    expect(created.status).toBe(201);
    const order = (await created.json()) as { clientToken: string };
    expect(
      (
        await call('/checkout/orders', {
          method: 'POST',
          headers: { authorization: 'Bearer sk_other' },
          body: json(ORDER),
        })
      ).status,
    ).toBe(401);

    const frame = {
      authorization: `Bearer ${order.clientToken}`,
      'seams-publishable-key': 'pk_test_shop',
      'seams-parent-origin': SHOP,
      'seams-environment-id': ENVIRONMENT,
    };
    expect((await call('/checkout/session', { headers: frame })).status).toBe(200);
    expect(
      (
        await call('/checkout/session', {
          headers: { ...frame, 'seams-parent-origin': 'https://evil.example' },
        })
      ).status,
    ).toBe(401);
    const { 'seams-environment-id': _missing, ...noEnvironment } = frame;
    expect((await call('/checkout/session', { headers: noEnvironment })).status).toBe(401);
  });

  test('a configuration with a short secret or an unknown rail is refused', async () => {
    const { db, close: closeOther } = await openDatabase();
    try {
      const bad = [
        { CHECKOUT_OPERATOR_TOKEN: 'short' },
        { CHECKOUT_CLIENT_TOKEN_KEY: 'short' },
        { CHECKOUT_RAIL_KEYS_JSON: JSON.stringify({ paypal: KEY }) },
        { CHECKOUT_ORIGIN: '' },
      ];
      for (const change of bad) {
        expect(
          () => createCheckoutService({ CHECKOUT_DB: db, ...env(change) } as never),
          JSON.stringify(change),
        ).toThrow();
      }
    } finally {
      await closeOther();
    }
  });

  test('the one-tap proof check accepts a Seams Auth statement for the checkout and this challenge only', async () => {
    const signer = await importTokenSigner(await generateTokenSigningJwk());
    const issuer = 'https://auth.example.test';
    const statement = (audience: string, challenge: string) =>
      issueProofStatement(signer, {
        issuer,
        nowMs: Date.now(),
        ttlMs: 300_000,
        accountId: 'account-1',
        methodId: 'method-1',
        method: 'passkey',
        factor: 'webauthn',
        audience,
        challenge,
        purpose: null,
        emailHashHex: null,
        passkey: null,
      });
    const check = { jwks: { keys: [signer.publicJwk] }, issuer, challenge: 'chk-1' };
    expect(await checkoutProofCheck(await statement('checkout', 'chk-1'), check)).toEqual({
      subject: 'account-1',
    });
    expect(await checkoutProofCheck(await statement('wallet', 'chk-1'), check)).toBeNull();
    expect(await checkoutProofCheck(await statement('checkout', 'chk-2'), check)).toBeNull();
    expect(
      await checkoutProofCheck(await statement('checkout', 'chk-1'), {
        ...check,
        issuer: 'https://other.example.test',
      }),
    ).toBeNull();
    expect(
      await checkoutProofCheck(await statement('checkout', 'chk-1'), {
        ...check,
        jwks: { keys: [] },
      }),
    ).toBeNull();
  });
});
