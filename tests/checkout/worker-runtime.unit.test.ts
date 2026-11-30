import { expect, test } from '@playwright/test';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import path from 'node:path';
import { signTimestamped } from '../../packages/checkout/src/shared/signature';
import { applyMigrations, ORDER } from './harness';

const root = path.resolve(import.meta.dirname, '../..');
const ORIGIN = 'https://checkout.example.test';
const SHOP = 'https://shop.example.test';
const ENVIRONMENT = 'env-1';
const OPERATOR = 'operator-token-of-at-least-32-characters';
const KEY = 'A'.repeat(43);

// The other tests run the Worker in Node. This one runs the built entry in workerd, because the
// two differ: workerd refuses a `fetch` that is called as a method of another object.
test('the built service pays an order in the Workers runtime, up to the event for the merchant', async () => {
  const bundle = await build({
    entryPoints: [path.join(root, 'packages/host/src/checkout-worker.ts')],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    tsconfig: path.join(root, 'packages/host/tsconfig.json'),
  });
  const outbound: string[] = [];
  let status = 'requires_payment_method';
  let attempt = '';
  const runtime = new Miniflare({
    modules: true,
    script: bundle.outputFiles[0]!.text,
    compatibilityDate: '2026-04-17',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['CHECKOUT_DB'],
    bindings: {
      WALLET_LOCAL_DEPLOYMENT_JSON: JSON.stringify({
        credential: {
          apiKeyId: 'k',
          publishableKey: 'pk_shop',
          secretKey: 'sk_shop',
          allowedOrigins: [SHOP],
          scopes: ['wallets.read'],
        },
        deployment: {
          orgId: 'o',
          projectId: 'p',
          environmentId: ENVIRONMENT,
          environmentKey: 'test',
          signingRootVersion: 'v1',
        },
        tenantRoot: { identityDigestB64u: KEY, custodyLineageB64u: KEY, signingRootId: 'r' },
      }),
      CHECKOUT_ORIGIN: ORIGIN,
      CHECKOUT_CLIENT_TOKEN_KEY: 'client-token-key-of-at-least-32-characters',
      CHECKOUT_EVENTS_KEY: KEY,
      CHECKOUT_RAIL_KEYS_JSON: JSON.stringify({ stripe: KEY }),
      CHECKOUT_OPERATOR_TOKEN: OPERATOR,
    },
    async outboundService(request: { url: string; text(): Promise<string> }) {
      outbound.push(request.url);
      if (request.url.startsWith(SHOP)) return new Response(null, { status: 200 });
      attempt ||= new URLSearchParams(await request.text()).get('metadata[seams_attempt]') ?? '';
      return Response.json({
        id: 'pi_1',
        client_secret: 'pi_1_secret',
        status,
        amount_received: status === 'succeeded' ? 4600 : 0,
        currency: 'jpy',
        metadata: { seams_attempt: attempt, seams_method: 'card' },
      });
    },
  } as never);
  try {
    await applyMigrations(await runtime.getD1Database('CHECKOUT_DB'));
    const call = async (
      method: string,
      url: string,
      bearer: string,
      body?: unknown,
      headers = {},
    ) => {
      const response = await runtime.dispatchFetch(`${ORIGIN}${url}`, {
        method,
        headers: { authorization: `Bearer ${bearer}`, ...headers },
        ...(body === undefined
          ? {}
          : { body: typeof body === 'string' ? body : JSON.stringify(body) }),
      });
      return { status: response.status, body: (await response.json()) as Record<string, string> };
    };
    const project = `/checkout/projects/${ENVIRONMENT}`;
    await call('PUT', project, OPERATOR, {
      routing: { card: 'stripe' },
      eventUrl: `${SHOP}/events`,
      configVersion: 0,
    });
    const account = {
      publishableKey: 'pk_test_1',
      restrictedKey: 'rk_test_1',
      webhookSecret: 'whsec_1',
    };
    expect((await call('PUT', `${project}/rails/stripe`, OPERATOR, account)).status).toBe(200);
    const order = (await call('POST', '/checkout/orders', 'sk_shop', ORDER)).body;
    const frame = {
      'seams-publishable-key': 'pk_shop',
      'seams-parent-origin': SHOP,
      'seams-environment-id': ENVIRONMENT,
    };
    const started = await call(
      'POST',
      '/checkout/attempts',
      order.clientToken!,
      { method: 'card' },
      frame,
    );
    expect(started, JSON.stringify(started.body)).toMatchObject({
      status: 201,
      body: { state: 'created' },
    });

    status = 'succeeded';
    const event = JSON.stringify({
      type: 'payment_intent.succeeded',
      data: { object: { id: 'pi_1', metadata: { seams_attempt: attempt } } },
    });
    const signature = await signTimestamped('whsec_1', event, Date.now());
    const hook = await call('POST', `/checkout/webhooks/stripe/${ENVIRONMENT}`, '', event, {
      'stripe-signature': signature,
    });
    expect(hook.status).toBe(200);
    expect((await call('GET', `/checkout/orders/${order.id}`, 'sk_shop')).body.state).toBe('paid');
    await expect.poll(() => outbound).toContain(`${SHOP}/events`);
  } finally {
    await runtime.dispose();
  }
});
