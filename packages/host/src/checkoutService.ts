import { resolveSourceIpFromFetchHeaders } from '@shared/utils/requestHeaders';
import { isPlainObject } from '@shared/utils/validation';
import { parseAuthJwks, verifyProofStatement } from '../../auth/src/proofs/tokens';
import {
  CHECKOUT_FRAME_HTML,
  CHECKOUT_FRAME_SCRIPT,
  checkoutFrameCsp,
} from '../../checkout/src/frame/document';
import { hmacSha256Hex, timingSafeEqual } from '../../checkout/src/shared/signature';
import type { D1 } from '../../checkout/src/worker/d1';
import type { CheckoutProofCheck } from '../../checkout/src/worker/identity';
import { createCheckoutWorker, type CheckoutCredentials } from '../../checkout/src/worker/index';
import { komojuRail } from '../../checkout/src/worker/rails/komoju';
import type { RailModule } from '../../checkout/src/worker/rails/rail';
import { stripeRail } from '../../checkout/src/worker/rails/stripe';
import {
  createStaticWalletConsoleBindingV1,
  parseStaticWalletConsoleBindingConfigV1,
} from './credentials/staticWalletConsoleBinding';
import {
  createWalletConsoleOpsClient,
  type WalletConsoleServiceBinding,
} from './credentials/walletConsoleOpsClient';

// The checkout service: the checkout Worker and the checkout origin, from the folder of the
// checkout module. The checkout project of a request is the Seams project environment of its
// key. The operator deploys it with its own D1 database; the key store is the Wallet Console
// service binding, or a static configuration for a deployment with one environment.

export interface CheckoutServiceEnv {
  readonly CHECKOUT_DB: D1;
  readonly WALLET_CONSOLE?: WalletConsoleServiceBinding;
  /** The static deployment configuration, when no Console is bound. */
  readonly WALLET_LOCAL_DEPLOYMENT_JSON?: string;
  /** The public origin of this Worker: it serves the frame and the checkout routes. */
  readonly CHECKOUT_ORIGIN: string;
  /** Secret: the key of the client tokens of the orders, 32 characters or more. */
  readonly CHECKOUT_CLIENT_TOKEN_KEY: string;
  /** Secret: 32 bytes, base64url. It seals the secret of each project's order events. */
  readonly CHECKOUT_EVENTS_KEY: string;
  /**
   * Secret: one encryption key (32 bytes, base64url) for each rail that this deployment loads,
   * as JSON: `{ "stripe": "...", "komoju": "..." }`. A rail with no key is not loaded.
   */
  readonly CHECKOUT_RAIL_KEYS_JSON: string;
  /** Secret: the credential of the operator's Console for the project routes. */
  readonly CHECKOUT_OPERATOR_TOKEN: string;
  /**
   * The pages that can embed the checkout frame, separated by spaces, for the
   * `frame-ancestors` directive. Each request also checks the page against its project.
   */
  readonly CHECKOUT_FRAME_ANCESTORS?: string;
}

const RAILS: readonly RailModule[] = [stripeRail, komojuRail];
const MIN_SECRET_LENGTH = 32;

function requireVariable(env: CheckoutServiceEnv, name: keyof CheckoutServiceEnv): string {
  const value = env[name];
  if (typeof value !== 'string' || !value.trim()) throw new Error(`${name} is required`);
  return value.trim();
}

function railKeys(json: string): Record<string, string> {
  const parsed: unknown = JSON.parse(json);
  if (!isPlainObject(parsed)) throw new Error('CHECKOUT_RAIL_KEYS_JSON must be an object');
  const keys: Record<string, string> = {};
  for (const [rail, key] of Object.entries(parsed)) {
    if (typeof key !== 'string' || !RAILS.some((module) => module.id === rail)) {
      throw new Error(`CHECKOUT_RAIL_KEYS_JSON has no rail ${rail}, or its key is not text`);
    }
    keys[rail] = key;
  }
  return keys;
}

/**
 * The check of a one-tap proof: a Seams Auth statement for the audience `checkout`. The Auth
 * Worker issues it when `AUTH_AUDIENCES_JSON` names the audience `checkout`.
 */
export const checkoutProofCheck: CheckoutProofCheck = async (statement, check) => {
  const jwks = parseAuthJwks(check.jwks);
  if (!jwks) return null;
  const verified = await verifyProofStatement(statement, {
    jwks,
    issuer: check.issuer,
    audience: 'checkout',
    challenge: check.challenge,
    nowMs: Date.now(),
  });
  return verified.ok ? { subject: verified.accountId } : null;
};

/** The credential checks of the checkout, with the operator's key store. */
function checkoutCredentials(env: CheckoutServiceEnv): CheckoutCredentials {
  const console =
    env.WALLET_CONSOLE ??
    createStaticWalletConsoleBindingV1(
      parseStaticWalletConsoleBindingConfigV1(
        JSON.parse(requireVariable(env, 'WALLET_LOCAL_DEPLOYMENT_JSON')),
      ),
    );
  const keyStore = createWalletConsoleOpsClient(console);
  const operatorToken = requireVariable(env, 'CHECKOUT_OPERATOR_TOKEN');
  if (operatorToken.length < MIN_SECRET_LENGTH)
    throw new Error('CHECKOUT_OPERATOR_TOKEN is too short');
  return {
    async secretKey(key, request) {
      if (!key) return null;
      const sourceIp = resolveSourceIpFromFetchHeaders(request.headers);
      // A secret key of the project gives the checkout routes. The key store has no checkout
      // scope yet, so the check asks for no scope.
      const result = await keyStore.apiKeyAuth.authenticate({
        secret: key,
        endpoint: 'checkout',
        requiredScopes: [],
        // A key with an address list is refused from each other address, and without one.
        ...(sourceIp ? { sourceIp } : {}),
      });
      return result.ok ? { projectId: result.principal.environmentId } : null;
    },
    async publishableKey(key, origin, environmentId) {
      if (!key || !origin || !environmentId) return null;
      const result = await keyStore.publishableKeyAuth.authenticate({
        secret: key,
        origin,
        environmentId,
      });
      return result.ok ? { projectId: result.principal.environmentId } : null;
    },
    async operator(request) {
      const header = request.headers.get('authorization') ?? '';
      // A comparison of two MACs takes the same time for each wrong token.
      const [given, expected] = await Promise.all([
        hmacSha256Hex(operatorToken, header),
        hmacSha256Hex(operatorToken, `Bearer ${operatorToken}`),
      ]);
      return timingSafeEqual(given, expected);
    },
  };
}

export type CheckoutService = {
  fetch(request: Request, waitUntil?: (work: Promise<unknown>) => void): Promise<Response>;
  scheduled(): Promise<void>;
};

/**
 * The checkout service from its bindings and variables. Each path under `/checkout/` is a route
 * of the checkout Worker. Each other path is the frame document, with its policy; the script of
 * the frame is a static asset beside it (`pnpm build:checkout-origin`).
 */
export function createCheckoutService(
  env: CheckoutServiceEnv,
  fetcher: typeof fetch = fetch,
): CheckoutService {
  const keys = railKeys(requireVariable(env, 'CHECKOUT_RAIL_KEYS_JSON'));
  const clientTokenKey = requireVariable(env, 'CHECKOUT_CLIENT_TOKEN_KEY');
  if (clientTokenKey.length < MIN_SECRET_LENGTH)
    throw new Error('CHECKOUT_CLIENT_TOKEN_KEY is too short');
  const worker = createCheckoutWorker({
    db: env.CHECKOUT_DB,
    rails: RAILS.filter((rail) => keys[rail.id]),
    keys: {
      clientToken: clientTokenKey,
      events: requireVariable(env, 'CHECKOUT_EVENTS_KEY'),
      rails: keys,
    },
    credentials: checkoutCredentials(env),
    checkoutOrigin: new URL(requireVariable(env, 'CHECKOUT_ORIGIN')).origin,
    fetch: fetcher,
    proofs: checkoutProofCheck,
  });
  const ancestors = (env.CHECKOUT_FRAME_ANCESTORS ?? '').split(/\s+/).filter(Boolean);
  return {
    async fetch(request, waitUntil) {
      const { pathname } = new URL(request.url);
      if (pathname.startsWith('/checkout/')) return await worker.fetch(request, waitUntil);
      if (pathname === `/${CHECKOUT_FRAME_SCRIPT}`)
        return new Response('Not found', { status: 404 });
      return new Response(CHECKOUT_FRAME_HTML, {
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': checkoutFrameCsp(ancestors),
          'cache-control': 'no-cache',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
        },
      });
    },
    scheduled: () => worker.scheduled(),
  };
}
