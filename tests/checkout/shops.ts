import type { Page } from '@playwright/test';
import type { CheckoutMethod, CustomerField } from '../../packages/checkout/src/shared/methods';
import { DECLINED_CARD, openShop } from './browser';
import { FakeProvider, fakeRail } from './fakeRail';
import { CHECKOUT_ORIGIN, openCheckout, type TestCheckout } from './harness';
import { IDENTITY, createIssuer, readProof } from './identityKeys';

type CardShop = {
  readonly order?: Record<string, unknown>;
  readonly fields?: readonly CustomerField[];
  readonly methods?: readonly CheckoutMethod[];
  readonly cardFields?: 'stripe' | 'komoju';
};

/** A shop whose methods are all of one provider. */
export async function cardShop(page: Page, options: CardShop = {}) {
  const { order = {}, fields = [], methods = ['card'], cardFields = 'stripe' } = options;
  const provider = new FakeProvider();
  const checkout = await openCheckout({
    rails: [fakeRail(provider, 'fake', methods, fields, cardFields)],
  });
  await checkout.setUp(Object.fromEntries(methods.map((method) => [method, 'fake'])));
  const violations = await openShop(page, { ...checkout, provider });
  return { checkout, provider, violations, order: (await checkout.createOrder(order)).body };
}

/** Cards on one rail and the Japanese methods on another: two providers in one page. */
export async function mixedShop(page: Page, fields: readonly CustomerField[] = []) {
  const japan = new FakeProvider();
  const cards = new FakeProvider();
  const checkout = await openCheckout({
    rails: [
      fakeRail(cards, 'fake', ['card']),
      fakeRail(japan, 'fake2', ['konbini', 'bank_transfer', 'paypay'], fields),
    ],
  });
  await checkout.setUp({ card: 'fake', konbini: 'fake2', bank_transfer: 'fake2', paypay: 'fake2' });
  await openShop(page, { ...checkout, provider: cards });
  // The wallet's page opens in a tab of its own, so the route is of the browser context.
  await page
    .context()
    .route('https://provider.example.test/**', (route) =>
      route.fulfill({ status: 200, contentType: 'text/html', body: '<h1>Provider page</h1>' }),
    );
  return { checkout, cards, japan, order: (await checkout.createOrder()).body };
}

/** A shop with a login. Alice can sign in, and she can have a saved card. */
export async function loginShop(
  page: Page,
  options: { order?: Record<string, unknown>; fields?: readonly CustomerField[] } = {},
) {
  const issuer = await createIssuer();
  const provider = new FakeProvider();
  const checkout = await openCheckout({
    rails: [fakeRail(provider, 'fake', ['card'], options.fields)],
    fetch: (url) => issuer.serve(url),
    proofs: readProof,
  });
  await checkout.setUp({ card: 'fake' }, undefined, { identity: IDENTITY });
  await openShop(page, { ...checkout, provider });
  const login = await issuer.loginToken('alice', checkout.clock.nowMs);
  // The page's login: the test signs each token and proof in Node.
  await page.exposeFunction('signProof', (challenge: string) =>
    issuer.proof('alice', challenge, checkout.clock.nowMs),
  );
  await page.exposeFunction('signToken', () => issuer.loginToken('alice', checkout.clock.nowMs));
  /** The login of the page: `signedIn` from the start, or after the sign-in. */
  const useLogin = (signedIn: boolean) =>
    page.evaluate((start) => {
      type Node = { signProof(challenge: string): Promise<string>; signToken(): Promise<string> };
      const { signProof, signToken } = globalThis as unknown as Node;
      const seen = { signIns: 0, proofs: 0, signedIn: start };
      globalThis.loginSeen = seen;
      (globalThis as Record<string, unknown>).testIdentity = {
        token: async () => (seen.signedIn ? await signToken() : null),
        async signIn() {
          seen.signIns += 1;
          seen.signedIn = true;
          return await signToken();
        },
        async prove({ challenge }: { challenge: string }) {
          seen.proofs += 1;
          return { kind: 'proved', statement: await signProof(challenge) };
        },
      };
    }, signedIn);
  /** Alice pays an order and saves the card. */
  async function saveCard(): Promise<void> {
    const { body } = await checkout.createOrder({ reference: 'first' });
    const details = { email: 'alice@example.com' };
    await checkout.start(body.clientToken, { method: 'card', saveMethod: true, details }, login);
    provider.pay(provider.last.ref);
    await checkout.webhook(provider.last.ref, 'fake', provider);
  }
  const order = async () =>
    (await checkout.createOrder({ reference: 'the-order', ...options.order })).body;
  return { checkout, provider, issuer, login, useLogin, saveCard, order };
}

/**
 * The provider answers the browser at once, as a real one does, and the Worker gets its webhook
 * only when the test sends it.
 */
export async function lateWebhooks(page: Page, provider: FakeProvider): Promise<void> {
  let refusals = 0;
  function declines(ref: string, card: string): boolean {
    const payment = provider.payments.get(ref)!;
    const declined = card === DECLINED_CARD;
    if (!declined) provider.pay(ref);
    const message = 'Your card was declined.';
    payment.failure = declined ? { code: 'card_declined', message, id: `ch_${++refusals}` } : null;
    return declined;
  }
  const serve = (url: string, answer: (ref: string, card: string) => object) =>
    page.route(url, (route) => {
      const { clientSecret, sessionId, card } = JSON.parse(route.request().postData() ?? '{}');
      const ref = sessionId ?? String(clientSecret).replace('_secret', '');
      return route.fulfill({
        contentType: 'application/json',
        headers: { 'access-control-allow-origin': '*' },
        body: JSON.stringify(answer(ref, card)),
      });
    });
  await serve('https://api.stripe.com/fake/confirm', (ref, card) =>
    declines(ref, card) ? { error: { message: 'Your card was declined.' } } : {},
  );
  await serve('https://komoju.com/fake/pay', (ref, card) =>
    declines(ref, card)
      ? { error: { message: 'KOMOJU declined the card.' } }
      : { redirect_url: `${CHECKOUT_ORIGIN}/return?session_id=${ref}` },
  );
}

/** Makes a limit of time of the page or the frame shorter, so that a test does not wait for it. */
export async function shortLimits(page: Page, limitMs: number): Promise<void> {
  await page.addInitScript((shortMs) => {
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    AbortSignal.timeout = (ms) => timeout(Math.min(ms, shortMs));
    const later = window.setTimeout.bind(window);
    // The limit for the first answer of the frame.
    window.setTimeout = ((work: () => void, ms?: number) =>
      later(work, ms === 15_000 ? shortMs : ms)) as typeof window.setTimeout;
  }, limitMs);
}

/** Delays the calls of one route before they reach the Worker: `plan[0]` ms for the first call. */
export async function slowCalls(page: Page, path: string, plan: readonly number[]): Promise<void> {
  const delays = [...plan];
  await page.route(`${CHECKOUT_ORIGIN}${path}`, async (route) => {
    const delay = delays.shift() ?? 0;
    if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
    await route.fallback();
  });
}

/** Each attempt of an order with its state, in the order of their starts. */
export async function attemptsOf(checkout: TestCheckout, orderId: string): Promise<string[]> {
  const { attempts } = await checkout.getOrder(orderId);
  return attempts.map((attempt) => `${attempt.method}:${attempt.state}`);
}
