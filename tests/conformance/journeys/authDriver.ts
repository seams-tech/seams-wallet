import { expect, type Browser, type BrowserContext, type FrameLocator } from '@playwright/test';
import type { IntendedBehaviourHarness } from '../../e2e/intended-behaviours/harness';
import type { ConformanceMethod, ConformanceMethodRole } from './driver';
import { SeamsWebDevice } from './seamsWebDriver';

/**
 * The driver for a deployment with an Auth Worker. The wallet takes its proofs from Seams Auth.
 * Each step that still makes a method in the wallet copies the method to auth, as the migration
 * does, so the step that follows can prove it there.
 */
const APP_ORIGIN = new URL(process.env.SEAMS_INTENDED_APP_URL || 'http://localhost:4201').origin;
const WALLET_ORIGIN = process.env.SEAMS_INTENDED_WALLET_ORIGIN || 'http://localhost:4202';
const AUTH_URL = process.env.SEAMS_INTENDED_AUTH_URL || 'http://localhost:4210';

async function callAuth<Body>(path: string, body: object = {}): Promise<Body> {
  const response = await fetch(`${AUTH_URL}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  return (await response.json()) as Body;
}

async function copyMethodsToAuth(): Promise<void> {
  const report = await callAuth<{ complete: boolean; emailMethodsWithoutAddress: string[] }>(
    '/test/copy-wallet-methods',
  );
  expect(report.complete).toBe(true);
  expect(report.emailMethodsWithoutAddress).toEqual([]);
}

class AuthDevice extends SeamsWebDevice {
  constructor(
    harness: IntendedBehaviourHarness,
    browser: Browser,
    /** The requests of this browser that carry an email code or its statement. */
    private readonly emailProofs: readonly string[],
    private readonly walletId: () => Promise<string | null>,
    private readonly signUp: (method: ConformanceMethod) => Promise<string>,
    /** What the requests of this browser that found a wallet prove. */
    private readonly foundingProofs: readonly string[],
  ) {
    super(harness, browser, 'post_registration');
  }

  override async register(method: ConformanceMethod): Promise<void> {
    // The account and its method are made in auth. The wallet is created for that account.
    this.harness.useAccountWallet(await this.signUp(method));
    await super.register(method);
    // The Gateway got the proof of the account, and no new method.
    expect(new Set(this.foundingProofs)).toEqual(new Set(['account']));
    await copyMethodsToAuth();
  }

  override async addMethod(method: ConformanceMethod): Promise<void> {
    await super.addMethod(method);
    await copyMethodsToAuth();
  }

  override async unlock(method: ConformanceMethod, role: ConformanceMethodRole): Promise<void> {
    const before = this.emailProofs.length;
    await super.unlock(method, role);
    if (method !== 'email_otp') return;
    // The Auth Worker checked the code, and the Gateway got only the statement.
    expect(this.emailProofs.slice(before)).toEqual(['statement', 'release with a grant']);
  }

  /** The wallet keeps its last method also when the Auth Worker asks to remove it. */
  override async expectLastMethodKept(): Promise<void> {
    await super.expectLastMethodKept();
    // The owner removed one of the two methods, and the wallet agrees to that removal again.
    expect(await callAuth('/test/removal-notices', { accountId: await this.walletId() })).toEqual({
      statuses: [200, 409],
    });
  }

  override async recoverOnEmptyBrowser(): Promise<void> {
    await super.recoverOnEmptyBrowser();
    await copyMethodsToAuth();
  }
}

/**
 * The sign-up of an app: a page of the app origin opens the auth menu, and the user makes a
 * passkey or enters an email code there. The account origin is the Wallet origin.
 */
async function signUp(
  context: BrowserContext,
  method: ConformanceMethod,
  email: string,
): Promise<string> {
  const page = context.pages()[0];
  if (!page) throw new Error('The browser has no page');
  await page.goto(`${APP_ORIGIN}/__storage-reset`);
  const signIn = page.evaluate(
    async ({ accountOrigin, clientPath }) => {
      const { createSeamsAuth, passkey, emailCode } = await import(clientPath);
      const auth = createSeamsAuth({
        accountOrigin,
        publishableKey: 'pk_local',
        environmentId: 'local-smoke-project:dev',
        methods: [passkey(), emailCode()],
      });
      const failed = new Promise((_resolve, reject) => {
        const report = (event: Event) =>
          reject(new Error(JSON.stringify((event as CustomEvent).detail)));
        window.addEventListener('seams:auth-error', report);
      });
      await Promise.race([auth.signIn(), failed]);
      return String((await auth.session())?.accountId ?? '');
    },
    { accountOrigin: WALLET_ORIGIN, clientPath: `${WALLET_ORIGIN}/account/auth-client.js` },
  );
  const [accountId] = await Promise.all([
    signIn,
    enterMethod(page.frameLocator('iframe'), method, email),
  ]);
  expect(accountId).not.toBe('');
  return accountId;
}

async function enterMethod(
  menu: FrameLocator,
  method: ConformanceMethod,
  email: string,
): Promise<void> {
  const step = { timeout: 20_000 };
  if (method === 'passkey') {
    return await menu.getByRole('button', { name: 'Create an account with a passkey' }).click(step);
  }
  await menu.getByLabel('Email address').fill(email, step);
  await menu.getByRole('button', { name: 'Continue with email' }).click(step);
  const codeField = menu.getByLabel('6-digit code');
  await codeField.waitFor(step);
  const { code } = await callAuth<{ code: string | null }>('/test/code', { email });
  await codeField.fill(code ?? '', step);
  await menu.getByRole('button', { name: 'Continue', exact: true }).click(step);
}

/** What a request that founds a wallet proves, or null for another request. */
function foundingProofOf(body: string | null): string | null {
  if (body?.includes('"accountProof":')) return 'account';
  return body?.includes('"webauthn_registration":') ? 'new passkey' : null;
}

/** What a request of an email unlock proves, or null for another request. */
function emailProofOf(url: string, body: string | null): string | null {
  const { pathname } = new URL(url);
  if (pathname === '/wallet/email-otp/statement') return 'statement';
  if (pathname !== '/wallet/email-otp/factor-release') return null;
  const { kind } = JSON.parse(body ?? '{}') as { kind?: string };
  return kind === 'verified_grant' ? 'release with a grant' : 'release with a code';
}

export async function openAuthDevice(
  harness: IntendedBehaviourHarness,
  browser: Browser,
  context: BrowserContext,
): Promise<AuthDevice> {
  const emailProofs: string[] = [];
  const foundingProofs: string[] = [];
  context.on('request', (request) => {
    if (request.method() !== 'POST') return;
    const proof = emailProofOf(request.url(), request.postData());
    if (proof) emailProofs.push(proof);
    const founding = foundingProofOf(request.postData());
    if (founding) foundingProofs.push(founding);
  });
  // The test app reads each code from the Gateway's outbox. A code of the Auth Worker is in the
  // mailbox of the Auth Worker.
  await context.route('**/wallet/email-otp/dev/otp-outbox', async (route) => {
    const body = route.request().postDataJSON() as { challengeId?: string } | null;
    const { code } = body?.challengeId
      ? await callAuth<{ code: string | null }>('/test/code', { challenge: body.challengeId })
      : { code: null };
    if (!code) return await route.fallback();
    const response = await route.fetch();
    await route.fulfill({
      status: 200,
      headers: response.headers(),
      json: { ok: true, challengeId: body?.challengeId, otpCode: code },
    });
  });
  const walletId = async () =>
    (await context.pages()[0]?.getByTestId('intended-e2e-page').getAttribute('data-wallet-id')) ??
    null;
  return new AuthDevice(
    harness,
    browser,
    emailProofs,
    walletId,
    (method) => signUp(context, method, harness.emailAddress()),
    foundingProofs,
  );
}
