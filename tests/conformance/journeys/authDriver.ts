import {
  expect,
  type Browser,
  type BrowserContext,
  type FrameLocator,
  type Page,
} from '@playwright/test';
import type { IntendedBehaviourHarness } from '../../e2e/intended-behaviours/harness';
import type { ConformanceDevice, ConformanceMethod, ConformanceMethodRole } from './driver';
import { SeamsWebDevice } from './seamsWebDriver';

/**
 * The driver for a deployment with an Auth Worker. The account and its methods are in Seams Auth,
 * and the wallet takes its proofs from there. A recovery and a linked device make a method in the
 * wallet, and the Auth Worker asks the wallet server about it.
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

async function accountMethods(accountId: string): Promise<readonly string[]> {
  return (await callAuth<{ methodIds: string[] }>('/test/methods', { accountId })).methodIds;
}

class AuthDevice extends SeamsWebDevice {
  private recovered = false;
  private accountId = '';
  private signedInWith: ConformanceMethod = 'passkey';

  constructor(
    harness: IntendedBehaviourHarness,
    browser: Browser,
    /** The requests of this browser that carry an email code or its statement. */
    private readonly emailProofs: readonly string[],
    private readonly auth: AppAuth,
    /** What the requests of this browser that give the wallet a method prove. */
    private readonly methodProofs: readonly string[],
  ) {
    super(harness, browser, 'post_registration');
  }

  override async register(method: ConformanceMethod): Promise<void> {
    // The account and its method are made in auth. The wallet is created for that account.
    this.accountId = await this.auth.signUp(method);
    this.harness.useAccountWallet(this.accountId);
    this.harness.accountUnlock = true;
    this.signedInWith = method;
    await super.register(method);
    // The Gateway got the proof of the account, and no new method.
    expect(new Set(this.methodProofs)).toEqual(new Set(['account']));
    expect(await accountMethods(this.accountId)).toHaveLength(1);
  }

  override async addMethod(method: ConformanceMethod): Promise<void> {
    // A recovered browser has no login session, and the account has the address already.
    if (!this.recovered) await this.giveMethodFromAuth(method);
    await this.expectNewAccountMethod(() => super.addMethod(method), this.recovered ? 1 : 0);
    if (!this.recovered) expect(new Set(this.methodProofs)).toEqual(new Set(['account']));
  }

  /** The wallet made a method, and it is also a method of the account. */
  private async expectNewAccountMethod(step: () => Promise<void>, count: number): Promise<void> {
    const before = (await accountMethods(this.accountId)).length;
    await step();
    await expect
      .poll(async () => (await accountMethods(this.accountId)).length)
      .toBe(before + count);
  }

  override async linkNewDevice(): Promise<ConformanceDevice> {
    let linked: ConformanceDevice | null = null;
    await this.expectNewAccountMethod(async () => {
      linked = await super.linkNewDevice();
    }, 1);
    if (!linked) throw new Error('The device is not linked');
    return linked;
  }

  /** The account gets the method in auth first, and the wallet adds that method. */
  private async giveMethodFromAuth(method: ConformanceMethod): Promise<void> {
    const methodId = await this.auth.addMethod(method);
    await this.auth.page().evaluate((id) => {
      globalThis.intendedAccountMethodId = id;
    }, methodId);
  }

  override async unlock(method: ConformanceMethod, role: ConformanceMethodRole): Promise<void> {
    if (method !== this.signedInWith && !this.recovered) {
      await this.auth.signIn(method);
      this.signedInWith = method;
    }
    const before = this.emailProofs.length;
    await super.unlock(method, role);
    if (method !== 'email_otp') return;
    // The Auth Worker checked the code, and the Gateway got only the statement. The wallet took
    // its method from the account, so Google proves nothing.
    // A recovered browser has no login session, and it still finds its wallet with Google.
    const google = this.recovered ? ['Google'] : [];
    expect(this.emailProofs.slice(before)).toEqual([
      ...google,
      'statement',
      'release with a grant',
    ]);
  }

  override async signInOnEmptyBrowser(): Promise<void> {
    // The browser has no login session and no wallet. The account restores both.
    await this.harness.syncPasskeyWalletFromEmptyStorage(() => this.auth.signInOnEmptyPage());
    this.stage = 'post_unlock';
  }

  /** The wallet keeps its last method also when the Auth Worker asks to remove it. */
  override async expectLastMethodKept(): Promise<void> {
    await super.expectLastMethodKept();
    // The owner removed one of the two methods, and the wallet agrees to that removal again.
    expect(await callAuth('/test/removal-notices', { accountId: this.accountId })).toEqual({
      statuses: [200, 409],
    });
  }

  override async recoverOnEmptyBrowser(): Promise<void> {
    this.harness.accountUnlock = false;
    await this.expectNewAccountMethod(() => super.recoverOnEmptyBrowser(), 1);
    this.recovered = true;
    // The recovered passkey signs in to the account. The browser had no login session.
    await this.auth.signIn('passkey');
  }
}

/** The auth client of an app page. The account origin is the Wallet origin. */
class AppAuth {
  constructor(
    private readonly context: BrowserContext,
    private readonly email: string,
  ) {}

  page(): Page {
    const page = this.context.pages()[0];
    if (!page) throw new Error('The browser has no page');
    return page;
  }

  /** The user opens the auth menu and makes an account with a passkey or an email code. */
  async signUp(method: ConformanceMethod): Promise<string> {
    await this.page().goto(`${APP_ORIGIN}/__storage-reset`);
    const signIn = this.page().evaluate(async (app) => {
      const { createSeamsAuth, passkey, emailCode } = await import(app.client);
      const auth = createSeamsAuth({ ...app.config, methods: [passkey(), emailCode()] });
      const failed = new Promise((_resolve, reject) => {
        const report = (event: Event) =>
          reject(new Error(JSON.stringify((event as CustomEvent).detail)));
        window.addEventListener('seams:auth-error', report);
      });
      await Promise.race([auth.signIn(), failed]);
      return String((await auth.session())?.accountId ?? '');
    }, APP_AUTH);
    const [accountId] = await Promise.all([signIn, enterMethod(this.menu(), method, this.email)]);
    expect(accountId).not.toBe('');
    return accountId;
  }

  async signInOnEmptyPage(): Promise<void> {
    await this.page().goto(`${APP_ORIGIN}/__storage-reset`);
    await this.signIn('passkey');
  }

  /** The user signs in again, with a method that the account has. */
  async signIn(method: ConformanceMethod): Promise<void> {
    const signedIn = this.page().evaluate(async (app) => {
      const { createSeamsAuth, passkey, emailCode } = await import(app.client);
      const auth = createSeamsAuth({ ...app.config, methods: [passkey(), emailCode()] });
      await auth.signOut();
      const token = await auth.signIn();
      document.querySelector('iframe[src*="/account/"]')?.remove();
      return Boolean(token);
    }, APP_AUTH);
    const [done] = await Promise.all([
      signedIn,
      enterMethod(this.menu(), method, this.email, true),
    ]);
    expect(done).toBe(true);
  }

  /** The signed-in user adds a method to the account, and the answer is its ID. */
  async addMethod(method: ConformanceMethod): Promise<string> {
    const added = this.page().evaluate(
      async ({ app, kind }) => {
        const { createSeamsAuth, passkey, emailCode } = await import(app.client);
        const auth = createSeamsAuth({ ...app.config, methods: [passkey(), emailCode()] });
        const { methods: before } = await auth.methods.list();
        const result = await auth.methods.add({ method: kind });
        const known = new Set(before.map((known: { id: string }) => known.id));
        const id = result.methods?.find((found: { id: string }) => !known.has(found.id))?.id;
        if (!id) throw new Error(JSON.stringify(result));
        // The harness looks for the wallet's prompt in the last frame of the page.
        document.querySelector('iframe[src*="/account/"]')?.remove();
        return String(id);
      },
      { app: APP_AUTH, kind: method === 'passkey' ? 'passkey' : 'email_code' },
    );
    const [id] = await Promise.all([added, enterMethod(this.menu(), method, this.email)]);
    return id;
  }

  private menu(): FrameLocator {
    return this.page().frameLocator('iframe[src*="/account/"]');
  }
}

const APP_AUTH = {
  client: `${WALLET_ORIGIN}/account/auth-client.js`,
  config: {
    accountOrigin: WALLET_ORIGIN,
    publishableKey: 'pk_local',
    environmentId: 'local-smoke-project:dev',
  },
};

async function enterMethod(
  menu: FrameLocator,
  method: ConformanceMethod,
  email: string,
  existing = false,
): Promise<void> {
  const step = { timeout: 20_000 };
  if (method === 'passkey') {
    const name = existing
      ? 'Continue with a passkey'
      : /Create an account with a passkey|Add a passkey/;
    return await menu.getByRole('button', { name }).click(step);
  }
  await menu.getByLabel('Email address').fill(email, step);
  await menu.getByRole('button', { name: 'Continue with email' }).click(step);
  const codeField = menu.getByLabel('6-digit code');
  await codeField.waitFor(step);
  const { code } = await callAuth<{ code: string | null }>('/test/code', { email });
  await codeField.fill(code ?? '', step);
  await menu.getByRole('button', { name: 'Continue', exact: true }).click(step);
}

/** What a request that gives the wallet a method proves, or null for another request. */
function methodProofOf(body: string | null): string | null {
  if (body?.includes('"accountProof":')) return 'account';
  return /"(webauthn_registration|webauthnRegistration|emailOtpRegistrationProof)":/.test(
    body ?? '',
  )
    ? 'new method'
    : null;
}

/** What a request of an email unlock proves, or null for another request. */
function emailProofOf(url: string, body: string | null): string | null {
  const { pathname } = new URL(url);
  if (pathname === '/wallet/email-otp/statement') return 'statement';
  if (pathname === '/auth/google/verify') return 'Google';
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
  const methodProofs: string[] = [];
  context.on('request', (request) => {
    if (request.method() !== 'POST') return;
    const proof = emailProofOf(request.url(), request.postData());
    if (proof) emailProofs.push(proof);
    const founding = methodProofOf(request.postData());
    if (founding) methodProofs.push(founding);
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
  const auth = new AppAuth(context, harness.emailAddress());
  return new AuthDevice(harness, browser, emailProofs, auth, methodProofs);
}
