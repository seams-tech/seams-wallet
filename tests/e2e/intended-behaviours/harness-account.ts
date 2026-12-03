import { expect, type BrowserContext, type FrameLocator, type Page } from '@playwright/test';

// The account of a harness browser: the real auth client, account frame and Auth Worker of the
// local system. An account has its methods in Seams Auth, and the wallet takes its proofs there.

export type AccountMethodKind = 'passkey' | 'email_otp';

const APP_ORIGIN = new URL(process.env.SEAMS_INTENDED_APP_URL || 'http://localhost:4201').origin;
const WALLET_ORIGIN = process.env.SEAMS_INTENDED_WALLET_ORIGIN || 'http://localhost:4202';
const AUTH_URL = process.env.SEAMS_INTENDED_AUTH_URL || 'http://localhost:4210';

const APP_AUTH = {
  client: `${WALLET_ORIGIN}/account/auth-client.js`,
  config: {
    accountOrigin: WALLET_ORIGIN,
    publishableKey: 'pk_local',
    environmentId: 'local-smoke-project:dev',
  },
};

/** A test route of the Auth Worker of the local system. */
export async function callAuth<Body>(path: string, body: object = {}): Promise<Body> {
  const response = await fetch(`${AUTH_URL}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  return (await response.json()) as Body;
}

/** The auth client of an app page. The account origin is the Wallet origin. */
export class HarnessAccount {
  constructor(
    private readonly page: Page,
    private readonly email: () => string,
  ) {}

  /** The user opens the auth menu and makes an account with a passkey or an email code. */
  async signUp(method: AccountMethodKind): Promise<string> {
    await this.openBlankAppPage();
    const signIn = this.page.evaluate(async (app) => {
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
    const entered = this.enterMethod(method, false);
    const [accountId] = await Promise.all([signIn, entered]);
    expect(accountId).not.toBe('');
    return accountId;
  }

  /** The user signs in again, with a method that the account has. */
  async signIn(method: AccountMethodKind): Promise<void> {
    await this.openBlankAppPage();
    const signedIn = this.page.evaluate(async (app) => {
      const { createSeamsAuth, passkey, emailCode } = await import(app.client);
      const auth = createSeamsAuth({ ...app.config, methods: [passkey(), emailCode()] });
      await auth.signOut();
      const token = await auth.signIn();
      document.querySelector('iframe[src*="/account/"]')?.remove();
      return Boolean(token);
    }, APP_AUTH);
    const [done] = await Promise.all([signedIn, this.enterMethod(method, true)]);
    expect(done).toBe(true);
  }

  /** The signed-in user adds a method to the account, and the answer is its ID. */
  async addMethod(method: AccountMethodKind): Promise<string> {
    const added = this.page.evaluate(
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
    const [id] = await Promise.all([added, this.enterMethod(method, false)]);
    return id;
  }

  async hasMethod(method: AccountMethodKind): Promise<boolean> {
    return (await this.methodIds(method)).length > 0;
  }

  /**
   * The user adds a method in the auth dialog that the app page opened. The answer is the ID of
   * the method, after the page closed the dialog.
   */
  async answerAddition(method: AccountMethodKind): Promise<string> {
    await this.enterMethod(method, false);
    await expect(this.page.locator('iframe[src*="/account/"]')).toHaveCount(0, {
      timeout: 30_000,
    });
    const [id, ...others] = await this.methodIds(method);
    expect(others).toEqual([]);
    return id;
  }

  private async methodIds(method: AccountMethodKind): Promise<string[]> {
    return await this.page.evaluate(
      async ({ app, kind }) => {
        const { createSeamsAuth, passkey, emailCode } = await import(app.client);
        const auth = createSeamsAuth({ ...app.config, methods: [passkey(), emailCode()] });
        const { methods } = await auth.methods.list();
        document.querySelector('iframe[src*="/account/"]')?.remove();
        return methods
          .filter((known: { method: string }) => known.method === kind)
          .map((known: { id: string }) => String(known.id));
      },
      { app: APP_AUTH, kind: method === 'passkey' ? 'passkey' : 'email_code' },
    );
  }

  private async openBlankAppPage(): Promise<void> {
    await this.page.goto(`${APP_ORIGIN}/__storage-reset`);
  }

  private menu(): FrameLocator {
    return this.page.frameLocator('iframe[src*="/account/"]');
  }

  private async enterMethod(method: AccountMethodKind, existing: boolean): Promise<void> {
    const menu = this.menu();
    const step = { timeout: 20_000 };
    if (method === 'passkey') {
      if (existing) {
        return await menu.getByRole('button', { name: 'Continue with a passkey' }).click(step);
      }
      // The sign-in menu opens on its sign-in view: its switch opens the view of a new account.
      const first = menu.getByRole('button', { name: /^(Create an account|Add a passkey)$/ });
      if ((await first.textContent(step)) === 'Add a passkey') return await first.click(step);
      await first.click(step);
      return await menu
        .getByRole('button', { name: 'Create an account with a passkey' })
        .click(step);
    }
    // The sign-in menu asks for the address in its next view. The menu of a new method asks at once.
    const field = menu.getByRole('textbox', { name: 'Email address' });
    const emailButton = menu.getByRole('button', { name: 'Continue with email' });
    await field.or(emailButton).first().waitFor(step);
    if (!(await field.isVisible())) await emailButton.click(step);
    await field.fill(this.email(), step);
    await menu.getByRole('button', { name: 'Send a code' }).click(step);
    const codeField = menu.getByLabel('6-digit code');
    await codeField.waitFor(step);
    const { code } = await callAuth<{ code: string | null }>('/test/code', { email: this.email() });
    await codeField.fill(code ?? '', step);
    await menu.getByRole('button', { name: 'Continue', exact: true }).click(step);
  }
}

/**
 * The test app reads each code from the Gateway's outbox. A code of the Auth Worker is in the
 * mailbox of the Auth Worker.
 */
export async function readAuthWorkerCodes(context: BrowserContext): Promise<void> {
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
}
