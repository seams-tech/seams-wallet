import { expect, type Browser, type BrowserContext } from '@playwright/test';
import type { IntendedBehaviourHarness } from '../../e2e/intended-behaviours/harness';
import type { ConformanceMethod, ConformanceMethodRole } from './driver';
import { SeamsWebDevice } from './seamsWebDriver';

/**
 * The driver for a deployment with an Auth Worker. The wallet takes its proofs from Seams Auth.
 * Each step that still makes a method in the wallet copies the method to auth, as the migration
 * does, so the step that follows can prove it there.
 */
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
  ) {
    super(harness, browser, 'post_registration');
  }

  override async register(method: ConformanceMethod): Promise<void> {
    await super.register(method);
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
  context.on('request', (request) => {
    if (request.method() !== 'POST') return;
    const proof = emailProofOf(request.url(), request.postData());
    if (proof) emailProofs.push(proof);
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
  return new AuthDevice(harness, browser, emailProofs, walletId);
}
