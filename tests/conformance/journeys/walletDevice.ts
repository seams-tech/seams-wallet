import { expect, type Browser, type BrowserContext } from '@playwright/test';
import type { IntendedBehaviourHarness } from '../../e2e/intended-behaviours/harness';
import { callAuth } from '../../e2e/intended-behaviours/harness-account';
import type { IntendedSigningStage } from '../../e2e/intended-behaviours/signing-auth-events';
import type { ConformanceDevice, ConformanceMethod, ConformanceMethodRole } from './driver';

/**
 * The driver of the journeys: the intended-behaviour harness against a local Wallet system. The
 * account and its methods are in Seams Auth, and the wallet takes its proofs from there. A
 * recovery and a linked device make a method in the wallet, and the Auth Worker asks the wallet
 * server about it.
 */
class WalletDevice implements ConformanceDevice {
  private accountId = '';
  private method: ConformanceMethod = 'passkey';
  private recovered = false;

  constructor(
    private readonly harness: IntendedBehaviourHarness,
    private readonly browser: Browser,
    /** What the harness expects of the next signature: a warm session or a fresh proof. */
    private stage: IntendedSigningStage,
    private readonly proofs: RequestProofs,
  ) {}

  async register(method: ConformanceMethod): Promise<void> {
    if (method === 'passkey') await this.harness.registerPasskeyWallet();
    else await this.harness.registerEmailOtpWallet();
    await this.harness.awaitNearReady();
    this.method = method;
    this.stage = 'post_registration';
    this.accountId = this.harness.walletId;
    // The Gateway got the proof of the account, and no new method.
    expect(new Set(this.proofs.methods)).toEqual(new Set(['account']));
    expect(await this.accountMethodCount()).toBe(1);
  }

  async expectSignedIn(): Promise<void> {
    await this.harness.assertRegistrationOwnerSessionIsActive();
  }

  async signInOnEmptyBrowser(): Promise<void> {
    this.requirePasskeyAccount('sign-in on an empty browser');
    // The browser has no login session and no wallet. The account restores both.
    await this.harness.syncPasskeyWalletFromEmptyStorage();
    this.stage = 'post_unlock';
  }

  async lockAndReload(): Promise<void> {
    await this.harness.assertLockedPageReloadStaysLocked();
  }

  async unlock(method: ConformanceMethod, role: ConformanceMethodRole): Promise<void> {
    const before = this.proofs.emails.length;
    if (method === 'passkey') {
      if (role === 'registered') await this.harness.unlockPasskeyWallet();
      else await this.harness.unlockWithAddedPasskey();
    } else {
      if (role === 'registered') await this.harness.unlockEmailOtpWallet();
      else await this.harness.unlockWithAddedEmailOtp();
      // The Auth Worker checked the code, and the Gateway got only the statement. The wallet took
      // its method from the account, so Google proves nothing.
      expect(this.proofs.emails.slice(before)).toEqual(['statement', 'release with a grant']);
    }
    this.stage = 'post_unlock';
  }

  async reload(): Promise<void> {
    await this.harness.refreshPagePreservingWalletStorage();
    this.stage = 'after_refresh_recovery';
  }

  async sign(): Promise<void> {
    const stage = this.stage;
    if (stage === 'after_refresh_recovery') await this.harness.signNearTransactionAfterRefresh();
    else await this.harness.signNearTransaction(stage);
    await this.harness.signTempoTransaction(stage);
  }

  async signWithFreshProof(): Promise<void> {
    await this.harness.exhaustSigningBudget();
    this.stage = 'step_up_required';
    await this.harness.signNearTransaction(this.stage);
  }

  async exportKey(): Promise<void> {
    await this.harness.exportEcdsaKey();
  }

  async addMethod(method: ConformanceMethod): Promise<void> {
    const before = await this.accountMethodCount();
    if (method === 'passkey') await this.harness.addPasskeyAuthMethod();
    else await this.harness.addEmailOtpAuthMethod();
    await this.expectAccountMethods(before + 1);
    // The method came from auth, unless this browser has no login session.
    if (!this.recovered) expect(new Set(this.proofs.methods)).toEqual(new Set(['account']));
  }

  async removeMethod(role: ConformanceMethodRole): Promise<void> {
    const before = await this.accountMethodCount();
    await this.harness.revokeSourceAuthMethod(role === 'registered' ? 'source' : 'added');
    // The wallet tells auth, and the removed method signs in no more.
    await this.expectAccountMethods(before - 1);
  }

  /** The wallet keeps its last method also when the Auth Worker asks to remove it. */
  async expectLastMethodKept(): Promise<void> {
    await this.harness.assertFinalAuthMethodCannotBeRevoked();
    // The owner removed one of the two methods, and the wallet agrees to that removal again.
    expect(await callAuth('/test/removal-notices', { accountId: this.accountId })).toEqual({
      statuses: [200, 409],
    });
  }

  async linkNewDevice(): Promise<ConformanceDevice> {
    this.requirePasskeyAccount('device linking');
    const before = await this.accountMethodCount();
    const linked = await this.harness.openLinkedDevice(this.browser);
    await this.harness.linkDeviceWithPasskey(linked);
    await this.expectAccountMethods(before + 1);
    return new WalletDevice(linked, this.browser, 'post_device_link', this.proofs);
  }

  async removeLinkedDevice(): Promise<void> {
    this.requirePasskeyAccount('removing a linked device');
    const before = await this.accountMethodCount();
    await this.harness.revokeLinkedDeviceWithOwnerPasskey();
    await this.expectAccountMethods(before - 1);
  }

  async expectCannotSign(): Promise<void> {
    await this.harness.assertRevokedDeviceCannotSign();
  }

  async recoverOnEmptyBrowser(): Promise<void> {
    const before = await this.accountMethodCount();
    await this.harness.recoverPasskeyWalletFromFreshBrowser();
    await this.harness.assertRecoveryAuthorityIsAdditive('passkey');
    this.stage = 'post_unlock';
    this.recovered = true;
    await this.expectAccountMethods(before + 1);
  }

  /** The active methods of the account in Seams Auth. */
  private async accountMethodCount(): Promise<number> {
    const { accountId } = this;
    const { methodIds } = await callAuth<{ methodIds: string[] }>('/test/methods', { accountId });
    return methodIds.length;
  }

  /** The wallet reports a method that it made or removed, and auth follows. */
  private async expectAccountMethods(count: number): Promise<void> {
    await expect.poll(() => this.accountMethodCount()).toBe(count);
  }

  /** The harness drives these steps for a passkey account only. */
  private requirePasskeyAccount(step: string): void {
    if (this.method === 'passkey') return;
    throw new Error(`The driver runs ${step} on passkey accounts only`);
  }
}

/** What the requests of a browser prove. */
type RequestProofs = {
  /** The requests that carry an email code or its statement. */
  readonly emails: string[];
  /** The requests that give the wallet a method. */
  readonly methods: string[];
};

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

export function openWalletDevice(
  harness: IntendedBehaviourHarness,
  browser: Browser,
  context: BrowserContext,
): ConformanceDevice {
  const proofs: RequestProofs = { emails: [], methods: [] };
  context.on('request', (request) => {
    if (request.method() !== 'POST') return;
    const email = emailProofOf(request.url(), request.postData());
    if (email) proofs.emails.push(email);
    const method = methodProofOf(request.postData());
    if (method) proofs.methods.push(method);
  });
  return new WalletDevice(harness, browser, 'post_registration', proofs);
}
