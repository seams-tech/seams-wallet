import { expect, test } from '@playwright/test';
import type { LinkDeviceFlowEvent } from '@/core/types/sdkSentEvents';
import { LinkDeviceEventPhase } from '@/core/types/sdkSentEvents';
import type {
  HostedRecoveryFailure,
  HostedRecoveryPort,
} from '@/SeamsWeb/walletIframe/host/recovery-port';
import type {
  RestoreCardHandlers,
  RestoreViewModel,
} from '@/SeamsWeb/walletIframe/host/ui/wallet-card/RestoreCard';
import type {
  HostedPasskeyLoginOutcome,
  HostedPasskeyLoginPrepared,
} from '@/SeamsWeb/walletIframe/host/restore/passkeyLogin';
import { RestoreSession } from '@/SeamsWeb/walletIframe/host/restore/restoreSession';
import type { StartDeviceLinking } from '@/SeamsWeb/walletIframe/host/restore/linkFlow';
import { createWalletRestoreHandlers } from '@/SeamsWeb/walletIframe/host/handlers/walletRestore';
import type { HandlerDeps } from '@/SeamsWeb/walletIframe/host/handlers/walletIframeHandler.types';
import {
  lockWalletOfCancelledRequest,
  rememberOpenedWallet,
} from '@/SeamsWeb/walletIframe/host/openedWallet';
import type { WalletRestoreOutcome } from '@/SeamsWeb/walletIframe/shared/walletRestore';
import { parseWalletRestoreOutcome } from '@/SeamsWeb/walletIframe/shared/walletRestore';
import { parseWalletId } from '@protocol/domainIds';

// The card that opens a wallet on a browser with no method of it. The card, the recovery port,
// the unlock and the device linking are fakes: each test answers what the card asks.

const WALLET = requireWalletId('acct_0123456789ABCDEFGHJKMN');
const CODE = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const PASSKEY = { kind: 'passkey', rpId: 'account.test' } as never;
const PREPARED = {
  kind: 'hosted_recovery_prepared',
  recoveryOperationId: 'op',
  walletId: WALLET,
  target: PASSKEY,
} as const;
const CREATED = { ...PREPARED, kind: 'hosted_recovery_credential_created' } as const;
const LOGIN = { walletId: WALLET } as unknown as HostedPasskeyLoginPrepared;
const UNLOCKED = {
  result: { success: true, walletId: WALLET },
  cancelledByUser: false,
} as unknown as HostedPasskeyLoginOutcome;

function requireWalletId(value: string) {
  const parsed = parseWalletId(value);
  if (!parsed.ok) throw new Error('Invalid wallet ID');
  return parsed.value;
}

type Question = {
  readonly name: string;
  readonly args: unknown;
  answer(value: unknown): void;
  fail(): void;
};

function openCard(method: 'recovery_code' | 'linked_device') {
  const questions: Question[] = [];
  const log: unknown[] = [];
  const views: RestoreViewModel[] = [];
  let handlers: (RestoreCardHandlers & { onCancel(): void }) | null = null;
  let shown = false;
  let linking: Parameters<StartDeviceLinking>[1] | null = null;
  const ask = (name: string, args?: unknown): Promise<never> =>
    new Promise((resolve, reject) => {
      questions.push({
        name,
        args,
        answer: (value) => resolve(value as never),
        fail: () => reject(new Error(`${name} failed`)),
      });
    });
  const port: HostedRecoveryPort = {
    targetFor: () => PASSKEY,
    prepare: ({ recoveryCode, signal }) => ask('prepare', { recoveryCode, signal }),
    createPasskey: (operation) => ask('createPasskey', operation),
    verifyGoogle: () => ask('verifyGoogle'),
    verifyEmailOtp: () => ask('verifyEmailOtp'),
    finalize: (operation) => ask('finalize', operation),
    cancel: async ({ kind }) => void log.push(['cancel', kind]),
  };
  const session = new RestoreSession(
    {
      base: {
        appearance: { theme: { id: 'default', mode: 'light', colors: {} }, palette: 'default' },
        hostname: 'app.test',
        closeLabel: 'Close',
        showProgress: false,
      },
      port,
      login: {
        prepare: () => ask('prepareLogin'),
        complete: () => ask('login'),
        cancel: () => void log.push(['cancel login']),
      },
      startDeviceLinking: (target, callbacks) => {
        linking = callbacks;
        return ask('startLinking', target);
      },
      cancelDeviceLinking: async () => void log.push(['cancel linking']),
      measurement: { kind: 'disabled' },
      lock: async () => void log.push(['lock']),
      mount: ({ parent: _parent, viewModel, ...input }) => {
        handlers = input;
        shown = true;
        views.push(viewModel);
        return {
          element: null as never,
          update: (view) => void views.push(view),
          dispose: () => {
            shown = false;
          },
        };
      },
    },
    { with: method },
  );
  let outcome: WalletRestoreOutcome | 'open' = 'open';
  void session.outcome.then((value) => {
    outcome = value;
  });
  session.show(null as never);
  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
  return {
    session,
    log,
    settle,
    shown: () => shown,
    outcome: () => outcome,
    view: () => views.at(-1)!,
    stage: () => {
      const view = views.at(-1)!;
      return view.kind === 'recovery' ? view.stage : view.linkDevice.kind;
    },
    card: () => handlers!,
    linking: () => linking!,
    asked: () => questions.map(({ name }) => name),
    press: async (...intents: Parameters<RestoreCardHandlers['onIntent']>[0][]) => {
      for (const intent of intents) handlers!.onIntent(intent);
      await settle();
    },
    /** Answers the question that waits. */
    answer: async (name: string, value: unknown) => {
      const index = questions.findIndex((question) => question.name === name);
      if (index < 0) throw new Error(`${name} was not asked`);
      const [question] = questions.splice(index, 1);
      if (value === 'fail') question.fail();
      else question.answer(value);
      await settle();
      return question;
    },
  };
}

type Card = ReturnType<typeof openCard>;

async function sendCode(card: Card): Promise<void> {
  await card.press(
    { kind: 'recovery_code_changed', recoveryCode: CODE },
    { kind: 'recovery_code_submit' },
    { kind: 'recovery_passkey_selected' },
  );
}

async function createPasskey(card: Card): Promise<void> {
  await sendCode(card);
  await card.answer('prepare', PREPARED);
  await card.answer('createPasskey', CREATED);
}

async function readyToUnlock(card: Card): Promise<void> {
  await createPasskey(card);
  await card.answer('finalize', { kind: 'ready_for_sign_in', walletId: WALLET });
  await card.answer('prepareLogin', LOGIN);
}

const RESTORED = { kind: 'restored', walletId: WALLET };
const CANCELLED = { kind: 'cancelled' };

test('a recovery code makes a passkey, and the passkey unlocks the wallet', async () => {
  const card = openCard('recovery_code');
  await card.press(
    { kind: 'recovery_code_changed', recoveryCode: 'ABC' },
    { kind: 'recovery_code_submit' },
  );
  expect(card.stage()).toBe('enter_code');
  expect(card.asked()).toEqual([]);

  await sendCode(card);
  expect(card.stage()).toBe('preparing');
  expect((await card.answer('prepare', PREPARED)).args).toMatchObject({ recoveryCode: CODE });
  expect((await card.answer('createPasskey', CREATED)).args).toBe(PREPARED);
  expect(
    (await card.answer('finalize', { kind: 'ready_for_sign_in', walletId: WALLET })).args,
  ).toBe(CREATED);
  await card.answer('prepareLogin', LOGIN);
  // The passkey prompt waits for a click of the user.
  expect(card.stage()).toBe('sign_in_ready');
  expect(card.asked()).toEqual([]);
  await card.press({ kind: 'recovery_sign_in' }, { kind: 'recovery_sign_in' });
  expect(card.asked()).toEqual(['login']);
  await card.answer('login', UNLOCKED);
  expect(card.view().status).toMatchObject({ kind: 'succeeded', phase: 'shown' });
  expect(card.outcome()).toBe('open');
  await expect.poll(card.outcome, { timeout: 3000 }).toEqual(RESTORED);
  expect(card.view().status).toMatchObject({ kind: 'succeeded', phase: 'leaving' });
  expect(card.shown()).toBe(false);
  expect(card.log).toEqual([]);
});

test('the restore card does nothing with Google and with a view that it does not show', async () => {
  const recovery = openCard('recovery_code');
  await recovery.press(
    { kind: 'recovery_code_changed', recoveryCode: CODE },
    { kind: 'recovery_code_submit' },
    { kind: 'recovery_google_selected' },
    { kind: 'link_device_start' },
  );
  expect(recovery.stage()).toBe('choose_method');
  expect(recovery.asked()).toEqual([]);

  const link = openCard('linked_device');
  await link.press({ kind: 'recovery_code_submit' }, { kind: 'recovery_passkey_selected' });
  expect(link.stage()).toBe('select_factor');
  expect(link.asked()).toEqual([]);

  // A server that prepares Google for a passkey request does not continue.
  const other = openCard('recovery_code');
  await sendCode(other);
  await other.answer('prepare', {
    ...PREPARED,
    target: { kind: 'google_email_otp', googleProvider: 'google' },
  });
  expect(other.stage()).toBe('enter_code');
  expect(other.asked()).toEqual([]);
  expect(other.log).toEqual([['cancel', 'hosted_recovery_prepared']]);
});

test('each failure of the recovery says what the user can do', async () => {
  const failures: [HostedRecoveryFailure | 'fail', string][] = [
    [{ kind: 'consumed' }, 'That recovery code has already been used. Use another code.'],
    [{ kind: 'refused' }, 'That recovery code can’t be used. Check the code and try again.'],
    ['fail', 'That recovery code can’t be used. Check the code and try again.'],
  ];
  for (const [answer, message] of failures) {
    const card = openCard('recovery_code');
    await sendCode(card);
    await card.answer('prepare', answer);
    expect(card.stage()).toBe('enter_code');
    expect(card.view().status).toMatchObject({ kind: 'recoverable', message });
    expect(card.view()).toMatchObject({ recoveryCode: CODE });
  }

  const dismissed = openCard('recovery_code');
  await sendCode(dismissed);
  await dismissed.answer('prepare', PREPARED);
  await dismissed.answer('createPasskey', { kind: 'dismissed' });
  expect(dismissed.stage()).toBe('passkey_ready');
  await dismissed.press({ kind: 'recovery_create_passkey' });
  expect(dismissed.asked()).toEqual(['createPasskey']);

  // The server can have the new passkey already: only the same step is tried again.
  const uncertain = openCard('recovery_code');
  await createPasskey(uncertain);
  await uncertain.answer('finalize', { kind: 'transport_uncertain' });
  expect(uncertain.stage()).toBe('finalizing');
  expect(uncertain.log).toEqual([]);
  await uncertain.press({ kind: 'recovery_create_passkey' });
  expect((await uncertain.answer('finalize', 'fail')).args).toBe(CREATED);
  await uncertain.press({ kind: 'recovery_create_passkey' });
  await uncertain.answer('finalize', { kind: 'refused' });
  expect(uncertain.stage()).toBe('enter_code');
  expect(uncertain.log).toEqual([['cancel', 'hosted_recovery_credential_created']]);

  const noLogin = openCard('recovery_code');
  await createPasskey(noLogin);
  await noLogin.answer('finalize', { kind: 'ready_for_sign_in', walletId: WALLET });
  await noLogin.answer('prepareLogin', null);
  expect(noLogin.view().status).toMatchObject({
    message: 'Your wallet was recovered. Unlock it again to continue.',
  });
  await noLogin.press({ kind: 'recovery_sign_in' });
  expect(noLogin.asked()).toEqual(['prepareLogin']);

  // A closed passkey prompt keeps the card. A refused unlock shows a plain sentence.
  const closed = openCard('recovery_code');
  await readyToUnlock(closed);
  await closed.press({ kind: 'recovery_sign_in' });
  await closed.answer('login', { result: { success: false, error: 'x' }, cancelledByUser: true });
  expect(closed.view().status).toEqual({ kind: 'idle', interaction: 'actionable' });
  await closed.press({ kind: 'recovery_sign_in' });
  await closed.answer('prepareLogin', LOGIN);
  await closed.press({ kind: 'recovery_sign_in' });
  await closed.answer('login', {
    result: { success: false, error: 'HTTP 503' },
    cancelledByUser: false,
  });
  expect(closed.view().status).toMatchObject({ message: 'Can’t reach Seams right now.' });
  expect(closed.outcome()).toBe('open');
});

test('Back goes one step back, and then it ends the card', async () => {
  const card = openCard('recovery_code');
  await card.press(
    { kind: 'recovery_code_changed', recoveryCode: CODE },
    { kind: 'recovery_code_submit' },
  );
  card.card().onBack();
  expect(card.view()).toMatchObject({ stage: 'enter_code', recoveryCode: CODE });
  card.card().onBack();
  await card.settle();
  expect(card.outcome()).toEqual(CANCELLED);
  expect(card.shown()).toBe(false);

  // A closed card asks and draws nothing.
  const last = card.view();
  await sendCode(card);
  expect(card.asked()).toEqual([]);
  expect(card.view()).toBe(last);

  // A recovery that the server prepared is cancelled with the card, and a late answer too.
  const ready = openCard('recovery_code');
  await sendCode(ready);
  await ready.answer('prepare', PREPARED);
  await ready.answer('createPasskey', { kind: 'dismissed' });
  ready.card().onBack();
  await ready.settle();
  expect(ready.outcome()).toEqual(CANCELLED);
  expect(ready.log).toEqual([['cancel', 'hosted_recovery_prepared']]);

  const late = openCard('recovery_code');
  await sendCode(late);
  late.card().onClose();
  await late.settle();
  expect(late.outcome()).toEqual(CANCELLED);
  const { args } = await late.answer('prepare', PREPARED);
  expect((args as { signal: AbortSignal }).signal.aborted).toBe(true);
  expect(late.log).toEqual([['cancel', 'hosted_recovery_prepared']]);
  expect(late.asked()).toEqual([]);
});

test('the card stays while the server takes the new passkey', async () => {
  const user = openCard('recovery_code');
  await createPasskey(user);
  user.card().onBack();
  user.card().onClose();
  await user.settle();
  expect(user.outcome()).toBe('open');
  // It asks to try again: now the user can close it.
  await user.answer('finalize', { kind: 'transport_uncertain' });
  user.card().onBack();
  await user.settle();
  expect(user.outcome()).toBe('open');
  expect(user.stage()).toBe('finalizing');
  user.card().onClose();
  await user.settle();
  expect(user.outcome()).toEqual(CANCELLED);
  expect(user.log).toEqual([]);

  // A page that cancels gets its answer at once. The step is not cancelled, and nothing opens.
  const page = openCard('recovery_code');
  await createPasskey(page);
  page.card().onCancel();
  await page.settle();
  expect(page.outcome()).toEqual(CANCELLED);
  expect(page.shown()).toBe(false);
  await page.answer('finalize', { kind: 'ready_for_sign_in', walletId: WALLET });
  expect(page.asked()).toEqual([]);
  expect(page.log).toEqual([]);

  // An unlock that was prepared is dropped with the card.
  const prepared = openCard('recovery_code');
  await readyToUnlock(prepared);
  prepared.card().onCancel();
  await prepared.settle();
  expect(prepared.log).toEqual([['cancel login']]);
  const late = openCard('recovery_code');
  await createPasskey(late);
  await late.answer('finalize', { kind: 'ready_for_sign_in', walletId: WALLET });
  late.card().onClose();
  await late.answer('prepareLogin', LOGIN);
  expect(late.log).toEqual([['cancel login']]);
});

test('a wallet that opens after the card was closed is locked', async () => {
  for (const close of ['onBack', 'onClose', 'onCancel'] as const) {
    const card = openCard('recovery_code');
    await readyToUnlock(card);
    await card.press({ kind: 'recovery_sign_in' });
    card.card()[close]();
    await card.settle();
    expect(card.outcome()).toEqual(CANCELLED);
    expect(card.shown()).toBe(false);
    expect(card.log).toEqual([]);
    await card.answer('login', UNLOCKED);
    expect(card.log).toEqual([['lock']]);
  }

  const refused = openCard('recovery_code');
  await readyToUnlock(refused);
  await refused.press({ kind: 'recovery_sign_in' });
  refused.card().onCancel();
  await refused.answer('login', 'fail');
  expect(refused.log).toEqual([['cancel login']]);
});

test('a restore that succeeded stays restored when the card is closed early', async () => {
  for (const end of ['onCancel', 'onClose'] as const) {
    const card = openCard('recovery_code');
    await readyToUnlock(card);
    await card.press({ kind: 'recovery_sign_in' });
    await card.answer('login', UNLOCKED);
    card.card()[end]();
    await card.settle();
    expect(card.outcome()).toEqual(RESTORED);
    expect(card.shown()).toBe(false);
    expect(card.log).toEqual([]);
  }
});

function linkEvent(event: Partial<LinkDeviceFlowEvent>): LinkDeviceFlowEvent {
  return {
    flow: 'link_device',
    phase: 'link_device.qr.prepare.started',
    status: 'running',
    ...event,
  } as LinkDeviceFlowEvent;
}

const ACTIVE = linkEvent({
  phase: LinkDeviceEventPhase.STEP_02_QR_SCAN_STARTED,
  status: 'succeeded',
  walletId: WALLET,
  data: { enrollmentId: 'enrollment' },
} as never);

test('another device opens the wallet', async () => {
  const card = openCard('linked_device');
  await card.press({ kind: 'link_device_start' }, { kind: 'link_device_start' });
  expect(card.asked()).toEqual(['startLinking']);
  expect(card.stage()).toBe('loading');
  expect((await card.answer('startLinking', { qrCodeDataURL: 'data:qr' })).args).toEqual({
    targetFactor: { kind: 'passkey_prf' },
  });
  expect(card.stage()).toBe('ready');
  let created = 0;
  card.linking().onTargetFactorRequired({
    kind: 'linked_device_target_passkey_activation_v1',
    createPasskey: async () => void (created += 1),
  } as never);
  expect(card.stage()).toBe('passkey_required');
  await card.press({ kind: 'link_device_create_passkey' }, { kind: 'link_device_create_passkey' });
  expect(created).toBe(1);
  card.linking().onEvent(ACTIVE);
  card.linking().onEvent(ACTIVE);
  expect(card.view().status).toMatchObject({ kind: 'succeeded' });
  await expect.poll(card.outcome, { timeout: 3000 }).toEqual(RESTORED);
  expect(card.log).toEqual([]);
});

test('a new device with an email code sends it, and six digits submit it', async () => {
  const card = openCard('linked_device');
  await card.press(
    { kind: 'link_device_factor_selected', targetFactor: { kind: 'email_otp' } },
    { kind: 'link_device_target_email_changed', emailAddress: 'no address' },
    { kind: 'link_device_start' },
  );
  expect(card.asked()).toEqual([]);
  expect(card.view()).toMatchObject({
    linkDevice: { kind: 'select_factor', error: expect.any(String) },
  });
  await card.press(
    { kind: 'link_device_target_email_changed', emailAddress: ' Owner@Example.test ' },
    { kind: 'link_device_start' },
  );
  expect((await card.answer('startLinking', { qrCodeDataURL: 'data:qr' })).args).toEqual({
    targetFactor: { kind: 'email_otp' },
    targetEmail: 'owner@example.test',
  });
  const calls: unknown[] = [];
  const activation = (kind: string) =>
    card.linking().onTargetFactorRequired({
      kind: 'linked_device_target_email_otp_activation_v1',
      state: { kind, maskedEmailHint: 'o***' },
      sendCode: async () => void calls.push('send'),
      resendCode: async () => void calls.push('resend'),
      submitCode: async (code: string) => void calls.push(code),
    } as never);
  activation('sending');
  activation('sending');
  activation('code_input');
  await card.press(
    { kind: 'link_device_email_otp_code_changed', code: '12 34' },
    { kind: 'link_device_email_otp_submit' },
    { kind: 'link_device_email_otp_code_changed', code: '123 4567' },
    { kind: 'link_device_email_otp_resend' },
  );
  expect(calls).toEqual(['send', '123456', 'resend']);
});

test('a link request ends with its card, and a wallet that still opens is locked', async () => {
  const card = openCard('linked_device');
  await card.press({ kind: 'link_device_start' });
  await card.answer('startLinking', { qrCodeDataURL: 'data:qr' });
  card.card().onBack();
  await card.settle();
  expect(card.outcome()).toEqual(CANCELLED);
  expect(card.log).toEqual([['cancel linking']]);
  // The other device had approved already, so the request could not be cancelled.
  card.linking().onEvent(linkEvent({ message: 'late' }));
  card.linking().onEvent(ACTIVE);
  await card.settle();
  expect(card.log).toEqual([['cancel linking'], ['lock']]);
  expect(card.outcome()).toEqual(CANCELLED);

  const messages = {
    expired: linkEvent({ status: 'failed', error: { code: 'SESSION_EXPIRED', message: 'x' } }),
    cancelled: linkEvent({ status: 'cancelled' }),
    activation_error: linkEvent({
      status: 'failed',
      error: { code: 'DELIVERY_RECOVERY_REQUIRED', message: 'x' },
    }),
  };
  for (const [kind, event] of Object.entries(messages)) {
    const failed = openCard('linked_device');
    await failed.press({ kind: 'link_device_start' });
    await failed.answer('startLinking', { qrCodeDataURL: 'data:qr' });
    failed.linking().onEvent(event);
    expect(failed.stage()).toBe(kind);
    expect(failed.outcome()).toBe('open');
  }

  const refused = openCard('linked_device');
  await refused.press({ kind: 'link_device_start' });
  await refused.answer('startLinking', 'fail');
  expect(refused.stage()).toBe('error');
});

/** One PM_RESTORE_WALLET of a page, which can end while the host works. */
async function post(
  payload: unknown,
  outcome: WalletRestoreOutcome,
  ends?: {
    readonly cancelled?: 'while the card shows' | 'while the session is read';
    readonly configurationChanged?: true;
    readonly publishFails?: true;
  },
) {
  const calls: unknown[] = [];
  let cancelled = false;
  let changed = false;
  const runtime = { auth: { lock: async () => void calls.push(['lock']) } };
  const requireConfiguration = () => {
    if (changed) throw new Error('Wallet configuration changed during request');
  };
  const deps = {
    getWalletRuntime: () => {
      requireConfiguration();
      return runtime;
    },
    isCancelled: () => cancelled || changed,
    respondIfCancelled: () => cancelled || changed,
    publishCurrentSession: () => {
      requireConfiguration();
      if (ends?.cancelled === 'while the session is read') cancelled = true;
      calls.push(['publish']);
      return ends?.publishFails ? Promise.reject(new Error('no status')) : Promise.resolve();
    },
    post: (message: { payload: { result: unknown } }) => void calls.push(message.payload.result),
  } as unknown as HandlerDeps;
  const handle = createWalletRestoreHandlers(deps, async (_deps, opened, request) => {
    expect(opened).toBe(runtime);
    calls.push(request);
    cancelled = ends?.cancelled === 'while the card shows';
    changed = ends?.configurationChanged === true;
    return outcome;
  }).PM_RESTORE_WALLET;
  const request = { type: 'PM_RESTORE_WALLET', requestId: 'request-1', payload };
  await handle?.(request as Parameters<NonNullable<typeof handle>>[0]).catch(
    (error: Error) => void calls.push(error.message),
  );
  return calls;
}

test('the request names a recovery code or a linked device, and nothing else', async () => {
  for (const method of ['recovery_code', 'linked_device']) {
    expect(await post({ with: method }, CANCELLED as WalletRestoreOutcome)).toEqual([
      { with: method },
      CANCELLED,
    ]);
  }
  const refused = [
    undefined,
    null,
    {},
    'recovery_code',
    { with: 'google' },
    { with: 'recovery_code', walletId: 'x' },
  ];
  for (const payload of refused) {
    const calls = await post(payload, { kind: 'cancelled' });
    expect(calls).toEqual(['The wallet cannot be restored this way.']);
  }
});

test('a wallet that the page does not get is locked', async () => {
  const request = { with: 'recovery_code' } as const;
  const restored = { kind: 'restored', walletId: WALLET } as const;
  const lock = [['lock'], ['publish']];
  expect(await post(request, restored)).toEqual([request, ['publish'], restored]);
  expect(await post(request, restored, { cancelled: 'while the card shows' })).toEqual([
    request,
    ...lock,
  ]);
  expect(await post(request, restored, { cancelled: 'while the session is read' })).toEqual([
    request,
    ['publish'],
    ...lock,
  ]);
  expect(await post(request, restored, { publishFails: true })).toEqual([
    request,
    ['publish'],
    ...lock,
    'no status',
  ]);
  // The runtime that opened the wallet locks it: the request has no other one.
  expect(await post(request, restored, { configurationChanged: true })).toEqual([
    request,
    ['lock'],
  ]);
  expect(await post(request, { kind: 'cancelled' }, { cancelled: 'while the card shows' })).toEqual(
    [request],
  );
});

test('a cancel that crosses the answer locks the wallet, once', async () => {
  const locks: string[] = [];
  const remember = (id: string | undefined) =>
    rememberOpenedWallet(id, async () => void locks.push(String(id)));
  remember('a');
  await lockWalletOfCancelledRequest('b');
  await lockWalletOfCancelledRequest(undefined);
  expect(locks).toEqual([]);
  await lockWalletOfCancelledRequest('a');
  await lockWalletOfCancelledRequest('a');
  expect(locks).toEqual(['a']);
  remember('c');
  remember('d');
  await lockWalletOfCancelledRequest('c');
  await lockWalletOfCancelledRequest('d');
  expect(locks).toEqual(['a', 'd']);
  remember(undefined);
  await lockWalletOfCancelledRequest(undefined);
  expect(locks).toEqual(['a', 'd']);

  // The handler remembers what it answered.
  const restored = { kind: 'restored', walletId: WALLET } as const;
  const calls = await post({ with: 'linked_device' }, restored);
  await lockWalletOfCancelledRequest('request-1');
  expect(calls.slice(-2)).toEqual([['lock'], ['publish']]);
});

test('the page reads only the two results', () => {
  expect(parseWalletRestoreOutcome({ kind: 'restored', walletId: WALLET })).toEqual(RESTORED);
  expect(parseWalletRestoreOutcome(CANCELLED)).toEqual(CANCELLED);
  for (const value of [
    null,
    'restored',
    {},
    { kind: 'restored' },
    { kind: 'restored', walletId: '' },
    { kind: 'authenticated', walletId: WALLET },
    { kind: 'failed' },
  ]) {
    expect(() => parseWalletRestoreOutcome(value)).toThrow('invalid restore result');
  }
});
