import {
  FrameConnectError,
  connectFrame,
  createFrame,
  createStageDialog,
  isStageHost,
  type FrameConnection,
  type FrameSpec,
  type Stage,
  type StageHost,
} from '../../../frame-kit/src/index';
import { secureRandomId } from '@shared/utils/secureRandomId';
import type { Variant } from '@shared/utils/variant';
import type { CheckoutLocale, CheckoutSession, MethodOption } from '../shared/api';
import type { CheckoutMethod, CustomerDetails, NextStep } from '../shared/methods';
import {
  CHECKOUT_FRAME_WIDTH_CSS_PX,
  CHECKOUT_PROTOCOL,
  parseFrameMessage,
  parseTheme,
  type CheckoutLayout,
  type CheckoutStatus,
  type CheckoutTheme,
  type FrameMessage,
  type OpenMessage,
  type PageCommand,
} from '../shared/protocol';

export type { CheckoutLocale, MethodOption } from '../shared/api';
export type { CheckoutMethod, CustomerDetails, NextStep } from '../shared/methods';
export type { CheckoutLayout, CheckoutTheme } from '../shared/protocol';
export type { StageHost } from '../../../frame-kit/src/index';

export type CheckoutConfig = {
  /** The origin that serves the checkout frame, for example `https://checkout.example.com`. */
  readonly checkoutOrigin: string;
  readonly publishableKey: string;
  /** The project environment of the publishable key. A Seams host needs it. */
  readonly environmentId?: string;
  /**
   * The dialog of the page, when another Seams package on the page already has one. Without it
   * the checkout makes its own dialog.
   */
  readonly stageHost?: StageHost;
  /**
   * The login of the shop's customers: Seams Auth, or the shop's own login. Without it, each
   * customer pays as a guest, and the checkout loads no login code.
   */
  readonly identity?: CheckoutIdentity;
};

/** The answer of `prove`. Only `proved` has a statement. */
export type IdentityProof =
  | { readonly kind: 'proved'; readonly statement: string }
  | { readonly kind: 'cancelled' | 'unavailable' };

/**
 * What the checkout needs of a login. The object of `createSeamsAuth` from `@seams/auth/client`
 * has this shape, and a shop's own login can give its own object. Neither package imports the
 * other.
 */
export type CheckoutIdentity = {
  /** The customer's login token, or null for a guest. It opens no dialog. */
  token(): Promise<string | null>;
  /** Signs the customer in as a stage of the checkout's dialog, and gives the new login token. */
  signIn(stage: StageHost): Promise<string | null>;
  /**
   * Proves a login method of the customer for one challenge of the checkout. A one-tap
   * payment with a saved card needs it.
   */
  prove?(request: {
    readonly audience: 'checkout';
    readonly challenge: string;
  }): Promise<IdentityProof>;
};

export type CheckoutOptions = {
  /** The client token of the order, from `createOrder` on the merchant's server. */
  readonly clientToken: string;
  readonly layout?: CheckoutLayout;
  /** The order of the methods and a subset of the project's methods. */
  readonly methods?: readonly CheckoutMethod[];
  readonly theme?: CheckoutTheme;
  readonly locale?: CheckoutLocale;
  /** `offer`: a guest sees a sign-in button. A guest can always pay. The default is `offer`. */
  readonly signIn?: 'offer' | 'off';
};

/**
 * How a checkout ended in the browser. The merchant's server learns the final result from the
 * signed order event, not from this value.
 *
 * - `paid`: the payment is complete.
 * - `pending`: the payment waits for the customer or the provider.
 * - `cancelled`: the customer closed the checkout before a payment.
 * - `failed`: the order cannot be paid, for example because it expired.
 */
export type CheckoutResult = { readonly kind: 'paid' | 'pending' | 'cancelled' | 'failed' };

export type MountedCheckout = {
  /** Settles when the payment is complete or pending, or when the order cannot be paid. */
  readonly result: Promise<CheckoutResult>;
  /** Removes the checkout from the page. */
  unmount(): void;
};

type HeadlessMessage = Variant<FrameMessage, 'type', 'methods' | 'next_step' | 'error'>;

type HeadlessReady = {
  readonly order: CheckoutSession['order'];
  /** The methods that can pay this order, in the order of `options.methods` when it is given. */
  readonly methods: readonly MethodOption[];
};

/** What happens in a headless checkout. The page draws each one. */
export type HeadlessEvent =
  /** A voucher, bank details or a link to a wallet app. */
  | { readonly kind: 'next_step'; readonly method: CheckoutMethod; readonly step: NextStep }
  /** `pending`: the checkout waits for the provider or the customer. */
  | { readonly kind: 'status'; readonly status: 'open' | 'pending' | 'paid' | 'failed' }
  /**
   * The last command did not work. `code` is `declined`, `wallet_unavailable`, `no_method`,
   * or an error code of the checkout such as `details_required`. `message` is the provider's
   * text, when one exists.
   */
  | { readonly kind: 'error'; readonly code: string; readonly message: string | null };

/**
 * A checkout that the page draws. The frame in the page's element holds only the provider's
 * card fields or wallet button, so no provider script runs on the page.
 */
export type HeadlessCheckout = {
  readonly ready: Promise<HeadlessReady>;
  /**
   * Selects a method with the customer details that it needs. Card fields and a wallet button
   * appear in the frame at once. Another method starts at `pay`, because a start issues a
   * voucher.
   */
  select(method: CheckoutMethod, details?: CustomerDetails): void;
  /** Submits the card fields, or starts the selected method. */
  pay(): void;
  on(listener: (event: HeadlessEvent) => void): () => void;
  /** Settles when the order is paid, or when it cannot be paid. */
  readonly result: Promise<CheckoutResult>;
  unmount(): void;
};

export type Checkout = {
  /** Opens the checkout in a dialog. The promise settles when the dialog closes. */
  open(options: CheckoutOptions): Promise<CheckoutResult>;
  /** Puts the checkout into an element of the page. */
  mount(element: HTMLElement, options: CheckoutOptions): MountedCheckout;
  /** Puts only the provider's part into an element. The page draws the rest. */
  headless(element: HTMLElement, options: CheckoutOptions): HeadlessCheckout;
};

const RESULTS: Readonly<Record<CheckoutStatus, CheckoutResult['kind']>> = {
  open: 'cancelled',
  confirming: 'pending',
  pending: 'pending',
  paid: 'paid',
  failed: 'failed',
};

type Session = {
  readonly frame: HTMLIFrameElement;
  readonly stage: string;
  readonly presentation: OpenMessage['presentation'];
  readonly options: CheckoutOptions;
  /** A size from the frame, with the stage that the frame names. */
  onSize(stage: string, heightCssPx: number): void;
  /** The messages of a headless frame. */
  onHeadless?(message: HeadlessMessage): void;
  onStatus(status: CheckoutStatus): void;
  onClose(): void;
  /** Brings the checkout back, when the login took the dialog that they share. */
  restore?(): void;
  /** The customer asked to sign in. It gives the new login token, or null. */
  signIn(): Promise<string | null>;
};

export function createCheckout(config: CheckoutConfig): Checkout {
  const checkoutOrigin = new URL(config.checkoutOrigin).origin;
  if (config.stageHost !== undefined && !isStageHost(config.stageHost)) {
    throw new Error('stageHost is not a stage host of this frame kit version');
  }
  let ownDialog: StageHost | null = null;
  const stageHost = (): StageHost => config.stageHost ?? (ownDialog ??= createStageDialog());
  const identity = config.identity ?? null;

  /** The customer's token now. A failure of the login gives a guest. */
  async function loginToken(): Promise<string | null> {
    return identity ? await identity.token().catch(() => null) : null;
  }

  async function signInIn(host: StageHost): Promise<string | null> {
    return identity ? await identity.signIn(host).catch(() => null) : null;
  }

  async function prove(challenge: string): Promise<string | null> {
    if (!identity?.prove) return null;
    const result = await identity.prove({ audience: 'checkout', challenge }).catch(() => null);
    return result?.kind === 'proved' ? result.statement : null;
  }
  const frameSpec = (locale: CheckoutLocale): FrameSpec => ({
    url: `${checkoutOrigin}/`,
    title: locale === 'ja' ? 'お支払い' : 'Checkout',
    // Apple Pay and Google Pay need the payment permission on each frame of the chain.
    permissions: ['payment'],
  });

  /**
   * Connects to the frame and gives it the checkout to show. The frame loads a new document
   * when a provider sends the customer back, so each new document gets the same message.
   * Returns a function that stops the session.
   */
  function run(session: Session): { stop(): void; post(command: PageCommand): void } {
    const abort = new AbortController();
    let connection: FrameConnection | null = null;
    /** Commands that wait for the connection. */
    const waiting: PageCommand[] = [];
    const { options } = session;
    const base: Omit<OpenMessage, 'loginToken'> = {
      type: 'open',
      publishableKey: config.publishableKey,
      environmentId: config.environmentId ?? null,
      clientToken: options.clientToken,
      stage: session.stage,
      presentation: session.presentation,
      layout: options.layout ?? 'list',
      methods: options.methods ? [...options.methods] : null,
      theme: parseTheme(options.theme),
      locale: options.locale ?? 'en',
      signIn: identity !== null && options.signIn !== 'off',
    };
    const post = (command: PageCommand): void => {
      if (connection) connection.port.postMessage(command);
      else waiting.push(command);
    };
    const connect = async (): Promise<void> => {
      while (!abort.signal.aborted) {
        try {
          connection = await connectFrame(session.frame, {
            protocol: CHECKOUT_PROTOCOL,
            signal: abort.signal,
          });
          break;
        } catch (error) {
          // After a timeout the page tries again. A frame of another version never answers.
          if (error instanceof FrameConnectError && error.code !== 'timeout') {
            if (error.code !== 'aborted') {
              session.onStatus('failed');
              session.onClose();
            }
            return;
          }
        }
      }
      if (!connection || abort.signal.aborted) return;
      connection.port.onmessage = (event: MessageEvent) => {
        const message = parseFrameMessage(event.data);
        if (!message) return;
        if (message.type === 'close') session.onClose();
        else if (message.type === 'status') session.onStatus(message.status);
        else if (message.type === 'size') session.onSize(message.stage, message.heightCssPx);
        else if (message.type === 'sign_in')
          void session.signIn().then((token) => post({ type: 'login', token }));
        else if (message.type === 'prove')
          void prove(message.challenge)
            .finally(() => session.restore?.())
            .then((statement) => post({ type: 'proof', statement }));
        else session.onHeadless?.(message);
      };
      connection.onClosed(() => void connect());
      // A new document of the frame gets the token of now: the customer can have signed in.
      const open: OpenMessage = { ...base, loginToken: await loginToken() };
      if (abort.signal.aborted) return;
      connection.port.postMessage(open);
      for (const command of waiting.splice(0)) connection.port.postMessage(command);
    };
    void connect();
    return {
      stop() {
        abort.abort();
        connection?.close();
      },
      post,
    };
  }

  return {
    open(options) {
      const host = stageHost();
      const locale = options.locale ?? 'en';
      const spec = frameSpec(locale);
      const frame = host.createFrame(spec);
      return new Promise<CheckoutResult>((resolve) => {
        let status: CheckoutStatus = 'open';
        let height: number | null = null;
        const finish = (): void => {
          stop();
          stage.close();
          frame.remove();
          resolve({ kind: RESULTS[status] });
        };
        const showFrame = (): Stage => {
          const shown = host.show({
            content: { kind: 'frame', frame },
            title: spec.title,
            presentation: 'modal',
            onDismiss: finish,
          });
          if (height !== null)
            shown.resize({ widthCssPx: CHECKOUT_FRAME_WIDTH_CSS_PX, heightCssPx: height });
          return shown;
        };
        let stage = showFrame();
        // The frame names this ID in each size. The stage changes when sign-in takes the dialog.
        const frameStage = secureRandomId('checkout', 16);
        const { stop } = run({
          frame,
          stage: frameStage,
          presentation: 'modal',
          options,
          onSize(named, heightCssPx) {
            if (named !== frameStage) return;
            height = heightCssPx;
            if (stage.isCurrent())
              stage.resize({ widthCssPx: CHECKOUT_FRAME_WIDTH_CSS_PX, heightCssPx });
          },
          onStatus(next) {
            status = next;
          },
          onClose: finish,
          restore() {
            if (!stage.isCurrent()) stage = showFrame();
          },
          async signIn() {
            // The sign-in is a stage of the same dialog. Then the checkout comes back.
            const token = await signInIn(host);
            this.restore?.();
            return token;
          },
        });
      });
    },

    headless(element, options) {
      const frame = createFrame(element, frameSpec(options.locale ?? 'en'));
      frame.style.cssText = 'display:block;width:100%;height:0;border:0;';
      const listeners = new Set<(event: HeadlessEvent) => void>();
      const emit = (event: HeadlessEvent): void => listeners.forEach((listener) => listener(event));
      let settle: (result: CheckoutResult) => void = () => {};
      const result = new Promise<CheckoutResult>((resolve) => {
        settle = resolve;
      });
      let ready: (value: HeadlessReady) => void = () => {};
      const readyPromise = new Promise<HeadlessReady>((resolve) => {
        ready = resolve;
      });
      const stage = secureRandomId('headless', 16);
      const session = run({
        frame,
        stage,
        presentation: 'headless',
        options,
        onSize(named, heightCssPx) {
          if (named === stage) frame.style.height = `${Math.ceil(heightCssPx)}px`;
        },
        onStatus(status) {
          emit({ kind: 'status', status: status === 'confirming' ? 'pending' : status });
          if (status === 'paid' || status === 'failed') settle({ kind: RESULTS[status] });
        },
        onClose() {},
        signIn: () => signInIn(stageHost()),
        onHeadless(message) {
          if (message.type === 'methods') ready({ order: message.order, methods: message.methods });
          else if (message.type === 'next_step')
            emit({ kind: 'next_step', method: message.method, step: message.step });
          else emit({ kind: 'error', code: message.code, message: message.message });
        },
      });
      return {
        ready: readyPromise,
        result,
        select: (method, details = {}) => session.post({ type: 'select', method, details }),
        pay: () => session.post({ type: 'pay' }),
        on(listener) {
          listeners.add(listener);
          return () => listeners.delete(listener);
        },
        unmount() {
          session.stop();
          frame.remove();
          settle({ kind: 'cancelled' });
        },
      };
    },

    mount(element, options) {
      const frame = createFrame(element, frameSpec(options.locale ?? 'en'));
      frame.style.cssText = 'display:block;width:100%;height:0;border:0;';
      let settle: (result: CheckoutResult) => void = () => {};
      const result = new Promise<CheckoutResult>((resolve) => {
        settle = resolve;
      });
      const stage = secureRandomId('inline', 16);
      const { stop } = run({
        frame,
        stage,
        presentation: 'inline',
        options,
        onSize(named, heightCssPx) {
          if (named === stage) frame.style.height = `${Math.ceil(heightCssPx)}px`;
        },
        onStatus(status) {
          if (status !== 'open' && status !== 'confirming') settle({ kind: RESULTS[status] });
        },
        onClose() {},
        signIn: () => signInIn(stageHost()),
      });
      return {
        result,
        unmount() {
          stop();
          frame.remove();
          settle({ kind: 'cancelled' });
        },
      };
    },
  };
}
