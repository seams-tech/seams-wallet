import {
  createContext,
  createElement,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  createInlineStage,
  type AuthSessionSummary,
  type MenuOptions,
  type MenuResult,
  type SeamsAuth,
  type SignInIntent,
} from '../client/index';

// React bindings for Seams Auth: a provider for the object of `createSeamsAuth`, one hook with
// the signed-in user, and the auth menu as a card in the page.

export type SeamsAuthState = {
  readonly auth: SeamsAuth;
  /** `loading` until the first read of the session ends. */
  readonly status: 'loading' | 'signed_in' | 'signed_out';
  readonly session: AuthSessionSummary | null;
  /** Opens the auth menu. It gives the login token, or null when the user closed the menu. */
  signIn(): Promise<string | null>;
  signOut(): Promise<void>;
};

const AuthContext = createContext<SeamsAuthState | null>(null);

export function SeamsAuthProvider(props: {
  readonly auth: SeamsAuth;
  readonly children?: ReactNode;
}): ReactNode {
  const { auth } = props;
  const [session, setSession] = useState<AuthSessionSummary | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      setSession(await auth.session());
    } catch {
      setSession(null);
    } finally {
      setLoading(false);
    }
  }, [auth]);

  useEffect(() => {
    void refresh();
    return auth.onSessionChange(() => void refresh());
  }, [auth, refresh]);

  const state = useMemo<SeamsAuthState>(
    () => ({
      auth,
      status: loading ? 'loading' : session ? 'signed_in' : 'signed_out',
      session,
      async signIn() {
        const token = await auth.signIn();
        await refresh();
        return token;
      },
      async signOut() {
        await auth.signOut();
        await refresh();
      },
    }),
    [auth, loading, session, refresh],
  );
  return createElement(AuthContext.Provider, { value: state }, props.children);
}

export function useSeamsAuth(): SeamsAuthState {
  const state = useContext(AuthContext);
  if (!state) throw new Error('useSeamsAuth needs a SeamsAuthProvider above it');
  return state;
}

/**
 * The auth menu as a card in the page, in place of a dialog. It opens once, when it mounts, and
 * hides at its end. To open it again, mount it again, for example with a new `key`.
 */
export function SeamsAuthMenu(props: {
  /** The view that opens first. The user can switch it. */
  readonly intent?: SignInIntent;
  /** The app's rows below the methods. */
  readonly options?: MenuOptions;
  readonly onResult: (result: MenuResult) => void;
  /** The account frame could not be reached, or it refused the configuration. */
  readonly onError?: (error: unknown) => void;
  readonly className?: string;
}): ReactNode {
  const { auth } = useSeamsAuth();
  const element = useRef<HTMLDivElement>(null);
  // The menu opens with the props of the first render. A later change does not open it again.
  const opening = useRef(props);
  opening.current = props;
  useEffect(() => {
    if (!element.current) return;
    const stage = createInlineStage(element.current);
    let open = true;
    const { intent, options } = opening.current;
    auth.openMenu({ stage, ...(intent ? { intent } : {}), ...(options ? { options } : {}) }).then(
      (result) => open && opening.current.onResult(result),
      (error: unknown) => {
        if (open) opening.current.onError?.(error);
      },
    );
    return () => {
      open = false;
      stage.dispose();
    };
  }, [auth]);
  return createElement('div', { ref: element, className: props.className });
}
