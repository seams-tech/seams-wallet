// The login session of this browser for one project environment. The secret stays in the
// storage of the account origin. The app page never gets it.

export type StoredSession = {
  readonly sessionToken: string;
  readonly accountId: string;
  /** The base URL of the Auth Worker. A plugin on the account origin calls the same one. */
  readonly authApiUrl: string;
};

export type SessionStore = {
  read(): StoredSession | null;
  write(session: Omit<StoredSession, 'authApiUrl'>): void;
  clear(): void;
  /** Calls the listener when another page of this browser changed the session. */
  onOtherPage(listener: () => void): void;
};

export function createSessionStore(environmentId: string, authApiUrl = ''): SessionStore {
  const key = `seams-auth:v1:session:${environmentId}`;
  return {
    read() {
      try {
        const parsed: unknown = JSON.parse(localStorage.getItem(key) ?? 'null');
        if (typeof parsed !== 'object' || parsed === null) return null;
        const { sessionToken, accountId, authApiUrl } = parsed as Record<string, unknown>;
        return typeof sessionToken === 'string' && typeof accountId === 'string'
          ? { sessionToken, accountId, authApiUrl: String(authApiUrl ?? '') }
          : null;
      } catch {
        return null;
      }
    },
    write(session) {
      try {
        localStorage.setItem(key, JSON.stringify({ ...session, authApiUrl }));
      } catch {
        // A browser with no storage keeps the session for this page only.
      }
    },
    clear() {
      try {
        localStorage.removeItem(key);
      } catch {
        // Nothing is stored.
      }
    },
    onOtherPage(listener) {
      window.addEventListener('storage', (event) => {
        // A null key: the whole storage was cleared.
        if (event.key === key || event.key === null) listener();
      });
    },
  };
}
