---
title: Seams Auth
description: 'Sign users in with @seams/auth, check the login token on your backend, and open the MPC wallet of the account.'
---

# Seams Auth

`@seams/auth` signs a user in to your app with a passkey, an email code or VoiceID. Each prompt
runs in the account frame, on the account origin of your Seams deployment. Your page gets only
results: the login token for your backend, a proof statement, and the list of methods.

A login opens no wallet. `@seams/mpc-wallet` keeps the wallet of the account, and it asks for
its own proof of a method. To move an app from the old sign-in, follow the
[migration guide](/guides/move-to-seams-auth).

```sh
pnpm add @seams/auth @seams/mpc-wallet
```

| Import path          | Exports                                                                                    |
| -------------------- | ------------------------------------------------------------------------------------------ |
| `@seams/auth/client` | `createSeamsAuth`, `passkey`, `emailCode`, `voiceId`, `SeamsAuthError`, `AUTH_ERROR_EVENT` |
| `@seams/auth/react`  | `SeamsAuthProvider`, `useSeamsAuth`                                                        |
| `@seams/auth/server` | `verifyLoginToken`, `createLoginHandoff`                                                   |

## Sign in

```ts [Partial example]
import { createSeamsAuth, emailCode, passkey } from '@seams/auth/client';

const auth = createSeamsAuth({
  accountOrigin: 'https://account.example.com',
  publishableKey,
  environmentId,
  methods: [passkey(), emailCode()],
});

const token = await auth.signIn();
if (token === null) {
  // The user closed the menu.
}
```

- `auth.signIn()` opens the auth menu. It gives the login token, or null when the user closed
  the menu.
- `auth.token()` and `auth.session()` read the signed-in user. They open no dialog.
- `auth.signOut()` signs the user out. A sign-out also locks the wallet.
- `auth.onSessionChange(listener)` calls the listener when a user signs in or out, also in
  another tab.
- `auth.methods.list()`, `auth.methods.add({ method })` and `auth.methods.remove({ id })` manage
  the sign-in methods of the account.

`createSeamsAuth` throws `SeamsAuthError` when the account frame cannot be reached, or when it
refuses the configuration. The page also gets the event `AUTH_ERROR_EVENT` with the raw error of
the auth menu, for your own log.

## Check the token on your backend

```ts [Partial example]
import { verifyLoginToken } from '@seams/auth/server';

const user = await verifyLoginToken(token, {
  projectId,
  issuer: 'https://auth.example.com',
});
if (!user) {
  // Not valid: a bad signature, another project or issuer, or an expired token.
}
```

`verifyLoginToken` loads the key set of the issuer from `/.well-known/jwks.json` and keeps it for
five minutes. It throws only when it cannot load the key set. The user has `accountId`,
`projectId`, `envId`, `method` and `email`. A backend that serves several environments must
compare `envId`.

A login token says who the user is. It gives no wallet permission.

## Open the wallet of the account

```ts [Partial example]
import { createMpcWallet } from '@seams/mpc-wallet/client';

const wallet = createMpcWallet({ ...walletConfig, auth });

const created = await wallet.create(); // the first time
const unlocked = await wallet.unlock(); // later
```

`wallet.create()` and `wallet.unlock()` ask the user to sign in when nobody is signed in. They
answer `{ kind: 'cancelled' }` when the user closes the menu. The wallet then asks for its own
proof of the method that signed in.

To give the wallet a new method, call `wallet.methods.create({ method })`. The auth dialog makes
the method, and the wallet takes it. `auth.methods.add` alone gives the account a sign-in method
that cannot open the wallet.

## React

```tsx [Partial example]
import { SeamsAuthProvider, useSeamsAuth } from '@seams/auth/react';
import { MpcWalletProvider } from '@seams/mpc-wallet/react';

function App() {
  return (
    <SeamsAuthProvider auth={auth}>
      <MpcWalletProvider wallet={wallet}>
        <SignInButton />
      </MpcWalletProvider>
    </SeamsAuthProvider>
  );
}

function SignInButton() {
  const { status, signIn, signOut } = useSeamsAuth();
  if (status === 'loading') return null;
  return status === 'signed_in' ? (
    <button onClick={() => void signOut()}>Sign out</button>
  ) : (
    <button onClick={() => void signIn()}>Sign in</button>
  );
}
```

React is an optional peer (`>=19.0.0`).

## Keep your own login

An app with its own login signs its users in to Seams Auth with a login handoff. The operator
trusts the issuer of your app and its Ed25519 public key. Your backend signs the handoff with
`createLoginHandoff` of `@seams/auth/server`, after your own login, with the private key. Keep the
private key on your backend.
