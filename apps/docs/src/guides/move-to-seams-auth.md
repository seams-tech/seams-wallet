---
title: Move to Seams Auth
description: 'Move an app from the SeamsWeb sign-in to @seams/auth and the MPC wallet of the account.'
---

# Move to Seams Auth

This guide moves an app from `SeamsWeb` and its auth menu to `@seams/auth` and
`@seams/mpc-wallet`. The [Seams Auth guide](/guides/seams-auth) explains the new API.

## What changes

Sign-in and the wallet are two packages. `@seams/auth` signs the user in and gives the app's backend a
login token. `@seams/mpc-wallet` keeps the wallet of that account. A login opens no wallet: the wallet
asks for its own proof of a method.

```ts [Partial example]
import { createSeamsAuth, emailCode, passkey } from '@seams/auth/client';
import { createMpcWallet } from '@seams/mpc-wallet/client';

const auth = createSeamsAuth({
  accountOrigin: 'https://sign.example.com',
  publishableKey,
  environmentId,
  methods: [passkey(), emailCode()],
});
const wallet = createMpcWallet({ ...walletConfig, auth });

const token = await auth.signIn();
if (token) await wallet.unlock();
```

## What replaces each call

| Before                                                                          | Now                                                                                                                                                                                              |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `new SeamsWeb(config)`                                                          | `createSeamsAuth(authConfig)` and `createMpcWallet({ auth, ...config })`                                                                                                                         |
| `SeamsWebProvider`, `useSeams()`                                                | `SeamsAuthProvider` and `useSeamsAuth()`, `MpcWalletProvider` and `useMpcWallet()`                                                                                                               |
| `seams.authMenu.open(...)` to sign in                                           | `auth.signIn()`. Null: the user closed the menu                                                                                                                                                  |
| `seams.authMenu.open(...)` to recover or link                                   | `wallet.restore({ with: 'recovery_code' })` or `wallet.restore({ with: 'linked_device' })`                                                                                                       |
| `seams.registration.registerWallet(...)`                                        | `wallet.create({ signers })`. The wallet has the ID of the account                                                                                                                               |
| `seams.auth.unlock(walletId)`                                                   | `wallet.unlock()`. No call names a wallet                                                                                                                                                        |
| `seams.auth.unlockWithAuthMethod({ method: 'voiceid', ... })`                   | `wallet.unlock({ with: 'voiceid' })`, on a device where the wallet has VoiceID                                                                                                                   |
| `seams.auth.lock()`, `getSession()`                                             | `wallet.lock()`, `wallet.session()`                                                                                                                                                              |
| The session exchange of an app backend                                          | `auth.token()`, and `verifyLoginToken(token, { projectId, issuer })` of `@seams/auth/server`                                                                                                     |
| `registration.addPasskey`, `addEmail`                                           | `wallet.methods.create({ method })`: the auth dialog makes the method, and the wallet takes it. Or `auth.methods.add({ method })`, then `wallet.methods.add({ id })` with the ID that auth gives |
| `registration.removeAuthMethod`                                                 | `auth.methods.remove({ id })` removes it from the account and from the wallet. `wallet.methods.remove({ id })` takes only the wallet from it                                                     |
| `registration.addSigner`                                                        | `wallet.signers.add`                                                                                                                                                                             |
| `registration.getNearAccountState`, `onNearAccountChange`, `waitForNearAccount` | `wallet.nearAccount.state`, `.onChange`, `.wait`                                                                                                                                                 |
| `seams.surfaces.mount` with a confirm or a Speak-to-Sign card                   | `wallet.surfaces.mount`. It has no `auth_menu`                                                                                                                                                   |
| `seams.near`, `tempo`, `evm`, `keys`, `devices`, `recovery`                     | The same names on `wallet`                                                                                                                                                                       |

## What an app must check

- A sign-out locks the wallet. `wallet.create()` and `wallet.unlock()` ask the user to sign in when
  nobody is signed in, and answer `{ kind: 'cancelled' }` when the user closed the menu.
- `wallet.create` shows the recovery codes after the wallet exists, unless the app asks for the dialog
  before it.
- `auth.methods.add` gives the account a sign-in method. It does not give the method the wallet. Call
  `wallet.methods.add` too, or the method signs in and cannot open the wallet. `wallet.methods.create`
  does both. When the user closes the wallet's proof after the auth dialog, the account keeps the
  new method and the call rejects: call `wallet.methods.add({ id })` with its ID to finish.
- `createMpcWallet` needs `auth.methods.list` and `auth.methods.add`. The object of
  `createSeamsAuth` has them.
- The wallet refuses to lose its last method, and auth then refuses the removal.
- An address that the user removed from an account makes a new account at its next sign-in.
- The login token names the project (`aud`) and the environment (`env`, `env_id`). A backend that
  serves several environments must compare them.
- A user with a wallet keeps it: the operator copies each wallet to an account with the same ID, and
  each method with its own ID. The user signs in with the same passkey or email address.
