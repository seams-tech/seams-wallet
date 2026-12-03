# Seams Auth

`@seams/auth` signs a user in to your app with a passkey, an email code or VoiceID. The first
published version is **0.82.0**. Each prompt runs in the account frame, on the account origin of
your Seams deployment: your page gets only results, such as the login token for your backend.

A login opens no wallet. `@seams/mpc-wallet` keeps the wallet of the account, and it asks for its
own proof of a method.

```sh
pnpm add @seams/auth
```

| Import path          | Exports                                                                                                                                                   |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@seams/auth/client` | `createSeamsAuth`, `createInlineStage`, the method descriptors `passkey`, `emailCode` and `voiceId`, `SeamsAuthError`, `AUTH_ERROR_EVENT` and their types |
| `@seams/auth/react`  | `SeamsAuthProvider`, `useSeamsAuth`, `SeamsAuthMenu`                                                                                                      |
| `@seams/auth/server` | `verifyLoginToken`, `createLoginHandoff`                                                                                                                  |

```ts
import { createSeamsAuth, emailCode, passkey } from '@seams/auth/client';

const auth = createSeamsAuth({
  accountOrigin: 'https://account.example.com',
  publishableKey,
  environmentId,
  methods: [passkey(), emailCode()],
});

const token = await auth.signIn(); // null: the user closed the menu
```

The menu is a Seams card. It opens in a dialog, or in an element of your page with
`auth.openMenu({ stage: createInlineStage(element) })` or `<SeamsAuthMenu />`. `copy` and
`appearance` in `createSeamsAuth` give it your words, colors and shapes.

Your backend checks the token. A token of another project, another issuer or an expired token
gives null:

```ts
import { verifyLoginToken } from '@seams/auth/server';

const user = await verifyLoginToken(token, { projectId, issuer: 'https://auth.example.com' });
```

A login token says who the user is. It gives no wallet permission.

React is an optional peer (`>=19.0.0`). The `server` path has no browser code, and the `client`
and `react` paths have no server code.

See the [Seams Auth guide](https://docs.wallet.seams.sh/guides/seams-auth) and the
[migration guide](https://docs.wallet.seams.sh/guides/move-to-seams-auth).
