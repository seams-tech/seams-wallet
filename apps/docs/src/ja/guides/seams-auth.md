---
title: Seams Auth
description: '@seams/authでユーザーをサインインさせ、バックエンドでログイントークンを確認し、アカウントのMPCウォレットを開きます。'
---

# Seams Auth

`@seams/auth`は、パスキー、メールコード、またはVoiceIDで、ユーザーをアプリにサインインさせます。各プロンプトは、Seamsのデプロイのアカウントオリジンにあるアカウントフレームで動きます。ページが受け取るのは結果だけです。つまり、バックエンド用のログイントークン、証明のステートメント、方式の一覧です。

ログインは、ウォレットを開きません。`@seams/mpc-wallet`がアカウントのウォレットを保持し、方式の証明を自分で求めます。以前のサインインからアプリを移すには、[移行ガイド](/ja/guides/move-to-seams-auth)に従ってください。

```sh
pnpm add @seams/auth @seams/mpc-wallet
```

| インポートパス       | エクスポート                                                                               |
| -------------------- | ------------------------------------------------------------------------------------------ |
| `@seams/auth/client` | `createSeamsAuth`、`passkey`、`emailCode`、`voiceId`、`SeamsAuthError`、`AUTH_ERROR_EVENT` |
| `@seams/auth/react`  | `SeamsAuthProvider`、`useSeamsAuth`                                                        |
| `@seams/auth/server` | `verifyLoginToken`、`createLoginHandoff`                                                   |

## サインイン {#sign-in}

```ts [部分的な実装例]
import { createSeamsAuth, emailCode, passkey } from '@seams/auth/client';

const auth = createSeamsAuth({
  accountOrigin: 'https://account.example.com',
  publishableKey,
  environmentId,
  methods: [passkey(), emailCode()],
});

const token = await auth.signIn();
if (token === null) {
  // ユーザーがメニューを閉じました。
}
```

- `auth.signIn()`は認証メニューを開きます。ログイントークンを返します。ユーザーがメニューを閉じたときはnullを返します。
- `auth.token()`と`auth.session()`は、サインインしているユーザーを読みます。ダイアログは開きません。
- `auth.signOut()`はユーザーをサインアウトさせます。サインアウトは、ウォレットもロックします。
- `auth.onSessionChange(listener)`は、ユーザーがサインインまたはサインアウトしたときにリスナーを呼びます。別のタブでの操作も届きます。
- `auth.methods.list()`、`auth.methods.add({ method })`、`auth.methods.remove({ id })`は、アカウントのサインイン方式を管理します。

アカウントフレームに届かないとき、またはアカウントフレームが設定を拒否したとき、`createSeamsAuth`は`SeamsAuthError`を投げます。ページは、認証メニューの元のエラーを持つイベント`AUTH_ERROR_EVENT`も受け取ります。アプリのログに使ってください。

## バックエンドでトークンを確認する {#check-the-token-on-your-backend}

```ts [部分的な実装例]
import { verifyLoginToken } from '@seams/auth/server';

const user = await verifyLoginToken(token, {
  projectId,
  issuer: 'https://auth.example.com',
});
if (!user) {
  // 無効です。署名が正しくない、別のプロジェクトまたは発行者、または期限切れのトークンです。
}
```

`verifyLoginToken`は、発行者の鍵セットを`/.well-known/jwks.json`から読み、5分間保持します。例外を投げるのは、鍵セットを読めないときだけです。ユーザーには`accountId`、`projectId`、`envId`、`method`、`email`があります。複数の環境を扱うバックエンドは、`envId`を比較してください。

ログイントークンは、ユーザーが誰かを示します。ウォレットの権限は与えません。

## アカウントのウォレットを開く {#open-the-wallet-of-the-account}

```ts [部分的な実装例]
import { createMpcWallet } from '@seams/mpc-wallet/client';

const wallet = createMpcWallet({ ...walletConfig, auth });

const created = await wallet.create(); // 最初の1回
const unlocked = await wallet.unlock(); // その後
```

誰もサインインしていないとき、`wallet.create()`と`wallet.unlock()`はユーザーにサインインを求めます。ユーザーがメニューを閉じたときは`{ kind: 'cancelled' }`を返します。その後、ウォレットは、サインインした方式の証明を自分で求めます。

ウォレットに新しい方式を与えるには、`wallet.methods.create({ method })`を呼んでください。認証ダイアログが方式を作り、ウォレットがそれを受け取ります。`auth.methods.add`だけでは、アカウントのサインイン方式はできますが、その方式ではウォレットを開けません。

## React {#react}

```tsx [部分的な実装例]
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

Reactは任意のピア依存です（`>=19.0.0`）。

## 自分のログインを使う {#keep-your-own-login}

独自のログインを持つアプリは、ログインの引き継ぎでユーザーをSeams Authにサインインさせます。運用者は、アプリの発行者とそのEd25519公開鍵を信頼します。バックエンドは、自分のログインの後で、`@seams/auth/server`の`createLoginHandoff`と秘密鍵で引き継ぎに署名します。秘密鍵はバックエンドに置いてください。
