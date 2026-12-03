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

| インポートパス       | エクスポート                                                                                                    |
| -------------------- | --------------------------------------------------------------------------------------------------------------- |
| `@seams/auth/client` | `createSeamsAuth`、`createInlineStage`、`passkey`、`emailCode`、`voiceId`、`SeamsAuthError`、`AUTH_ERROR_EVENT` |
| `@seams/auth/react`  | `SeamsAuthProvider`、`useSeamsAuth`、`SeamsAuthMenu`                                                            |
| `@seams/auth/server` | `verifyLoginToken`、`createLoginHandoff`                                                                        |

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

## メニューをページに置く {#put-the-menu-in-your-page}

認証メニューはSeamsのカードです。既定ではダイアログで開きます。ページの中のカードとして表示するには、`auth.openMenu`に`createInlineStage`のステージを渡します。

```ts [部分的な実装例]
import { createInlineStage } from '@seams/auth/client';

const result = await auth.openMenu({
  stage: createInlineStage(document.getElementById('sign-in')!),
  intent: 'create',
  options: {
    label: 'ウォレットを復元またはリンク',
    display: 'collapsible',
    items: [
      {
        id: 'recover',
        title: 'ウォレットを復元',
        detail: '復元コードを使います',
        icon: 'recovery',
      },
    ],
  },
});
if (result.kind === 'signed_in') {
  // result.tokenはログイントークンです。新しいアカウントのとき、result.intentは'create'です。
} else if (result.kind === 'option') {
  // ユーザーはIDがresult.idの行を選びました。
}
```

- `intent`は最初に開く画面です。`create`（新しいアカウント）または`sign_in`です。ユーザーは2つの画面を切り替えられます。
- `options`は、方式の下に置くアプリの行です。最大4行です。メニューは、ユーザーが選んだ行の`id`を返して閉じます。
- ページの中のカードには閉じるボタンがありません。終わると非表示になります。
- `auth.signIn(stage)`は、サインイン画面で開く`openMenu`です。トークンまたはnullを返します。

## アプリの文言と色 {#your-words-and-colors}

`createSeamsAuth`の`copy`は、メニューの文言を置き換えます。キーは`signInLabel`、`title`、`subtitle`、`passkeyCta`、`signInPrompt`、`createLabel`、`createTitle`、`createSubtitle`、`createAccountCta`、`createPrompt`、`emailCta`、`voiceIdCta`、`signedIn`、`accountCreated`です。空の`subtitle`または`createSubtitle`は、その行を消します。不明なキーがあると、アカウントフレームは設定を拒否します。

`appearance`は、カードにアプリの色と形を与えます。形式はウォレットの`appearance`と同じです。`theme.mode`（`light`または`dark`）、`theme.colors`、`theme.shape`です。各トークンは、カードの`--seams-colors-<name>`または`--seams-shape-<name>`になります。`auth.setAppearance`は、メニューが開いている間も、これを変更します。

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

`SeamsAuthMenu`は、ページの中のカードです。マウントしたときに1回開きます。

```tsx [部分的な実装例]
import { SeamsAuthMenu } from '@seams/auth/react';

<SeamsAuthMenu
  intent="create"
  onResult={(result) => {
    if (result.kind === 'signed_in' && result.intent === 'create') void wallet.create();
    if (result.kind === 'signed_in' && result.intent === 'sign_in') void wallet.unlock();
  }}
/>;
```

Reactは任意のピア依存です（`>=19.0.0`）。

## 自分のログインを使う {#keep-your-own-login}

独自のログインを持つアプリは、ログインの引き継ぎでユーザーをSeams Authにサインインさせます。運用者は、アプリの発行者とそのEd25519公開鍵を信頼します。バックエンドは、自分のログインの後で、`@seams/auth/server`の`createLoginHandoff`と秘密鍵で引き継ぎに署名します。秘密鍵はバックエンドに置いてください。
