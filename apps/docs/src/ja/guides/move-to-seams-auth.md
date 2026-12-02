---
title: Seams Authへの移行
description: 'SeamsWebのサインインから、@seams/authとアカウントのMPCウォレットにアプリを移します。'
---

# Seams Authへの移行

このガイドは、`SeamsWeb`とその認証メニューから、`@seams/auth`と`@seams/mpc-wallet`にアプリを移します。新しいAPIは[Seams Authのガイド](/ja/guides/seams-auth)で説明しています。

## 変わること {#what-changes}

サインインとウォレットは、2つのパッケージになります。`@seams/auth`はユーザーをサインインさせ、アプリのバックエンドにログイントークンを渡します。`@seams/mpc-wallet`は、そのアカウントのウォレットを保持します。ログインはウォレットを開きません。ウォレットは、方式の証明を自分で求めます。

```ts [部分的な実装例]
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

## 各呼び出しの置き換え {#what-replaces-each-call}

| 以前                                                                            | 現在                                                                                                                                                                                              |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `new SeamsWeb(config)`                                                          | `createSeamsAuth(authConfig)`と`createMpcWallet({ auth, ...config })`                                                                                                                             |
| `SeamsWebProvider`、`useSeams()`                                                | `SeamsAuthProvider`と`useSeamsAuth()`、`MpcWalletProvider`と`useMpcWallet()`                                                                                                                      |
| サインインのための`seams.authMenu.open(...)`                                    | `auth.signIn()`。nullは、ユーザーがメニューを閉じたことを示します                                                                                                                                 |
| 復元またはリンクのための`seams.authMenu.open(...)`                              | `wallet.restore({ with: 'recovery_code' })`または`wallet.restore({ with: 'linked_device' })`                                                                                                      |
| `seams.registration.registerWallet(...)`                                        | `wallet.create({ signers })`。ウォレットはアカウントのIDを持ちます                                                                                                                                |
| `seams.auth.unlock(walletId)`                                                   | `wallet.unlock()`。ウォレットを指定する呼び出しはありません                                                                                                                                       |
| `seams.auth.unlockWithAuthMethod({ method: 'voiceid', ... })`                   | `wallet.unlock({ with: 'voiceid' })`。ウォレットにVoiceIDがある端末で使います                                                                                                                     |
| `seams.auth.lock()`、`getSession()`                                             | `wallet.lock()`、`wallet.session()`                                                                                                                                                               |
| アプリのバックエンドのセッション交換                                            | `auth.token()`と、`@seams/auth/server`の`verifyLoginToken(token, { projectId, issuer })`                                                                                                          |
| `registration.addPasskey`、`addEmail`                                           | `wallet.methods.create({ method })`。認証ダイアログが方式を作り、ウォレットがそれを受け取ります。または`auth.methods.add({ method })`の後で、認証が返すIDで`wallet.methods.add({ id })`を呼びます |
| `registration.removeAuthMethod`                                                 | `auth.methods.remove({ id })`は、アカウントとウォレットの両方から方式を外します。`wallet.methods.remove({ id })`は、ウォレットだけから外します                                                    |
| `registration.addSigner`                                                        | `wallet.signers.add`                                                                                                                                                                              |
| `registration.getNearAccountState`、`onNearAccountChange`、`waitForNearAccount` | `wallet.nearAccount.state`、`.onChange`、`.wait`                                                                                                                                                  |
| 確認カードまたはSpeak-to-Signカードの`seams.surfaces.mount`                     | `wallet.surfaces.mount`。`auth_menu`はありません                                                                                                                                                  |
| `seams.near`、`tempo`、`evm`、`keys`、`devices`、`recovery`                     | `wallet`の同じ名前                                                                                                                                                                                |

## アプリが確認すること {#what-an-app-must-check}

- サインアウトはウォレットをロックします。誰もサインインしていないとき、`wallet.create()`と`wallet.unlock()`はユーザーにサインインを求めます。ユーザーがメニューを閉じたときは`{ kind: 'cancelled' }`を返します。
- `wallet.create`は、ウォレットができた後で復元コードを表示します。アプリがその前にダイアログを求めたときは別です。
- `auth.methods.add`は、アカウントにサインイン方式を与えます。ウォレットには与えません。`wallet.methods.add`も呼んでください。呼ばないと、その方式でサインインはできますが、ウォレットは開けません。`wallet.methods.create`は両方を行います。認証ダイアログの後でユーザーがウォレットの証明を閉じたとき、アカウントには新しい方式が残り、呼び出しは拒否されます。その方式のIDで`wallet.methods.add({ id })`を呼んで完了してください。
- `createMpcWallet`には`auth.methods.list`と`auth.methods.add`が必要です。`createSeamsAuth`のオブジェクトにはこの2つがあります。
- ウォレットは最後の方式を失うことを拒否します。そのとき、認証も削除を拒否します。
- ユーザーがアカウントから外したアドレスは、次のサインインで新しいアカウントを作ります。
- ログイントークンは、プロジェクト（`aud`）と環境（`env`、`env_id`）を示します。複数の環境を扱うバックエンドは、これらを比較してください。
- ウォレットを持つユーザーは、そのウォレットを使い続けます。運用者は、各ウォレットを同じIDのアカウントにコピーし、各方式もそのIDのままコピーします。ユーザーは、同じパスキーまたはメールアドレスでサインインします。
