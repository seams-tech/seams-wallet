---
title: リリース 0.83.0
description: '@seams/authの認証メニューはSeamsのカードになりました。ダイアログまたはページの中に表示し、アプリの色、形、文言を使います。'
---

# リリース 0.83.0

アプリは`@seams/auth`、`@seams/mpc-wallet`、`@seams/wallet-connect`の **0.83.0** を、運用者は`@seams/host`の **0.83.0** をインストールします。先に`@seams/host`のアカウントオリジンをデプロイし、次にアプリをデプロイしてください。0.81.0以前からアップグレードする場合は、先に0.82.0の手順を実行してください。

0.82.0からの変更:

- `@seams/auth`の認証メニューはSeamsのカードになりました。ウォレットのカードと同じ見た目です。アプリのサイト、方式のボタン、コードの枠、待機と成功の画面があり、エラーはフッターに表示します。
- `auth.openMenu({ stage, intent, options })`は、新しいアカウントの画面（`create`）またはサインインの画面（`sign_in`）でメニューを開き、方式の下にアプリの行を表示します。トークンとintentを持つ`signed_in`、ユーザーが選んだ行の`option`、または`cancelled`を返します。`auth.signIn`はそのまま使えます。
- `createInlineStage(element)`は、カードをダイアログではなくページの要素の中に置きます。`@seams/auth/react`の`SeamsAuthMenu`は、Reactでのこのカードです。
- `createSeamsAuth`の`appearance`と`auth.setAppearance`は、カードにアプリの色と形を与えます。形式はウォレットの`appearance`と同じです。
- 新しい`copy`のキー: `signInLabel`、`signInPrompt`、`createLabel`、`createTitle`、`createSubtitle`、`createPrompt`、`signedIn`、`accountCreated`。空の`subtitle`または`createSubtitle`は、その行を消します。
- サインインの画面は「メールで続ける」をボタンで表示します。アドレスは次の画面で入力します。「パスキーでアカウントを作成」は新しいアカウントの画面にあり、下の切り替えで開きます。
- ウォレットのサインインメニューのVoiceIDボタンは、アイコンを線の太さどおりに描きます。

破壊的変更: APIにはありません。認証メニューを文言でテストするアプリでは、アドレスの欄が1つ後の画面に、新しいアカウントのボタンが切り替えの後ろに移ります。

互換性:

- `@seams/host`のアカウントオリジンを、アプリより先にデプロイしてください。新しいアカウントフレームは0.82.0のアプリにも対応します。0.82.0のアカウントフレームは0.83.0のアプリのメニューを拒否するので、サインインが失敗します。
- Walletホストの変更はVoiceIDのアイコンだけです。Auth Worker、Gateway、RouterとSigningWorkerのWorker、署名用D1マイグレーション、authのD1マイグレーションは変わりません。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0**、`@seams/sayso-verdict`は **0.2.0** のままです。`@seams/cli`は **0.29.0** のままです。
- VoiceIDホストAPIは12、Walletのiframeプロトコルは **25.0.0** のままです。`@seams/auth`、`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`は0.83.0をインストールしてください。

# リリース 0.82.0

アプリは`@seams/auth`、`@seams/mpc-wallet`、`@seams/wallet-connect`の **0.82.0** を、運用者は`@seams/host`の **0.82.0** をインストールします。先にAuth Workerを2つの新しい用途とともにデプロイし、次に`@seams/host`のGatewayとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。0.80.0以前からアップグレードする場合は、先に0.81.0の手順を実行してください。

0.81.0からの変更:

- `@seams/auth`をnpmで公開しました。アプリのページでユーザーをサインインさせ（`@seams/auth/client`、`@seams/auth/react`）、アプリのバックエンドは`verifyLoginToken`（`@seams/auth/server`）でログイントークンを確認します。[Seams Auth](/ja/guides/seams-auth)と[Seams Authへの移行](/ja/guides/move-to-seams-auth)を参照してください。
- `wallet.unlock({ with: 'voiceid' })`は、ウォレットにVoiceIDがある端末で、アカウントのウォレットをVoiceIDでアンロックします。`wallet.surfaces`は、確認カードまたはSpeak-to-Signカードを、アプリのダイアログに表示します。
- ページが取り消した後で終わったアンロックは、ウォレットを再びロックします。
- `wallet.restore`は、古いサインインのメニューの代わりに、復元コードまたはリンク済みデバイスのための小さなウォレットのカードを開きます。
- `wallet.methods.create({ method })`は、認証ダイアログで新しい方式を作り、ウォレットに与えます。`MpcWalletProvider`の下では、アカウントのメニューと設定ページが、サインインしているアカウントを使います。ロックされたウォレットの設定ページには、ウォレットのアンロックと2つの復元を表示します。
- Email OTP（`@seams/host`）: アカウントのウォレットでは、ウォレットのすべてのメールコードをAuth Workerが送ります。対象は、方式またはリンク済みデバイスの削除、復元コードの操作、コードのローテーションのアンロック、パスキーを加える前のメールの証明、ウォレットのメール方式でリンクする新しいデバイス、ウォレットの別のリージョンへの移動です。削除、復元コードの操作、移動は、操作と同じ書き込みでコードを使います。書き込みが失敗したときは、コードが残ります。アカウントのないウォレットは、Gatewayのコードを使い続けます。
- Email OTP: ブラウザーがAuth Workerのコードを保持していないとき（たとえば再読み込みの後）、プロンプトは誤ったコードのエラーの代わりに、新しいコードを求めます。

破壊的変更:

- `createMpcWallet`には`auth.methods.list`と`auth.methods.add`が必要です。`createSeamsAuth`のオブジェクトにはこの2つがあります。独自の`auth`オブジェクトを渡すアプリは、2つを加えてください。
- `SeamsWebProvider`は`client`の代わりに`wallet`を受け取ります。これを渡していたのは`MpcWalletProvider`だけです。
- `MpcWalletProvider`の下では、プロバイダーの`unlock(walletId)`は拒否されます。`wallet.unlock()`を使ってください。
- メールコードのないアカウントのウォレットでは、新しいデバイスが新しいメールアドレスでリンクできなくなりました。Gatewayは`new_email_address_not_allowed`を返します。デバイスをパスキーでリンクしてから、`wallet.methods.create`でアドレスを加えてください。

互換性:

- Walletホストより前に、Auth Workerのオーディエンス`wallet`に用途`device_link`と`wallet_relocation`を加えてデプロイしてください。この2つがないAuth Workerは、リンクするデバイスと移動のコードを拒否します。
- GatewayはWalletホストと一緒に、またはその前にデプロイしてください。古いGatewayはフィールド`codeSender`を拒否するため、Gatewayが新しくなるまで、所有者の証明、リンクするデバイス、移動のメールコードは失敗します。古いWalletホストは、`wallet.unlock`の`with`を無視します。
- 0.81.0と0.82.0のアプリとWalletホストは、互いの`wallet.restore`をエラーで拒否します。
- RouterとSigningWorkerのWorker、署名用D1マイグレーション、authのD1マイグレーションは変わりません。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のまま、`@seams/sayso-verdict`は **0.2.0** のままです。`@seams/cli`は **0.29.0** のままです。
- VoiceIDのホストAPIは12のまま、ウォレットのiframeプロトコルは **25.0.0** のままです。`@seams/auth`、`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`を0.82.0でインストールしてください。

# リリース 0.81.0

アプリは`@seams/mpc-wallet`と`@seams/wallet-connect`の **0.81.0** を、運用者は`@seams/host`の **0.81.0** をインストールします。`@seams/host`のGatewayとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。0.79.0以前からアップグレードする場合は、先に0.80.0の手順を実行してください。

0.80.0からの変更:

- Email OTP: NEARの鍵だけを持つウォレットは、登録の直後に署名できます。以前は、登録がWallet Sessionのために鍵を開かなかったため、署名は"Email OTP Ed25519 warm seal is unavailable for this Wallet Session"で失敗していました。この不具合は0.79.0と0.80.0にあり、原因のコードは0.77.0と0.78.0にもあります。
- Email OTP（`@seams/host`）: Auth Workerを信頼するGatewayは、アカウントのウォレット（`acct_`と22文字のID）の場合だけ、Auth Workerにコードを求めます。それ以外のウォレットのコードは、Auth Workerがない場合と同じように、Gatewayが送信します。以前は、Auth WorkerがそのIDのアカウントを知らず、誰もコードを送らなかったため、古いサインインのウォレットの所有者は、メールコードでアンロックできませんでした。`AUTH_ISSUER`と`AUTH_JWKS_JSON`のないGatewayには影響しません。

破壊的変更: ありません。

互換性:

- 古いメールのサインインのウォレットを提供している間は、0.81.0より古いGatewayに`AUTH_ISSUER`と`AUTH_JWKS_JSON`を設定しないでください。
- RouterとSigningWorkerのWorker、署名用D1マイグレーション、authのD1マイグレーションは変わりません。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のまま、`@seams/sayso-verdict`は **0.2.0** のままです。`@seams/cli`は **0.29.0** のままです。`@seams/auth`はまだ公開していません。
- VoiceIDのホストAPIは12のまま、ウォレットのiframeプロトコルは **25.0.0** のままです。`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`を0.81.0でインストールしてください。

# リリース 0.80.0

アプリは`@seams/mpc-wallet`と`@seams/wallet-connect`の **0.80.0** を、運用者は`@seams/host`の **0.80.0** をインストールします。Gateway、Walletホスト、`@seams/host`のVoiceIDのアセットを一緒にデプロイし、最後にアプリをデプロイしてください。0.78.0以前からアップグレードする場合は、先に0.79.0の手順を実行してください。

0.79.0からの変更:

- VoiceID（`@seams/host`）: Gatewayは、1つの署名のステップアップにVoiceIDの操作の証明を受け取ります。対象はNEAR（`near.sign`）とECDSA（`evm.sign`）で、鍵のエクスポートと同じ方法です。ステートメントは操作の種類を示すため、署名の証明でエクスポートすることはできません。
- `@seams/mpc-wallet/voiceid`: ホストプラグインの`confirmOperation`は、任意の`purpose`と`mountCapture`を受け取ります。署名のステップアップの音声確認を、操作の確認カードの中で実行できます。どちらも読まないプラグインは、この確認を鍵のエクスポートとして扱います。
- `@seams/host/auth-worker`: `copyWalletMethodsToAuth`の報告は、そのコピーのレコードだけを数えます。以前は、1つの署名用データベースの方式をauthのスコープのすべての方式と比べていたため、デプロイの2つ目のリージョンのコピーは`complete: false`を報告しました。
- `@seams/host/auth-worker`: もう一度実行したコピーは、前のコピーの後にウォレットが取り消した各方式をauthでも取り消し、そのログインセッションを終了します。以前は、その方式がauthで有効なまま残り、報告は完了になっていました。

破壊的変更:

- VoiceIDは、操作の証明で署名をステップアップします。VoiceIDのセッションの回数または有効期限が尽きると、次の操作はその確認カードに**Confirm with VoiceID**を表示します。音声が一致すると、登録したデバイスの鍵がその操作のチャレンジに署名し、Gatewayはその1つの操作だけを承認します。以前は、ステップアップで再びアンロックし、5回の署名ができる新しいセッションを始めていました。ページを再読み込みすると、ブラウザーは署名用の素材を失うため、Walletは操作の前にVoiceIDをアンロックします。

互換性:

- 0.80.0のWalletホストには0.80.0のGatewayが必要です。古いGatewayは、署名のVoiceIDの証明を拒否します。GatewayとWalletホストを一緒にデプロイしてください。
- VoiceIDのホストAPIは12のままです。署名の音声確認を操作の確認カードの中で実行するために、`@seams/host` 0.80.0のVoiceIDのアセットをWalletホストと一緒にデプロイしてください。
- RouterとSigningWorkerのWorker、署名用D1マイグレーション、authのD1マイグレーションは変わりません。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のまま、`@seams/sayso-verdict`は **0.2.0** のままです。`@seams/cli`は **0.29.0** のままです。`@seams/auth`はまだ公開していません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`を0.80.0でインストールしてください。

# リリース 0.79.0

アプリは`@seams/mpc-wallet`と`@seams/wallet-connect`の **0.79.0** を、運用者は`@seams/host`の **0.79.0** をインストールします。デプロイがAuth Workerを使う場合は、先にそのオーディエンス`wallet`に用途`transaction_sign`を加えてください。次にサーバーとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。

0.78.0からの変更:

- メールOTP: GatewayがAuth Workerを信頼する場合、ステップアップのコードもAuth Workerから届きます。対象はECDSAの署名と`evm.export_key`、NEARの署名、Ed25519のWallet Session、Ed25519のエクスポートです。WalletはAuth Workerでコードを証明し、ステップアップのルートは`otp_code`の代わりにAuth Workerの`statement`を受け取ります。Auth Workerがない場合は、これまでどおりGatewayがコードを送ります。

破壊的変更:

- パスキーの各ステップアップは、オーディエンス`wallet`のチャレンジに署名します。これは`@seams/auth`の`webauthnChallengeB64u('wallet', challenge)`で、0.78.0からのアンロックと同じです。対象はECDSAの署名と`evm.export_key`、NEARの署名、Ed25519のWallet Sessionの予算、Ed25519のエクスポート、追加する方式と追加する署名者、方式の取り消し、ウォレットの所有者の操作、ECDSAの鍵の一覧です。操作のダイジェストそのもの、または別のオーディエンスへのアサーションは通りません。操作のメールコードとVoiceIDは、ダイジェストそのものを使い続けます。
- `@seams/mpc-wallet/client`の`computeEd25519SessionPolicyDigest32`は、ドメイン`seams:wallet:ed25519-session-policy:v1`でポリシーをハッシュします。セッションポリシーのダイジェストは、別の操作のダイジェストと同じになりません。値は変わります。

互換性:

- 0.79.0のWalletホストには0.79.0のサーバーが必要です。逆も同じです。パスキーのステップアップのチャレンジと、メールのステップアップの証明が両側で変わりました。
- RouterとSigningWorkerのWorker、署名用D1マイグレーションは変わりません。
- デプロイがAuth Workerを使う場合は、Walletホストのデプロイの前に、オーディエンス`wallet`に用途`transaction_sign`（`AUTH_AUDIENCES_JSON`）を加えてください。この用途がないと、Auth Workerは署名のステップアップのコードを拒否します。
- VoiceIDのホストAPIは12のままです。`@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のまま、`@seams/sayso-verdict`は **0.2.0** のままです。`@seams/cli`は **0.29.0** のままです。
- ウォレットのiframeプロトコルは **25.0.0** のままです。`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`を0.79.0でインストールしてください。

# リリース 0.78.0

アプリは`@seams/mpc-wallet`と`@seams/wallet-connect`の **0.78.0** を、運用者は`@seams/host`の **0.78.0** をインストールします。先にRouterとSigningWorkerのWorkerをデプロイしてください。次に署名用マイグレーション`0002`と`0003`を適用し、サーバーとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。

0.77.0からの変更:

- Speak-to-Sign: マルチシグの「add member」の承認で、Wallet coreと共同署名者は、「member」の直前の「ad」または「at」を「add」として読みます。Whisper large-v3-turboは「add member」をよく「Ad Member」と書きます。メンバーの語は変わらず、Walletは引き続きそれをリクエストと比べます。
- Speak-to-Sign: 音声リクエストのフレーズカードは、Walletの一部になりました。音声リクエストはVoiceIDのプラグインを読み込みません。そのために、アプリケーションが`authMethods`にVoiceIDの記述子を入れる必要もありません。ウォレットでは、これまでどおりVoiceIDを有効にする必要があります。VoiceIDのスイッチは、引き続き音声による承認を無効にします。VoiceIDのホストAPIはバージョン12です。ホストされたWalletと`@seams/host`のVoiceIDのアセットを一緒にデプロイしてください。VoiceIDのアセットフォルダーは、モデルエンジンを`/sdk/voiceid/ort.wasm.bundle.min.js`で提供します。Walletのカードは、そこからモデルエンジンを読み込みます。
- 登録: respondの後に停止したセットアップは、同じブラウザーですぐにやり直せます。以前は、古いセットアップの期限が切れるまで待っていました。期限が切れたセットアップは、そのブラウザーで同じリクエストの次のセットアップを妨げなくなりました。
- 登録: 別のリクエストに使ったセットアップの操作IDは`request_conflict`を返し、何も予約しません。
- 署名者: 別のリージョンに移動したウォレットは、2つ目のNEARの鍵を持てます。これには新しいRouterとSigningWorkerのWorkerが必要です。
- セキュリティ: `getWalletServiceHtml`はデプロイのGatewayのオリジンを受け取ります。Walletのドキュメントは、ページが指定するほかのGatewayをすべて拒否します。
- 認証メニュー: ブラウザーが証明書を信頼しないページでは、画面が閉じられたのではなく、パスキーを使えないことを表示します。

### Seams Authのアカウント {#seams-auth-accounts}

0.78.0には、ウォレットと運用者に必要なSeams Authの部分があります。Seams Authのアカウントは、1つのウォレットを持てます。サインインのページのコードのパッケージ`@seams/auth`は、まだ公開していません。`AUTH_ISSUER`を設定しないデプロイは、これまでどおりに動きます。

- `@seams/host`には、Auth Worker（`@seams/host/auth-worker`）、アカウントのオリジン（`@seams/host/account-origin`）、Auth WorkerのD1のマイグレーション（`@seams/host/migrations/d1-auth/*`）があります。
- Gatewayは、`AUTH_ISSUER`と`AUTH_JWKS_JSON`で1つのAuth Workerを信頼します。メールのコードについてのAuth Workerの証明を`/wallet/email-otp/statement`で受け取ります。どちらの変数もない場合、Gatewayはこれまでどおりにコードを送ります。ウォレットのリクエストをホームリージョンに送るルーターは、このパスも本文の`walletId`でそこに送る必要があります。
- Gatewayには、Auth Workerの削除の通知を受けるルート`/wallet/method-removal`があります。`AUTH_ISSUER`と`AUTH_JWKS_JSON`がない場合は503を返します。`/wallet/method-source`では、ウォレットが復元またはデバイス連携で作った方式について、Auth Workerに答えます。Auth Workerは、`AUTH_WALLET_METHOD_SOURCE`を設定した場合だけ問い合わせます。
- `@seams/mpc-wallet/client`には`createMpcWallet({ auth, ...config })`が、`@seams/mpc-wallet/react`には`MpcWalletProvider`と`useMpcWallet`があります。サインインしているアカウントがウォレットを決めるので、`wallet.create()`、`wallet.unlock()`、`wallet.methods.add({ id })`はウォレットのIDを受け取りません。`wallet.restore({ with })`は、復元コードまたは別のデバイスで、新しいブラウザーにウォレットを開きます。サインアウトするとウォレットはロックされます。
- `registerWallet({ authMethod: { kind: 'account' } })`は、サインインしているアカウントのウォレットを作ります。ウォレットのIDはアカウントのIDで、ウォレットの最初の方式は、サインインに使ったパスキーまたはメールのコードです。`seams.auth.unlockAccount()`は、サインインに使った方式でウォレットをアンロックします。パスキーのアカウントでは、空のブラウザーにウォレットを復元します。`registration.addAccountMethod`は、アカウントにあってウォレットにない方式をウォレットに加えます。
- Auth Workerのオーディエンス`wallet`には、`statementFactors`に`webauthn`と`email_code`が、目的に`wallet_unlock`、`export_key`、`create_wallet`、`add_to_wallet`が必要です。
- `auth.unlock(walletId)`は、連携したデバイスもアンロックします。Googleで作ったまたは復元したメールの方式も、アカウントでアンロックできます。
- Walletは、自分で作ったまたは削除した方式の報告を、Auth Workerが答えるまで保持します。ページを閉じても保持します。
- `@seams/auth`（まだ公開していません）: 別のタブでのサインインまたはサインアウトは、各ページの`onSessionChange`に届きます。
- アカウントの新しいセットアップは、ウォレットをコミットしていないセットアップをすべて置き換えます。NEARの鍵の後でも同じです。そのため、あるブラウザーで停止したセットアップ（たとえば、ユーザーが復元コードを読んでいる間に停止したもの）が、アカウントのウォレットを妨げることはありません。新しいセットアップは次の所有権の世代を持ち、自分のカストディのオブジェクトを使います。置き換えられたブラウザーは`registration_cancelled`を受け取り、次の試行は新しいセットアップになり、次のアンロックはサーバーにあるウォレットを開きます。別の方式でのアンロックは、保留中の登録を待たなくなりました。最後の1分にあるECDSAのリクエストは、アクティベーションの時間を残すために`registration_expired`を返します。
- ログイントークン、証明、削除の通知、方式のリクエストには、それぞれクレーム`env_id`があり、Gatewayは別の環境のものを拒否します。削除の通知は削除を証明した方式を示し、メールの証明はウォレットの操作を目的として示す必要があります。
- セキュリティ: Gatewayは、登録のコンテキストの前にアカウントのログイントークンを確認します。ホストされた鍵ストアは、この呼び出しでウォレットを予約するからです。以前は、別の当事者がアカウントのウォレットを妨げることができました。
- セキュリティ: `createAuthWorker`は、`AUTH_ISSUER`がこのコンピューター上（`localhost`、`.localhost`の名前、`127.0.0.1`、`[::1]`）でない場合、`AUTH_EMAIL_DELIVERY_MODE=dev_outbox`を拒否します。outboxのルートは、資格情報なしで任意のアドレスのコードを返すからです。デプロイしたAuth Workerは、自分のメールの送信者を使います。
- `SeamsWeb`と古いサインインは、このリリースにも残ります。後のリリースで削除します。

破壊的変更:

- `acct_`と22文字の形のウォレットIDの登録には、そのSeams Authのアカウントの証明が必要です。そのセットアップには、アカウントのログイントークンが必要です。`passkey_`、`email_`、`voiceid_`と22文字の形の方式IDにも、アカウントの証明が必要です。
- パスキー: `/wallet/unlock/challenge`は、WebAuthnのチャレンジと一緒にノンス（`challenge`）を返します。WebAuthnのチャレンジは、オーディエンス`wallet`とノンスから作ります。Walletは別のチャレンジを拒否します。
- 追加するメールの方式の開始の応答は`emailOtpTargetKind`を含み、Walletはこれのない応答を拒否します。
- `@seams/host/cloud-host`: 型`WalletRegistrationContextResult`は`RegistrationContextResult`に、`resolveWalletRegistrationContext`は`resolveRegistrationContext`になりました。`normalizeSourceIp`と`API_CREDENTIAL_ROUTE_SCOPES`はなくなりました。スコープの一覧は`ROUTER_API_CREDENTIAL_SCOPES`です。
- `@seams/mpc-wallet/voiceid`は、VoiceIDのホストAPI 11のカードとマイクの関数（`minimizeCard`、`onCardPress`、`readVoiceMicrophonePreference`など）をエクスポートしなくなりました。`@seams/host` 0.78.0のVoiceIDのプラグインは`walletVoiceCaptureConfig`を使います。

互換性:

- 先にRouterとSigningWorkerのWorkerをデプロイしてください。古いWorkerは、最初のセットアップが停止したアカウントの新しいセットアップを拒否します。
- 次に署名用D1マイグレーション`0002_wallet_proof_challenges.sql`と`0003_registration_restarts.sql`を適用し、その後Gatewayをデプロイしてください。マイグレーションは2つのテーブルを加え、`0003`は`wallet_execution_generations`の2つのトリガーを置き換えます。0.77.0のGatewayは、どちらのマイグレーションの後でも動きます。
- 0.78.0のWalletホストには0.78.0のサーバーが必要です。逆も同じです。パスキーのアンロックのチャレンジと、追加するメールの方式の開始の応答が両側で変わりました。
- VoiceIDのホストAPIは12です。ホストされたWalletと`@seams/host`のVoiceIDのアセットを一緒にデプロイしてください。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のまま、`@seams/sayso-verdict`は **0.2.0** のままです。`@seams/cli`は **0.29.0** のままです。
- ウォレットのiframeプロトコルは **25.0.0** のままです。`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`を0.78.0でインストールしてください。

# リリース 0.77.0

アプリは`@seams/mpc-wallet`と`@seams/wallet-connect`の **0.77.0** を、運用者は`@seams/host`の **0.77.0** をインストールします。先に0.76.0の署名用マイグレーションをすべて適用し、次にサーバーとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。

0.76.0からの変更:

- パスキー: サーバーは、すべてのパスキーの登録とアサーションで、ユーザー検証（PIN、生体認証、デバイスのパスコード）を必須にします。以前は、ユーザーの存在だけを示すアサーションも受け付けていました。ほかの点では有効でもユーザー検証のないセレモニーは、新しいコード`user_verification_required`で失敗します。Walletは「このパスキーはPINや生体認証を確認しませんでした。PINや生体認証のあるパスキーを使うか、セキュリティキーにPINを設定してください。」と表示します。
- Walletは、すべてのパスキーの画面で`userVerification: 'required'`を求めます。サーバーが送る方式の追加、デバイス連携、復元のオプションでも同じです。
- Ed25519 Yaoの登録: コミットの前に失敗または停止した受け入れは、D1に確保を残していました。そのため、同じライフサイクルの以降の受け入れはすべて`admission_in_progress`で失敗し、ウォレットの移動は`ceremonies_unsettled`で待ち続けました。受け入れは1回のコミットの前に何も保存しなくなり、Gatewayは以前のバージョンが保存した確保を削除します。マイグレーションは不要です。
- Email OTP: Wallet Sessionのベアラーに要素を解放するルートはなくなりました。要素の解放には、その操作の新しいメールのコード、またはその許可が必要です。再読み込みの後、NEARのEd25519の復元は、ウォームシールから要素を開きます。Email OTPのワーカーは、Wallet Sessionの署名セッションのシールで要素を封印します。封印した値は、そのセッションが有効な間だけ開きます。
- Consoleが応答するGatewayのルート（`GET /v1/wallets`、`GET /v1/wallets/search`、`GET /v1/wallets/:id`、`POST /signed-delegate`、`POST /sponsorships/evm/call`）は、CORSのオリジンを設定したGatewayで500 `Can't modify immutable headers.`を返していました。これらのルートは、CORSのヘッダーを付けてConsoleの応答を返すようになりました。

破壊的変更:

- PINのないセキュリティキーや、ユーザーを検証できない認証器では、パスキーの登録、サインイン、アンロック、署名、所有者の操作ができません。キーにPINを設定するか、別のパスキーやサインイン方法を使ってください。
- 追加するパスキー、デバイス連携のパスキー、復元のパスキーのサーバーのオプションは`authenticatorSelection.userVerification: 'required'`を含み、Walletはこの値だけを受け付けます。サーバーとWalletホストを一緒にデプロイしてください。デプロイの前に始まり、後に終わるセレモニーは失敗します。ユーザーはもう一度始めます。
- `@seams/host`のD1: 署名用マイグレーションは、`0001`から`0091`までの91個のファイルの代わりに、1つのベースライン`0001_signer_d1_baseline.sql`になります。データベースがこのリリースを受け取る前に、0.76.0のリリースで`0091_linked_device_email_otp_own_factor.sql`までのすべてのマイグレーションを適用してください。その後、`wrangler d1 migrations apply`はそのデータベースでベースラインを1回だけ実行しますが、何も変更しません。データベースのスキーマとデータはそのまま残ります。マイグレーション0091のないデータベースでは、ベースラインは`CHECK constraint failed: apply_migration_0091_first`で失敗します。
- SDKの設定から`webauthn.authenticatorOptions.userVerification`を削除しました。`UserVerificationPolicy`の列挙型も削除しました。このフィールドに効果はありませんでした。
- `/wallet/email-otp/factor-release`は`kind: 'wallet_session'`を拒否し、`verified_grant`の解放には`operation`が必要です。解放、ステップアップ、エクスポートは、それぞれ自分の操作の許可だけを受け付けます。デプロイの時点で開いている許可は失敗するため、ユーザーは新しいコードを求めます。デプロイの前に始まったNEARのEmail OTPのセッションにはウォームシールがないため、再読み込みの後はメールのコードで再びアンロックする必要があります。
- `@seams/host`のD1のストアはテーブルを作りません。`d1-signer`のマイグレーションだけがスキーマです。`D1WalletStore`、`D1WalletAuthMethodStore`、`D1IdentityStore`、`CloudflareD1RouterAbEd25519YaoCapabilityPersistence`は`ensureSchema`のオプションを受け取りません。`ensure*D1Schema`の関数、そのオプションの型、`*_D1_SCHEMA_SQL`の配列を削除しました。
- `@seams/host`の型: `RouterAbEd25519YaoProductRegistrationCeremonyStateV1`には`registration.admissionClaims`のマップがありません。`InMemoryRouterAbEd25519YaoRegistrationService`は受け入れの確保を自分で持ちます。

### Speak-to-Sign: SaySoの検証者 {#speak-to-sign-the-sayso-verifier}

Seamsの運用者が動かすCloudflare WorkerのSaySoが、OutLayerに代わって検証者になります。[実験的機能: Speak-to-Sign](/ja/concepts/auth-methods/speak-to-sign#the-verifier)を参照してください。

- SaySoは話者と録音を確認し、文字起こしに署名します。Walletと共同署名者は`spoken-intent`で文字起こしを読み、リクエストの言葉と完全に同じであることを求めます。
- SaySoにはTEEがありません。カードには「Seams verifier · Cloudflare」の「Verifier receipt」が表示され、`attestationUrl`は常に`null`です。
- パスキーのステップアップと同じく、声はどの金額も承認します。OutLayerの検証者の10 NEARのルールはなくなりました。
- 文が16語または160文字を超えるリクエストには、音声による承認がありません。結果は`verifier_unavailable`の`unavailable`です。確認画面を使ってください。
- 登録では、NEP-413のメッセージの代わりにパスキーのアンロックを求めます。パスキーのないウォレットは、まだ登録できません。すべての所有者が声をもう一度登録します。
- VoiceIDを無効にするか削除すると、先にSaySoの所有者の声のテンプレートを削除します。
- ノート、評価、ベットは、コントラクトに判定を運びません。
- 運用者への破壊的変更: 検証者のあるGatewayには、`SPEAK_TO_SIGN_BACKEND`、サービスバインディング`SAYSO`、シークレット`SAYSO_API_KEY`が必要です。[ホスト環境への導入](/ja/deploy-and-operate/hosted-integration#speak-to-sign-verifier)を参照してください。

### 新しいパッケージ名 {#new-package-names}

製品ごとに1つのパッケージにするため、パッケージの名前を変えました。コードの動作は以前と同じです。変わるのは、名前、インポートパス、パッケージの境界です。

| 以前のパッケージ | 現在のパッケージ | 内容 |
| --- | --- | --- |
| `@seams/wallet` | `@seams/mpc-wallet` | 組み込みのMPCウォレット。ブラウザーSDK、Reactコンポーネント、VoiceIDのページのコード |
| `@seams/wallet/external-*` | `@seams/wallet-connect`（新規） | 既存のEVMとNEARのウォレットへのコネクター。Seamsのアカウントも鍵管理も不要 |
| `@seams/wallet-server` | `@seams/host` | 運用者がデプロイするサービス、ウォレットオリジンのドキュメント、VoiceIDのホストプラグインとモデル |
| `@seams/voiceid` | `@seams/mpc-wallet`と`@seams/host` | 単独では公開しません |
| `@seams/wallet-cli` | `@seams/cli` | 復元CLIのランチャー。引き続き**0.29.0**で、コマンドは`seams-wallet`です |

ルートのインポートを持つパッケージはありません。各インポートは、コードが動く場所を示します。

| 以前のインポート | 現在のインポート |
| --- | --- |
| `@seams/wallet` | `@seams/mpc-wallet/client` |
| `@seams/wallet/advanced` | `@seams/mpc-wallet/client` |
| `@seams/wallet/threshold` | `@seams/mpc-wallet/client` |
| `@seams/wallet/runtime` | `@seams/mpc-wallet/client` |
| `@seams/wallet/react` | `@seams/mpc-wallet/react` |
| `@seams/wallet/react/profile` | `@seams/mpc-wallet/react` |
| `@seams/wallet/react/hosted-seams-auth-menu` | `@seams/mpc-wallet/react` |
| `@seams/wallet/react/provider` | `@seams/mpc-wallet/react` |
| `@seams/wallet/react/styles` | `@seams/mpc-wallet/styles.css` |
| `@seams/wallet/voiceid-host` | `@seams/mpc-wallet/voiceid` |
| `@seams/wallet/external-evm` | `@seams/wallet-connect/client` |
| `@seams/wallet/external-near` | `@seams/wallet-connect/client` |
| `@seams/wallet/react/external-evm` | `@seams/wallet-connect/react` |
| `@seams/wallet/react/external-near` | `@seams/wallet-connect/react` |
| `@seams/wallet/web/wallet-iframe-client-html` | `@seams/host/wallet-origin-html` |
| `@seams/voiceid` | `@seams/mpc-wallet/voiceid` |
| `@seams/voiceid/react` | `@seams/mpc-wallet/react` |
| `@seams/voiceid/styles` | `@seams/mpc-wallet/styles.css` |
| `@seams/voiceid/hosting` | `@seams/host/voiceid` |
| `@seams/wallet-server` | `@seams/host/server-types` |
| `@seams/wallet-server/application-auth` | `@seams/mpc-wallet/server` |
| `@seams/wallet-server/<path>` （その他の各パス） | `@seams/host/<path>` （同じパス） |
| `@seams/wallet-cli` | `@seams/cli` |

そのほかの変更:

- `@seams/wallet/react/provider`と`@seams/wallet/react/hosted-seams-auth-menu`のデフォルトエクスポートは、これらのパスと一緒になくなりました。`SeamsWebProvider`と`HostedSeamsAuthMenu`は、`@seams/mpc-wallet/react`から名前でインポートしてください。このパスはコンポーネントのスタイルシートも読み込むため、サーバーサイドレンダリングでもバンドラーを通してインポートしてください。
- ホストされた認証メニューが別のウォレットとしてコネクターのコントローラーを受け取るため、`@seams/mpc-wallet`は`@seams/wallet-connect`をピア依存関係にしています。また、`VoiceBeam`のために`voice-glow`に依存します。パッケージは同じバージョンでインストールしてください。
- コネクターのセレクターは自分のテーマ境界を描画し、`@seams/mpc-wallet/react`の`Theme`トークンを読みません。見た目は同じです。境界の要素には`data-seams-theme`、`lang`、トークンの変数がありません。色を変えるには、これまでと同じく`--seams-wallet-picker-*`のCSS変数を設定してください。
- Walletのアセットマニフェストは`@seams/mpc-wallet`を、ホストの成果物マニフェストは`@seams/host`を記載します。`seams-voiceid-host`と`composeVoiceIdWalletAssets`は`@seams/host`から提供します。ほかの`seams-wallet-server-*`コマンドの名前は変わりません。
- 古いパッケージ名には、新しいパッケージを示すnpmの非推奨メッセージを付けます。

互換性:

- 0.77.0のサーバーの前に、0.76.0の署名用マイグレーションを`0091_linked_device_email_otp_own_factor.sql`まですべて適用してください。その後、0.77.0のベースラインは何も変更せずに実行されます。
- Speak-to-Signのあるレーンでは、Gatewayの前に、`POST /v1/template/delete`に応答するSaySoのWorkerをデプロイしてください。
- 0.77.0のWalletホストには0.77.0のサーバーが必要です。逆も同じです。パスキーのオプションとEmail OTPの解放の本文が両側で変わりました。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のままです。`@seams/cli`は **0.29.0** のままです。
- ウォレットのiframeプロトコルは **25.0.0** のままで、VoiceIDのホストAPIは11のままです。`@seams/mpc-wallet`、`@seams/wallet-connect`、`@seams/host`を0.77.0でインストールしてください。

# リリース 0.76.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.76.0** を使います。D1のマイグレーション`0091_linked_device_email_otp_own_factor.sql`を適用し、次にサーバーとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。

0.75.0からの変更:

- ウォレットのEmail OTPの登録は、Email OTPの方式ごとに1つの要素を保持します。各要素は、自分のnonce、ラップした要素、固定したアンロック鍵を持ちます。解放は、デバイスが送るnonceの要素を選びます。取り消しは、同じコミットで方式の要素を削除します。連携したデバイスの取り消しでも同じです。
- 新しいデバイスでGoogle復元を再び使えます。復元コードがシードを開き、デバイスは復元した方式に自分のEmail OTPの要素を登録します。サーバーは要素を解放しません。ウォレットの他のデバイスの要素は残ります。
- 連携したデバイスは、Email OTPがあるウォレットでも、自分のEmail OTPの要素を登録します。コードはウォレットのEmail OTPのアドレスに届きます。新しいデバイスはそのアドレスを入力する必要があります。連携は、デバイスの要素を登録に追加します。
- ウォレットのEmail OTPの要素を持たないデバイスでは、Googleまたはメールのサインインはコードを送りません。サインインは新しいコード`email_otp_device_factor_missing`で失敗し、`account`にウォレットIDとメールのヒントを含めます。ホストされたメニューは「このデバイスを連携」と「ウォレットを復元」を表示します。
- Email OTPの所有者は、サインイン方法や連携したデバイスを削除するとき、およびウォレットを別のリージョンに移すときに、Walletのメールコードの入力欄を見られます。以前は入力欄が隠れたままで、リクエストはタイムアウトの後に失敗しました。

破壊的変更:

- `/wallets/recovery/email-otp/release`を削除しました。`/wallets/recovery/email-otp/verify`は`providerSubject`と`verifiedEmail`も返します。`/wallets/recovery/google-email-otp/finalize`は`emailOtpEnrollment`を必須とし、これは`kind`のラッパーのない登録素材そのものです。
- デバイス連携のルート`/email-otp-base-factor`と、基になる方式の選択画面を削除しました。`QRCodeScanner`と`useDeviceLinking`は`onEmailOtpBaseFactorRequired`を受け取りません。
- Email OTPのデバイス連携の承認と対象の準備は、`targetEmail`だけを持ちます。チャレンジの開始に`workerEphemeralPublicKey65B64u`はなく、検証結果に`factorRelease`はありません。Email OTPの対象の登録は、常に`emailOtpEnrollment`を持ちます。方式の追加の`emailOtpTarget`で種別が`existing_enrollment`のものも`enrollment`を持ちます。
- 0.75.0で作ったEmail OTPのウォレットは、保存した登録が変わったため、アップグレードの後に開けません。

互換性:

- サーバーの前に、D1のマイグレーション`0091_linked_device_email_otp_own_factor.sql`を適用してください。このマイグレーションは開いているデバイス連携のEmail OTPの許可を削除するため、そのような連携は新しいコードを要求します。0.74からアップグレードする場合は、先に`0090_email_otp_code_seal.sql`を適用してください。
- 0.76.0のWalletホストには0.76.0のサーバーが必要です。逆も同じです。Email OTPの復元とデバイス連携の契約が両側で変わりました。
- 0.76.0のアプリには0.76.0のWalletホストが必要です。0.76.0のWalletホストは0.74と0.75のアプリを受け付けます。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のままです。変更はありません。
- ウォレットのiframeプロトコルは **25.0.0** のままで、VoiceIDのホストAPIは11のままです。3つのパッケージをすべて0.76.0でインストールしてください。

## リリース 0.75.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.75.0** を使います。D1のマイグレーション`0090_email_otp_code_seal.sql`を適用し、次にサーバーとWalletホストを一緒にデプロイし、最後にアプリをデプロイしてください。

0.74.0からの変更:

- Email OTPはデバイスの要素です。デバイスはランダムな入力を保持します。サーバーは要素のnonceと、その入力に対するRFC 9497のPOPRF出力(ristretto255-SHA512)で暗号化した要素を保持します。サーバーはデバイスなしでその出力を計算できないため、サーバーとデバイスのどちらも単独ではEmail OTPのウォレットを開けません。POPRFの`info`は、ウォレット、登録、サーバーが選ぶnonceを示します。
- サーバーは各Email OTPのコードを暗号化して保存します(AES-256-GCM、チャレンジに紐付け)。平文では保存しません。鍵は既存の封印のルート(`SIGNING_SESSION_SEAL_ROOT_SECRET_B64U`)から作るため、新しいシークレットは不要です。
- 再読み込みの後も続くウォームセッションは、Shamir three-passの代わりに同じPOPRFで封印します。デバイスはランダムな入力と、POPRF出力から作った鍵によるAES-256-GCMで暗号化したセッションのシークレットを保持します。POPRFの`info`は、ウォレットとしきい値セッションを示します。復元はサーバーへの1回の呼び出しです。新しいWASMモジュール`oprf_runtime`がWalletのワーカーとGatewayで動きます。`shamir3pass_runtime`モジュールとその入れ子のワーカーは削除しました。
- サーバーとSDKは、不正な署名回数、署名者スロット、参加者ID、追加認証の有効期限、鍵エンベロープの紐付けを、既定値で補わずに拒否します。`{"InvalidTxError":"Expired"}`のようなNEAR RPCのエラーは名前を保ちます。認証主体の行がないWallet Sessionは、破損ではなく終了として読みます。
- Email OTPのエクスポートとローテーションは、`/wallet/unlock/challenge`に封印のグループを`orgId`として送らなくなりました。

破壊的変更:

- `/wallet/email-otp/registration/seal`は`/wallet/email-otp/registration/factor`になり、ブラインドした要素を受け取ります。要素の解放、Ed25519の追加認証素材の復元、Google復元の解放は、ワーカーの公開鍵の代わりに`deviceFactors`を受け取り、`email_otp_factor_evaluation_v1`を返します。
- `/wallet-session/seal/apply-server-seal`と`/wallet-session/seal/remove-server-seal`は、1つのルート`POST /wallet-session/seal/evaluate`になり、ブラインドした要素を受け取ります。サーバーは、ウォレットとしきい値セッションごとに1分間に30回まで評価します。`/.well-known/webauthn`の封印のプロトコルは`{ algorithm: 'ristretto255-sha512-poprf-v1' }`で、`groupId`はありません。`signingSessionSeal.algorithm`を確認するデプロイ設定は、この値に変更し、`groupId`を削除してください。
- `@seams/wallet-server`は、封印の暗号アダプターとそのShamir three-passの型の代わりに`createSigningSessionSealEvaluator`をエクスポートします。`parseSigningSessionSealRootConfig`は削除しました。`createSigningSessionSealOptions`の入力は変わりません。
- Email OTPのログインのオプションに`groupId`はありません。
- デバイスリンクの対象は、ウォレットのEmail OTPの要素を再利用できません。Email OTPのウォレットのGoogle復元は、要素を持つデバイスだけで使えます。新しいデバイスにはパスキーかVoiceIDを選ぶか、復元コードを使ってください。今後のリリースで、各デバイスが自分の要素を持つようになります。
- 以前のバージョンのEmail OTPのウォレットは、アップグレードの後に開けません。Walletは、以前のバージョンで封印したウォームセッションを読むときに削除します。そのため、開いている各セッションは1回のアンロックが必要です。

互換性:

- サーバーの前に、D1のマイグレーション`0090_email_otp_code_seal.sql`を適用してください。このマイグレーションは開いているEmail OTPのチャレンジを削除します。デプロイの時点で開いていたコードは失敗するため、ユーザーは新しいコードを要求します。
- 0.75.0のWalletホストには0.75.0のサーバーが必要です。逆も同じです。0.75.0のWalletホストは、別の封印のプロトコルのサーバーを拒否します(`sealed_refresh_parity_mismatch`)。0.75.0のサーバーには、0.74のWalletホストが使うEmail OTPの登録と封印のルートがありません。
- 0.75.0のアプリには0.75.0のWalletホストが必要です。0.75.0のWalletホストは0.74のアプリを受け付けます。アプリの設定は封印のモードだけを示し、ホストは古いアプリが送る封印のプロトコルを無視します。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のままです。変更はありません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。3つのパッケージをすべて0.75.0でインストールしてください。

## リリース 0.74.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.74.0** を使います。サーバー、Walletホスト、アプリの順にデプロイしてください。

0.73.1からの変更:

- パスキーのアカウント同期は、アンロックと同じく、アプリのWallet Sessionの利用上限(`signingSessionDefaults`)を要求します。クライアントは`walletSessionBudget`を`/sync-account/verify`に送ります。以前は、同期のセッションは常に5回の署名と24時間でした。
- リンクしたデバイスは、リンクの後にセッションの回数をサーバーから読みます。以前は5回と記録していました。サーバーはリンクしたデバイスに100回の署名と15分を付与します。これもテナントの上限を超えません。
- サーバーは、認証主体から利用上限の種類を決めます。リンクしたデバイスは、アンロック、利用上限の更新、ECDSAの有効化、VoiceIDのすべての経路で、リンクしたデバイスの利用上限を受け取ります。
- セッション発行の再試行は、テナントが上限を変えた後も同じ結果を返します。保存された上限を解析できない場合は、付与だけが変わります(5回の署名と24時間、ログを出力)。環境のほかの設定には影響しません。
- `signingSessionDefaults`と`signingSession`の値は0以上の整数でなければなりません。それ以外の値は、設定またはログインのエラーになります。以前は、エラーなしでウォームセッションを無効にしました。
- クライアントは、すべての付与を1つの規則で確認します: 1 ≤ 付与 ≤ 要求。VoiceIDとECDSAのセッションも確認するようになりました。
- Email OTPは、コードを比較する前に各試行を数えます。以前は、1つのチャレンジへの並行した推測が試行の上限を超えることがありました。
- NEP-413は、アプリのメッセージ、受信者、コールバックURLをそのまま署名します。以前は、SDKが前後の空白を削除したため、先頭か末尾に空白があるメッセージは失敗しました。
- ECDSAの追加認証は、読み取った署名者の行が変わっていない間だけ受け付けます。Email OTPのアンロックが失敗したとき、Webhookは要求に有効なウォレットIDがある場合だけウォレットを示します。
- VoiceIDのアンロックは、課金の失敗に402を返します。セッションの発行後にNEARの照会が失敗しても、セッションは失われません。応答は`near: unavailable`を示します。
- 署名の失敗後のロックは、失敗した各手順をログに出力します。

破壊的変更:

- `AuthorizationService`を自分で組み立てるサーバーは、`walletSessionLimits`ポートを渡します。ポートがない場合、サービスは組み立てを拒否します。`@seams/wallet-server/cloud-host`は`createProjectEnvironmentWalletSessionLimits`と`UNAVAILABLE_WALLET_SESSION_LIMITS`(Consoleがないサーバー用)をエクスポートします。
- `provisioningDefaults.{tempo,evm}`と`RegistrationHooksOptions.signerOptions`は`enabled`だけを持ちます。その`signingSession`を読むコードはありませんでした。利用上限は`signingSessionDefaults`で設定してください。0.74.0のWalletホストは、古いアプリが送る`signingSession`を無視します。
- 使われていない型`EcdsaSessionPolicy`と`ThresholdEcdsaBootstrapSessionPolicy`を`@seams/wallet-server`から削除しました。
- `@seams/wallet/advanced`は`DEFAULT_TENANT_WALLET_SESSION_LIMITS`、`parseWalletSessionLimits`、`WalletSessionLimits`をエクスポートします。

互換性:

- 0.74.0のWalletホストには0.74.0のサーバーが必要です。0.73のサーバーは、同期の`walletSessionBudget`を拒否します。0.74.0のサーバーは0.73のWalletホストを受け付けます。
- 0.74.0のアプリには0.74.0のWalletホストが必要です。0.73のWalletホストは、`provisioningDefaults.signingSession`のない設定を拒否します。0.74.0のWalletホストは0.73と0.72のアプリを受け付けます。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のままです。変更はありません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。3つのパッケージをすべて0.74.0でインストールしてください。データベースのマイグレーションはありません。

## リリース 0.73.1

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.73.1** を使います。0.73.0からの破壊的変更はありません。

0.73.0からの変更:

- トランザクションのレシートは、スマートフォンでも各段階の見出しと説明を1行で表示します。以前は、2行の段階と1行の段階が続き、署名と送信の間にカードの高さが変わりました。
- 各段階の日本語の文を短くしました。たとえば、見出しは「署名中」と「送信中」です。英語の説明も3つ短くしました。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のままです。変更はありません。
- サーバーとプロトコルの変更はありません。ウォレットのiframeプロトコルは **25.0.0** のままです。0.73.1のWalletホストは0.73.0のサーバーで動きます。
- 3つのパッケージをすべて0.73.1でインストールしてください。データベースのマイグレーションはありません。

## リリース 0.73.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.73.0** を使います。0.73.0のWalletホストには0.73.0のサーバーが必要です。サーバーを先にデプロイしてください。

0.72.0からの変更:

- アプリがWallet Sessionの利用上限を設定します。プロバイダー設定の`signingSessionDefaults: { ttlMs, remainingUses }`を使います。1回のログインだけ変える場合は、ログインのオプションの`signingSession`を使います。以前は、アプリは回数を5より減らすことしかできませんでした。[セッションの利用上限を設定](/ja/guides/wallet-sessions-and-signing-lanes#set-the-session-budget)を参照してください。
- サーバーは、プロジェクト環境の上限まで要求を付与します。テナントはSeams Consoleでその上限を設定します。設定がない場合、上限は100回の署名と30日です。設定できる最大の上限は1,000,000回の署名と30日です。要求がない場合、セッションは以前と同じく5回の署名と24時間です。
- 付与された値は、アンロックの結果(`signingSession.remainingUses`と`signingSession.expiresAtMs`)から読んでください。要求より少ない場合があります。
- 要求は、パスキー、Email OTP、VoiceIDのアンロックと登録のセットアップで、`walletSessionBudget`としてサーバーに送られます。登録で作られるセッションは、付与された期間続きます。以前は、そのECDSAセッションは5分でした。
- リンクしたデバイスは、100回の署名と15分の専用のセッションを受け取ります。これもテナントの上限を超えません。
- 自分でホストするサーバーは、Consoleのバインディングから上限を読みます。静的なConsoleバインディングは、任意の`deployment.walletSessionLimits`(`{ maxTtlMs, maxRemainingUses }`)を受け取ります。
- WalletはEthereum上のJPYC(JPY Coin)を、JPYCのコインマークで表示します。WBTCやcbBTCと同じく、ウォレットが保有している間だけ表示します。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** のままです。変更はありません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。0.73.0のサーバーは0.72.0のWalletホストの要求を受け付け、古い回数を無視します。0.73.0のWalletホストは0.72.0のサーバーでは動きません。
- 3つのパッケージをすべて0.73.0でインストールしてください。データベースの移行はありません。

## リリース 0.72.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.72.0** を使います。0.71.0からの破壊的変更はありません。

0.71.0からの変更:

- 1回のアンロックで、5回の署名ができるWallet Sessionが作られます。以前は3回でした。最後の署名の後、Walletは以前と同じようにステップアップを求めます。既存のセッションは、次のアンロックまで以前の回数のままです。
- 既定値は1つの定数`DEFAULT_WALLET_SESSION_REMAINING_USES`になりました。クライアントの既定値とサーバーがこれを読みます。`signingSessionDefaults.remainingUses`は、引き続きアプリごとに回数を減らせますが、既定値より増やすことはできません。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.72.0** です。変更はありません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。回数はWalletホストとサーバーが決めるため、0.71.0のアプリは0.72.0のホストから5回の署名を受け取ります。
- 3つのパッケージをすべて0.72.0でインストールしてください。データベースの移行はありません。

## リリース 0.71.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.71.0** を使います。0.70.6からの破壊的変更はありません。

0.70.6からの変更:

- VoiceIDのないウォレットが、アプリから再び音声を設定できます。0.70.1以降、VoiceIDの有効化は、VoiceIDの読み込みが終わると「Activate VoiceID」の押下なしで始まります。しかし、有効化はWalletのフレーム内での押下をまだ必要としていて、アプリ内の押下はそこでは数えられません。そのため、新しいウォレットの最初の音声設定は「Open the Wallet and select Record to use VoiceID.」で失敗していました。今は登録カードが開き、「Record sample 1」の押下を待ちます。Speak-to-Signでは、3つのサンプルは引き続きVoiceIDと検証器の両方の登録になります。
- すぐに録音するVoiceIDの有効化は、Walletのフレームに押下がない場合、「Activate VoiceID」を表示して待ちます。これは、ブラウザーがそのウォレットの音声登録をすでに持っている場合です。以前は、同じメッセージで失敗していました。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.71.0** です。動作の変更はありません。ドキュメントとテストは、Speak-to-Signの検証器0.15.0に合わせています。通過した判定には、聞き取った言葉が含まれません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。修正はWalletホストにあるため、0.70.6のアプリは0.71.0のWalletホストから修正を受け取ります。
- 3つのパッケージをすべて0.71.0でインストールしてください。データベースの移行はありません。

## リリース 0.70.6

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.70.6** を使います。0.70.5からの破壊的変更はありません。

0.70.5からの変更:

- アプリは、自分のダイアログ内のWalletカードのコントロールを、利用者の代わりに押せます（音声コマンドなど）。新しいステップイベント`onControls`が、アプリに`press`を渡します。`press`は`retry`、`minimize`、`back`、`close`を受け取ります。`retry`は、カードが録音を始めるときのボタン（Recordまたは「Try again」）です。Walletは、「Confirm with passkey」や「Done」などの他の操作を、アプリの代わりに押しません。押下はクリックと同じ条件で有効です。カード全体が表示され、何にも覆われていないときだけです。
- カードのステージに新しい値`waiting`があります。カードはRecordまたは「Try again」の押下を待っていて、マイクはオフです。以前は、そこで`recording`を報告していました。Walletの録音中に自分の音声認識を止めるアプリは、カードが待っている間、再び聞くことができます。
- 失敗したチェックで「Try again」を押すと、カードはすぐに録音します。以前はRecordを表示し、利用者はもう一度押しました。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.70.6** です。変更があるのは`@seams/voice-capture`だけです。
- ウォレットのiframeプロトコルは **25.0.0** のままです。0.70.5のアプリは0.70.6のWalletホストで動きます（ステージ`waiting`は見えません）。0.70.6のアプリの押下には、0.70.6のWalletホストが必要です。
- 3つのパッケージをすべて0.70.6でインストールしてください。データベースの移行はありません。

## リリース 0.70.5

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.70.5** を使います。0.70.4からの破壊的変更はありません。

0.70.4からの変更:

- 音声リクエストの結果カードが、Walletのフレームの中で欠けずに表示されます。以前は、TEEレシートのある結果が約10px上にずれ、上端が切れて、下に空の帯が見えました。結果は直前の表示より高く、フレームがまだ広がっている間に表示されます。カードが通常のフォーカスで「Done」にフォーカスを移したため、ブラウザーがフレームをスクロールしました。カードの各フォーカスは、スクロール位置を保つようになりました。VoiceIDのカードにも同じ変更があります。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.70.5** です。変更があるのは`@seams/voice-capture`だけです。
- ウォレットのiframeプロトコルは **25.0.0** のままです。0.70.4のアプリは0.70.5のWalletホストで動きます。
- 3つのパッケージをすべて0.70.5でインストールしてください。データベースの移行はありません。

## リリース 0.70.4

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.70.4** を使います。0.70.2からの破壊的変更はありません。Walletのパッケージにバージョン0.70.3はありません。音声ライブラリーにはあります。

0.70.2からの変更:

- 所有者がノートを編集したとき、`prepare`だけが求めた古い本文の要約リクエストを、Walletが終了します。要約ルートも、モデルへのリクエストを終了します。以前は、入力が止まるたびにモデルの呼び出しが1つ残りました。
- Walletは、`summaryRefusal`の規則に合わない要約を保持しません。以前は、そのような要約が5分間残りました。サーバーのモデルが、人が話せる要約を出さなかった場合、`spoken.note`の結果は拒否`summary_not_speakable`になります。以前は、`summary_unavailable`の`unavailable`でした。
- 要約の作成の2回目のリクエストは、「3D」のように名前の中にある数字を省くようにモデルに求めます。以前は、数字を言葉で書くように求めていました。音声認識は、話された「three D」を再び「3D」と書き、ベリファイアーはそのような単語を数字ごとに読むので、言葉が一致しませんでした。
- 音声リクエストの送信済みまたは署名済みの結果に`attestationUrl`があります。ベリファイアーの呼び出しのOutLayerの記録(TDXクォートを含む)です。Walletが記録を受け取らなかった場合はnullです。アプリは、自分の結果と一緒に証明を表示できます。
- 要約の作成の最後の修復は、数量を保ちます。数字または通貨記号で始まる単語(「10km」「$40m」「2nd」)は文字だけに切り詰めず、結果は`summary_not_speakable`になります。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.70.4** です。`writeSummary`は`{ signal }`を受け取り、`createSummarySource`には上の2つの変更があります。`writeSummary`のドキュメントは、要約が下書きであることを示します。要約が本文に合うことをベリファイアーが確認するのは、コミュニティノートだけです。
- ウォレットのiframeプロトコルは **25.0.0** のままです。Walletホストより先にアプリを更新してください。0.70.2以前のアプリは結果を厳密なキーで読むため、`attestationUrl`を持つ0.70.4のWalletホストからの音声リクエストの成功結果を拒否します(トランザクションの送信後に「Speak-to-Sign … result is invalid」)。0.70.4のアプリは、古いWalletホストの結果も読めます。
- 3つのパッケージをすべて0.70.4でインストールしてください。新しいサーバー設定はなく、データベースの移行もありません。

## リリース 0.70.2

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.70.2** を使います。0.70.1からの破壊的変更はありません。

0.70.1からの変更:

- 新しい呼び出し `seams.near.spoken.prepare({ note? })`。フォームが画面に出たときに呼びます。WalletはSpeak-to-Signのコードを読み込み、`note`がある場合はその本文の要約をSeamsサーバーに求めます。後に続く`spoken.note`の呼び出しは、カードを早く表示します。以前は、カードがこれらの手順を2.5〜3秒待っていました。この呼び出しはカードを表示せず、署名もしません。[音声リクエストの準備](/ja/concepts/auth-methods/speak-to-sign#prepare-a-spoken-request)を参照してください。
- Walletは、ノートの本文ごとに1つの要約を5分間保持します。ノートの2回目の試行でも同じ文が表示されます。以前は、試行のたびにモデルに尋ねたので、文が変わることがありました。
- ノートのリクエストは、Speak-to-Signのコードの読み込み中に要約を求めます。以前は、読み込みの後に求めていました。
- 要約ルートは、数字を含む名前をモデルへの1回のリクエストで書きます。「COP31」は「COP」になります。0.70.1では、そのような名前に2回目のリクエストがあり、約0.5秒長くかかりました。単独の数字には、これまでどおり2回目のリクエストがあります。
- 要約のコードは音声ライブラリーの汎用の部品になり、Walletがそれを使います。
  - `@seams/voice-verdict` **0.70.2** に、音声の要約の規則`summaryRefusal`があります。
  - `@seams/voice-sign/server` **0.70.2** に`writeSummary`があります。Seamsの要約ルートがこれを呼びます。
  - `@seams/voice-sign/summary`は、`createSummarySource`を持つ新しいエントリーです。Walletはこれで要約を保持します。`@seams/wallet`は`@seams/voice-sign`に依存するようになりました。
  - `@seams/voice-capture` **0.70.2** に変更はありません。
- ウォレットのiframeプロトコルは **25.0.0** のままです。新しいメッセージ`PM_SPEAK_TO_SIGN_PREPARE`は任意です。0.70.1のアプリは0.70.2のWalletホストで動きます。`prepare`を呼ぶ0.70.2のアプリには、0.70.2のWalletホストが必要です。
- 3つのパッケージをすべて0.70.2でインストールしてください。新しいサーバー設定はなく、データベースの移行もありません。

## リリース 0.70.1

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.70.1** を使います。0.70.0からの破壊的変更はありません。

0.70.0からの変更:

- 送金、トランザクション、メッセージの結果カードは、長い受取先を短い形で表示します。64文字のインプリシットアカウントは「To 3e2210…7e55」になります。名前付きのアカウントはそのまま表示します。利用者が承認するリクエストは、アカウントを省略せずに示します。受取先のないリクエストは、リクエストのテキストを表示します。以前は「To null」と表示していました。
- ノートの要約ルートは、「COP31」のように数字を含む名前で失敗しなくなりました。モデルへの2回目のリクエストはその単語を示し、数字を言葉で書くか、数字を省くように伝えます。2回の応答のどちらにもそのような単語が残る場合、ルートは各単語の文字だけを残します(「COP31」は「COP」になります)。単独の数字は、これまでどおり`summary_not_speakable`になります。ベリファイアーは、要約がノートに合うことを引き続き確認します。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.70.1** です。`@seams/voice-capture`では、行より長い単語がカードの中で折り返します。以前は、そのような単語がレシートとボタンをカードより広くしていました。
- ウォレットのiframeプロトコルは **25.0.0** のままです。0.70.0のアプリは0.70.1のWalletホストで動きます。
- 3つのパッケージをすべて0.70.1でインストールしてください。データベースの移行はありません。

## リリース 0.70.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.70.0** を使います。0.69.2からアプリへの破壊的変更はありません。サーバーの運用者は最初の項目を読んでください。

0.69.2からの変更:

- Speak-to-Signの検証ルートは、判定を送る前に、ベリファイアーの各呼び出しのTDXクォートを確認します。判定の鍵はOutLayerのプロジェクトに結び付いているので、プロジェクトのすべてのバージョンが同じ鍵で署名します。クォートは実行されたWASMを示します。
  - クォートは、出力をWASMハッシュ `SPEAK_TO_SIGN_OUTLAYER_VERSION_KEY` とプロジェクトに結び付ける必要があります。Intelがクォートに署名し、`worker.outlayer.testnet` が5つの測定値を承認する必要があります。
  - ルートはOutLayerから呼び出しの記録を読みます。最大15秒まで、1秒ごとに試します。
  - 確認が失敗したとき、または記録が時間内に届かないとき、ルートは `attestation_<code>` で `failed` を送ります。例: `attestation_wasm_not_accepted`、`attestation_unavailable`。
  - `verdict` にはOutLayerの記録のURL `attestationUrl` があります。その `timing` には `attestationMs` があります。
  - `SPEAK_TO_SIGN_OUTLAYER_VERSION_KEY` には、サーバーが呼ぶベリファイアーのバージョンのWASMハッシュを設定してください。ルートは別のWASMのクォートを拒否します。[実験的機能: Speak-to-Sign](/ja/concepts/auth-methods/speak-to-sign)を参照してください。
- 任意の`SPEAK_TO_SIGN_OUTLAYER_VENICE_VERSION_KEY`: ベリファイアー(0.14.0以降)の`venice`ビルドのWASMハッシュです。このビルドはクリップをVenice AIに送ります。この変数と`SPEAK_TO_SIGN_NEAR_AI_API_KEY`があると、サーバーは1分に1回NEAR AIを確認します。NEAR AIまたはそのWhisperが停止している間だけ、Veniceが呼び出しを処理します。選ぶのはサーバーだけで、ページは選べません。
  - Venice AIはTEEの中で動かないので、受け取った録音を聞くことができます。その呼び出しのレシートは「Speech to text: Venice AI, outside a TEE」を表示します。
  - クォートの確認は、ルートが呼んだビルドのWASMハッシュだけを受け入れます。`verdict`イベントには`transcriber`(`nearai`または`venice`)があります。
  - Walletのカードは、`0.14.0+venice`のようにビルド名を含むベリファイアーのバージョンを読みます。
- 新しい拒否 `transcriber_not_attested`(ベリファイアー0.14.0以降): ベリファイアーがNEAR AIのゲートウェイのTEEを確認できなかったか、Whisperの応答が確認済みの鍵で開けませんでした。確認が失敗した後、音声は送られません。以前、Walletはこの拒否を`verdict_mismatch`として読んでいました。カードは録音が原因ではないことを示し、「Try again」を表示します。0.70.0より前のアプリはこの理由を読めません。
- 検証ルートは、ベリファイアーの各実行に40秒(以前は15秒)を与え、回答を60秒(以前は30秒)待ちます。ベリファイアーは各モデルを最大30秒待ちます。NEAR AIのWhisperが遅いとき、OutLayerが実行を止めるのではなく、署名付きの拒否(`transcriber_unavailable`)になります。
- Speak-to-Signの支払い済みと署名済みのカードは、TEEレシートを表示します: 「TEE receipt · Intel TDX · OutLayer」、アカウントの声、言葉、ノートの要約の確認、判定のベリファイアーのバージョン、「View TDX quote」。サーバーが `attestationUrl` を送らないとき、レシートにリンクはありません。
- VoiceIDの有効化は、VoiceIDの読み込みが終わるとすぐに最初の録音に進みます。以前は「Activate VoiceID」を押してから「Record sample 1」を押していました。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.70.0** です。`@seams/voice-capture` の結果カードは `receipt`(`PhraseReceipt`)を受け取ります。タイトル、出典、確認済みの行、リンクを、キャプションと詳細の行の間に表示します。`@seams/voice-sign`では、実行時間の上限の既定値が40秒(以前は15秒)、`timeoutMs`の既定値が60,000(以前は20,000)です。
- ウォレットのiframeプロトコルは **25.0.0** のままです。0.69.xのアプリは0.70.0のWalletホストで動きます。このリリースに新しいベリファイアーのバージョンは不要です。
- サーバーとホストされたWalletを同時にデプロイしてください。3つのパッケージをすべて0.70.0でインストールしてください。データベースの移行はありません。

## リリース 0.69.2

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.69.2** を使います。0.69.0からの破壊的変更はありません。

0.69.0からの変更:

- Speak-to-Signカードの確認の表示は「Checking what you said」です。後に続くベリファイアーの段階と合わせて、1行がカードに収まります。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.69.2** です。フォームのカード(ノートなどのコンテキストを持つカード)では、確認の線がマイクの円に入り、マイクがチェックマークに変わります。コンテキストのないカードは、リングとシールのままです。
- ウォレットのiframeプロトコルは **25.0.0** のままです。サーバーとベリファイアー(0.13.0)は変わりません。0.69.0のアプリは0.69.2のWalletホストで動きます。
- 3つのパッケージをすべて0.69.2でインストールしてください。データベースの移行はありません。

## リリース 0.69.0

ブラウザーSDK、サーバーSDK、VoiceIDプラグインは **0.69.0** を使います。このリリースには、Speak-to-Signでコミュニティノートに署名するアプリに影響する破壊的変更があります。

- `spoken.note`は`summary`を受け取りません。アプリはノートだけを渡します。作成者が読み上げる要約はSeamsのサーバーが書くので、アプリが作成者に別の言葉を言わせることはできません。
  - Seamsのサーバーに新しいルート`POST /speak-to-sign/v1/summary`があります。検証ルートと同じようにWallet Sessionを読み、`{ text }`(1〜280文字)を受け取り、NEAR AIの`Qwen/Qwen3.8-27B`に平易な1文を求めます。返答を読み上げのルールで確認し、ルールに合わない場合はもう一度求めます。失敗は`summary_unreachable`、`summary_failed`、`summary_not_speakable`です。
  - このルートは、サーバーに`SPEAK_TO_SIGN_NEAR_AI_API_KEY`があるときだけ存在します。`SPEAK_TO_SIGN_SUMMARY_MODEL`は任意です。
  - 要約がない場合、結果は`summary_unavailable`で利用不可になり、カードは開きません。
  - 音声カードは要約の上にノートを表示します。
- ベリファイアーは **0.13.0**(`1b7771544f3bcf5b3ba9e9bf3ac611f6abad21e7538f67b2666fd8aafc8cf930`)です。Walletは`note_sha256_hex`の代わりに`note_text`を送ります。ベリファイアーはノートをハッシュし、要約がノートの要点を表しているか確認します。合わない要約は`summary_mismatch`、応答がない場合は`summary_check_unavailable`で拒否されます。このWalletを公開する前に、サーバーに0.13.0のバージョンキーを設定してください。
- `add_note`と`rate_note`は、賭けが`msg`で運ぶのと同じように、判定(`verdict_json`、`signature_b64`)をノートのコントラクトに運びます。コサイナーは別の判定を運ぶ呼び出しを拒否します。2つの引数がないノートの呼び出し(古いWalletから)は引き続き受け付けます。
- Walletのステップ: アプリは、アンカーしたカードに最小化を求められます(プレゼンテーションの`minimize: true`、または`WalletStep`の`minimize`プロパティ)。カードは閉じるボタンの横に最小化ボタンを表示します。確認中も表示します。
  - 押すとカードは隠れ、リクエストは続きます。SDKは`onMinimize(restore)`を実行します。`restore()`でカードがまた表示されます。本人の操作が必要なときも、カードはまた表示されます。どちらも`onRestore`を実行します。
  - カードは段階(`recording`、完了数と総数つきの`checking`、`result`)を`onProgress`で伝えます。承認のデータは含みません。
  - 0.69.0より前のWalletホストは`minimize`を拒否します。アプリが送る前に、ホストするWalletをデプロイしてください。
- `@seams/voice-verdict`、`@seams/voice-capture`、`@seams/voice-sign`は **0.69.1** です。音声カードは次のように変わります。
  - 文の上にコンテキスト(ノート)を表示します。フォームのカードは、録音するまで音声の線の代わりに録音ボタンを表示します。
  - `colors`プロパティを受け取ります(まだ実行していない確認の区切りの色`surface3`を含みます)。音声の線は、正弦波の代わりにピクセルで描けます。
  - `voiceBeam: 'none'`でビームを消せます。ビームは最初のフレームからテーマの色を使います。以前は、録音が始まるまで既定のビームを表示していました。
  - 結果を1つのまとまりで表示します: シール、見出し、詳細、ボタン。シールは`appearance.theme.colors`の`voiceSeal`、なければ`voiceLine`の色です。
  - グリッドの行を名前で配置します。独自の行を設定するホストは、その名前を使ってください。
- ウォレットのiframeプロトコルは **25.0.0** です。ノートのメッセージに要約がありません。0.68.1のアプリは0.69.0のWalletホストで動きません。逆も同じです。
- デプロイの順序: OutLayerにベリファイアー0.13.0、次にバージョンキーとNEAR AIのキーを設定したサーバー、次にSDKとホストするWalletを同時に。
- 3つのパッケージをすべて0.69.0でインストールしてください。Speak-to-Signは引き続き実験的機能で、NEARのテストネット専用です。実際の資金では使わないでください。データベースの移行はありません。
