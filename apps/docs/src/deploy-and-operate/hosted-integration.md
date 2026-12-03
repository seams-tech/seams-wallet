---
title: Hosted integration
description: Serve the Seams wallet service and SDK runtime assets from a dedicated HTTPS wallet origin and connect an allowed application origin.
---

# Hosted integration

The product application imports `@seams/mpc-wallet/client` and `@seams/mpc-wallet/react`. A dedicated wallet origin serves
the wallet service, SDK support assets, workers, and export viewer used by the
isolated iframe.

## Required routes

Deploy the wallet service at the configured `walletServicePath` and runtime assets at
`sdkBasePath`. Preserve asset content types. Cache immutable files whose names contain
content hashes. Prevent stale HTML from selecting an old runtime manifest.

The application configures the absolute HTTPS wallet origin. It should not
proxy wallet routes through the application origin or serve a second copy of
the runtime assets.

Set the relayer URL in the application's SDK configuration. The wallet service
uses that URL without a separate list of relayer origins in its HTML document.

## Local development with a hosted wallet

Use trusted HTTPS for the local application when it embeds a remote HTTPS wallet.
Chrome can reject passkey registration and unlock from an HTTP loopback application,
including `http://localhost` and `http://127.0.0.1`. Its error can say
“WebAuthn is not supported on sites with TLS certificate errors.” This message can
refer to the containing application tab even when the wallet certificate is valid.

Serve the application through a local HTTPS server or reverse proxy. Use a
certificate issued by a local certificate authority that the browser trusts.
For example, proxy `https://localhost:4319` to a development server at
`http://127.0.0.1:4318`. Do not bypass certificate validation.

Register the exact HTTPS application origin, including its port, in the
environment's browser-origin policies. Check Gateway CORS, wallet framing policy,
and iframe message origins. Preserve the hosted wallet origin and its RP ID.
Verify registration and existing-wallet unlock with the browser's native device
prompt. A virtual authenticator does not verify native browser security checks.

## Prepare registration through the hosted menu

Use `HostedSeamsAuthMenu` for registration when setup should start before the
user selects the passkey button. The menu prepares the exact wallet, signer
selection, and passkey challenge while the registration view is open. The
passkey button consumes that preparation. Closing the menu cancels its local
preparation. An expired preparation cannot start a credential request.

<<< ../examples/hosted-auth-menu.tsx

Render `HostedRegistration` inside `SeamsWebProvider`. Supply the outcome handler
for your application. `SignInIntentButton` downloads code on intent and calls
your `onOpen` handler on click. That handler mounts your hosted auth menu.

`authMenu.prepare()` downloads sign-in code. It does not reserve a wallet or
prepare a registration challenge. The registration view starts that work.
Calling `registration.registerWallet()` directly starts setup within the call,
before the passkey prompt. There is no separate public preparation handle.

The hosted Gateway schedules optional pair preparation through `waitUntil`.
It persists the wallet's object addresses before the setup response. Pair
preparation can overlap the passkey prompt, but Yao execution still requires
the verified passkey proof. The normal execution path can recover when optional
preparation fails or expires.

Earlier setup reduces the wait after the user's passkey selection only when
the menu stays open long enough. It does not reduce total server work.

## Release verification

- Load the wallet service directly and confirm the expected release identity.
- Register and unlock from an allowed app origin.
- Verify that an unlisted origin is rejected.
- Exercise one signing confirmation, cancellation, and retryable failure.
- Confirm workers and WASM load under the production CSP.
- Confirm export content remains inside the wallet-origin viewer.

Use the published `@seams/host/wallet-origin-html` asset only for the
supported hosted-wallet build path. Keep package code and hosted assets on the
same compatible release.

## Release 0.83.0

Pin `@seams/auth`, `@seams/mpc-wallet`, `@seams/wallet-connect` and `@seams/host` to **0.83.0**. Pin `@seams/cli` to **0.29.0**. See the [recovery CLI guide](/deploy-and-operate/recovery-cli) for its signed native assets.

If you upgrade from 0.81.0 or older, do the steps of each release since then in the [release notes](/releases) first. In 0.77.0 the packages got new names, in 0.78.0 the Router and SigningWorker Workers changed and two signer D1 migrations came, in 0.79.0 the audience `wallet` of an Auth Worker got the purpose `transaction_sign`, in 0.80.0 VoiceID stepped up a signature with a proof of that one operation, in 0.81.0 a Gateway that trusts an Auth Worker sent the code of a wallet with no account itself, and in 0.82.0 the Auth Worker got the purposes `device_link` and `wallet_relocation`, before the Gateway and the Wallet host.

Deploy 0.83.0 in this order:

1. Deploy the account origin of `@seams/host` 0.83.0: the account frame document and `account-frame.js` of `@seams/host/account-origin`. A new account frame also serves apps of 0.82.0. An account frame of 0.82.0 refuses the menu of an app of 0.83.0. Deploy the Gateway and the Wallet host of the same release with it. The Gateway does not change, and the Wallet host changes only the VoiceID icon, so their order does not matter.
2. Deploy the apps.

The Auth Worker, the Router and SigningWorker Workers, the signer D1 migrations and the auth D1 migrations do not change.

The Auth Worker of Seams Auth (`@seams/host/auth-worker`) is optional in 0.83.0. A Gateway with no `AUTH_ISSUER` and no `AUTH_JWKS_JSON` works as before. A router that sends wallet requests to a home region must also send `/wallet/email-otp/statement`, `/wallet/method-removal` and `/wallet/method-source` there.

Speak-to-Sign (experimental, NEAR testnet only) is a part of `@seams/mpc-wallet`. See [Experimental: Speak-to-Sign](/concepts/auth-methods/speak-to-sign#prepare-the-wallet-host), and [VoiceID setup](/concepts/auth-methods/voiceid#prepare-the-wallet-host) for the app and host steps.

The Gateway serves `/router-ab/ed25519/yao/reissue/admit` and
`/router-ab/ed25519/yao/reissue/execute`. A Gateway that you assemble yourself
routes them to `handleRouterAbEd25519YaoReissueRequestV1` from
`@seams/host/cloud-host`. The Router project policy must allow the
`reissue` work kind.

APAC wallet objects request Southeast Asia placement through `apac-se`.
Verify the actual object and database locations before accepting a hosted
deployment. The Console relocation caller must use the same placement hint.

An expired initial tenant authorization can be renewed only before its creation journal starts.
The Router records a durable fence before Console issues the replacement authorization.
The fence blocks delayed requests under the expired authorization.
Started ceremonies retain their exact original authorization for recovery.
Deploy the matching wallet host, Gateway, Wallet Runtime, Router, control plane,
both Derivers, and Signing Worker.
The private address-allocation response carries a batch, so the custody
Workers must move together. The application and wallet host both use public
wallet iframe protocol **25.0.0**.

Registration reuses committed admission, commits custody with its completion
receipt, and can finish after A's validated completion without waiting for B's
preparation reply. Hosted activation also schedules obsolete ceremony cleanup
after its response. These changes preserve proof, custody, and replay checks.

### Speak-to-Sign verifier

The Speak-to-Sign verifier of the Wallet is SaySo, a Cloudflare Worker. OutLayer is off. A lane with a verifier sets these items on its Gateway Worker:

| Setting                 | Kind            | Value                                    |
| ----------------------- | --------------- | ---------------------------------------- |
| `SPEAK_TO_SIGN_BACKEND` | Variable        | `sayso`                                  |
| `SAYSO`                 | Service binding | The SaySo Worker of the lane             |
| `SAYSO_API_KEY`         | Secret          | The `SAYSO_API_KEY` of that SaySo Worker |

- Give each lane its own SaySo Worker, with its own verdict key and API key. Today only `staging-testnet` has a verifier. The Wallet pins the verdict key of its SaySo Worker for testnet.
- Deploy a SaySo Worker that serves `POST /v1/template/delete` before the Gateway and the Wallet host. The Wallet deletes the owner's voice template when VoiceID goes off, and a failed delete keeps VoiceID on.
- A lane with no verifier sets none of these items and no `SPEAK_TO_SIGN_OUTLAYER_*` variable. Its Gateway has no verify route.
- A Gateway with the `SPEAK_TO_SIGN_OUTLAYER_*` variables of 0.76.0 and no `SPEAK_TO_SIGN_BACKEND` stops at start. Remove the variables. A Gateway with `SPEAK_TO_SIGN_BACKEND=outlayer` answers each verify request of this Wallet with 409 `backend_mismatch`.
- Each owner enrolls the voice again: SaySo has no template of the OutLayer verifier.

See [Configure the Seams server](/concepts/auth-methods/speak-to-sign#configure-the-seams-server) for the routes and the co-signer check.

## Registration completion

Apply the Gateway's signer D1 migrations before the new Gateway serves. They make the
table that holds registration completions that the directory has not acknowledged.

A registration response no longer waits for the directory write of its completion.
The Gateway activates the wallet and records the completion as pending in one local
transaction, then sends the completion after the response. Signing works at once.
If that write fails, the Gateway's scheduled handler resends the same session digest
and expiry until the directory acknowledges it. A Gateway that you assemble with your
own registration authority must call `resumeRegistrationDirectoryPublicationsV1` from
`@seams/host/cloud-host` in its scheduled handler, for example once a minute.
The bundled local Gateway Worker does this.

Until the directory acknowledges a completion, normally within a second, the wallet
is absent from the Console wallet list and the wallet cannot move to another region.
A backend that reads the wallet list right after a registration can miss the new
wallet for that time.

## Regional routing

In a regional deployment, registration assigns each wallet its own home.
The shared directory routes future lifecycle and signing requests to that home,
including requests from linked devices and travelling users. The home changes
only when the owner moves the wallet to another region. Different wallets
in the same project can have different homes. See
[per-wallet homes](/concepts/architecture#per-wallet-regional-homes).

Use the configured Gateway URL from your project. Applications do not select a D1
database or pass a region on each signing request. Operators verify the regional Worker
bindings, D1 primary served region, and DO/Container placement before accepting a home.
A directory failure must report the operation as unavailable. It cannot authorize a
write in another region.
