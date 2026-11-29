# Refactor 254 Slice 6: the staging deploy of Wallet 0.77.0 with SaySo

Dates: 2026-11-28 and 2026-11-29 (UTC). Plan:
[Refactor 254](../refactor-254-speak-to-sign-verifier-backends.md), Section 6, "Slice 6 result".

**Result.** Staging runs 0.77.0 with the SaySo backend. Its configuration and its WASM files are
checked. No enrollment and no verify has run through the Gateway yet, so Q17's measure through
the Gateway is open.

## Measured

| Check | Result |
| --- | --- |
| The four regional Gateways (Cloudflare API) | Each has `SPEAK_TO_SIGN_BACKEND=sayso`, `SAYSO` bound to `sayso-verifier-staging-testnet`, and the secret `SAYSO_API_KEY`; none has the OutLayer key |
| `GET /.well-known/webauthn` of the Gateway | 200 |
| `POST /speak-to-sign/v1/verify` with no session | 401 `unauthorized`: the route is mounted |
| `spoken_intent_bg.wasm` in `/sdk/workers/` and `/sdk/` of `staging.sign.seams.sh` | 200, `application/wasm`, the bytes of npm `@seams/mpc-wallet` 0.77.0 |
| The same files on that host in Chromium | `WebAssembly.compileStreaming` compiles both under the page's policy; both export `heard_words` |
| The SaySo lane | Worker version `43b22fac` (SaySo `d6ccbea`), deployed |

The browser check compiles the file. It does not show that Wallet core loads it in a verify.

## Not measured

- The passkey unlock of an enrollment, a call through the `SAYSO` binding, the co-signer's check of
  a SaySo verdict, and the verify time through the Gateway.
- The reason: the check has no key that staging takes. A read of the staging Console database
  (names and counts) shows that the demo's project `proj_mv5fzezy_4ztf60` is not there, and the
  Gateway answers its key with 401 `publishable_key_invalid`.
- Staging creates wallets for one environment only:
  `proj_db2c591c95dc4d66ac10b3fec96b3e27:dev`, the project "Seams Wallet" of the organization
  "Seams" (`org_cld5qibmpgmr`), which has one owner and no other member. A key of "Seams Staging"
  gives 403 `publishable_key_environment_mismatch`. The two organizations share no Console user.

## The staging outage

- About 13:55 to 14:54 on 2026-11-28, the Gateway answered 500 to every route, because the stale
  secret `SPEAK_TO_SIGN_OUTLAYER_PAYMENT_KEY` stopped it at start. Then it answered 403 until the
  activation rerun passed at about 14:56.
- Until the frontend run ended at about 15:17, the 0.77.0 Gateway ran with the 0.76.0 Wallet host,
  which refuse each other's passkey options and Email OTP release bodies.
- The first version of the check runner sent about 240 refused registration requests to staging
  on 2026-11-29, because it repeated a click. It now stops at the first refusal.
