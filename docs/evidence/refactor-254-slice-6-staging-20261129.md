# Refactor 254 Slice 6: the staging deploy of Wallet 0.77.0 with SaySo

Dates: 2026-11-28 and 2026-11-29 (UTC). Plan:
[Refactor 254](../refactor-254-speak-to-sign-verifier-backends.md), Section 6, "Slice 6 result".

**Result.** Staging runs 0.77.0 with the SaySo backend, and the whole path works there with a
synthetic voice: enrollment after a passkey unlock, the verify, the Wallet's check, the co-signer
and the signature. G3 passes through the Gateway: p95 3.83 s of 62 verifies (Q17). The owner's
voice and a real payment are open.

## Measured

| Check                                                                             | Result                                                                                                                                               |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| The four regional Gateways (Cloudflare API)                                       | Each has `SPEAK_TO_SIGN_BACKEND=sayso`, `SAYSO` bound to `sayso-verifier-staging-testnet`, and the secret `SAYSO_API_KEY`; none has the OutLayer key |
| `GET /.well-known/webauthn` of the Gateway                                        | 200                                                                                                                                                  |
| `POST /speak-to-sign/v1/verify` with no session                                   | 401 `unauthorized`: the route is mounted                                                                                                             |
| `spoken_intent_bg.wasm` in `/sdk/workers/` and `/sdk/` of `staging.sign.seams.sh` | 200, `application/wasm`, the bytes of npm `@seams/mpc-wallet` 0.77.0                                                                                 |
| The same files on that host in Chromium                                           | `WebAssembly.compileStreaming` compiles both under the page's policy; both export `heard_words`                                                      |
| The SaySo lane                                                                    | Worker version `43b22fac` (SaySo `d6ccbea`), deployed                                                                                                |

## The path on staging (2026-11-29, 05:20 to 05:36 UTC)

The runner is `s2s-runner.mjs`: Chromium on one Mac, a CDP virtual passkey, and the
`speak-to-pay` copy on npm 0.77.0, with a key of the project "Seams Wallet" that the owner made.
Each run creates a wallet. The voice is macOS `say`. It signs NEP-413 messages and sends no
transaction.

| Check                                            | Result                                                                                                                                   |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Enrollment                                       | 4 of 4: a passkey unlock (`/wallet/unlock/challenge` and `/verify`) first, then `enrolled`; agreement 628 to 678                         |
| The WASM in Wallet core                          | `/sdk/workers/spoken_intent_bg.wasm?v=0.77.0` of `staging.sign.seams.sh`: 200, `application/wasm`                                        |
| The verdict                                      | `sayso/0.2.0`, signed by the key that 0.77.0 pins for testnet (`3d96c3d2…`)                                                              |
| Spoken messages of the enrolled voice            | 61 of 64 approved by `voice`; the co-signer answered 200 to each of the 61 (`/router-ab/ed25519/sign/prepare`), and got no other request |
| The 3 others                                     | Refused by the Wallet for the words that Whisper wrote: "is checked too" (as check two), "Ko-fi" (coffee) and "vali" (valley)            |
| Another speaker (`say` voice Daniel, 3 messages) | 3 of 3 refused: `speaker`, scores 155 to 195; the enrolled voice scores 767 to 874                                                       |
| VoiceID off                                      | `disabled`                                                                                                                               |

**The time (Q17).** The browser's time from the verify request to the verdict, for the 62 messages
of the two timed runs. SaySo's own time is the `ms.total` of its answer. The percentiles are
nearest rank.

| Run                 | n   | p50    | p95    | Maximum | Above 4 s |
| ------------------- | --- | ------ | ------ | ------- | --------- |
| First (05:22 UTC)   | 22  | 2.56 s | 3.96 s | 4.15 s  | 1         |
| Second (05:28 UTC)  | 40  | 1.91 s | 3.26 s | 3.78 s  | 0         |
| Both                | 62  | 2.13 s | 3.83 s | 4.15 s  | 1         |
| Both, SaySo alone   | 62  | 1.77 s | 3.46 s | 3.72 s  | 0         |
| Both, outside SaySo | 62  | 0.40 s | 0.71 s | 0.76 s  | 0         |

- G3 asks for p95 of 4 s or less. It passes with 0.17 s to spare.
- The Whisper turbo call sets the time. 35 of the 62 verifies used the hedged second call.
- From the end of speech to the receipt: p50 4.13 s, p95 5.92 s (60 approved messages).
- Not measured here: a cold speaker container through the Gateway, a network other than this Mac's,
  and another time of day.
- Staging takes keys of one environment only, `proj_db2c591c95dc4d66ac10b3fec96b3e27:dev`. A key
  of another project gives 403 `publishable_key_environment_mismatch`.

## The local check (2026-11-29)

This check runs the 0.77.0 source (`b193a30b8`) with the real local Gateway, MPC Router and
co-signer, Chromium and a CDP virtual passkey. A stub Worker stands for SaySo behind the `SAYSO`
binding, and its throwaway key is added to the pins of the copy. The harness's NEAR RPC is also a
stub, so no transaction leaves the computer. The voice is macOS `say`. The run made 22 verify
route calls.

| Check                                                                            | Result                                                                                                                               |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Enrollment                                                                       | A passkey unlock (`/wallet/unlock/challenge`, `/verify`) runs first. Then three WAVs go to the Gateway: `enrolled`                   |
| The WASM in Wallet core                                                          | Core loads `/sdk/workers/spoken_intent_bg.wasm` as `application/wasm` and decides the words                                          |
| A spoken message                                                                 | `approved` by `voice`, with no Wallet confirm                                                                                        |
| Transfers of 10 and 11 NEAR                                                      | The voice alone approves both; the co-signer answers 200. The stubbed RPC has no outcome, so the Wallet reports `submission_unknown` |
| A sentence of 17 words                                                           | `summary_not_speakable`, and no verify call                                                                                          |
| Wallet: other words                                                              | `words`, with the heard words on the card                                                                                            |
| Wallet: wrong signer, recording, person or mock verifier                         | `verdict_mismatch`, each with its own detail; no signing request leaves                                                              |
| Wallet: voice refused                                                            | `speaker`                                                                                                                            |
| Co-signer: a used verdict                                                        | 409 `reused`                                                                                                                         |
| Co-signer: the verdict of another amount                                         | 403 `request_mismatch`                                                                                                               |
| Co-signer: changed signature or changed words                                    | 403 `signature_invalid`                                                                                                              |
| Co-signer: an authentic verdict with other words or another person               | 403 `request_mismatch`                                                                                                               |
| Co-signer: an authentic verdict of a mock verifier, or with the outcome `refuse` | 403 `verdict_invalid`                                                                                                                |
| Co-signer: an authentic verdict that is expired                                  | 403 `expired`                                                                                                                        |
| Co-signer: the control, signed again and unchanged                               | 200                                                                                                                                  |
| VoiceID off                                                                      | The template delete runs through the binding: `disabled`                                                                             |
| Recordings against SaySo                                                         | All 23 WAVs have the same digest in the deployed `sayso_wasm.wasm`, and pass its speech gate                                         |

- The attacks on the co-signer change the signing request after the Wallet's own check, because
  the Wallet refuses a bad verdict first.
- One verify answered 503 when `wrangler dev` restarted its Worker. The Wallet reported
  `verifier_unavailable` and signed nothing.
- A stub gives no measure of speed or of voice. The staging runs above do.
- The files are in the Refactor 254 side notes folder, `slice-6-check/local/`.

## The staging outage

- About 13:55 to 14:54 on 2026-11-28, the Gateway answered 500 to every route, because the stale
  secret `SPEAK_TO_SIGN_OUTLAYER_PAYMENT_KEY` stopped it at start. Then it answered 403 until the
  activation rerun passed at about 14:56.
- Until the frontend run ended at about 15:17, the 0.77.0 Gateway ran with the 0.76.0 Wallet host,
  which refuse each other's passkey options and Email OTP release bodies.
- The first version of the check runner sent about 240 refused registration requests to staging
  on 2026-11-29, because it repeated a click. It now stops at the first refusal.
