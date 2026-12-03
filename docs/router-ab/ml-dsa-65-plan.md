# ML-DSA-65 threshold signing plan

Status: design selected on 2026-12-03. Step 1 is done. No production code exists.

## Outcome

Each wallet gets a post-quantum NEAR access key that the client and the server control together.

- The client and the SigningWorker each hold one short secret share. No party ever holds the complete key.
- Every signature needs the user's device and the server, as in the Ed25519 and ECDSA lanes.
- Signing emits a standard ML-DSA-65 signature. NEAR and unmodified FIPS 204 verifiers accept it.
- Key generation and signing use no garbled circuits, no oblivious transfer (OT) and no hashing inside secure computation.
- The key cannot be exported. A user leaves a key through NEAR access-key rotation.

## Decisions of 2026-12-03

| Decision                                             | Reason                                                                                                                                    |
| ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| No party sees the complete key, the client included. | This is the purpose of threshold custody. The owner rejected a client-side dealer.                                                        |
| The client and the SigningWorker hold the shares.    | The operator cannot sign alone. A forged authorization is not enough without the client share.                                            |
| No private-key export.                               | A canonical 32-byte seed needs SHAKE inside two-party computation (2PC). Post-quantum migration happens through key rotation in any case. |
| Use the Mithril protocol for (T, N) = (2, 2).        | It needs about 46 kB and 1.4 ms per party for each ML-DSA-65 signature.                                                                   |
| Stop and delete the garbled-circuit ML-DSA work.     | Its signing cost was not practical for a product.                                                                                         |

The earlier investigation gave the shares to Derivers A and B and generated canonical keys inside garbled circuits.
One key generation sent 123,163,254 bytes and took 2.5–2.8 seconds on the native host.
The private signing mask alone needed 35,584,000 table bytes per signing attempt.
A fixed signing schedule that hides the attempt count was estimated at about 34.30 GB.
The last text of that investigation is in [Implementation history](../README.md#implementation-history).

## Roles

| Role                         | ML-DSA responsibility                                                                          |
| ---------------------------- | ---------------------------------------------------------------------------------------------- |
| Client cryptographic runtime | Derives and holds the client share `s_C`. Runs the client side of key generation and signing.  |
| SigningWorker                | Derives and holds the server share `s_S`. Runs the server side of key generation and signing.  |
| Router                       | Forwards admitted messages, checks public consistency and runs Combine. Holds no secret share. |
| Gateway                      | Admits each operation through the existing wallet permissions and usage limits.                |
| Derivers A and B             | Take no part. ML-DSA needs no tenant-root computation.                                         |

The SigningWorker never receives `s_C`. The client never receives `s_S`.

## Protocol

The source is Celi, del Pino, Espitau, Niot and Prest,
[Efficient Threshold ML-DSA](https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_celi.pdf),
USENIX Security 2026. This plan calls it Mithril.
Its [full version](https://eprint.iacr.org/2026/013) holds the distributed key generation and the parameters for each security level.
The [authors' Go implementation](https://github.com/Threshold-ML-DSA/Threshold-ML-DSA) builds on CIRCL.
It describes itself as an academic prototype that is not ready for production.

ML-DSA-65 uses (k, ℓ) = (6, 5), η = 4, τ = 49, β = 196, γ1 = 2^19, γ2 = (q − 1)/32, ω = 55 and d = 13.

### Share derivation

Each party derives its share, so that recovery can reproduce it.
Both derivations use the FIPS 204 `ExpandS` procedure on a 64-byte seed.
`ExpandS` gives polynomials with coefficients uniform in `[−η, η]`, the distribution that Mithril requires.

- The client seed is a domain-separated SHAKE256 expansion of the wallet custody seed, the wallet identifier and the key version.
- The server seed is a domain-separated SHAKE256 expansion of a SigningWorker ML-DSA root, the tenant, the wallet identifier and the key version.

The domain labels keep both seeds separate from all Ed25519 and ECDSA material.
The client opens the custody seed only inside the operation that derives `s_C`, as [Spec 2](../spec-2-auth-custody-and-credentials.md) requires.

### Key generation

Mithril uses short replicated secret sharing.
For (T, N) = (2, 2), each secret belongs to exactly one party, so no dealer is needed.
The distributed key generation should reduce to these steps.
Confirm them against the full version before implementation.

1. The client and the SigningWorker create the public seed `rho` through commit and reveal.
2. Each party derives its share `s_C` or `s_S` as described above.
3. Each party commits to `t_i = [A | I]·s_i`, then reveals it.
4. Both parties compute `t = t_C + t_S` and `(t1, t0) = Power2Round(t, d)`.
5. The public key is `(rho, t1)` in the FIPS 204 encoding. `tr` is the FIPS 204 hash of that encoding.

The wallet records `rho`, `t_C` and `t_S` as public key-binding data.
A later derivation of either share must reproduce its recorded `t_i`.
A repeated key generation for the same wallet and version gives the same key, so retries are safe.

The combined secret `s_C + s_S` has coefficients in `[−2η, 2η]`.
That range is outside the FIPS 204 private-key encoding. This is a second reason why no standard export exists.

Theorem 3.2 reduces unforgeability to ML-DSA unforgeability and MLWE hardness in the random-oracle model.
The bound covers up to 2^50 signing queries.
The 7–12-bit security loss in section 3.4 applies only to a posteriori sharing of an existing key.
This design does not use that procedure.

### Signing

One protocol execution runs K instances in parallel (figures 6 and 7):

1. Round 1: each party samples `r_i` from the hyperball distribution, computes `w_i = [A | I]·r_i`, and sends a hash commitment to `w_i`.
   This round does not depend on the message. The client can run it when the review screen opens.
2. Round 2: each party reveals `w_i`.
3. Round 3: each party checks the other commitment and computes `w = w_C + w_S`, `w1 = HighBits(w, 2γ2)`, `c_tilde = H(mu || w1)` and `c = SampleInBall(c_tilde)`.
   It then computes `z_i` from `c·s_i + r_i` with per-party hyperball rejection. A rejected instance returns nothing.
4. Combine: the Router sums the accepted responses into `z` and computes the error `δ` and the hint `h`.
   It checks `‖z‖∞ < γ1 − β`, `‖δ‖∞ ≤ γ2` and `‖h‖1 ≤ ω`, and outputs `(c_tilde, z, h)`.
   If no instance passes, a new execution starts.

The parameters give each execution a success probability of at least 1/2.
Table 9 reports 1.4 ms of computation and 45.8 kB per party for ML-DSA-65, averaged over successful signatures.
Those figures come from single-threaded Go on a MacBook M3.
With round 1 prepared, each execution needs about two client–server round trips.

These values become public: `w_i` for every instance, including rejected ones, and the accepted `z_i`.
The proof covers the rejected commitments (Game 9). Rejected responses never leave their party.

Each `r_i` may meet only one challenge.
Two challenges on the same `r_i` reveal the share, because `z − z' = (c − c')·s_i`.

- The client keeps round-1 state in memory only. A page reload discards it.
- The SigningWorker stores round-1 state and consumes it atomically before it computes `z_S`.
- A retry starts a new execution with fresh state.

The response follows a hyperball distribution, not the uniform FIPS 204 distribution.
Standard verifiers accept the signature (remark 3). This does not give FIPS module validation.

## Fixed requirements

- Both parties are required to sign. If one is missing, the operation fails without reconstruction.
- The Gateway admits each operation. The SigningWorker checks the authorization before it consumes round-1 state.
- The client authorizes the exact wallet, key, message and operation, and checks them before it sends `z_C`.
- Every released signature passes standard verification before the signing boundary returns it.
- Use the exact FIPS 204 encodings: a 1,952-byte public key and a 3,309-byte signature.
- Format the message with the pure ML-DSA context that the pinned NEAR verifier uses.
- Targets: p95 of one second for warm signing and of five seconds for key generation.

Signing needs no confidential channel, because no secret crosses between the parties.
Device linking moves `s_C` and must use ML-KEM encryption.
No elliptic curve protects the key material.
Client authorization and message authentication still use classical cryptography.
Do not claim more than that.

## Recovery and device linking

**A wiped client recovers its share.** The user restores access through the existing paths in Spec 2:
another linked device, a synced passkey, or a recovery code that adds a new sign-in method.
Recovery opens the custody seed, and the client derives the same `s_C`.
The derived share must reproduce the recorded `t_C`, as the custody ceremony requires for other keys.

**A linked device receives the client share.** Under Spec 2, a linked device never receives the custody seed.
The source device therefore sends `s_C` to the new device, encrypted to the new device's ML-KEM key through the Router.
The new device checks `s_C` against the recorded `t_C` before it stores it.
The authority manifest must name the ML-DSA key, as the key-selection UI plan requires.

**Device removal stays server-side.** The server refuses requests from a removed device, as it does for Ed25519.
A removed device still knows `s_C`. It cannot sign without the SigningWorker.

**The SigningWorker recovers its share from its root.**
Each tenant has one SigningWorker ML-DSA root. The SigningWorker's availability backup and the tenant recovery package in
[Spec 6](../spec-6-tenant-roots-recovery-and-portability.md) must carry it.
A restored SigningWorker then reproduces every server share. No per-wallet backup is needed.
A tenant-root share refresh does not change this root.

Two risks stay:

- If the SigningWorker loses its root and every backup, the server shares are gone. The account then needs another key.
- Without export, the user has no exit path if the operator stops. Only a second key on the account gives one.

## Open decisions for the owner

1. **The Ed25519 key after enrollment.** The account has post-quantum protection only after every Ed25519 full-access key is deleted.
   The [key-selection UI plan](ml-dsa--ui-near-key-selection-plan.md) treats ML-DSA as a backup key.
   Decide when the ML-DSA key becomes primary and when the Ed25519 keys go.
2. **Classical authorization.** Passkeys (P-256), Email OTP and device keys admit signing requests.
   A forged authorization alone cannot sign, because the attacker also needs `s_C`.
   A stolen `s_C` together with a forged authorization can sign. Track post-quantum authorization as separate work.
3. **Per-device keys.** A separate ML-DSA access key for each device, plus a recovery key, would make device removal a `DeleteKey` action on chain.
   It costs one AddKey transaction for each device link and adds keys to the selection UI. Decide whether to add it after the first release.

## Steps

### 1 Delete the garbled-circuit ML-DSA work

Done on 2026-12-03. The Yao runtime, OT families, circuits, Cloudflare kernels, transport probe,
investigation tool and evidence for the garbled-circuit design are deleted.
`ml-dsa-near-network-20261013.json` stays, because it records NEAR protocol versions.

### 2 Pin the protocol

- [ ] Pin the full-version revision, its distributed key generation, and the ML-DSA-65 parameters (K, r, r', ν, M) for (2, 2).
- [ ] Pin the Go implementation commit and the CIRCL version. Record the license before any port.
- [ ] Pin the FIPS 204 edition and its errata. Use RustCrypto ML-DSA and OpenSSL 3.6 as independent verifiers.
- [ ] Specify the hyperball sampler: fixed-point precision, deterministic WASM behavior and constant-time handling.
- [ ] Specify both share derivations, their domain labels and the key version.
- [ ] Write a short protocol specification: messages, encodings, party state, aborts and retries.

### 3 Build the Rust core

- [ ] Add one transport-independent crate for share derivation, key generation, the three rounds and Combine.
      Follow the pattern of the existing `router-ab-ecdsa-*` crates. Build it for the client WASM runtime and for Workers.
- [ ] Model round-1 state as a single-use type that the response step consumes by value. Zeroize secret types.
- [ ] Reuse FIPS 204 primitives, such as `ExpandA` and `ExpandS`, from a pinned implementation where its public API allows.
- [ ] Check the core against the Go prototype with fixed randomness.
- [ ] Verify every combined signature with RustCrypto ML-DSA, OpenSSL and the pinned NEAR verifier.
- [ ] Run the client and the SigningWorker in separate host processes. Measure CPU per party, bytes per message and executions per signature.

### 4 Run in the browser and on Cloudflare

- [ ] Run the client side in the client cryptographic runtime. Keep its round-1 state in memory only.
- [ ] Add ML-DSA per-key state to the SigningWorker. Consume round-1 state atomically in its Durable Object.
- [ ] Add the SigningWorker ML-DSA root to its availability backup and to the tenant recovery package.
- [ ] Run Combine and standard verification in the Router.
- [ ] Measure client round 1 at review time against round 1 at signing time.
- [ ] Measure warm signing and key generation at concurrency 1, 4 and 16. Report p50, p95, CPU, memory and bytes.

### 5 Integrate custody, NEAR and the SDK

- [ ] Derive `s_C` from the custody seed in registration, unlock and recovery. Check it against the recorded `t_C`.
- [ ] Add the ML-KEM transfer of `s_C` to device linking.
- [ ] Add explicit ML-DSA-65 variants to the SDK and to the `wasm/near_signer` types.
      Cover key parsing, Borsh encoding, access-key lookup by hashed handle and transaction size.
- [ ] Enrollment: generate the key, then add it to the account with an AddKey action that the current key signs.
- [ ] Rotation: add a new ML-DSA key, then delete the old key.
- [ ] Verify feature activation on the target network before enablement.

### 6 Prove the lifecycle through E2E scenarios

Use the top-level `tests/` workspace. Use generated cryptographic vectors only for their normative purposes.

- [ ] Generate a key, add it to a testnet account and submit a threshold-signed transaction.
- [ ] Wipe the client, recover with the recovery code and sign with the same key.
- [ ] Link a second device and sign from it. Remove it and verify that the server refuses its requests.
- [ ] Restore the SigningWorker from its backup and sign with the same key.
- [ ] Make the SigningWorker unavailable. Verify terminal failure and a successful next operation.
- [ ] Interrupt signing after round 1. Verify that the next attempt uses fresh state and that reused state is refused.
- [ ] Refuse replayed, wrong-party, expired and cross-wallet requests at their existing boundaries.
- [ ] Run concurrent signing with pool exhaustion.
- [ ] Rotate to a new ML-DSA key and delete the old one.

### 7 Review and release

- [ ] Obtain a focused cryptographic review of the composition, the share derivations and the sampler.
- [ ] Update Specs 2, 5 and 6, the Wallet behavior specification and Intended Behaviours with the implementation.
- [ ] Package exact SDK and Worker releases. Consume them in `seams-monorepo` and run staging acceptance.

## Measurement rules

Measure signer service time from the Gateway's admitted-operation request to the returned signature or public key.
Include admission, queue time and client–server round trips. Measure wallet interaction and NEAR confirmation separately.
For each campaign, report source commits, parameters, sample counts, executions per signature, p50 and p95,
CPU and peak memory per party, and bytes in each direction.
Start with 100 warm successful operations. Use a larger campaign for any p99 claim.
