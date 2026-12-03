# ML-DSA-65 threshold signing plan

Status: design selected on 2026-12-03. Step 1 is done. No production code exists.

## Outcome

Each wallet gets a post-quantum NEAR access key that two server roles control together.

- Server roles A and B each hold one short secret share. No party ever holds the complete key, the client included.
- Signing emits a standard ML-DSA-65 signature. NEAR and unmodified FIPS 204 verifiers accept it.
- Key generation and signing use no garbled circuits, no oblivious transfer (OT) and no hashing inside secure computation.
- The key cannot be exported. A user leaves a key through NEAR access-key rotation.

## Decisions of 2026-12-03

| Decision                                             | Reason                                                                                                                                    |
| ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| No party sees the complete key, the client included. | This is the purpose of threshold custody. The owner rejected a client-side dealer.                                                        |
| No private-key export.                               | A canonical 32-byte seed needs SHAKE inside two-party computation (2PC). Post-quantum migration happens through key rotation in any case. |
| Use the Mithril protocol for (T, N) = (2, 2).        | It needs about 46 kB and 1.4 ms per role for each ML-DSA-65 signature.                                                                    |
| Stop and delete the garbled-circuit ML-DSA work.     | Its signing cost was not practical for a product.                                                                                         |

The earlier investigation generated canonical keys inside garbled circuits.
One key generation sent 123,163,254 bytes and took 2.5–2.8 seconds on the native host.
The private signing mask alone needed 35,584,000 table bytes per signing attempt.
A fixed signing schedule that hides the attempt count was estimated at about 34.30 GB.
The last text of that investigation is in [Implementation history](../README.md#implementation-history).

## Protocol

The source is Celi, del Pino, Espitau, Niot and Prest,
[Efficient Threshold ML-DSA](https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_celi.pdf),
USENIX Security 2026. This plan calls it Mithril.
Its [full version](https://eprint.iacr.org/2026/013) holds the distributed key generation and the parameters for each security level.
The [authors' Go implementation](https://github.com/Threshold-ML-DSA/Threshold-ML-DSA) builds on CIRCL.
It describes itself as an academic prototype that is not ready for production.

ML-DSA-65 uses (k, ℓ) = (6, 5), η = 4, τ = 49, β = 196, γ1 = 2^19, γ2 = (q − 1)/32, ω = 55 and d = 13.

### Key generation

Mithril uses short replicated secret sharing.
For (T, N) = (2, 2), each secret belongs to exactly one role.
Each role can therefore sample its own secret without a dealer.
For two roles, the distributed key generation should reduce to these steps.
Confirm them against the full version before implementation.

1. A and B create the public seed `rho` through commit and reveal.
2. Each role samples its secret `s_i` uniformly from `[−η, η]` for all ℓ + k polynomials.
   The recovery proposal below replaces this sampling with a derivation from a role-private root.
3. Each role commits to `t_i = [A | I]·s_i`, then reveals it.
4. Both roles compute `t = t_A + t_B` and `(t1, t0) = Power2Round(t, d)`.
5. The public key is `(rho, t1)` in the FIPS 204 encoding. `tr` is the FIPS 204 hash of that encoding.

Each role keeps only its own `s_i`. No secret crosses between the roles.
The combined secret `s_A + s_B` has coefficients in `[−2η, 2η]`.
That range is outside the FIPS 204 private-key encoding. This is a second reason why no standard export exists.

Theorem 3.2 reduces unforgeability to ML-DSA unforgeability and MLWE hardness in the random-oracle model.
The bound covers up to 2^50 signing queries.
The 7–12-bit security loss in section 3.4 applies only to a posteriori sharing of an existing key.
This design does not use that procedure.

### Signing

One protocol execution runs K instances in parallel (figures 6 and 7):

1. Round 1: each role samples `r_i` from the hyperball distribution, computes `w_i = [A | I]·r_i`, and sends a hash commitment to `w_i`.
   This round does not depend on the message, so a role can prepare it in advance.
2. Round 2: each role reveals `w_i`.
3. Round 3: each role checks the other commitments and computes `w = w_A + w_B`, `w1 = HighBits(w, 2γ2)`, `c_tilde = H(mu || w1)` and `c = SampleInBall(c_tilde)`.
   It then computes `z_i` from `c·s_i + r_i` with per-role hyperball rejection. A rejected instance returns nothing.
4. Combine: sum the accepted responses into `z`. Compute the error `δ` and the hint `h`.
   Check `‖z‖∞ < γ1 − β`, `‖δ‖∞ ≤ γ2` and `‖h‖1 ≤ ω`. Output `(c_tilde, z, h)`.
   If no instance passes, start a new execution.

Combine uses only public values, so the Router can run it and still hold no secret.
The parameters give each execution a success probability of at least 1/2.
Table 9 reports 1.4 ms of computation and 45.8 kB per role for ML-DSA-65, averaged over successful signatures.
Those figures come from single-threaded Go on a MacBook M3.

These values become public: `w_i` for every instance, including rejected ones, and the accepted `z_i`.
The proof covers the rejected commitments (Game 9). Rejected responses never leave their role.

Each `r_i` may meet only one challenge.
Two challenges on the same `r_i` reveal the share, because `z − z' = (c − c')·s_i`.
Each role stores round-1 state and consumes it atomically before it computes `z_i`.
A retry starts a new execution with fresh state.

The response follows a hyperball distribution, not the uniform FIPS 204 distribution.
Standard verifiers accept the signature (remark 3). This does not give FIPS module validation.

## Fixed requirements

- A and B have separate compute, storage and credentials. Do not place both shares in the single SigningWorker.
- The Router coordinates and combines. It holds no secret share.
- Both roles are required to sign. If one is missing, the operation fails without reconstruction.
- The client authorizes the exact wallet, key, message and operation. Each role checks the authorization before it consumes round-1 state.
- Keep the ML-DSA key separate from the wallet custody seed and tenant derivation roots.
- Every released signature passes standard verification before the signing boundary returns it.
- Use the exact FIPS 204 encodings: a 1,952-byte public key and a 3,309-byte signature.
- Format the message with the pure ML-DSA context that the pinned NEAR verifier uses.
- Targets: p95 of one second for warm signing and of five seconds for key generation.

The protocol needs no confidential channel between A and B, because no secret crosses between them.
No elliptic curve protects the key material.
Authentication of role messages and client authorization still use classical cryptography.
Do not claim more than that.

## Open decisions for the owner

1. **Recovery after permanent participant loss.** Without export, a lost share loses the key.
   Choose before production. See [Recovery and device linking](#recovery-and-device-linking).
2. **The Ed25519 key after enrollment.** The account has post-quantum protection only after every Ed25519 full-access key is deleted.
   The [key-selection UI plan](ml-dsa--ui-near-key-selection-plan.md) treats ML-DSA as a backup key.
   Decide when the ML-DSA key becomes primary and when the Ed25519 keys go.
3. **Classical authorization.** Passkeys (P-256), Email OTP and device keys admit signing requests.
   A forged authorization can make A and B sign. Track post-quantum authorization as separate work.

## Recovery and device linking

**A wiped client loses no ML-DSA material.** The client holds no share, so the key stays with A and B.
The user restores access through the existing paths in [Spec 2](../spec-2-auth-custody-and-credentials.md):
another linked device, a synced passkey, or a recovery code that adds a new sign-in method.
After that, the user can authorize ML-DSA signing again.
A wiped device still loses its own Email OTP device factor, as it does today.

**Device linking needs no ML-DSA material.** A linked device gets its own access record and permissions.
Nothing secret moves to the device. The authority manifest must name the ML-DSA key, as the key-selection UI plan requires.

**The server side has a gap.** Ed25519 and ECDSA keys come from the wallet custody seed.
A custody envelope for each sign-in method holds that seed, and recovery reproduces the same keys.
The backups in [Spec 6](../spec-6-tenant-roots-recovery-and-portability.md) protect the server-side roots.
The ML-DSA shares are random values at each role. No envelope or backup contains them yet.

Proposal for open decision 1: each role derives its share from a role-private ML-DSA root.

- `s_i` comes from a domain-separated SHAKE256 expansion of `root_i`, the wallet identifier and the key version.
- Each role has one `root_i` for each tenant. The role's availability backup and the tenant recovery package carry it.
- A restored role then reproduces every share. No per-wallet backup is needed, and no party sees the complete key.
- A tenant-root share refresh does not change `root_i`.
- A repeated key generation for the same wallet and version gives the same key, so retries are safe.

Two risks stay:

- If a role loses its live state and every backup, its shares are gone. The account then needs another key.
- Without export, the user has no exit path if the operator stops. Only a second key on the account gives one.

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
- [ ] Write a short protocol specification: messages, encodings, role state, aborts and retries.

### 3 Build the Rust core

- [ ] Add one transport-independent crate for key generation, the three rounds and Combine.
      Follow the pattern of the existing `router-ab-ecdsa-*` crates.
- [ ] Model round-1 state as a single-use type that the response step consumes by value. Zeroize secret types.
- [ ] Reuse FIPS 204 primitives from a pinned implementation where its public API allows.
- [ ] Check the core against the Go prototype with fixed randomness.
- [ ] Verify every combined signature with RustCrypto ML-DSA, OpenSSL and the pinned NEAR verifier.
- [ ] Run A and B in separate host processes. Measure CPU per role, bytes per message and executions per signature.

### 4 Run on Cloudflare

- [ ] Choose the Deriver entrypoints or separate signing entrypoints. Keep role-private persistence for each role.
- [ ] Consume round-1 state atomically in its Durable Object. A retry starts a new execution.
- [ ] Measure a bounded pool of prepared round-1 state against on-demand round 1.
- [ ] Measure warm signing and key generation at concurrency 1, 4 and 16. Report p50, p95, CPU, memory and bytes.

### 5 Integrate NEAR and the SDK

- [ ] Add explicit ML-DSA-65 variants to the SDK and to the `wasm/near_signer` types.
      Cover key parsing, Borsh encoding, access-key lookup by hashed handle and transaction size.
- [ ] Enrollment: generate the key, then add it to the account with an AddKey action that the current key signs.
- [ ] Rotation: add a new ML-DSA key, then delete the old key.
- [ ] Verify feature activation on the target network before enablement.

### 6 Prove the lifecycle through E2E scenarios

Use the top-level `tests/` workspace. Use generated cryptographic vectors only for their normative purposes.

- [ ] Generate a key, add it to a testnet account and submit a threshold-signed transaction.
- [ ] Make B unavailable. Verify terminal failure and a successful next operation.
- [ ] Interrupt signing after round 1. Verify that the next attempt uses fresh state and that reused state is refused.
- [ ] Refuse replayed, wrong-role, expired and cross-wallet requests at their existing boundaries.
- [ ] Run concurrent signing with pool exhaustion.
- [ ] Rotate to a new ML-DSA key and delete the old one.
- [ ] Exercise the recovery path that open decision 1 selects.

### 7 Review and release

- [ ] Obtain a focused cryptographic review of the composition and the sampler.
- [ ] Update the Wallet behavior specification and Intended Behaviours with the implementation.
- [ ] Package exact SDK and Worker releases. Consume them in `seams-monorepo` and run staging acceptance.

## Measurement rules

Measure signer service time from the Gateway's admitted-operation request to the returned signature or public key.
Include admission and queue time. Measure wallet interaction and NEAR confirmation separately.
For each campaign, report source commits, parameters, sample counts, executions per signature, p50 and p95,
CPU and peak memory per role, and bytes in each direction.
Start with 100 warm successful operations. Use a larger campaign for any p99 claim.
