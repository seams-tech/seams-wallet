# ML-DSA-65 two-party protocol specification

Status: draft of 2026-12-03 for step 3 of the [ML-DSA-65 plan](ml-dsa-65-plan.md).
No code implements it yet. When the Rust crate exists, its types and encoders become authoritative for exact bytes.

This document pins the protocol that the client and the SigningWorker run.
It covers parameters, share derivation, key generation, signing, Combine, encodings, state and aborts.

## Sources

| Source                                                                                                                                                                             | Pin                                                            | Use                                                                                                |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Celi, del Pino, Espitau, Niot and Prest, [Efficient Threshold ML-DSA](https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_celi.pdf), USENIX Security 2026 | Prepublication PDF of 2026-01-15                               | Figures 4 to 7, Theorems 3.1 and 3.2, section 3.5                                                  |
| [Full version](https://eprint.iacr.org/2026/013), IACR ePrint 2026/013                                                                                                             | Received 2026-01-05, approved 2026-01-09, CC BY 4.0            | Distributed key generation and full proofs. Not yet read: see [Open items](#open-items)            |
| [Authors' Go implementation](https://github.com/Threshold-ML-DSA/Threshold-ML-DSA)                                                                                                 | Commit `66e269e75dd8f5d722675a3d276a1aedc58bc4ef` (2026-09-05) | Parameters, sampler and test oracle                                                                |
| FIPS 204, Module-Lattice-Based Digital Signature Standard                                                                                                                          | August 2024                                                    | All single-party algorithms and encodings                                                          |
| nearcore                                                                                                                                                                           | Commit `a45238b883d23673e7eac94549126bbb6f0d9307`              | NEAR message format and verifier. See [NEAR ML-DSA-65 support](../chain-support/near-ml-dsa-65.md) |

The Go code is in `implementation/sign/thmldsa/thmldsa65`. The `implementation/` folder is a fork of CIRCL.
Its `LICENSE` file is the CIRCL BSD-3-Clause license. The repository root has no license file.
We write the Rust code from this specification and use the Go code only as a test oracle.
Commit `66e269e7` includes the fix that makes round state single use. Do not use an earlier commit.

## Parameters

FIPS 204 ML-DSA-65:

| Name    | Value                                                                            |
| ------- | -------------------------------------------------------------------------------- |
| q, n    | 8,380,417 and 256                                                                |
| (k, ℓ)  | (6, 5)                                                                           |
| η, τ, β | 4, 49, 196                                                                       |
| γ1, γ2  | 2^19 and (q − 1)/32 = 261,888                                                    |
| ω, d, λ | 55, 13, 192                                                                      |
| Sizes   | public key 1,952 bytes, signature 3,309 bytes, `tr` 64 bytes, `c_tilde` 48 bytes |

Mithril for (T, N) = (2, 2), from `GetThresholdParams(2, 2)` in the pinned Go code:

| Name | Value   | Meaning                                                  |
| ---- | ------- | -------------------------------------------------------- |
| K    | 3       | Parallel instances in one execution                      |
| ν    | 6       | Expansion factor for the first ℓ polynomials of the mask |
| r′   | 501,613 | Radius of the mask hyperball                             |
| r    | 501,495 | Radius of the acceptance hyperball                       |

These values give each party an acceptance rate of (r/r′)^2816 ≈ 0.516 for one instance.
Both parties accept one instance with probability ≈ 0.266.
At least one of the three instances passes both rejections with probability ≈ 0.604.
The Combine checks then remove some of those executions. The paper selects K for a success probability of at least 1/2 for each execution.
Step 3 of the plan measures the real rate.

Do not change K, ν, r or r′ without the authors' parameter scripts in `params/` of the pinned repository.
Theorem 3.2 ties the security bound to these values.

## Parties and identifiers

- Party 0 is the client cryptographic runtime. Party 1 is the SigningWorker.
- The Router forwards messages. It holds no secret and computes nothing that needs one.
- A **key context** is the tuple (tenant id, wallet id, NEAR account id, key version). The key version is a `u32` that starts at 1 and increases on rotation.
- Each field is encoded as a labeled field: a 4-byte big-endian label length, the label, a 4-byte big-endian value length and the value.
  This is the `labeled_field` encoding in `crates/signer-core/src/wallet_seed_derivation.rs`.
- `H(x, len)` is SHAKE256 of `x` with an output of `len` bytes.
- Every hash input starts with a labeled field `context` that holds the domain label of that hash.

## Share derivation

Each party derives its share from a 64-byte seed with FIPS 204 `ExpandS` (Algorithm 33).
The share is `s_i = (s1_i, s2_i)`, with ℓ + k polynomials whose coefficients are uniform in [−η, η].
This is the distribution χs that Mithril requires.

### Client share

The client derives its seed from the wallet custody seed, as the existing lanes do in `wallet_seed_derivation.rs`:

```text
seed_C = HKDF-SHA256(
  salt = "seams/wallet-custody/seed/near-ml-dsa-65-client-share/v1",
  ikm  = wallet custody seed (32 bytes),
  info = labeled_field("applicationBindingDigest", D_C),
  len  = 64)

D_C = SHA-256(
  labeled_field("context", "seams/ml-dsa-65/client-share-binding/v1") ||
  key context fields ||
  labeled_field("clientKeygenNonce", n_C))
```

`n_C` is 32 random bytes that the client creates for each key-generation attempt.
It is public. The key record stores it, so recovery can derive the same share.

### SigningWorker share

```text
seed_S = H(
  labeled_field("context", "seams/ml-dsa-65/signing-worker-share/v1") ||
  labeled_field("signingWorkerMlDsaRoot", root_S) ||
  key context fields ||
  labeled_field("serverKeygenNonce", n_S),
  64)
```

`root_S` is the 32-byte SigningWorker ML-DSA root of the tenant. `n_S` is 32 random bytes that the SigningWorker creates for each attempt. It is public.

### Why each party adds a fresh nonce

The nonces stop a rogue-key attack across retries.
Without them, a share would be the same in every attempt.
A party could then learn the peer's `t_i` in one attempt, abort, and choose its own value in the next attempt to cancel the peer's share.
With a fresh nonce, each attempt gives each party a new share. A value from an aborted attempt is useless in the next one.

## Key generation

The protocol has two round trips. Only the SigningWorker commits, because the client reveals last.

| Step         | Sender        | Content            |
| ------------ | ------------- | ------------------ |
| KG1 request  | Client        | Key context, `n_C` |
| KG1 response | SigningWorker | `n_S`, `cmt_S`     |
| KG2 request  | Client        | `t_C`              |
| KG2 response | SigningWorker | `t_S`, `o_S`       |

1. The client sends the key context and `n_C`.
2. The SigningWorker creates `n_S`, computes `rho`, derives `s_S` and computes `t_S = A·s1_S + s2_S mod q`.
   It creates a 32-byte random opening `o_S` and sends `n_S` and `cmt_S`.
   It stores the attempt state: key context, `n_C`, `n_S`, `o_S` and `cmt_S`.
3. The client computes `rho`, derives `s_C` and computes `t_C`. It sends `t_C`.
4. The SigningWorker accepts `t_C` only for a stored attempt that has not received one. It then sends `t_S` and `o_S`, and marks the attempt complete.
5. The client checks `cmt_S`. Both parties compute `t = t_C + t_S mod q`, `(t1, t0) = Power2Round(t)`,
   `pk = pkEncode(rho, t1)` and `tr = H(pk, 64)`.

```text
rho   = H(labeled_field("context", "seams/ml-dsa-65/rho/v1") || key context fields
          || labeled_field("clientKeygenNonce", n_C) || labeled_field("serverKeygenNonce", n_S), 32)
A     = ExpandA(rho)
cmt_S = H(labeled_field("context", "seams/ml-dsa-65/keygen-commit/v1") || key context fields
          || labeled_field("clientKeygenNonce", n_C) || labeled_field("serverKeygenNonce", n_S)
          || labeled_field("opening", o_S) || labeled_field("tS", w23Encode(t_S)), 48)
```

`w23Encode` packs each coefficient in [0, q) into 23 bits, as `PolyQSize` does in the Go code. One `t_i` is 4,416 bytes.

The SigningWorker chooses `n_S` after it sees `n_C`, so it can try many values of `rho`.
`rho` is a hash output, so this only selects among random matrices. The review must confirm that this is acceptable.

The **key record** holds public values only: the key context, `n_C`, `n_S`, `rho`, `t_C`, `t_S` and `pk`.
The SigningWorker stores it with its key state. The Gateway stores a copy for the client.
A key record is final when the key is on the account. An attempt that does not finish is discarded, and the next attempt gives a new key.

### Checks after key generation, recovery and linking

The client checks its share before it uses it:

1. Derive `s_C` from the custody seed and the recorded `n_C`.
2. Recompute `t_C` and compare it with the key record.
3. Recompute `pk` from `rho`, `t_C` and `t_S`, and compare it with the key-set manifest.
   After enrollment, also compare it with the access key on the NEAR account.

Key generation establishes the key-set manifest. Recovery and device linking verify it.

A wrong `n_C`, `rho` or `t_C` fails the second check, because the server cannot compute `t_C` without `s_C`.
A wrong `t_S` fails the third check.
The SigningWorker makes the same checks for `s_S` with its root and `n_S`.

The combined secret `s_C + s_S` has coefficients in [−2η, 2η]. That range is outside the FIPS 204 private-key encoding, so no standard export exists.

## Signing

One **execution** runs K instances in parallel. A signature needs one successful execution.
Each execution has its own round-1 state on each side.

### Message to sign

The parties sign the pure ML-DSA message of FIPS 204 Algorithm 2 with an empty context:

```text
M′ = 0x00 || 0x00 || M
mu = H(tr || M′, 64)
```

For a NEAR transaction, `M` is the 32-byte SHA-256 digest of the exact Borsh transaction bytes.
The pinned NEAR verifier must confirm the empty context before integration.

### Round 1: prepare

Each party does this for one execution, before it knows the message:

1. Create 64 random bytes `rhop`.
2. For each instance `j` in 0 to K − 1, sample `y_j` from the hyperball with radius r′ (see [Hyperball sampler](#hyperball-sampler)).
   Round it to integers: `(y1_j, y2_j)`, with ℓ and k polynomials.
3. Compute `w_j = A·y1_j + y2_j mod q`.
4. Compute the commitment:

```text
cmt_i = H(labeled_field("context", "seams/ml-dsa-65/sign-commit/v1") || labeled_field("tr", tr)
          || labeled_field("execution", execution id) || labeled_field("party", [i])
          || labeled_field("w", w23Encode(w_0) || w23Encode(w_1) || w23Encode(w_2)), 48)
```

The execution id binds the key, the admitted operation and the execution number.
The commitment is 48 bytes, which is 2λ bits as the paper requires. The Go code uses 32 bytes.

### Message flow

The client prepares round 1 when the review screen opens:

| Step              | Sender        | Content                                |
| ----------------- | ------------- | -------------------------------------- |
| Prepare request   | Client        | Execution id, `cmt_C`                  |
| Prepare response  | SigningWorker | `cmt_S`                                |
| Finalize request  | Client        | Authorization, `M`, `w_C`              |
| Finalize response | SigningWorker | `w_S`, acceptance mask, accepted `z_S` |

After the user approves, one round trip finishes the execution:

1. The client sends the authorization, `M` and its revealed commitments `w_C`.
2. The SigningWorker checks the authorization and consumes its round-1 state (see [State rules](#state-rules)).
   It checks `w_C` against `cmt_C`, then computes its responses as described below.
   It sends `w_S`, a K-bit acceptance mask and the accepted `z_S`.
3. The client checks `w_S` against `cmt_S` and computes its own responses with the same steps.
4. The client runs Combine and standard verification.

Each party computes its responses only after both commitments and both reveals are fixed.
That is the order that the three-round protocol requires.
The SigningWorker sends `z_S` before the client computes `z_C`. That is safe, because `z_S` becomes public in any case.

No party reveals `w_i` before the message is fixed. In the paper, round 2 takes the message as input.
An earlier reveal would let a party choose the message after it sees `w`, and then choose challenges across concurrent sessions.
That is the pattern of the ROS attacks on two-round Schnorr multi-signatures.

The client runs Combine, not the SigningWorker as in the ECDSA lane.
A Combine in the SigningWorker would need `z_C` after the reveal, which adds a second round trip after approval.
If the server needs the signature, for example to relay a transaction, the client sends it, and the server verifies it before use.

### Responses

For each instance `j`, party `i` computes:

1. `w_j = w_C,j + w_S,j mod q` and `w1_j = HighBits(w_j)`.
2. `c_tilde_j = H(mu || w1Encode(w1_j), 48)` and `c_j = SampleInBall(c_tilde_j)`.
3. `v = (c_j·s1_i, c_j·s2_i)`, with centered coefficients.
4. The real vector `f = v + y_j` before rounding. Here `y_j` is the unrounded sample.
5. Reject the instance if `‖f1‖²/ν² + ‖f2‖² > r²`. Here `f1` is the first ℓ polynomials and `f2` is the last k polynomials.
6. Otherwise, `z_i,j = round(f1)`. The party discards `round(f2)`.

A rejected response never leaves its party. Only the bit in the acceptance mask shows the rejection.
`round` rounds half away from zero, as Go `math.Round` and Rust `f64::round` do.

### Combine

Combine uses public values only. The client runs it. For each instance `j` in order, where both parties accepted:

1. `z = z_C,j + z_S,j`, centered mod q. Skip the instance if `‖z‖∞ ≥ γ1 − β`.
2. Compute `c_j` as above and `u = A·z − 2^d·c_j·t1 mod q`.
3. `δ = u − w_j`, centered. Skip the instance if `‖δ‖∞ ≥ γ2`.
4. `h = MakeHint(−δ, u)`. Skip the instance if `h` has more than ω ones.
5. The signature is `sigEncode(c_tilde_j, z, h)`.

The first instance that passes gives the signature.
If no instance passes, the execution fails and a new execution starts.
The client verifies the signature with the standard ML-DSA verification before it returns or submits it.
A verification failure here is a defect, not a normal failure. The client reports it and does not retry.

The `δ` check uses a strict bound, as the Go code does. The paper allows `‖δ‖∞ ≤ γ2`.
The strict bound is safe and keeps the oracle comparison simple.

## Hyperball sampler

The sampler follows `SampleHyperball` in the pinned Go code:

1. Read `8·(n·(k + ℓ) + 2)` bytes from `H(0x48 || rhop || u16le(j))`. `0x48` is the ASCII letter `H`.
2. Read the bytes as little-endian 64-bit integers in pairs `(u1, u2)`. Map each integer to `u / 2^64` as a binary64 value.
   If `u1` maps to 0, use 2^−64 in its place. Go has no such case and fails on it with probability 2^−64.
3. Apply the Box–Muller transform to each pair. This gives `n·(k + ℓ) + 2` normal samples and the sum of their squares.
4. Multiply the samples of the first `n·ℓ` coordinates by ν. Leave the sum of squares unchanged.
5. Scale the first `n·(k + ℓ)` samples by `r′ / sqrt(sum of squares)`. Drop the last two samples.

The two extra dimensions make the result uniform inside the ball, not on its surface.

The implementation uses IEEE 754 binary64 arithmetic. Addition, multiplication, division and square root are correctly rounded on every target.
`ln`, `cos` and `sin` come from the Rust `libm` crate, so native and `wasm32` builds give the same bits.
Results are compared with the Go oracle after rounding to integers.

The sampler is not constant time. `libm` uses branches that depend on the input, and the input is secret mask material.
The review in step 8 of the plan decides whether this is acceptable, or whether a fixed-point sampler with a precision proof replaces it.

## Encodings

| Value                   | Encoding                                                                     | Bytes           |
| ----------------------- | ---------------------------------------------------------------------------- | --------------- |
| `t_i`, one `w_j`        | `w23Encode`: k polynomials, 23 bits for each coefficient in [0, q)           | 4,416           |
| `w_i` for one execution | Three `w23Encode` values in instance order                                   | 13,248          |
| One `z_i,j`             | ℓ polynomials, 23 bits for each coefficient in [0, q)                        | 3,680           |
| Acceptance mask         | One byte. Bit `j` is set when instance `j` was accepted. Other bits are zero | 1               |
| Commitments             | SHAKE256 output                                                              | 48              |
| Public key, signature   | FIPS 204 `pkEncode` and `sigEncode`                                          | 1,952 and 3,309 |

Responses use the full 23-bit encoding, not the 20-bit γ1 encoding of the Go code.
A response coefficient has a spread of about 56,700 and can exceed 2^19 with a very small probability. The wider encoding has no such edge case.

One execution sends at most 24,337 bytes from each party, before the transport framing.
The paper reports 45.8 kB for each party and each successful signature, which is about two executions.

## State rules

- A round-1 state answers one challenge at most. Two answers with the same mask reveal the share, because `z − z′ = (c − c′)·s`.
- The client keeps round-1 state in memory only, in a value that the response step consumes. A page reload discards it.
- The SigningWorker stores `rhop`, the execution id and `cmt_S` in its Durable Object, and recomputes `y` and `w` at finalize.
  It marks the state consumed in the same storage transaction that reads it, before it computes a response.
  Consumption is final, even when a later step fails.
- Prepared state carries the expiry of its admitted operation, as Ed25519 round-1 state does. Expired state is deleted, not answered.
- Secret values are zeroized after use: shares, seeds, `rhop`, `y` and the rejected vectors.

## Aborts and retries

| Event                                             | Result                                                                                     |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Malformed, oversized, truncated or trailing frame | Abort the execution                                                                        |
| Commitment does not open                          | Abort the operation and report a peer fault                                                |
| No instance passes both rejections and Combine    | Start a new execution with new state on both sides                                         |
| 16 executions fail for one operation              | Fail the operation. At a success rate of 1/2, this happens about once in 65,000 operations |
| Combined signature fails standard verification    | Report a defect and fail the operation                                                     |
| Authorization, key, wallet or operation mismatch  | Refuse before any state is consumed                                                        |

The prepare step may create two executions at once. If the first fails, the second needs only the finalize round trip.
Step 5 of the plan measures whether this lowers the p95 latency enough to justify the extra state.

Theorem 3.2 holds for up to 2^50 signing queries for each key. No realistic key reaches that number, but key rotation resets it.

## Security notes

- Neither party ever receives the other share. The combined secret never exists in one place.
- One party alone cannot sign. A party that changes its messages can only make the execution fail.
- The Router can change or drop messages. A changed commitment or reveal makes the execution fail. It cannot make a party answer two challenges with one mask.
- The client computes `mu` from the message that the user approved. If the SigningWorker receives another message, the challenges differ and Combine fails.
- Rejected commitments `w_i` become public. The proof covers this (Game 9 of the paper).
- No elliptic-curve operation and no oblivious transfer protects the shares. Authorization and transport still use classical cryptography.

## Test oracle and vectors

- Run the pinned Go code with fixed `rhop` values and fixed shares. Compare `w`, the acceptance bits, `z` and the signature after rounding.
  The Go key generation uses a dealer, so inject the shares directly.
- Compare native and `wasm32` builds of the Rust crate bit for bit on the same vectors.
- Check the reused FIPS 204 functions against the ACVP files in `implementation/sign/mldsa/testdata` of the pinned repository.
- Verify every test signature with RustCrypto `ml-dsa`, OpenSSL and the pinned nearcore verifier.

## Open items

1. Read the distributed key generation in the full version and compare it with the protocol above.
   The ePrint PDF refuses automated download. A person must download it.
2. Ask the authors to confirm the license of the threshold code, before any code is copied.
3. The cryptographic review confirms the nonce rule, the `rho` choice, the client-side Combine and the sampler's timing behavior.
