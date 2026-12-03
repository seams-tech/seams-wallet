# ML-DSA-65 threshold signing plan

Status: design selected on 2026-12-03. Step 1 is done. Step 2 is drafted in the
[protocol specification](ml-dsa-65-protocol.md), with three items open. No production code exists.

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

| Role                         | ML-DSA responsibility                                                                                                   |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Client cryptographic runtime | Derives and holds the client share `s_C`. Runs the client side of key generation and signing, Combine and verification. |
| SigningWorker                | Derives and holds the server share `s_S`. Runs the server side of key generation and signing.                           |
| Router                       | Admits and forwards the operation, and checks frame limits. Holds no secret.                                            |
| Gateway                      | Admits each operation through the existing wallet permissions and usage limits.                                         |
| Derivers A and B             | Take no part. ML-DSA needs no tenant-root computation.                                                                  |

The SigningWorker never receives `s_C`. The client never receives `s_S`.

Unlike the other lanes, the Derivers do not provision ML-DSA material.
The Ed25519 and ECDSA lane shares come from the tenant root through the Derivers.
The ML-DSA shares come from the wallet custody seed and from a SigningWorker root.
An operator who controls the Derivers and the SigningWorker therefore still cannot sign with the ML-DSA key.

## Protocol

The [protocol specification](ml-dsa-65-protocol.md) pins the protocol. In summary:

- **Source.** Celi, del Pino, Espitau, Niot and Prest, Efficient Threshold ML-DSA, USENIX Security 2026. This plan calls it Mithril.
  The parameters come from the authors' Go code at commit `66e269e7`: K = 3, ν = 6, r = 501,495, r′ = 501,613.
- **Shares.** Each party runs FIPS 204 `ExpandS` on its own 64-byte seed.
  The client seed comes from the wallet custody seed through HKDF, as the other client roots do.
  The SigningWorker seed comes from its ML-DSA root. Each seed also takes a fresh public nonce for each key-generation attempt.
- **Key generation.** Two round trips. The SigningWorker commits to `t_S`, the client reveals `t_C`, and then the SigningWorker reveals `t_S`.
  The fresh nonces stop a party from cancelling the other share in a retry.
- **Signing.** The client prepares round 1 when the review screen opens. After approval, one round trip runs an execution of three parallel instances.
  Each execution succeeds with a probability of at least about 1/2, so a signature needs at most two executions on average.
- **Combine.** The client combines the responses and verifies the signature with standard ML-DSA verification.
  The ECDSA lane combines in the SigningWorker, but here that would add a second round trip after approval.

Theorem 3.2 reduces unforgeability to ML-DSA unforgeability and MLWE hardness in the random-oracle model, for up to 2^50 signing queries.
The response follows a hyperball distribution, not the uniform FIPS 204 distribution.
Standard verifiers accept the signature (remark 3). This does not give FIPS module validation.

## Fixed requirements

- Both parties are required to sign. If one is missing, the operation fails without reconstruction.
- The Gateway admits each operation. The SigningWorker checks the authorization before it consumes round-1 state.
- The client authorizes the exact wallet, key, message and operation, and computes the message digest from what the user approved.
- Every released signature passes standard verification before the signing boundary returns it.
- Use the exact FIPS 204 encodings: a 1,952-byte public key and a 3,309-byte signature.
- Format the message with the pure ML-DSA context that the pinned NEAR verifier uses.
- Targets: p95 of one second for warm signing and of five seconds for key generation.

Signing needs no confidential channel, because no secret crosses between the parties.
Device linking moves `s_C`. It uses a hybrid of X25519 and ML-KEM-768, as do the backups of the SigningWorker root.
No elliptic curve alone protects ML-DSA key material.
Client authorization and message authentication still use classical cryptography.
Do not claim more than that.

## Recovery and device linking

**A wiped client recovers its share.** The user restores access through the existing paths in Spec 2:
another linked device, a synced passkey, or a recovery code that adds a new sign-in method.
Recovery opens the custody seed. The client reads the public key record, derives the same `s_C`, and checks it against the record and the key-set manifest.

**A linked device receives the client share.** Under Spec 2, a linked device never receives the custody seed.
The source device therefore sends `s_C` and the key record digest to the new device, encrypted to the new device's hybrid recipient key through the Router.
The new device checks `s_C` against the key record before it stores it.
The authority manifest must name the ML-DSA key, as the key-selection UI plan requires.

The ECDSA lane gives a linked device a new client share and adjusts the server share.
ML-DSA cannot do that: a changed share must stay short, and the SigningWorker share comes from its root.
So every linked device holds the same `s_C`.

**Device removal stays server-side.** The SigningWorker refuses requests from a revoked authority, as it does for Ed25519.
A removed device still knows `s_C`. It cannot sign without the SigningWorker.

**The SigningWorker recovers its share from its root.**
Each tenant has one SigningWorker ML-DSA root. The key record holds the public nonce, so a restored root reproduces every server share.
The SigningWorker has no availability backup and no entry in the tenant recovery package today.
Step 4 adds both before any ML-DSA key exists.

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

There is no root Cargo workspace. Each new crate builds with `--manifest-path`, gets a `justfile` recipe, pins
every dependency with `=`, and uses the Apache-2.0 license, as the ECDSA crates do.

### 1 Delete the garbled-circuit ML-DSA work

Done on 2026-12-03. The Yao runtime, OT families, circuits, Cloudflare kernels, transport probe,
investigation tool and evidence for the garbled-circuit design are deleted.
`ml-dsa-near-network-20261013.json` stays, because it records NEAR protocol versions.

### 2 Pin the protocol

Drafted on 2026-12-03 in the [protocol specification](ml-dsa-65-protocol.md).

- [x] Pin the ML-DSA-65 parameters for (2, 2) from the Go code: K = 3, ν = 6, r = 501,495, r′ = 501,613.
- [x] Pin Go commit `66e269e75dd8f5d722675a3d276a1aedc58bc4ef`, which makes round state single use.
      Record the license: `implementation/` carries the CIRCL BSD-3-Clause license, and the repository root has none.
      Write the Rust code from the specification and use Go only as a test oracle.
- [x] Pin FIPS 204 (August 2024) and the nearcore commit.
- [x] Specify the hyperball sampler: binary64 arithmetic with the `libm` crate for identical native and `wasm32` output.
- [x] Specify both share derivations, the domain labels and the key-generation nonces.
- [x] Specify messages, encodings, party state, aborts and retries.
- [ ] Read the distributed key generation in the [full version](https://eprint.iacr.org/2026/013) and compare it with the specification.
      The ePrint PDF refuses automated download, so a person must download it.
- [ ] Ask the authors to confirm the license of the threshold code before any code is copied.
- [ ] Pin the RustCrypto `ml-dsa` and OpenSSL versions when step 3 adds them as verifiers.

### 3 Build the Rust core

Add `crates/router-ab-ml-dsa-65`, an rlib with no transport code. Build it natively and for `wasm32`.

- [ ] Modules: parameters, the FIPS 204 functions that Mithril needs, the sampler, the SigningWorker seed derivation,
      key generation, the three signing steps, Combine and verification.
- [ ] Reuse `ExpandA`, `ExpandS`, `Power2Round`, `HighBits`, `MakeHint`, `SampleInBall` and the encodings from a pinned crate where its public API allows.
      Otherwise implement them here and test them against the ACVP files of the pinned Go repository.
- [ ] Put the client seed derivation in `crates/signer-core/src/wallet_seed_derivation.rs`, beside the Ed25519 and ECDSA roots.
- [ ] Model round-1 state as consuming types, as `router-ab-ecdsa-online` does. A failed step also consumes its input. Zeroize every secret type.
- [ ] Put the request and response types in `crates/router-ab-core/src/protocol/` with TypeScript bindings, beside `router_ab_ecdsa_derivation.rs`.
- [ ] Add fixtures from the Go oracle and a script that regenerates them from the pinned commit.
      Compare `w`, acceptance bits, `z` and signatures after rounding.
- [ ] Check native and `wasm32` builds bit for bit on the same fixtures.
- [ ] Verify every combined signature with RustCrypto `ml-dsa`, OpenSSL and the pinned nearcore verifier.
- [ ] Run the two parties in separate host processes. Measure CPU per party, bytes per message and executions per signature.
      Save the result as evidence in `docs/evidence/`.
- [ ] Move the protocol specification into the crate's `specs/` folder, as the ECDSA crates keep theirs.

### 4 Create and back up the SigningWorker ML-DSA root

The SigningWorker root is the only source of the server shares. It needs backups before the first key exists.

- [ ] Create one 32-byte root for each tenant through a signed tenant-root control-plane command, so creation is a recorded lifecycle event.
- [ ] Store it in SigningWorker private D1 under `SigningWorkerPrivateD1CipherV1`.
- [ ] Add a SigningWorker managed backup in its own R2 bucket, after the pattern of `tenant_root_managed_backup_r2.rs`.
      Add a SigningWorker role to `TenantRootManagedRestoreRoleV1`, which has only Deriver A and Deriver B today.
- [ ] Add a SigningWorker entry to the tenant recovery package in `tenant_root_recovery_artifacts.rs`.
      Restore it through `seams-recovery-core` and the `seams-cli` backup kit.
- [ ] Encrypt the backup and the package entry with X-Wing (X25519 and ML-KEM-768) inside HPKE.
      The package uses X25519 HPKE today, and the repository has no ML-KEM code yet. Step 6 reuses the same construction.
- [ ] Refuse ML-DSA key generation until the root is active and both backups are confirmed.
- [ ] Test a restore from the managed backup and from the recovery package. Both must reproduce the server shares of fixed key records.
- [ ] Update Spec 6 and the [Router A/B protocol overview](protocol.md).

### 5 Run in the browser and on Cloudflare

Read [Browser workers](../browser-workers.md) before the client work, and update it in the same change.

- [ ] Add the WASM module `wasm/router_ab_ml_dsa_client` and a browser worker `mlDsaClient`. It holds `s_C` and round-1 state, and nothing else.
      The `walletCustodyCeremony` worker derives `s_C`, because it holds the seed.
      Hand `s_C` to `mlDsaClient` in the way the ECDSA client root share reaches `ecdsaDerivationClient`.
- [ ] Add Gateway routes for key generation and for signing prepare and finalize.
      Admit them as `routerAbEcdsaDerivationNormalSigningRoute.ts` does, and forward them through `normalSigningRouterProxy.ts`.
- [ ] Add the Router dispatch in `strict_worker/router.rs` and the admission beside `ecdsa_signing.rs`. Add the route constants to `paths.rs`.
- [ ] Add the SigningWorker handlers. Authenticate the Router as the ECDSA routes do in `auth.rs`.
- [ ] Store round-1 state in the wallet Durable Object, sealed as the ECDSA pool rows are. Claim and consume it in one `storage.transaction`,
      with an effect row for each operation as `wallet_ecdsa_effects` has, so a retry gets a replay, in-progress or burned answer.
- [ ] Store key-generation attempts and key records in SigningWorker private D1. Refuse a second complete record for one key context.
- [ ] Refuse every ML-DSA route for a revoked authority, with the revocation fence that Ed25519 signing checks.
- [ ] Measure client round 1 at review time against round 1 at signing time, and one prepared execution against two.
- [ ] Measure warm signing and key generation at concurrency 1, 4 and 16. Report p50, p95, CPU, memory and bytes.

### 6 Integrate custody, device linking, NEAR and the SDK

Before a public type changes, check `seams-console` for its use, as the coordinated-edit rule requires.

Custody:

- [ ] Add `NearMlDsa65` to `WalletKeySetKindV1` and `WalletKeySetManifestV1`. The manifest names the wallet, the signing key id, the public key digest and the key record digest.
- [ ] Derive `s_C` in the custody ceremony for registration, unlock and recovery. Verify the manifest before the share reaches `mlDsaClient`.
- [ ] Add `ml_dsa_65` to `wallet_signers.signer_family` with a D1 migration, and a signer record in `WalletStore.ts`.
      Store the public key record with it, so that recovery and linking can read it. Extend the recovery projections in `walletRecoveryKeyManifest.ts`.
- [ ] Extend `ExactAdministeredSignerManifestV1` and `WalletSignerActivationSetV1` with an ML-DSA signer, on the client and the server.
      The key-selection UI plan needs this inventory too.

Device linking:

- [ ] Give the target device a hybrid recipient key in the `device-linking-key` worker.
- [ ] Add a source-contribution route for the ML-DSA share to `deviceLinking.ts`. Store the ciphertext until the target takes it,
      as `linked_device_ed25519_export_root_transfers` does.
- [ ] The target checks `s_C` against the key record and stores it sealed, as ECDSA linked-holder material is stored.

NEAR and the SDK:

- [ ] Change `PublicKey` and `Signature` in `wasm/near_signer/src/types/near.rs` into explicit Ed25519 and ML-DSA-65 variants.
      Update the parsers in `actions.rs`, `transaction.rs`, `threshold_digests.rs` and `deserializers.rs`.
- [ ] Add the ML-DSA forms to the TypeScript NEAR helpers in `shared-ts` and to the signer-worker types.
      Look up access keys by the `ml-dsa-65-hash:` handle in `nearClient.ts`, `NonceCoordinator.ts` and `nearNonceLane.ts`.
- [ ] Check the transaction size. `get_hash_and_size` computes it today, but no caller uses it.
- [ ] Make the Speak-to-Sign Borsh parser in `voiceVerdictTransaction.ts` read ML-DSA signatures or refuse them explicitly.
- [ ] Enrollment: generate the key, then add it to the account with an AddKey action that the current key signs.
- [ ] Rotation: add a new ML-DSA key, then delete the old key.
- [ ] Verify feature activation on the target network before enablement.

### 7 Prove the lifecycle through E2E scenarios

Use `tests/e2e/intended-behaviours` with the existing signing, recovery and device-linking harnesses.
Use generated cryptographic vectors only for their normative purposes.

- [ ] Generate a key, add it to a testnet account and submit a threshold-signed transaction.
- [ ] Wipe the client, recover with the recovery code and sign with the same key.
- [ ] Link a second device and sign from it. Remove it and verify that the server refuses its requests.
- [ ] Restore the SigningWorker from its managed backup and sign with the same key.
- [ ] Restore the tenant into a new deployment from the recovery package and sign with the same key.
- [ ] Make the SigningWorker unavailable. Verify terminal failure and a successful next operation.
- [ ] Interrupt signing after round 1. Verify that the next attempt uses fresh state and that reused state is refused.
- [ ] Abort key generation after the client reveals `t_C`. Verify that the next attempt uses new nonces and gives a new key.
- [ ] Refuse replayed, wrong-party, expired and cross-wallet requests at their existing boundaries.
- [ ] Run concurrent signing.
- [ ] Rotate to a new ML-DSA key and delete the old one.

### 8 Review and release

- [ ] Obtain a focused cryptographic review of the composition, the share derivations, the key-generation nonces, the client-side Combine and the sampler's timing.
- [ ] Update Specs 2, 5 and 6, the Router A/B protocol overview, Browser workers, the Wallet behavior specification and Intended Behaviours.
- [ ] Package exact SDK and Worker releases. Consume them in `seams-monorepo` and run staging acceptance.

## Measurement rules

Measure signer service time from the Gateway's admitted-operation request to the returned signature or public key.
Include admission, queue time and client–server round trips. Measure wallet interaction and NEAR confirmation separately.
For each campaign, report source commits, parameters, sample counts, executions per signature, p50 and p95,
CPU and peak memory per party, and bytes in each direction.
Start with 100 warm successful operations. Use a larger campaign for any p99 claim.
