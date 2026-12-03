# NEAR ML-DSA-65 threshold signer support

Status: design selected on 2026-12-03. Production ML-DSA custody, signing routes,
NEAR encoders, and Wallet SDK APIs remain unimplemented.

The [ML-DSA-65 plan](../router-ab/ml-dsa-65-plan.md) defines this work.

## Custody and recovery

The client and the SigningWorker each hold one short secret share, as in the
Ed25519 and ECDSA lanes. They create the key through the two-party key
generation in the [protocol specification](../router-ab/ml-dsa-65-protocol.md).
No party ever holds the complete key.
Normal signing requires both parties and emits a standard signature.

The client derives its share from the wallet custody seed, so recovery reproduces it.
The SigningWorker derives its share from a role-private root that its backups carry.
The client combines the public responses and verifies the signature.
The Router forwards messages and holds no secret. Derivers A and B take no part in ML-DSA.

The key cannot be exported. No seed exists, and the combined secret is outside
the FIPS 204 private-key range. A user leaves the key through NEAR access-key rotation.
Do not claim that one remaining share can restore the key.

## NEAR wire boundary

Pin nearcore at `a45238b883d23673e7eac94549126bbb6f0d9307` for source review.
Its [protocol feature table](https://github.com/near/nearcore/blob/a45238b883d23673e7eac94549126bbb6f0d9307/core/primitives-core/src/version.rs)
sets `PostQuantumSignatures` at protocol version 85.
The [read-only network observations](../evidence/ml-dsa-near-network-20261013.json)
record mainnet protocol 86 and testnet protocol 87 on October 13, 2026.
This version comparison does not exercise either deployed verifier.

The pinned [signature implementation](https://github.com/near/nearcore/blob/a45238b883d23673e7eac94549126bbb6f0d9307/core/crypto/src/signature.rs)
defines these values:

| Value | Representation |
| --- | --- |
| Full public key | `ml-dsa-65:` plus base58-encoded 1,952 bytes |
| Expanded private key | 4,032 bytes; the threshold key never forms one |
| Signature | Wire tag 2 plus 3,309 bytes |
| Access-key list handle | `ml-dsa-65-hash:` plus a 32-byte digest |

Full public keys and access-key handles require distinct types.
A handle cannot replace a full key in signing or verification.
The handle digest uses SHA3-256 with the domain
`near:ml-dsa-65-pubkey-hash:v1` followed by the full public-key bytes.

The pinned [transaction implementation](https://github.com/near/nearcore/blob/a45238b883d23673e7eac94549126bbb6f0d9307/core/primitives/src/transaction.rs)
signs the SHA-256 digest of exact Borsh transaction bytes.
Its signature path uses the AWS-LC signing API without an explicit context argument.
Confirm empty-context behavior through the pinned NEAR verifier before integration.
Query active protocol configuration from the target network before enrollment.
A node's software version does not establish network activation.

Existing NEAR representations in this repository assume Ed25519.
Add precise ML-DSA variants as step 6 of the plan.
Include key parsing, exact Borsh encoding, access-key lookup, and transaction-size accounting.
Do not assume an ML-DSA key has an Ed25519 implicit-account identifier.

## Integration conditions

These results must exist before public SDK enablement:

- Standard key and signature encodings pass independent implementations and the pinned NEAR verifier.
- Both roles execute separately through the intended Cloudflare transport and storage boundaries.
- Interruption, unavailable-peer, restart, concurrency, reused-state and rotation scenarios produce repeatable evidence.
- Wallet authorization binds the exact wallet, key, message and operation.
- Every released signature passes verification before the signing boundary returns it.
- Performance reports include prepared round-1 state, failed executions and queue time.
- Dependency licenses, implementation assumptions, and the complete protocol composition receive review.

The selected protocol uses no OT and moves no secret between roles.
Client authorization and role-message authentication still use classical cryptography.
Keep that limit in the library's documentation.
