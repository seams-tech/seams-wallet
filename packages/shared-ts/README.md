# Shared TypeScript Package

Pure helpers that each package may bundle: encodings, digests, validation, and the NEAR and EVM
RPC results. It holds no auth or wallet contract. Those of the MPC wallet, which its browser and
its server share, are in `packages/mpc-wallet/src/protocol` (`@protocol/*`).
