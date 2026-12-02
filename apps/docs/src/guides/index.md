---
title: Guides
description: Task-focused guidance for the boundaries around Seams wallet integrations.
---

# Guides

Start with a runnable example. Then use a guide to choose settings and check the flow
before release. Each guide explains the application's responsibilities.

## Start with an example

- [Wallet setup and authentication](/examples/wallet-setup-and-authentication):
  configure the provider, register a wallet, and unlock it.
- [Signing](/examples/signing): submit a NEAR transaction, sign a NEP-413
  message, or execute an EVM-family transaction.
- [Advanced wallet operations](/examples/advanced-wallet-operations): link a
  device, recover a wallet, or export a key.
- [UI customization](/examples/ui-customization): keep app-owned and
  wallet-owned UI consistent.

## Keep building

- [Seams Auth](/guides/seams-auth) — sign users in with `@seams/auth`, check the
  login token on your backend, and open the wallet of the account.
- [Move to Seams Auth](/guides/move-to-seams-auth) — replace each `SeamsWeb`
  sign-in call with `@seams/auth` and `@seams/mpc-wallet`.
- [Authentication](/guides/authentication) — choose factors and handle
  cancellation, expiry, and retry states.
- [Embedded wallets](/guides/embedded-wallets) — keep wallet credentials and
  signing runtime on the wallet origin.
- [External NEAR wallets](/guides/external-near-wallets) — development preview for Meteor, HOT, and Intear, with external approval and no Seams login.

- [External EVM wallets](/guides/external-evm-wallets) — connect MetaMask, Rabby,
  or Phantom EVM accounts while leaving their keys in the wallet extension.
- [Policies and mandates](/guides/policies-and-mandates) — bind each operation
  to an exact subject, target, and budget.
- [Wallet sessions and signing lanes](/guides/wallet-sessions-and-signing-lanes)
  — carry exact session identity into signing.
- [Delegated agents](/guides/delegated-agents) and [linked
  devices](/guides/linked-devices) — add independently revocable authority.
- [Recovery, export, and rotation](/guides/recovery-export-and-rotation) —
  treat high-impact account changes as fresh operations.
- [UI components](/guides/ui-components) — choose the ready-made React
  components for sign-in, settings, device linking, and review.
- [Theming](/guides/theming) — align app-owned and wallet-owned surfaces.
- [Custom review components](/guides/transaction-review) — show your React
  component, then hand off to wallet approval in the same modal.
