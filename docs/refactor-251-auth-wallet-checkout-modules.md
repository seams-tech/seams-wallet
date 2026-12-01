# Refactor 251: Auth, the MPC wallet, wallet connectors and checkout as separate modules

Status: 2026-11-30. Slices 0 to 7 are done. Slice 1 (Release A) is 0.77.0 on npm, with the
owner's steps. Slices 3 to 6 are built on `dev`, and auth uses the frame kit.
Slice 7 is built: its server half here, its browser half as Slices 1 to 7 of
[Refactor 262](refactor-262-mpc-wallet-plugin.md). Slice 8: rows 8.8 and 9.19 and areas 9 and
10 are closed. The owner holds the deletion of the old code until the Auth Worker runs on staging
(step 8 of the table in Slice 9). Step-up through `auth.prove` (rows 4.6 and 6.17) is
[Refactor 262](refactor-262-mpc-wallet-plugin.md) Slice 8, in progress. Slice 9: its first step,
release 0.78.0, is on npm (2026-11-30, from `main` `2d14444c3`). Revised on 2026-11-18 after a
review of the architecture. [Refactor 250](https://github.com/seams-tech/seams-wallet/blob/569ee3ee0/docs/refactor-250-seams-checkout.md) (the checkout) built
on this plan. **The checkout left Seams on 2026-11-30.** The owner moved it to Purin: it merges
into Purin Checkout, the commerce engine of Purin Pantry (Pantry Plan 98), and its code is
deleted here. So this plan has five packages, not six. Each other line about the checkout
records the design of its time. The design of [Refactor 233](refactor-233-auth-methods-by-factor.md) (factors, gates, one
app API for methods) is the design of the new auth core.

The owner's requests (2026-11-18):

- **Separate three modules.**
  - **Web2 auth.** Auth and its methods (passkey, Email OTP, VoiceID) work alone, for a normal
    login service.
  - **The cryptographic wallets.** The MPC wallet is an optional plugin. A platform uses it
    only when it wants embedded wallets. Separate wallet connectors connect existing wallets
    (MetaMask, Rabby and others).
  - **The checkout.** A standalone library. The wallets are optional.
- **Write new code.** The current wallet code has much generated bloat. Re-implement the auth
  library in a new folder instead of copying files from the wallet. Write the checkout from
  scratch in its own new folder.
- **Then audit.** Check every place where auth touches the wallet, make the two compatible,
  and remove bloat and duplicate code on the way.
- **Names** (after the first choice, `stablecoin-wallet`): `@seams/mpc-wallet` and
  `@seams/wallet-connect`.
- **Six packages (2026-11-18).** One package for each product, with its browser code and its
  server code as `/client` and `/server` paths of the same package. One package for the
  services and one for the recovery CLI (D24).
- **Review changes.** The owner accepted these changes after the review:
  - one proof operation in auth, in place of a special wallet purpose (D14)
  - the wallet pins the public key of each factor (D7)
  - the wallet's account layer is also written new, because the largest files are there (D13)
  - two breaking releases in place of one (D15), and one version for every package (D16)
  - a conformance suite before the new code (Section 2)
  - owners for the frame code, the shared contracts and the project credentials (D17 to D19)
- **The brand split (2026-11-19).** The wallet keeps the Seams brand and stays in the GitHub
  organisation `seams-tech`. Purin is the brand of Pantry and its products, in the new
  organisation `purin-labs`. This replaces the plan of 2026-11-18 to rename this repository,
  its organisation and its packages to Purin (D11, D22, D23).

## Result

- **Five packages, one dependency direction.** One package for each product (auth, the MPC
  wallet, wallet connect), one for the services and one for the CLI (D24). Each product package
  has `/client` and `/server` paths. The MPC wallet depends on auth. Wallet connect depends on
  nothing. Auth depends on none of them.
- **New code for auth and the wallet's account layer.** `packages/auth`, `packages/frame-kit`
  and `packages/host` are new folders. The wallet's
  code that creates a wallet, adds a method to it and unlocks it is also written new. No file is
  copied from the old code. The old code is a reference for behaviour, not a source of files.
- **One proof operation.** Auth gives one call, `prove`, that proves a method to one audience.
  A login, a wallet unlock and a one-tap payment are the same call with a different audience.
  Auth has no code for the wallet.
- **An audit closes the gap.** Every touch point between auth and the wallet gets a row in one
  table: the old behaviour, the new owner, the compatibility test, the line budget and the old
  code to delete.
- **The bloat measures go down.** Each area has a line budget from Slice 0. Each audit change
  records a lower `pnpm report:bloat` baseline.
- **A login app loads only auth.** It starts no worker, loads no signing WASM and creates no
  custody record.
- **Auth runs in the account iframe.** The auth core is the core of the account origin. Passkey
  ceremonies, email codes and voice capture stay inside the iframe, away from the app page's
  scripts. The app page gets only results. VoiceID and the MPC wallet become plugins of auth
  inside that origin. Today the wallet is the core and VoiceID is its plugin.
- **The account origin is today's Wallet origin.** Its host and its passkey relying party ID do
  not change, so every existing passkey keeps working.
- **Two sessions.** A login session says who the user is. A Wallet Session gives permission to
  sign. A login session never opens a custody envelope.
- **The wallet trusts its own records at unlock.** The wallet server pins the public key of
  each factor when it stores an envelope. It does not read auth at unlock.
- **The server has accounts.** Auth owns accounts, methods and login sessions. The wallet owns
  wallets, custody envelopes, Wallet Sessions and the signing roles. Each existing wallet gets
  an account with the same ID.
- **External wallets need neither auth nor MPC.** The MetaMask, Rabby and NEAR connectors move
  to their own package, `@seams/wallet-connect`.
- **Two breaking releases.** Release A is the rename and the connectors package. It changes no
  behaviour. Release B is the cutover to the new auth and the new API.

## Decisions

Decided by the owner on 2026-11-18:

- **D1. Separate modules:** auth, the MPC wallet, the wallet connectors and the checkout.
- **D2. The names:** `@seams/wallet` becomes `@seams/mpc-wallet`, and the external connectors
  become `@seams/wallet-connect`. These replace the first choices, `stablecoin-wallet` and
  `@seams/wallet-connectors`. D24 sets the other names.
- **D3. The MPC wallet is an optional plugin** of auth. The connectors for existing wallets are
  a separate package.
- **D4. The checkout uses auth as an optional peer.** The first choice was a required
  dependency. The review changed it, because a guest checkout calls no auth code.
  Refactor 250 (its D4) has the interface.
- **D7. The wallet server checks the factor itself, against a pinned key.** It stores the
  public key of the factor with each envelope. At unlock it checks the proof against that key.
  It does not read the Auth Worker. A login session is never enough (Fact F8).
- **D12. New code, then an audit.** Auth and the checkout are written new in new folders. An
  audit then makes the wallet compatible with the new auth and removes the old auth code and
  the bloat around it.
- **D13. The scope of the rewrite.** Three areas of TypeScript are written new: the auth layer,
  the checkout, and the wallet's account layer (Section 5). The Rust and WASM cryptography
  (`crates/`, `wasm/`), the workers and the signing engine are not rewritten. The audit cleans
  the wallet code that it touches.
- **D14. One proof operation.** `auth.prove({ audience, challenge })` replaces a ceremony "for
  the purpose `wallet`" (Section 4).
- **D15. Two breaking releases.** Release A: the rename and the connectors package, with no
  change in behaviour. Release B: the cutover and the new API. One release for everything was
  the first choice.
- **D16. One version.** Every published package and both hosted origins have the same version
  number and release together.
- **D17. A frame kit.** The stage dialog, the frame transport and the message checks live in
  one internal package, `@seams-internal/frame-kit`, not in the shared helpers.
- **D18. The shared helpers hold no contract.** `@seams-internal/shared-ts` keeps only pure
  helpers. Each auth or wallet contract in it moves to the package that owns it (Fact F17).
- **D5. The package names.** Decided with D24: `@seams/auth`, `@seams/mpc-wallet`,
  `@seams/wallet-connect`, `@seams/host` and `@seams/cli`. (`@seams/checkout` left on
  2026-11-30.)
  `@seams/wallet-server` and `@seams/voiceid` are no longer published alone. The CLI command
  name stays.
- **D19. The owner of the project credentials.** Decided with D24: the checks of publishable
  keys, secret keys, allowed origins and environments are one folder of `packages/host`. Each
  module declares the scopes of its routes. `host` checks the key and the origin before it
  calls the module, and gives the module the checked principal. The store of the keys stays
  with the operator, behind the ports that exist today (Fact F18).
- **D23. The npm scope: `@seams`.** Changed on 2026-11-19 by the brand split: the wallet stays
  Seams, so the packages keep the scope that they have today. The npm organisation, the trusted
  publishers and the provenance do not change. Internal packages use `@seams-internal`, because
  they are never published. (On 2026-11-18 the owner chose `@purin-io`, to match the
  organisation rename that the split replaced.)
- **D24. Six packages, now five.** The owner chose six on 2026-11-18. On 2026-11-30 the
  checkout left Seams, so five remain. The first plan had 12 published
  packages and 3 internal packages. A proposal of four packages by audience (`sdk`, `server`,
  `host`, `cli`) lost the choice of product, so the owner rejected it. The six packages follow
  two rules:
  - **One package for each product that a developer chooses:** `@seams/auth`,
    `@seams/mpc-wallet` and `@seams/wallet-connect`. The browser code and
    the server code of a product are paths of one package: `/client`, `/react` and `/server`.
    No package has a root path (`.`), so each import says where its code runs. The `/server`
    paths are small clients for the app's backend, such as `verifyLoginToken`.
  - **One package for the services:** `@seams/host` holds what only an operator deploys: the
    account origin, the Auth Worker and the Wallet Gateway with its router roles. The large
    files go here: the WASM modules and the VoiceID
    voice models.

  The last package is the recovery CLI, `@seams/cli`.

  The services stay a published package, because the owner keeps self-hosting as a product
  promise (2026-11-18). Two users depend on it: `seams-monorepo` builds its production Workers
  from it (394 imports of `@seams/wallet-server/cloud-host` on 2026-11-18), and the public docs
  say that each hosting target runs the released Wallet Server package.

  A folder and a package are different things. A folder holds one module, with its code for
  each place where it runs. A package publishes only the paths that a developer imports.
  `host` builds the services from the folders of the modules (Section 1).

  VoiceID is not a separate package. The app enables it with `voiceId()` from
  `@seams/auth/client`, and its models are in `host`. The project credentials become a folder
  of `host` (D19), so the internal packages go from three to two: `frame-kit` and `shared-ts`.

  Sizes today, as built locally on 2026-11-18:

  | Package | npm unpacked | WASM or models | Source maps |
  | --- | ---: | ---: | ---: |
  | `@seams/wallet` | 30.3 MB | 12.6 MB | 15.4 MB |
  | `@seams/wallet-server` | 52.2 MB | 1.8 MB | 18.2 MB |
  | `@seams/voiceid` | 37.7 MB | 35.5 MB | 0.1 MB |

  Costs:
  - Each product package has browser and server paths. Its build must keep server code out of
    `/client` and `/react`, and a test checks this (Section 10).
  - Decide whether to publish the source maps. They are the largest part of the JavaScript
    packages.
- **D26. Email OTP custody.** The owner decided on 2026-11-18 that the wallet server alone must not
  be able to open an owner Email OTP wallet. It could ([Slice 0
  inventory](refactor-251-slice-0-inventory.md), U4). Refactor 252 made the Email OTP factor a
  device factor with a blinded POPRF release, on production since 0.76.0
  ([Email OTP](otp/email-otp.md)). A new device needs device linking or a recovery code.
- **D11. The repository name.** Changed on 2026-11-19 by the brand split: `seams-wallet` and
  `seams-monorepo` keep their names and stay in `seams-tech`. (On 2026-11-18 the owner chose
  `pay` and `purin`, together with a Purin rename of the wallet.) On 2026-11-20 the owner moved
  the private repository to `purin-labs/monorepo`; `seams-wallet` stays in `seams-tech`.
- **D22. Release A and the brand.** Decided on 2026-11-19 by the brand split: the wallet keeps
  the Seams brand, so Release A waits for no rename. Each `@seams/...` name and each
  "Seams ..." name in this plan is final.

Taken as recommended on 2026-11-29, when the owner asked to complete this plan:

- **D6. The account origin keeps the Wallet origin's host.** Recommended: yes. A new host
  changes the relying party ID and breaks every existing passkey.
- **D8. The login token for app backends.** Recommended: a short-lived signed JWT and a JWKS
  endpoint, so that an app backend checks it with a standard library.
  `@seams/auth/server` gives `verifyLoginToken`.
- **D9. Names in the docs.** Recommended: "Seams Auth", "Seams MPC Wallet", "Seams Wallet
  Connect" and "Seams Checkout". "Wallet origin" becomes "account origin". "Wallet Session"
  stays.
- **D10. The public API.** Recommended: `createSeamsAuth(config)`,
  `createMpcWallet({ auth, ... })` and `createCheckout({ identity: auth, ... })`. Each
  constructor takes one object. `SeamsWeb` goes away in Release B with no alias. The method
  names in this document are provisional.
- **D20. A file limit for the new code.** Recommended: 1,000 lines for each file in the new
  folders. The repository limit stays 2,000 lines.
- **D25. A first method after recovery.** A user who recovers with a recovery code can have no
  method left, so auth has no login proof for the new method ([Slice 0
  inventory](refactor-251-slice-0-inventory.md), row 5.14). Recommended: after the recovery
  finalize, the wallet server signs a one-time statement for auth, and auth accepts it once to add
  one method.

## Facts this plan builds on

Checked on 2026-11-18. Paths are the paths before the rename.

- **F1.** A custody envelope is bound to one wallet, one sign-in method and one key set
  ([Spec 2](spec-2-auth-custody-and-credentials.md)).
- **F2.** The custody worker receives `factorSecret`: a passkey PRF result, the Email OTP
  factor key or the VoiceID factor key ([Browser workers](browser-workers.md)).
- **F3.** The Wallet host loads operator plugin code from fixed paths on its own origin, such
  as `/sdk/voiceid/host.js`, and checks `hostApiVersion`
  ([Refactor 232](https://github.com/seams-tech/seams-wallet/blob/110a67a38/docs/refactor-232-wallet-plugins-by-evidence.md), F2).
- **F4.** Refactor 233 designs one factor table on the client (`webauthn`, `email_code`,
  `device_key`), gates such as `voice` and one app API for methods. It leaves the server and the
  stored records out.
- **F5.** `wallet_id` appears 1,073 times in `packages/wallet-server/migrations/d1-signer`. The
  server has no record for a user without a wallet.
- **F6.** External connectors exist in `packages/wallet/src/externalEvm` (EIP-6963 and the
  Phantom namespace) and `packages/wallet/src/externalNear` (Intear). They create no Seams
  session and no custody record ([Spec 7](spec-7-hosted-surfaces-and-provider-boundaries.md)).
- **F7.** Google external auth already gives access without custody: `external_authenticated`,
  settings only, with no signing quota (Spec 2).
- **F8.** Spec 2: an app's login cookie or provider session alone does not give Wallet signing
  permission.
- **F9.** A signed-out host starts no signer or custody worker (Browser workers, rule 5).
- **F10.** The `emailOtp` worker holds OTP-released factor secrets and Email OTP warm sessions.
  These exist only to open custody. A login needs only the server's check of the code.
- **F11.** VoiceID keeps its template and its non-extractable device keys in the Wallet
  origin's IndexedDB. The server checks the device key signature
  (`wallet-server/src/authorization/voiceIdDeviceProof.ts`).
- **F12.** Device linking copies a wallet's methods once. Methods do not sync between devices,
  by design.
- **F13.** `@seams/wallet` is named in 172 files (442 times) here and in 102 files in
  `seams-monorepo`. `@seams/wallet-server` is named in 44 files here and in 278 files there.
- **F14.** `@seams/wallet` exports `./voiceid-host`, `./external-evm`, `./external-near`,
  `./react/external-evm` and `./react/external-near` today.
- **F15.** `packages/wallet/src` and `packages/wallet-server/src` hold 486,073 lines of
  TypeScript outside tests. The repository has 59 files over 2,000 lines. Files on the line
  between auth and the wallet are among the largest:

  | File | Lines |
  | --- | ---: |
  | `wallet/src/core/indexedDB/seamsWalletDB/repositories.ts` | 8,322 |
  | `wallet-server/src/router/cloudflare/d1/registration/d1WalletRegistrationService.ts` | 6,365 |
  | `wallet/src/SeamsWeb/operations/registration/registration.ts` | 6,158 |
  | `wallet/src/SeamsWeb/walletIframe/client/router.ts` | 5,036 |
  | `wallet/src/core/rpcClients/relayer/walletRegistration.ts` | 4,781 |
  | `wallet/src/SeamsWeb/walletIframe/host/auth-menu/session.ts` | 4,084 |
  | `wallet-server/src/router/cloudflare/d1/wallet/d1WalletAuthMethodService.ts` | 3,288 |
  | `wallet-server/src/router/cloudflare/d1/auth/d1RouterApiAuthService.ts` | 2,273 |
  | `wallet/src/SeamsWeb/walletIframe/host/ui/auth-menu/AuthMenuSurface.tsx` | 2,020 |

- **F16.** The auth menu has integrator contracts: its corner radius and its copy. Raw errors
  go to the host event as `detail`.
- **F17.** `packages/shared-ts/src` is not only helpers. It has about 37,000 lines, and much of
  it is auth and wallet contracts:

  | Folder | Lines |
  | --- | ---: |
  | `utils` (with the registration and wallet auth method contracts) | 17,833 |
  | `device-linking` | 7,655 |
  | `authorization` | 2,926 |
  | `passkey-custody` | 2,414 |
  | `wallet-recovery` | 2,230 |

- **F18.** The checks of API keys and publishable keys are in
  `wallet-server/src/router/auth/routerApiCredentialAuth.ts` (175 lines) and
  `wallet-server/src/router/framework/apiCredentialPorts.ts` (143 lines). They call the
  operator's store through ports. A publishable key is checked against an origin and an
  environment.
- **F19.** The largest files of Fact F15 create wallets. They are not login code.
  `registration.ts` holds `registerWallet`, `addSigner` and the hosted passkey registration.
- **F20.** Email OTP challenges already carry an operation, such as `wallet_unlock`,
  `transaction_sign` or `export_key`. The server owns the challenge check. Since 0.76.0 the factor
  is a device factor: the device keeps a random input, and the server keeps the factor wrapped
  under a POPRF output that it cannot compute without that input ([Email OTP](otp/email-otp.md)).
  Before 0.76.0 the server could open the factor alone
  ([Slice 0 inventory](refactor-251-slice-0-inventory.md), U4).
- **F21.** 68 test files name the `SeamsWeb` API, which goes away in Release B.
- **F22.** An app with its own login provider (Better Auth, Auth0, Okta and others) can connect
  it today with a handoff from a trusted application issuer
  (`apps/docs/src/guides/application-auth.md`):
  - The operator trusts the issuer: a canonical HTTPS origin and an Ed25519 public key. The
    app's backend keeps the private key and signs the handoff.
  - An application identity is the provider, the issuer and a stable subject. Email matching
    never proves wallet ownership.
  - The handoff gives settings access only. Each transaction needs a fresh owner proof.
  - An existing wallet needs one association that an enrolled owner passkey approves.
  - A change of issuer trust revokes the earlier external sessions.
- **F23.** Each method add needs an unlocked wallet today. A "sign-in only" method (Section 6)
  is new behaviour. Removal needs a fresh proof from another method, and the envelope is
  revoked in the same D1 batch ([Slice 0 inventory](refactor-251-slice-0-inventory.md), area 5).
- **F24.** No factor secret reaches the custody worker through a port today. The PRF result and the
  Email OTP factor key cross the iframe main thread, and VoiceID plugin code holds its factor key.
  The secret sink of Section 4 is new code ([Slice 0 inventory](refactor-251-slice-0-inventory.md),
  area 2).

## Unknowns to check first

Slice 0 answered U2 to U5 on 2026-11-18. The answers are in the [Slice 0
inventory](refactor-251-slice-0-inventory.md).

- **U1.** Can the release workflow publish a new npm package name with trusted publishing, or
  does each new name need one first publish with a token? Release A answered a part
  (2026-11-28): the "Release wallet packages" run on `b193a30b8` failed in "Publish @seams/host"
  with `E404` on `PUT https://registry.npmjs.org/@seams%2fhost`. So the workflow did not make
  the first publish of a new name. The owner made it with `npm publish` in a terminal, with
  the tarballs of that run, and then set the trusted publisher of each name (`npm trust github`,
  2026-11-29). `@seams/auth` is a new name in Release B, so the owner must plan the same two
  steps.
- **U2.** Which IndexedDB stores, D1 tables, routes and server secrets belong to auth, and which
  to the wallet? Slice 0 makes this list.
- **U3.** Which `seams-monorepo` routes extend wallet-server routes that move to the Auth
  Worker?
- **U4.** What can a compromised Auth Worker do to an Email OTP wallet? The answer depends on
  what the wallet server releases after the email code check (Fact F20, Section 6).
- **U5.** How many lines does each audit area have today? Slice 0 measures them, and the line
  budgets come from these numbers.

## 1. Modules

| Module | Folder | Published as | Runs in | Holds | Depends on |
| --- | --- | --- | --- | --- | --- |
| Auth | `packages/auth` (new) | `@seams/auth`: `/client`, `/react`, `/server` | App page, account origin, Auth Worker, app backend | Login session and method records on this device. On the server: accounts, methods, login sessions, email provider keys, the login token key | Nothing from Seams |
| VoiceID | `packages/voiceid` | Not alone: `voiceId()` in `@seams/auth/client`, the plugin and the models in `@seams/host` | Account origin | Voice template, device keys | Auth |
| MPC wallet | `packages/mpc-wallet` (renamed from `wallet`) | `@seams/mpc-wallet`: `/client`, `/react`, `/server` | App page, account origin (plugin and workers), app backend | Custody material, Wallet Sessions | `@seams/auth` (peer) |
| MPC wallet server | `packages/mpc-wallet-server` (renamed from `wallet-server`) | Not alone: in `@seams/host` | Wallet Gateway, router roles | Wallets, envelopes with pinned factor keys, signing roles | The proof checks of auth |
| Wallet connect | `packages/wallet-connect` (moved) | `@seams/wallet-connect`: `/client`, `/react` | App page | Nothing | Nothing from Seams |
| Services | `packages/host` (new) | `@seams/host`: one path for each service | The operator's Workers and hosted origins | The project credential checks (D19), the WASM modules, the voice models | The module folders, at build time |
| Recovery CLI | `packages/cli` (renamed from `seams-cli`) | `@seams/cli` | The user's computer | Nothing | Nothing from Seams |
| Frame kit | `packages/frame-kit` (new) | Internal | Bundled into each browser path | Nothing | Nothing |
| Shared helpers | `packages/shared-ts` | Internal | Bundled into each package | Nothing | Nothing |

```mermaid
flowchart BT
    Auth["@seams/auth"]
    Wallet["@seams/mpc-wallet"] --> Auth
    External["@seams/wallet-connect"]
    Host["@seams/host"] -. builds .-> Auth
    Host -. builds .-> Wallet
```

- Auth imports nothing from the wallet. `@seams/wallet-connect` imports nothing from auth or
  from the MPC wallet.
- Each link between product packages is a peer dependency. `@seams/host` bundles the code of
  the modules when it builds, so it has no runtime dependency on a product package.
- The server code follows the same direction. The wallet server imports only the proof checks
  of the auth module.
- **Paths.** `/client` and `/react` never import server code, and `/server` never imports
  browser code. The account origin code and the Worker code of a module are not paths of its
  package. Only `host` builds them.
- **The internal packages.** Each published package bundles the internal code that it uses.
  The frame kit defines a small `StageHost` interface with a version. A package accepts each
  object that satisfies it, so two packages on one page share one dialog without a shared
  runtime package.
- **One version (D16).** A page SDK refuses a hosted origin of a different major version, with
  a clear error.

## 2. How the new code is written

- **New folders, no copied files.** `packages/auth`, `packages/frame-kit`, `packages/host` and the wallet's new account layer start empty. An agent can read the old code
  to learn a behaviour, but does not copy a file or a block from it.
- **One exception: a reviewed move.** A small file of security checks can move, in place of a
  rewrite, when each of these is true:
  - it checks a proof or parses a credential (the WebAuthn assertion check, the COSE key
    parser, the VoiceID device proof check)
  - it has its own tests
  - it imports only pure helpers
  - the audit table records the move

  The file moves once. The old code imports it from its new place until the cutover, so
  there is one copy at all times.
- **The specs are the source.** The new code follows the specs, the design of Refactor 233,
  the intended behaviours and the audit table (Section 7), not the structure of the old code.
- **Compatible with data and wire formats, not with old internals.** The new code keeps:
  - the relying party ID and the passkey credential records (D6)
  - the stored method records in IndexedDB and D1, or a migration that converts them
  - the cryptographic formats: the envelope binding (wallet, method, key set) and the VoiceID
    device proof message `seams:wallet-session:voiceid-device:v1`
  - the server routes that `seams-monorepo` uses, or a coordinated change in Release B
  - the auth menu's integrator contracts (Fact F16)
- **A conformance suite comes first.** The old tests call `SeamsWeb` (Fact F21), so they cannot
  test the new code. Slice 2 writes a suite at the boundaries that stay:
  - **Journeys.** Registration, sign-in, unlock, step-up, signing, adding and removing a
    method, device linking and recovery, each written as steps against a small driver
    interface. One driver calls the old API. One driver calls the new API.
  - **Stored records.** Fixtures of IndexedDB stores and D1 rows, made by the old code and
    from staging records. The new code must read each fixture.
  - **Routes.** The request and the response of each route that `seams-monorepo` uses.

  The suite must pass against the old code first. This proves the suite. The old driver goes
  away at the cutover.
- **Line budgets.** Slice 0 measures the lines of each audit area (Unknown U5). The new code
  for an area has fewer lines than the old code that it replaces. The audit table records both
  numbers. No file in the new folders is over 1,000 lines (D20).
- **Lean from the first commit.** The validation helpers of
  `packages/shared-ts/src/utils/validation.ts`. `Variant` for union members. No unused export.
  No refactor or phase number in a comment. `pnpm report:bloat --check` passes on every commit.
- **Small slices.** Each slice is a reviewable change with its own tests.

## 3. Auth alone

A login app installs only `@seams/auth`:

```ts
import { createSeamsAuth, passkey, emailCode } from '@seams/auth/client';

const auth = createSeamsAuth({ accountOrigin, publishableKey, methods: [passkey(), emailCode()] });
const session = await auth.signIn(); // opens the auth menu in the account iframe
await fetch('/api/me', { headers: { authorization: `Bearer ${session.token}` } });
```

```ts
import { verifyLoginToken } from '@seams/auth/server';

const user = await verifyLoginToken(token, { projectId });
// user.accountId, user.methods, user.email when the user gave one
```

- **Passkey.** A normal WebAuthn assertion. The core asks for the PRF extension only when a
  plugin in the account origin gives a secret sink (Section 4).
- **Email OTP.** The server checks the code. No factor key is released and no worker starts.
- **VoiceID.** The `voice` gate passes, and the device key signs the challenge (Fact F11).
- **Methods.** `auth.methods.list`, `add` and `remove`, from the app API of Refactor 233.
- **Recovery.** A user who loses every method recovers the login by email. This does not
  recover a wallet (Section 6).
- **Google.** Google external auth moves to auth. It gives a login session, as
  `external_authenticated` gives settings access today (Fact F7).
- **The app's own login provider.** The handoff from a trusted application issuer (Fact F22)
  moves to auth, beside Google:
  - A valid handoff gives a login session for the app's identity: the provider, the issuer and
    the subject. It never gives custody, and it never opens a wallet.
  - An app with its own login still uses `@seams/auth` for the MPC wallet. The handoff signs
    the user in. At unlock, the wallet asks for a factor with `prove` (Section 4), as today
    each transaction needs a fresh owner proof.
  - A new account from a handoff has no method. The user adds a passkey, Email OTP or VoiceID
    before the first wallet is created. The association of an existing wallet still needs an
    owner proof.
  - The Auth Worker holds the trusted issuers and their public keys. A change of trust revokes
    the login sessions of that issuer.
  - The checkout uses the same idea for a shop's own login: `CheckoutIdentity` with the shop's
    JWKS ([Refactor 250](https://github.com/seams-tech/seams-wallet/blob/569ee3ee0/docs/refactor-250-seams-checkout.md), D4).
- **The stage dialog.** The auth core needs a dialog that moves between stages (the auth menu,
  a plugin's screen, an app's card). It is written new in the frame kit (D17). The checkout
  uses the same dialog. The wallet's old overlay (`overlay-controller.ts`, 1,125 lines) goes
  away in the audit.

## 4. One proof operation

Auth has one operation under every method: it proves a method to one audience.

```ts
const proof = await auth.prove({
  audience: 'wallet', // the server that checks this proof
  challenge,          // issued by that server
  secretSink: port,   // optional, and only inside the account origin
});
```

- **An audience is a name with one verifier.** The auth core has `login`. A plugin or a
  package registers its own: `wallet` for the MPC wallet, `checkout` for the checkout. To auth
  the name is only text.
- **The audience's server issues the challenge and checks the proof.**
  The auth module has the checks as pure functions. The Auth Worker, the Wallet Gateway and the
  checkout Worker use the same functions. `host` bundles them into each Worker.
- **`signIn` is `prove` for the audience `login`,** and then the Auth Worker makes the login
  session.
- **A proof for one audience is refused by every other server.** The audience name is in the
  bytes that the factor signs.

| Factor | The proof | What a server needs to check it |
| --- | --- | --- |
| `webauthn` (passkey) | An assertion. The server derives the WebAuthn challenge from its nonce and the audience name | The credential's public key |
| `device_key` (VoiceID, after the `voice` gate) | A signature over a message that names the audience and the challenge. For `wallet`, the message stays `seams:wallet-session:voiceid-device:v1` | The device's public key |
| `email_code` | A statement signed by the Auth Worker: account, method, audience, challenge and expiry. The email text names the purpose | The Auth Worker's JWKS |

- **Who can ask.** Each audience says who can ask for it: the app page, or one plugin in the
  account origin. Only the wallet plugin can ask for `wallet`. The app page can ask for
  `login` and `checkout`.
- **The user sees the purpose.** The auth menu shows the purpose text of the audience. The text
  comes from the operator's code, not from the app page.
- **The secret sink.** A plugin in the account origin can pass a `MessagePort` to one of its
  own workers. For a passkey, the core then adds the PRF extension and sends the result into
  the port. The core sends the Email OTP factor key and the VoiceID factor key the same way.
  The app page cannot pass a sink.
- **Operations stay with the audience.** An Email OTP operation such as `transaction_sign`
  (Fact F20) is part of the wallet server's challenge. Auth does not read it.

## 5. The MPC wallet as a plugin of auth

- **One plugin contract, two halves.** VoiceID and the MPC wallet use the same contract:
  - **The host half.** The account origin loads the plugin from a fixed path, such as
    `/sdk/mpc-wallet/host.js`, only when the app enables it. The plugin registers its ID, its
    audiences, its stages and its checks before a method is removed. This keeps the rule of
    Refactor 232: code in the account origin comes only from the operator (Fact F3).
  - **The page half.** `auth.channel(pluginId)` gives a message channel to that plugin only.
    The plugin's SDK uses it: `createMpcWallet({ auth, ... })`. The auth core checks the origin
    and the request, and routes the message. It does not read the body.
- **Workers.** The wallet plugin owns every worker and WASM module of
  [Browser workers](browser-workers.md). They move as one group, and the separation between
  them does not change. The auth core starts no worker (Fact F9). The worker document gets a
  section for this in the same change.
- **Factor release.** When the wallet creates or unlocks, the wallet plugin calls
  `auth.prove` for the audience `wallet` with a secret sink (Section 4). The factor secret goes
  to the custody worker through the transferred port. The plugin's UI code never receives it.
  This is the same path as today, with a new owner at each end.
- **The wallet's account layer is new code (D13).** The account layer is the TypeScript that
  creates a wallet, adds an envelope for a method, unlocks and links a device, in the browser
  and on the server. Today it is the largest code in the repository (Facts F15 and F19). The
  new layer calls the same Rust, WASM, workers and signing engine. It follows the rules of
  Section 2.
- **Creating a wallet for an account.** `wallet.create()` makes the custody seed and one
  envelope for each method that can carry one: a passkey with PRF, Email OTP and VoiceID.
- **External wallets.** `@seams/wallet-connect` keeps the EIP-6963 connector
  (MetaMask, Rabby, and others that announce themselves), the Phantom namespace and the NEAR
  connector (Fact F6). It needs no account.

```ts
import { createMpcWallet } from '@seams/mpc-wallet/client';
import { connectExternalEvm } from '@seams/wallet-connect/client';

const wallet = createMpcWallet({ auth, chains: ['ethereum', 'near'] });
await wallet.create();                       // embedded MPC wallet for the signed-in account
const external = await connectExternalEvm(); // or the customer's own wallet
```

## 6. The server split

- **Auth Worker.** Accounts, methods, login sessions, Email OTP delivery, Google SSO, the
  trusted application issuers, the login token key and the JWKS endpoint. New code in
  `packages/auth`, built by `@seams/host`.
- **Wallet Gateway.** Wallets with their `account_id`, custody envelopes, Wallet Sessions and
  the service bindings to the router roles. The envelope binding (wallet, method, key set) does
  not change (Fact F1).
- **Project credentials (D19).** `host` checks publishable keys, secret keys and allowed
  origins for each Worker with one folder of code. The ports and the operator's store stay
  (Fact F18).

### Wallet unlock and the pinned key (D7)

- When the wallet server stores an envelope, it also stores the factor's public key in the
  envelope's server record: the passkey credential key, the VoiceID device key, or the email
  address for Email OTP. The cryptographic binding does not change.
- At unlock, the wallet server issues the challenge and checks the proof against the pinned
  key. It does not call the Auth Worker. So an unlock works when the Auth Worker is down, and a
  changed record in auth changes nothing in the wallet.
- It refuses a login session or a login token as proof.

What a compromised Auth Worker can do:

| Method | Result |
| --- | --- |
| Passkey | It can make a login session. It cannot unlock a wallet: the assertion must match the pinned key, and the envelope opens only with the PRF result of the user's authenticator |
| VoiceID | The same. The device key is pinned, and it cannot leave the device |
| Email OTP | Nothing. The factor opens only with the random input on the user's device, which the servers never see (D26) |

Slice 0 showed that a false statement opened the envelope, and that the wallet server alone could
open an owner Email OTP wallet (U4). Refactor 252 fixed both (D26), and production has had the fix
since 0.76.0. So the Email OTP code check can move to the Auth Worker, as the checks of the other
methods do. The release, its POPRF key and the enrollment records stay in the Wallet Gateway.

### The lifecycle of a method and its envelope

A method in auth and an envelope in the wallet are separate records. Each change has one rule:

| Event | Auth | Wallet |
| --- | --- | --- |
| A method is added while the wallet is unlocked | A new method record | The wallet plugin offers to add an envelope, and pins the key |
| A method is added while the wallet is locked, or with no wallet | A new method record | No envelope. The method can sign in but cannot unlock. The menu shows "sign-in only", and the wallet offers the envelope at the next unlock |
| A method is removed | The record goes away only after each subscriber agrees | The wallet deletes the envelope and the pinned key. It refuses when this is the last envelope |
| An envelope is removed in the wallet | Nothing. The method still signs in | The envelope and the pinned key go away |
| A device is linked | Auth adds the new device's own method: a new passkey or an Email OTP target. The local method records are copied once (Fact F12) | The envelopes are copied once |
| A login is recovered by email | A new login session | No access. The wallet needs the recovery codes or a remaining method |

- **Removal is reliable.** The wallet does not read auth at unlock, so an envelope that stays
  after its method is removed can still unlock. The Auth Worker therefore calls each removal
  subscriber in its configuration before it commits the removal. The wallet server is one
  subscriber. Auth knows only a URL.
- **In the browser,** the plugin contract gives the same check: a plugin can refuse the
  removal of a method (Section 5).

### Migration

One additive migration, staging first:

1. Create an account for each wallet, with `account_id` equal to `wallet_id`.
2. Copy each method record into the auth tables with the same method ID.
3. Add `account_id` to the wallet records.
4. Add the pinned factor key to each envelope's server record, from the method record.
5. Keep every envelope and its cryptographic binding unchanged.
6. Compare counts: every wallet has one account, every method has one auth record, and every
   envelope has one pinned key.

### Recovery

Auth recovers a login by email. The wallet recovers a seed only with the recovery codes or a
remaining method. The UI says that a recovered login has no wallet access until the wallet is
recovered.

## 7. The audit of auth and the wallet

The audit finds every place where the old wallet code does auth work or depends on it. Slice 0
writes the table. The cutover changes close each row.

Each row records:

| Column | Content |
| --- | --- |
| Touch point | One behaviour, for example "passkey unlock releases the PRF result to the custody worker" |
| Old code | The files and functions that do it today |
| Old test | The intended behaviour or test that covers it, or "none" |
| New owner | Auth, the wallet plugin, or the boundary between them (`auth.prove` and the secret sink) |
| Compatibility check | The conformance test that proves the new code agrees with the old records |
| Old code to delete | The files or functions that go away when the row closes |
| Lines now, and the budget | The measured lines of the old code, and the limit for the new code |
| Bloat found | Duplicates, local helper copies, dead exports or long files in the same area |

The areas to search:

1. **Ceremonies.** Passkey registration and assertion, the PRF extension, the relying party ID,
   credential IDs and user handles.
2. **Factor secrets.** The passkey PRF result, the Email OTP factor key (with the Shamir worker)
   and the VoiceID factor key, and each path into the custody worker.
3. **Stored records.** IndexedDB stores (methods on this device, the VoiceID template and keys,
   custody caches), D1 method tables, and the envelope binding to method IDs.
4. **Sessions.** Wallet Session issuance after auth, warm sessions (`passkey-mpc-session`, the
   Email OTP warm sessions) and step-up.
5. **Account changes.** Wallet creation, device linking, recovery codes, adding and removing
   methods, and adding a first passkey while VoiceID is selected.
6. **Wire.** The iframe protocol messages for auth, the server routes for registration and
   unlock, the Google exchange and the application auth assertion.
7. **UI.** The auth menu, the wallet steps (Back and Close), the confirmation surfaces and the
   integrator contracts (Fact F16).
8. **Errors.** Error codes, the host event `detail` and the messages in English and Japanese.
9. **Shared contracts.** Each folder and file of `packages/shared-ts/src` that holds an auth or
   wallet contract (Fact F17). Each moves to its owner, and the shared package keeps only pure
   helpers (D18).
10. **Project credentials.** The key and origin checks (Fact F18) and each route that uses
    them.

Rules for the cleanup:

- A row closes only when its compatibility check passes and its old code is deleted in the same
  change. No shim, flag or second path stays.
- Bloat in the same area is fixed in the same change: merge duplicates, use the shared
  validation helpers, delete unused exports, and split a file that the change makes larger than
  the limit along a real seam.
- Each cutover change runs `pnpm report:bloat --check` and records the lower measures with
  `pnpm report:bloat --write-baseline`. No measure grows.
- A row that goes over its line budget needs a reason in the table.
- A problem that is outside the audit or too large goes into a new plan.

## 8. Slices

- **Slice 0: decisions, inventory and measures.** Get the open decisions. Answer U2 to U5. Write
  the audit table of Section 7 from the old code and its tests, with the lines of each area and
  the budgets. Map each entry of today's packages to a path of the six packages: 16 entries of
  `@seams/wallet`, 16 of `@seams/wallet-server` and 5 of `@seams/voiceid`. No product code.

  Done on 2026-11-18 in the [Slice 0 inventory](refactor-251-slice-0-inventory.md), except the open
  decisions. It also lists what Slice 2 writes first and the problems found in passing.
- **Slice 1: Release A, the rename and the connectors.** A mechanical change with no change in
  behaviour:
  - The package names, the folder names and the paths of D2, D5 and D24. The `SeamsWeb` API
    stays in this release. Release A publishes four of the six packages: `@seams/mpc-wallet`,
    `@seams/wallet-connect`, `@seams/host` (from `@seams/wallet-server`) and `@seams/cli`.
    Auth and the checkout come later.
  - VoiceID's page code becomes a path of `@seams/mpc-wallet` until Release B moves it to
    `voiceId()` in auth. Its hosting code and models go into `@seams/host`.
  - `externalEvm` and `externalNear` move to `packages/wallet-connect`, with no import of
    auth or MPC code, cleaned by the rules of Section 7.
  - Every import, script, test, example and public doc page here (Fact F13).
  - `seams-monorepo` in one coordinated commit that names the seams-wallet commit.
  - npm deprecation messages on the old names that name the new packages. This answers U1.
  - History stays: earlier release notes, `docs/evidence` and `docs/archive` keep the old
    names.
  - Tell the other sessions first. Each open branch conflicts with a rename of this size.
  - The names are final (D22, D23). This slice waits for no brand rename.

  Built on 2026-11-27 in `f2f04a133`. Released as 0.77.0 on 2026-11-28: the release commit is
  `2a549990a`, `main` is at `b193a30b8`, and `@seams/mpc-wallet`, `@seams/wallet-connect` and
  `@seams/host` 0.77.0 are on npm (published between 11:12 and 11:21 UTC). The parts:
  - Folders: `packages/mpc-wallet` (`@seams/mpc-wallet`), `packages/wallet-connect`
    (`@seams/wallet-connect`), `packages/mpc-wallet-server` (publishes `@seams/host` until
    Slice 9 moves the manifest to `packages/host`), `packages/cli` (`@seams/cli`, still 0.29.0, because the
    launcher downloads the `seams-cli-v0.29.0` release) and `packages/voiceid`, now the
    internal `@seams-internal/voiceid` that `@seams/host` ships as `/voiceid`.
  - The exports follow the map of the [Slice 0 inventory](refactor-251-slice-0-inventory.md),
    with no root path. `/client` holds the old root, `/advanced`, `/threshold` and `/runtime`;
    `/react` holds the profile, provider and hosted auth menu paths and the VoiceID card. The
    connectors moved and are no longer in `/client` or `/react`.
  - `@seams/mpc-wallet` names `@seams/wallet-connect` as a required peer: the hosted auth menu
    takes the connector controllers as wallet alternatives and reads `nearWalletName`. It
    depends on `voice-glow` (for `VoiceBeam`) and no longer on `viem` or `borsh`.
  - The connector cleanup (Section 7): the local `isRecord` copy became `isPlainObject`, a direct
    `bs58` import became `base58Decode`, the EVM client, the wallet icon parser and the NEAR brand
    images moved to `shared-ts` (one copy for both packages), and the pickers draw their own
    theme boundary in place of the wallet `Theme`, which their CSS never read.
  - Checks: the wallet-connect build refuses a bundled module outside its source, a listed
    generic shared helper or a third-party package. The packed-package check refuses a root
    path, server code in `/client` or `/react`, browser code in `/server`, and an old package
    name in a packed file. `scripts/check-package-names.mjs` (in CI) refuses an old package
    name in tracked code.
  - The bundle check of the inventory: Rolldown (Vite 8) and esbuild show no growth for an app
    that imports only the old root or only one old React path. Bun does not drop the modules
    that `/client` re-exports, so a Bun bundle of `SeamsWeb` alone grows from 87,665 to
    102,434 bytes gzip, and a Bun bundle of the auth menu alone keeps the QR libraries. The
    owner accepted this for 0.77.0 (2026-11-28).
  - Done on 2026-11-28: the versions, the publish of the three new names (U1 says what is
    known about the first publish) and the Console commit (`7d04f995` in `seams-console` pins
    the three packages at 0.77.0).
  - Done by the owner on 2026-11-29: `@seams/cli` 0.29.0 is on npm. The three 0.77.0 packages
    trust `release-wallet-packages.yml`. Every version of `@seams/wallet`,
    `@seams/wallet-server`, `@seams/voiceid` and `@seams/wallet-cli` names its new package.
- **Slice 2: the conformance suite.** The journeys, the record fixtures and the route checks of
  Section 2, with the driver for the old API. The suite passes against the old code.

  Done on 2026-11-18 in `tests/conformance` (its README says how to run it). The [Slice 0
  inventory](refactor-251-slice-0-inventory.md) lists the checks, the expected failures and the
  gaps under "What Slice 2 writes first". The suite does not freeze the Email OTP release routes,
  because Refactor 252 changed them. Their wire is final since 0.76.0. Before Slice 5 moves the
  Email OTP code check, add route checks for `/wallet/email-otp/factor-release`,
  `/wallet/email-otp/registration/factor` and the Email OTP export grant.
- **Slice 3: the frame kit.** New `packages/frame-kit`: the stage dialog, the frame transport
  and the message checks (D17). The checkout of Refactor 250 can start from here.

  The design (2026-11-27):
  - **The package.** `@seams-internal/frame-kit` is private and has no build step, as
    `shared-ts`. Each browser package bundles its source. It imports only pure helpers of
    `shared-ts` (`hasExactKeys`, the validation helpers, `secureRandomId`). It starts no worker.
  - **`StageHost`, version 1.** The contract that two packages share on one page:
    - `createFrame(spec)` makes an iframe inside the host. The host never moves it, because a
      moved iframe loads again.
    - `show(request)` makes a stage current: a frame or an app element, a title, `modal` or
      `drawer`, and `onDismiss`. It returns a `Stage`.
    - A `Stage` has a random `instance`, `isCurrent()`, `resize(size)`, `isUnobstructed()` and
      `close()`.
    - `isStageHost(value)` accepts each object with `stageHostVersion: 1` and the two functions,
      so a host from another package's copy of the kit works.
  - **The stage dialog** (`createStageDialog`), one `<dialog>` for each page:
    - A new stage is preparing until it has a size. It lays out at a provisional size, invisible
      and inert, and the page keeps its focus. An element stage measures itself. A frame stage
      gets its size from its owner, who checks the frame's message first.
    - With a size, a modal stage opens with `showModal()` in the centre of the visual viewport,
      clamped to the viewport less 16 px on each side. If that space is smaller than
      280 × 280 px, the stage fills the visual viewport. A drawer always fills the visual
      viewport, and its content draws the sheet.
    - A move to the next stage keeps one dialog. The old stage stays on screen, inert, until the
      new one has a size. Then the box eases to the new size in 320 ms and the content
      crossfades. A resize of the current stage eases in 180 ms with
      `cubic-bezier(0.2, 0.7, 0.2, 1)`. With reduced motion, each change applies at once.
    - Escape, and a press that starts and ends outside the box, call `onDismiss` of the current
      stage only. The owner decides to close.
    - When the last stage closes, the focus returns to the element that had it before.
    - `isUnobstructed()` is true only for the current stage after it is revealed, when its whole
      box is in the visual viewport, opaque and still, under no later top-layer element, and
      hit at nine points.
    - The styles are one constructable stylesheet. The geometry of a dialog is one rule that
      changes through CSSOM, so a strict CSP has no effect on it. The modal shadow and the
      backdrop are those of today's overlay. The card radius is `var(--seams-shape-card, 16px)`
      exactly, with no cap (row 7.7 of the inventory).
  - **The frame transport** (`createFrame`, `connectFrame`):
    - The `allow` attribute names only the frame's origin, for each permission that the spec
      asks for: passkeys, clipboard, microphone and payment.
    - `connectFrame` posts `frame_kit_connect_v1` with a new `MessagePort` to the exact frame
      origin, never to `*`. It posts again after 200 ms, then 400 ms, then 800 ms, until
      `frame_kit_ready_v1` arrives or the time runs out. A frame of another version answers
      `frame_kit_refused_v1`, and the error names both versions.
    - The connection closes when the frame loads again.
  - **The frame endpoint** (`acceptFrameConnection`), for the account origin and the checkout
    origin. It accepts one connection only: from `window.parent`, with exactly one port and an
    exact message, from an origin that the owner's `isAllowedParent` accepts. An origin that is
    not allowed gets no answer. Today's wallet host accepts each http or https parent.
  - **The message checks:** `isMessageFrom(event, { origin, source })` for window messages; a
    request ledger that accepts one reply for each open request ID; and
    `isCurrentStageMessage(stage, instance)` for a message that acts on a stage.
  - **Not in this slice.** Each of these comes with its first user and its tests: the anchored
    card over an app element and the receipt toast (the auth menu in Slice 6, rows 7.12 and
    7.13 in Slice 8), minimize, and the theme tokens that an origin reads (row 7.7, Slice 6).
    Row 7.13 closes in Slice 8, when the wallet's surfaces use the stage dialog and
    `tests/wallet-iframe/overlay-elevation.browser.test.ts` passes against it.

  Built on 2026-11-27 on `dev`, not released. Nothing uses the kit yet; the auth client of
  Slice 6 and the checkout of Refactor 250 are its first users.
  - Lines: the stage dialog part has 986 lines, under the 1,741 of row 7.13. The transport and
    the checks have 391 lines; today's wallet transport has 760. No file has more than 575.
  - Tests: `pnpm -C tests test:frame-kit`, 18 cases in `tests/frame-kit`. CI runs them in the
    browsers job of Validate Wallet. All 18 pass in Chromium and WebKit, and 17 pass in Firefox
    (run `46097233768`, 2026-11-28). In Firefox the focus does not come back from the
    cross-origin frame after a frame stage closes, and the cause is not known. The owner chose
    to skip that case in Firefox. One case was checked against a fault: with `*` as the target
    origin, "a frame that moved to another origin never gets a port" fails.
- **Slice 4: the project credentials.** Move the ports and checks into `packages/host` (D19),
  as a reviewed move. The Gateway's routes declare their scopes, and `host` checks them.

  Built on 2026-11-28 on `dev`, not released. The parts:
  - **The folder.** `packages/host/src/credentials` holds the checks
    (`packages/host/README.md` lists the files): the ports to the operator's key store, what a
    route declares (`RouteAuthPolicy`) with the one check before a handler
    (`enforceRoutePolicy`), the publishable key check and the secret key check, the
    registration context, and the Wallet Console service binding with its client and its
    static form. The folder imports no module code.
  - **A reviewed move (Section 2).** Each file moved once, and the Wallet server imports it from
    its new place. `@seams/host/cloud-host` exports the same names, except these, which the
    Console commit of Release B changes:
    - `WalletRegistrationContextResult` is `RegistrationContextResult`, and
      `resolveWalletRegistrationContext` is `resolveRegistrationContext`. The resolver is
      generic, and the Wallet server names its own form `WalletRegistrationContextResolver`.
    - `normalizeSourceIp` and `API_CREDENTIAL_ROUTE_SCOPES` are gone. The Console has its own
      `normalizeSourceIp`, and the scope list is `ROUTER_API_CREDENTIAL_SCOPES`.
  - **The merges of the inventory.**
    - Row 10.8: the two intent routes (add signer, add method) share one key check in place of
      two equal blocks.
    - Row 10.10: the login scope reads the key, the origin and the environment with the same
      function as each other route (`readPublishableKeyRequest`). Its refusals keep their text.
    - Row 10.11: the application key check of `/wallet/external-auth/*` calls the host checks.
    - Row 10.4: the header reads (`extractBearerCredential`, the source IP) are pure helpers in
      `shared-ts/src/utils/requestHeaders.ts`, because the Wallet Session checks use them too.
      `normalizeSourceIp` is no longer an export.
    - Row 9.18: the secret key failure codes are in the host ports. The browser package no
      longer imports them.
  - **Two changes in behaviour,** both in the application key check (row 10.11):
    - The secret key check of `backend-exchange` sends the endpoint
      `POST /wallet/external-auth/backend-exchange` to the key store, as each other secret-key
      route does. Before, it sent the path only. The Console counts key usage by this text.
    - The check accepts `x-environment-id` when `x-seams-environment-id` is absent, as each
      other route does.
  - **Lines.** The files of area 10 have 1,789 lines, under the budget of 1,839.
  - **Not in this slice: the package manifest.** `packages/mpc-wallet-server` still builds and
    publishes `@seams/host`, and it bundles the new folder. Slice 9 moves the manifest to
    `packages/host`. The move changes each build path and test path of the server package, and
    other sessions build in this checkout.
  - **Also not in this slice:** the routes of `/wallet/external-auth/*` still declare the
    `public` plane, although their handler checks a key. The Auth Worker declares them with
    the key plane (Slice 5).
  - **Checks.** `pnpm type-check` for `host`, the Wallet server, the wallet and the tests. 540
    unit and conformance checks pass in Chromium, with `routes/projectKeys.test.ts` on the new
    paths. The Wallet server builds, and the host files are in its `dist`.
- **Slice 5: the Auth Worker.** New code in `packages/auth`, built by `@seams/host`: accounts,
  methods, login sessions, Email OTP delivery, the login token and JWKS (D8), the proof checks
  and the signed email statement (Section 4), and the removal subscribers (Section 6). The
  additive migration. The Auth Worker deploys beside the Gateway. The Gateway still serves the
  old routes. The Console Gateway of `seams-monorepo` forwards auth routes to the wallet's home
  region and injects the identity stores and the email sender (U3). The Auth Worker needs its
  own home-region lookup, agreed with `seams-monorepo`.

  Built on 2026-11-28 on `dev`, not deployed. The design:
  - **The folders.** `packages/auth/src/proofs` holds the pure checks, and
    `packages/auth/src/worker` holds the Auth Worker: the store (`store.ts`), the shared checks
    (`core.ts`), the sign-in and proof operations (`service.ts`), the method changes
    (`methodChanges.ts`), the other login providers (`identities.ts`) and the route table
    (`routes.ts`). `packages/host/src/authWorker.ts` is the service shell, and
    `authWorkerEnv.ts` makes the Worker from its bindings. No file comes from the wallet.
  - **Its own database.** The Auth Worker has its own D1 database (`AUTH_DB`), with the schema
    `packages/auth/migrations/d1-auth/0001_auth.sql`: accounts, methods, identities, challenges,
    email codes and login sessions. It has no binding to the Gateway's database. So the
    invariant "the Auth Worker holds no custody material" is a property of the bindings.
  - **The routes.** 13 `POST` routes under `/v1` (sign-in, email codes, proofs, the session, the
    passkey registration, the method changes) and `GET /.well-known/jwks.json`. Each `/v1`
    route declares the publishable-key plane. `host` checks the key for the `Origin` header
    (the account origin) and for the app origin that the account origin names in
    `x-seams-app-origin`, with the environment. Then it calls the module with the project
    environment of the key. Only the account origin gets a CORS header.
  - **The login session and the login token (D8).** A login session is a random secret that
    stays in the account origin; the Worker stores its SHA-256 digest. The login token is an
    ES256 JWT with a 10-minute life: `iss` (the Worker's URL), `sub` (the account ID), `aud`
    (the project ID), `env`, `sid`, `amr` (the method) and `email` when the user signed in with
    one. Its header has `typ: seams-login+jwt` and a `kid` that is the RFC 7638 thumbprint.
    `verifyLoginTokenWithJwks` in `proofs/tokens.ts` checks it.
  - **The proof of a method (Section 4).**
    - A passkey signs a WebAuthn challenge that is the SHA-256 digest of
      `seams:auth:webauthn:v1`, the audience name and the challenge of the audience's server.
    - A device key signs a message that names the audience, the challenge, the method and the
      key (`seams:auth:device-key:v1`). The wallet keeps its own message for the audience
      `wallet`, and it checks it with the same function (`verifyDeviceKeySignature`).
    - An email code is bound to one audience and one challenge. The email names the purpose in
      the operator's words.
    - `POST /v1/proofs` returns a **proof statement**: an ES256 JWT with
      `typ: seams-proof+jwt`, `aud: seams:proof:<audience>`, the challenge, the method and, for
      an email code, the digest of the address and the purpose. Each audience lists the factors
      for which the Worker signs a statement. The wallet's audience lists `email_code` only,
      because the Wallet Gateway checks a passkey and a device key against its pinned key. A
      login token is refused as a statement, and a statement as a login token.
  - **Sign-in.** A passkey or a device key answers a challenge that is used once. An email
    code signs in to the account of the address, and it makes a new account for a new address.
    An address can be a method of more than one account (the copied records allow this); the
    sign-in then answers `account_choice_required` with the account IDs, and the same code
    signs in to the chosen account.
  - **Email codes.** Six digits, 10 minutes, five wrong codes, five codes for an address in an
    hour and 20 from one client address. The Worker stores an HMAC of the code, not the code.
  - **Method changes.** A passkey, an email address or a device key is added with a login
    session. A removal needs a proof from another method of the account for a challenge that
    names the removed method. The Worker refuses the removal of the last method.
  - **Removal subscribers (Section 6).** Before the Worker commits a removal, it posts a
    signed notice (`typ: seams-method-removal+jwt`, `aud`: the subscriber's URL) to each URL
    of its configuration. An answer `200` with `ok: true` agrees. `409` refuses
    (`removal_refused`). Each other answer, and no answer, stops the removal
    (`removal_unavailable`). `verifyRemovalNotice` is the subscriber's check.
  - **Other login providers (Section 3).** One provider for each environment, from the project
    configuration that the Console stores today (`externalAuth`): Google, or a trusted
    application issuer. A Google ID token or a login handoff (an EdDSA JWT of the app's
    backend, `createLoginHandoff`) must carry the sign-in challenge as its `nonce`. It gives a
    login session for the identity, with a new account that has no method. An email address in
    the credential never selects an account. A change of the trust revision ends the sessions
    of that provider.
  - **Result codes.** One table, `packages/auth/src/codes.ts`, with the HTTP status and the
    text of each code in English and Japanese (row 8.3, the auth part).
  - **The migration (Section 6).** `packages/host/src/migration/copyWalletMethodsToAuth.ts`
    copies each wallet to an account with the same ID and each active or revoked wallet method
    to an auth method with the same ID, then reads back each record that it wrote. It reads the
    Gateway's database and writes only the auth database, and it can run again. The four
    regional signer databases of a lane write into one auth scope, so a report counts only its
    own records. A copy that runs again changes no record, but it revokes a method that the wallet
    revoked since the earlier copy. Two facts change the steps of Section 6:
    - Steps 3 and 4 need no new column. The account ID is the wallet ID, and the wallet's
      method table already holds the public key of each passkey and each device key and the
      digest of each email address. Slice 7 makes that table the wallet's pinned keys.
    - An email method gets its address from the wallet's Email OTP enrollment. If the digest
      of that address is not the digest of the method, the Worker cannot send it a code. The
      copy stores such a method as revoked and lists it in its report.
  - **The Worker entry.** `packages/host/src/auth-worker.ts` with
    `wrangler.local-auth-worker.toml`. The key store is the Wallet Console service binding, or
    the static deployment configuration. An operator's own Worker gives the email sender
    (`createAuthWorker(env, { sendEmail })`); a local run keeps each email in the database
    (`AUTH_EMAIL_DELIVERY_MODE = dev_outbox`).
  - **Lines.** The auth module has 2,822 lines (the proofs 676, the Worker 2,032, the code
    table 114), the shell and the copy tool have 528, and the schema has 172. The old code of the same work is the
    Email OTP code check (2,486 lines, row 2.7), the passkey checks and stores (rows 1.2 and
    3.13) and the auth routes (rows 6.1 to 6.6). Slice 8 compares each row when it deletes the
    old code.
  - **Checks.** `pnpm -C tests test:auth`: 29 cases on a real D1 database (Miniflare), through
    the routes and the credential checks. They cover the Section 10 items "a proof for one
    audience is refused by the server of each other audience, for each factor", "a method
    removal fails when the wallet server does not answer" and the three handoff items. Two
    conformance cases in `records/d1AuthRecords.test.ts` copy the committed D1 fixture rows.
    One case was checked against a fault: with the audience name left out of the WebAuthn
    challenge, "a passkey sign-in refuses another audience" fails.
  - **Stable for Refactor 250:** the login token (claims, header and `verifyLoginTokenWithJwks`)
    and the proof statement for the audience `checkout` (`verifyProofStatement`). The package
    path `@seams/auth/server` comes with Slice 6.

  Not built, with the reason:
  - **The Gateway still serves the old routes,** as this slice says. The Gateway accepts no
    proof statement yet; Slice 7 adds that with the new account layer.
  - **The Console part (U3).** The Console must deploy the Auth Worker beside each regional
    Gateway with its own database, give it the email sender, and send a request to the home
    region of its account. Open for the owner, with a recommendation: the account ID is the
    key of the Console's placement lookup, as the wallet ID is today. A discoverable passkey
    gives the account ID in its user handle, and an email sign-in needs a Console lookup from
    the address digest to the regions that have it.
  - **The Google identities of today's wallets.** The copy tool copies no row of
    `identity_links`. A Google sign-in for a copied account needs that copy; it belongs to
    Slice 8, with the Google flow of the auth menu.
  - **D25** (a first method after recovery) waits for the owner.
- **Slice 6: the auth client and the account origin.** New code in `packages/auth`: the
  `/client`, `/react` and `/server` paths, the account origin document, the auth
  menu, `prove`, `signIn`, the methods API, the plugin contract and the channel (Section 5). A
  login-only example app signs in with a passkey, Email OTP and VoiceID and loads no wallet
  code.

  Built on 2026-11-28 on `dev`, not released. The parts:
  - **`@seams/auth` has its three paths.** `packages/auth/package.json` exports `/client`,
    `/react` and `/server`, with no root path, and `pnpm -C packages/auth build` builds them.
    The build refuses a module that its path must not hold: server code (the Auth Worker) or
    the account frame in `/client` and `/react`, browser code in `/server`, and each module
    outside auth, the frame kit and six pure helpers. One check was run against a fault: an
    import of the Worker from `/client` fails the build. The package is still `private` until
    Slice 9.
  - **`/client`:** `createSeamsAuth({ accountOrigin, publishableKey, environmentId, methods,
    plugins, locale, copy, stageHost })` with `signIn(stage?)`, `token()`, `session()`,
    `signOut()`, `prove({ audience, challenge })`, `methods.list/add/remove`,
    `channel(pluginId)` and `onSessionChange`. `passkey()`, `emailCode()` and `voiceId()` are
    data only. A call that cannot finish gives a result with `kind: 'unavailable'` and a reason;
    only a frame that cannot be reached throws (`SeamsAuthError`). `signIn` gives the login
    token, or null when the user closed the menu. The object satisfies `CheckoutIdentity` of
    Refactor 250 (`token`, `signIn(stage)`, `prove`).
  - **`/server`:** `verifyLoginToken(token, { projectId, issuer })` loads the key set of the
    issuer once and gives the user or null. `createLoginHandoff` is the app backend's half of
    the handoff (Section 3).
  - **`/react`:** `SeamsAuthProvider` and `useSeamsAuth()`.
  - **The account origin** (`packages/auth/src/origin`). One frame document
    (`/account/`) with a strict CSP: scripts only from the account origin. The frame accepts
    a connection on the frame kit (protocol `seams-auth`, version 1) and then one `init` message
    with the configuration. It holds the login session in its own storage; the app page holds
    no secret (a check reads the page's storage). The menu draws its views in the frame, and the
    page's stage dialog shows the frame. Escape, a press outside and the close button end the
    request with null.
  - **The proof (Section 4) and the plugin contract (Section 5).**
    - The app page can ask for an audience that no plugin registered. A plugin's audience is
      refused for the page (`audience_not_allowed`), and the page's request has no field for a
      sink: a request with an unknown field is refused.
    - A plugin loads from `/sdk/<id>/host.js` on the account origin, only when the app lists it.
      It gets `host.prove` with an optional `secretSink` (a `MessagePort`) and `prfSalt`. The
      core then asks the passkey for the PRF result and posts it into the sink, and the result
      that the plugin's code gets has no secret. A plugin proves only to its own audiences. For
      a passkey and a device key the plugin gets the raw proof, which its server checks against
      its pinned key; for an email code it gets the Auth Worker's statement.
    - `auth.channel(pluginId)` gives a port to the plugin; the core routes it and reads nothing.
    - A plugin can refuse the removal of a method (`beforeMethodRemoval`).
  - **VoiceID as a gate.** The device key (Ed25519, not exportable) is in the account origin's
    IndexedDB, with the store of its gate. The gate loads from `/sdk/voiceid/gate.js` and has
    the contract of Refactor 233 Section 4 (`enroll`, `check`): it gets a surface and a store,
    and no key, no challenge and no network. Today's VoiceID plugin is not yet a gate; Slice 8
    turns it into one (area 7, row 7.19).
  - **The host event.** Each error of the menu posts `seams:auth-error` on the app page's
    window with the code, the raw text and the view. This replaces
    `seams:hosted-auth-menu-error` at the cutover (row 8.2), and each view sends it.
  - **The copy.** The app can replace six texts (`title`, `subtitle`, `passkeyCta`,
    `createAccountCta`, `emailCta`, `voiceIdCta`); an unknown key makes the frame refuse the
    configuration. English and Japanese.
  - **The services.** `packages/host/src/accountOrigin.ts` gives the document and its CSP, and
    `pnpm -C packages/host build:account-origin` builds the frame script: 34 KB, 11 KB gzip.
  - **The example.** `examples/seams-login` (`pnpm -C examples/seams-login dev`) runs the
    account origin with the Auth Worker over a local D1 database and an app page with a small
    backend that calls `verifyLoginToken`. Checked by hand in the browser pane on 2026-11-28:
    an email sign-in, then the backend's `/api/me` with the token. The page loaded only the
    frame script and called only the Auth Worker.
  - **Checks.** `pnpm -C tests test:auth` has 44 cases: 11 in Chromium through the real frame
    and a virtual authenticator, which cover sign-in with a new passkey, an existing passkey,
    an email code and VoiceID; the proof for the checkout; the plugin audience and the secret
    sink; method add and remove with a plugin that refuses; the copy and Japanese; a frame of
    another protocol version; and "a login-only app starts no worker and loads no wallet code"
    (Section 10), as a browser check and a bundle check. Firefox and WebKit do not run them yet.
  - **Lines.** `client`, `origin`, `shared`, `react` and `server` have 2,710 lines. No file has
    more than 791.

  Open, and why:
  - **The account origin is not the Wallet origin yet (D6).** The wallet iframe still serves
    the Wallet origin. The account frame serves `/account/` and can share that origin and its
    relying party ID; Slice 8 puts it there (area 6, row 6.25).
  - **The anchored card and the receipt toast** of the frame kit (rows 7.12, 7.13) are not in
    this slice. The auth menu is a modal stage.
  - **The Google button.** The Auth Worker accepts a Google ID token (Slice 5), but the menu
    has no Google button yet. It needs the Google client in the account origin, and it comes
    with the Google flow of the cutover (row 6.2).
  - **D10** (the public API) is open with the owner. The names above follow its
    recommendation.
- **Slice 7: the wallet's account layer.** New code in the wallet packages for wallet creation,
  envelopes, unlock and device linking, against `auth.prove` and the pinned keys. It passes the
  conformance suite with the new driver. It serves no user yet.

  Partly built on 2026-11-28 on `dev`: the server's check of the pinned keys. The browser half
  and the new driver are not built.
  - **The pinned key (D7).** `packages/mpc-wallet-server/src/accountLayer/walletFactorProof.ts`
    checks a proof from `auth.prove` for the audience `wallet` against the wallet's own method
    record. That record is the pinned key: the wallet's method table already holds the
    passkey's public key, the device key and the digest of the email address (Slice 5 found
    that migration steps 3 and 4 need no column). A passkey and a device key are checked with
    no call to the Auth Worker. An email code comes as the Auth Worker's statement; the wallet
    checks it with the Worker's public keys from its configuration, and the statement must
    name the pinned method and address.
  - **The removal subscriber (Section 6).** `answerMethodRemoval` checks the Auth Worker's
    notice for its own URL. It refuses the removal of a wallet's last active method (409,
    `last_envelope`) and otherwise names the envelope to revoke.
  - **Checks.** `tests/auth/walletFactorProof.unit.test.ts`, 6 cases, with the real Auth Worker:
    a proof for another audience or another challenge is refused, a login token is refused, a
    changed method record in auth does not change which key unlocks (Section 10), the check
    passes after the Auth Worker is gone (Section 10), the email statement must name the
    pinned address, and the removal answer.
  - **Not built: the browser half and the new driver.** The account layer in the browser is
    the code that creates a wallet, adds an envelope, unlocks and links a device through
    `auth.prove` with a secret sink. It is the MPC wallet plugin of the account origin
    (`/sdk/mpc-wallet/host.js`, Section 5) and `createMpcWallet({ auth })`. The conformance
    driver for the new API needs it, because each journey registers a wallet, signs NEAR and
    Tempo transactions, exports a key, links a device and recovers. This is the rewrite of D13:
    the old code of rows 5.1, 5.3 to 5.9, 5.12 and 5.14 to 5.16 has about 65,900 lines, and the
    Gateway's unlock route (`walletUnlockRouteHandlers.ts`) plans the Ed25519 and ECDSA sessions
    and the custody resolution in one route. The owner chose a plan of its own on 2026-11-29:
    [Refactor 262](refactor-262-mpc-wallet-plugin.md). Slices 8 and 9 depend on it.
- **Slice 8: the cutover.** Close the rows of the audit table, one area of Section 7 for each
  change: the wallet becomes a plugin of the new auth core, the new account layer replaces the
  old one, the shared contracts move to their owners, and the old auth code in the wallet and
  the Gateway goes away. Update [Browser workers](browser-workers.md). The old and the new code
  never both serve one flow.

  Not started, except two rows of dead code, because each area needs the browser half of
  Slice 7: a row closes only when its old code is deleted, and the old code serves each user
  until the new account layer does. Closed on 2026-11-28:
  - Row 8.8: the old passkey error enum and its public type `PasskeyErrorDetails` are deleted.
    No code here or in `seams-console` used them. This is a breaking change of Release B.
  - Row 9.19: `shared-ts/src/index.ts` and the root path of `@seams-internal/shared-ts` are
    deleted. Nothing imported them.
  - Area 10 moved in Slice 4.

  Closed on 2026-11-29, **area 9 (D18)**: 137 files with 36,700 lines left `packages/shared-ts`.
  - The wallet's contracts are `packages/mpc-wallet/src/protocol` (alias `@protocol/*`). The browser
    and the server of the wallet share them. Six folders keep their names. The contracts of `utils/`
    are now `registration/`, `router-ab/` and the root of the folder.
  - `tenant-root/` is in `packages/host/src`, which the Gateway and the Console share.
  - Rows 9.1, 9.3 and 9.13 (contracts that the old sign-in needs) went to the same folder, as
    `external-auth/`, `authorization/` and `registration/`. They are deleted with the old sign-in.
  - Rows 9.5 and 9.17 (the NEAR and EVM RPC helpers) stay in `shared-ts`. They hold no auth or
    wallet contract, and `@seams/wallet-connect` uses them too.
  - The `utils` barrel is deleted: eight imports used it. No path of `@seams-internal/shared-ts`
    names a contract, and it no longer depends on the two verdict packages.
  - The imports of these folders are relative, so a test server or a bundler with no alias can
    read them. 922 files changed only their imports. No wire format changed.

  **What it waits for (2026-11-29).** [Refactor 262](refactor-262-mpc-wallet-plugin.md) has built
  each account flow on auth: creation, unlock, sign-in on an empty browser, adding a method,
  linking and recovery. All 12 journeys pass on the auth driver. The old flows still serve each
  user, and a row closes only when they go away. So the first row of Slice 8 is a breaking change
  of a released package, and these come first:
  1. The owner's decisions. The owner asked on 2026-11-29 to complete this plan, so Q1 to Q10 of
     Refactor 262 and D6, D8, D9, D10, D20, D25 and U3 are taken as recommended.
  2. `packages/host`: the environment scope of the auth records and the variable of the method
     source. Done on 2026-11-29.
  3. A deployed Auth Worker on staging with the copied accounts. Until then no user has an account,
     and a wallet without the old flows would have no owner who can open it.
  4. Step-up through `auth.prove` (rows 4.6, 6.17): Slice 8 of Refactor 262, which also builds
     Refactor 233 Slice 5. Built: Parts 2 and 3 are in 0.79.0, and Part 1 is in 0.80.0.

  **The owner decided on 2026-11-29: the old code goes after the Auth Worker runs on staging**
  (item 3). Until then `dev` holds both, and no release before Release B removes the old one.

  [Browser workers](browser-workers.md) needs no change yet: the auth core of Slice 6 starts no
  worker (a browser check proves this), and each worker still belongs to the wallet.
- **Slice 9: Release B.**
  - The new API (D10), with no alias for `SeamsWeb`.
  - A new major version of the iframe protocol.
  - `seams-monorepo` in one coordinated commit.
  - The old driver of the conformance suite goes away.

  **The order from here (2026-11-29).** Each step needs the one before it.

  | # | Step | Who | State |
  | --- | --- | --- | --- |
  | 1 | Release 0.78.0 from `dev`: both sign-in APIs, and the Auth Worker as paths of `@seams/host` | Done: on npm since 2026-11-30, from `main` `2d14444c3` (release run 46371099805, after Validate wallet run 46371045014 of the push). The first workflow publish of the three names. `@seams/auth` stays `private`. Production skips 0.77.0 (owner, 2026-11-30) |
  | 2 | The Console Worker of the Auth Worker: entry, email sender, D1 binding, deploy step | Built in `seams-console`: the entry and its email sender (`279a8ce5`, on `dev`), and the deploy step `auth-worker` with its workflow (`1b94ad03`). Staging names `seams-auth-staging` at `https://staging.auth.seams.sh`, its D1 pending |
  | 3 | Console migration `0121_wallet_home_restarts.sql`, and the pin of 0.78.0 | Done on staging: Console `279a8ce5` pins 0.78.0, and staging deploy run 46383547432 applied 0121 (2026-11-30) |
  | 4 | Signer migrations `0002` and `0003`, then the Gateways | Done on staging in the same run: the signer migrations, then the Router, the SigningWorker and the Gateways. Production stays on 0.76.0 |
  | 5 | The Auth Worker on staging: D1 database, secrets, variables, account frame | Owner | Done on 2026-12-01, except the account frame. Steps below. The D1 `seams-auth-staging-sin` has `0001_auth.sql`, and the Worker at `https://staging.auth.seams.sh` answers its key set (staging run 46602061222, Console `baf22a35`). The first run 46596682112 failed: the secret `RESEND_API_KEY` held the quotes of its env file. The account frame came with step 7 |
  | 6 | Copy the accounts: `copyWalletMethodsToAuth` of `@seams/host/auth-worker`, run by `scripts/copy-wallet-accounts-to-auth.mjs --lane <lane>` of `seams-console` through remote D1 bindings of each signer database and the auth database, so no Worker is deployed for it | Code built: the copy is in 0.80.0, and the script is in Console `6084cd8a` with its pin. 0.79.0 cannot run it: its report compares one region with the whole auth scope. The owner ran it on staging on 2026-12-01: APAC, namespace `seams-staging`, 4 of 4 wallets and 8 of 8 methods, `complete: true`; the other three regions gave no rows | Run again directly before and after step 7, with the same counts. The copy can run again, and changes nothing in the wallet's database. Its report lists each email method that it copies as revoked |
  | 7 | `AUTH_ISSUER` and `AUTH_JWKS_JSON` on the Gateways, with the Gateway pin of the Wallet document and the account frame of step 5 | Owner (deploy) | Done on staging on 2026-12-01: Console `55b828f5` sets `resources.authWorker.accounts` to on, with the one public key of the Auth Worker, and removes the former Gateway host `staging.api.wallet.seams.sh`, because the pin names one host (staging run 46661606518). The copy of step 6 ran directly before and after: 4 of 4 wallets, 8 of 8 methods, `complete: true`. Checked: the frame and its policy, the pin, 187 SDK files equal to npm 0.81.0, the routes of the Gateway and the Auth Worker, and the pages in Chromium. Not checked: a real email, and a real sign-in or VoiceID signature on staging. `@seams/auth` is not published, so no app can open the frame before step 9. Production: the code refuses accounts on a lane with a former Gateway host, and both lanes have one |
  | 8 | Delete `SeamsWeb`, the old sign-in and the old routes (Slice 8) | Code | Scope: [step 8](refactor-251-step-8-scope.md), accepted by the owner on 2026-12-02, without S2 (Google), which is open. It has two parts: 8A adds what is missing and publishes `@seams/auth` (so step 9 starts before the deletion), and 8B deletes after the real check on staging. The Gateway sends the email code of a wallet that has no account ID (`NO_ACCOUNT_WALLET` in `emailStatementProofs.ts`, 0.81.0), also for a copied account. Delete that rule here, after a last copy, so that the Auth Worker sends each code |
  | 9 | Release B: `@seams/auth` public, `packages/host` takes the manifest, the new protocol version | Owner | After step 8 |

  **The Auth Worker of a lane (step 5).** One Worker with one D1 database for each lane is enough to
  start, because the account ID is the only key. A Worker for each region (U3) can come later, with
  the lookup of the Console.
  1. Create the D1 database and apply `@seams/host/migrations/d1-auth`.
  2. Make the signing key with `generateTokenSigningJwk()` of `@seams/host/auth-worker`. Store it as
     the secret `AUTH_TOKEN_SIGNING_JWK`. Store 32 random characters as `AUTH_EMAIL_CODE_SECRET`.
  3. Set `AUTH_ISSUER` (the Worker's URL), `AUTH_APP_NAME`, `AUTH_RP_ID` (today's Wallet origin
     host) and `AUTH_ACCOUNT_ORIGINS`.
  4. Set `AUTH_AUDIENCES_JSON` for the audience `wallet`, with `statementFactors` `webauthn` and
     `email_code`, and the purposes `wallet_unlock`, `transaction_sign`, `export_key`,
     `create_wallet` and `add_to_wallet`. `transaction_sign` is for the email step-up of a
     signature (Refactor 262, Slice 8 Part 3).
  5. Set `AUTH_REMOVAL_SUBSCRIBERS` to `/wallet/method-removal` of the Gateway, and
     `AUTH_WALLET_METHOD_SOURCE` to `/wallet/method-source`. Set the second one only together with
     step 7.
  6. Bind `WALLET_CONSOLE`, the same service that the Gateway binds.
  7. Serve `accountFrameHtml(config)` with `accountFrameCsp(config)` at `/account/` of the Wallet
     origin, and `@seams/host/account-origin/account-frame.js` beside it.
  8. Check: `GET /.well-known/jwks.json` answers the key, and a login token of a test account passes
     `verifyLoginToken` with the project ID.

  **The email code on staging. The owner chose option 2 and the guard on 2026-11-30:**
  - The staging Auth Worker sends a real email with Resend (`RESEND_API_KEY`, and a new variable
    for the sender address). Each real address gets a real email, so the copied accounts of staging
    testers (step 6) stay safe.
  - For the addresses of one reserved test domain only, the Console entry sends no email and adds
    the code to the answer of `/v1/email-codes`. So an automated check gets a code. A production
    lane refuses the variable of the test domain.
  - The entry keeps the code of each request in `AsyncLocalStorage`. A module variable gave 7 of 8
    parallel requests the code of another address (measured). The entry reads the code from the
    subject, so a test pins the English and the Japanese subject.
  - A person on the account page sees no code. A code that a person sees (a demo mode of auth) can
    come with Release B.
  - This is Console work after 0.78.0. It needs no change in `seams-wallet`.
  - The guard: `createAuthWorker` refuses `dev_outbox` unless `AUTH_ISSUER` is on this computer
    (`26aa8940c`, in 0.78.0), because its route gives the code of any address with no credential.
  - Open for the owner: the sender address, and the test domain (a reserved name, for example
    `@staging-accounts.test`).

  Not ready, because it ships Slice 8. What is prepared, and what the owner decides first:
  - **`@seams/auth` builds** (`pnpm -C packages/auth build`) with its three paths, and its build
    refuses a module that a path must not hold. It is still `private`. To publish it: remove
    `private`, add it to the release workflow and `scripts/check-package-names.mjs`, and plan
    its first publish (U1: the workflow could not make the first publish of `@seams/host`).
  - **The Auth Worker is in the package** (`69acbd558`): `@seams/host/auth-worker`,
    `/account-origin`, the frame script and the D1 migrations. Before this, no operator could deploy
    it.
  - **The services.** `packages/host` holds the credentials, the Auth Worker entry and the
    account origin. `packages/mpc-wallet-server` still publishes `@seams/host`; Release B moves
    the manifest to `packages/host` and the wallet server's code becomes a folder that `host`
    builds.
  - **The records of the Auth Worker carry the environment ID** (fixed on 2026-11-29). The copy of
    Slice 5 keeps the `env_id` of the wallet's rows, which is the environment ID (for example
    `project-1:production`). The Auth Worker used the environment key, so it would have found
    none of the copied accounts. The key stays in the `env` claim of the login token.
  - **The variables of the Auth Worker for the wallet.** `AUTH_WALLET_METHOD_SOURCE` is the method
    source (Refactor 262, Q9). `AUTH_AUDIENCES_JSON` needs, for the audience `wallet`, the
    `statementFactors` `webauthn` and `email_code`, and the purposes `wallet_unlock`,
    `transaction_sign`, `export_key`, `create_wallet` and `add_to_wallet`. The Gateway compares the claim `env_id`
    with its environment ID. In a deployment with linked devices, set the method source and
    `AUTH_ISSUER` together: an email method that auth does not have could not unlock.
  - **The Gateway pin.** `getWalletServiceHtml(path, variant, gatewayOrigin)` writes the only Gateway
    that the wallet document talks to (`walletIframe/shared/gatewayPin.ts`). A document with no pin
    takes the Gateway of the page. A deployment sets the pin before the method source.
  - **The Console commit of Release B** (in `seams-console`): the new paths
    `/wallet/email-otp/statement`, `/wallet/method-removal` and `/wallet/method-source` in
    `authenticationDispatch.ts`, the renamed exports of Slice 4,
    the Auth Worker beside each regional Gateway with its own D1 database, its email sender
    and its home-region lookup (U3), and the removal subscriber route of the Gateway. Also, from
    the review of 2026-11-29:
    - The Console accepts the method IDs of an account (`passkey_`, `email_` and `voiceid_` with 22
      characters). Done in `seams-console` (`954ab41e`), with the three paths above. The column
      keeps its `wallet-auth-method:` prefix, so no migration changes the table.
    - A faulty order, found and fixed on 2026-11-29 (`c9bc960a2`): the hosted key store reserves the
      wallet with the registration context, and the Gateway checked the account's login token only
      after that. Another party with the publishable key could take the wallet ID of an account.
    - `wallet_homes` keeps a cancelled reservation of a wallet ID forever. A server-made ID needs no
      second try, but the wallet of an account has one ID. **Done on 2026-11-29**
      (`0003_registration_restarts.sql`, `D1WalletExecutionAuthority.reserve`): the home cancels a
      setup that has no committed wallet, and restarts with the new ceremony at the next ownership
      generation. The cancelled ceremony is fenced by its ID, and a late request of the replaced setup
      gets `registration_cancelled`. The Console does the same to its row
      (`0121_wallet_home_restarts.sql`), and another region forwards the new setup to the home that
      holds the old one.
    - **Done on 2026-11-29: a setup that stopped after its NEAR key and before its wallet.** The user
      reads the recovery codes there, so a page that closes left the account with no wallet.
      - **The fault.** The SigningWorker keeps one NEAR registration of a key in a custody object. A
        new setup at the same generation got HTTP 409 from its package delivery. A new setup at a
        later generation was refused, because the Router and the SigningWorker counted each store
        with no generation as generation 1.
      - **Way (a), chosen: each restart takes the next ownership generation, and the Workers accept a
        first registration at any generation.** Each generation already has its own Router, Deriver
        and SigningWorker objects, so the new setup meets no key of the old one, and no Worker code
        deletes or replaces a key. The store with no record takes the generation of its first
        registration (`open_ownership_generation`, `SigningWorkerEd25519ExecutionStoreV1::register`,
        `ExecutionAuthority::Registration`). A store with an owner keeps its own generation, a
        destination of a move admits no registration, and no other command opens an empty store.
      - **Way (b), not chosen: admit the NEAR key only after the wallet is committed.** A wallet with
        only a NEAR key commits with that key, so the key must come first, and this wallet of an
        account would stay blocked. It also adds a request to each mixed registration.
      - **The rule now.** Only a committed wallet stops a new setup. The batch that commits it sets
        `registration_completion = 'established'` (`prepareWalletCommit`), and the home cancels only a
        pending ceremony. The table `wallet_registration_kept` and the special order of the NEAR
        admission of an account are gone.
      - **The first browser.** Its next setup starts again, also in the same browser
        (`registration_used`, and the setup journal ends with the respond). A pending registration
        that another setup replaced gets `registration_cancelled`. The browser forgets it, and the
        unlock goes on with the wallet that the server has. An unlock with another method goes on
        too, and the pending registration waits for its founding method. Each other refusal keeps
        the pending registration: `invalid_grant` (an expired setup) can be a committed wallet whose
        answer was lost, and its rows hold the only copy of the ECDSA material.
      - **Deploy order.** The Router and the SigningWorker first, then the signer migration and the
        Console migration, then the Gateway. An older Worker refuses a restart, and nothing else
        changes for it.
      - **Found with it.** A moved wallet could not get a second NEAR key: the SigningWorker wrote
        generation 1 for each registration. Fixed by the same change.
      - **Not covered.** A server that stops between the commit batch and its completion record leaves
        a committed wallet whose home is not active. Only an exact retry of that activation completes
        it. This is older than the accounts, and no new setup replaces such a wallet. Also not
        covered: two tabs that each stopped a setup of one wallet after its respond leave two pending
        activations, and the unlock refuses them until a new setup of the wallet is accepted.
    - **Four fresh reviews of this code (2026-11-29).** The first found 12 faults. The second and
      the third read the fixes and found five more. None let another party take, cancel or reopen a wallet.
      The fourth read the whole change and found four more, all fixed: the browser deleted the
      pending rows of an activation after `invalid_grant`; the Console status refused a wallet at
      the generation of a restart; the Console reserved a home with the operation ID of a replaced
      setup, and answered other codes than the local authority; a pending row of another method
      blocked the unlock. Also fixed: a used operation ID with another wallet reserved a wallet in
      the local authority (contract "wallet protocol rejection shows an upgrade message").
      Fixed: an account without a wallet after an expired or a refused ECDSA request; two browsers
      that replaced each other's setup; a NEAR key with no record; an EVM-only wallet that committed
      while another setup replaced it; old records of other wallets; a ceremony ID in a refusal; a
      500 for the slower of two setups; a method report that was lost after a 503; a wallet that
      stayed open after another account signed in, also in another tab. Not changed: the Console
      counts a replaced ceremony as in flight until it expires.
  - **Questions for the owner, with a recommendation:**
    - D6, D8, D9, D10, D20 and D25 are still open. Slices 5 and 6 follow each recommendation.
    - The home region of an account (U3): the Console's placement lookup keys by the account
      ID, which is the wallet ID for a migrated account; an email sign-in needs a lookup from
      the address digest to its regions.
    - The browser half of Slice 7 as its own plan (above).

Slices 2 to 7 add new code and change no released behaviour. Slices 8 and 9 ship as Release B.

## 9. Invariants

- The account origin has today's Wallet origin host and passkey relying party ID.
- Passkey ceremonies, email code entry and voice capture happen only in the account iframe. The
  app page receives only SDK results.
- A factor secret never leaves the account origin. It goes only into a secret sink of a plugin
  in that origin. The app page cannot pass a sink.
- A proof names one audience. Every other server refuses it.
- A login session or login token never opens a custody envelope and never gives a signing
  quota.
- The wallet server checks an unlock against its pinned key. It does not read the Auth Worker
  at unlock.
- A method is removed only after each removal subscriber agrees. The wallet never loses its
  last envelope by a removal in auth.
- The auth core starts no worker and loads no signing WASM. It does not read the body of a
  plugin's channel messages.
- The Auth Worker holds no custody material, no signing share and no Email OTP factor key. The
  wallet servers hold no login token key.
- `@seams/wallet-connect` creates no Seams session and no custody record.
- A recovered login never recovers a wallet seed.
- A login from Google or from an application issuer never opens a wallet. Email matching never
  proves wallet ownership.
- Auth imports nothing from the wallet.
- After the audit, `@seams-internal/shared-ts` holds no auth or wallet contract.
- Every published package and both hosted origins have one version.
- No file in the new folders is a copy of a file in the old code. A reviewed move leaves one
  copy.
- A `/client` or `/react` path contains no server code. A `/server` path contains no browser
  code. No package has a root path.

## 10. Tests

- The conformance suite passes against the old code before the cutover and against the new code
  after it.
- A login-only app loads no wallet code and starts no worker (a bundle check and a browser
  check).
- A login session and a login token are refused for a wallet unlock and for signing.
- A handoff from a trusted application issuer gives a login session and no wallet access. A
  handoff with a bad signature or from an issuer that is not trusted is refused. A change of
  issuer trust revokes its login sessions.
- A proof for one audience is refused by the server of each other audience, for each factor.
- The app page cannot ask for the audience `wallet` and cannot pass a secret sink.
- An unlock passes while the Auth Worker is down.
- A changed method record in auth does not change which key unlocks an envelope.
- Each row of the lifecycle table of Section 6 has a test. A method removal fails when the
  wallet server does not answer.
- Existing passkeys, Email OTP methods and VoiceID methods unlock existing wallets after the
  migration (staging, with real records).
- The migration counts of Section 6 match.
- A login recovered by email shows no wallet access until wallet recovery.
- Every row of the audit table has a passing compatibility check and is inside its line budget,
  or has a reason.
- A packed-package test checks the import rules and the paths of Section 1. It fails if a
  `/client` or `/react` path contains server code, or a `/server` path contains browser code.
  `tests/scripts/check-packed-wallet-boundaries.mjs` is the model.
- A rename test fails if an old package name appears outside the history files.
- A page SDK refuses a hosted origin of a different major version.
- `pnpm report:bloat --check` passes, and the recorded baseline after Slice 8 is lower than
  before it.

## 11. Not in this plan

- **Rewriting the cryptography or the signing engine.** The Rust crates, the WASM modules, the
  workers and the wallet's signing flows stay (D13). The audit cleans only the wallet code that
  it touches.
- **Seams as an OpenID Provider for other sites.** The JWT and JWKS of D8 are a first step.
- **Syncing methods between devices.** There is no sync, by design (Fact F12).
- **Other SSO providers.**
- **The checkout.** It left Seams on 2026-11-30 for Purin Checkout (Pantry Plan 98). Its last
  text here is [Refactor 250 at `569ee3ee0`](https://github.com/seams-tech/seams-wallet/blob/569ee3ee0/docs/refactor-250-seams-checkout.md).

## Package names

The npm scope stays `@seams` (D23). The
owner chose six packages for this repository (D24). Five remain after the checkout left.

| Package | Who installs it | Paths | Replaces |
| --- | --- | --- | --- |
| `@seams/auth` | App developers | `/client` (with `passkey()`, `emailCode()`, `voiceId()`), `/react`, `/server` (`verifyLoginToken`) | The auth code of `@seams/wallet` and `@seams/wallet-server`, and the page code of `@seams/voiceid` |
| `@seams/mpc-wallet` | Apps with embedded wallets | `/client`, `/react`, `/server` (wallet API client) | `@seams/wallet` |
| `@seams/wallet-connect` | Apps that connect existing wallets | `/client`, `/react` | `@seams/wallet/external-evm` and `external-near` |
| `@seams/host` | The operator of the services | One path for each service | `@seams/wallet-server`, and the hosting code and models of `@seams/voiceid` |
| `@seams/cli` | People who recover a wallet | The recovery CLI | `@seams/wallet-cli` |

- Internal, never published: `frame-kit` and `shared-ts`, under
  `@seams-internal`.
- speak-to-sign (not in this plan): `@seams/voice-capture`, `@seams/voice-sign` and
  `@seams/voice-verdict` can become one package, `@seams/voice`, with the paths
  `/capture`, `/sign` and `/verdict`. That is a change in that repository.

## Documents to update when the slices land

- [Spec 1](spec-1-runtime-and-platform-boundaries.md), [Spec 2](spec-2-auth-custody-and-credentials.md),
  [Spec 3](spec-3-wallet-sessions-and-execution-lanes.md) and
  [Spec 7](spec-7-hosted-surfaces-and-provider-boundaries.md): the modules, the two sessions,
  the proof operation, the pinned keys, the account origin and the plugins in it.
- [Browser workers](browser-workers.md): the auth core starts no worker, and the wallet plugin
  owns the workers.
- [Email OTP](otp/email-otp.md): the signed statement and the answer to Unknown U4.
- [Refactor 233](refactor-233-auth-methods-by-factor.md): its Sections 3 to 5 become the design
  of the new auth core.
- [Intended Behaviours](intended-behaviours.md), the README, the doc index and the public docs
  in `apps/docs`, with the new package names and API.
