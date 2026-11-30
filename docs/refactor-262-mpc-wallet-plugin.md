# Refactor 262: the MPC wallet as a plugin of Seams Auth

Status: 2026-11-29. Slices 1 to 7 are built and committed on `dev`. Slice 1 has no commit of its
own: its proofs for the audience `wallet` came with Slice 2. The commits are Slice 2 `d830b87da`,
`14f8f89e1`, `f5ebd314b`; Slice 3 `ed64d571c`, `dcb37faf1`; Slice 4 `391890c34`, `c3cb4b26d`;
Slices 5 and 6 `bef44e0ab`; the security review `efa74a78a`, `28daa7146`, `3c6f28df2`; one driver
`762a805ba`; Slice 7 `a99f03e68`, `257d6f254`. Not built: Slice 8, step-up through `prove('wallet')` (Q6),
and with it the owner's approval of a linked device. The other open
points are under "Not yet" and "Open" in the slices. No audit row closes before Refactor 251
Slice 8 deletes the old code. This is the browser half of
[Refactor 251](refactor-251-auth-wallet-checkout-modules.md), Slice 7. Slices 8 and 9 of Refactor
251 depend on it. The owner chose a separate plan on 2026-11-29.

## Decisions for the owner

Each one has a recommendation. The owner asked on 2026-11-29 to complete Refactor 251, so each
one is taken as recommended. Q7 was decided on its own before.

- **Q1. The order: the transport first.** Slice 1 moves today's wallet host runtime behind the
  plugin contract (`auth.channel('mpc-wallet')`), with the old account layer inside it. Each later
  slice replaces one flow of the account layer with new code, while all 12 journeys stay green on
  the new driver. Recommended. The other order (a new account layer beside the old wallet iframe)
  puts two runtimes on one IndexedDB database.
- **Q2. One account, one wallet, one ID.** `wallet.create()` makes the wallet of the signed-in
  account, with the account ID as the wallet ID, as the migration of Refactor 251 does for each
  existing wallet. The Gateway takes the ID from a proof statement for naming only; the first
  envelope's factor proof binds the custody. The Gateway refuses a second wallet for one ID.
  Recommended.
- **Q3. The account frame on the Wallet origin (Refactor 251, D6).** The plugin must run on the
  origin of today's IndexedDB records and passkeys. The account frame is served at `/account/`
  of the Wallet origin. Recommended.
- **Q4. Passkey prompts at sign-up.** A new account makes its passkey in auth; the wallet needs
  that passkey's PRF result for its first envelope. Where the platform gives PRF at creation,
  sign-up and wallet creation use one prompt; otherwise two. Recommended: the same prompt count
  as today first, measured in Slice 3; a second prompt only where the platform needs it.
- **Q6. Step-up and Refactor 233.** Refactor 233 Slice 5 rewrites step-up as runners of the
  factor table (`stepUpConfirmation`). Step-up computes its WebAuthn challenge in four places
  (the ECDSA operation, the Ed25519 session policy, the Ed25519 export confirmation and the
  registration intents), each on both sides. Recommended: bind step-up to the audience
  `wallet` inside the runners of Refactor 233 Slice 5, after that slice, not twice.
- **Q5. VoiceID.** Today's VoiceID host plugin becomes the `voice` gate of auth (Refactor 233,
  Section 4) in the slice that replaces its flow (Slice 2 for unlock). Recommended.

- **Q7. The pinned passkey key at creation. Decided by the owner on 2026-11-29, as recommended.**
  The Auth Worker's statement for the audience `wallet` carries the passkey's public key. The
  Gateway pins that key only after the assertion verifies with it. A compromised Auth Worker
  could pin a wrong key on a new wallet, but it has no PRF result, so it opens nothing.

- **Q8. The email code at creation.** An email account enters one code to sign up and a second
  code to create its wallet, because the second one is bound to the registration intent. Today's
  Google registration asks for no code. Recommended: let the Auth Worker state a fresh login. It
  would sign a statement with its own factor name (`fresh_login`), only for the audience
  `wallet`, only within some minutes of the sign-in and only for a new wallet. No unlock, step-up
  or payment would take it. This is a new kind of proof, so it is the owner's decision. Until
  then the second code stays.

- **Q9. A method that the wallet makes becomes a login method (D25, and device linking).** A
  recovery and a linked device make a method with no login session, so auth cannot check it. Built
  as D25 recommends, and off by default: the Auth Worker asks the wallet server about one method
  with a signed request, and adds the method of the answer. **The cost:** with this on, a
  compromised wallet server can add a login method to the account of any wallet, so it can sign in
  as that user. Without it, such a user has no login on the new device until another method adds
  one. Recommended: turn it on, because the same operator runs both servers. The other answer for
  device linking is a ticket that the owner's signed-in device asks auth for, bound to a key in
  the QR code of the new device. It needs no trust in the wallet server, and it is more work.
  **A second cost, from the review of 2026-11-29:** the wallet document takes the Gateway URL from
  the page that embeds it. A malicious page with an allowed key can name its own server, and that
  server relays the owner's proof to the real one. This weakness is older than this plan. With this
  setting on, the key that such a server adds in a recovery or a link also becomes a login
  method. So a deployment must pin the Gateway URL in the wallet document before it turns the setting on
  (Refactor 251, Slice 9).
- **Q10. One address on several devices.** Each device has its own email method in the wallet, and
  auth has one for each too, with the same address. A removal of one of them in auth removes only
  that device's method. Recommended: keep it, and let the account menu show the device name beside
  the address.

## Facts

- The journeys of `tests/conformance/journeys/journeys.ts` need registration, unlock, signing on
  NEAR and Tempo, a fresh proof, key export, adding and removing a method, sign-in on an empty
  browser, device linking and recovery (12 journeys, the `ConformanceDevice` interface).
- The old browser unlock alone is 9,523 lines (`SeamsWeb/operations/auth/**`). The account
  layer rows of Refactor 251 (5.1, 5.3 to 5.9, 5.12, 5.14 to 5.16) have about 65,900 lines.
- The wallet iframe host attaches to one `MessagePort` (`walletIframe/host/index.ts`,
  `onWindowMessage`). The client router speaks the `PM_*` protocol over that port. So the plugin
  channel can carry the same protocol.
- The Gateway's pinned-key check exists: `accountLayer/walletFactorProof.ts` (Refactor 251,
  Slice 7, `653299a7d`).
- Baseline on 2026-11-29: the old driver did not start, because the intended Wallet build
  refused `/sdk/voiceid/ort.wasm.bundle.min.js` as a missing asset. The phrase card of Wallet
  core loads that VoiceID engine since Refactor 233 Slice 1, and the operator installs it with
  the VoiceID package. `2aca84429` lets the check accept it, as it accepts the VoiceID host
  plugin. The journey "registration with a passkey" then passed on the old driver (9.5 minutes
  with the builds).
- The wallet shows its frame with its own overlay on the page
  (`walletIframe/client/overlay/overlay-controller.ts`, 1,125 lines, and `overlay-styles.ts`,
  616 lines): the frame must be a child of that overlay's own `<dialog>`. The account frame of
  auth is a child of the frame kit's stage dialog. So one frame for auth and the wallet needs
  the wallet's surfaces on the stage dialog first (rows 7.12 and 7.13).
- The overlay does more than the stage dialog does today: an anchored card inside an app's
  own dialog (on the top layer or in the page, modal or not), a minimized card, the fade times
  of a wallet step, the visual scale of the anchored sign-in menu, the transaction review that
  the page draws and then hands to the frame (with a move from the app's button), the theme of
  the review, the rectangle of the card, and a wait until the card is gone. The frame kit left
  the anchored card and minimize for this work (Refactor 251, Slice 3).

## Rules

- Write new code, as Refactor 251 Section 2 says. The Rust, the WASM, the workers and the
  signing engine stay (Refactor 251, D13).
- [Browser workers](browser-workers.md): the workers start from the account frame document in
  place of the wallet iframe document. No operation moves between workers. Update the document
  in the same change as any worker change.
- `packages/host` builds the hosted plugin file only after the Refactor 250 session reports; until
  then the build stays in `packages/mpc-wallet` and the tests serve the file themselves.
- After each slice: its journeys pass on the new driver, `pnpm report:bloat --check` passes, the
  result is written here, and one commit on `dev`.

## Slices

- **Slice 1: the auth proofs in the wallet's document.** The wallet's document is on the
  account origin (D6), so it runs auth's proof code itself: the passkey ceremony, the device key
  and the email code, each for the audience `wallet`, with the secret sink to the custody
  worker. The wallet trusts its own records at unlock (D7), so its proofs need no Auth Worker
  for a passkey or a device key, and no page frame of auth. The page keeps today's wallet frame
  and overlay; one frame for auth and the wallet on the page (rows 6.25, 7.12 and 7.13) moves
  to Refactor 251 Slice 8, after the account layer.

  Why not one page frame first: the wallet's overlay must own its frame, and auth's stage
  dialog must own its frame. One frame needs the overlay on the stage dialog, and the overlay
  does more than the stage dialog does (Facts): rows 7.12 and 7.13, about 3,600 lines of old
  code. The account layer does not need it.

- **Slice 2: unlock.** Each unlock proof is a proof of auth for the audience `wallet`, checked
  against the wallet's pinned keys (`verifyWalletFactorProof`), and the factor secret goes into
  the custody worker through a sink, not through the main thread (rows 2.1, 2.8). Step-up uses
  the same proof. Journeys: unlock and signing (2), step-up (2), sign-in on an empty browser.
  Rows: 2.1, 2.8, 2.9, 4.2, 4.6, 5.16, 6.8, 6.17.

  Built on 2026-11-29, part 1: **the passkey unlock challenge is auth's challenge for the
  audience `wallet`.**
  - The Gateway's `/wallet/unlock/challenge` (passkey) answers a nonce (`challenge`) and stores
    as the WebAuthn challenge `webauthnChallengeB64u('wallet', nonce)` of
    `packages/auth/src/proofs/audience.ts`. The verify route is unchanged: it checks the
    assertion against the stored challenge. So the passkey signs the audience name, and the
    proof is refused by each other audience.
  - The browser asks for it in one place, `authMethods/passkey/unlockChallenge.ts`. It derives
    the challenge itself and refuses a Gateway that names another one. Three copies of the
    request (the unlock, the linked device and the pending registration recovery) are merged.
    (In part 2 the request moved to `core/rpcClients/near/rpcCalls.ts`, beside the verify call:
    the new file had broken the method-name ratchet of Refactor 233.)
  - The answer adds `challenge`; a wallet frame of this version needs a Gateway of this version
    (D16 ships them together).
  - Checks: `conformance/routes/loginRoutes.test.ts` (the route asks for the audience
    `wallet`), and on the old driver the journeys "a passkey unlocks a locked wallet", "a
    linked device signs until the owner removes it" and "a recovery code recovers the account"
    passed on 2026-11-29.

  Built on 2026-11-29, part 2: **the email unlock proves its code to the Auth Worker.** The
  flow is in [Email OTP](otp/email-otp.md), "A code of the Auth Worker".
  - **The Gateway** trusts one Auth Worker by configuration (`AUTH_ISSUER`, `AUTH_JWKS_JSON`)
    and never calls it. `accountLayer/emailStatementProofs.ts` issues a one-use challenge (the
    new table `wallet_proof_challenges`, migration 0002), checks the statement with
    `verifyWalletFactorProof` against the pinned method, and answers the login grant that the
    factor release already takes. So the release and its POPRF key did not change.
  - **The browser.** The Email OTP worker asks for the code and proves it
    (`workers/email-otp/authWorkerCode.ts`). The code goes to the Auth Worker only. No layer
    above the worker changed, and no operation moved between workers.
  - **With no Auth Worker** in the deployment, the Gateway sends the code as before. This is
    today's production, until the cutover removes it.
  - **The auth driver.** `tests/conformance/journeys/authDriver.ts` runs on a system with a real
    Auth Worker. It copies the wallet's methods to auth as the migration does, and it requires
    that each email unlock sent a statement and no code to the Gateway. Select it with
    `SEAMS_CONFORMANCE_DRIVER=auth`. It is not yet a driver of `createMpcWallet`: registration,
    step-up, export, adding and removing a method, linking and recovery still run today's code.
  - **VoiceID** needs no server change: its unlock signs the wallet's own message with the
    pinned device key, which is what `auth.prove` signs for `wallet`. Q5 stays.
  - Checks: `tests/auth/emailStatement.unit.test.ts` (5, real Auth Worker and real signer
    database), two route checks, the storage transfer scenario, all 12 journeys with the auth
    driver, and the 3 unlock journeys with no Auth Worker.
  - Not yet: the sink to the custody worker (rows 2.1 and 2.8), sign-in on an empty browser
    through auth, step-up (Q6). No audit row is closed: each row needs its old code deleted.

  Built on 2026-11-29, part 3: **the account names the wallet and the method.**
  - **The page:** `seams.auth.unlockAccount()`. It names no wallet, no method and no Google token.
    The wallet's document reads the method that signed in (`walletIframe/host/accountUnlock.ts`).
    The login session unlocks nothing: the owner proves the method again.
  - **A passkey** unlocks as before. On a browser that has no record of it, the wallet is restored
    from the server with the same assertion (sign-in on an empty browser).
  - **An email code** is entered in the wallet's own prompt. On a browser with no key of the
    method (D26) the wallet says so, and the owner links the device or uses a recovery code.
  - Checks: the unlock and sign-in journeys with the auth driver. The driver signs in again in the
    real auth menu before it unlocks with another method, and an email unlock that asks Google
    fails the check.
  - **The secret sink (rows 2.1 and 2.8).** By Slice 1 the proof code and the custody worker's
    port are in the same document, so a sink hides the PRF result from no code there. The rows
    close when the account frame and the wallet are one frame (Refactor 251 Slice 8).

- **Slice 3: creation.** `wallet.create()` for the signed-in account (Q2, Q4): the first envelope
  from a proof with a secret sink, and the chain registration of today. Journeys: registration
  (2). Rows: 1.1, 2.2, 3.10, 5.1, 6.10.

  Built on 2026-11-29, part 1: **a passkey account creates its wallet.**
  - **The flow.** The wallet's document reads the login session of the account frame (both are
    on the account origin) and asks `/v1/account` for the account and the method that signed in.
    The setup names the account ID as the wallet ID, and the account's method ID as the founding
    method. The user gives one assertion for the intent digest. The Auth Worker states it, and
    the Gateway gets the statement and the assertion (`accountProof`). So sign-up has two
    prompts: one in auth, one for the wallet (Q4).
  - **The Gateway** (`accountLayer/accountRegistrationProof.ts`) checks that the statement names
    this account, this method and this intent, and then the assertion with the stated key.
  - **Auth.** The statement has `credential_id` and `public_key` for a passkey; `/v1/account`
    answers the method that signed in; a method carries its credential ID. The audience `wallet`
    must list `webauthn` in its `statementFactors`. An unlock still takes no statement for a
    passkey (`verifyWalletFactorProof`).
  - **The wallet ID.** An implicit NEAR key ID was made only from an ID that the Gateway gave.
    It now also takes an account ID (`acct_...`), which auth gives with 128 random bits.
  - **The auth driver** signs up in the real account frame on the Wallet origin, and then it
    creates the wallet. It requires that the Gateway got the proof of the account, and no new
    passkey.
  - **For the owner to know:** a statement lives 2 minutes, so a retry after that needs a new
    assertion.
  - Checks: `tests/auth/accountRegistration.unit.test.ts` (5, with the real Auth Worker), the
    statement check in `tests/auth/authWorker.unit.test.ts`, and all 12 journeys with the auth
    driver.

  Built on 2026-11-29, part 2: **an email account creates its wallet.**
  - **The page names no method:** `registerWallet({ authMethod: { kind: 'account' } })`. The
    wallet's document takes the account's method: the passkey, or the email code.
  - **The browser** asks the Auth Worker for a code of the purpose `create_wallet` with the intent
    digest as the challenge. The owner enters it in the wallet's own prompt. The Gateway gets
    only the statement.
  - **The Gateway** pins the address when the statement names this account, this method, this
    intent, this purpose and this address. The provider subject is the address and nothing else.
    A code for an unlock does not found a wallet. An operator adds the purpose `create_wallet`
    to the audience `wallet`.
  - **An added email method** asks the Gateway whether the wallet has an enrollment for the
    address (`emailOtpTargetKind` in the start answer). So a recovered browser can add the
    address of the account again. Before, the browser always asked for a new enrollment.
  - **A fault of the old layer, found here:** `new_enrollment` replaces the wallet's enrollment
    when its identity is another one (a Google subject and then an address). The factors of the
    other email methods are then lost. An account wallet has one identity, so it is not exposed.
    Not fixed: the old registration goes away at the cutover.
  - Checks: `tests/auth/accountRegistration.unit.test.ts` (7), all 12 journeys with the auth
    driver (each one now starts with a sign-up in auth), and the email journeys on the old driver.
  - Not yet: the audit rows close at the cutover, when the old registration is deleted.

- **Slice 4: method envelopes.** A method that auth adds while the wallet is unlocked gets an
  envelope; one added while locked is "sign-in only" until the next unlock. The Gateway's removal
  subscriber route uses `answerMethodRemoval`. Journeys: add and remove a method (2). Rows: 2.3,
  5.3 to 5.7, 6.11, 7.10.

  Built on 2026-11-29, the server part: **the removal subscriber.** `POST /wallet/method-removal`
  takes the Auth Worker's signed notice. The wallet refuses its last method (409). Otherwise it
  revokes the method with its sessions, its envelope and its Email OTP factor in one batch, and
  then it agrees (200). A revocation that did not commit is a 503, so auth keeps the method.
  - `accountLayer/methodRevocation.ts` holds that batch once. The owner's revocation, with a fresh
    proof of another method, uses the same code, which left `d1WalletAuthMethodService.ts`.
  - The body also names the account, so that a router can find the home region.
    `seams-console` needs this path and `/wallet/email-otp/statement` before Release B.
  - **For the owner to know:** the notice is the only proof. A compromised Auth Worker could
    revoke each method of a wallet except the last one. It could not open the wallet.
  - Checks: `tests/auth/methodRemoval.unit.test.ts` (4), the two add-and-remove journeys and the
    linking journey with the auth driver, and the storage transfer scenario. The add-and-remove
    journeys send real notices: 200 for the removed method and 409 for the last one.
  - Not yet: the account menu removes through auth.

  Built on 2026-11-29, the browser part: **a method of the account becomes a method of the
  wallet.**
  - **The page:** `addPasskey` and `addEmail` take `accountMethodId`, the ID that
    `auth.methods.add` gave. The wallet makes no second passkey, and no second enrollment of the
    address. The owner proves an existing method of the wallet, as before, and then the new one.
  - **The proof** is the one of Slice 3, with the digest of the addition as the challenge. An
    email code has the purpose `add_to_wallet`. `accountRegistrationProof.ts` has one check for
    each kind of method, and the creation and the addition use the same ones.
  - **The ID.** The wallet's method gets the ID of the account's method. The Gateway takes only an
    ID that auth makes (`passkey_`, `email_` or `voiceid_` and 22 characters).
  - **The removal** stays in the wallet's own menu: the owner proves another method there. A
    removal in auth works on the server (above), but the browser keeps its local record of the
    method until the next unlock. The plugin contract needs a call after a removal for that (row
    7.10, Refactor 251 Slice 8).
  - **The prompts.** The owner of an email account who adds a passkey makes it in auth, enters a
    code for the wallet, and then proves the new passkey for the wallet. The answer to Q8 also
    decides whether the last step can go away.
  - Checks: `tests/auth/accountRegistration.unit.test.ts` (9), and the journeys with the auth
    driver. The driver adds each method in the real auth menu first.

- **Slice 5: device linking.** The new device's own method in auth, the envelope copies, and the
  owner proof through `prove('wallet')`. Journey: device linking. Rows: 2.4, 5.8, 5.9, 5.12,
  6.14, 6.24.

  Built on 2026-11-29, with Slice 6: **the linked device's method signs in to the account.** The
  envelope copies and the install did not change. After the last acknowledgement the new device
  tells the Auth Worker the ID of its method (below). Not yet: the owner's approval through
  `prove('wallet')`, which is a step-up (Q6).

- **Slice 6: recovery.** A recovery code gives new envelopes and, by D25 of Refactor 251, a
  first method in auth. Journeys: recovery (2). Rows: 5.14, 5.15, 6.13, 7.4, 7.6.

  Built on 2026-11-29: **a method that the wallet made becomes a login method (D25, Q9).**
  - **The Auth Worker** (`POST /v1/methods/wallet`, with the account ID and the method ID) asks the
    wallet server with a signed request for its URL. It adds a passkey of its own relying party or
    an email address, with the ID of the wallet's method. An ID is added once. The route makes no
    account and takes no passkey of another account. The caller proves nothing: it can only ask
    for a method that the wallet already accepts. The setting is `walletMethodSource`; with no
    URL the route answers `not_found`.
  - **The wallet server** (`POST /wallet/method-source`, `accountLayer/methodSource.ts`) answers
    only the trusted Auth Worker, only for an active method of that wallet, and for an email method
    only with the address whose digest it pinned.
  - **The browser** reports a method after a recovery, after a link and after an addition that does
    not come from auth (`account/walletMethodChanged.ts`). Nothing depends on the report. A failed
    report is a console warning.
  - **The wallet of an account needs its proof.** Without this rule the new route would be a hole:
    a caller of the old registration could take the ID of an account that has no wallet, and then
    its method would become a login method of that account. The Gateway now refuses each
    registration of an ID of the form `acct_...` that does not carry the account's proof.
  - **The auth driver copies nothing any more.** Each method reaches auth by itself: at sign-up,
    through the auth menu, or by the report. After a recovery the driver signs in with the new
    passkey in the real auth menu.
  - Checks: `tests/auth/methodSource.unit.test.ts` (7), and all 12 journeys with the auth driver.
  - **The variable** of the method source is `AUTH_WALLET_METHOD_SOURCE` (`authWorkerEnv.ts`).

- **The security review of 2026-11-29.** A second reviewer read Slices 2 to 6 with no knowledge of
  the design arguments. These claims held: the wallet ID rule on each path, the server's random challenges,
  the kinds and audiences of the tokens, the sessions, and the passkey checks. Each fault
  below that this repository can fix is fixed, with a check.
  - **One Auth Worker serves several environments, and a message did not name one.** Each message
    to another server has the claim `env_id`, and the wallet server compares it (`efa74a78a`).
    The Auth Worker and the Gateway must use the same value, the environment ID.
  - **A method that the owner removed from the wallet could still sign in, and could then remove the
    methods that stayed.** A removal notice names the method that proved the removal
    (`proven_method_id`), and the wallet refuses a prover that is not one of its active methods
    (`prover_not_in_wallet`). After a removal in the wallet the browser also tells auth. Auth asks
    the wallet server, and a method that the wallet revoked signs in no more. Auth keeps the last
    method of an account.
  - **Any page with a publishable key could reserve the ID of an account's wallet.** Setup of an
    `acct_` ID needs the login token of that account (`verifyAccountWalletOwner`), before any
    reservation and any dispatch to another region. The token is not in the request digest.
  - **A code for one operation could serve another.** An email statement must name the operation
    of the wallet's challenge as its purpose. An audience with purposes takes no code without one.
    So the audience `wallet` also needs `export_key`, and `transaction_sign` when step-up moves.
  - **A method could take the ID form of an account method with no proof of the account.** The
    Gateway refuses it in a registration and in an addition. The browser also compares the method
    of the intent with the method that it asked for.
  - **A lost report made the next email unlock fail.** On `not_found` the email worker asks auth to
    follow the wallet, and sends the code request once more.
  - **An expired setup stayed in the browser's journal,** so each later setup got the same refusal.
    The browser drops an operation that expired.
  - **One account with one address on two devices had to choose between two equal accounts.** The
    sign-in now counts accounts, not methods.
  - **What stays:** the Gateway URL of the page (Q9), the Console's part (Refactor 251, Slice 9),
    and a lost answer of `/v1/proofs` for a passkey with a counter: auth then has the new
    counter and the wallet does not. The next proof has a higher counter, so it passes in both.

- **One driver (2026-11-29).** The intended-behaviour harness signs up and signs in in the real auth
  menu for each contract and each journey (`harness-account.ts`), and the local system always
  runs the Auth Worker. The old driver and `SEAMS_CONFORMANCE_DRIVER` are gone. The journeys also
  check that auth follows each removal in the wallet. Refactor 251 Slice 8 starts here.

- **Slice 7: the page API (D10).** Built on 2026-11-29: `createMpcWallet({ auth, ...config })`
  (`packages/mpc-wallet/src/mpcWallet/createMpcWallet.ts`), with `MpcWalletProvider` and
  `useMpcWallet`. `auth` is the object of `createSeamsAuth`, by its shape
  (`tests/typecheck/mpc-wallet-auth.typecheck.ts`). The wallet takes the account's ID and its
  methods, so no call names a wallet. `registration.addAccountMethod` (`PM_ADD_ACCOUNT_METHOD`)
  replaces the provisional `accountMethodId`. Each contract creates and unlocks through it.
- **What the contracts found when they moved to accounts** (105 contracts, each alone):
  - A linked device did not unlock: its authority has no capability subjects of its own.
    `auth.unlock` now opens a linked device, as the old menu did.
  - An email method that Google founded or recovered is bound to the Google subject, and the
    account unlock looked for the address. The device's own record now gives the subject. This
    matters for the migration: each Email OTP wallet in production is founded by Google.
  - A report that a page did not finish was lost, and the next sign-in then made another account.
    The wallet keeps a report until auth answers.
  - The auth menu said "The passkey prompt was closed" for a page with a bad certificate.
  - **Open:** an email account cannot recover with Google (`provider_identity_mismatch`), because
    its method is bound to the address. It recovers with a code and a passkey. The recovery by
    email code through auth replaces the Google recovery (row 5.15).
  - **The recovery and linking screens (rows 7.4 and 7.6).** `wallet.restore({ with })` opens one
    of them alone (`onlyView` of the menu's request): no sign-in is in it, and Back ends it. Each
    passkey recovery contract goes through it. The screens still live in the old menu's code. When
    the menu goes, only these two views of it stay. The Google recovery still starts in the menu.
  - Not changed: the terminal-failure contract needs a dev-profile Router, and some VoiceID
    contracts fail since before Release A.

- **Slice 8: step-up for the audience `wallet` (Q6). Not built.** Rows 4.6 and 6.17 of
  Refactor 251. Refactor 233 Slice 5 says that Refactor 251 builds it, and Refactor 251 Slice 8
  waits for Refactor 233 Slice 5, so no plan built it. This slice is both.

  **What exists (read on 2026-11-30).** Five places make a passkey step-up challenge. In each one
  the browser makes it from a digest of the operation, and the server makes the same digest again
  and compares. None names the audience `wallet`, and the evidence names the page origin as its
  audience.

  | Operation | Browser | Gateway | Digest |
  | --- | --- | --- | --- |
  | ECDSA signing and `evm.export_key` | `threshold/ecdsa/operationStepUp.ts`, `flows/signEvmFamily/thresholdAdmission.ts`, `flows/recovery/ecdsaExportFlow.ts` | `routes/thresholdEcdsa.ts` (`issueEcdsaOperationStepUpAuthorization`), `ecdsaOperationStepUpFactor.ts` | `computeRouterAbEcdsaOperationStepUpChallengeB64u`: a domain and the operation (wallet, kind, operation ID, digests, expiry) |
  | NEAR signing | `flows/signNear/shared/operationStepUpPreparation.ts` | `routes/thresholdEd25519.ts` (`issueEd25519OperationStepUpGrant`) | `computeCapabilityOperationFingerprintDigest` |
  | Ed25519 session budget | `threshold/ed25519/connectSession.ts` | `routes/thresholdEd25519.ts` (`validatePasskeyEd25519SessionAuthorization`) | `computeEd25519SessionPolicyDigest32`: the sorted policy, **with no domain tag** |
  | Ed25519 export | `passkeyMpcExportRuntime.ts`, `email-otp/ed25519YaoExport.ts`, `voiceIdEd25519YaoExport.ts` | `routerAbEd25519YaoExport.ts` | `deriveRouterAbEd25519YaoExportConfirmationDigestV1`: a domain, the export, a nonce of the browser, the times |
  | Registration intents (add a signer, add a method) | `addPasskey.ts`, `addEmailOtp.ts`, `walletRegistration.ts` | `walletRegistrationRoutes.ts` | the intent digest, with a nonce of the server |

  An email step-up takes a code of the Gateway for `transaction_sign` or `export_key`. Only the
  unlock asks the Auth Worker for a code (`createEmailOtpCommands.ts`, `authClient`); the step-up
  routes take `challenge_id` and `otp_code`. VoiceID signs the device message of the
  wallet, which already names it (Refactor 251, Section 4), so VoiceID does not change.

  **Part 1: the runners (Refactor 233, Section 5).** `StepUpMethodRunners` becomes a map from
  factor to runner, and `selectStepUpMethod` reads the runner of the lane's factor
  (`unsupported_step_up_method` for a missing one). `VoiceIdStepUpRequiredError`,
  `withVoiceIdStepUp` in `BrowserSigningSurface.ts`, `afterVoiceIdStepUp`, the modal holds of
  `signNear.ts` and `signEvmFamily.ts` and the deferred runners (`authenticator_otp`,
  `magic_link`, `password`) go. One rule in `requireStepUpAuth.ts` gives
  `require_fresh_same_method` for each factor. No wire format changes.
  - **Built, not released (Part 1a):** `StepUpMethodRunners` is keyed by factor (`webauthn`,
    `email_code`) through `STEP_UP_FACTORS` in `methodRunners.ts`. A missing runner gives
    `unsupported_step_up_method`. The deferred runners and the `force_method` policy, which
    nothing made, are gone.
  - **Part 1b: the VoiceID operation step-up (option A, chosen by the owner on 2026-11-30).**
    Why a choice was needed: the `device_key` runner cannot simply return a new session. The
    VoiceID material of a NEAR operation is bound to the session that the operation planned
    (`prepareVoiceIdNearSigning` in `BrowserSigningSurface.ts` compares `thresholdSessionId`), so
    after a fresh session the plan is stale. And the Gateway took a VoiceID proof for export
    only. The owner chose A over B (the retry moves into the flows) and C (the retry stays): a
    fresh voice check steps up one operation, as a passkey does, with no new session and no
    retry. It is tighter than today, where a VoiceID step-up mints a session of five signatures.
    It changes the wire, so it ships in a release, the Gateway and the Wallet host together.
    - **1b.1, built (`0f137ecb4`).** The VoiceID operation statement has the kinds `near.sign`
      and `evm.sign` beside the export kinds. `verifyVoiceIdOperationStepUpFactor`
      (`routes/voiceIdOperationStepUpFactor.ts`) checks the active method, its device key, the
      authority, the expiry and the factor once. `ecdsaOperationStepUpFactor.ts` takes it for a
      signature (`evm.sign`); the NEAR operation step-up (`thresholdEd25519.ts`, parser in
      `thresholdEd25519RequestValidation.ts`) takes `proof.kind: 'voiceid'` with the exact
      authority and its assertion, over the challenge that a passkey signs, with no material
      recovery. Conformance: `stepUpFactors.test.ts`.
    - **1b.2, built (`8be965753`).** The plugin's `confirmOperation` takes `purpose` and
      `mountCapture`. `purpose: 'step_up'` mounts the capture in the operation's card, labels it
      "Confirm with VoiceID" and starts at once (`capture/surface.ts`, purpose `confirm`). The
      VoiceID host API stays 12: a plugin that reads no purpose treats the check as an export.
    - **1b.3, started.** Built: the plan kind `voiceIdReauth` (method `voiceid`) and the card
      mode `voiceId` (session-style prompt, button "Confirm with VoiceID", no passkey mark),
      through `confirmOperation.ts`, `flowOrchestrator.ts`, `confirmTypes.ts`,
      `signingConfirmation.ts` and `confirmation-model.ts`. Nothing makes the kind yet. Next:
      1. Make the plan: in `signingConfirmation.ts` (the builder from the session plan) a lane
         whose auth is `voiceid` gives `voiceIdReauth` in place of `passkeyReauth`; the session
         planner (`planner.ts`) falls through to `PasskeyReauth` for it today.
         `signingAuthPlanForNearMaterialRequirement` (`requireNearStepUpAuth.ts`) and the EVM
         `authPlanning.ts` (`operation_step_up` with a VoiceID authority) return it in place of
         `VoiceIdStepUpRequiredError`.
      2. Add the `device_key` runner to `STEP_UP_FACTORS` routes (`methodSelection.ts`,
         `requireStepUpAuth.ts`), and a NEAR VoiceID step-up hook beside
         `NearPasskeyEd25519OperationStepUpHook` (`interfaces/near.ts`): it plans
         `{ thresholdSessionId, authority: VoiceIdWalletAuthAuthority }`, the authority built from
         the lane's `walletAuthMethodId` and `deviceKeyId`.
      3. The confirm handlers (`uiConfirm/handlers/flows/signing.ts`, the NEAR transaction path
         near "Collect authentication credential" and the signature-only path near line 1014):
         in mode `voiceId`, after the operation step-up preparation gives `challengeB64u`, run
         the voice check in the card through a new context port that the surface sets from
         `setVoiceIdOperationConfirm`: `operationKind` `near.sign`, `begin` returns the challenge
         and an expiry of at most 60 s, `mountCapture` puts the capture in the card with
         `session.updateUI({ authMethodCapture })`. Answer the decision with the assertion (a new
         field of `UserConfirmDecision`), and zero `factorSecret32` unless step 5 needs it.
      4. The proofs: `Ed25519OperationStepUpProof` (`walletSession.ts`) gets
         `{ kind: 'voiceid', authority, assertion }` and its wire; the NEAR flows build it in
         `buildNearEd25519OperationStepUpProof` (`ed25519YaoNormalSigning.ts`) and issue the
         authorization as for a passkey. ECDSA: `EvmFamilyEcdsaOperationStepUpAuthorization`
         and `operationStepUpProof` (`thresholdAdmission.ts`) get `voiceid`, with `evm.sign`.
         The EVM and Tempo confirm path gets the same mode.
      5. The material: a VoiceID lane whose session cannot sign must still resolve its live
         material by activation (`ed25519YaoActiveClients.resolve`), as `passkey_live` does,
         without the session read of `prepareVoiceIdNearSigning`. After a reload the material is
         gone: the operation proof's `factorSecret32` opens the sealed material, as the passkey
         PRF and the email factor do for `*_sealed` (`ed25519YaoCapabilityResolution.ts`,
         `authorizeAndRehydrate`). Check that the Gateway's sealed-material route takes a VoiceID
         factor; if it does not, that is one more Gateway change in 1b.1's style.
    - **1b.4.** Remove `VoiceIdStepUpRequiredError`, `isVoiceIdStepUpRequired`,
      `afterVoiceIdStepUp` (`voiceIdStepUp.ts`), `withVoiceIdStepUp`, `stepUpVoiceIdInCard`,
      `stepUpVoiceIdBeforeSigning`, `runVoiceIdStepUp` and `setVoiceIdStepUp` in
      `BrowserSigningSurface.ts` and `WalletHostRuntime.ts`, the throws in
      `BrowserSigningSurface.ts` (about six) and `signNear.ts` (the Wallet Session renewal), and
      the modal holds in `signNear.ts` and `signEvmFamily.ts` with `holdTransactionPreparationModal`,
      `releaseTransactionPreparationModal` and `runTransactionPreparationStepUp` in
      `UiConfirmManager.ts` if nothing else uses them. One rule in `requireStepUpAuth.ts`: a fresh
      step-up by the lane's own factor meets `require_fresh_same_method`. Update
      `docs/browser-workers.md` if a worker operation changes.
    - **1b.5.** Conformance and unit cases for the new branches; the VoiceID contracts
      (`passkey.voiceid-selection` checks the step-up in the card, with a 3-use budget, and the
      passkey unlock count stays 0), the 23 VoiceID and presign-pool cases, then the full
      contract run. Docs: README "Next release" (breaking wire: a VoiceID signing step-up is an
      operation proof, no new session), `concepts/auth-methods/voiceid.md` EN and JA, and this
      plan. Then one release with Parts 1a and 1b.

  **Part 2: the audience in each passkey challenge. Built, not released.** Each step-up passkey
  signs `walletWebAuthnChallengeB64u(digest)` of `packages/mpc-wallet/src/protocol/walletAudience.ts`,
  which is `webauthnChallengeB64u('wallet', digest)`, with today's digest. The browser calls it at
  each prompt, and the Gateway at each check. The digest itself does not change, so the email code
  and VoiceID of the same operation, the stored operation fingerprint and the proof IDs keep it.
  - Eight step-ups, not five: the five of the table, and three more with a passkey over a server
    challenge: the revocation of a method (`revokeAuthMethod.ts`, `d1WalletAuthMethodBoundary.ts`),
    the owner operations of the wallet and the ECDSA key inventory (`ecdsaInventory.ts`,
    `walletRegistrationRoutes.ts`). One check, `walletOwnerOperationAuthorization.ts`, takes each
    owner operation, so its three prompts sign for the audience: the recovery administration
    (`walletRecoveryAdminProof.ts`), the recovery-code rotation (`walletRecoveryRotation.ts`) and
    the external owner approval of an application account (`externalOwnerApproval.ts`).
  - The one module also holds `WALLET_AUDIENCE`, which had four copies.
  - The challenge kinds `threshold_session_policy` and `ecdsa_role_local_bootstrap` had no
    producer, so they went, and `WebAuthnChallenge` is the intent-digest challenge alone.
  - Not changed, for a later part: these prompts still sign a bare server challenge: device
    linking (`linkedDeviceUnlock.ts`), account sync (`syncAccount.ts`), the envelope read of the
    recovery-code rotation (`walletRecoveryRotation.ts`), the wallet move (`requestWalletMove.ts`),
    the passkey of the auth menu (`auth-menu/passkey.ts`) and the unlock of a pending ECDSA
    registration. Their server checks are not the step-up
    routes. A new wallet's passkey creation signs the bare registration intent digest; it is an
    attestation, which no assertion check takes.
  - Why the operation digest and not a nonce of the server: row 4.6 asks for the operation in
    the challenge. The digest holds the operation ID and its expiry, and the Gateway already
    refuses a used operation. A nonce would add one request before each signature.
  - The session policy digest gets a domain tag, so it cannot equal the digest of another
    operation.
  - This changes the wire: the Gateway and the Wallet host ship together, in the release after
    0.78.0.

  **Part 3: an email step-up through the Auth Worker. Built, not released.** When the Gateway
  trusts an Auth Worker (`AUTH_ISSUER`) and the Wallet has its `authClient`, the code of a step-up
  comes from it, as the code of an unlock does. With no Auth Worker the Gateway sends the code, as
  today.
  - The challenge route already answered `codeSender: 'auth_worker'` for each login operation.
    The step-up asks for its challenge with the `authClient` of the Wallet host, so the `emailOtp`
    worker asks the Auth Worker for the code (`sendAuthWorkerCode`). The purpose is the operation:
    `transaction_sign` or `export_key`. The audience `wallet` of the Auth Worker therefore needs
    the purpose `transaction_sign`, or it refuses the code of a signature.
  - The worker operation `proveStepUpEmailCode` proves the typed code at the Auth Worker and
    answers its statement. A code that the Gateway sent stays the code. `authWorkerCodeGrant`
    is not used, because it gives the statement to `/wallet/email-otp/statement` and so uses up
    the challenge before the step-up route sees it.
  - The step-up checks (`ecdsaOperationStepUpFactor.ts`, the NEAR Wallet Session and operation
    step-up in `thresholdEd25519.ts`, the Ed25519 export) take `statement` in place of
    `otp_code`, and exactly one of the two.
    `verifyStepUpEmailCode` sends a statement to `verifyEmailStatement`, which compares the owner
    proof binding of the challenge row, as the code check does. The Ed25519 export now uses
    `hashEmailOtpOperationBinding` in place of its own copy.
  - A NEAR re-hydrate issues the step-up in the `emailOtp` worker, so that worker proves the code
    itself. The main thread proves it for the other step-ups, through the worker operation.
  - The wire adds a field and removes none, but an older Gateway refuses `statement`. The Gateway
    and the Wallet host ship together, as for Part 2.

  **Checks.** `tests/conformance/routes/stepUpFactors.test.ts` with a case for each place: an
  assertion of the old challenge and an assertion for the audience `login` are refused. The two
  "fresh proof" journeys, `tests/e2e/step-up-expiry.e2e.mjs`, `voiceid.key-export`, the step-up
  cases of `passkey.registration`, and a full contract run.

  **Order.** Part 2, then Part 3, then Part 1, one commit each. Part 2 carries the security fix
  and needs no part before it. Part 1 changes the VoiceID step-up paths, so it goes last, and
  the VoiceID contracts are its check. Three of them failed since before Release A, from faults
  of the tests: `passkey.voiceid-selection` expected a session of three signatures after the
  default became five (`864621a83`), and `voiceid.noise` and `voiceid.unlock-near` started the
  next unlock while the last card faded out for 150 ms, so a locator found two cards. The tests
  now ask for three signatures and wait for the last card to leave. Past that, `voiceid.noise`
  failed for 23 of the 39 phrases, because its noise mixtures stopped at phrase 15; the
  generator now makes one for each phrase. The code waited until 0.78.0
  was released, because a commit on `dev` before the release would have gone into it.
