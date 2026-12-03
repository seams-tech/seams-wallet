# Refactor 251, step 8: the scope of the deletion

Status: 2026-12-02. The owner accepted the decisions S1 and S3 to S6. **S2 (Google) is open**, and 8B
does not start before it is closed. 8A does not depend on it. Slices 8A.1 and 8A.2 are built on `dev`. Nothing is
deleted. A release, the first publish of `@seams/auth`, each deletion of 8B and each step of
production still need the owner's yes. It covers row 8 of the table "The order from here" in
[Refactor 251](refactor-251-auth-wallet-checkout-modules.md), Slice 9. The code was read at
`eb101cd27` (`dev`, 0.81.0 and the documents after it).

"Measured" means that a command or a query gave the number. "Inferred" means that the code was read.

## Result

1. **The deletion cannot come first.** Three things that users have today exist only in the old
   API: the VoiceID unlock, the embedded menu of the homepage, and the app dialogs that show the
   wallet's cards (`surfaces`).
2. **No app can use the new sign-in.** `@seams/auth` is not on npm. So the accounts of staging had
   no real sign-in, and the deletion would remove the way back before the first one.
3. **Recommended: split the step in two.** Step 8A adds what is missing and publishes `@seams/auth`,
   in a release that breaks nothing. The apps move, and staging gets real sign-ins. Step 8B then
   deletes the old code. This changes the order of steps 8 and 9, so it is the owner's decision (S1).
4. **About 18,450 lines in 52 files can go as whole files** (measured, see "What goes"). More goes
   from files that both APIs share.

## What "SeamsWeb" is

- `createMpcWallet` makes a `SeamsWeb` and wraps it (`mpcWallet/createMpcWallet.ts`). The wallet, its
  iframe, its signing and its workers are the same code in both APIs.
- So the folder `packages/mpc-wallet/src/SeamsWeb` (97,475 lines, measured) does not go. What goes is
  the public class with its provider and hook, and the flows that only the old sign-in uses.
- The folder keeps its name in this step. A rename changes about 550 import lines and no behavior. It can
  be a commit of its own later.

## What goes

Measured with an import graph of 1,820 files. "Orphans" are the files that nothing reaches after
the cut. A shared file is not counted.

| Part                                                                                            | Whole files |  Lines | Orphans after the cut                                                       |
| ----------------------------------------------------------------------------------------------- | ----------: | -----: | --------------------------------------------------------------------------- |
| The old auth menu in the browser (`host/auth-menu`, `host/ui/auth-menu`, `HostedSeamsAuthMenu`) |          22 | 10,092 | Four files. Three, with 1,314 lines, are recovery code and **stay** (below) |
| Google sign-in, browser                                                                         |           3 |  1,711 | 97 lines                                                                    |
| External auth, browser                                                                          |           3 |  1,191 | none                                                                        |
| Google sign-in and Google recovery, server                                                      |           9 |  2,752 | 37 lines                                                                    |
| External auth, server                                                                           |           3 |  1,171 | 110 lines                                                                   |
| The old login routes, the identity links and the OIDC code, server                              |          10 |  1,304 | 188 lines                                                                   |
| All of them together (a file that two rows name counts once), and what stays below is kept      |          48 | 18,054 | 4 files, 399 lines                                                          |

Also, inside shared files (not measured): the old kinds of `registerWallet` (`passkey`, `email_otp`),
`registerOwnerWallet`, `addPasskey` and `addEmail` with their own ceremony, `getRecentUnlocks`,
`hasPasskey`, `unlock(walletId)`, the five `PM_GOOGLE_EMAIL_OTP_*` messages and their handlers.

**What stays, although its name is old:**

- **The recovery and the link screen.** `wallet.restore` opened the old menu with one view
  (`onlyView`). Since 8A.2 they are in a small wallet card of their own (rows 7.4 and 7.6).
- **The account sync** (2,447 lines, browser and server). `wallet.unlock` calls it on an empty browser
  (`host/accountUnlock.ts`), with the passkey that auth named. The search for an unknown wallet goes; the restore stays (row 5.16).
- **The trust in an application issuer or in Google for an environment**
  (`parseExternalAuthConfiguration`). The Auth Worker reads it, and the Console stores it.
- **The Gateway routes of unlock, registration, recovery, device linking and signing.**
- **The server seals, the envelopes and the device factor of Email OTP.** This step does not touch
  them. No server opens an Email OTP wallet alone, before and after.

## What is missing in the new API

Each row blocks the deletion, or needs a decision.

| #   | What users have today                                                                                                                                                  | State in the new API                                                                                                                                                                                                                        | Recommended                                                                                                                                                                   |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| G1  | **VoiceID unlock.** `auth.unlockWithAuthMethod`. All 4 staging wallets have a VoiceID method beside their passkey (measured: 8 methods, 4 passkey, 4 VoiceID, 0 email) | None. `unlockAccountWallet` refuses a method that is not a passkey and not an email address. Auth has `voiceId()`, but no package ships its gate `/sdk/voiceid/gate.js`, and auth takes no VoiceID method of the wallet (`methodSource.ts`) | Keep the wallet's own VoiceID: `wallet.unlock({ with: 'voiceid' })`, for the wallet of the signed-in account. VoiceID as a login (Q5 of Refactor 262) comes later, on its own |
| G2  | **`surfaces` and the modal steps**, for the wallet's cards in the app's own dialog                                                                                     | Not in `MpcWallet`                                                                                                                                                                                                                          | Add `surfaces`. The code does not change                                                                                                                                      |
| G3  | **An embedded menu in the page** (`HostedSeamsAuthMenu`), with the app's copy, card radius and host event                                                              | `auth.signIn(stage)` opens a dialog. The copy exists, and the other two are contracts of integrators (Fact F16)                                                                                                                             | The account frame draws the old card, in a dialog or in a page element (S4, step 6a)                                                                                                       |
| G4  | **Google sign-in**                                                                                                                                                     | The Auth Worker can check a Google token, but `createSeamsAuth` has no call for it, and a Google login opens no wallet by design                                                                                                            | Delete it. The same address signs in with an email code (S2)                                                                                                                  |
| G5  | **Google recovery and rotation** (5 contracts)                                                                                                                         | Row 5.15: no replacement. An email account recovers with a recovery code and a new passkey                                                                                                                                                  | Delete it with G4 (S2)                                                                                                                                                        |
| G6  | **External auth**: the app's own login gives settings access, and links an app account                                                                                 | The Auth Worker checks a handoff, but `createSeamsAuth` has no call for it. `/wallet/external-auth/*` gives what no account needs                                                                                                           | Delete the wallet's routes. Add the handoff to `createSeamsAuth` when an app asks for it (S3)                                                                                 |
| G7  | **External wallets in the menu**                                                                                                                                       | `@seams/wallet-connect` has its own components                                                                                                                                                                                              | Delete them from the menu                                                                                                                                                     |
| G8  | **The account menu** (`AccountMenuButton`) and the settings page                                                                                                       | They work below `MpcWalletProvider`, but they call `auth.unlock`, `getRecentUnlocks` and `hasPasskey`, and they add methods past auth                                                                                                       | Move them to the account before the deletion                                                                                                                                  |
| G9  | **Email codes of the Gateway** for recovery-code rotation (`/wallets/custody/email-otp/challenge`), for adding an address and for a linked device                      | The Auth Worker sends the codes of unlock, signing, export, creation and adding a method of the account                                                                                                                                     | Move each remaining code, or delete its flow. `NO_ACCOUNT_WALLET` goes after the last one                                                                                     |
| G10 | **A linked device's approval** through `prove('wallet')` (Refactor 262, Slice 5, not built)                                                                            | Today's owner proof works                                                                                                                                                                                                                   | Keep today's proof. It is not a part of this step                                                                                                                             |

## Who calls the old API

- **This repository:** 10 files of `tests/intended-app`, 7 of `examples`, 39 of `apps/docs`, and 23 of
  the package name the public class, provider or hook (measured). The main test page already signs up
  in the real auth menu, and creates and unlocks through `createMpcWallet`. These pages of it still use
  the old API: `UnlockWallet`, `EmailCodeUnlock`, `LiveVoiceId`, `ApplicationAuth` and `AssetMenu`,
  and the VoiceID unlock, `addPasskey` and `addEmail` of the main page.
- **Contracts that go or change** (123 today): Google recovery and rotation (5), the old email
  sign-in (1) and the application handoff (1) go. The VoiceID contracts change to G1.
- **Conformance:** `googleEmailOtpCodes`, `loginRoutes`, `identityRoutes`, the menu checks in `ui/`,
  and the sync half of `syncAndMetadataRoutes` go or change.
- **`seams-console`, server:** it imports `verifyGoogleOidcToken`, `parseGoogleLoginVerifyRequest` and
  `D1IdentityStore` from `@seams/host/cloud-host` only in `walletPlacement/authenticationDispatch.ts` and
  `identityService.ts` (measured). Both serve the old routes, so they go in the Console commit of 8B.
- **`seams-console`, apps:** `frontendRuntime.tsx` (the provider), `HostedPasskeyLoginMenu.tsx` (366 lines,
  with the Google broker), `wallet-host/main.tsx` (the settings page), `authenticationDispatch.ts`
  and its tests, and the settings of external auth of an environment. The Console's own login does
  not use the wallet's sign-in (inferred).
- **`speak-to-sign`:** 9 files. Its pages pin 0.72.0, and their Wallet does not work today. Not a part of
  this step.
- **Pantry:** none (measured).

## The plan

Each slice is one or more commits on `dev`, with `pnpm report:bloat --check` and its tests. A slice that
changes a worker updates [Browser workers](browser-workers.md) in the same change.

**Step 8A: add, and move the apps. Nothing breaks, so it can ship at any time (0.82.0).**

1. **Built.** `createMpcWallet` gets the VoiceID unlock (G1) and `surfaces` (G2). The VoiceID contracts
   move. `wallet.unlock({ with: 'voiceid' })` names no wallet and no method: the login of the account
   origin names the wallet, and the wallet names the VoiceID method of this device. As for a passkey
   and an email code, the Auth Worker first checks the login and the app that asks. The voice proof
   unlocks, and not the login. An unlock that ends after the page cancelled it locks the wallet, for
   all three methods. `wallet.surfaces` has no `auth_menu`. The release notes must say: deploy the
   Wallet host before the app, because an older host answers `with: 'voiceid'` with the method of the
   login.
2. **Built.** The recovery and link screens leave the old menu (rows 7.4 and 7.6). `wallet.restore`
   has its own request (`PM_RESTORE_WALLET`) and its own card in the page's modal, and `onlyView` is
   deleted. The two flows (`host/restore/recoveryFlow.ts`, `linkFlow.ts`) and their screens
   (`host/ui/wallet-card`) are shared: the old menu shows them too, with the same DOM. Google
   recovery stays in the old menu (`auth-menu/googleRecoveryFlow.ts`), so 8B can delete it as one
   file. The email code of a linked device stays until slice 4. The host locks a wallet that
   the page does not get: one that opens after the card was closed, one whose page cancelled while
   the host read the session or while the answer was on its way, and one that opened before a new
   configuration. `wallet.unlock` has the same rule (`host/handlers/openedWallet.ts`). The user cannot
   close the card while the server takes a new passkey. The CSS stays in `auth-menu.css`, and 8B
   moves it. Release notes: `wallet.restore` needs an app and a Wallet host of the same side of
   this change. An older host refuses `PM_RESTORE_WALLET`, and the new host refuses `onlyView` of an
   older app. Both refuse with an error and open nothing. No app calls it: `@seams/auth` is not on npm.
3. **Built.** The account menu and the settings page use the account (G8), below
   `MpcWalletProvider`. The provider then runs no reads of the old account input
   (`getRecentUnlocks`, `hasPasskey`), and its `unlock(walletId)` rejects. A new method comes
   from `wallet.methods.create({ method })`: the auth dialog makes it, and the wallet takes it with
   the account's ID. The settings page of a locked wallet shows Unlock and the two restores in
   place of the old menu. Below `SeamsWebProvider` nothing changed; 8B deletes that path.
   `createMpcWallet` now needs `auth.methods.list` and `add`. Decisions in this slice:
   - The menu removes a method from the wallet only, with a proof of another method of the
     wallet, as before. The account keeps it as a sign-in method. A removal through auth would
     leave the browser's record of the method until the next unlock (Slice 4 of Refactor 262).
   - The menu's button shows no email address below the account: only the old account input
     had it.
   - When the user closes the wallet's proof after the auth dialog, the account keeps the new
     method. A second **Add** makes another one.
   Release notes: an app that passes its own object as `auth` must add `methods.list` and
   `methods.add`. The `client` prop of `SeamsWebProvider` is now `wallet` (only
   `MpcWalletProvider` passed it).
4. The remaining email codes of the Gateway move to the Auth Worker (G9). Each one is a change of the
   wire, so the Gateway and the Wallet host ship together. A survey found six flows that
   `createMpcWallet` reaches, not three, so the slice has two parts:
   - **8A.4a, built.** The owner proofs of an Email OTP method that the Auth Worker already has a
     purpose for: the removal of a method or a device (`transaction_sign`), the recovery-code
     operations of `/wallets/custody/email-otp/challenge` and the unlock of a rotation
     (`wallet_unlock`), and the source code of a passkey addition (`wallet_unlock`). Each route
     takes `codeSender: 'auth_worker'` and answers a `proofChallenge`. Each proof takes the Auth
     Worker's statement in place of the code, and gives no login grant. A removal and a custody
     operation spend the challenge in their own batch (`prepareEmailStatement`), as they spend a
     code of the Gateway, so a commit that fails leaves the code for a retry. The source of an
     addition uses it at once (`consumeEmailStatement`), as before. A wallet with no account still gets the Gateway's
     code until 8B.5. The email says the same purpose as the Gateway's email did.
   - **8A.4b, built.** The linked device (`device_link`) and the move of a wallet to another
     region (`wallet_relocation`), with two new purposes in the Auth Worker's configuration (the
     Console's `AUTH_WALLET_PURPOSES`). A new device that links with the wallet's email method
     asks the Auth Worker for the code of the wallet's oldest active email method, and its verify
     request takes the statement (`consumeEmailStatement`). The move takes the statement in its
     approval batch (`prepareEmailStatement`). The owner decided that the wallet of an account
     refuses a new address on a linked device (`new_email_address_not_allowed`): the Auth Worker
     adds an address only for a signed-in account, so the device links with a passkey, and the
     owner adds the address with `wallet.methods.create`.
   The address of a new Email OTP method no longer needs the Gateway below `MpcWalletProvider`:
   since 8A.3 the account adds it. The old `addEmail` keeps the Gateway's code until 8B.4.
   Release notes:
   - Deploy the Gateway with the Wallet host or before it. An older Gateway refuses the field
     `codeSender` of the custody, device-link and move routes, so these Email OTP flows fail until
     it moves.
   - Deploy the Console's Auth Worker with the purposes `device_link` and `wallet_relocation`
     before the Wallet host. An Auth Worker without them refuses the code of a linked device and
     of a move.
   - A linked device of an account wallet that has no email code can no longer add an address.
     The device links with a passkey.
5. `@seams/auth` becomes public (first publish by the owner, as for `@seams/host`), with the migration
   guide and the docs. **Built:** the package is not private, has its license and notices, and
   `build:packages` and `check:packed-wallet` include it (dependencies, entry boundaries, a smoke
   import). The release workflow checks its version, packs it and publishes it after `@seams/host`;
   the step skips a version that npm already has. The docs site has
   [Seams Auth](../apps/docs/src/guides/seams-auth.md) and
   [Move to Seams Auth](../apps/docs/src/guides/move-to-seams-auth.md), in English and Japanese;
   the migration guide moved there from `docs/`. The first publish at the release: the owner
   publishes the `@seams/auth` tarball of the release commit with `npm publish <tarball> --access
   public`, then runs `npm trust github @seams/auth --file release-wallet-packages.yml --repository
   seams-tech/seams-wallet --allow-publish --yes`, before the release workflow runs.
6. Release. The Console moves the homepage and the settings page to it, on staging.
   **6a. The card in the account frame (owner, 2026-12-03: "keep the old ones. they are
   polished").** This replaces the button of S4. The account frame draws the old card, and the
   homepage embeds it as before. Parts:
   - **Card kit.** The look of a Seams card moves out of the wallet into
     `packages/card-kit/src`, which the wallet frame and the account frame both bundle, as they
     bundle the frame kit: the card's base styles (frame, origin row, header, method buttons,
     code slots, waiting and success views, intent switch, options, footer), the icons as SVG
     data, and the rule of the appearance tokens. The wallet keeps the styles that only it uses
     (link device, recovery code, account list). Nothing is copied.
   - **The account frame draws the card.** The same markup and classes as the old card. The
     page gives the appearance (`appearance` in `createSeamsAuth`, and `setAppearance`), so the
     theme buttons of the homepage restyle it. Errors show in the footer, as before. The app's
     copy, the card radius and the error event stay contracts.
   - **The card in the page.** `createInlineStage(element)` (frame kit) is a stage host in a page
     element, not a dialog. `auth.openMenu({ stage, mode, options })` gives the login with the
     mode that the user chose (`create` or `sign_in`), or an option row that the user chose (for
     example the wallet's recovery or device link), or `cancelled`. `signIn` stays and uses it.
     `@seams/auth/react` gets `SeamsAuthMenu`, the component in the page.
   - Differences from the old card. Google is not on the card until S2. The list of saved
     wallets goes, because a passkey sign-in lets the browser choose the passkey. A new wallet
     asks for the passkey twice: once for the account and once for the wallet's key.
   - It needs a release (0.83.0, the owner's yes), because the Console uses the published
     packages. Then the Console moves.
   - **Built.** The card kit holds the styles, the theme, the icons, the token rule, the success
     timing, the wordmark and the CSS minifier. The wallet's `wallet-ui.css` is the same byte
     for byte. The account frame bundles the card styles as text (32 KB of script, gzipped; the
     wallet's link-device and recovery styles are in it too). `openMenu`, `setAppearance`,
     `createInlineStage` and `SeamsAuthMenu` are built, with browser tests for the card in a
     dialog, in the page and in React. The new fields of `sign_in` are optional, so a page of
     0.82.0 still works with a new account frame. A page of 0.83.0 needs an account frame of
     0.83.0: deploy the account origin first.
   - **Released and moved (2026-12-03).** 0.83.0 is on npm from `main` 3cfb72467 (release run
     47045489615). The Console (16c7f986) gives the pages of a lane whose accounts are on the
     origin of the account frame. There the homepage demo draws the card in the page and then
     opens the wallet (`create`, `unlock`, or `restore` for a row), and the settings page uses
     the account. The production lanes have no accounts, so they keep the old menu until 8B. A
     full deploy now puts the Wallet host before the site (1de39fcd). Staging runs it since
     staging run 47049221431: the account frame equals npm byte for byte, the theme buttons
     restyle the card, a restore row opens the wallet's card and a close brings the card back.
     Nobody signed in yet: that is step 7.
7. **The check that no test replaces:** on staging, a real sign-up, a sign-in, an email code from the
   real sender, a wallet unlock, a signature and a VoiceID signature. Then the copied wallets:
   each one signs in and unlocks.

**Step 8B: delete. Release B (a new major iframe protocol, no alias).**

1. Google (G4, G5), browser and server.
2. External auth (G6, G7), browser and server.
3. The old menu and `HostedSeamsAuthMenu`.
4. The old kinds of registration, the old `addPasskey` and `addEmail`, the old login routes and the
   identity links.
5. `NO_ACCOUNT_WALLET`, after a last account copy. Then the Gateway sends no code of an unlock.
6. The public `SeamsWeb`, `SeamsWebProvider` and `useSeams`. The VoiceID step-up before a review
   (`boundCalls.ts`) still calls `unlockWithAuthMethod`, so it needs a path of its own first.
7. The Console commit, the docs (EN and JA), the specs, the README and the bloat baseline.
8. A full contract run on one build, the journeys, the review by a fresh reader, then the release.

**The D1 tables stay in Release B.** A rollback of the Gateway needs them. A later release drops
them (`identity_links`, the external auth and Google tables). The two dead groups of the inventory can
go with them.

## Risks

- **`dev` cannot be released during 8B.** A fix for users then comes from `main` (0.82.x). So 8B must be
  short, and 8A must be done before it.
- **A page SDK and a Wallet host of two versions do not talk** after the new protocol. All apps of a lane
  move in one deploy. An app that pins an old version stops.
- **Production.** It runs 0.76.0, with no Auth Worker and no accounts. Release B on production needs
  steps 2 to 7 there first, and both production lanes have a former Gateway host that the code
  refuses. Each Email OTP wallet of production was founded with Google (Refactor 262), so G4 decides how
  these users sign in. The number of production wallets was not read: the permission check refused the
  query.
- **A copied account with no address** cannot sign in by email. The copy counts them
  (`emailMethodsWithoutAddress`). Staging has none.
- **Custody code.** Earlier changes of this kind needed three fresh reviews before their faults
  stopped. Slices 8A.1, 8A.2, 8A.4 and 8B.4 get a fresh reader.

## Decisions of the owner

On 2026-12-02 the owner accepted the recommendations of S1 and S3 to S6. The owner put S2 off to
before 8B, after a read-only count of the production wallets and their methods. That count and 8B each
need a yes of their own. Rows G4 and G5 wait with it.

| #   | Question                                                                                                                                             | Recommended                                                           |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| S1  | Split the step: add and publish first (8A), delete after the real check on staging (8B)? Until now the order was: delete, then publish `@seams/auth` | **Split**                                                             |
| S2  | Google: delete sign-in, recovery and rotation? The same user signs in with an email code                                                             | **Delete**                                                            |
| S3  | External auth (the app's own login opens the settings): delete it from the wallet?                                                                   | **Delete**, and add the handoff to `createSeamsAuth` when an app asks |
| S4  | The homepage: a button that opens the sign-in dialog, in place of the embedded menu?                                                                 | ~~A button, with a mock first~~. Changed 2026-12-03: keep the old card, drawn by the account frame (step 6a) |
| S5  | VoiceID: keep it as the wallet's own unlock, and make it a login later?                                                                              | **Keep**                                                              |
| S6  | Drop the old D1 tables in Release B, or one release later?                                                                                           | **Later**                                                             |

## What was not checked

- The count of production wallets and their methods.
- Which published apps of other parties use `HostedSeamsAuthMenu`, the host event or external auth. npm
  and GitHub were not searched.
- The size of the old code inside shared files.
