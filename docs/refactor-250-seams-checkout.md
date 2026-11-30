# Refactor 250: Seams Checkout, with stablecoin payments as a plugin

Status: 2026-11-29. Slices 2 to 5 and 7 to 9, and Slice 10 except the deploy, are built on
`dev`: the checkout Worker, the Stripe and KOMOJU rails (cards, konbini, bank transfer, PayPay
and KOMOJU's other Japanese methods), the merchant's server client, the page SDK, the React
path, the checkout frame, an example shop and the Console screens. Four independent reviews and
a simulator found 77 more faults on the same day, and a fresh review of the Console screens 8
more. Section 8 says how each was fixed. Section 8 has the result of each slice and what each open slice waits for. The plan was revised on 2026-11-18 after a review
of the architecture. The Slice 0 unknowns have answers from public documentation (2026-11-18).
With them, D1, D13 and D14 changed, and D2, D3, D5 and D8 got new facts. Tasks T1 to T20 finish
Slice 0. This plan builds on [Refactor 251](refactor-251-auth-wallet-checkout-modules.md), which
separates auth, the MPC wallet, the wallet connectors and the checkout, and renames
`@seams/wallet` to `@seams/mpc-wallet`. The Seams names in this plan are final: the wallet keeps
the Seams brand (Refactor 251, D22).

The owner's requests (2026-11-17 and 2026-11-18):

- Make a checkout library for online shops. It accepts credit cards and Japanese payment
  methods.
- Use Stripe and KOMOJU in one checkout page: Stripe for its customizable card form, KOMOJU
  for its extra Japanese methods and lower fees. A developer chooses how the page looks, and
  chooses Stripe, KOMOJU or both.
- The checkout is a standalone library. It is written from scratch in a new folder,
  `packages/checkout`, with no file copied from the wallet.
- The wallets are an optional plugin of the checkout, so that customers can pay with
  stablecoins. USDC and JPYC are the main ones.
- **How a customer pays with stablecoins (2026-11-18).** The customer pays from a connected
  wallet (MetaMask, Rabby) or from the MPC wallet. The MPC wallet is a persistent wallet that
  the customer funds once and then pays from in one tap, as Stripe Link does for cards. The
  owner considered payment to a bare address or QR code and rejected it: without a connected
  wallet the checkout does not know the payer, and the owner does not want a unique amount for
  each order.
- **Review changes.** The owner accepted these changes after the review:
  - auth is an optional peer of the checkout, behind a small identity interface (D4)
  - one payment rail interface for Stripe, KOMOJU and stablecoins (D10)
  - the server finds a stablecoin transfer on the chain itself (D11)
  - separate states for an order and for a payment attempt, and one state for each payment
    that nobody expected (D12)
  - one package with `/client` and `/server` paths, and the checkout Worker in the services
    package (D6, from Refactor 251 D24)

## Result

- **A standalone package of new code.** `@seams/checkout` lives in `packages/checkout` and
  follows the new-code rules of Refactor 251 (its Section 2). Its paths are `/client`, `/react`,
  `/stablecoin` and `/server`. It has no required Seams dependency. Auth and the wallet packages
  are optional peers.
- **Guests can pay.** A guest pays with an email address only. A signed-in customer gets saved
  methods, order history and one-tap payment with a passkey.
- **A shop can use its own login.** The checkout needs only a small identity interface. Seams
  Auth satisfies it, and a shop's own login can satisfy it too.
- **One checkout page, several payment rails behind it.** Seams draws the list of payment
  methods. A routing table on the server sends each method to one rail: Stripe, KOMOJU or the
  stablecoin rail. One order can send a card to Stripe and PayPay to KOMOJU.
- **Stablecoins are one more rail.** With the rail's browser half, the checkout shows JPYC for a
  JPY order and USDC for a USD order. The customer pays from the MPC wallet (passkey) or from a
  connected wallet such as MetaMask or Rabby. The checkout server finds the transfer on the
  chain. Seams holds no funds.
- **The MPC wallet is the fast path.** A signed-in customer with a funded Seams wallet sees the
  balance and pays in one tap, with one passkey approval.
- **Seams draws almost everything.** Only three parts stay with the provider or the issuer:
  the card number fields, the 3-D Secure challenge and the approval screen of a QR wallet
  (PayPay and similar).
- **Separated by the secrets they hold.** The checkout has its own origin, its own Worker and
  its own database. It holds the merchants' provider keys and no account or wallet secret.
- **A developer chooses the presentation.** Three modes: a Seams modal, a Seams form inside the
  developer's page, or headless (the developer draws the list and the vouchers, and mounts only
  the card frame).
- **Two state machines.** A payment attempt has the states of its rail. An order has few
  states, and they come from its attempts and refunds. Rail events decide the final state, not
  the browser.
- **Seams is never the acquirer and never holds the money.** Each merchant uses its own Stripe
  and KOMOJU accounts. Card numbers go only to the provider.

## Decisions

Decided by the owner on 2026-11-18:

- **D4. A separate package, with optional peers.** The checkout is `@seams/checkout`. It uses
  auth through an identity interface (Section 2), and `@seams/auth` is an optional peer. The
  wallets are optional too. The first choice was a required dependency on auth. The review
  changed it, because a guest checkout calls no auth code.
- **D7. Moved.** The rename and the module split are decisions of Refactor 251.
- **D10. One rail interface.** Stripe, KOMOJU and stablecoins are three rails of one interface.
  A rail has a server half, and it can have a browser half (Section 3). This replaces the
  provider interface and the separate method plugin interface of the first plan.
- **D11. The server finds the transfer.** The checkout Worker searches the chain for the
  stablecoin transfer of a quote. A transaction hash from the browser is only a hint.
- **D12. Order states and attempt states are separate.** A payment that arrives when its order
  does not wait for it becomes an `unexpected_payment` (Section 5).
- **D15. The payer's address names the transfer.** The customer connects a wallet or uses the
  MPC wallet, so the checkout knows the payer before it issues the quote. The quote has the
  exact order amount. There is no unique amount, and no payment to a bare address or to a QR
  code of an address (Section 11). The QR code of D16 holds a link, so this decision stays.
- **D16. Two stablecoin flows** (owner, 2026-11-29).
  - **Seams wallet:** one click and one passkey approval. The relayer pays the gas (D14).
  - **External wallet:** the browser extension when the customer has one, and otherwise a QR code
    that opens the checkout in the phone wallet's own browser (Section 4). The customer connects
    there, so the checkout knows the payer. The customer pays the gas, and no relayer is
    involved.
  - Not chosen: a WalletConnect QR code, which adds an outside service and can come later, and a
    deposit address for each order (Section 11).
- **D6. The checkout server.** Decided with Refactor 251 D24. The merchant's backend uses
  `@seams/checkout/server` (`createOrder`, merchant event checks). The checkout Worker, with
  its own D1 database, is a service of `@seams/host`, so that a self-hosted operator can run
  checkout with its own keys. Its code lives in `packages/checkout`. The Console screens for
  the hosted service live in `seams-monorepo`.

Decided by the owner on 2026-11-29: the owner accepted each recommendation below. Seams
funds the relayer of D14, with a gas cap of 1% of the order and at most ¥20 (T3).

- **D1. Account model.** Recommended: each merchant connects its own Stripe and KOMOJU
  accounts. A Stripe Connect platform with Seams fees comes later, after legal advice
  (Section 11). Changed on 2026-11-18: the hosted model needs that review too. The sources name
  PCI DSS duties for a provider that can affect a payment page, and the Japanese guideline
  names duties for a provider of an EC payment system (U10). A lawyer and a PCI QSA review the
  U10 list before a live merchant uses the hosted checkout.
- **D2. Routing on the server.** Recommended: the routing table lives on the server. The
  browser can choose the order and a subset of the enabled methods, never the rail. U2
  confirms that the server can start each KOMOJU redirect method without a KOMOJU page.
- **D3. A separate checkout origin.** Recommended: yes. It keeps third-party scripts out of the
  account origin (Fact F4) and makes the payment page a Seams document with a short script list
  (Fact F12). U10 adds a reason: for SAQ A, a merchant relies on written confirmation from
  Seams about the frame's scripts. A short, fixed script list makes that confirmation easy to
  check.
- **D5. Stripe card form.** Recommended: the Payment Element in card-only mode, styled with the
  Appearance API. Stripe calls the Card Element a legacy integration (Fact F10).
- **D8. Stablecoin currency.** Recommended: the token matches the order currency. A JPY order
  takes JPYC, and a USD order takes USDC. There is no conversion, so Seams quotes no exchange
  rate. JPYC is on Ethereum, Polygon, Avalanche and Kaia, not on Base or NEAR (U9). So a
  merchant that receives only on Base or NEAR gets no JPYC option. The checkout names a token
  by its contract address, because the old prepaid JPYC has the same name and symbol (U8).
- **D9. Guest checkout.** Recommended: yes. Sign-in is an offer to the customer, not a step
  before payment. A shop that forces an account before payment loses sales.
- **D13. Merchant keys.** Recommended: the checkout accepts only a Stripe restricted key with
  the permissions for payments, refunds and webhooks. A leaked key then cannot pay out or read
  other data (Fact F16). Changed on 2026-11-18: KOMOJU has no restricted key (U12). Its secret
  key reaches all API resources, and KOMOJU's own incident exposed some merchants' secret keys
  (U7). So the checkout encrypts the KOMOJU secret key with a separate encryption key, uses it
  only in the KOMOJU rail and never logs it. The Console shows the merchant that this key has full
  access and lets the merchant replace it. Seams asks KOMOJU for scoped keys or an IP allowlist
  before a live merchant connects KOMOJU.
- **D14. Gas for a stablecoin payment.** Changed on 2026-11-18 after U8 and U9. Recommended: a
  relayer pays the gas for the MPC wallet, so that the customer needs only the stablecoin.
  - JPYC on its four chains and USDC on Ethereum, Base and the other checked chains support
    EIP-3009 (U8). The MPC wallet signs a `transferWithAuthorization` with one passkey
    approval. Its nonce comes from the quote ID, and its `validBefore` is the quote expiry. The
    relayer sends it.
  - On NEAR, the relayer sends a NEP-366 delegate action that the MPC wallet signed, and the
    `ft_transfer` memo carries the quote ID.
  - A customer who pays from a connected wallet pays the gas there. A connected wallet can sign
    the same authorization as EIP-712 typed data, so the relayer can serve it later. JPYC takes
    no ERC-1271 signature, so a smart contract wallet always sends a plain transfer. Since D16,
    the relayer serves only the MPC wallet, so this later step needs a new decision.
  - A transfer costs ¥3 or less on each chain today (U9). The relayer refuses a payment when the
    gas is above a cap against the order amount. Then the customer pays from a connected
    wallet.
  - The relayer holds only the gas token of each chain, never a customer's or a merchant's
    money. Seams funds it (owner, 2026-11-29). So a customer or a merchant can spend Seams'
    money on gas, and the relayer needs limits of its own:
    - it sends only an authorization that matches an open quote of the checkout, once for each
      quote, and it simulates the call first
    - the gas of one payment is at most 1% of the order and at most ¥20 (owner, 2026-11-29). The
      cap needs a price of each gas token in yen, and in dollars for a USD order. The price only
      decides whether the relayer sends. The checkout still quotes no exchange rate (D8). With
      no fresh price, the relayer does not send
    - a daily budget for each merchant and for each chain. Over a limit, the customer pays from
      a connected wallet.

## How one page uses two providers

The checkout page shows the methods that the merchant's routing table enables. When the
customer selects a method, the page mounts that method's part:

| Method | Provider (example routing) | What the page mounts | Who draws the next step |
| --- | --- | --- | --- |
| Card | Stripe | Stripe Payment Element, card only | Issuer (3-D Secure), then Seams receipt |
| Card (cheaper routing) | KOMOJU | `<komoju-fields>` with a Seams theme CSS | Issuer, then Seams receipt |
| Konbini | KOMOJU | Nothing (one button) | Seams voucher from provider data |
| Bank transfer | KOMOJU or Stripe | Nothing | Seams account details |
| PayPay, Rakuten Pay, Merpay, au PAY, d払い | KOMOJU | Nothing | The wallet app, then Seams status |
| Paidy, Pay-easy | KOMOJU | Nothing | Paidy or the bank, then Seams status |
| Apple Pay, Google Pay | Stripe | Stripe Express Checkout Element | The device sheet |
| JPYC, USDC | Stablecoin rail | Nothing | MPC wallet confirmer, or the connected wallet |

KOMOJU's weak styling matters only for cards. Its extra methods are a button, a redirect or a
voucher, and Seams draws those. So the strong mix is cards on Stripe and the other Japanese
methods on KOMOJU. The cost of this mix is the card fee: 3.6% on Stripe against 3.25% on
KOMOJU (Fact F9). A merchant that wants the lowest fees routes cards to KOMOJU too.

Limits of the mix:

- **A card belongs to one provider.** The provider that collects the card number is the
  provider that charges it. A declined card cannot move to the other provider without new
  entry. A saved card can be charged only through the provider that saved it.
- **Two accounts, two reviews, two payouts.** The merchant passes KYC at both providers, gets
  two payout streams and makes refunds through the provider that took the payment.
- **One provider per method per merchant.** The routing table has one entry for each method.

## Facts this plan builds on

Repository facts, checked on 2026-11-18. Paths are the paths before the rename of Refactor 251.

- **F1.** The app-side overlay has a review slot on the app's document
  (`getTransactionReviewSlot` in
  `packages/wallet/src/SeamsWeb/walletIframe/client/overlay/overlay-controller.ts`, 1,125
  lines). The React `TransactionReviewHost` renders an app card there and hands off to the
  Wallet iframe in the same modal. The homepage showcase checkout uses this.
- **F2.** The Wallet iframe `allow` attribute lists passkeys, clipboard and microphone. It does
  not list `payment`
  ([iframe-transport-dom.ts](../packages/wallet/src/SeamsWeb/walletIframe/client/transport/iframe-transport-dom.ts)).
- **F3.** The Wallet document sends no `Cross-Origin-Embedder-Policy`
  (`packages/wallet/scripts/build/emit-static-wallet-assets.mjs`). A cross-origin frame can
  load beside it.
- **F4.** Refactor 232 decision D1: code in the Wallet origin comes only from the Wallet
  operator. The Wallet origin runs the Yao client WASM on its main thread
  ([Browser workers](browser-workers.md)). Refactor 251 renames this origin the account origin
  and keeps the rule.
- **F5.** Spec 8 already defines integer minor units, explicit currencies, one execution per
  proposal, persisted operation identity and reconciliation by provider events
  ([Spec 8](spec-8-agent-authority-spending-and-payment-rails.md)).
- **F6.** The Gateway is one Worker that builds every wallet domain
  (`packages/wallet-server/src/hosted-wallet-gateway.ts`), with one folder per domain in
  `packages/wallet-server/src/router/domains/`.
- **F7.** The wallet's asset list has USDC on NEAR and Ethereum, and JPYC on Ethereum. Base is
  reviewed but is not a configurable network (`packages/wallet/src/core/assets/assetList.ts`).
  The JPYC entry (`0xe7c3…3c29`) is the current JPYC, not the old prepaid token (U8).
- **F8.** `examples/wallet-console-lite/src/PurchaseReviewExample.tsx` already shows an app
  purchase card before the Wallet confirmer.
- **F18.** `@seams/voiceid` lists `@seams/wallet` as a peer dependency. This is the pattern for
  an optional link between packages.
- **F19.** `@seams-internal/shared-ts` is private. Each published package bundles the parts it
  uses.
- **F20.** The external EVM connector discovers wallets by EIP-6963, so MetaMask, Rabby and
  others that announce themselves appear. A NEAR connector for Intear also exists. Neither
  creates a Seams session (Spec 7).

Provider facts, from the providers' pages on 2026-11-17 and 2026-11-18. **F9** is the list
prices in Japan:

| Item | Stripe | KOMOJU |
| --- | --- | --- |
| Cards, Apple Pay | 3.6% for each brand, JCB included (+2% for currency conversion) | 3.25% |
| Konbini | 3.6%, minimum ¥120 | 2.75% |
| Bank transfer | 1.5% | 1.4% |
| PayPay | 3.98% (digital goods 9.48%) | 3.5% and up (digital goods 9%) |
| Merpay, d払い, au PAY | Not offered | 3.5% and up |
| Rakuten Pay | Not offered | 4.4% and up |
| Paidy | Not offered | 3.5% and up |
| Pay-easy | Not offered | 2.75% |
| Konbini or bank refund | ¥250 + tax | ¥300 including tax (Pay-easy too) |
| Other refund | No fee. The payment fee is not returned | The payment fee is not returned |
| Dispute | ¥1,500 | No fee |
| Monthly or setup fee | None | None |

Consumption tax comes on top of these rates at both providers (U6). Stripe lists which of its
fees are taxable. KOMOJU charges no consumption tax to a merchant registered outside Japan. A
special agreement with KOMOJU takes priority over its list prices.

- **F10.** Stripe recommends the Payment Element for cards. Its comparison page calls the Card
  Element a legacy integration. That page does not name the split card fields
  (https://docs.stripe.com/payments/payment-card-element-comparison, read 2026-11-18).
- **F11.** The Stripe Appearance API sets themes, about 80 variables and rules on public
  classes (`.Input`, `.Label`, `.Error`, `.Tab` and others) with a list of allowed CSS
  properties. It cannot change the DOM. KOMOJU Hosted Fields load a theme CSS file from a URL.
  KOMOJU supports only color changes officially. Layout changes are at the developer's risk.
- **F12.** PCI DSS 4.0.1 SAQ A asks the merchant to confirm that scripts cannot attack its
  payment page. The merchant can rely on written confirmation from its vendor.
- **F13.** Japanese rules: online merchants must not let card numbers pass through their
  servers (非通過型). EMV 3-D Secure is required in principle for online merchants since the
  end of March 2025. A company that signs merchants for card acceptance must register with
  METI.
- **F14.** Stripe konbini, bank transfer and PayPay need a Japan-based Stripe account. KOMOJU
  smartphone wallets need a Japanese legal entity.
- **F15.** Apple Pay in a cross-origin frame needs Safari 17 or later, `allow="payment"` on
  every frame in the chain, and a registered domain.
- **F16.** KOMOJU's own final report (2026-11-13) says that a third party entered its systems
  through a pre-release environment from 2026-10-13. The attacker saw about 4,100 consumer
  records, the API secret keys of some merchants and KOMOJU's credentials for its payment method
  providers. No card data leaked (U7).

## Unknowns to check first (Slice 0)

Answered on 2026-11-18 from public documentation only. Nobody opened an account or entered data
at a provider. Each answer names its sources, all read on 2026-11-18. A **next check** is the
test or the question to the provider that closes what the documentation leaves open.
"Remaining Slice 0 tasks" below lists each one as a task.

- **U1.** Does KOMOJU return konbini and bank transfer details as data (payment number, stores,
  deadline), or only an instructions URL? If only a URL, the Seams voucher shows the amount and
  deadline and links to KOMOJU's page.
  - **Answer: as data, with one exception.** A konbini payment has `payment_details.store`,
    `receipt`, `confirmation_code` and `instructions_url`. The deadline is the payment's
    `payment_deadline`. Only some chains send `confirmation_code`, and the docs do not name them.
  - **The exception is 7-Eleven.** Its `receipt` is deprecated, and KOMOJU says to show
    `instructions_url`. `GET /barcodes/{payment_id}` returns a barcode image that is valid for
    about 10 minutes.
  - A bank transfer has `bank_name`, `account_branch_name`, `account_number`, `account_type`,
    `account_name`, `payment_deadline` and `instructions_url`. The docs show no bank code and no
    branch code.
  - So the Seams voucher draws the data. For 7-Eleven, it shows the barcode or links to
    KOMOJU's page.
  - Sources:
    - https://docs.komoju.com/en/api-reference
    - https://docs.komoju.com/en/docs/integration-guides/direct-integrations/payments-api/overview
  - **Next check:** create one test konbini payment for each chain and one bank transfer. Record
    the fields that come back.
- **U2.** Can a KOMOJU session be paid from the server for redirect methods (PayPay, Rakuten
  Pay, Merpay), so that Seams needs no KOMOJU UI for them?
  - **Answer: yes.** `POST /api/v1/sessions/{id}/pay` accepts the secret key. For PayPay,
    Merpay, Rakuten Pay, au PAY and d払い, `payment_details` needs only `type`. The response has
    `status` and `redirect_url`, and sometimes `app_url`. `POST /api/v1/payments` also returns
    `payment_details.redirect_url`. No page says that these methods need the KOMOJU hosted page.
  - Paidy also needs `customer_name`. Pay-easy is asynchronous, as konbini is.
  - This supports D2: the server starts each KOMOJU redirect method itself.
  - Sources:
    - https://docs.komoju.com/en/api-reference
    - https://docs.komoju.com/en/docs/integration-guides/direct-integrations/payments-api/overview
  - **Next check:** see whether `redirect_url` goes straight to the wallet provider or to a
    KOMOJU page first. Confirm the `type` value for d払い (probably `docomo`).
- **U3.** What events does `<komoju-fields>` send (change, error, complete)? Without them the
  Seams pay button cannot show field errors before submit.
  - **Answer: one documented event.** The docs name only `komoju-error`
    (`event.detail.error`). `preventDefault()` on it hides KOMOJU's own message. The script
    `fields.js` also sends `komoju-invalid` when `submit()` fails validation, and
    `komoju-session-change`. The docs do not name these two. There is no ready, change or
    complete event, and no way to read the field state before submit.
  - `fields.submit()` or a form submit sends the card. In token mode, it returns a token, and the
    server uses `token.id`. The `theme` attribute takes a CSS URL, and only color changes are
    supported (Fact F11).
  - **Effect on the plan.** For a KOMOJU card, the Seams pay button stays on. Field errors show
    after the customer selects pay.
  - Sources:
    - https://docs.komoju.com/en/docs/integration-guides/hosted-fields-handling-errors.md
    - https://docs.komoju.com/en/docs/integration-guides/hosted-fields-custom-styling.md
    - https://multipay.komoju.com/fields.js (the code, for the two other events)
  - **Next check:** ask KOMOJU whether `komoju-invalid` and `komoju-session-change` are stable.
- **U4.** How does KOMOJU sign webhooks, and does its API accept an idempotency key?
  - **Signature.** The `X-Komoju-Signature` header is the HMAC-SHA256 of the raw body. The key
    is the secret token of the webhook in the dashboard. No timestamp is signed, so the
    signature does not stop a replay. KOMOJU retries a failed delivery 25 times over about 25
    days.
  - **Idempotency.** The `X-KOMOJU-IDEMPOTENCY` header works on `POST` requests, with at most
    100 ASCII characters. A key is valid for 24 hours. A retry must send the same body. A
    concurrent retry gets 409.
  - **Lookup.** `GET /api/v1/payments?external_order_num=…` finds a payment by the Seams
    reference, which must be unique. A session sets it as `payment_data[external_order_num]`.
  - **Effect on the plan (Section 3).** The KOMOJU webhook route reads the payment from the API
    before it changes an attempt, so a replayed event cannot set a state that the payment does
    not have. A retry after 24 hours uses the lookup, not the idempotency key.
  - Sources:
    - https://docs.komoju.com/en/docs/introduction/core-concepts/webhooks
    - https://docs.komoju.com/en/docs/introduction/core-concepts/idempotent-requests
    - https://docs.komoju.com/en/api-reference
- **U5.** Does KOMOJU support Apple Pay inside a cross-origin frame?
  - **Answer: Apple Pay yes. The frame case is not documented.** KOMOJU offers Apple Pay through
    its hosted page, Hosted Fields and the API: JPY only, Visa and Mastercard only, for
    corporations only. Hosted Fields and the API need the Apple domain file and each domain
    registered in the dashboard. The API flow calls `POST /api/v1/apple_pay/validate_merchant`.
  - The docs say nothing about a cross-origin frame or a Safari version. The frame that
    `fields.js` makes has `allow="payment *"`.
  - Google Pay: the eligibility page names only the hosted page and WooCommerce. A changelog of
    2026-08-31 names Hosted Fields too.
  - **No change to the plan.** Apple Pay and Google Pay stay on Stripe (Fact F15).
  - Sources:
    - https://docs.komoju.com/en/docs/integration-guides/apple-pay/using-apple-pay
    - https://docs.komoju.com/en/docs/integration-guides/apple-pay/using-apple-pay-api
    - https://docs.komoju.com/en/docs/integration-guides/google-pay/eligibility-criteria.md
  - **Next check:** ask KOMOJU which domain to register when its fields run in a frame on another
    origin, and whether Google Pay works in Hosted Fields.
- **U6.** Which consumption tax applies to each fee, and what are the JCB and foreign card rates
  on Stripe?
  - These are the published rates and statements only. They are not tax advice.
  - **Stripe card rates.** Stripe Japan lists one rate, 3.6%, for all card brands, JCB
    included. It lists no surcharge for a card from outside Japan. A payment that needs currency
    conversion costs 2% more.
  - **Stripe tax.** Stripe adds Japanese consumption tax to its fees. Its list of taxable fees
    names JCB, American Express, Diners, Discover, konbini, PayPay, bank transfer, disputes and
    software services. Visa and Mastercard fees are taxable from 2026-04-01, and currency
    conversion from 2025-10-31. Apple Pay, Google Pay and Link follow the card behind them.
    Stripe sends a qualified invoice (適格請求書) each month.
  - **KOMOJU tax.** KOMOJU's help center says that consumption tax is added to the rates. Its
    example: a ¥5,000 konbini payment at 2.75% costs ¥138 + ¥14 tax. A merchant registered
    outside Japan pays no consumption tax on the fees. The refund fee for bank transfer, konbini
    and Pay-easy is ¥300 including tax.
  - Fact F9 now has these facts.
  - Sources:
    - https://stripe.com/jp/pricing
    - https://stripe.com/jp/pricing/local-payment-methods
    - https://support.stripe.com/questions/taxes-on-stripe-fees-for-businesses-in-japan
    - https://ja.komoju.com/pricing/
    - https://help.komoju.com/hc/ja/articles/4747472702622
    - https://help.komoju.com/hc/ja/articles/5726428923422
    - https://help.komoju.com/hc/ja/articles/4747518260254
  - **Next check:** in Stripe test mode, charge a test card from outside Japan and read
    `balance_transaction.fee_details`. Ask Stripe Japan to confirm in writing that there is no
    cross-border surcharge.
- **U7.** Read KOMOJU's own notice about the October 2026 incident before the owner signs with
  KOMOJU.
  - **What happened.** From the evening of 2026-10-13, a third party used a fault in the
    authentication settings of a pre-release environment. That environment tests code before a
    production deploy. It connects to the production database and is reachable from the
    internet. The attacker entered the staff admin screen and some systems, and used a stored
    CRM API key to read inquiry records. KOMOJU detected the access early on 2026-10-14 and
    blocked it the same morning.
  - **What the attacker saw.**
    - Payment system: about 4,100 records of consumers of some merchants (email, and for some,
      name and phone).
    - Payment system: the API secret keys of some merchants, and KOMOJU's credentials for its
      payment method providers.
    - CRM: about 12,400 inquiry records of merchant staff, partner staff and consumers. Some
      have an address, a birth date, a bank account or an ID document.
    - No card data. KOMOJU found no fraudulent payment or refund and no change to a settlement
      account.
  - **What KOMOJU changed.** It closed the access path and disabled the related accounts,
    sessions and the settings that the attacker made. It changed or restricted the viewed
    credentials and renewed the CRM API key. It changes the provider credentials one provider at
    a time. It reported to the Personal Information Protection Commission and told each
    affected person. It names the cause as the authentication setting, plus gaps in access
    control, credential management, the development process and detection. It fixed the
    setting. It says that it will check all systems for the same fault and make access control
    and detection stronger. An outside specialist helped the investigation.
  - **Side effects.** The credential changes broke a KOMOJU payment app for Shopify on 10-16 and
    some 7-Eleven barcodes on 10-19.
  - **What merchants must do.** A merchant that KOMOJU did not contact needs to do nothing.
    KOMOJU suggests a new dashboard password and two-factor authentication.
  - This replaces the secondary reports in Fact F16, and it is a reason for D13.
  - Sources (the reports are PDFs linked from the notices):
    - https://ja.komoju.com/news/1022-notice/ (first report)
    - https://ja.komoju.com/news/1026-notice/ (second report)
    - https://ja.komoju.com/news/1113-notice/ (final report, 2026-11-13)
    - https://help.komoju.com/hc/ja/articles/5744672965150
    - https://help.komoju.com/hc/ja/articles/5744669041822
- **U8.** Do JPYC and USDC support signed transfer authorizations (EIP-3009
  `transferWithAuthorization`) on each chain that the checkout uses? With them, the nonce can
  name the order and a relayer can pay the gas (D14).
  - **Answer: yes on every EVM chain that the checkout considers.**
  - **JPYC.** The current JPYC is the electronic payment instrument (電子決済手段) of JPYC Inc.
    It has one address on all its chains: `0xE7C3D8C9a439feDe00D2600032D5dB0Be71C3c29`. This is
    an ERC-1967 proxy. On each chain it points to the verified `FiatTokenV1` at
    `0xafAC17FC3936A29CA2D2787cEd3c5d1c52007d2e`. That contract has
    `transferWithAuthorization`, `receiveWithAuthorization`, `cancelAuthorization`, `permit`,
    and the event `AuthorizationUsed` with the authorizer and the nonce as indexed topics.
  - It takes only the `v, r, s` signature form. So an EOA and the MPC wallet can sign, but a
    smart contract wallet (ERC-1271) cannot. The EIP-712 domain is "JPY Coin", version "1".
  - **The wallet's JPYC entry is the current JPYC** (Fact F7). The old prepaid JPYC v2
    (`0x431D5dfF03120AFA4bDf332c61A6e1766eF37BDB`) has the same name and symbol. So the checkout
    names a token only by its address.
  - **USDC.** Circle's FiatToken is compatible with EIP-3009 and EIP-2612. On Ethereum, Base,
    Polygon, Avalanche, Arbitrum and OP, the code has the `v, r, s` form and the ERC-1271 form.
    The EIP-712 domain on Ethereum and Base is "USD Coin", version "2". Circle lists 38 chains.
    Nobody checked the others.
  - **The relayer uses `transferWithAuthorization`.** `receiveWithAuthorization` requires the
    caller to be the payee, and the relayer is not the merchant. A third party that sends the
    signed authorization first only pays the gas: the transfer stays the same.
  - **USDC on NEAR** is a NEP-141 token, so it has no EIP-3009. NEP-366 meta transactions let a
    relayer send a transaction that the user signed and pay its gas. `ft_transfer` has an
    optional `memo`, and the NEP-141 `ft_transfer` event can carry it. So a memo can name the
    order.
  - The selectors were read from the implementation bytecode with `cast` through public RPC.
  - Sources:
    - https://github.com/jpycoin/.github/blob/main/profile/README.md
    - https://etherscan.io/address/0xafAC17FC3936A29CA2D2787cEd3c5d1c52007d2e#code
    - https://github.com/circlefin/stablecoin-evm/blob/master/doc/tokendesign.md
    - https://developers.circle.com/stablecoins/usdc-contract-addresses
    - https://eips.ethereum.org/EIPS/eip-3009
    - https://github.com/near/NEPs/blob/master/neps/nep-0366.md
    - https://github.com/near/NEPs/blob/master/neps/nep-0141.md
  - **Next check:** on NEAR testnet, send one USDC `ft_transfer` with a memo and read its logs
    with `EXPERIMENTAL_tx_status`. This shows whether Circle's contract logs the memo. A
    receiver also needs a storage deposit at the USDC contract before its first transfer.
  - **T11 result (2026-11-28, measured on mainnet, no transaction sent).** The check read
    existing transactions of the mainnet USDC contract (`17208628…33a1`) with
    `EXPERIMENTAL_tx_status` on `free.rpc.fastnear.com`.
    - The contract copies the `memo` into the NEP-141 `ft_transfer` event, for `ft_transfer`
      and for `ft_transfer_call`. Example: transaction
      `3mEA3iBjiUh5sfa8JqRTzZ7aWi86NW9cGe76E3MZiBFm`, block 226615599, whose event has
      `"memo":"nekoonnear:swap:v1:ref:t-square.near:site:nearswaps"`.
    - With no memo, or `memo: null`, the event has no `memo` key.
    - One receipt can have more than one event. A reader matches each event, not each receipt.
    - `storage_balance_bounds` is 0.00125 NEAR (minimum and maximum) on mainnet and testnet.
      So a receiver needs that deposit before its first transfer (inferred from NEP-145; a
      failed transfer was not read).
    - Not measured: a testnet transfer, the memo length limit, and a transfer to a receiver
      with no storage deposit. Circle can upgrade the contract.
  - **T12 result (2026-11-28, measured with `eth_call`, no transaction sent).** A new
    secp256k1 key signed `transferWithAuthorization` as EIP-712 typed data (viem 2.46.0). The
    nonce was `keccak256` of a sample quote ID. RPC: `ethereum-rpc.publicnode.com` and
    `polygon-bor-rpc.publicnode.com`, one source for each chain.
    - JPYC and USDC accept the signature on Ethereum and Polygon, with value 0 and with value
      1,000,000 units under a balance state override.
    - USDC: the domain `{ "USD Coin", "2", chainId, contract }` hashes to the contract's
      `DOMAIN_SEPARATOR()` on both chains. USDC on Polygon is `0x3c499c…3359`.
    - JPYC has no `version()`, `DOMAIN_SEPARATOR()` or `eip712Domain()`. The domain
      `{ "JPY Coin", "1" }` is confirmed only by behaviour: the contract accepts it and refuses
      another version. A later upgrade can change it with no getter to show it.
    - Each control reverts with a clear reason: a wrong domain version and another key give
      `invalid signature`; a past `validBefore` gives `authorization is expired`; a future
      `validAfter` gives `authorization is not yet valid`.
    - `eth_estimateGas` for a transfer to a new holder: JPYC 100,257 (Ethereum) and 129,903
      (Polygon); USDC 104,893 and 127,675.
    - Not measured: a real transfer, a second use of a nonce, `cancelAuthorization`, the
      blocklist and pause, and an ERC-1271 signer.
- **U9.** On which chains is JPYC issued, and what does a transfer cost on each? The wallet's
  asset list has JPYC only on Ethereum (Fact F7), where the gas can cost more than a small
  order.
  - **Chains.** JPYC is on Ethereum (1), Polygon (137), Avalanche C-Chain (43114) and Kaia
    (8217). It is not on Base and not on NEAR.
  - **Cost, measured on 2026-11-18.** Gas prices change, so this is one sample. Prices: ETH
    $1,809, POL $0.082, AVAX $7.14, KAIA $0.030, and ¥159 for each US dollar.

    | Chain | Gas price | Plain transfer (46k–63k gas) | EIP-3009 transfer (about 110k gas) |
    | --- | --- | --- | --- |
    | Ethereum | 0.105 gwei | ¥1.4–1.9 | About ¥3.3 |
    | Polygon | 273.5 gwei | ¥0.16–0.23 | ¥0.39 |
    | Avalanche | 8.2 nAVAX | ¥0.4–0.6 | About ¥1.0 |
    | Kaia | 27.5 gkei | Less than ¥0.02 | Less than ¥0.02 |
    | Base (USDC only) | 0.005 gwei | ¥0.07–0.11 | ¥0.25 |
    | NEAR (USDC only) | Not applicable | ¥0.14 (0.000266 NEAR) | Not applicable |

  - A JPYC `transfer` used 46,072 gas to a holder and about 63,170 to a new holder. A JPYC
    `transferWithAuthorization` on Polygon used 109,854. A USDC `transferWithAuthorization` on
    Base used 86,486. The "about" cells are estimates at 110,000 gas.
  - **The premise of U9 does not hold at today's gas price.** A transfer on Ethereum costs
    about ¥2. Gas can rise again, so D14 keeps a cap.
  - **JPYC terms.** JPYC Inc. can restrict transfers from or to an address when it suspects a
    crime (Art. 10(5)), and the contract has `blocklist` and `pause`. Art. 17 allows a payment
    in JPYC when the counterparty agrees. For a redemption, JPYC counts a transfer as complete
    after 32 blocks on Ethereum, 256 on Polygon, 12 on Avalanche and 12 on Kaia. The checkout
    can use the same counts (Section 4, step 6).
  - Sources (gas used comes from recent transfers on each explorer; Kaia's gas price from its
    public RPC):
    - https://github.com/jpycoin/.github/blob/main/profile/README.md
    - https://jpyc.co.jp/legal/terms.pdf
    - https://etherscan.io/gastracker
    - https://polygonscan.com/gastracker
    - https://snowtrace.io/gastracker
    - https://basescan.org/gastracker
- **U10.** Does the hosted model need legal review too? Seams hosts the payment page and stores
  the merchants' provider keys. Check the PCI DSS duties of a service provider and the
  Installment Sales Act, not only for the Connect platform of Section 11.
  - **This needs a lawyer.** The list below names the duties that the sources describe. It is
    not a legal conclusion. A lawyer, a PCI QSA and the merchants' acquirers must decide how
    each duty applies to Seams.
  - **PCI DSS.**
    - The glossary: a service provider handles card data for another entity, or gives a service
      that could affect the security of that data. Hosting providers are an example.
    - FAQ 1579: PCI DSS applies to a provider that can affect account data, also when it never
      stores, processes or transmits that data.
    - FAQ 1580: such a provider is assessed on its whole service, with a Report on Compliance
      (ROC) or SAQ D for Service Providers.
    - FAQ 1576 and requirements 12.9.1 and 12.9.2: the provider gives its Attestation of
      Compliance (AOC) or other evidence to its customers, and states which requirements it
      owns.
    - SAQ A: each element of the merchant's payment page must come only and directly from a
      PCI DSS compliant service provider or processor. FAQ 1588: for the script criterion, the
      merchant can rely on written confirmation from that provider (Fact F12).
    - FAQ 1604 (June 2026): ASV scans also apply to a page with an iframe that holds another
      provider's iframe. A checkout frame in the merchant's page is that case.
    - Requirement 12.8: the merchant keeps a written agreement with each provider and checks it
      each year. This comes from secondary sources only.
    - No PCI SSC FAQ was found about a provider that holds merchants' API keys.
  - **Card brand levels for service providers.**
    - Visa: level 1 is 300,000 or more Visa transactions a year and needs a yearly AOC signed
      by a QSA. Level 2 is fewer and needs a yearly AOC for SAQ D. Visa asks third-party agents
      that store, process, transmit or access card data to register.
    - Mastercard: level 1 is every third-party processor, and data storage entities and payment
      facilitators above 300,000 transactions a year. Level 1 needs a yearly ROC by a QSA.
      Level 2 needs a yearly SAQ D for Service Providers.
  - **Installment Sales Act (割賦販売法).**
    - Art. 35-16(1): seven types of クレジットカード番号等取扱業者 must manage card numbers
      properly. Type 7 is a type that the ordinance names.
    - Art. 35-16(3): a handler that outsources the work supervises its contractor
      (クレジットカード番号等取扱受託業者).
    - Art. 35-17-2: a company that signs merchant contracts registers as a
      クレジットカード番号等取扱契約締結事業者 (Fact F13).
    - Art. 35-17-15: merchants take measures against fraudulent use.
    - Ordinance Art. 132-2, item 7: a business that, for specific merchants, gives card numbers
      to an acquirer, directly or through others.
  - **Security guideline 6.1 (March 2026).** The Act treats the guideline's measures as the
    necessary measures. Online merchants: 非保持化 (no card data in their own systems) or PCI
    DSS, vulnerability measures, EMV 3-D Secure on each payment as a rule, and measures against
    fraudulent login. Payment agencies (決済代行業者等): PCI DSS compliance. An EC system
    provider, which runs a payment system for EC merchants as ASP or SaaS: PCI DSS compliance
    and a system with the measures built in.
  - **For the lawyer.** The checkout origin and the Worker seem to match the PCI "could affect"
    wording and the guideline's EC system provider. Whether a frame-only flow "gives card
    numbers" under the ordinance is a legal question.
  - **Effect on the plan.** D1 and D3 now say that the hosted model needs this review.
  - Sources:
    - https://www.pcisecuritystandards.org/glossary/service-provider/
    - https://www.pcisecuritystandards.org/faqs/1579/
    - https://www.pcisecuritystandards.org/faqs/1580/
    - https://www.pcisecuritystandards.org/faqs/1576/
    - https://www.pcisecuritystandards.org/faqs/1588/
    - https://www.pcisecuritystandards.org/faqs/1604
    - https://corporate.visa.com/en/resources/security-compliance.html
    - https://laws.e-gov.go.jp/law/336AC0000000159 (the Act)
    - https://laws.e-gov.go.jp/law/336M50000400095 (the ordinance)
    - https://www.j-credit.or.jp/security/pdf/Creditcardsecurityguidelines_6.1_published.pdf
    - Visa's service provider PDF (2017) and Mastercard's Site Data Protection FAQ (June 2024),
      read only through search excerpts. SAQ A was read through a quote in Adyen's docs.
  - **Next check:** read SAQ A and PCI DSS v4.0.1 in the PCI SSC document library, and the two
    brand PDFs. Then give this list to a lawyer.
- **U11.** Can a konbini or bank voucher be cancelled at each provider when the customer changes
  the method?
  - **Answer: yes at both providers, with limits.**
  - **Stripe konbini.** The PaymentIntent can be cancelled after confirmation and before
    `next_action.konbini_display_details.expires_at`. The cancel fails while the customer pays
    at the store. After a cancel, the payment instructions are invalid. `expires_after_days`
    takes 1 to 60 days (default 3, until 23:59:59 JST), or `expires_at` takes a time. A slip
    from before the deadline can still be paid in a short period after it.
  - **Stripe bank transfer.** The PaymentIntent can be cancelled while it waits for funds
    (`requires_action`). Money that matches no open payment goes to the customer's cash
    balance. The merchant applies it to a payment or refunds it. After 75 days, Stripe tries
    to return unreconciled money, and after 90 days it moves the money to the merchant's
    balance. This method has no expiry setting on the PaymentIntent.
  - **KOMOJU.** `POST /api/v1/payments/{id}/cancel` works on a `pending` or `authorized`
    payment. An unpaid konbini, bank transfer or Pay-easy payment is `authorized`.
    `payment_details[expiry_days]` sets the deadline of each payment. The API docs give no
    limits. The docs do not say what happens when a customer pays after a cancel.
  - **Effect on the plan.** Both rails can cancel an unpaid voucher (Section 3). A Stripe bank
    transfer after a cancel arrives as cash balance, not as a payment. The Stripe rail reports
    it as an `unexpected_payment` (Section 5).
  - Sources:
    - https://docs.stripe.com/payments/konbini/accept-a-payment
    - https://docs.stripe.com/api/payment_intents/cancel
    - https://docs.stripe.com/payments/bank-transfers/accept-a-payment
    - https://docs.stripe.com/payments/customer-balance/reconciliation
    - https://docs.komoju.com/en/api-reference
    - https://docs.komoju.com/en/docs/introduction/core-concepts/payments
  - **Next checks:** cancel a KOMOJU test konbini payment, then simulate the store payment. In
    Stripe test mode, cancel a bank transfer PaymentIntent, then fund the cash balance with the
    test helper. Ask Stripe what the store shows after a konbini cancel, and whether a return
    of cash balance costs the ¥250 refund fee.
- **U12.** Does KOMOJU offer restricted keys (D13)?
  - **Answer: no, as documented.** KOMOJU has a secret key and a publishable key, each in a
    live and a test pair. The secret key "grants access to all API resources". The publishable
    key can only create tokens and pay sessions. The docs name no restricted key, no scope and
    no IP allowlist.
  - **Effect on the plan.** D13 changes.
  - Source: https://docs.komoju.com/en/docs/introduction/core-concepts/authentication
  - **Next check:** ask KOMOJU whether it has, or plans, scoped keys or an IP allowlist.
- **U13.** Can the checkout Worker find a NEAR token transfer without the transaction hash?
  Plain NEAR RPC has no log search. If not, the NEAR path needs an indexer, or it needs the
  hint.
  - **Answer: plain RPC cannot do it in practice.**
    - No RPC method searches transactions, receipts, logs or events by account. `tx` and
      `EXPERIMENTAL_tx_status` need the transaction hash and the sender.
      `EXPERIMENTAL_receipt` needs a receipt ID.
    - `chunk` returns transactions and receipts, but no outcomes and no logs. The logs, with
      the NEP-141 events, come only from `tx` and `EXPERIMENTAL_tx_status`.
    - `EXPERIMENTAL_changes` with `data_changes` returns the storage changes of one block under
      a key prefix, and each change names the receipt that caused it. A server could watch the
      receiver's balance key in the USDC contract. But it must ask for each block, and the key
      layout depends on the contract code (not checked).
    - A block comes every 600 ms, about 144,000 a day. The public RPC allows 30 requests a
      minute since 2025-08-01, and nearcore accepts no batch requests. A regular node keeps
      about 36 hours of history. So a block scan works only on an own node.
  - **Indexer options.**
    - Intear transfers API: `transfers.query` and `transfers.subscribe`, with sender, receiver
      and token filters, updated after each block. Free in beta, and the terms can change. It
      documents no memo field.
    - FastNEAR neardata: one JSON file for each block, with receipt outcomes and logs, and no
      key. The FastNEAR Transfers API gives NEAR and token transfers by account (mainnet only,
      with a key).
    - NearBlocks API: `/v3/accounts/{account}/ft-txns`, with a key. Versions 1 and 2 stop on
      2026-11-22.
    - Pikespeak: event history of an account, with a key.
    - Goldsky: hosted pipelines with NEAR receipts and outcomes.
    - NEAR Indexer: self-run on an own node. It streams each block.
    - Not usable: NEAR Lake stopped indexing on 2026-03-24. The Graph does not list NEAR, and
      Substreams support for NEAR is still "upcoming".
  - **Effect on the plan (Section 4).** While a NEAR quote is open, the Worker reads each final
    block from an indexer and filters the USDC `ft_transfer` events. Then it confirms the match
    with `EXPERIMENTAL_tx_status` on RPC. The indexer result is a hint, as the browser hint is
    (D11).
  - Sources:
    - https://docs.near.org/api/rpc/transactions
    - https://docs.near.org/api/rpc/block-chunk
    - https://docs.near.org/api/rpc/contracts
    - https://github.com/near/nearcore/blob/master/core/primitives/src/views.rs
    - https://docs.near.org/integrations/nodes
    - https://near.org/blog/deprecation-of-near-org-and-pagoda-co-rpc-endpoints
    - https://docs.near.org/data-infrastructure/what-is
    - https://docs.near.org/data-infrastructure/lake-framework/near-lake
    - https://docs.fastnear.com/neardata
    - https://docs.fastnear.com/transfers
    - https://docs.intear.tech/api/reference/transfers.md
    - https://api.nearblocks.io/api-docs/migration
    - https://goldsky.com/chains/near
  - **Next check:** measure the time a Worker takes to read one neardata block. Ask FastNEAR
    about rate limits and Intear about the terms after the beta.
  - **T13 result (2026-11-28, measured).** 30 consecutive final blocks from
    `mainnet.neardata.xyz`, with no key.
    - **The keyless service allows 30 blocks each minute** for one client address (HTTP 429
      "rate-limit exceeded of 30 blocks per minute"). A read of each block needs 100 each
      minute. So the NEAR path needs a paid FastNEAR plan or another source (T19).
    - One block read from Node on the development computer: median 121 ms, p90 258 ms. One
      block is 85 to 239 kB compressed and 257 to 737 kB of JSON. The parse and the filter of
      the USDC receipts take less than 5 ms.
    - In a local `workerd` (Miniflare, not a deployed Worker): median 96 ms for a block, and
      about 190 ms for `last_block/final`, which redirects.
    - **Estimate:** 100 reads and 17 MB compressed each minute; 1,500 reads for a 15-minute
      quote; 144,000 reads and 24.5 GB each day. One reader for all open quotes keeps the
      reads constant. A cron trigger cannot read each 600 ms, so the reader needs a loop, for
      example a Durable Object with alarms.
    - Not measured: a deployed Worker, the delay between finality and neardata, and the
      limits of a paid plan.
    - **Effect on the plan (Section 4).** The NEAR transfer search needs one shared block
      reader and a paid indexer plan. This is one more cost of USDC on NEAR.

- **U14.** Does a link open the pay page in a phone wallet's browser, with a provider that the
  connectors find (D16)?
  - **Answer from public documentation (2026-11-29): documented for MetaMask only, in part.** The
    link `https://link.metamask.io/dapp/{dappUrl}` opens a page in the app's browser. With no app,
    it goes to a download page. MetaMask suggests it as a QR code.
  - **Not documented at MetaMask:** a path, a query or a fragment in `dappUrl` and its encoding,
    what its own scanner does with an https link, and whether the app's browser announces its
    provider by EIP-6963.
  - **Other wallets:** no answer. The pages that were tried for Coinbase, Trust, OKX and Rabby
    were missing, redirected or silent. This does not mean that those wallets have no link.
  - Source:
    https://docs.metamask.com/metamask-connect/evm/guides/metamask-exclusive/use-deeplinks/
  - **Next check:** T20.

## Remaining Slice 0 tasks

Slice 0 ends when each task below is done, or when the owner drops it. Record each result
under its unknown or decision, with the date. A task marked **owner** needs the owner's
accounts, signature or decision. T6 to T10 can run as soon as the test accounts exist. T11 to
T13 need no provider account. No test moves real money. The handoff
[refactor-250-slice-0.md](handoffs/refactor-250-slice-0.md) says how to continue.

Accounts, decisions and review (owner):

- **T1.** Open a Stripe (Japan) test account and a KOMOJU test account. T6 to T10 need them.
  Deferred by the owner on 2026-11-30: the accounts wait until the company's incorporation is
  complete.
- **T2.** Done on 2026-11-29: the owner accepted D1, D2, D3, D5, D8, D9, D13 and D14.
- **T3.** Decided by the owner on 2026-11-29: Seams funds the gas relayer, and the gas of one
  payment is at most 1% of the order and at most ¥20 (D14). At the gas prices of U9, which are
  one sample of 2026-11-18, an EIP-3009 transfer costs about ¥3.3 on Ethereum and ¥1.0 or less
  on the other chains. So 1% serves an order from about ¥330 on Ethereum and from about ¥100 on
  the other chains. The estimates of T12 for a new holder are up to 18% above the 110,000 gas of
  U9, so the real minimum can be higher. Open: the amount of the daily budget, which the owner
  sets before the relayer goes live.
- **T4.** Give the U10 duty list to a lawyer and a PCI QSA. Ask the lawyer also about the
  relayer: Seams pays the gas and sends a transfer that the customer signed (D14). Their answer
  comes before a live merchant uses the hosted checkout (D1).
- **T5.** Open SAQ A and PCI DSS v4.0.1 in the PCI SSC document library, which asks the reader
  to accept a licence. Read the Visa and Mastercard service provider PDFs. Correct the U10 list
  where these texts differ from the excerpts. The owner chose on 2026-11-30 to do this after the
  incorporation, with T4.

Tests in the KOMOJU test account:

- **T6.** U1: create one konbini payment for each chain and one bank transfer. Record the
  fields that come back for each.
- **T7.** U2: pay a session from the server for PayPay, Merpay, Rakuten Pay, au PAY and d払い.
  Record where each `redirect_url` goes, and the `type` value for d払い.
- **T8.** U11: cancel an unpaid konbini payment, then simulate the store payment. Record the
  payment state and the webhook that comes.

Tests in the Stripe test account:

- **T9.** U6: charge a test card from outside Japan, with and without currency conversion.
  Read `balance_transaction.fee_details`.
- **T10.** U11: cancel a bank transfer PaymentIntent, then fund the customer's cash balance
  with the test helper. Record where the money goes and which events come.

Chain checks (no real money):

- **T11.** Done in part on 2026-11-28 (result under U8). Existing mainnet transfers show that the
  contract puts the memo into the `ft_transfer` event. The testnet transfer that this task names
  was not sent, and a scan of testnet transfers was stopped before it had a result. The owner
  chose on 2026-11-30 to send it with Slice 6, which waits for Refactor 251 Release B.
- **T12.** Done on 2026-11-28 (result under U8): both tokens accept the signature and the
  domain on Ethereum and Polygon.
- **T13.** Done on 2026-11-28 (result under U13): about 120 ms for one block, and the keyless
  service allows 30 blocks each minute, less than the 100 that a read of each block needs.

- **T20.** U14 and D16: on an iPhone and an Android phone, open a test page through MetaMask's
  link and through the wallet's scanner, in MetaMask and one more wallet. Record whether a token
  in the path arrives, and whether `ExternalEvmController` finds the provider. Connect only. No
  payment is needed.

Questions to the providers. The text of each question is in
[refactor-250-provider-questions.md](handoffs/refactor-250-provider-questions.md), ready for
the owner to send. Nobody sent one.

- **T14.** KOMOJU (U12, D13): does KOMOJU have, or plan, scoped keys or an IP allowlist?
- **T15.** KOMOJU (U3): are the events `komoju-invalid` and `komoju-session-change` stable?
- **T16.** KOMOJU (U5): which domain must be registered for Apple Pay when the fields run in a
  frame on another origin? Does Google Pay work in Hosted Fields?
- **T17.** Stripe (U6): confirm in writing that a card from outside Japan has no surcharge
  other than currency conversion.
- **T18.** Stripe (U11): what does the store show after a konbini cancel? Does a return of
  cash balance cost the ¥250 refund fee?
- **T19.** FastNEAR and Intear (U13): the rate limits of neardata, and Intear's terms after
  its beta.

## 1. Modules and where they run

| Module | Package | Runs in | Holds |
| --- | --- | --- | --- |
| Checkout, browser | `@seams/checkout/client`, `/react` | App page (SDK) and checkout origin (frame) | No secret. Provider client secrets for one payment |
| Checkout, merchant backend | `@seams/checkout/server` | The merchant's server | The merchant's Seams secret key |
| Checkout Worker | `packages/checkout`, deployed by `@seams/host` | Checkout Worker, own D1 database | Merchant provider keys (encrypted), orders |
| Stablecoin rail, browser half | `@seams/checkout/stablecoin` | App page | Nothing. It calls the wallet's public API |
| Stablecoin rail, server half | Part of the checkout Worker | Checkout Worker | Chain RPC endpoints |
| Auth | `@seams/auth/client` (Refactor 251) | App page and account origin | Login session |
| MPC wallet | `@seams/mpc-wallet/client` (Refactor 251) | Account origin plugin | Custody material |
| Wallet connectors | `@seams/wallet-connect/client` (Refactor 251) | App page | Nothing |
| Frame kit | `@seams-internal/frame-kit` (Refactor 251) | Bundled into each browser package | Nothing |

```mermaid
flowchart BT
    Auth["@seams/auth"]
    Checkout["@seams/checkout"] -. optional peer .-> Auth
    Rail["@seams/checkout/stablecoin"] --> Checkout
    Rail -. optional peer .-> Wallet["@seams/mpc-wallet"]
    Rail -. optional peer .-> External["@seams/wallet-connect"]
    Wallet --> Auth
```

Rules of the dependency direction:

- `@seams/checkout` has no required Seams dependency. It lists `@seams/auth` as an optional
  peer (Fact F18).
- Only `@seams/checkout/stablecoin` imports the wallet packages. It lists each as an optional
  peer dependency.
- `@seams/checkout/client`, `/react` and `/server` import nothing from auth or the wallet. A
  shop without stablecoins ships no wallet code. A shop with its own login ships no Seams Auth
  code.
- Auth and the wallet import nothing from the checkout.
- The rail's browser half uses only the wallet's public API. So the peer dependency range is
  the only version contract. Every Seams package has one version (Refactor 251, D16).

Runtime parts:

```mermaid
flowchart LR
    MS["Merchant server"] -->|"create order (secret key)"| CW["Checkout Worker"]
    App["Merchant page: checkout SDK (+ auth, + rail)"] -->|"open"| CF["Checkout frame (checkout origin)"]
    App -->|"sign-in, MPC wallet"| AI["Account iframe (account origin)"]
    App -. "connected wallet" .-> EW["MetaMask, Rabby"]
    CF -->|"card fields, redirects"| PSP["Stripe / KOMOJU"]
    CF -->|"order status"| CW
    AI -->|"JPYC / USDC transfer"| Chain["Ethereum, NEAR"]
    EW --> Chain
    CW -->|"payments, refunds"| PSP
    PSP -->|"signed webhooks"| CW
    CW -->|"find transfers"| Chain
    CW -->|"signed order events"| MS
```

- **Merchant server.** Creates the order with the cart lines, the amount and the currency. The
  browser never sets the amount. It receives the final result from a signed Seams webhook.
- **Checkout Worker.** Stores orders and attempts, calls the rails with the merchant's secret
  keys, checks rail events and sends order events to the merchant. It checks a customer's login
  token against the JWKS of the configured identity when a token is present. It has no binding
  to the wallet's router roles.
- **Checkout frame.** A Seams document on the checkout origin (`checkoutOrigin` in the public
  configuration). It draws the method list, loads Stripe.js or KOMOJU Fields only when a method
  needs them, and draws vouchers, waits and errors.
- **Account iframe.** The auth core of Refactor 251. It signs a returning customer in. With the
  MPC wallet plugin, it runs the passkey approval and the token transfer.

## 2. The developer API

Server (`@seams/checkout/server`, or the checkout route with the project secret key):

```ts
const order = await checkout.createOrder({
  reference: 'order-1042',
  currency: 'JPY',
  lines: [
    { name: 'Plain baumkuchen', unitAmount: 1800, quantity: 1 },
    { name: 'Matcha baumkuchen', unitAmount: 2200, quantity: 1 },
  ],
  shipping: { amount: 600 },
  customerEmail: 'buyer@example.com', // a guest, or the signed-in account's email
});
// order.id and order.clientToken go to the browser.
```

Routing, accounts, receiving addresses and the identity are project configuration, not order
fields:

```ts
checkoutConfig = {
  rails: { stripe: { accountRef }, komoju: { accountRef }, stablecoin: {} },
  routing: {
    card: 'stripe',
    konbini: 'komoju',
    bank_transfer: 'komoju',
    paypay: 'komoju',
    rakuten_pay: 'komoju',
    apple_pay: 'stripe',
    jpyc: 'stablecoin',
    usdc: 'stablecoin',
  },
  stablecoins: {
    JPYC: { chains: ['ethereum'], receiver: '0x…' },
    USDC: { chains: ['ethereum', 'near'], receiver: { ethereum: '0x…', near: 'shop.near' } },
  },
  identity: { issuer, jwksUrl }, // optional. Seams Auth, or the shop's own login
};
```

A method with no route does not appear. A merchant with only Stripe sets only Stripe routes.
A stablecoin method appears only when the app also installs the rail's browser half.

Browser, without stablecoins:

```ts
import { createSeamsAuth } from '@seams/auth/client';
import { createCheckout } from '@seams/checkout/client';

const auth = createSeamsAuth({ accountOrigin, publishableKey });
const checkout = createCheckout({ identity: auth, checkoutOrigin, publishableKey });
const result = await checkout.open({
  clientToken: order.clientToken,
  layout: 'list',                   // 'list' | 'accordion' | 'tabs'
  methods: ['card', 'paypay', 'konbini'], // order and subset, optional
  signIn: 'offer',                  // 'offer' | 'off'. A guest can always pay (D9)
  theme: { accent: '#2b7a52', radius: 12, buttonHeight: 48, fontFamily: 'Noto Sans JP' },
  locale: 'ja',
});
// result.kind: 'paid' | 'pending' | 'cancelled' | 'failed'
// 'pending' is a konbini or bank transfer voucher. The webhook decides the end.
```

The identity interface belongs to the checkout:

```ts
type CheckoutIdentity = {
  token(): Promise<string | null>;                  // a login token, or null for a guest
  signIn(stage: StageHost): Promise<string | null>; // sign-in as a stage of the checkout dialog
  prove?(request: { audience: 'checkout'; challenge: string }): Promise<IdentityProof>;
};
```

- **No identity.** `createCheckout({ checkoutOrigin, publishableKey })` is a guest-only
  checkout.
- **Seams Auth.** The object from `createSeamsAuth` satisfies the interface. A type test in the
  checkout proves this, so neither package imports the other.
- **The shop's own login.** The shop gives its own object, and its own `issuer` and `jwksUrl`
  on the server. Saved methods and order history then belong to the subject of that token.
- **One-tap payment needs `prove`.** The checkout Worker puts the order ID into a challenge.
  The customer approves with a passkey for the audience `checkout` (Refactor 251, its
  Section 4). Only Seams Auth gives `prove` now.

Browser, with stablecoins:

```ts
import { createMpcWallet } from '@seams/mpc-wallet/client';
import { walletConnect } from '@seams/wallet-connect/client';
import { stablecoinPayments } from '@seams/checkout/stablecoin';

const mpcWallet = createMpcWallet({ auth, chains: ['ethereum', 'near'] });
const checkout = createCheckout({
  identity: auth,
  checkoutOrigin,
  publishableKey,
  rails: [
    stablecoinPayments({ mpcWallet, connectors: walletConnect(), tokens: ['JPYC', 'USDC'] }),
  ],
});
```

A shop that wants only existing wallets omits `mpcWallet` and installs only
`@seams/wallet-connect`. Then the app loads no MPC code. A shop that wants only the MPC wallet
omits `connectors`.

- **`modal`.** The checkout dialog opens with the checkout frame.
- **`inline`.** The checkout frame mounts into an element of the developer's page
  (`checkout.mount(element, options)`).
- **`headless`.** The developer reads `checkout.methods`, draws its own list, vouchers and
  status, and calls `checkout.select(method)` and `checkout.pay()`. For a card, it mounts the
  small Seams card frame (`checkout.mountCardFrame(element)`), which holds only the provider's
  card fields. The provider's script still never runs on the developer's page.

One theme object maps to both providers: the checkout frame turns it into a Stripe `appearance`
object and serves a generated KOMOJU theme CSS file from the checkout origin. React gets
`<CheckoutHost>` from `@seams/checkout/react`.

## 3. Payment rails

A rail is one way to move money: Stripe, KOMOJU or a stablecoin transfer. Each rail implements
one server interface in the checkout Worker:

```ts
type PaymentRail = {
  readonly id: string; // 'stripe', 'komoju', 'stablecoin'
  readonly methods: ReadonlySet<CheckoutMethod>;
  readonly events: RailEvents; // a signed webhook, or a poll of `read`
  start(attempt: PaymentAttempt): Promise<RailStart>;
  read(ref: RailPaymentRef): Promise<RailPaymentState>;
  cancel(ref: RailPaymentRef): Promise<RailCancel>;
  refund(ref: RailPaymentRef, amount: MinorUnits): Promise<RailRefund>;
};
```

- **`RailStart` is a union named with `Variant`:** `card_form` (a Stripe client secret or a
  KOMOJU session), `redirect`, `voucher`, `bank_details` and `onchain_quote`. The browser
  switches on the variant, not on the rail. A new rail that uses these variants adds one file
  and no frame change.
- **`RailEvents` is a union of two members.** A webhook rail gives `verify(request)`. A poll
  rail gives an interval, and the Worker calls `read` for each active attempt on a schedule.
  Stripe and KOMOJU are webhook rails. The stablecoin rail is a poll rail.
- **`cancel` and `refund` say what the rail cannot do.** Stripe and KOMOJU can cancel an
  unpaid voucher (U11). A later rail that cannot answers `not_supported`. The stablecoin rail
  answers `manual` for a refund: the merchant sends the tokens back itself.
- **The rails are a list, not a closed type.** The Worker's configuration names the rails that
  it loads. A deployment without stablecoins loads no chain code.

A variant needs a part in the browser that can run it:

| Variant | The browser part | Where it runs |
| --- | --- | --- |
| `card_form` | The provider's card fields | Checkout frame (built in) |
| `redirect` | A redirect and a status screen | Checkout frame (built in) |
| `voucher`, `bank_details` | A Seams screen from the rail's data | Checkout frame (built in) |
| `onchain_quote` | The stablecoin rail's browser half | App page, because it calls the wallet SDKs. For the QR code of D16, the pay page of the checkout origin |

A rail's browser half implements one small interface:

```ts
type RailClient = {
  readonly rail: string;
  options(order: CheckoutOrderView): Promise<readonly RailClientOption[]>; // "Seams wallet", "MetaMask"
  prepare(option: RailClientOption): Promise<RailClientInput>;             // the payer address and chain
  run(start: RailStart, stage: StageHost): Promise<RailHint | null>;       // ask the wallet to pay
};
```

- A method whose variant has no browser part on this page does not appear.
- `prepare` gives the rail the input that it needs before `start`. The server half checks it.
- `run` returns a hint or nothing. The checkout never needs the hint (Section 4).

Server details for every rail:

- **Plain `fetch` clients.** The checkout Worker runs on Cloudflare Workers. Each rail calls
  its provider's REST API through one shared HTTP helper that sets the idempotency header,
  timeouts and error mapping. No provider SDK enters the server bundle.
- **Webhooks.** One route for each webhook rail (`/checkout/webhooks/stripe`,
  `/checkout/webhooks/komoju`). Each checks the signature with WebCrypto before it reads the
  body. Duplicate and late events converge, as in Spec 8. KOMOJU signs no timestamp (U4), so
  the KOMOJU route reads the payment from the API before it changes an attempt.
- **Secret keys.** The merchant's provider keys stay in the checkout Worker, encrypted at rest.
  The checkout accepts only restricted keys where the provider has them (D13). The browser gets
  only a publishable key and a per-payment client secret or session ID.
- **Chain reads.** The stablecoin rail reads the chain through the RPC endpoints of its own
  configuration. It shares no endpoint secret with the wallet servers.

## 4. The stablecoin rail

A stablecoin payment:

1. The customer selects JPYC (JPY order) or USDC (USD order). A token that does not match the
   order currency does not appear (D8).
2. The customer chooses the MPC wallet or a connected wallet such as MetaMask or Rabby (Fact
   F20). The browser half reads the payer address on the chosen chain (`prepare`).
3. The server half issues an onchain quote (`start`): chain, token contract, receiver, exact
   amount in token units, payer address, the block of the quote and the expiry.
4. The customer confirms the transfer (`run`):
   - **MPC wallet.** The dialog moves from the checkout frame to the Wallet confirmer in
     the same modal (Section 6). The customer confirms with a passkey.
   - **Connected wallet.** The connected wallet opens its own window, or the phone wallet opens
     the pay page by QR code (D16). The checkout frame shows a
     wait.
5. The checkout Worker finds the transfer (D11). On each poll it searches the token's transfer
   events from the block of the quote for the payer, the receiver and the exact amount. For a
   signed authorization (D14), it searches the `AuthorizationUsed` event by the quote's nonce.
   With a hint, it reads that transaction first.
6. The Worker accepts the transfer after the required confirmations. JPYC's own counts are a
   start: 32 blocks on Ethereum, 256 on Polygon, 12 on Avalanche and 12 on Kaia (U9).
7. One transfer pays one order. If two open quotes match one transfer, the oldest quote gets
   it. A second use is refused.

- **A closed browser changes nothing.** The Worker finds the transfer without the browser.
  There is no resume step and no stored hash. When the customer returns, the frame reads the
  order status.
- **A transfer after the expiry** is an `unexpected_payment` (Section 5). The merchant refunds
  it or accepts it by hand.
- **NEAR.** Plain RPC cannot search by account (U13). While a NEAR quote is open, the Worker
  reads each final block from an indexer and filters the USDC `ft_transfer` events for the
  payer, the receiver and the amount. It confirms a match with `EXPERIMENTAL_tx_status` on RPC.
- **Signed authorizations (D14).** Both tokens support them on their EVM chains (U8). The
  customer signs an authorization whose nonce comes from the quote ID. Then the transfer names
  its order, the match of step 5 is exact, and a relayer can pay the gas. The authorization
  cannot run after the quote expires.

The QR code for an external wallet (D16). Nothing of it is built or tested:

- **Why.** The connectors find only wallets of the same browser, by EIP-6963 (Fact F20, and
  read in `packages/wallet-connect/src/externalEvm` on 2026-11-29). A customer on a computer
  with a wallet on the phone cannot pay without it. A customer on a phone needs no QR code: the
  same link is a button that opens the wallet.
- **What the customer does.** The customer selects the wallet in the checkout frame. For
  MetaMask, the QR code is MetaMask's own link, so a scan with the phone camera opens the page
  in the MetaMask app. For another wallet, the QR code is the plain link, and the customer scans
  it inside the wallet. The customer connects and approves the exact amount. The frame on the
  computer waits for the rail event.
- **The pay page** is a second document of the checkout origin. It is a page of its own, never
  in a frame (`frame-ancestors 'none'`). Its policy names no provider host, so no Stripe or
  KOMOJU script runs where the phone wallet injects its provider. It uses the rail's browser
  half with the wallet connectors only.
- **The link holds a handoff token, not the client token.** MetaMask's link passes the URL to
  MetaMask's site when the app is not installed. So the token is for one order, valid for some
  minutes, and ends when the customer selects another method. It shows the shop name and the
  amount. It can only ask for an onchain quote. It cannot read the email address or the order
  lines, start another method, or sign the customer in.
- **The payer** comes from the wallet on the pay page (`prepare`). The quote, the transfer
  search and the expiry are those of the steps above. If a second wallet connects, the first
  quote is cancelled, and a transfer for it is an `unexpected_payment`.
- **EVM chains only** at first. The connectors have one NEAR wallet, and nobody checked its
  phone app.
- The frame needs a QR code library or its own small encoder. No file of the wallet is copied.

The MPC wallet as a funded wallet:

- It is for a customer who keeps tokens in a Seams wallet, as Stripe Link keeps a card. The
  customer funds the wallet once, at its address, and then pays each order in one tap.
- A signed-in customer with a wallet sees "Pay with Seams wallet" and the balance first in the
  list of wallets.
- If the balance is too low, that option is off. The customer connects another wallet, or
  funds the Seams wallet first.

## 5. Order and attempt states

One order has one or more payment attempts. Only one attempt can be active. The two have
separate states.

A payment attempt:

```mermaid
stateDiagram-v2
    [*] --> created
    created --> requires_action: 3-D Secure or wallet app
    created --> pending_offline: voucher or bank details issued
    created --> awaiting_chain: onchain quote issued
    created --> succeeded
    created --> failed: declined
    created --> cancelled: customer changed the method
    created --> expired: deadline passed
    requires_action --> succeeded
    requires_action --> failed
    requires_action --> cancelled
    requires_action --> expired: deadline passed
    requires_action --> created: 3-D Secure refused
    pending_offline --> succeeded: rail event
    pending_offline --> failed
    pending_offline --> cancelled: customer changed the method
    pending_offline --> expired: deadline passed
    awaiting_chain --> succeeded: transfer confirmed
    awaiting_chain --> cancelled: customer changed the method
    awaiting_chain --> expired: quote expired
```

Slice 2 added four moves to the first diagram: a `created` attempt and an `awaiting_chain`
attempt can be `cancelled`, and a `created` or a `requires_action` attempt can be `expired`.
Without them, a change of method or a deadline leaves an attempt active for ever. The review of
2026-11-29 added two more: a refused 3-D Secure check goes back to `created`, where the same
payment takes another card, and a payment that the provider ends as failed is `failed`.

- **A declined card does not end a Stripe or KOMOJU card attempt.** Both providers let the
  customer try again in the same PaymentIntent or session. The attempt stays `created` and
  keeps the refusal. It becomes `failed` when the rail call itself fails, or when the amount
  paid is not the order amount.
- **Each attempt has a deadline.** A card attempt ends 15 minutes after the order's expiry, so
  a 3-D Secure challenge in flight can still finish. An active attempt keeps its order `open`
  until then. The order accepts no new attempt after its expiry.

An order:

```mermaid
stateDiagram-v2
    [*] --> open
    open --> paid: one attempt succeeded
    open --> expired
    open --> cancelled
    paid --> partially_refunded
    paid --> refunded
    partially_refunded --> refunded
```

- **The order state comes from the attempts and the refunds.** One function computes it. No
  other code sets it.
- **Amounts** are integer minor units with an explicit currency (Fact F5). JPY has no minor
  unit. Token amounts are integer token units with the token's decimals.
- **Before a rail call,** the checkout Worker stores the attempt's operation identity. A retry
  uses the provider's idempotency key, or looks up the provider payment by the Seams reference
  (Unknown U4).
- **Only a rail event moves an attempt to `succeeded`:** a verified webhook or a confirmed
  transfer. A browser result is a hint. A closed window proves nothing (Spec 7).
- **An attempt and its order change in one statement.** The database stores an attempt only for
  an order that is open, not cancelled and not past its expiry, and an order expires or is
  cancelled only while it has no active or paid attempt. One unique index covers both kinds.
- **The customer's own frame can ask the provider.** A read of the session with `refresh`, or a
  full read, reads the payment of the active attempt. A refusal or the end of a payment then shows
  before its webhook. For money that arrived, the session only says `received`, and the frame
  waits for the webhook.
- **A change of method cancels the old attempt.** The Worker calls the rail's `cancel`. When the
  provider gives no answer, the schedule cancels the payment again. A
  voucher that the rail cannot cancel stays payable. At Stripe, a bank transfer that arrives
  after the cancel goes to the customer's cash balance (U11). The Stripe rail reports it as an
  unexpected payment.
- **An unexpected payment.** Money can arrive when the order does not wait for it:
  - a konbini voucher is paid after the customer paid by card
  - a transfer is confirmed after its quote expired
  - a bank transfer has the wrong amount
  - a payment arrives for an expired or cancelled order

  The Worker records the payment, sets the order's `needs_review` mark and sends
  `order.unexpected_payment`. The merchant refunds it or accepts it. No such payment is lost,
  and none changes the order state alone.
  Money that waits in a payment for the rest of a transfer, or in the balance of the provider's
  customer, has one record for each place. A larger part of the transfer, or a newer report of the
  balance, replaces it. A report of a part counts only while its payment is open. The operator ends
  a review with the version that they read, so a newer cause keeps it open.
- **A refund whose result is not sure** stays `pending` and keeps its amount: a call with no
  answer, with a fault of the provider, or with a refusal after another call. It ends as `failed`
  only when the one call was refused, or when the provider has no such refund after the life of
  the idempotency key. A refund event only names the refund: the Worker reads its state.
- **A refund that comes back.** A bank can give back the money of a complete refund. The refund
  is then `failed`, the order has `needs_review`, and the merchant gets `order.refund_failed`. A
  refund that the provider made after all becomes `succeeded` in the same way.
- **A dispute** from a rail sets the order's `disputed` mark and sends `order.disputed`.
- A konbini or bank order keeps its stock reservation until `expired`. The merchant chooses the
  deadline within the provider's limits.
- Each state change sends one signed event to the merchant: `order.paid`, `order.pending`,
  `order.expired`, `order.cancelled`, `order.refunded`, `order.refund_failed`,
  `order.unexpected_payment`, `order.disputed`. Delivery retries until the merchant answers 2xx,
  for 30 days.
  A delivery claims the event first, so two requests do not send it twice at the same time.

## 6. Shared code: the stage dialog

Today the wallet owns the overlay that moves from the app's review card to the Wallet iframe in
one modal (Fact F1). The checkout needs the same dialog, the auth core of Refactor 251 needs it
for sign-in, and the stablecoin rail needs the checkout and the Wallet confirmer in one
modal. The repo rules allow one copy of that code.

- Refactor 251 (its Slice 3) writes a new stage dialog in `@seams-internal/frame-kit`, with the
  frame transport and the message checks (expected origin, window, request and surface
  instance). A stage is one frame or one app element. The dialog moves between stages.
- The new auth core and the checkout use it. The checkout adds no dialog of its own. The
  wallet's old overlay goes away in the audit of Refactor 251.
- The dialog is a `StageHost`. The account iframe can show a stage in a `StageHost` that the
  caller gives. The checkout passes its dialog. So the checkout frame moves to sign-in or to
  the Wallet confirmer in the same modal.
- The checkout frame gets `allow="payment"` for Apple Pay and Google Pay. The account iframe
  does not need it (Fact F2), because no provider runs in the account origin.

## 7. The checkout frame

- **Origin.** A static document `checkout-service/index.html` in the `@seams/host` build,
  served from `checkoutOrigin`. A local run serves it on its own port.
- **CSP.** `script-src` allows only the checkout origin, Stripe.js and KOMOJU Fields.
  `frame-src` and `connect-src` allow only the providers' hosts and the checkout Worker.
  `frame-ancestors` lists the project's allowed origins. No analytics and no other third-party
  script. This is the basis of the written PCI statement for merchants (Fact F12).
- **Lazy provider scripts.** Stripe.js loads only when a Stripe method is selected or Apple Pay
  is enabled. KOMOJU Fields load only for a KOMOJU card. A redirect method or a stablecoin
  loads no provider script.
- **Apple Pay and Google Pay.** The Console registers the merchant's domains and the checkout
  origin with Stripe (Fact F15).
- **Accessibility and language.** Labels, errors and vouchers are Seams text in English and
  Japanese. The Stripe and KOMOJU fields get the same `locale`.

## 8. Slices

Each slice ships alone and keeps the invariants of Section 9.

- **Slice 0: checks and accounts.** U1 to U13 have answers from public documentation
  (2026-11-18), and U14 in part (2026-11-29). Tasks T1 to T20 remain: the test accounts, the
  owner's decisions, the legal review, the tests and the questions to the providers (Remaining
  Slice 0 tasks). No code.
- **Slice 1: the stage dialog.** Built as Refactor 251 Slice 3 (Section 6) on 2026-11-27, in
  `packages/frame-kit`. The checkout can start now. The frame transport gives `payment` to the
  checkout frame's origin when its spec asks for it.
- **Slice 2: the checkout package and server.** `packages/checkout` with its `/client` and
  `/server` paths, the checkout Worker as a service of `@seams/host`, its D1 database and
  migrations, the order
  and attempt tables with the one function that computes the order state, the rail interface,
  the Stripe and KOMOJU rails for cards, both webhook routes and the merchant events. Tests use
  rail fakes. A sandbox test runs one real test payment at each provider.

  Built on 2026-11-28 on `dev`, not released or deployed. The parts:
  - **The package.** `packages/checkout` is `@seams/checkout`, with the path `/server`
    (`createCheckoutServer`, `verifyOrderEvent`). `/client` comes with the frame in Slice 3.
    Its build refuses a bundled module that is not its own source or a listed pure helper.
  - **The Worker.** `createCheckoutWorker` in `src/worker` takes the database, the list of
    rails, its own keys and the credential checks. Its routes: `POST /checkout/orders`,
    `GET /checkout/orders/{id}`, `POST /checkout/orders/{id}/cancel` (secret key),
    `GET /checkout/session` and `POST /checkout/attempts` (client token, publishable key and
    the embedding origin), `POST /checkout/webhooks/{rail}/{project}` (provider signature),
    and `PUT /checkout/projects/{project}` with `/rails/{rail}` (operator). The frame document
    and these routes have one origin, so the frame needs no CORS.
  - **The database.** `migrations/0001_checkout_orders.sql`: projects, rail accounts, orders,
    attempts, unexpected payments and events. A unique index allows one active attempt for
    each order, and one provider payment for each attempt.
  - **The order state.** `computeOrderState` in `src/shared/orderState.ts`. `settleOrder` calls
    it before each read and write and stores the result with its event.
  - **The rails.** `PaymentRail` and `RailModule` in `src/worker/rails/rail.ts`, with the
    shared HTTP helper. The Stripe rail makes a card-only PaymentIntent and accepts only a
    restricted key. The KOMOJU rail makes a card-only session. A webhook is a signal: after
    the signature check, the Worker reads the payment from the provider and applies that
    state. So duplicates, late events and a replayed KOMOJU event converge.
  - **The keys.** Each rail has its own encryption key (AES-256-GCM). A sealed value is bound
    to its project and rail. The client token is the order ID with a MAC, so the Worker stores
    no token.
  - **The merchant events:** `order.paid`, `order.expired`, `order.cancelled` and
    `order.unexpected_payment`, signed as `t=<seconds>,v1=<hex>` in the `seams-signature`
    header. Each has one cause, so a repeat adds no second event. Delivery repeats until a 2xx
    answer, for 30 days, with a wait that doubles from 30 seconds to one hour. `order.pending` comes with
    the vouchers in Slice 4, and `order.refunded` and `order.disputed` in Slice 9.
  - **Tests:** `pnpm -C tests test:checkout`, 62 cases in `tests/checkout`. They run the Worker
    over a local D1 database with a fake rail, and each real rail against a fake provider API.
  - **Stripe API version.** The rail uses `2026-11-18.endive` and
    `allowed_payment_method_types`, because Stripe's changelog says that
    `payment_method_types` is refused from `2026-09-30.endive`. Nobody ran this against Stripe.
  - **Waits for the owner (T1):** the sandbox test with one real test payment at each
    provider. It checks the Stripe parameter above, KOMOJU's `total` against the order amount
    (the default tax differs between KOMOJU API versions) and the KOMOJU 3-D Secure dialog.
  - **Built on 2026-11-29 (Slice 10):** a service entry that builds the Worker and
    its schedule, checkout scopes in the project credentials (the `credentials` port of the
    Worker is the adapter), and the operator's credential for the project routes.
- **Slice 3: the checkout frame with cards, for guests.** `checkoutOrigin`, the frame document,
  its CSP, `checkout.open` in `modal` and `inline`, the Seams method list, the Stripe Payment
  Element (card only), KOMOJU Fields, the theme mapping, 3-D Secure and the receipt. A new
  example shop in `examples/` shows both providers in one page.

  Built on 2026-11-28 on `dev`, not released or deployed. The parts:
  - **The page SDK.** `@seams/checkout/client`: `createCheckout({ checkoutOrigin,
    publishableKey })`, `checkout.open(options)` for the dialog and `checkout.mount(element,
    options)` for the page. The function says the presentation, so the options have no
    `presentation` field. `open` settles when the dialog closes. `mount` settles when the
    payment is complete or pending, or when the order cannot be paid.
  - **The frame.** `src/frame`: a static document and one script. It reads the order with the
    client token, draws the Seams method list in the layouts `list`, `accordion` and `tabs`,
    asks a guest for the email address, mounts the provider's card fields, waits for the rail
    event and shows the receipt. English and Japanese. The frame's styles are a constructed
    stylesheet.
  - **The protocol** between the page and the frame is `seams-checkout` version 1, over the
    frame kit's port. The frame loads a new document when a provider sends the customer back to
    `/return`. The SDK connects again and sends the same checkout.
  - **Who can embed the frame.** The frame gives the Worker the origin of the page that embeds
    it. The Worker checks it against the project of the publishable key. The
    `frame-ancestors` directive of the document's policy names the same origins.
  - **The policy.** `checkoutFrameCsp`: scripts only from the checkout origin, `js.stripe.com`
    and `multipay.komoju.com`. `style-src` has `'unsafe-inline'`, because KOMOJU's script adds
    a style element to the document.
  - **Stripe.** The Payment Element with cards only (D5), from
    `https://js.stripe.com/endive/stripe.js`. 3-D Secure opens in Stripe's own frame
    (`redirect: 'if_required'`).
  - **KOMOJU.** `<komoju-fields>` in session mode. Its pay button is always on (U3). After a
    success, KOMOJU sends the frame to `/return`.
  - **The theme.** One object: `accent`, `radius`, `buttonHeight`, `fontFamily`. It becomes
    CSS variables of the frame, a Stripe `appearance` object and a KOMOJU theme. A value of
    another form is dropped. The checkout loads no font file. KOMOJU Fields have variables for
    colours only (read from `multipay.komoju.com/static/shared.css` on 2026-11-28); the radius
    and the font are overrides of KOMOJU's own rules. The fields take the theme as a
    stylesheet URL, and the frame gives it as a `data:` URL, so the checkout origin serves no
    theme file.
  - **The project's theme (2026-11-30).** The project configuration can have a `theme`. The
    Worker refuses a value of another form there, and each read of the order gives the frame
    this theme, also for a closed or paid order. The frame puts the page's theme of
    `checkout.open` on top of it, value by value, in the dialog, the page and headless mode.
  - **The example shop:** `examples/checkout-shop`. `pnpm -C examples/checkout-shop dev` runs
    the shop and the checkout origin on this computer, with the merchant's test keys from the
    environment. With only cards, one project routes the card to one provider (`CARD_RAIL`).
    Slice 4 adds the methods that put both providers into one page.
  - **Tests:** 24 browser cases in `tests/checkout`, in Chromium and WebKit (Firefox runs in
    CI). They run the real frame, with its real policy, against the Worker and a fake Stripe.js
    and fake KOMOJU Fields. The policy test fails when the document allows another script host.
  - **Checked by hand on 2026-11-28:** the example shop in a browser, without provider keys.
    The dialog opens, the frame reads the order under its policy and shows that no method is
    available.
  - **Not checked (waits for T1):** the real Stripe.js and the real KOMOJU Fields in the frame,
    under the policy. KOMOJU's 3-D Secure dialog host is not documented, so `frame-src` can
    need one more host.
  - **Built on 2026-11-29 (Slice 10):** the build of `checkout-service/index.html`
    with the frame script, and the response header with the policy for the project's origins.
- **Slice 4: konbini, bank transfer and PayPay.** The voucher and bank screens, the
  `pending_offline` state, deadlines, expiry and stock release, the cancel on a change of
  method and the unexpected payment. PayPay through both providers, so that a merchant can
  route it either way.

  Built on 2026-11-28 on `dev`, not released or deployed. The parts:
  - **Both rails take each method,** so a merchant routes konbini, bank transfer and PayPay
    either way. The server confirms the payment: at Stripe with `confirm=true` on the
    PaymentIntent, at KOMOJU with `POST /payments` and the secret key (U2). The browser gets a
    `voucher`, `bank_details` or `redirect` start and needs no provider script.
  - **Customer details.** A rail names the fields that its provider needs, and the frame draws
    them: Stripe konbini and bank transfer need a name and an email address; KOMOJU konbini
    needs the store and an email address; KOMOJU bank transfer needs the names, their
    katakana, an email address and a phone number.
  - **Limits.** Each of these methods takes yen only, inside the provider's limits
    (`accepts`). A method that cannot take an order does not appear.
  - **`pending_offline` and deadlines.** The project's `voucherDays` (1 to 60, default 3) sets
    how long a voucher is payable. The attempt ends two hours after the provider's deadline,
    because a store can take a voucher a short time after it. The order stays `open` until
    then, and the merchant gets `order.pending` at the issue and `order.expired` at the end,
    which releases the stock. A Stripe bank transfer has no deadline of its own, so it ends
    15 minutes after the order's expiry.
  - **A change of method** cancels the voucher or the wallet payment at the provider. Money
    for an attempt that is not active is an unexpected payment.
  - **Money that paid no payment.** A rail can report `unmatched_funds`. The Stripe rail makes
    one customer for each bank transfer attempt, so Stripe's bank account names the attempt.
    When `cash_balance.funds_available` comes, the rail reports the balance for that attempt:
    a transfer after a cancel, or the rest of a transfer that was too large.
  - **The frame.** Card fields open when the card is selected. Each other method starts only
    when the customer selects the pay button, because a start issues a voucher. The voucher
    and the bank details are Seams screens, with a link to the provider's page where one
    exists. KOMOJU says not to show the 7-Eleven code, so that voucher is KOMOJU's page. A
    wallet opens in a tab of its own from a link, and the frame waits for the rail event. The
    return page in that tab tells the customer to go back to the shop.
  - **The example shop** routes the card to Stripe and the three methods to KOMOJU by default:
    two providers in one page.
  - **Tests:** 132 cases in Chromium and WebKit. New: konbini issued then paid, konbini
    expired, bank transfer, PayPay approve and cancel, PayPay on each rail, a mixed routing
    order, a voucher paid after a card payment, a transfer of the wrong amount and a transfer
    after a cancel.
  - **Not built: the 7-Eleven barcode** (`GET /barcodes/{payment_id}`). The docs do not say
    which payments have one.
  - **Waits for the owner (T1, T6 to T8, T10):** each provider call of this slice in a test
    account. Open facts: whether KOMOJU accepts these `POST /payments` bodies as documented,
    which konbini chains send `confirmation_code`, what KOMOJU does when a customer pays after
    a cancel, and where a Stripe transfer goes after a cancel.
- **Slice 5: returning customers.** The identity interface, `signIn: 'offer'`, the JWKS check
  in the checkout Worker, order history, saved methods per provider and one-tap payment with
  `prove`. Needs the login token of Refactor 251 (its Slices 5 and 6).

  Built on 2026-11-29 on `dev`, not released or deployed, against the auth code of Refactor 251
  Slices 5 and 6 (`dfffea893`):
  - **The identity interface (D4).** `CheckoutIdentity` in `@seams/checkout/client`:
    `token()`, `signIn(stage)` and the optional `prove({ audience: 'checkout', challenge })`.
    `createCheckout({ identity })` takes it. `tests/checkout/identity.typecheck.ts` proves that
    the object of `createSeamsAuth` satisfies it; the test fails when the interface changes.
    Without an identity the checkout loads no login code, and the boundary test still holds.
  - **`signIn: 'offer'`** (the default with an identity). A guest sees a sign-in button in the
    frame. The page runs `identity.signIn` as a stage of the checkout's dialog, and then shows
    the checkout stage again. The frame reads the session again with the new login token. A
    guest can always pay (D9).
  - **The JWKS check in the Worker.** The project's `identity` is `{ issuer, jwksUrl,
    audience, tokenType?, environment? }`. The Worker checks the login token itself (ES256 or
    RS256, the issuer, the audience, the expiry, the `typ` header and the `env` claim), with a
    cached key set. Seams Auth has one audience for all environments of a project, so
    `environment` keeps a test login out of production. So Seams
    Auth (`tokenType: 'seams-login+jwt'`, audience the project ID) and a shop's own login both
    work, and the checkout imports no auth code. A token that is not valid gives a guest.
  - **Order history.** The customer who pays becomes the customer of the order. The merchant can
    name the customer in `createOrder`, and then no other signed-in customer can pay it. `GET
    /checkout/orders?customer=<subject>` (secret key) and `listCustomerOrders` give the
    merchant's server one customer's orders.
  - **Saved methods per provider.** `checkout_customers` keeps the provider customer of each
    subject and rail. The Stripe rail makes a Stripe customer, saves the card only when the
    customer selects "Save this card" (`setup_future_usage: on_session`), and lists the saved
    cards. A card saved at one provider shows only when the card method routes to it. Each
    saved card has its own Stripe customer, and a payment with no consent has none (see the
    review of 2026-11-29 below).
  - **One-tap payment with `prove`.** `POST /checkout/one-tap` gives a challenge for the order
    and the customer. The page asks `identity.prove`, and the frame starts the attempt with the
    saved card and the statement. The Worker checks the statement through the port
    `CheckoutProofCheck`, which the host gives from auth's `verifyProofStatement`, and uses each
    challenge once for five minutes. The rail charges the card only when it belongs to the
    customer. The rail makes the payment first and the Worker stores it. Then `charge` confirms
    it, so a charge with no answer is read and cancelled as each other payment. A 3-D Secure
    check runs in Stripe's frame (`card_action`). A saved card that Stripe charges at once waits
    for its webhook: only a rail event pays an order.
  - **Tests:** 191 cases in Chromium and WebKit. New: the token checks, a guest, the order
    binding, the history, saved cards, one tap (success, a used or expired challenge, another
    customer's proof or card, no login, no proof check), the Stripe customer calls and a
    browser case from sign-in to a one-tap payment.
  - **Not built:** saved methods at KOMOJU (its customer mode is not checked in a test account).
  - **Built on 2026-11-30: the customer's orders in the frame**, placement A of a mock that the
    owner chose. "Your orders" on the line "Signed in as …" opens a screen of its own: the
    customer's orders at this shop, newest first, ten at a time, with the state and the amount.
    "Show the voucher" (or the bank details) shows a payment that waits again, with a way back.
    The frame route `GET /checkout/customer-orders` (client token, publishable key and login
    token) lists the orders whose customer is the signed-in subject: paid and refunded orders,
    and an open order with a voucher or bank details that wait. The order of the frame is not
    in it, and a guest gets `unauthorized`. An order gets its customer when the customer pays
    it, or when the merchant names the customer in `createOrder`, so a voucher shows only on an
    order that the merchant named. The browser routes now refuse a path below them.
    Tests: two Worker cases (the filter, the voucher, the frame's own order, another customer, a
    guest, an order of another customer, a voucher that lapsed, the pages) and one browser case
    in Chromium and WebKit. Each of nine faults fails one of them. One fault (no filter in the
    query) first passed, because no case had a cancelled order of the customer; the case now
    has one.
  - **Fresh review of both (2026-11-30)** by a reviewer who got the code and the properties, not
    the conclusions. No charge without a proof for the order's challenge, and no double charge.
    Fixed: an order whose voucher lapsed, or that the merchant cancelled, between the query and
    the read showed as "Paid"; after a failed 3-D Secure check of one tap the selected card
    fields did not come back; a refused approval over a waiting voucher stopped its poll; the
    list ignored that a login of another customer of the order is a guest; the focus went to
    the page under "Show older orders"; four texts; a loose check of `savedCards`; a second
    passkey prompt while a payment is at the provider. Open: the 3-D Secure size above, and
    "Back to your orders" reads the list again from its first page.
  - **Built on 2026-11-30: one tap in headless mode.** `ready.savedCards` has the signed-in
    customer's cards that pay in one tap, and `payWithSaved(card)` pays with one: the frame asks
    the page for the proof, as the dialog does (`pageQuestions` in `frame/context.ts` now serves
    both), and starts the attempt with the saved card. The list is empty when the identity has
    no `prove`. Nothing changes before the customer approves: without the approval the page gets
    `not_approved`, and a selected method or a voucher stays. The start then ends the payment of
    the selected method, whose part shows again after each end without a payment (a refusal, a
    failed 3-D Secure check, a later refusal). While a payment is at the provider, a second one
    tap is `order_not_open`. A card that the list did not name is `no_method`. After a start
    with no answer, the frame reads the order: a payment in flight is waited for, and a new
    refusal is `declined`. Not checked (T1): the 3-D Secure check of real Stripe in a headless
    frame, whose height follows its content. Tests: three browser cases in Chromium and WebKit,
    and protocol cases for `pay_saved` and `savedCards`. Each of six faults fails one of them.
- **Slice 6: the stablecoin rail.** Both halves, with the MPC wallet and the wallet connectors:
  the onchain quote, the move to the Wallet confirmer, the transfer search and the poll. JPYC
  on Ethereum and USDC on Ethereum and NEAR (Fact F7), with the relayer of D14. Build it
  against the API of Refactor 251 Release B, so that it needs no second change.
  The external wallet flow also has the pay page and the QR code of D16, and no relayer. Only
  that QR code waits for T20. The owner chose on 2026-11-29 to wait for Release B with both flows,
  although `@seams/wallet-connect` uses no auth code. So the slice is not split.
- **Slice 7: the other KOMOJU methods.** Rakuten Pay, Merpay, au PAY, d払い, Paidy and Pay-easy
  as redirect methods (Unknown U2).

  Built on 2026-11-28 on `dev`, not released or deployed. The KOMOJU rail takes six more
  methods, and the Stripe rail refuses a route for them:
  - **Rakuten Pay, Merpay, au PAY and d払い** are redirect methods. The server starts each with
    only its type (`rakutenpay`, `merpay`, `aupay`, `docomo`), and the frame opens the wallet
    in a tab of its own, as for PayPay.
  - **Paidy** is a redirect method that also needs the customer's name.
  - **Pay-easy** waits in `pending_offline`, as konbini does. The API gives no code that a
    Seams screen can show without a bank's own numbers, so the voucher shows the amount and
    the deadline and links to KOMOJU's page.
  - **Limits** follow KOMOJU's table: Rakuten Pay from ¥100, Pay-easy to ¥999,999, Merpay and
    Paidy to ¥1,000,000.
  - **Waits for the owner (T1, T7):** the `type` of d払い. The docs do not name it. `docomo` is
    the type whose answer has a `redirect_url`; `japan_mobile` with the brand `docomo` is
    carrier billing. `GET /payment_methods` in the test account shows the right one.
- **Slice 8: Apple Pay and Google Pay.** The Stripe Express Checkout Element in the frame,
  domain registration and the `allow="payment"` chain.

  Built on 2026-11-28 on `dev`, not released or deployed:
  - **The methods `apple_pay` and `google_pay`** on the Stripe rail. Each has a card
    PaymentIntent. The browser gets a `wallet_button` start, and the frame mounts the Stripe
    Express Checkout Element with only that wallet. Its button replaces the Seams pay button
    and opens the sheet of the device. A refused payment can be tried again, as a declined
    card can.
  - **The `allow="payment"` chain.** The page SDK makes the checkout frame with the payment
    permission for the checkout origin only. Stripe's own frames inside it set their own.
  - **A browser with no such wallet.** The element reports that no button shows, and the
    frame says that the wallet is not available and keeps the other methods.
  - **Domain registration.** `POST /checkout/projects/{project}/wallet-domains` registers a
    domain at each connected rail that needs it (`registerWalletDomain`). The Stripe rail calls
    `POST /v1/payment_method_domains`. The merchant registers the checkout origin, and Stripe
    says that a frame needs the domain that the frame loads (Fact F15).
  - **Tests:** the wallet button, the approval, the hidden pay button, the missing wallet, the
    `allow` attribute and the registration call.
  - **Waits for the owner (T1):** a real Apple Pay sheet. It needs Safari 17 or later, a
    registered domain and a device with a card, so no test here runs it. The restricted key
    also needs write access to payment method domains.
- **Slice 9: headless mode, refunds and disputes.** `checkout.methods`, `select`, `pay`,
  `mountCardFrame`, server refunds (full and partial) through the rail of the payment, and the
  dispute event.

  Built on 2026-11-28 and 2026-11-29 on `dev`, not released or deployed.

  Headless mode:
  - **`checkout.headless(element, options)`** in place of the provisional `checkout.methods`,
    `select`, `pay` and `mountCardFrame`. It returns `ready` (the order and its methods),
    `select(method, details)`, `pay()`, `on(listener)`, `result` and `unmount()`. The page
    draws the list, the vouchers and the status from these.
  - **The frame stays.** The element holds a checkout frame in the presentation `headless`,
    which shows only the provider's card fields or wallet button and makes each call to the
    Worker. So the provider's script never runs on the page, and the frame's policy applies.
  - **Events:** `next_step` (a voucher, bank details or a wallet link, as data), `status`, and
    `error` with a code (`declined`, `wallet_unavailable`, `no_method` or a Worker code such as
    `details_required`) and the provider's text. The frame accepts only known customer
    fields from the page.
  - **Tests:** a card paid from the page's own button, a declined card and a second card, and
    konbini with a missing detail and then a voucher.

  Refunds and disputes:
  - **Refunds.** `POST /checkout/orders/{id}/refunds` and `refundOrder` of
    `@seams/checkout/server`: all of a paid order, or `amount`. The refund goes through the
    rail of the payment (`refund` of the rail interface). A refund row is stored before the
    rail call. A pending refund keeps its amount, so two refunds cannot send back more than
    was paid. Each refund has the merchant's own `reference`. A repeat with the same reference
    is the same refund and uses the same ID at the provider, also after no answer.
  - **Order states.** `computeOrderState` moves a paid order to `partially_refunded` and
    `refunded` from the complete refunds. Each complete refund sends `order.refunded` once.
  - **What a rail cannot do.** Stripe refunds each method; a konbini or bank transfer refund
    stays pending until the customer gives bank details, and `refund.updated` or
    `refund.failed` completes it. KOMOJU refunds cards and wallets. For konbini, bank transfer
    and Pay-easy, KOMOJU has only a manual refund request with the customer's bank account, so
    the rail answers `not_supported` and the merchant asks for it in KOMOJU's dashboard.
  - **Disputes.** Stripe's `charge.dispute.created` and KOMOJU's `chargeback_request.*` set the
    order's `disputed` mark and send `order.disputed` once for each dispute. KOMOJU sends
    these events only with its Chargeback Management feature.
  - **Tests:** refunds (full, partial, too large, pending then complete, failed, no answer and
    retry, not supported) and disputes, in `tests/checkout/refunds.unit.test.ts` and the rail
    tests.
  - **A refund that only the provider can make (2026-11-30).** KOMOJU refunds a konbini, bank
    transfer or Pay-easy payment only by hand, in its dashboard. Each rail names these methods
    (`refundsAtProviderOnly`). The checkout refuses a refund of such a payment before any call,
    and the operator records the refund that the provider made:
    `POST /checkout/projects/{project}/orders/{order}/provider-refunds` with the provider's refund
    ID and the amount. The record is a complete refund with the reference `provider:<ID>`, so the
    order state changes and the merchant gets `order.refunded`. The ID makes a repeat the same
    record, also two at the same time, and no record goes past what is left. A merchant's own
    reference cannot start with `provider:`. In the Console an editor records it with a passkey,
    on the order's page. The screen follows a mock that the owner has not answered yet.
    A record whose end was lost (a fault between its row and its event) stays pending. It is
    never one for the operator to decide: the provider has no refund of that ID, so a read would
    end it as failed. "Check again" on its row sends the same record, and that ends it.
  - **Fresh review (2026-11-30)** of the settings version, the theme and the record, by a
    reviewer who got the code, not the conclusions. It found seven faults. None counted money
    twice, and no record went past what is left. Each fix has a case that fails without it:
    1. A save of one settings card could make the next save of the other card fail with "Another
       member changed these settings". A card learned the new version only from the read after
       the save. The page now takes the answer of the save at once, and one card saves at a time.
    2. A record whose end was lost could not be ended on any screen, and after a day "Set the
       result" would end it as failed. See above.
    3. A repeat of a refund of a `provider:` reference that had failed answered 200 and counted
       nothing. It is refused.
    4. After a save with no answer, the next save of the same version said that another member
       changed the settings. That can be the lost save, so the text now says that the page
       cannot know.
    5. A storage fault in a save of the settings or of an account was a 400 refusal, so the
       Console took it as sure. Only bad input is a refusal now.
    6. The record of an unpaid order said that the checkout refunds the payment. It now gives the
       order state. A test saved settings with no version.
    7. The README did not say that `provider:` is reserved, and that `order.refunded` can name a
       record.

    Also fixed: a late read that is older than the settings on the page no longer replaces them.
    No case covers it, because each card has its own version check. Unknown until T1: whether
    KOMOJU's `payment.refunded` webhook after a refund in its dashboard changes the paid amount,
    so that the order goes to review; and whether Stripe refunds konbini and bank-transfer
    payments by API (its list of provider-only methods is empty).
  - **Not built: the Worker reading the dashboard refunds itself.** It could read the provider's
    list of refunds. For KOMOJU that is not safe before T1: that KOMOJU keeps the description
    that marks the checkout's own refunds is not proven, and without it each own refund would
    count twice.
- **Slice 10: Console and deployment (seams-monorepo).** Deploy the checkout Worker and origin.
  Connect the provider accounts, set the receiving addresses, edit the routing table and the
  theme, set the merchant webhook URL, view orders, review unexpected payments and refund.

  The Worker's side is built on 2026-11-28 on `dev`, and the Console's side on 2026-11-29 in
  `seams-console`:
  - **Built: the operator routes** that the Console screens call, in `src/worker/operator.ts`.
    Each needs the operator's credential.

    | Route | What it does |
    | --- | --- |
    | `PUT /checkout/projects/{project}` | Sets the routing table, the event URL and `voucherDays`. It names `configVersion`, the version that the operator read (0 at first), and an older one gets `config_outdated`. The first call returns the event secret, once |
    | `PUT /checkout/projects/{project}/rails/{rail}` | Connects a provider account. The rail checks the keys |
    | `GET /checkout/projects/{project}` | The configuration (null before the first `PUT`) and its version, the loaded rails with their methods and webhook URLs, and the public key of each connected account. No provider key |
    | `POST /checkout/projects/{project}/event-secret` | A new event secret, shown once. It replaces the one before at once, also for the events that wait |
    | `GET /checkout/projects/{project}/orders` | The newest 50 orders; `before` is the ID of the last order of the page before, `needsReview=1` filters |
    | `GET /checkout/projects/{project}/orders/{order}` | One order with its unexpected payments, the version of its review and the refunds that only the operator can end |
    | `POST /checkout/projects/{project}/orders/{order}/refunds` | A refund through the rail |
    | `POST /checkout/projects/{project}/orders/{order}/review` | Ends the review that the operator read (`reviewVersion` of the order). The records stay |
    | `POST /checkout/projects/{project}/orders/{order}/refund-result` | Decides a refund that waits for an answer, and that the rail cannot find at the provider |

  - **Built on 2026-11-29: the service in `packages/host`.** `src/checkoutService.ts` builds
    the checkout Worker and the checkout origin from `packages/checkout`, beside the Auth
    Worker. The entry is `src/checkout-worker.ts`, with a D1 binding, a cron trigger each
    minute and the frame script as a static asset (`pnpm -C packages/host build:checkout-origin`).
    A wrangler dry run bundles it: 151 KiB for the Worker, and the frame script is an asset
    of 33 kB beside it.
    - **The project is the Seams environment of the key.** The key store checks a publishable
      key only with its environment, so the page SDK has `environmentId`, as `createSeamsAuth`
      has, and the frame sends it.
    - **The key checks** are those of `packages/host/src/credentials`: the Wallet Console
      binding, or the static configuration of one environment. A secret key needs no scope
      yet, because the key store has no checkout scope.
    - **The operator** calls the project routes with `CHECKOUT_OPERATOR_TOKEN`.
    - **One tap** uses `checkoutProofCheck`, which wraps auth's `verifyProofStatement` for the
      audience `checkout`. So there is one copy of that check.
    - **`frame-ancestors`** comes from `CHECKOUT_FRAME_ANCESTORS`. The key store has no call
      that lists a key's allowed origins, so the policy cannot name each project's origins.
      Each request still checks the embedding page against its project.
    - **The example shop** runs this service with a static key store.
    - **Tests:** `tests/checkout/host-service.unit.test.ts`, with the real key checks, a D1
      database and a real Seams Auth statement.
  - **Built on 2026-11-29: the Console's server part**, in `seams-console` on its `dev`
    (`7e19f3f2`, `d53139d0`; not pushed). `/console/checkout…` calls the operator routes by HTTP,
    so it needs no release of `@seams/host`. A member reads, an editor ends a review and refunds,
    and an administrator of projects connects an account and sets the routing. A refund and each
    change of an account or the routing need fresh step-up. Each change is in the audit log
    without the keys. A lane with no `CHECKOUT_SERVICE_ORIGIN` and `CHECKOUT_OPERATOR_TOKEN` has
    no checkout. The owner sets both at the deploy. The roles are a proposal: the owner can
    change one line for each route.
  - **Built on 2026-11-29: the Console screens**, in `seams-console` on its `dev` (`8ef3a0dc`,
    and `d12289cb` after the review; not pushed), from the mock that the owner accepted: the orders, one order with its payments, review and
    refunds, and the settings with the provider accounts, the methods, the event URL and the
    voucher days. The text is English and Japanese. A deployment shows them with
    `VITE_DASHBOARD_CHECKOUT_ENABLED=true`.
    - **Beyond the mock**, because a screen had a dead end without it: the event secret is shown
      once and can be replaced, the merchant sets the result of a refund that the provider cannot
      find, a pending refund is read again, the webhook URL stands in the dialog that connects an
      account, and the domain for Apple Pay and Google Pay is registered.
    - **A refund that gets no answer** keeps its name and amount in the form, and the fields do not
      change until an answer comes. So the merchant can only send the same refund again, and it is
      made once. A name that the order has is not sent as new.
    - **Each request names the environment of its page.** The Console stores the selected
      environment for all tabs, so another tab can change it. The checkout screens do not read it.
      Since `seams-console` `bb37bd42` no Wallet page reads it: each request goes through
      `fetchWalletConsole` with the scope of its page, the passkey step-up names the scope of the
      request that it serves, and a runtime snapshot goes to the lane of the environment that it
      publishes. `wallet-request-scope.e2e` (2 cases) checks the wallet list and the
      derivation-root page after another tab selects another environment.
    - **A settings save** names the version of the settings that its draft came from. The
      checkout keeps a version for each configuration and changes it only from that version
      (migration `0004`), so it refuses a save after a newer one, also one made while the member
      used the passkey. A new read replaces only a draft that the member did not change. Since
      2026-11-30 the check is in the checkout, and the Console reads nothing before a save.
    - **The passkey code** of the Console moved from the threshold key pages to one file
      (`consoleStepUp.ts`), which both use.
    - **Tests:** `tests/e2e/console/checkout-screens.e2e.test.ts` (6 cases) runs the page, the
      Console's routes, its database and a passkey device in a browser against a stand-in of the
      service. After the fixes below, each screen also ran against the real checkout Worker with
      fake providers: 7 cases of `look/real.spec.ts` and `look/empty.spec.ts` in the handoff tools.
    - **Strictness check (2026-11-29):** 36 faults, each put alone into a copy of `seams-console`
      (`mutui.py` in the handoff tools). Each fault fails a case, and the code with no fault passes.
      Two faults passed the first tests: keys pasted with spaces, and a read of an order that
      answers after a newer read. The test now has a case for each. On 2026-11-30, 6 more faults
      for the scope of the other Wallet pages: each fails a case. One of them first passed: the
      recovery download test compared the headers with `toEqual`, which ignores a missing one.
      For the settings version, 5 faults replace those of the deleted read before a save, and 4
      faults of the checkout's own check fail `operator.unit` or `events.unit`. One Console fault
      first passed (a save that keeps its old version), because the page reads again after a
      save. A case now loses that read.
    - **Fresh review (2026-11-29)** by a reviewer who got the code and the properties to check,
      not the conclusions. It found seven faults. Each fix has a case that fails without it:
      1. A request named the environment that another tab selected last. A secret or the keys of
         a provider could go to another environment.
      2. A save after a new read of the page, for example after a connected account, could undo
         the change of another member.
      3. When the read before a save got no answer, the text said that the change can be made.
      4. After a refund with no answer, a new name in the fields made a second refund.
      5. A reload or a closed tab lost a new event secret with no question.
      6. After a lost answer of a new secret or of the first save, the text said to look on the
         page. No page shows the secret. The text now says to make a new secret.
      7. The audit entry of "Check again" said "Refunded the order". It now says "Asked for a
         refund of the order". The entries of one refund have the same reference.

      The same reviewer then read the fixes. It found one more fault: after a refund with no
      answer, a cancelled passkey or an answer that the page cannot read opened the fields again.
      Now only an answer of the Console or the checkout opens them.

      Not changed, by decision:
      - An audit write that fails after a change gives an error, as in each Console route: a
        change with no audit entry is worse. The member sends the same refund again, or makes a
        new secret.
      - Two members, or two tabs, can make two refunds of one return under two names. The name is
        the merchant's key for one refund, and the checkout keeps the total within the paid amount.
      - The browser's Back button loses a new secret that shows. The dialog covers the page, so
        no other control can. The member then makes a new secret.

      Fixed later (2026-11-30): the open round trip between the read before a save and the save.
      The checkout's `PUT` now names the version that it read, as described above.
  - **Not built: the receiving addresses** (Slice 6).
  - **Built on 2026-11-30: the theme editor**, from the mock that the owner accepted. "Look of
    the checkout" on the settings page: the accent colour, the corner radius, the button height
    and the font, with a preview of the frame. "Reset to Seams default" saves no theme. Its save
    and the save of the routing form use one form state (`settingsForm.ts`): a changed draft
    moves onto a newer version only when this page made each save up to it, so the two cards
    keep both saves and another member's change is still refused. The sliders use the ranges
    that the checkout accepts (0 to 32 and 36 to 64), which are wider than the mock's.
  - **Waits for Refactor 251:** the publish of `@seams/host` with the checkout service
    (Release B), and a checkout scope in the key store.
  - **Waits for the owner:** the decision D1, the review T4 before a live merchant, a release
    that has the checkout, and the deploy. Nothing was deployed.

### Review of the built slices (2026-11-29)

The session that built the slices reviewed its own code. None of it was released or deployed.
The tests are in `tests/checkout/money-safety.unit.test.ts` and `worker-runtime.unit.test.ts`.
Nine of the eleven faults below were shown by a test that failed before the fix. The first test
of the webhook race did not inject its race, so a mutation of the fix proved the corrected test.
The test of the underpaid transfer was written after its fix.

| Fault | Fix |
| --- | --- |
| The service failed in the Workers runtime: `fetch` was called as a method ("Illegal invocation"). The other tests run in Node and did not show it | One wrapper, and a test that runs the built service in workerd from the order to the merchant's event |
| A stolen login token could charge a saved card with no proof: a new payment had the Stripe customer that holds the card, and its client secret went to the browser | Each saved card has its own Stripe customer. No other payment uses it |
| A one-tap payment became `succeeded` from Stripe's direct answer, against the invariant of Section 9 | It waits for the webhook |
| Money for a payment whose start had no answer was dropped | The event names the payment. A repeat of the request makes the same call with the same idempotency key |
| A one-tap payment with no answer could be charged twice | Each new start finishes the same call first |
| Money was dropped when the attempt changed between the read and the write of a webhook | The Worker reads the attempt again and decides again |
| Two refunds at the same time could send back more than was paid | One SQL statement checks and stores the refund |
| A refund that was sent again after 24 hours could refund twice | The Worker refuses it |
| A repeated webhook reopened a review that the operator had ended | Only a new record opens a review |
| One project with no account stopped the schedule and the events of every project | Each order and each event fails alone |
| An underpaid Stripe bank transfer was not recorded | `payment_intent.partially_funded` is an unexpected payment |

Known limits, not fixed:

- A webhook that never arrives leaves its attempt active. The Worker does not read the payment
  alone, because Section 9 lets only a verified webhook or a confirmed transfer pay an order.
- `cash_balance.funds_available` gives Stripe's balance, not one transfer. Two late transfers
  for one attempt give one record with the sum, and one event each.
- A refund that the provider accepted, and that waits for the customer's bank details, keeps its
  amount until the provider's event.

### Two independent reviews (2026-11-29)

Two reviewers who did not write the code read it, one the Worker and one the browser side. They
proved most of their 50 findings with scripts and browser probes; a few are from code reading,
and the report says which. Each finding is fixed. 58 of the Worker's tests and 41 of the 42 new
browser cases fail on the code before the fixes.

Before the reviews, two more faults came out:

- **The sign-in from the checkout never worked with two published packages.** Each package has
  its own copy of the frame kit, and `connectFrame` refused a frame that the dialog of another
  copy made. The earlier tests used one copy or a fake login. `tests/checkout/real-auth` now
  runs the real auth client, account frame and Auth Worker with the checkout (`576fc240e`).
- **The React path and the test of the packed package were missing**, although this plan and
  Section 10 name them. `@seams/checkout/react` and `pnpm check:packed-checkout` exist now.

The Worker (`f4ee332c7`). The most important faults:

| Fault | Fix |
| --- | --- |
| A thief with the client token started a payment that saves a card. The buyer's frame resumed it, and the buyer's card was saved in the thief's account | Only the customer who started a card payment gets its next step |
| Each KOMOJU konbini and Pay-easy order with a customer fee was refused as a wrong amount | The amount is `total - payment_method_fee` |
| A race added a second payment to a paid order, with no record of the second money | The unique index covers `succeeded`, and one statement checks the order and stores the attempt |
| A race made a cancelled or expired order `paid` | An order ends only while it has no active or paid attempt |
| A voucher was cancelled after 75 minutes when its webhook came before the answer of the start | The answer adds the deadline and the next step to the attempt |
| A guest who selected konbini charged the saved card of a lost one-tap payment, and after 24 hours a second charge was possible | The charge is a call of its own, after the payment is stored |
| A change of method during a start left the first payment open at the provider | The write names the payment that the writer read, and decides again |
| An order was blocked for ever when KOMOJU had ended the payment, or after a change of the account | A cancel of an ended or unknown payment counts as done |
| A merchant that repeated a partial refund refunded twice | The merchant's reference names the refund |
| One request without a credential multiplied the events to the merchants, and one failing merchant delayed all others | Claims, a limit for each project, and no delivery after a refused request |
| A refund event of one project ended a refund of another, and one project could hide an unexpected payment of another | Each event acts on its own project only, and the key of a record has its order |
| A refund that the bank gave back was ignored | `order.refund_failed` and `needs_review` |
| Any holder of the client token could bind the order to an own login | The customer who pays gets the order |

The frame and the page SDK (`630e81f6c`). The most important faults:

| Fault | Fix |
| --- | --- |
| With the real KOMOJU script, a declined card showed nothing, and three clicks made three payments: the script takes over the form that it is in | The fields are in no form. The fake of the tests now behaves as the real script |
| Starts of two methods reached the Worker in another order, two card forms showed, and a ticked box did not decide | One queue of starts, and one generation for each screen and selection |
| A second card that succeeded was shown as the first refusal, and the screen never recovered | A refusal has the provider's ID, and the list follows the order |
| An abandoned 3-D Secure check locked the order | "Use another payment method" on the waiting screens |
| The result was `cancelled` for an order that was paid, pending or charged | The frame reports `submitting` before the provider call. Escape does not close then |
| `open()` waited for ever for a login, for an origin that did not answer, or after a wrong option | Limits of time, and an error for the developer |
| A refused saved card left a dead card form, and a login token that was too old stopped each one-tap payment | The card starts again, and the frame asks the page for a fresh token |
| A customer could not correct a detail, and half an address started a card payment | Seams field errors, and the values stay |
| One network fault ended the checkout as `failed` | "Try again" |
| A screen reader heard nothing, Escape in a Japanese input method closed the checkout, tabs overflowed on a phone, and the theme's font did not reach the texts | Each is fixed |

Also found: **the Console's client could not work in the Workers runtime**, which has no redirect
mode `error`. The first test ran in Node only. The fix has a test in workerd.

Two points were open after these commits (`d618469ce`). The Worker sends an event for 30 days at
most. In the frame kit, the frame answers after the load of its document, so a late `load` event
no longer closes a connection.

### A third review, and a simulator (2026-11-29)

A reviewer who did not write the code read the fixes above and found 12 more faults. A simulator and
a second reading found four more. The simulator, `tests/checkout/interleavings.ts`, runs the
requests, webhooks and schedule ticks of one order in random orders over the real Worker. It loses
answers of the provider, and it checks the rules of the money at the end. It also runs in the tests,
with 1600 seeds. For a check of the
simulator, 11 guards were removed from the code, one at a time. It found 9 of them in 6,400 seeds,
and `races.unit.test.ts` and `money-safety.unit.test.ts` found the other two. No order was paid
twice in 35,000 runs of the reviewer's own simulator and in the runs here.

| Fault | Fix |
| --- | --- |
| A refund whose first answer was lost became `failed` when the repeat was refused. The merchant then refunded a second time | Only the answer to the one call can end it. The Worker reads the refund at the provider |
| A refund that the provider answered with a fault kept its amount for ever | After the life of the idempotency key, the provider's list decides. The operator decides what the rail cannot find (`refund-result`) |
| Two refund events at the same time: the second was lost | An event only names the refund, and a write that was not first decides again |
| A second card that was charged showed "Your card was declined", and the result was `cancelled`, when the webhook of the first refusal was late | The frame reads the refusal at the provider |
| After one declined card, a KOMOJU session that had expired or was cancelled counted as open for ever | The end of the session decides |
| A KOMOJU session older than 24 hours was given to the customer again | Card fields have a deadline of their own |
| One account that cannot be opened stopped the schedule and the events of all merchants | Each part and each item fails alone, the events come first, and each project gets its turn. An attempt of an account that never answers ends after a week |
| In a shop with one method, the frame asked again and again while a payment was in its last step | The list selects nothing, and the frame waits when the provider has the money |
| Headless: after a selection or a refusal nobody followed the order, and a selection alone cancelled a voucher | One slow poll always runs. Over a payment that waits, each method starts at `pay` |
| Money that waits was recorded twice after a late report, and a second transfer of the same amount was not recorded | Each report has its name and time, and a part counts only while its payment is open |
| A voucher whose start had no answer stayed payable after its event named it | The event cancels it |
| A late read of the list replaced the receipt, and a proof that was approved after the customer left charged the card | A read counts only for its own screen, and the exit ends the form |
| One call that hung stopped each later start, or the polls | Each call has a limit of time |
| An order that expired while the merchant cancelled it sent both events (the simulator) | The state change checks the cancel that the writer read |
| After the payment of a transfer ended, the second late report of a part was not recorded | A larger, newer report replaces the first |
| A part of a transfer was recorded beside the balance that already had it (the simulator) | A report of a part counts only when no newer report of the balance exists |
| Two requests of one refund: the first was refused and ended it, and the second sent it all the same (the simulator) | The call is counted only while the refund waits |

A last reviewer read these fixes (`477a8385f`) and found 11 more points, all fixed. No browser probe
of that reviewer ran, so the points about the frame came from reading. The important ones:

| Fault | Fix |
| --- | --- |
| A payment that came while the account gave no answer was never recorded, and the merchant got `order.expired` | A cancel that is too late reads the payment and records it |
| A complete payment after a recorded part was not recorded. The fake gave a part another name than Stripe, so no test could show it | The complete payment replaces the part, and the fake names a part as Stripe does |
| A refund could go out twice at the end of the 23 hours, while a call was on its way | The age counts from the last call too |
| A provider that hangs held the customer for 20 s, and the frame gave up at 20 s | The customer's read waits 5 s for the provider |
| A refund stayed locked when the account could not be read, when its event was lost, or when the rail cannot make it | The operator decides it, a repeat reads it, and it ends |
| A payment that stayed in its last step held the order for ever | It ends after a week, when the provider does not have the money |
| The frame could still show "declined" for a charged card when the provider answered no read | `received` stays true, and no card is submitted while the last refusal is not known |
| Headless: fields of a payment that ended stayed, and one network fault at the start was the end | New fields, and the read is tried again |

Smaller points, also fixed: an unmount during a payment gives `pending`, an inline frame that
answers too late is removed, the review of a refund that came back cannot be ended by an older look,
another login with the same customer name gets no card next step, and a signed-in customer pays the
order of another customer as a guest. Each of the new tests fails on the code before, except one that
only guards against a wrong fix.

Not proven: what KOMOJU calls the customer fee in a real payment, that KOMOJU keeps the description
of a refund (without it the operator decides a lost refund), what KOMOJU answers to the cancel of a
session that ended, and each provider call in a test account (T1).

### What the open work waits for (2026-11-29)

Built and committed on `dev`: Slices 2 to 5 and 7 to 9, and Slice 10 except the deploy. Tests on
2026-11-29, after the last change of `refunds.ts`: `checkout/`, `frame-kit/` and `auth/` of
`tests/playwright.wallet-browser.config.ts` in Chromium and WebKit, 586 cases, 584 passed in 15
minutes. In Chromium: 354 checkout, 20 frame-kit and 92 auth cases. In WebKit: the 100 browser
cases of the checkout and 20 frame-kit cases. The 2 skipped cases are the journey with the real
Auth Worker, which runs only in Chromium. Firefox has not run: it is not installed here, and the
new CI step of Validate Wallet has not run because nothing is pushed. The Console screens:
`checkout-screens.e2e` 6 passed and `shared-account-checkout.e2e` 3 passed in `seams-console`.
The first CI run with the checkout step (Validate wallet `46342147392`, on `61208c1ba`,
2026-11-30) found three faults. Each was a fault of the tests or of CI, not of the checkout:
- A fresh install keeps the checkout's own React 19.2.9 beside the root's 19.1.1, so the React
  test page had two copies of React and rendered nothing. A local install that is older has one
  copy, so it passed here. The page now names one copy, as an app's bundler does.
- Headless Firefox hides the shop's tab while the wallet's tab is in front, and the frame reads
  nothing while it is hidden. The PayPay case now brings the shop's tab to the front, as the
  customer does. This cause is inferred: Firefox does not run on this computer.
- The checkout step takes about 24 minutes in three browsers, and the browser job has 30
  minutes in all. The frame kit and the checkout now have a job of their own, with 40 minutes.

The fixes are in `b4ca2da36`. Validate wallet run 46363063330 on `e20effda5` checked them: all 8
jobs passed, and the frame kit and checkout job ran in Chromium, Firefox and WebKit in 28 of its
40 minutes. The run before it failed at `pnpm -C tests type-check:checkout`, because two record
cases read `event.refund` with the type not narrowed; `e20effda5` fixed that.

On 2026-11-30, after `bb37bd42`: those 9, `wallet-request-scope.e2e` 2 and
`step-up-enrollment.e2e` 1 passed, 13 unit cases passed, and `pnpm check` passed. After the
settings version: 156 checkout unit cases in Chromium, the 9 Console cases, and the 7 cases of
the real Worker in `look/`. After the project theme and its editor: `checkout/`, `frame-kit/`
and `auth/` in Chromium and WebKit, 593 cases, 591 passed and 2 skipped, in 15 minutes; the 7
Console cases of `checkout-screens.e2e`, and `pnpm check` of `seams-console`. After the record of
a provider's refund and the fixes of the second fresh review: the same suites, 598 cases, 595
passed and 2 skipped. One case of the project theme read the Stripe options before the frame made
the card fields; it now waits for them, as the other theme cases do, and passed 6 runs. In
`seams-console`: the 8 cases of `checkout-screens.e2e`, the 3 of `shared-account-checkout.e2e`,
and `pnpm check`. Against the real checkout Worker with fake providers (`look/` in the handoff
tools): 8 cases, with a new one that records a konbini refund through the Console, loses the
answer once, and finds one record, no call to KOMOJU, and the order partially refunded.

| Open item | Waits for |
| --- | --- |
| T1 | The owner: a Stripe Japan and a KOMOJU test account, after the incorporation (deferred on 2026-11-30) |
| T3, the daily budget | The owner: the amount for each merchant and each chain (D14). Blocks the relayer going live, not its code |
| T4, T5 | The owner: the review by a lawyer and a PCI QSA, and the PCI texts, after the incorporation. Block each live merchant |
| T11, the testnet part | A NEAR testnet account with testnet USDC, with Slice 6 (the owner's choice, 2026-11-30) |
| T20 | A person with an iPhone, an Android phone and two wallets. Blocks the QR code of Slice 6 |
| T6 to T10 | T1. Then the provider calls of Slices 2 to 5, 7 and 8 run once in each test account |
| T14 to T19 | The owner sends the questions of [refactor-250-provider-questions.md](handoffs/refactor-250-provider-questions.md) |
| Slice 5, KOMOJU saved methods | T1: KOMOJU's customer mode, checked in a test account |
| Slice 6 | Refactor 251 Release B (the MPC wallet's public API and `@seams/wallet-connect` against auth), a paid NEAR indexer plan or another source (T13, T19), and T20 for the QR code |
| Slice 10, the publish | Refactor 251 Release B: `@seams/host` is published from `packages/host` with the checkout service |
| Slice 10, a checkout scope | The Console: a scope for the checkout routes in the key store, and a call that lists a key's allowed origins for `frame-ancestors` |
| Slice 10, the Console | The owner: the deploy, with `CHECKOUT_SERVICE_ORIGIN`, `CHECKOUT_OPERATOR_TOKEN` and `VITE_DASHBOARD_CHECKOUT_ENABLED`. The role of each route is a proposal, one line for each |
| Section 10, intended behaviours | The journeys run here against fakes, and one runs with the real auth client, account frame and Auth Worker (`tests/checkout/real-auth.browser.test.ts`). A journey file in [Intended Behaviours](intended-behaviours.md) needs the checkout service in the local Wallet system. That system always runs a real Auth Worker. The session of Refactor 251 and 262 changes those scripts now, so the checkout service joins them after it |

## 9. Invariants

- No card number, CVC or expiry date reaches a Seams server, a Seams log or a Seams frame's
  JavaScript. Only provider frames hold them.
- No provider script runs in the account origin or on the merchant's page.
- `@seams/checkout` has no required Seams dependency. Only `@seams/checkout/stablecoin` imports
  the wallet packages. Auth and the wallet packages import nothing from the checkout.
- The checkout origin and the checkout Worker hold no account or wallet secret, open no wallet
  worker, read no account-origin storage and have no binding to the wallet's router roles.
  [Browser workers](browser-workers.md) stays unchanged.
- The wallet servers and the Auth Worker hold no provider key.
- A guest can pay without an account (D9).
- The amount, currency, rail and stablecoin receiver of a payment come from the server.
  The browser cannot change them.
- One active attempt per order. One provider payment per attempt. One transfer pays one order.
- A stablecoin quote has the exact order amount and the payer's address.
- The link of the QR code can only ask for an onchain quote of one order. It reads no email
  address and no order line. No provider script runs on the pay page.
- The relayer sends only for the MPC wallet. An external wallet pays its own gas.
- Only a rail event moves an attempt to `succeeded`: a verified webhook or a confirmed
  transfer. A hint from the browser is never needed and never enough.
- One function computes the order state from the attempts and the refunds.
- Each payment that arrives is recorded. A payment that nobody expected never changes the
  order state alone.
- Seams never holds the merchant's money and never decides which merchant may accept cards.
- No file in `packages/checkout` is a copy of a file in the wallet packages.

## 10. Tests

- Intended behaviours: one journey per method and per rail, in
  [Intended Behaviours](intended-behaviours.md): card success, card decline, 3-D Secure,
  konbini issued then paid, konbini expired, bank transfer, PayPay approve and cancel, a guest
  order, a returning customer's order, a one-tap payment, JPYC paid from the MPC wallet, USDC
  paid from a connected wallet, and a mixed routing order (card on Stripe, konbini on KOMOJU).
- Unexpected payments: a voucher paid after a card payment, a transfer after the quote expired,
  a bank transfer with the wrong amount, and two open quotes that match one transfer.
- A stablecoin payment completes when the browser closes before the transfer confirms and
  sends no hint.
- The QR code (D16): a payment from the pay page completes on the computer, an expired or
  replaced handoff token does nothing, the token reads no email address and starts no card, and
  the policy of the pay page names no provider host.
- A guest-only checkout and a checkout with a shop's own identity load no Seams Auth code.
- Browser tests in Chromium, Firefox and WebKit for the frame, the theme mapping, the move to
  sign-in and to the Wallet confirmer, and keyboard and screen reader use.
- A packed-package test that fails if a path of `@seams/checkout` other than `/stablecoin`
  imports auth or a wallet package, or if one of those imports the checkout.
  `tests/scripts/check-packed-wallet-boundaries.mjs` is the model.
- A type test that the object of `createSeamsAuth` satisfies `CheckoutIdentity`.
- A CSP test that fails if the checkout document allows another script host.
- Webhook tests for bad signatures, duplicates and reordered events.

## 11. Not in this plan

- **A Stripe Connect platform with Seams fees.** It needs Japanese legal advice first, direct
  charges (the merchant stays the merchant of record) and the per-account konbini and PayPay
  reviews. KOMOJU has no confirmed platform product.
- **Saved cards across merchants with a passkey.** It needs the Connect platform (platform
  customers and copied payment methods). It works only for Stripe cards.
- **Authorization now and capture later.** Every card payment is captured at once.
- **Payment to a bare address, or to a QR code of an address.** The checkout then does not know
  the payer, so the transfer cannot name its order. The owner rejected a unique amount for each
  order. A deposit address for each order (a forwarder contract) is the other way. It needs a
  contract, an audit, gas to move each payment, and a refund path for a sender that can be an
  exchange. On 2026-11-29 the owner chose the QR code of D16 in its place.
- **A WalletConnect QR code.** It serves more wallets and adds an outside service. It can come
  later (D16).
- **Conversion between currencies.** A JPY order cannot be paid in USDC (D8).
- **Agent checkout.** Stripe Shared Payment Tokens with the agent grants of Spec 8. Japanese
  availability is not confirmed.
- **Provider fallback for a declined card.** A card cannot move between providers without new
  entry.
- **The module split and the rename.** See
  [Refactor 251](refactor-251-auth-wallet-checkout-modules.md).

## Documents to update when the slices land

- [Spec 7](spec-7-hosted-surfaces-and-provider-boundaries.md): the checkout origin, the stage
  dialog, the messages and the CSP.
- [Spec 8](spec-8-agent-authority-spending-and-payment-rails.md): the shared payment states, and
  why the checkout rails are public (D6).
- [Intended Behaviours](intended-behaviours.md), the README, the doc index and the public docs
  in `apps/docs`.
