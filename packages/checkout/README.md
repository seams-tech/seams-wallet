# Seams Checkout

`@seams/checkout` is a checkout for online shops. A shop accepts cards, konbini, bank transfer
and PayPay through its own Stripe and KOMOJU accounts. Seams never holds the money, and no card
number reaches a Seams server. The plan is
[Refactor 250](../../docs/refactor-250-seams-checkout.md).

The package has no required Seams dependency. All of its code is new: no file is a copy of a
wallet file.

## Where the code runs

| Folder | Runs in | Published as |
| --- | --- | --- |
| `src/client` | The merchant's page | `@seams/checkout/client` |
| `src/react` | The merchant's page, with React 19 | `@seams/checkout/react` |
| `src/frame` | The checkout origin, in a frame | Not a path. The services package builds it |
| `src/server` | The merchant's backend | `@seams/checkout/server` |
| `src/worker` | The checkout Worker, with its own D1 database | Not a path. The services package builds it |
| `src/shared` | Each of the above | Bundled |
| `migrations` | The checkout Worker's D1 database | With the Worker |

`packages/host` builds the Worker and the frame into the checkout service (its README says how).

## The merchant's backend

```ts
import { createCheckoutServer, verifyOrderEvent } from '@seams/checkout/server';

const checkout = createCheckoutServer({ checkoutOrigin, secretKey });
const order = await checkout.createOrder({
  reference: 'order-1042',
  currency: 'JPY',
  lines: [{ name: 'Plain baumkuchen', unitAmount: 1800, quantity: 1 }],
  shipping: { amount: 600 },
  customerEmail: 'buyer@example.com',
  customer: loginSubject, // optional: no other signed-in customer can pay this order
});
// order.id and order.clientToken go to the browser.

// In the route that receives the order events:
const event = await verifyOrderEvent({ body: rawBody, signature, secret: eventSecret });
if (event?.type === 'order.paid') {
  // Ship the order.
}
```

The browser result is a hint. Only a checked order event says that an order is paid.

A refund has the merchant's own reference: `checkout.refundOrder(order.id, { reference: 'return-7',
amount: 600 })`. A repeat with the same reference is the same refund, so a request with no answer
can be sent again. Use a new reference only when the refund is `failed`: until then the provider can
have made it.

Only KOMOJU can refund a konbini, bank-transfer or Pay-easy payment, in its dashboard. The checkout
refuses such a refund before any call to the provider. An operator of the Console then records
each refund that the provider made, and the order counts it. The record's reference is
`provider:` and the provider's refund ID, and its `order.refunded` event has that reference. So
handle an `order.refunded` whose reference you did not make. A reference that starts with
`provider:` is refused in `refundOrder`.

## The merchant's page

```ts
import { createCheckout } from '@seams/checkout/client';

const checkout = createCheckout({ checkoutOrigin, publishableKey, environmentId, identity: auth });
const result = await checkout.open({
  clientToken: order.clientToken,
  layout: 'list', // 'list' | 'accordion' | 'tabs'
  theme: { accent: '#2b7a52', radius: 12, buttonHeight: 48 },
  locale: 'ja',
});
// result.kind: 'paid' | 'pending' | 'cancelled' | 'failed'
```

`checkout.open` shows the checkout in the page's stage dialog. `checkout.mount(element, options)`
puts it into an element of the page. A guest pays with an email address only. The theme of the
project, which the Console sets, is the default look: each value that the page's `theme` gives
wins.

`identity` is optional. It is the object of `createSeamsAuth` from `@seams/auth/client`, or the
shop's own login with `token()`, `signIn(stage)` and optionally `prove(...)`. With it, a guest
sees a sign-in offer, and a signed-in customer can save a card and pay the next order in one tap.
A signed-in customer also gets "Your orders" in the frame: the orders that the customer paid at
this shop, and an order that the merchant named for the customer whose voucher or bank details
wait. Without it, the checkout loads no login code.

With React, `CheckoutHost` from `@seams/checkout/react` holds the inline checkout:

```tsx
<CheckoutHost checkout={checkout} clientToken={order.clientToken} onResult={(result) => {}} />
```

An option that the frame cannot use, such as an unknown layout, is an error. Two calls of `open`
for one order give one checkout.

`checkout.headless(element, options)` lets the page draw the list, the vouchers and the
status. The element holds a small checkout frame with only the provider's card fields or
wallet button, so the provider's script still never runs on the page. For a signed-in customer,
`ready.savedCards` lists the cards that pay in one tap, and `payWithSaved(card.id)` pays with
one after the identity's `prove`. The list is empty when the identity has no `prove`. A card that
needs 3-D Secure runs the check in the frame; the size that real Stripe needs for it there is
not checked yet.

## The checkout frame

The frame is a static document of the checkout origin: `CHECKOUT_FRAME_HTML` and one script,
built from `src/frame/main.ts`. The same document answers at `/return`, where a provider sends
the customer back. `checkoutFrameCsp` in `src/frame/document.ts` gives its
Content-Security-Policy. Scripts come only from the checkout origin, Stripe.js and KOMOJU
Fields, and each provider script loads only when a method needs it. The frame's own code never
reads a card number: the provider's fields hold it.

## The checkout Worker

`createCheckoutWorker` in `src/worker/index.ts` makes the Worker from its parts:

- `db`: the D1 database with the migrations of `migrations/`.
- `rails`: the rails that the deployment loads, such as `stripeRail` and `komojuRail`.
- `keys`: the Worker's own secrets. One encryption key for each rail seals the provider keys of
  that rail. The KOMOJU secret key reaches all of a merchant's KOMOJU API, so it has its own
  encryption key and only the KOMOJU rail reads it.
- `credentials`: the checks of the project credentials. The host that deploys the Worker owns
  the keys and the allowed origins.

Rules that the code keeps:

- `computeOrderState` in `src/shared/orderState.ts` is the only place that decides an order
  state.
- An order has one active attempt. A unique index in the database refuses a second one.
- Each saved card has its own provider customer, and no other payment uses it. A browser with
  the client secret of a payment can charge each card of that payment's customer.
- Only a verified rail webhook moves an attempt to `succeeded`. The Worker checks the signature
  on the raw body, then reads the payment from the provider and applies that state.
- A saved card is charged in a second call, after the Worker stored the payment. So a charge with
  no answer is read and cancelled as each other payment.
- Only the customer who started a card payment gets its next step in the session.
- A refund goes through the rail of its payment, and its row is stored before the rail call. It
  ends as `failed` only when that is sure, so the money never goes back twice.
- The customer's frame can ask for a read of the payment at the provider. It shows a refusal or the
  end of a payment before the webhook, and it never moves an attempt to `succeeded`.
- An event is sent again until the merchant's server answers 2xx, for 30 days.
- An event is claimed before it is sent. The events of one merchant do not hold back the others.
- Money that an order did not wait for becomes an unexpected payment. It marks the order for
  review and never changes the order state alone.

## Tests

```bash
pnpm -C tests test:checkout
pnpm check:packed-checkout
```

The tests run the Worker over a local D1 database with rail fakes. No test moves money.
`interleavings.unit.test.ts` runs one order's requests, webhooks and schedule ticks in random
orders, with lost answers of the provider, and checks the rules of the money.
`check:packed-checkout` installs the packed package in an empty folder and imports each path.
