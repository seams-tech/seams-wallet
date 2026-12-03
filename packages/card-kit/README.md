# Card kit

`@seams-internal/card-kit` is the internal package for the look of a Seams card. It is never
published. The wallet frame and the account frame of `@seams/auth` both bundle its source, as
they bundle `@seams-internal/frame-kit`, so both draw the same card.

It has three parts:

- **The styles.** `styles/auth-menu.css` and `styles/menu-view.css`: the card, its origin row,
  header, method buttons, code slots, waiting and success views, options and footer, and the
  wallet's own views (link device, recovery code). Each rule is inside
  `:where(.seams-auth-menu-surface)`.
- **The theme.** `theme/palette.json` and `theme/base-styles.js` give the default tokens.
  `cardThemeCss()` writes them as CSS: the wallet puts it into `wallet-ui.css` at build time, and
  the account frame adopts it at run time.
- **The appearance.** `appearanceTokenCssRule` gives one card an app's colors and shapes as CSS
  custom properties (`--seams-colors-*`, `--seams-shape-*`).
