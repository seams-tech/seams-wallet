import palette from './theme/palette.json' with { type: 'json' };
import { createThemeTokens } from './theme/base-styles.js';

// The default tokens of a Seams card: the colors of the palette, and the theme aliases for dark
// and light. The wallet writes them into wallet-ui.css at build time. The account frame adopts
// them at run time.

/** The class of each card's root element. */
const CARD_SELECTOR = '.seams-wallet-ui';

const emitSeamsThemeAliases = (vars: Readonly<Record<string, string>>, indent = '  '): string[] => [
  `${indent}--seams-colors-textPrimary: ${vars.textPrimary};`,
  `${indent}--seams-colors-textSecondary: ${vars.textSecondary};`,
  `${indent}--seams-colors-textMuted: ${vars.textMuted};`,
  `${indent}--seams-colors-textButton: ${vars.textButton};`,
  `${indent}--seams-colors-colorBackground: ${vars.colorBackground};`,
  `${indent}--seams-colors-surface: ${vars.surface};`,
  `${indent}--seams-colors-surface2: ${vars.surface2};`,
  `${indent}--seams-colors-txDetailsBackground: ${vars.txDetailsBackground};`,
  `${indent}--seams-colors-surface3: ${vars.surface3};`,
  `${indent}--seams-colors-surface4: ${vars.surface4};`,
  `${indent}--seams-colors-primary: ${vars.primary};`,
  `${indent}--seams-colors-primaryHover: ${vars.primaryHover};`,
  `${indent}--seams-colors-secondary: ${vars.secondary};`,
  `${indent}--seams-colors-secondaryHover: ${vars.secondaryHover};`,
  `${indent}--seams-colors-accent: ${vars.accent};`,
  `${indent}--seams-colors-buttonBackground: ${vars.buttonBackground};`,
  `${indent}--seams-colors-buttonHoverBackground: ${vars.buttonHoverBackground};`,
  `${indent}--seams-colors-hover: ${vars.hover};`,
  `${indent}--seams-colors-active: ${vars.active};`,
  `${indent}--seams-colors-focus: ${vars.focus};`,
  `${indent}--seams-colors-success: ${vars.success};`,
  `${indent}--seams-colors-warning: ${vars.warning};`,
  `${indent}--seams-colors-error: ${vars.error};`,
  `${indent}--seams-colors-info: ${vars.info};`,
  `${indent}--seams-colors-borderPrimary: ${vars.borderPrimary};`,
  `${indent}--seams-colors-borderSecondary: ${vars.borderSecondary};`,
  `${indent}--seams-colors-borderHover: ${vars.borderHover};`,
  `${indent}--seams-colors-gradientPrimary: ${vars.gradientPrimary};`,
  `${indent}--seams-colors-gradientSecondary: ${vars.gradientSecondary};`,
  `${indent}--seams-colors-gradientTertiary: ${vars.gradientTertiary};`,
  `${indent}--seams-colors-highlightReceiverId: ${vars.highlightReceiverId};`,
  `${indent}--seams-colors-highlightMethodName: ${vars.highlightMethodName};`,
  `${indent}--seams-colors-highlightAmount: ${vars.highlightAmount};`,
];

type Scale = Readonly<Record<string, string>>;
const tokens = palette as unknown as Readonly<Record<string, Scale | undefined>>;

/** The default tokens as CSS: on each card (`.seams-wallet-ui`) and on the document root. */
export function cardThemeCss(): string {
  const { DARK_THEME: darkVars, LIGHT_THEME: lightVars } = createThemeTokens(palette);
  const lines: string[] = [
    '/* Generated from src/theme/palette.json + src/theme/base-styles.js. Do not edit by hand. */',
    `${CARD_SELECTOR} {`,
    `  --seams-modal__btn__focus-outline-color: ${darkVars?.focus || '#3b82f6'};`,
    '  --seams-tree__file-content__scrollbar-track__background: rgba(255, 255, 255, 0.06);',
    '  --seams-tree__file-content__scrollbar-thumb__background: rgba(255, 255, 255, 0.22);',
  ];
  const pushScale = (name: string, scale: Scale = {}) => {
    for (const [step, value] of Object.entries(scale))
      lines.push(`  --seams-${name}${step}: ${value};`);
  };
  pushScale('grey', tokens.grey);
  pushScale('slate', tokens.slate);
  const exclude = new Set(['grey', 'slate', 'gradients', 'tokens', 'themes']);
  for (const [family, scale] of Object.entries(tokens)) {
    if (!exclude.has(family) && scale && typeof scale === 'object') pushScale(family, scale);
  }
  for (const [name, value] of Object.entries(tokens.gradients ?? {})) {
    lines.push(`  --seams-gradient-${name}: ${value};`);
  }
  lines.push(
    '',
    '  /* Default token aliases (dark) for UI surfaces */',
    ...emitSeamsThemeAliases(darkVars),
    '}',
    '',
    ':root {',
    ...emitSeamsThemeAliases(darkVars),
    '}',
    '',
    ':root[data-seams-theme="light"] {',
    ...emitSeamsThemeAliases(lightVars),
    '}',
    '',
    `${CARD_SELECTOR}[data-theme="light"],\n:root[data-seams-theme="light"] ${CARD_SELECTOR}:not([data-theme="dark"]) {`,
    ...emitSeamsThemeAliases(lightVars),
    '}',
  );
  return `${lines.join('\n')}\n`;
}
