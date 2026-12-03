// The appearance of one card: the app's colors and shapes as CSS custom properties of the
// card's element. The names and values come from an app, so each one is checked first.

/** The tokens of an appearance. The wallet's `AppearanceConfig` has this shape. */
export type CardAppearance = {
  readonly theme: {
    readonly colors?: Readonly<Record<string, unknown>>;
    readonly shape?: Readonly<Record<string, unknown>>;
  };
};

function sanitizeTokenName(name: string): string | undefined {
  const trimmed = name.trim();
  if (!trimmed) return undefined;
  return /^[A-Za-z][A-Za-z0-9_-]*$/.test(trimmed) ? trimmed : undefined;
}

function sanitizeTokenValue(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 1024) return undefined;
  if (/[{};\n\r]/.test(trimmed)) return undefined;
  return trimmed;
}

function appearanceTokenCssVars(appearance?: CardAppearance): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const group of ['colors', 'shape'] as const) {
    for (const [rawName, rawValue] of Object.entries(appearance?.theme[group] ?? {})) {
      if (typeof rawValue !== 'string') continue;
      const name = sanitizeTokenName(rawName);
      if (!name) continue;
      const value = sanitizeTokenValue(rawValue);
      if (!value) continue;
      vars[`--seams-${group}-${name}`] = `${value} !important`;
    }
  }
  return vars;
}

/** The rule that gives the element with this ID the appearance's tokens. */
export function appearanceTokenCssRule(elementId: string, appearance?: CardAppearance): string {
  const declarations = Object.entries(appearanceTokenCssVars(appearance))
    .map(([name, value]) => `${name}:${value};`)
    .join('');
  // Live wallet-host overrides take precedence over a surface's initial appearance.
  return `:where(#${elementId}){${declarations}}`;
}
