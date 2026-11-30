import type { MethodOption } from '../shared/api';
import type { CheckoutTheme, FrameMessage, OpenMessage } from '../shared/protocol';

export type Child = Node | string | null;
export type SendMessage = (message: FrameMessage) => void;

/** Makes an element with its properties, its attributes and its children. */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> & {
    readonly attrs?: Readonly<Record<string, string>>;
  } = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const { attrs, ...rest } = props;
  const element = Object.assign(document.createElement(tag), rest);
  for (const [name, value] of Object.entries(attrs ?? {})) element.setAttribute(name, value);
  element.append(...children.filter((child) => child !== null));
  return element;
}

/** The project's theme under the page's: each value that the page gives wins. */
export function themeOf(project: CheckoutTheme, open: OpenMessage): CheckoutTheme {
  return { ...project, ...open.theme };
}

/** Gives `root` the values of a theme. A value that the theme does not have is the default. */
export function applyTheme(root: HTMLElement, theme: CheckoutTheme): void {
  for (const name of [
    '--co-accent',
    '--co-on-accent',
    '--co-radius',
    '--co-button-height',
    '--co-font',
  ])
    root.style.removeProperty(name);
  if (theme.accent) {
    root.style.setProperty('--co-accent', theme.accent);
    root.style.setProperty('--co-on-accent', textOn(theme.accent));
  }
  if (theme.radius !== undefined) root.style.setProperty('--co-radius', `${theme.radius}px`);
  if (theme.buttonHeight !== undefined)
    root.style.setProperty('--co-button-height', `${theme.buttonHeight}px`);
  if (theme.fontFamily)
    root.style.setProperty('--co-font', `${theme.fontFamily}, system-ui, sans-serif`);
}

/**
 * Puts `root` into the document with the page's theme and language, and sends each new height
 * of `root` to the page. The project's theme comes with the first read of the order.
 */
export function showRoot(root: HTMLElement, open: OpenMessage, send: SendMessage): void {
  applyTheme(root, open.theme);
  document.documentElement.lang = open.locale;
  document.body.replaceChildren(root);
  new ResizeObserver(() => {
    send({ type: 'size', stage: open.stage, heightCssPx: root.getBoundingClientRect().height });
  }).observe(root);
}

/** Black or white: the text colour with the larger contrast on an accent colour (WCAG). */
export function textOn(accent: string): '#000000' | '#ffffff' {
  const hex = accent.slice(1);
  const digits = hex.length === 3 ? [...hex].map((digit) => digit + digit) : hex.match(/../g);
  const [red, green, blue] = (digits ?? []).map((pair) => {
    const value = Number.parseInt(pair, 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  const luminance = 0.2126 * (red ?? 0) + 0.7152 * (green ?? 0) + 0.0722 * (blue ?? 0);
  // The two contrasts are equal at this luminance.
  return luminance > 0.179 ? '#000000' : '#ffffff';
}

/** The project's methods, as a subset and in the order of the page when the page gives one. */
export function offeredMethods(
  methods: readonly MethodOption[],
  open: OpenMessage,
): MethodOption[] {
  const order = open.methods;
  if (!order) return [...methods];
  return methods
    .filter((option) => order.includes(option.method))
    .sort((a, b) => order.indexOf(a.method) - order.indexOf(b.method));
}
