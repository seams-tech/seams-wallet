// The icons of a Seams card as data. The wallet draws them with Preact and the account frame
// draws them with the DOM, so both cards show the same SVG.

export type IconShape = readonly [
  tag: 'path' | 'circle' | 'rect',
  attributes: Readonly<Record<string, string>>,
];

export type CardIcon = {
  /** The attributes of the `<svg>` element, with their SVG names. */
  readonly attributes: Readonly<Record<string, string>>;
  readonly shapes: readonly IconShape[];
};

const path = (d: string, attributes: Readonly<Record<string, string>> = {}): IconShape => [
  'path',
  { d, ...attributes },
];

// The frame the menu's 24-unit stroke icons share.
function strokeIcon(size: string, strokeWidth: string, ...shapes: IconShape[]): CardIcon {
  return {
    attributes: {
      width: size,
      height: size,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': strokeWidth,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
    },
    shapes,
  };
}

const DECORATIVE = { 'aria-hidden': 'true', focusable: 'false' } as const;
const RING = { cx: '28', cy: '28', r: '26.75' } as const;

export const CARD_ICONS = {
  fingerprint: strokeIcon(
    '22',
    '1.5',
    path('M6.405 19.048c.184-.443.353-.894.507-1.351'),
    path('M14.343 20.693c.266-.751.502-1.516.707-2.294.186-.706.346-1.422.478-2.147'),
    path(
      'M19.448 17.058c.364-1.964.555-3.989.555-6.058 0-4.418-3.582-8-8-8-1.255 0-2.443.289-3.501.805',
    ),
    path('M3.523 15.025c.314-1.29.48-2.638.48-4.025 0-1.74.556-3.351 1.499-4.664'),
    path('M12.003 11c0 2.76-.447 5.416-1.273 7.899-.213.639-.451 1.266-.712 1.881'),
    path(
      'M7.712 14.5c.191-1.138.291-2.308.291-3.5 0-2.209 1.791-4 4-4s4 1.791 4 4c0 .617-.02 1.229-.058 1.836',
    ),
  ),
  // The passkey wait's ring: a faint track under an arc that grows and shrinks as it turns. The
  // arc starts at twelve o'clock, where the success check closes the same ring.
  passkeyRing: {
    attributes: { class: 'seams-passkey-ring', viewBox: '0 0 56 56', fill: 'none', ...DECORATIVE },
    shapes: [
      ['circle', { class: 'seams-passkey-ring-track', ...RING }],
      [
        'circle',
        {
          class: 'seams-passkey-ring-arc',
          ...RING,
          pathLength: '100',
          transform: 'rotate(-90 28 28)',
        },
      ],
    ],
  },
  /** The passkey ring as it closes and fills behind a check. */
  passkeySuccess: {
    attributes: { class: 'seams-success-ring', viewBox: '0 0 56 56', fill: 'none', ...DECORATIVE },
    shapes: [
      ['circle', { class: 'seams-passkey-ring-track', ...RING }],
      ['circle', { class: 'seams-success-ring-arc', ...RING, pathLength: '100' }],
      ['circle', { class: 'seams-success-ring-seal', cx: '28', cy: '28', r: '28' }],
      path('M36.7 21.5 24.75 33.4l-5.4-5.4', {
        class: 'seams-success-ring-check',
        pathLength: '1',
      }),
    ],
  },
  accountDropdown: {
    attributes: { class: 'seams-account-dropdown-arrow', viewBox: '0 0 24 24', ...DECORATIVE },
    shapes: [path('M9.75 3h4.5v10.28l4.3-4.3 3.18 3.18L12 21.9l-9.73-9.74 3.18-3.18 4.3 4.3V3Z')],
  },
  back: strokeIcon('18', '2.25', path('m15 18-6-6 6-6')),
  close: strokeIcon('18', '2.25', path('M6 6l12 12M6 18L18 6')),
  linkDevice: strokeIcon(
    '18',
    '2',
    ['rect', { width: '5', height: '5', x: '3', y: '3', rx: '1' }],
    ['rect', { width: '5', height: '5', x: '16', y: '3', rx: '1' }],
    ['rect', { width: '5', height: '5', x: '3', y: '16', rx: '1' }],
    path('M21 16h-3a2 2 0 0 0-2 2v3'),
    path('M21 21v.01'),
    path('M12 7v3a2 2 0 0 1-2 2H7'),
    path('M3 12h.01'),
    path('M12 3h.01'),
    path('M12 16v.01'),
    path('M16 12h1'),
    path('M21 12v.01'),
    path('M12 21v-1'),
  ),
  recovery: strokeIcon(
    '18',
    '2',
    path('M20 11v6'),
    path('M20 13h2'),
    path('M3 21v-2a4 4 0 0 1 4-4h6a4 4 0 0 1 2.072.578'),
    ['circle', { cx: '10', cy: '7', r: '4' }],
    ['circle', { cx: '20', cy: '19', r: '2' }],
  ),
  mail: strokeIcon(
    '21',
    '1.75',
    ['rect', { x: '2.75', y: '5', width: '18.5', height: '14', rx: '2.75' }],
    path('m3.75 7.75 6.94 4.86a2.25 2.25 0 0 0 2.62 0l6.94-4.86'),
  ),
  linkFailed: strokeIcon(
    '22',
    '1.75',
    path('M9 17H7A5 5 0 0 1 7 7h2'),
    path('M15 7h2a5 5 0 0 1 3.54 8.54'),
    path('m2 2 20 20'),
    path('M8 12h3'),
  ),
  reroll: {
    attributes: {
      ...strokeIcon('24', '2').attributes,
      class: 'seams-input-action-icon',
      width: '',
      height: '',
    },
    shapes: [
      path('M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8'),
      path('M21 3v5h-5'),
      path('M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16'),
      path('M8 16H3v5'),
    ],
  },
  // Google's own mark, so the provider button is recognisable at a glance.
  google: {
    attributes: { width: '18', height: '18', viewBox: '0 0 48 48', 'aria-hidden': 'true' },
    shapes: [
      path(
        'M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z',
        { fill: '#EA4335' },
      ),
      path(
        'M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z',
        { fill: '#4285F4' },
      ),
      path(
        'M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z',
        { fill: '#FBBC05' },
      ),
      path(
        'M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z',
        { fill: '#34A853' },
      ),
    ],
  },
  chevron: strokeIcon('13', '1.75', path('m9 6 6 6-6 6')),
  alert: strokeIcon('15', '1.6', path('M12 8v5'), path('M12 16v.1'), [
    'circle',
    { cx: '12', cy: '12', r: '9' },
  ]),
  voiceMethod: {
    attributes: { ...strokeIcon('20', '1.75').attributes, 'stroke-linejoin': '' },
    shapes: [path('M4 10v4m4-7v10m4-14v18m4-14v10m4-7v4')],
  },
  padlock: {
    attributes: {
      ...strokeIcon('100%', '2').attributes,
      class: 'padlock-icon seams-padlock-icon',
      focusable: 'false',
    },
    shapes: [
      ['rect', { width: '18', height: '11', x: '3', y: '11', rx: '2', ry: '2' }],
      path('M7 11V7a5 5 0 0 1 10 0v4'),
    ],
  },
} as const satisfies Record<string, CardIcon>;

export type CardIconName = keyof typeof CARD_ICONS;

/** The attributes that the icon sets. An empty value leaves the attribute out. */
export function iconAttributes(attributes: Readonly<Record<string, string>>): [string, string][] {
  return Object.entries(attributes).filter(([, value]) => value !== '');
}

const SVG_NS = 'http://www.w3.org/2000/svg';

/** The icon as an SVG element of the document. */
export function iconElement(name: CardIconName, doc: Document = document): SVGSVGElement {
  const icon: CardIcon = CARD_ICONS[name];
  const svg = doc.createElementNS(SVG_NS, 'svg');
  for (const [key, value] of iconAttributes(icon.attributes)) svg.setAttribute(key, value);
  for (const [tag, attributes] of icon.shapes) {
    const shape = doc.createElementNS(SVG_NS, tag);
    for (const [key, value] of iconAttributes(attributes)) shape.setAttribute(key, value);
    svg.append(shape);
  }
  return svg;
}
