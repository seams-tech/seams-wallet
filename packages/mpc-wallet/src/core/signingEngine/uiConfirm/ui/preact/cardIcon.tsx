/** @jsxImportSource preact */
import { h, type ComponentChildren } from 'preact';
import {
  CARD_ICONS,
  iconAttributes,
  type CardIconName,
} from '../../../../../../../card-kit/src/icons';

/** A card icon of the card kit, drawn by Preact. */
export function cardIcon(name: CardIconName): ComponentChildren {
  const icon = CARD_ICONS[name];
  return h(
    'svg',
    Object.fromEntries(iconAttributes(icon.attributes)),
    icon.shapes.map(([tag, attributes]) => h(tag, Object.fromEntries(iconAttributes(attributes)))),
  );
}

export function PadlockIcon(): ComponentChildren {
  return cardIcon('padlock');
}
