/** @jsxImportSource preact */
import { RestoreCard, type RestoreCardHandlers, type RestoreViewModel } from './RestoreCard';
import { WalletCardMount } from './WalletCardMount';

export type RestoreCardHandle = {
  readonly element: HTMLElement;
  update(viewModel: RestoreViewModel): void;
  dispose(): void;
};

export function mountRestoreCard(
  input: RestoreCardHandlers & {
    readonly parent: HTMLElement;
    readonly viewModel: RestoreViewModel;
    /** The page cancelled the request that shows the card. */
    readonly onCancel: () => void;
  },
): RestoreCardHandle {
  const { parent, viewModel, onCancel, ...handlers } = input;
  const card = new WalletCardMount(
    parent,
    'seams-auth-menu-surface seams-restore-surface',
    onCancel,
  );
  const update = (view: RestoreViewModel): void =>
    card.draw(
      view.appearance,
      <RestoreCard element={card.element} styles={card.styles} viewModel={view} {...handlers} />,
    );
  try {
    update(viewModel);
  } catch (error) {
    card.dispose();
    throw error;
  }
  return { element: card.element, update, dispose: () => card.dispose() };
}
