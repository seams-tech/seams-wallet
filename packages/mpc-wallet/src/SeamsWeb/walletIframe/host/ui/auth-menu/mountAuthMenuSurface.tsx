/** @jsxImportSource preact */
import type {
  HostedAuthMenuFooterBrand,
  HostedAuthMenuRecoveryOptions,
} from '../../../shared/authMenuPresentation';
import {
  emptyWalletAlternatives,
  type WalletAlternatives,
  type WalletConnectionState,
} from '../../../shared/walletAlternatives';
import type { AuthMenuIntent, AuthMenuViewModel } from '../../auth-menu/domain';
import { AuthMenuSurface } from './AuthMenuSurface';
import { WalletCardMount } from '../wallet-card/WalletCardMount';
import type { DrawnWalletStepChrome } from '../../../shared/walletStep';

export type AuthMenuSurfaceHandle = {
  readonly element: HTMLElement;
  update(viewModel: AuthMenuViewModel): void;
  updateWalletConnection(state: WalletConnectionState): void;
  dispose(): void;
};

type MountAuthMenuSurfaceInput = {
  readonly parent: HTMLElement;
  readonly viewModel: AuthMenuViewModel;
  readonly initialHeightCssPx?: number;
  readonly walletAlternatives?: WalletAlternatives;
  readonly recoveryOptions?: HostedAuthMenuRecoveryOptions;
  readonly footerBrand?: HostedAuthMenuFooterBrand;
  readonly chrome?: DrawnWalletStepChrome;
  readonly onIntent: (intent: AuthMenuIntent) => void;
};

class MountedAuthMenuSurface implements AuthMenuSurfaceHandle {
  private readonly card: WalletCardMount;
  private readonly walletAlternatives: WalletAlternatives;
  private readonly recoveryOptions: HostedAuthMenuRecoveryOptions;
  private readonly footerBrand: HostedAuthMenuFooterBrand;
  private walletConnection: WalletConnectionState = { kind: 'idle' };
  private viewModel: AuthMenuViewModel;
  private entrance: Animation[] = [];

  constructor(private readonly input: MountAuthMenuSurfaceInput) {
    this.walletAlternatives = input.walletAlternatives ?? emptyWalletAlternatives();
    this.recoveryOptions = input.recoveryOptions ?? 'collapsible';
    this.footerBrand = input.footerBrand ?? { kind: 'seams' };
    this.viewModel = input.viewModel;
    this.card = new WalletCardMount(input.parent, 'seams-auth-menu-surface', () =>
      input.onIntent({ kind: 'close', reason: 'close_button' }),
    );
    try {
      this.update(input.viewModel);
      this.animateEntrance(input.initialHeightCssPx);
    } catch (error) {
      this.dispose();
      throw error;
    }
  }

  get element(): HTMLElement {
    return this.card.element;
  }

  private animateEntrance(initialHeightCssPx: number | undefined): void {
    if (
      initialHeightCssPx === undefined ||
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    )
      return;
    const card = this.element.querySelector<HTMLElement>('.auth-menu-root');
    if (!card) return;
    const height = card.getBoundingClientRect().height;
    const timing = { duration: 200, easing: 'cubic-bezier(0.32, 0.72, 0, 1)' };
    this.entrance.push(
      card.animate(
        [
          { height: `${initialHeightCssPx}px`, minHeight: '0px', overflow: 'hidden' },
          { height: `${height}px`, minHeight: '0px', overflow: 'hidden' },
        ],
        timing,
      ),
    );
    for (const child of card.children) {
      this.entrance.push(
        child.animate([{ opacity: 0 }, { opacity: 1 }], {
          duration: 140,
          delay: 60,
          fill: 'backwards',
          easing: 'cubic-bezier(0.25, 1, 0.5, 1)',
        }),
      );
    }
  }

  updateWalletConnection(state: WalletConnectionState): void {
    this.walletConnection = state;
    this.update(this.viewModel);
  }

  update(viewModel: AuthMenuViewModel): void {
    this.viewModel = viewModel;
    this.card.draw(
      viewModel.appearance,
      <AuthMenuSurface
        element={this.element}
        viewModel={viewModel}
        walletAlternatives={this.walletAlternatives}
        recoveryOptions={this.recoveryOptions}
        footerBrand={this.footerBrand}
        walletConnection={this.walletConnection}
        chrome={this.input.chrome}
        onIntent={this.input.onIntent}
        styles={this.card.styles}
      />,
    );
  }

  dispose(): void {
    for (const animation of this.entrance) animation.cancel();
    this.entrance = [];
    this.card.dispose();
  }
}

export function mountAuthMenuSurface(input: MountAuthMenuSurfaceInput): AuthMenuSurfaceHandle {
  return new MountedAuthMenuSurface(input);
}
