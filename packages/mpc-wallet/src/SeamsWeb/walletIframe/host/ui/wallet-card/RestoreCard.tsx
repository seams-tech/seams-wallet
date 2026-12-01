/** @jsxImportSource preact */
import { Component, Fragment, type ComponentChildren } from 'preact';
import { WalletLocaleContext } from '@/core/signingEngine/uiConfirm/ui/preact/WalletLocale';
import type { CspStylesheetManager } from '@/core/browser/walletIframe/csp-stylesheet';
import type { WalletLocale } from '@/core/ui/locale';
import {
  isWalletCardLoading,
  type LinkDeviceIntent,
  type LinkDeviceViewModel,
  type RecoveryIntent,
  type RecoveryViewModel,
} from '../../restore/domain';
import { CardBehavior } from './CardBehavior';
import { CardFooter } from './CardFooter';
import { CardFrame } from './CardFrame';
import { LinkDeviceScreen } from './LinkDeviceScreen';
import { recoveryNavigationLocked, renderWaiting } from './presentation';
import { RecoveryScreen } from './RecoveryScreen';

export type RestoreViewModel = RecoveryViewModel | LinkDeviceViewModel;

export type RestoreCardHandlers = {
  readonly onIntent: (intent: RecoveryIntent | LinkDeviceIntent) => void;
  readonly onBack: () => void;
  readonly onClose: () => void;
};

type RestoreCardProps = RestoreCardHandlers & {
  readonly element: HTMLElement;
  readonly styles: CspStylesheetManager;
  readonly viewModel: RestoreViewModel;
};

/** Opens a wallet on this browser, with a recovery code or with another device. */
export class RestoreCard extends Component<RestoreCardProps> {
  static contextType = WalletLocaleContext;
  declare context: WalletLocale;

  private readonly behavior = new CardBehavior({
    element: this.props.element,
    styles: this.props.styles,
    locked: () => {
      const { viewModel } = this.props;
      return viewModel.kind === 'recovery' && recoveryNavigationLocked(viewModel);
    },
    escapeGoesBack: () =>
      this.props.viewModel.kind === 'recovery' || isWalletCardLoading(this.props.viewModel.status),
    onBack: () => this.props.onBack(),
    onEscape: () => this.props.onClose(),
  });
  private readonly recoveryScreen = new RecoveryScreen({
    element: this.props.element,
    onIntent: (intent) => this.props.onIntent(intent),
    redraw: () => this.forceUpdate(),
  });
  private readonly linkDeviceScreen = new LinkDeviceScreen({
    element: this.props.element,
    onIntent: (intent) => this.props.onIntent(intent),
    onBack: () => this.props.onBack(),
    endLabel: 'Close',
  });

  componentDidMount(): void {
    this.behavior.attach();
    this.afterRender();
  }

  componentDidUpdate(previous: RestoreCardProps): void {
    this.afterRender(previous.viewModel);
  }

  componentWillUnmount(): void {
    this.recoveryScreen.dispose();
    this.behavior.detach();
  }

  private afterRender(previous?: RestoreViewModel): void {
    const { viewModel } = this.props;
    this.behavior.focusFirst();
    if (viewModel.kind === 'recovery') {
      this.recoveryScreen.focus(viewModel, previous?.kind === 'recovery' ? previous : undefined);
    } else {
      this.linkDeviceScreen.focus(viewModel.linkDevice.kind);
    }
    this.behavior.followHeight();
  }

  render(): ComponentChildren {
    const { viewModel, onBack, onClose } = this.props;
    const recovery = viewModel.kind === 'recovery' ? viewModel : null;
    const { kind } = viewModel.status;
    return (
      <CardFrame
        view={viewModel}
        recovery={recovery}
        linkDevice={recovery === null}
        chrome="close"
        onChrome={onClose}
        onBack={onBack}
        onKeyDown={this.behavior.onKeydown}
        footer={
          <CardFooter
            notice={null}
            onRetry={() => {}}
            brand={{ kind: 'seams' }}
            connection={{ kind: 'idle' }}
          />
        }
      >
        {kind === 'busy' || kind === 'succeeded' ? (
          renderWaiting(this.context, viewModel)
        ) : (
          <div class="seams-signin-menu">
            <Fragment key={recovery ? `${recovery.stage}:${kind}` : 'link_device'}>
              {viewModel.kind === 'recovery'
                ? this.recoveryScreen.render(viewModel)
                : this.linkDeviceScreen.render(this.context, viewModel)}
            </Fragment>
          </div>
        )}
      </CardFrame>
    );
  }
}
