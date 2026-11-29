import type { WalletAuthCommands } from './auth';
import type { NearClient } from '@/core/rpcClients/near/NearClient';
import type { SeamsConfigsReadonly } from '@/core/types/seams';
import { waitForNearAccount } from '@/SeamsWeb/publicApi/waitForNearAccount';
import {
  createCurrentWalletResolver,
  type CurrentWalletResolver,
} from '@/SeamsWeb/publicApi/currentWallet';
import { createDevicesCapability, type DeviceCommands } from '@/SeamsWeb/publicApi/devices';
import {
  createKeyExportCapability,
  type KeyExportDomainMethods,
} from '@/SeamsWeb/publicApi/keyExport';
import { createNearSignerCapability } from '@/SeamsWeb/publicApi/near';
import { createAssetsCapability, type AssetsCapability } from '@/SeamsWeb/publicApi/assets';
import { createEvmFamilyCapabilities } from '@/SeamsWeb/publicApi/tempo';
import type {
  AuthCapability,
  DevicesCapability,
  EvmSignerCapability,
  KeyExportCapability,
  NearSignerCapability,
  PreferencesCapability,
  RecoveryCapability,
  RegistrationCapability,
  TempoSignerCapability,
} from '@/SeamsWeb/signingSurface/types';
import type { WalletIframeCoordinator } from '@/SeamsWeb/walletIframe/coordinator';
import type { SpeakToSignCapability } from './speakToSign';
import { withSpokenApprovals, type NearCapability } from './spoken';
import type { TransactionReviewReservation } from '../walletIframe/client/transactionReviewReservation';
import type { CreateEvmFamilyCommands } from './evmFamilyCommands';
import type { CreateNearCommands } from './nearCommands';
import { prepareReviewedOwnerNearTransaction } from './ownerNearOperation';
import { registerTransactionReviewBridge } from './transactionReview';
import type { RegisterWalletInput } from '@protocol/registration/registrationAuthMethodInput';
import type { RegistrationSignerSetSelection } from '@protocol/registration/registrationSignerPlan';
import { buildConfiguredWalletRegistrationSignerSetSelection } from '../operations/registration/registrationSignerSet';
import { toError } from '@shared/utils/errors';

/** A registration request after public defaults are resolved. */
export type WalletRegistrationCommand = Omit<
  Parameters<RegistrationCapability['registerWallet']>[0],
  'wallet' | 'signerSelection'
> & {
  readonly completion: import('@protocol/registration/registrationIntent').RegistrationCompletion;
  readonly wallet: RegisterWalletInput;
  readonly signerSelection: RegistrationSignerSetSelection;
};

export type WalletRegistrationCommands = Pick<
  RegistrationCapability,
  | 'getAuthMethodAvailability'
  | 'setAuthMethodEnabled'
  | 'getNearAccountState'
  | 'addSigner'
  | 'addPasskey'
  | 'activateAuthMethod'
  | 'removeAuthMethod'
  | 'addEmail'
  | 'addAccountMethod'
> & {
  registerWallet(
    args: WalletRegistrationCommand,
  ): ReturnType<RegistrationCapability['registerWallet']>;
};
export type RegistrationCapabilityDomainMethods = WalletRegistrationCommands & {
  onNearAccountChange: RegistrationCapability['onNearAccountChange'];
};
export type KeyExportCapabilityDomainMethods = KeyExportDomainMethods;
export type SeamsWebPublicApi = {
  auth: AuthCapability;
  registration: RegistrationCapability;
  recovery: RecoveryCapability;
  devices: DevicesCapability;
  keys: KeyExportCapability;
  preferences: PreferencesCapability;
  near: NearSignerCapability;
  tempo: TempoSignerCapability;
  evm: EvmSignerCapability;
  assets: AssetsCapability;
};
type PublicApiDependencies = {
  createNearCommands: CreateNearCommands;
  createEvmFamilyCommands: CreateEvmFamilyCommands;
  nearClient: NearClient;
  configs: SeamsConfigsReadonly;
  preferences: PreferencesCapability;
  auth: WalletAuthCommands;
  registration: RegistrationCapabilityDomainMethods;
  recovery: RecoveryCapability;
  devices: DeviceCommands;
  keys: KeyExportCapabilityDomainMethods;
};
export function createPublicApi(
  deps: PublicApiDependencies,
): Omit<SeamsWebPublicApi, 'auth'> & { auth: WalletAuthCommands } {
  const auth = deps.auth;
  const devices = createDevicesCapability(deps.devices);
  // Defaults for calls that do not name a wallet come from the authenticated
  // session, never from the `preferences` current-wallet mirror.
  const currentWallet: CurrentWalletResolver = createCurrentWalletResolver({
    getWalletSession: auth.getSession,
  });
  const signingDeps = {
    createNearCommands: deps.createNearCommands,
    createEvmFamilyCommands: deps.createEvmFamilyCommands,
    nearClient: deps.nearClient,
    configs: deps.configs,
    currentWallet,
  };
  const near = createNearSignerCapability({
    ...signingDeps,
    commands: deps.createNearCommands({ kind: 'ordinary' }),
  });
  const commands = deps.createEvmFamilyCommands({ kind: 'ordinary' });
  const evmFamily = createEvmFamilyCapabilities({ ...signingDeps, commands });
  return {
    preferences: deps.preferences,
    auth,
    registration: {
      getNearAccountState: deps.registration.getNearAccountState,
      onNearAccountChange: deps.registration.onNearAccountChange,
      waitForNearAccount: waitForNearAccount.bind(null, deps.registration),
      addSigner: deps.registration.addSigner,
      addPasskey: deps.registration.addPasskey,
      activateAuthMethod: deps.registration.activateAuthMethod,
      getAuthMethodAvailability: deps.registration.getAuthMethodAvailability,
      setAuthMethodEnabled: deps.registration.setAuthMethodEnabled,
      addEmail: deps.registration.addEmail,
      addAccountMethod: deps.registration.addAccountMethod,
      removeAuthMethod: deps.registration.removeAuthMethod,
      registerOwnerWallet: registerOwnerWallet.bind(null, deps.registration),
      registerWallet: registerWallet.bind(null, deps.registration, deps.configs),
    },
    recovery: deps.recovery,
    devices,
    keys: createKeyExportCapability({
      configs: deps.configs,
      currentWallet,
      domain: deps.keys,
    }),
    near,
    tempo: evmFamily.tempo,
    evm: evmFamily.evm,
    assets: createAssetsCapability({ configs: deps.configs, nearClient: deps.nearClient }),
  };
}
async function registerWallet(
  commands: WalletRegistrationCommands,
  configs: SeamsConfigsReadonly,
  args: Parameters<RegistrationCapability['registerWallet']>[0],
): ReturnType<RegistrationCapability['registerWallet']> {
  let command: WalletRegistrationCommand;
  try {
    const wallet: RegisterWalletInput =
      args.wallet === undefined ? { kind: 'server_allocated' } : args.wallet;
    const signerSelection =
      args.signerSelection === undefined
        ? buildConfiguredWalletRegistrationSignerSetSelection({
            configs,
            wallet,
            options: args.options ?? {},
          })
        : args.signerSelection;
    command = {
      completion: 'wallet_session',
      authMethod: args.authMethod,
      wallet,
      signerSelection,
      options: args.options,
    };
  } catch (error: unknown) {
    const normalized = toError(error);
    await args.options?.onError?.(normalized);
    await args.options?.afterCall?.(false, undefined, normalized);
    throw normalized;
  }
  return commands.registerWallet(command);
}

export function createApplicationPublicApi(
  deps: PublicApiDependencies & {
    getWalletIframe: () => WalletIframeCoordinator;
    /** Null when `approvals` does not hold the `spoken` descriptor. */
    createSpeakToSign: () => SpeakToSignCapability | null;
  },
): Omit<SeamsWebPublicApi, 'near'> & { near: NearCapability } {
  const base = createPublicApi(deps);
  const currentWallet = createCurrentWalletResolver({
    getWalletSession: deps.auth.getSession,
  });
  // The review bridge and the modal steps are keyed by the `near` object that the app gets, so
  // approval by voice is added before the bridge is registered.
  const api = {
    ...base,
    near: withSpokenApprovals(base.near, deps.createSpeakToSign(), currentWallet),
  };
  registerTransactionReviewBridge(api.near, {
    getWalletIframe: deps.getWalletIframe,
    createCapabilities: createReviewedCapabilities.bind(null, {
      nearClient: deps.nearClient,
      configs: deps.configs,
      createNearCommands: deps.createNearCommands,
      createEvmFamilyCommands: deps.createEvmFamilyCommands,
      currentWallet,
    }),
    prepareOwnerTransaction: prepareReviewedOwnerNearTransaction.bind(
      null,
      deps.createNearCommands({ kind: 'ordinary' }).ownerOperation,
    ),
  });
  const coordinator = deps.getWalletIframe();
  return {
    ...api,
    auth: { ...api.auth, onSessionChange: coordinator.onSessionChange.bind(coordinator) },
  };
}

function createReviewedCapabilities(
  deps: Pick<
    PublicApiDependencies,
    'nearClient' | 'configs' | 'createEvmFamilyCommands' | 'createNearCommands'
  > & {
    currentWallet: CurrentWalletResolver;
  },
  reservation: TransactionReviewReservation,
) {
  const dispatch = { kind: 'reviewed', reservation } as const;
  const commands = deps.createEvmFamilyCommands(dispatch);
  const evmFamily = createEvmFamilyCapabilities({ ...deps, commands });
  const nearCommands = deps.createNearCommands(dispatch);
  return {
    near: createNearSignerCapability({ ...deps, commands: nearCommands }),
    ownerNear: nearCommands.ownerOperation,
    tempo: evmFamily.tempo,
    evm: evmFamily.evm,
  };
}

async function registerOwnerWallet(commands: WalletRegistrationCommands, args: Parameters<RegistrationCapability['registerOwnerWallet']>[0]): Promise<import('@/core/types/seams').RegistrationResult> {
  return await commands.registerWallet({ completion: 'owner_operations', authMethod: args.authMethod, wallet: args.wallet ?? { kind: 'server_allocated' }, signerSelection: args.signerSelection, options: args.options });
}
