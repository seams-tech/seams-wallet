import type { EmailOtpAuthClient } from '@/core/signingEngine/workerManager/workerTypes';
import type { SigningRuntime } from '@/core/runtime/runtime.types';
import type { SigningEngineStorePorts } from '@/core/signingEngine/assembly/ports/shared';
import type { ManagerAssemblyStores } from '@/core/signingEngine/assembly/createManagers';
import type { BrowserSealedSigningSessionStorePorts } from './createBrowserSigningStores';
import type { UserPreferencesManager } from '@/core/signingEngine/session/userPreferences';
import type { CreateBrowserSigningRuntimeArgs } from './createBrowserSigningRuntime';
import type { UiConfirmPrewarmPredicate } from '@/core/signingEngine/assembly/warmup';
import type { Ed25519YaoPublicCapabilityReferenceStorePort } from '@/core/signingEngine/threshold/ed25519/yaoPublicCapabilityReferences';

type InitializeSigningRuntimePort = (args: {
  userPreferencesManager: Pick<UserPreferencesManager, 'initFromIndexedDB'>;
  getWorkerBaseOrigin: () => string;
  setWorkerBaseOrigin: (origin: string) => void;
}) => void;

export type BrowserSigningSurfaceConstructorDeps = {
  managerStores: ManagerAssemblyStores;
  signingEngineStores: SigningEngineStorePorts;
  sealedSigningSessionStore: BrowserSealedSigningSessionStorePorts;
  ed25519YaoPublicCapabilityReferences: Ed25519YaoPublicCapabilityReferenceStorePort;
  createRuntime: (args: CreateBrowserSigningRuntimeArgs) => SigningRuntime;
  initializeRuntime: InitializeSigningRuntimePort;
  shouldPrewarmUiConfirmUi: UiConfirmPrewarmPredicate;
  /** The Auth Worker client of the Wallet host, for the email codes of step-ups. */
  emailOtpAuthClient?: EmailOtpAuthClient;
};
