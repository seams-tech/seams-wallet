import type { EmailOtpAuthClient } from '@/core/signingEngine/workerManager/workerTypes';
import type { SeamsConfigsReadonly } from '@/core/types/seams';
import type { SignerWorkerManager } from '@/core/signingEngine/workerManager/SignerWorkerManager';
import type { WorkerOperationContext } from '@/core/signingEngine/workerManager/executeWorkerOperation';
import type { ActiveEcdsaCapabilityManifest } from '@/core/signingEngine/session/material/ecdsaCapabilityManifest';
import type { ActiveEcdsaCapabilityRuntimeResolver } from '@/core/signingEngine/session/material/activeEcdsaCapabilityRuntime';
import type { ThresholdEcdsaEmailOtpAuthContext } from '@/core/signingEngine/session/identity/laneIdentity';
import type { ThresholdEcdsaSessionBootstrapResult } from '@/core/signingEngine/threshold/ecdsa/activation';
import type {
  ThresholdEcdsaChainTarget,
  WalletId,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import type { WalletSessionAuthorizationExactOperationCredentialReadResult } from '@/core/indexedDB/seamsWalletDB/walletSessionAuthorizationStore';
import type { ResolveSelectedWalletAuthorityResultV1 } from '@/core/indexedDB/seamsWalletDB/repositories';
import type {
  acquireSigningSessionRestoreLease,
  listExactSealedSessionsForWallet,
  releaseSigningSessionRestoreLease,
  readExactSealedSession,
  updateExactSealedSessionPolicy,
  writeExactSealedSession,
} from '@/core/signingEngine/session/persistence/sealedSessionStore';
import type { ThresholdEcdsaActivationRequest } from '@/core/signingEngine/session/passkey/ecdsaSessionProvision';
import type { ThresholdEcdsaEmailOtpExportActivationRequest } from '@/core/signingEngine/session/passkey/ecdsaSessionProvision';
import type { EmailOtpEcdsaExplicitExportBootstrapResult } from '@/core/signingEngine/session/passkey/ecdsaBootstrap';
import type { ExactWalletSessionAuthorization } from '../persistence/walletSessionAuthorizationProjection';
import type { WalletAuthAuthorityRef } from '@protocol/walletAuthAuthority';
import type { WalletAuthorityId, WalletAuthMethodId } from '@protocol/domainIds';
import type { EmailOtpWalletCustodyEd25519MaterialRequest } from '../../workerManager/workerTypes';
import type { ImportWalletCustodyEcdsaContinuityInput } from '@/core/indexedDB/seamsWalletDB/walletCustodyEcdsaContinuity';
import type { OwnerLaneScopeStores } from '../identity/ownerLaneScope';

export type EmailOtpCoordinatorRuntimePorts = {
  configs: SeamsConfigsReadonly;
  /** The Auth Worker client of the host: with it, a step-up code comes from the Auth Worker. */
  emailOtpAuthClient?: EmailOtpAuthClient;
  signerWorkerManager: SignerWorkerManager;
  getRpId: () => string | null;
  getSignerWorkerContext: () => WorkerOperationContext | null | undefined;
  resolveSelectedWalletAuthority: (
    walletId: string,
  ) => Promise<ResolveSelectedWalletAuthorityResultV1>;
  ownerLaneScopeStores: OwnerLaneScopeStores;
  readExactWalletSessionAuthorization: (input: {
    walletId: WalletId;
    authorityId: WalletAuthorityId;
    authMethodId: WalletAuthMethodId;
  }) => Promise<WalletSessionAuthorizationExactOperationCredentialReadResult>;
};

export type EmailOtpEcdsaSessionPorts = {
  loadWalletCustodyEd25519Material: (args: {
    nearAccountId: string;
    signerSlot: number;
  }) => Promise<EmailOtpWalletCustodyEd25519MaterialRequest>;
  restoreWalletCustodyEcdsaContinuity: (
    args: Omit<ImportWalletCustodyEcdsaContinuityInput, 'store'>,
  ) => Promise<unknown>;
  withThresholdEcdsaSigningQueue: <T>(args: {
    queueKey: string;
    walletId: WalletId;
    enabled: boolean;
    task: () => Promise<T>;
  }) => Promise<T>;
  provisionThresholdEcdsaSession: (
    request: ThresholdEcdsaActivationRequest,
  ) => Promise<ThresholdEcdsaSessionBootstrapResult>;
  provisionEmailOtpEcdsaExplicitExportSession: (
    request: ThresholdEcdsaEmailOtpExportActivationRequest,
  ) => Promise<EmailOtpEcdsaExplicitExportBootstrapResult>;
  commitEvmFamilyThresholdEcdsaSessions: (args: {
    walletId: WalletId;
    chainTarget: ThresholdEcdsaChainTarget;
    bootstrap: ThresholdEcdsaSessionBootstrapResult;
    source: 'email_otp';
    authority: WalletAuthAuthorityRef;
    emailOtpAuthContext: ThresholdEcdsaEmailOtpAuthContext;
  }) => Promise<{
    bootstrap: ThresholdEcdsaSessionBootstrapResult;
    authorization: ExactWalletSessionAuthorization;
  }>;
  listActiveEcdsaCapabilityManifestsForWallet: (
    walletId: WalletId,
  ) => Promise<readonly ActiveEcdsaCapabilityManifest[]>;
  resolveCurrentEcdsaCapabilityRuntime: ActiveEcdsaCapabilityRuntimeResolver;
};

export type EmailOtpSealedSessionStorePorts = {
  writeExactSealedSession: typeof writeExactSealedSession;
  readExactSealedSession: typeof readExactSealedSession;
  listExactSealedSessionsForWallet: typeof listExactSealedSessionsForWallet;
  acquireSigningSessionRestoreLease: typeof acquireSigningSessionRestoreLease;
  releaseSigningSessionRestoreLease: typeof releaseSigningSessionRestoreLease;
  updateExactSealedSessionPolicy: typeof updateExactSealedSessionPolicy;
};

export type EmailOtpWalletSessionCoordinatorDeps = EmailOtpCoordinatorRuntimePorts &
  EmailOtpEcdsaSessionPorts &
  EmailOtpSealedSessionStorePorts;
