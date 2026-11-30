import type { EmailOtpAuthClient } from '@/core/signingEngine/workerManager/workerTypes';
import type { Variant } from '@shared/utils/variant';
import type { WalletSessionOperationCredentialV1 } from '@protocol/device-linking';
import type { AccountId } from '@/core/types/accountIds';
import type {
  ThresholdEcdsaChainTarget,
  WalletId,
  WalletSessionRef,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import type { ThresholdRuntimePolicyScope } from '@/core/signingEngine/threshold/sessionPolicy';
import type { VerifiedEcdsaPublicFacts } from '@/core/signingEngine/session/identity/evmFamilyEcdsaIdentity';
import type { WorkerOperationContext } from '@/core/signingEngine/workerManager/executeWorkerOperation';
import type { EmailOtpSigningSessionAuthLane } from '../../stepUpConfirmation/otpPrompt/authLane';
import type { ResolvedWalletCustodyEd25519ExportV1 } from './ed25519ExportContext';
import type { EmailOtpWalletAuthAuthority } from '@protocol/walletAuthAuthority';
import { buildEmailOtpSigningSessionRoutePlan } from './routePlan';
import {
  exportEd25519YaoSeedWithFreshEmailOtpLane,
  exportEcdsaKeyWithDurableAuthorization,
  requestExportChallenge,
  requestTransactionSigningChallenge,
  type EmailOtpEcdsaExportArtifact,
} from './exportRecovery';
import type {
  EmailOtpThresholdEcdsaExportPreparation,
  PrepareEmailOtpEcdsaExportCapabilityArgs,
} from './ecdsaLogin';
import type { EmailOtpTransactionSigningChallenge } from './publicTypes';
import type { PersistedEcdsaRoleLocalMaterial } from '../material/ecdsaRoleLocalMaterialResolver';
import type { EcdsaExplicitExportOperationAuthorization } from '../../threshold/ecdsa/activation';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import type { ResolveSelectedWalletAuthorityResultV1 } from '@/core/indexedDB/seamsWalletDB/repositories';
export type { EmailOtpEcdsaExportArtifact } from './exportRecovery';

type EmailOtpEcdsaRouteChain = ThresholdEcdsaChainTarget['kind'];
export type EmailOtpRouteChain = 'near' | EmailOtpEcdsaRouteChain;

type RequestEmailOtpChallengeArgs =
  | {
      kind: 'wallet_operation_challenge';
      walletSession: WalletSessionRef;
      chain: EmailOtpRouteChain;
      operationCredential: WalletSessionOperationCredentialV1;
      operationFingerprintDigest: DigestB64u;
    }
  | {
      kind: 'wallet_login_challenge';
      walletSession: WalletSessionRef;
      chain: EmailOtpRouteChain;
      operationFingerprintDigest?: DigestB64u;
      authLane?: never;
      routeAuth?: never;
    }
  | {
      kind: 'wallet_session_challenge';
      walletSession: WalletSessionRef;
      chain: EmailOtpRouteChain;
      authLane: EmailOtpSigningSessionAuthLane;
      operationFingerprintDigest?: DigestB64u;
      routeAuth?: never;
    }
  | {
      kind: 'near_account_challenge';
      walletSession: WalletSessionRef;
      nearAccountId: AccountId;
      chain: 'near';
      authLane: Extract<EmailOtpSigningSessionAuthLane, { curve: 'ed25519' }>;
      operationFingerprintDigest?: DigestB64u;
      routeAuth?: never;
    }
  | {
      kind: 'wallet_export_challenge';
      walletId: WalletId;
      chain: 'near';
      walletSession?: never;
      authLane?: never;
      operationFingerprintDigest?: never;
      routeAuth?: never;
    };

export type RequestEmailOtpTransactionChallengeArgs = Variant<
  RequestEmailOtpChallengeArgs,
  'kind',
  'wallet_operation_challenge' | 'wallet_session_challenge' | 'near_account_challenge'
>;
export type RequestEmailOtpExportChallengeArgs = Exclude<
  RequestEmailOtpChallengeArgs,
  { kind: 'wallet_operation_challenge' }
>;

export type ExportEcdsaKeyWithDurableAuthorizationArgs = {
  walletSession: WalletSessionRef;
  chainTarget: ThresholdEcdsaChainTarget;
  challengeId: string;
  otpCode: string;
  publicFacts: VerifiedEcdsaPublicFacts;
  runtimePolicyScope: ThresholdRuntimePolicyScope;
  authority: EmailOtpWalletAuthAuthority;
  persistedMaterial: PersistedEcdsaRoleLocalMaterial;
  explicitExportAuthorization: EcdsaExplicitExportOperationAuthorization;
};

export type ExportEd25519YaoSeedWithFreshEmailOtpLaneArgs = {
  challengeId: string;
  otpCode: string;
  exportContext: ResolvedWalletCustodyEd25519ExportV1;
};

export class EmailOtpExportRecoveryRuntime {
  constructor(
    private readonly ports: {
      getSignerWorkerContext: () => WorkerOperationContext | null | undefined;
      requireRelayUrl: () => string;
      authClient?: EmailOtpAuthClient;
      resolveSelectedWalletAuthority: (
        walletId: string,
      ) => Promise<ResolveSelectedWalletAuthorityResultV1>;
      prepareEcdsaExportCapability: (
        args: PrepareEmailOtpEcdsaExportCapabilityArgs,
      ) => Promise<EmailOtpThresholdEcdsaExportPreparation>;
    },
  ) {}

  async requestTransactionSigningChallenge(
    args: RequestEmailOtpTransactionChallengeArgs,
  ): Promise<EmailOtpTransactionSigningChallenge> {
    return await requestTransactionSigningChallenge(this.workerPorts(), args);
  }

  async requestExportChallenge(
    args: RequestEmailOtpExportChallengeArgs,
  ): Promise<EmailOtpTransactionSigningChallenge> {
    return await requestExportChallenge(this.workerPorts(), args);
  }

  async exportEcdsaKeyWithDurableAuthorization(
    args: ExportEcdsaKeyWithDurableAuthorizationArgs,
  ): Promise<EmailOtpEcdsaExportArtifact> {
    return await exportEcdsaKeyWithDurableAuthorization(
      {
        getSignerWorkerContext: this.ports.getSignerWorkerContext,
        requireRelayUrl: this.ports.requireRelayUrl,
      },
      {
        walletSession: args.walletSession,
        chainTarget: args.chainTarget,
        challengeId: args.challengeId,
        otpCode: args.otpCode,
        publicFacts: args.publicFacts,
        runtimePolicyScope: args.runtimePolicyScope,
        authority: args.authority,
        persistedMaterial: args.persistedMaterial,
        explicitExportAuthorization: args.explicitExportAuthorization,
        prepareEcdsaExportCapability: this.ports.prepareEcdsaExportCapability,
      },
    );
  }

  async exportEd25519YaoSeedWithFreshEmailOtpLane(
    args: ExportEd25519YaoSeedWithFreshEmailOtpLaneArgs,
  ): Promise<{ artifactKind: 'near-ed25519-seed-v1'; publicKey: string; privateKey: string }> {
    return await exportEd25519YaoSeedWithFreshEmailOtpLane(
      {
        getSignerWorkerContext: this.ports.getSignerWorkerContext,
        requireRelayUrl: this.ports.requireRelayUrl,
      },
      args,
    );
  }

  private workerPorts() {
    return {
      getSignerWorkerContext: this.ports.getSignerWorkerContext,
      requireRelayUrl: this.ports.requireRelayUrl,
      resolveSelectedWalletAuthority: this.ports.resolveSelectedWalletAuthority,
      buildSigningSessionRoutePlan: buildEmailOtpSigningSessionRoutePlan,
      ...(this.ports.authClient ? { authClient: this.ports.authClient } : {}),
    };
  }
}
