import type { WalletSessionHome } from '@protocol/device-linking/contracts';
import type { SignedVoiceVerdict } from '@/core/transactionFeatures/voiceVerdict';
import type { SignedTransaction } from '@/core/rpcClients/near/NearClient';
import type { AccountId } from '@/core/types/accountIds';
import type { TransactionInputWasm } from '@/core/types/actions';
import type { DelegateActionInput } from '@/core/types/delegate';
import type { SigningFlowEvent } from '@/core/types/sdkSentEvents';
import type {
  ConfirmationConfig,
  RpcCallPayload,
  WasmSignedDelegate,
} from '@/core/types/signer-worker';
import type { NearSigningRuntimeDeps } from './runtime';
import type { ThresholdEd25519KeyMaterial } from '@/core/accountData/near/nearAccountData.types';
import type { NearAccountRef, NearCommandSubject } from './ecdsaChainTarget';
import type {
  EmailOtpStepUpAuthorization,
  PasskeyStepUpAuthorization,
  SigningAuthPlan,
  WarmSessionStepUpAuthorization,
} from '../stepUpConfirmation/types';
import type { SensitiveOperationPolicy } from '@protocol/signerDomain';
import type { SigningSessionCoordinator } from '../session/SigningSessionCoordinator';
import type { SigningOperationId, SigningSessionPlan } from '../session/operationState/types';
import type { NearTransactionSigningLane } from '../session/operationState/lanes';
import type { SelectedEd25519Lane } from '../session/identity/laneIdentity';
import type { AuthorizationRequiredEd25519LaneCandidate } from '../session/identity/selectLane';
import type { PreparedTransactionOperation } from '../session/operationState/transactionState';
import type { ThresholdRuntimePolicyScope } from '../threshold/sessionPolicy';
import type { RouterAbEd25519NormalSigningState } from '../threshold/ed25519/routerAbNormalSigningState';
import type { RouterAbEd25519SigningWalletSession } from '../session/routerAbSigningWalletSession';
import type { RouterAbEd25519YaoActiveClientV1 } from '../threshold/ed25519/yaoClient';
import type { EmailOtpTransactionSigningChallenge } from '../session/emailOtp/publicTypes';
import type {
  PasskeyWalletAuthAuthority,
  VoiceIdWalletAuthAuthority,
} from '@protocol/walletAuthAuthority';
import type { VoiceIdOperationAssertion } from '@protocol/authorization/voiceIdDeviceAssertion';
import type { ResolvedRouterAbEd25519WalletSessionState } from '../session/warmCapabilities/routerAbEd25519WalletSessionState';
import type { MpcMaterialActivationRef, ThresholdEd25519SessionId } from '@protocol/domainIds';
import type { WebAuthnAuthenticationCredential } from '@/core/types/webauthn';
import type {
  MpcWalletSigningQuotaId,
  WalletSessionId,
} from '@protocol/authorization/capabilityKinds';
import type {
  ActiveWalletSessionV1,
  WalletSessionOperationCredentialV1,
} from '@/core/indexedDB/seamsWalletDB/walletSessionAuthorizationStore';
import type { NearEd25519YaoSigningPreparation } from '../session/material/nearEd25519YaoSigningPreparation';
import type { RouterAbNormalSigningPrepareRequestV2Wire } from '@/core/rpcClients/relayer/routerAbNormalSigning';
import type { Ed25519OperationStepUpProof } from '../threshold/ed25519/walletSession';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import type { SigningOperationStateRef } from '../flows/shared/signingStateMachine';
import type { ExclusiveUnion } from '@shared/utils/variant';
type NearResolvedEd25519WalletSessionAuth = {
  kind: 'wallet_session_opaque';
  home: WalletSessionHome;
  walletSessionToken: string;
};

/** The authority of a NEAR operation step-up: the lane's passkey, or its VoiceID device key. */
export type NearOperationStepUpPlan = {
  thresholdSessionId: ThresholdEd25519SessionId;
  authority: PasskeyWalletAuthAuthority | VoiceIdWalletAuthAuthority;
};

export type NearEd25519WarmSessionStepUpAuthorization = WarmSessionStepUpAuthorization<
  Extract<SigningAuthPlan, { kind: 'warmSession'; curve: 'ed25519' }>
>;

export type NearEd25519PasskeyStepUpAuthorization = PasskeyStepUpAuthorization<
  Extract<SigningAuthPlan, { kind: 'passkeyReauth' }>,
  {
    plannedOperationStepUp: NearOperationStepUpPlan;
  }
>;

export type NearEd25519EmailOtpStepUpAuthorization = EmailOtpStepUpAuthorization<
  Extract<SigningAuthPlan, { kind: 'emailOtpReauth' }>
>;

/** A fresh voice check: the enrolled device key signed the operation's step-up challenge. */
export type NearEd25519VoiceIdStepUpAuthorization = {
  kind: 'voiceid';
  signingAuthPlan: Extract<SigningAuthPlan, { kind: 'voiceIdReauth' }>;
  plannedOperationStepUp: NearOperationStepUpPlan;
  assertion: VoiceIdOperationAssertion;
};

export type NearEd25519StepUpAuthorization =
  | NearEd25519WarmSessionStepUpAuthorization
  | NearEd25519EmailOtpStepUpAuthorization
  | NearEd25519PasskeyStepUpAuthorization
  | NearEd25519VoiceIdStepUpAuthorization;

export type NearResolvedEd25519SigningSessionState = {
  walletSessionAuth: NearResolvedEd25519WalletSessionAuth;
  walletSessionId: WalletSessionId;
  quotaId: MpcWalletSigningQuotaId;
  thresholdSessionId: ThresholdEd25519SessionId;
  signingLane: NearTransactionSigningLane;
  remainingUses: number;
  signingRootId: string;
  signingRootVersion: string;
  routerAbNormalSigning: RouterAbEd25519NormalSigningState;
  runtimePolicyScope: ThresholdRuntimePolicyScope;
  relayerUrl: string;
  signingWalletSession: RouterAbEd25519SigningWalletSession;
  sessionKind?: never;
};

export type NearAuthorizedEd25519SigningSessionState = NearResolvedEd25519SigningSessionState & {
  walletSessionAuthorization: ActiveWalletSessionV1;
  walletSessionOperationCredential: WalletSessionOperationCredentialV1;
};

export type NearEd25519YaoOperationMaterialFacts = {
  thresholdSessionId: ThresholdEd25519SessionId;
  signer: NearTransactionSigningLane['identity']['signer'];
  signingRootId: string;
  signingRootVersion: string;
  routerAbNormalSigning: RouterAbEd25519NormalSigningState;
  runtimePolicyScope: ThresholdRuntimePolicyScope;
  relayerUrl: string;
};

export type NearEd25519YaoOperationMaterial = {
  activeClient: RouterAbEd25519YaoActiveClientV1;
  facts: NearEd25519YaoOperationMaterialFacts;
};

export type NearEd25519FundingSession = {
  readonly kind: 'near_ed25519_funding_session';
  readonly signer: NearTransactionSigningLane['identity']['signer'];
  readonly thresholdSessionId: ThresholdEd25519SessionId;
  readonly walletSessionToken: string;
};

export type NearEd25519OperationStepUpAuthorization = {
  kind: 'verified_step_up';
  authorization: { kind: 'operation_step_up'; evidence_set_digest: string };
  expiresAtMs: number;
};

export type NearPasskeyEd25519OperationStepUpCapabilityPreparation = {
  materialActivation: MpcMaterialActivationRef;
  facts: NearEd25519YaoOperationMaterialFacts;
  participantIds: readonly number[];
  rehydrate(credential: WebAuthnAuthenticationCredential): Promise<NearEd25519YaoOperationMaterial>;
};

export type NearEmailOtpEd25519OperationStepUpCapabilityPreparation =
  | {
      kind: 'live';
      materialActivation: MpcMaterialActivationRef;
      material: NearEd25519YaoOperationMaterial;
      authorizeAndRehydrate?: never;
    }
  | {
      kind: 'sealed';
      materialActivation: MpcMaterialActivationRef;
      facts: NearEd25519YaoOperationMaterialFacts;
      material?: never;
      authorizeAndRehydrate(args: {
        normalSigningRequest: RouterAbNormalSigningPrepareRequestV2Wire;
        displayDigest: string;
        proof: Extract<Ed25519OperationStepUpProof, { kind: 'email_otp' }>;
      }): Promise<{
        material: NearEd25519YaoOperationMaterial;
        issuedAuthorization: NearEd25519OperationStepUpAuthorization;
      }>;
    };

export type NearEd25519YaoMaterialExecutor = {
  resolveSigningKeyMaterial: () => Promise<ThresholdEd25519KeyMaterial>;
  resolve: (
    preparation: NearEd25519YaoSigningPreparation,
  ) => Promise<NearEd25519YaoOperationMaterial>;
  resolveWalletSessionState: () => Promise<ResolvedRouterAbEd25519WalletSessionState>;
  resolveFundingSession: () => Promise<NearEd25519FundingSession>;
  preparePasskeyOperationStepUp: (
    preparation: NearEd25519YaoSigningPreparation,
  ) => Promise<NearPasskeyEd25519OperationStepUpCapabilityPreparation>;
  prepareEmailOtpOperationStepUp: (
    preparation: NearEd25519YaoSigningPreparation,
  ) => Promise<NearEmailOtpEd25519OperationStepUpCapabilityPreparation>;
};

export type NearEd25519YaoPreparedMaterialBoundary = {
  preparation: NearEd25519YaoSigningPreparation;
  executor: NearEd25519YaoMaterialExecutor;
};

export type NearEd25519OperationStepUpHook = {
  prepare: () => Promise<NearOperationStepUpPlan>;
};

export type NearEmailOtpEd25519StepUpHook = {
  prepare: (args: {
    operationFingerprintDigest: DigestB64u;
  }) => Promise<EmailOtpTransactionSigningChallenge>;
  resend?: (args: {
    operationFingerprintDigest: DigestB64u;
  }) => Promise<EmailOtpTransactionSigningChallenge>;
};

type NearEd25519TransactionAdmissionBoundary = {
  thresholdSessionId: ThresholdEd25519SessionId;
  signingSessionPlan: SigningSessionPlan;
  signingAuthPlan: SigningAuthPlan;
  signingLane: NearTransactionSigningLane;
};

type NearEd25519TransactionSigningBoundary = NearEd25519TransactionAdmissionBoundary;

type NearTransactionWithActionsPayloadBase = {
  ctx: NearSigningRuntimeDeps;
  commandSubject: NearCommandSubject;
  nearAccount: NearAccountRef;
  transaction: TransactionInputWasm;
  rpcCall: RpcCallPayload;
  onEvent?: (update: SigningFlowEvent) => void;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
  title?: string;
  body?: string;
  signerSlot?: number;
  signingOperationState: SigningOperationStateRef;
  signingSessionCoordinator: SigningSessionCoordinator;
  ed25519OperationStepUp?: NearEd25519OperationStepUpHook;
  emailOtpEd25519StepUp?: NearEmailOtpEd25519StepUpHook;
  sensitivePolicy?: SensitiveOperationPolicy;
  yaoSigningPreparation: NearEd25519YaoSigningPreparation;
  yaoMaterialExecutor: NearEd25519YaoMaterialExecutor;
  /** Sign at this exact nonce, replacing an earlier signed transaction of the same key. */
  replacementNonce?: string;
  /** Only a Speak-to-Sign transaction carries a verdict, for the co-signer to check. */
  voiceVerdict?: SignedVoiceVerdict;
  /**
   * Confirm stays unavailable until this settles. A `ConfirmationRefusal` closes the card
   * before anything is signed; the card shows any other rejection as an error.
   */
  confirmationPrecondition?: Promise<void>;
};

export type NearTransactionWithActionsPayload =
  | (NearTransactionWithActionsPayloadBase & {
      selection: {
        kind: 'authorized';
        selectedLane: SelectedEd25519Lane;
        candidate?: never;
      };
      transactionOperation: PreparedTransactionOperation<SelectedEd25519Lane>;
      ed25519SigningBoundary: NearEd25519TransactionSigningBoundary;
    })
  | (NearTransactionWithActionsPayloadBase & {
      selection: {
        kind: 'authorization_required';
        selectedLane?: never;
        candidate: AuthorizationRequiredEd25519LaneCandidate;
      };
      transactionOperation?: never;
      ed25519SigningBoundary?: never;
    });

export type NearAdHocEd25519Selection = ExclusiveUnion<
  | { kind: 'authorized'; selectedLane: SelectedEd25519Lane }
  | { kind: 'authorization_required'; candidate: AuthorizationRequiredEd25519LaneCandidate }
>;

export type NearDelegateActionPayload = {
  ctx: NearSigningRuntimeDeps;
  commandSubject: NearCommandSubject;
  nearAccount: NearAccountRef;
  delegate: DelegateActionInput;
  rpcCall: RpcCallPayload;
  signingSessionCoordinator: SigningSessionCoordinator;
  onEvent?: (update: SigningFlowEvent) => void;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
  title?: string;
  body?: string;
  operationId: SigningOperationId;
  signerSlot?: number;
  forceFreshAuth: boolean;
  selection: NearAdHocEd25519Selection;
  ed25519OperationStepUp: NearEd25519OperationStepUpHook | null;
  emailOtpEd25519StepUp: NearEmailOtpEd25519StepUpHook | null;
  yaoSigningPreparation: NearEd25519YaoSigningPreparation;
  yaoMaterialExecutor: NearEd25519YaoMaterialExecutor;
  /** Only a Speak-to-Sign delegate action carries a verdict, for the co-signer to check. */
  voiceVerdict?: SignedVoiceVerdict;
};

export type NearNep413Payload = {
  ctx: NearSigningRuntimeDeps;
  commandSubject: NearCommandSubject;
  nearAccount: NearAccountRef;
  signingSessionCoordinator: SigningSessionCoordinator;
  onEvent?: (update: SigningFlowEvent) => void;
  forceFreshAuth: boolean;
  selection: NearAdHocEd25519Selection;
  ed25519OperationStepUp: NearEd25519OperationStepUpHook | null;
  emailOtpEd25519StepUp: NearEmailOtpEd25519StepUpHook | null;
  yaoSigningPreparation: NearEd25519YaoSigningPreparation;
  yaoMaterialExecutor: NearEd25519YaoMaterialExecutor;
  payload: {
    message: string;
    recipient: string;
    nonce: string;
    callbackUrl: string | null;
    state: string | null;
    accountId: string;
    signerSlot?: number;
    title?: string;
    body?: string;
    confirmationConfigOverride?: Partial<ConfirmationConfig>;
    operationId: SigningOperationId;
    nearRpcUrl?: string;
    /** Only a Speak-to-Sign message carries a verdict, for the co-signer to check. */
    voiceVerdict?: SignedVoiceVerdict;
  };
};

export type NearSigningRequest =
  | {
      chain: 'near';
      kind: 'transactionWithActions';
      payload: NearTransactionWithActionsPayload;
    }
  | {
      chain: 'near';
      kind: 'delegateAction';
      payload: NearDelegateActionPayload;
    }
  | {
      chain: 'near';
      kind: 'nep413';
      payload: NearNep413Payload;
    };

export type NearTransactionWithActionsResult = {
  signedTransaction: SignedTransaction;
  nearAccountId: AccountId;
  logs?: string[];
};

export type NearDelegateActionResult = {
  signedDelegate: WasmSignedDelegate;
  hash: string;
  nearAccountId: AccountId;
  logs?: string[];
};

export type NearNep413Result = {
  success: boolean;
  accountId: string;
  publicKey: string;
  signature: string;
  state?: string;
  error?: string;
};

type NearIntentResultByKind = {
  transactionWithActions: NearTransactionWithActionsResult;
  delegateAction: NearDelegateActionResult;
  nep413: NearNep413Result;
};

export type NearIntentResult<T extends NearSigningRequest> = T extends { kind: infer K }
  ? K extends keyof NearIntentResultByKind
    ? NearIntentResultByKind[K]
    : never
  : never;
