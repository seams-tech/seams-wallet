import type {
  WalletConnectionRequest,
  WalletConnectionResolutionInput,
} from '../walletIframe/shared/walletAlternatives';
import type { AuthMethodAvailability } from '@/core/authMethods/availabilityTypes';
import type { SdkLifecycleEventListener } from '@/core/types/sdkSentEvents';
import type { AnchoredSurfaceStep } from '@/SeamsWeb/walletIframe/client/anchoredSurface';
import type { AuthMenuModalSteps } from '@/SeamsWeb/publicApi/surfaces';
import type { WalletSurfacePresentation } from '@/SeamsWeb/walletIframe/shared/walletStep';
import type {
  ExternalAuthenticateInput,
  ExternalAuthAttempt,
  ExternalAuthResult,
  ExternalWalletAuthentication,
} from '@protocol/external-auth/externalAuth';
import type {
  HostedAuthMenuOpenRequest,
  HostedAuthMenuOutcome,
  HostedAuthMenuSessionId,
  HostedAuthMenuExternalAuthRequest,
  HostedAuthMenuExternalAuthResolutionInput,
} from '@/SeamsWeb/walletIframe/shared/messages';
import type {
  NearAccountRef,
  TempoChainTarget,
  ThresholdEcdsaChainTarget,
  WalletSessionRef,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import type {
  EcdsaChainSelector,
  EvmChainSelector,
  TempoChainSelector,
} from '@/SeamsWeb/publicApi/chainTargets';
import type { WalletSessionInput } from '@/SeamsWeb/publicApi/currentWallet';
import type {
  EmailOtpChallengeDelivery,
  EmailOtpEnrollmentMaterial,
} from '@/core/signingEngine/session/emailOtp/publicTypes';
import type { ExactWalletSessionAuthorization } from '@/core/signingEngine/session/persistence/walletSessionAuthorizationProjection';
import type { SignedTransaction } from '@/core/rpcClients/near/NearClient';
import type {
  AppearanceConfigInput,
  ThemeMode,
  ActionResult,
  DelegateRouterApiResult,
  EmailOtpAuthPolicy,
  GetRecentUnlocksResult,
  LoginAndCreateSessionResult,
  WalletSession,
  RegistrationResult,
  NearProvisioningState,
  SignAndSendDelegateActionResult,
  SignDelegateActionResult,
  SignTransactionResult,
} from '@/core/types/seams';
import type {
  DelegateActionHooksOptions,
  DelegateRelayHooksOptions,
  LoginHooksOptions,
  RegistrationHooksOptions,
  RegistrationFlowEvent,
  SendTransactionHooksOptions,
  SignAndSendDelegateActionHooksOptions,
  SignAndSendTransactionHooksOptions,
  SignNEP413HooksOptions,
  SignTransactionHooksOptions,
  SigningFlowEvent,
  SyncAccountHooksOptions,
  UnlockFlowEvent,
  NearProvisioningStateChangedEvent,
} from '@/core/types/sdkSentEvents';
import type { WaitForNearAccountResult } from '@/SeamsWeb/publicApi/waitForNearAccount';
import type { EmailOtpProvider } from '@protocol/walletAuthAuthority';
import type {
  ConfirmationBehavior,
  ConfirmationConfig,
  WasmSignedDelegate,
} from '@/core/types/signer-worker';
import type { ActionArgs, TransactionInput } from '@/core/types/actions';
import type { DelegateActionInput, SignedDelegate } from '@/core/types/delegate';
import type { EvmSignedResult } from '@/core/signingEngine/chains/evm/evmAdapter';
import type { TempoSignedResult } from '@/core/signingEngine/chains/tempo/tempoAdapter';
import type {
  SignNEP413MessageParams,
  SignNEP413MessageResult,
} from '@/SeamsWeb/operations/near/signNEP413';
import type { SyncAccountResult } from '@/SeamsWeb/operations/recovery/syncAccount';
import type {
  AddPasskeyHooksOptions,
  AddPasskeyResult,
} from '@/SeamsWeb/operations/authMethods/passkey/addPasskey';
import type {
  AddEmailOtpHooksOptions,
  AddEmailOtpResult,
} from '@/SeamsWeb/operations/authMethods/emailOtp/addEmailOtp';
import type { RevokeAuthMethodResult } from '@/SeamsWeb/operations/authMethods/revokeAuthMethod';
import type {
  WalletRecoveryBackupAcknowledgementResult,
  WalletRecoveryCodeStatusResult,
  WalletCustodyEmailOtpChallengeResult,
} from '@/core/rpcClients/relayer/walletRecoveryRotate';
import type { WalletRecoveryRotationAuthorization } from '@/SeamsWeb/operations/recovery/walletRecoveryRotation';
import type { WalletOwnerAdminOperation } from '@protocol/authorization/walletOwnerOperation';
import type { WalletRecoveryRotationOutcome } from '@/core/signingEngine/walletCustody/walletRecoveryRotation';
import type {
  EvmAddress,
  EvmBytes,
  EvmSigningRequest,
} from '@/core/signingEngine/chains/evm/evmSigning.types';
import type { TempoSigningRequest } from '@/core/signingEngine/chains/tempo/tempoSigning.types';
import type { TempoFeeTokenValidation } from '@/core/signingEngine/chains/tempo/feeToken';
import type { EvmFamilyNonceLaneStatus } from '@/core/signingEngine/flows/signEvmFamily/types';
import type { SigningEngineExportKeypairWithUIInput } from '@/core/signingEngine/flows/recovery/public';
import type { ThresholdEcdsaSessionBootstrapResult } from '@/core/signingEngine/threshold/ecdsa/activation';
import type { EmailOtpBootstrapRecovery } from '@/core/signingEngine/stepUpConfirmation/otpPrompt/bootstrapRecovery';
import type {
  LinkDeviceResult,
  ScanAndLinkDeviceOptionsDevice1,
  StartDevice2LinkingFlowArgs,
  StartDevice2LinkingFlowResults,
} from '@/core/types/linkDevice';
import type {
  LinkedDeviceListResultV1,
  LinkedDeviceRevokeResultV1,
  QrLinkedDeviceSessionPayloadV5,
} from '@protocol/device-linking';
import type { WalletEmailOtpChannel } from '@protocol/emailOtpDomain';
import type { WalletId } from '@protocol/registration/registrationIntent';
import type { WalletAuthMethodPlugin } from '@/core/authMethods/plugins';
import type { AuthMethodActivationResult } from '@/core/authMethods/hostPlugin';
import type {
  AddSignerSelection,
  RegistrationSignerSetSelection,
} from '@protocol/registration/registrationSignerPlan';
import type {
  RegistrationAuthMethodInput,
  RegisterWalletInput,
  WalletRegistrationAuthMethod,
} from '@protocol/registration/registrationAuthMethodInput';
import type { ExclusiveUnion } from '@shared/utils/variant';

export type ClientConnectionState = ExclusiveUnion<
  | { readonly kind: 'idle' }
  | { readonly kind: 'connecting'; readonly generation: number }
  | { readonly kind: 'ready'; readonly generation: number }
  | { readonly kind: 'failed'; readonly generation: number; readonly error: Error }
  | { readonly kind: 'disposed' }
>;

export interface ConnectionCapability {
  connect(): Promise<void>;
  getState(): ClientConnectionState;
  onChange(listener: (state: ClientConnectionState) => void): () => void;
  dispose(): void;
}

export interface EventsCapability {
  subscribe(listener: SdkLifecycleEventListener): () => void;
}

export interface AuthMenuCapability {
  /**
   * Downloads the wallet's sign-in code in the background. A signed-out page does
   * not load it until a sign-in starts. Call this on sign-in intent, such as
   * pointer, focus or touch on your sign-in control, so that `open` starts sooner.
   * It never throws; `open` reports any failure.
   */
  prepare(): void;
  /**
   * Opens the menu. With `anchorElement`, the card paints over that element in the app's layout,
   * and `step` gives its events and its layer (default `'page'`). The request's `chrome` draws
   * Back, Close or both inside the card. Without an anchor, `{ steps }` shows the menu in the SDK's
   * modal between the app's own steps (needs `TransactionReviewHost`).
   */
  open(
    request: HostedAuthMenuOpenRequest,
    anchorElement?: HTMLElement,
    step?: AnchoredSurfaceStep | AuthMenuModalSteps,
  ): Promise<HostedAuthMenuOutcome>;
  cancel(args: { authMenuSessionId: HostedAuthMenuSessionId }): Promise<void>;
  onWalletConnectionRequest(listener: (request: WalletConnectionRequest) => void): () => void;
  resolveWalletConnection(resolution: WalletConnectionResolutionInput): Promise<void>;
  onExternalAuthRequest(listener: (request: HostedAuthMenuExternalAuthRequest) => void): () => void;
  resolveExternalAuth(resolution: HostedAuthMenuExternalAuthResolutionInput): Promise<void>;
}

export interface ConfigCapability {
  setTheme(theme: ThemeMode): void;
  /** Update appearance locally and forward it to the wallet host asynchronously. */
  setAppearance(appearance: AppearanceConfigInput): void;
  /** Resolve a target. Network, chain ID, and family selectors require exactly one match. */
  chainTarget(selector: EcdsaChainSelector): ThresholdEcdsaChainTarget;
  /** All configured ECDSA chain targets. */
  configuredChainTargets(): readonly ThresholdEcdsaChainTarget[];
}

export type {
  WalletIframeRequestId,
  WalletIframeSurfaceId,
} from '@/core/types/walletIframeIdentity';
export type { WalletSessionInput } from '@/SeamsWeb/publicApi/currentWallet';
export type { WaitForNearAccountResult } from '@/SeamsWeb/publicApi/waitForNearAccount';
export type {
  AddPasskeyAuthorization,
  AddPasskeyHooksOptions,
  AddPasskeyResult,
} from '@/SeamsWeb/operations/authMethods/passkey/addPasskey';
export type {
  AddEmailOtpHooksOptions,
  AddEmailOtpResult,
} from '@/SeamsWeb/operations/authMethods/emailOtp/addEmailOtp';
export type { RevokeAuthMethodResult } from '@/SeamsWeb/operations/authMethods/revokeAuthMethod';
export type {
  WalletRecoveryBackupAcknowledgementResult,
  WalletRecoveryCodeStatusResult,
  WalletCustodyEmailOtpChallengeResult,
} from '@/core/rpcClients/relayer/walletRecoveryRotate';
export type { WalletRecoveryRotationAuthorization } from '@/SeamsWeb/operations/recovery/walletRecoveryRotation';
export type { WalletRecoveryRotationOutcome } from '@/core/signingEngine/walletCustody/walletRecoveryRotation';
export type {
  LinkedDeviceEmailOtpActivationStateV1,
  LinkedDeviceTargetEmailOtpActivationV1,
  LinkedDeviceTargetFactorActivationV1,
  LinkedDeviceTargetFactorV1,
  LinkedDeviceTargetPasskeyActivationV1,
  StartDevice2LinkingFlowArgs,
  StartDevice2LinkingFlowResults,
  StartDeviceLinkingOptionsDevice2,
} from '@/core/types/linkDevice';
export type {
  LinkedDeviceListResultV1,
  LinkedDeviceRevokeResultV1,
  LinkedDeviceSummaryV1,
} from '@protocol/device-linking';

type PublicThresholdEcdsaSessionKeyRef = Omit<
  ThresholdEcdsaSessionBootstrapResult['thresholdEcdsaKeyRef'],
  'ecdsaThresholdKeyId' | 'signingRootId' | 'signingRootVersion' | 'ecdsaDerivationExportArtifact'
>;

export type PublicThresholdEcdsaSessionBootstrapResult = Omit<
  ThresholdEcdsaSessionBootstrapResult,
  'thresholdEcdsaKeyRef'
> & {
  thresholdEcdsaKeyRef: PublicThresholdEcdsaSessionKeyRef;
};

export type SignTempoArgs = {
  /** A `WalletSessionRef` or bare wallet id. Omitted, resolves to the authenticated wallet. */
  walletSession?: WalletSessionInput;
  request: TempoSigningRequest;
  /** A configured Tempo network slug, or an exact target. */
  chainTarget: TempoChainSelector;
  /** Shows the Wallet card in the app's own dialog. Omitted: the Wallet's own modal. */
  presentation?: WalletSurfacePresentation;
  options?: {
    confirmationConfig?: Partial<ConfirmationConfig>;
    /** Internal host-only cancellation probe; ignored in wallet-router calls. */
    shouldAbort?: () => boolean;
    onEvent?: (event: SigningFlowEvent) => void;
  };
};

export type SignEvmTransactionArgs = {
  /** A `WalletSessionRef` or bare wallet id. Omitted, resolves to the authenticated wallet. */
  walletSession?: WalletSessionInput;
  request: EvmSigningRequest;
  /** A configured EVM network slug, or an exact target. */
  chainTarget: EvmChainSelector;
  /** Shows the Wallet card in the app's own dialog. Omitted: the Wallet's own modal. */
  presentation?: WalletSurfacePresentation;
  options?: {
    confirmationConfig?: Partial<ConfirmationConfig>;
    /** Internal host-only cancellation probe; ignored in wallet-router calls. */
    shouldAbort?: () => boolean;
    onEvent?: (event: SigningFlowEvent) => void;
  };
};

export type GetTempoFeeTokenPreferenceArgs = {
  chainTarget: TempoChainTarget;
  account: EvmAddress;
  timeoutMs?: number;
};

export type ValidateTempoFeeTokenArgs = {
  chainTarget: TempoChainTarget;
  feeToken: EvmAddress;
  timeoutMs?: number;
};

export type SetTempoFeeTokenPreferenceArgs = {
  walletSession: WalletSessionRef;
  chainTarget: TempoChainTarget;
  account: EvmAddress;
  feeToken: EvmAddress;
  feeCaps: {
    maxPriorityFeePerGas: bigint;
    maxFeePerGas: bigint;
  };
  gasLimit?: bigint;
  finalization?: {
    timeoutMs?: number;
    pollIntervalMs?: number;
    confirmations?: number;
  };
  options?: {
    confirmationConfig?: Partial<ConfirmationConfig>;
    shouldAbort?: () => boolean;
    onEvent?: (event: TempoNonceLifecycleEvent) => void;
  };
};

export type TempoNonceLifecycleEvent = SigningFlowEvent;

export type TempoNonceLifecycleOptions = {
  onEvent?: (event: TempoNonceLifecycleEvent) => void;
};

type ReportTempoNonceLifecycleBaseArgs = {
  walletSession: WalletSessionRef;
  signedResult: TempoSignedResult | EvmSignedResult;
  options?: TempoNonceLifecycleOptions;
};

export type ReportTempoBroadcastAcceptedArgs = ReportTempoNonceLifecycleBaseArgs & {
  txHash: `0x${string}`;
};

export type ReportTempoBroadcastRejectedArgs = ReportTempoNonceLifecycleBaseArgs & {
  error?: unknown;
};

export type ReportTempoFinalizedArgs = ReportTempoNonceLifecycleBaseArgs & {
  txHash?: `0x${string}`;
  receiptStatus?: 'success' | 'reverted';
};

export type ReportTempoDroppedOrReplacedArgs = ReportTempoNonceLifecycleBaseArgs & {
  reason: 'dropped' | 'replaced';
  txHash?: `0x${string}`;
};

export type ReconcileTempoNonceLaneArgs = ReportTempoNonceLifecycleBaseArgs;

export type TempoNonceLaneStatus = EvmFamilyNonceLaneStatus;

export type FinalizedEvmEip1559PayloadExpectation = {
  kind: 'evm_eip1559';
  to: EvmAddress | null;
  input: EvmBytes;
};

type FinalizedTempoEip2718CallPayloadExpectation = {
  to: EvmAddress;
  input: EvmBytes;
};

export type FinalizedTempoEip2718PayloadExpectation = {
  kind: 'tempo_eip2718_calls';
  calls: readonly [
    FinalizedTempoEip2718CallPayloadExpectation,
    ...FinalizedTempoEip2718CallPayloadExpectation[],
  ];
};

export type FinalizedEvmTxPayloadExpectation =
  FinalizedEvmEip1559PayloadExpectation | FinalizedTempoEip2718PayloadExpectation;

type FinalizedEvmEip1559PayloadObservation = {
  kind: 'evm_eip1559';
  to: string | null;
  input: string | null;
};

type FinalizedTempoEip2718CallPayloadObservation = {
  to: string | null;
  input: string | null;
  data: string | null;
};

type FinalizedTempoEip2718PayloadObservation = {
  kind: 'tempo_eip2718_calls';
  calls: readonly FinalizedTempoEip2718CallPayloadObservation[];
};

export type FinalizedEvmTxPayloadObservation =
  FinalizedEvmEip1559PayloadObservation | FinalizedTempoEip2718PayloadObservation;

export type FinalizedEvmTxPayloadVerification =
  | {
      kind: 'matched';
      expected: FinalizedEvmTxPayloadExpectation;
      observed: FinalizedEvmTxPayloadObservation;
    }
  | {
      kind: 'tx_unavailable';
      expected: FinalizedEvmTxPayloadExpectation;
    }
  | {
      kind: 'mismatch';
      expected: FinalizedEvmTxPayloadExpectation;
      observed: FinalizedEvmTxPayloadObservation;
    };

type ExecuteEvmFamilyTransactionBaseArgs = {
  /** A `WalletSessionRef` or bare wallet id. Omitted, resolves to the authenticated wallet. */
  walletSession?: WalletSessionInput;
  /** A configured EVM-family network slug, or an exact target. */
  chainTarget: EcdsaChainSelector;
  /** Shows the Wallet card in the app's own dialog. Omitted: the Wallet's own modal. */
  presentation?: WalletSurfacePresentation;
  postFinalizationCheck?: () => Promise<void>;
  finalization?: {
    timeoutMs?: number;
    pollIntervalMs?: number;
    confirmations?: number;
  };
  options?: {
    confirmationConfig?: Partial<ConfirmationConfig>;
    /** Internal host-only cancellation probe; ignored in wallet-router calls. */
    shouldAbort?: () => boolean;
    onEvent?: (event: TempoNonceLifecycleEvent) => void;
  };
};

/**
 * On the execute path `tx.chainId` is redundant: `chainTarget` already named the
 * chain, and a value that disagreed with it would be a bug. Omit it and the SDK
 * fills it from the resolved target. The sign-only paths keep it required,
 * because there is no target to derive it from there.
 */
type WithOptionalChainId<TRequest extends { tx: { chainId: number } }> = Omit<TRequest, 'tx'> & {
  tx: Omit<TRequest['tx'], 'chainId'> & { chainId?: number };
};

/** Execute an EIP-1559 transaction on a configured EVM chain. */
type ExecuteEvmTransactionArgs = Omit<ExecuteEvmFamilyTransactionBaseArgs, 'chainTarget'> & {
  /** A configured EVM network slug, or an exact target. */
  chainTarget: EvmChainSelector;
  request: WithOptionalChainId<EvmSigningRequest>;
  payloadExpectation?: FinalizedEvmEip1559PayloadExpectation;
};

/** Execute an EIP-2718 typed transaction on a configured Tempo chain. */
type ExecuteTempoTransactionArgs = Omit<ExecuteEvmFamilyTransactionBaseArgs, 'chainTarget'> & {
  /** A configured Tempo network slug, or an exact target. */
  chainTarget: TempoChainSelector;
  request: WithOptionalChainId<TempoSigningRequest>;
  payloadExpectation?: FinalizedTempoEip2718PayloadExpectation;
};

/**
 * The shared execute shape. Prefer the family-specific
 * `seams.evm.signAndSendTransaction` / `seams.tempo.signAndSendTransaction`, which keep
 * the request, the chain, and the payload expectation matched to one family.
 */
export type ExecuteEvmFamilyTransactionArgs =
  ExecuteEvmTransactionArgs | ExecuteTempoTransactionArgs;

export type ExecuteEvmFamilyTransactionResult = {
  txHash: `0x${string}`;
  signedResult: TempoSignedResult | EvmSignedResult;
  payloadVerification: FinalizedEvmTxPayloadVerification;
};

export type EmailOtpChallengeResult = {
  challengeId: string;
  otpChannel: WalletEmailOtpChannel;
  delivery: EmailOtpChallengeDelivery;
  emailHint?: string;
  expiresAtMs?: number;
};

export type EmailOtpOperationChallengeResult = EmailOtpChallengeResult & {
  ownerProofBindingDigest: string;
  walletAuthMethodId: string;
  signerSelection: import('@/core/signingEngine/session/emailOtp/publicTypes').EmailOtpUnlockSignerSelection;
};

export type GoogleEmailOtpRegistrationEnrollmentResult = EmailOtpEnrollmentMaterial & {
  registrationAuthorityId: string;
  challengeId?: never;
  otpCode?: never;
  delivery?: never;
  webauthn?: never;
  passkey?: never;
};

export type EmailOtpEcdsaCapabilityArgs = {
  walletSession: WalletSessionRef;
  /** Exact Email OTP method selected during challenge resolution. */
  walletAuthMethodId: string;
  chainTarget: ThresholdEcdsaChainTarget;
  keyHandle: string;
  ed25519Selection: import('@/core/signingEngine/session/emailOtp/publicTypes').EmailOtpUnlockEd25519Selection;
  providerIdentity: {
    provider: EmailOtpProvider;
    providerSubjectId: string;
  };
  emailOtpAuthPolicy?: EmailOtpAuthPolicy;
  relayUrl?: string;
  challengeId?: string;
  otpCode: string;
  registrationAttemptId?: string;
  emailOtpAuthorityEmail: string;
  onEvent?: (event: UnlockFlowEvent) => void;
};

export type EmailOtpEcdsaCapabilityResult = {
  recovery: EmailOtpBootstrapRecovery;
  bootstrap: PublicThresholdEcdsaSessionBootstrapResult;
  authorization: ExactWalletSessionAuthorization;
  authorizations: readonly [ExactWalletSessionAuthorization, ...ExactWalletSessionAuthorization[]];
};

export type GoogleEmailOtpWalletAuthRequestedMode = 'register' | 'login';
export type GoogleEmailOtpWalletAuthResolvedMode = 'register' | 'login';
export type GoogleEmailOtpWalletAuthDelivery = EmailOtpChallengeDelivery;

export type GoogleEmailOtpRegistrationOfferId = string & {
  readonly __googleEmailOtpRegistrationOfferId: unique symbol;
};

export type GoogleEmailOtpRegistrationCandidateId = string & {
  readonly __googleEmailOtpRegistrationCandidateId: unique symbol;
};

export type RegistrationFinalizeIdempotencyKey = string & {
  readonly __registrationFinalizeIdempotencyKey: unique symbol;
};

export function registrationFinalizeIdempotencyKeyFromString(
  value: string,
): RegistrationFinalizeIdempotencyKey {
  const normalized = value.trim();
  if (!normalized) throw new Error('Registration finalize idempotency key is required');
  return normalized as RegistrationFinalizeIdempotencyKey;
}

export type GoogleEmailOtpRegistrationCandidate = {
  candidateId: GoogleEmailOtpRegistrationCandidateId;
  walletId: WalletId;
};

export type GoogleEmailOtpRegistrationOffer = {
  kind: 'google_email_otp_registration_offer_v1';
  offerId: GoogleEmailOtpRegistrationOfferId;
  expiresAtMs: number;
  emailHint: string;
  candidates: readonly [
    GoogleEmailOtpRegistrationCandidate,
    ...GoogleEmailOtpRegistrationCandidate[],
  ];
  selectedCandidateId: GoogleEmailOtpRegistrationCandidateId;
  delivery?: never;
  challengeId?: never;
  otpCode?: never;
  webauthn?: never;
  passkey?: never;
};

export type GoogleEmailOtpRegistrationFinalizeInput = {
  kind: 'google_email_otp_registration_finalize_v1';
  offerId: GoogleEmailOtpRegistrationOfferId;
  candidateId: GoogleEmailOtpRegistrationCandidateId;
  idempotencyKey: RegistrationFinalizeIdempotencyKey;
  emailOtpEnrollment: GoogleEmailOtpRegistrationEnrollmentResult;
  walletId?: never;
  otpCode?: never;
  challengeId?: never;
  delivery?: never;
  webauthn?: never;
  passkey?: never;
};

export type GoogleEmailOtpWalletAuthEcdsaTargets =
  | { kind: 'configured' }
  | { kind: 'none' }
  | {
      kind: 'explicit';
      targets: readonly [ThresholdEcdsaChainTarget, ...ThresholdEcdsaChainTarget[]];
    };

export type GoogleEmailOtpWalletAuthFailureCode =
  | 'google_verification_failed'
  | 'google_account_registration_required'
  | 'email_otp_challenge_failed'
  /** This device holds no Email OTP factor for the wallet, so no code was sent. Link the device
   *  from one that has the wallet, or recover the wallet with a recovery code. */
  | 'email_otp_device_factor_missing'
  | 'email_otp_invalid_code'
  | 'email_otp_expired'
  | 'email_otp_rate_limited'
  | 'registration_failed'
  | 'registration_restore_required'
  | 'unlock_failed'
  | 'recovery_code_backup_incomplete'
  | 'local_signing_session_not_ready'
  | 'wallet_iframe_unavailable'
  | 'flow_cancelled'
  | 'flow_expired';

export type GoogleEmailOtpWalletAuthFailure = {
  code: GoogleEmailOtpWalletAuthFailureCode;
  message: string;
  retryAfterMs?: number;
  /** Set with `email_otp_device_factor_missing`: the wallet that the sign-in found, and the email
   *  it uses, so the app can offer device linking or recovery for that wallet. */
  account?: { walletId: WalletId; emailHint: string };
};

export type GoogleEmailOtpWalletAuthResult<T> =
  { ok: true; value: T } | { ok: false; error: GoogleEmailOtpWalletAuthFailure };

export type GoogleEmailOtpWalletAuthPromptCopy = {
  title: string;
  description: string;
  submitLabel: string;
  helperText: string;
};

export type GoogleEmailOtpWalletAuthSubmitSuccess = {
  walletId: WalletId;
  session: WalletSession;
  mode: GoogleEmailOtpWalletAuthResolvedMode;
};

export type GoogleEmailOtpWalletAuthRegistrationCompleted = {
  walletId: WalletId;
  session: WalletSession;
  registration: RegistrationResult;
  mode: 'register';
};

type GoogleEmailOtpWalletAuthBaseFlow = {
  kind: 'google_email_otp_wallet_auth_flow_v1';
  flowId: string;
  requestedMode: GoogleEmailOtpWalletAuthRequestedMode;
  mode: GoogleEmailOtpWalletAuthResolvedMode;
  walletId: WalletId;
  emailHint: string;
  prompt: GoogleEmailOtpWalletAuthPromptCopy;
  expiresAtMs: number;
  cancel(): Promise<void>;
};

export type GoogleEmailOtpWalletAuthRegistrationFlow = GoogleEmailOtpWalletAuthBaseFlow & {
  state: 'registration_ready';
  mode: 'register';
  completeRegistration(): Promise<
    GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthRegistrationCompleted>
  >;
  rerollWalletId(): Promise<
    GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthRegistrationFlow>
  >;
  delivery?: never;
  resend?: never;
  submit?: never;
};

export type GoogleEmailOtpWalletAuthLoginFlow = GoogleEmailOtpWalletAuthBaseFlow & {
  state: 'challenge_sent';
  mode: 'login';
  delivery: GoogleEmailOtpWalletAuthDelivery;
  resend(): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthFlow>>;
  submit(input: {
    otpCode: string;
  }): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthSubmitSuccess>>;
  completeRegistration?: never;
  rerollWalletId?: never;
};

export type GoogleEmailOtpWalletAuthFlow =
  GoogleEmailOtpWalletAuthRegistrationFlow | GoogleEmailOtpWalletAuthLoginFlow;

type GoogleEmailOtpWalletAuthStartBaseInput = {
  idToken: string;
  relayUrl?: string;
  ecdsaTargets?: GoogleEmailOtpWalletAuthEcdsaTargets;
  emailOtpAuthPolicy?: EmailOtpAuthPolicy;
  onEvent?: (event: RegistrationFlowEvent | UnlockFlowEvent) => void;
};

export type GoogleEmailOtpWalletAuthLoginTarget =
  | { readonly kind: 'discoverable' }
  | { readonly kind: 'wallet'; readonly walletId: WalletId | string };

export type GoogleEmailOtpWalletAuthStartInput = GoogleEmailOtpWalletAuthStartBaseInput &
  ExclusiveUnion<
    | { mode: 'login'; loginTarget: GoogleEmailOtpWalletAuthLoginTarget }
    | {
        mode: 'register';
        /** Start a fresh wallet even when this Google account already holds one. */
        replaceExistingWallet?: boolean;
        /** The exact signer set to provision when configuration defaults are insufficient. */
        signerSelection?: RegistrationSignerSetSelection;
        /** Choose how the wallet's recovery codes are backed up. */
        recoveryCodeBackup?: Extract<
          RegistrationHooksOptions['recoveryCodeBackup'],
          { readonly kind: 'defer_to_account_menu' | 'show_builtin_dialog' }
        >;
      }
  >;
export type RequestEmailCodeInput = ExclusiveUnion<
  | { method: 'google'; idToken: string; target: GoogleEmailOtpWalletAuthLoginTarget }
  | { method: 'email'; walletId: string; email: string }
> & {
  onEvent?: GoogleEmailOtpWalletAuthStartInput['onEvent'];
};

export type UnlockAccountOptions = {
  readonly with?: WalletAuthMethodPlugin['kind'];
  readonly onEvent?: LoginHooksOptions['onEvent'];
};

export interface AuthCapability {
  authenticate(input: ExternalAuthenticateInput): Promise<ExternalAuthResult<ExternalWalletAuthentication>>;
  prepareExternalAuth(walletId: string): Promise<ExternalAuthResult<ExternalAuthAttempt>>;
  prepareExternalAssociation(walletId: string): Promise<ExternalAuthResult<ExternalAuthAttempt<'associate'>>>;
  associateExternalAuth(input: ExternalAuthenticateInput): Promise<ExternalAuthResult<null>>;
  removeExternalAuth(input: {
    walletId: string;
    associationId: string;
  }): Promise<ExternalAuthResult<null>>;
  unlockWithAuthMethod(args: {
    walletId: WalletId | string;
    walletAuthMethodId: string;
    method: WalletAuthMethodPlugin['kind'];
    /** `step_up` re-authenticates inside an operation and shows no unlock success. Default `unlock`. */
    purpose?: 'unlock' | 'step_up';
  }): Promise<LoginAndCreateSessionResult>;
  onSessionChange(listener: (session: WalletSession) => void): () => void;
  unlock(walletId: string, options?: LoginHooksOptions): Promise<LoginAndCreateSessionResult>;
  /**
   * Unlocks the wallet of the account that is signed in to Seams Auth, with the method that
   * signed in. The wallet asks for a proof of that method. With VoiceID in `with` the
   * owner speaks instead, on a device where the wallet has VoiceID.
   */
  unlockAccount(options?: UnlockAccountOptions): Promise<{ walletId: WalletId }>;
  lock(): Promise<void>;
  getSession(walletId?: string): Promise<WalletSession>;
  getRecentUnlocks(): Promise<GetRecentUnlocksResult>;
  hasPasskey(walletId: string): Promise<boolean>;
  requestEmailCode(
    args: RequestEmailCodeInput,
  ): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthLoginFlow>>;
  unlockWithEmailCode(args: {
    challenge: GoogleEmailOtpWalletAuthLoginFlow;
    code: string;
  }): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthSubmitSuccess>>;
  startGoogleSignIn(
    args: GoogleEmailOtpWalletAuthStartInput,
  ): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthFlow>>;
}

export interface RegistrationCapability {
  getAuthMethodAvailability(args: {
    walletId: WalletId | string;
    method: WalletAuthMethodPlugin['kind'];
  }): Promise<AuthMethodAvailability>;
  setAuthMethodEnabled(args: {
    walletId: WalletId | string;
    method: WalletAuthMethodPlugin['kind'];
    enabled: boolean;
  }): Promise<AuthMethodAvailability>;
  /** Activate an enabled host plugin after an owner unlock. */
  activateAuthMethod(args: {
    walletId: WalletId | string;
    method: WalletAuthMethodPlugin['kind'];
  }): Promise<AuthMethodActivationResult>;
  getNearAccountState(args: { walletId: WalletId | string }): Promise<NearProvisioningState | null>;
  onNearAccountChange(listener: (event: NearProvisioningStateChangedEvent) => void): () => void;
  /**
   * Waits for a pending NEAR account to become ready.
   *
   * A mixed registration returns `ecdsa_wallet_registered_near_pending`, which
   * carries no NEAR account id — this is how you get one without hand-rolling
   * the subscribe/read/timeout race. Resolves (never rejects) on `near_ready`,
   * `near_failed_retryable`, or timeout; rejects only if `signal` aborts.
   *
   * @param args.timeoutMs defaults to 120_000
   */
  waitForNearAccount(args: {
    walletId: WalletId | string;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<WaitForNearAccountResult>;
  addSigner(args: {
    walletId: WalletId | string;
    rpId: string;
    signerSelection: AddSignerSelection;
    options?: RegistrationHooksOptions;
  }): Promise<RegistrationResult>;
  addPasskey(args: {
    walletId: WalletId | string;
    rpId: string;
    options?: AddPasskeyHooksOptions;
  }): Promise<AddPasskeyResult>;
  /**
   * Gives the wallet to a method of the signed-in account that has no access to it yet. The wallet
   * makes no new method: the user proves the one that auth has.
   */
  addAccountMethod(args: {
    walletId: WalletId | string;
    methodId: string;
    options?: Pick<AddPasskeyHooksOptions, 'onEvent'>;
  }): Promise<AddPasskeyResult | AddEmailOtpResult>;
  /**
   * Adds an Email OTP method to a wallet that already unlocks with a passkey.
   * The selected Wallet Session supplies the source method and authority; the
   * caller supplies only the address being verified and the code that verifies
   * it, the same way `registerWallet` and `loginWithEmailOtp*` do.
   */
  addEmail(args: {
    walletId: WalletId | string;
    emailAddress: string;
    options?: AddEmailOtpHooksOptions;
  }): Promise<AddEmailOtpResult>;
  /**
   * Retire one auth method, authorized by a different active one.
   *
   * The inverse of the two addition branches. The proof never comes from the
   * method being removed, so a credential the user has lost can still be
   * retired by the one they still hold.
   */
  removeAuthMethod(args: {
    walletId: WalletId | string;
    walletAuthMethodId: string;
  }): Promise<RevokeAuthMethodResult>;
  registerOwnerWallet(args: {
    authMethod: Extract<RegistrationAuthMethodInput, { kind: 'passkey' }>;
    wallet?: RegisterWalletInput;
    signerSelection: RegistrationSignerSetSelection;
    options?: RegistrationHooksOptions;
  }): Promise<RegistrationResult>;

  registerWallet(args: {
    authMethod: WalletRegistrationAuthMethod;
    /** Omit to let the server assign a new wallet ID. */
    wallet?: RegisterWalletInput;
    /** Omit to use the configured chains and signer provisioning defaults. */
    signerSelection?: RegistrationSignerSetSelection;
    options?: RegistrationHooksOptions;
  }): Promise<RegistrationResult>;
}

/**
 * Names the wallet and NEAR account a call authorizes.
 *
 * Both are optional: omitted, they resolve to the currently **authenticated**
 * wallet and its NEAR account. Pass them explicitly to target an exact subject —
 * required whenever the application manages more than one wallet at a time.
 */
type NearSubjectInput = {
  /** A `WalletSessionRef`, or a bare wallet id. */
  walletSession?: WalletSessionInput;
  /** A `NearAccountRef`, or a bare NEAR account id. */
  nearAccount?: NearAccountRef | string;
};

export interface NearSignerCapability {
  prepareOwnerTransaction(input: import('./ownerNearOperation').PrepareOwnerNearTransaction): import('./ownerNearOperation').OwnerNearOperation;
  resumeOwnerTransaction(input: import('./ownerNearOperation').ResumeOwnerNearTransaction): import('./ownerNearOperation').OwnerNearOperation;

  /** Returns false only for an absent account; unavailable RPC reads reject. */
  accountExists(accountId: string): Promise<boolean>;

  signAndSendTransaction(
    args: NearSubjectInput & {
      receiverId: string;
      actions: ActionArgs[];
      options?: SignAndSendTransactionHooksOptions;
      /** Shows the Wallet card in the app's own dialog. Omitted: the Wallet's own modal. */
      presentation?: WalletSurfacePresentation;
    },
  ): Promise<ActionResult>;

  signTransaction(
    args: NearSubjectInput & {
      transaction: TransactionInput;
      options?: SignTransactionHooksOptions;
    },
  ): Promise<SignTransactionResult>;

  sendTransaction(
    args: NearSubjectInput & {
      signedTransaction: SignedTransaction;
      options?: SendTransactionHooksOptions;
    },
  ): Promise<ActionResult>;

  signDelegateAction(
    args: NearSubjectInput & {
      delegate: DelegateActionInput;
      options?: DelegateActionHooksOptions;
    },
  ): Promise<SignDelegateActionResult>;

  sendDelegateAction(args: {
    relayerUrl: string;
    signedDelegate: SignedDelegate | WasmSignedDelegate;
    hash: string;
    signal?: AbortSignal;
    options?: DelegateRelayHooksOptions;
  }): Promise<DelegateRouterApiResult>;

  signAndSendDelegateAction(
    args: NearSubjectInput & {
      delegate: DelegateActionInput;
      relayerUrl: string;
      signal?: AbortSignal;
      options?: SignAndSendDelegateActionHooksOptions;
    },
  ): Promise<SignAndSendDelegateActionResult>;

  signMessage(
    args: NearSubjectInput & {
      params: SignNEP413MessageParams;
      options?: SignNEP413HooksOptions;
    },
  ): Promise<SignNEP413MessageResult>;
}

/**
 * Post-broadcast lifecycle. `signAndSendTransaction` drives all of it; reach for
 * these only when your application broadcasts the signed payload itself.
 */
interface EvmFamilyAdvancedCapability {
  reportBroadcastAccepted(args: ReportTempoBroadcastAcceptedArgs): Promise<void>;
  reportBroadcastRejected(args: ReportTempoBroadcastRejectedArgs): Promise<void>;
  reportFinalized(args: ReportTempoFinalizedArgs): Promise<void>;
  reportDroppedOrReplaced(args: ReportTempoDroppedOrReplacedArgs): Promise<void>;
  reconcileNonceLane(args: ReconcileTempoNonceLaneArgs): Promise<TempoNonceLaneStatus>;
}

/**
 * Tempo signing — EIP-2718 typed transactions.
 *
 * Deliberately separate from `seams.evm`: a Tempo transaction is a different
 * envelope with a different signed result (`senderHashHex`, not `txHashHex`) and
 * its own fee-token model. The two namespaces mirror each other's method names
 * so the shape is familiar, without unioning two chain families into one call.
 */
export interface TempoSignerCapability {
  /** Sign an EIP-2718 typed transaction without broadcasting. */
  signTransaction(args: SignTempoArgs): Promise<TempoSignedResult>;
  /** Sign, broadcast, and await finalization. The usual entry point. */
  signAndSendTransaction(
    args: ExecuteTempoTransactionArgs,
  ): Promise<ExecuteEvmFamilyTransactionResult>;
  /** Post-broadcast lifecycle reporting; `signAndSendTransaction` already drives it. */
  readonly advanced: EvmFamilyAdvancedCapability;

  /** Tempo pays fees in a configurable token; this is that preference. */
  getFeeToken(args: GetTempoFeeTokenPreferenceArgs): Promise<EvmAddress | null>;
  validateFeeToken(args: ValidateTempoFeeTokenArgs): Promise<TempoFeeTokenValidation>;
  setFeeToken(args: SetTempoFeeTokenPreferenceArgs): Promise<ExecuteEvmFamilyTransactionResult>;
}

/**
 * EVM signing — EIP-1559 transactions on a configured EVM chain.
 *
 * Mirrors `seams.tempo` method for method. The two stay separate because the
 * envelopes and the signed results differ: this one yields `txHashHex`, Tempo's
 * yields `senderHashHex`.
 */
export interface EvmSignerCapability {
  /** Sign an EIP-1559 transaction without broadcasting. */
  signTransaction(args: SignEvmTransactionArgs): Promise<EvmSignedResult>;
  /** Sign, broadcast, and await finalization. The usual entry point. */
  signAndSendTransaction(
    args: ExecuteEvmTransactionArgs,
  ): Promise<ExecuteEvmFamilyTransactionResult>;
  /** Post-broadcast lifecycle reporting; `signAndSendTransaction` already drives it. */
  readonly advanced: EvmFamilyAdvancedCapability;
}

export type WalletRecoveryOwnerFactor =
  { readonly kind: 'passkey' } | { readonly kind: 'email_otp' };

export interface RecoveryCapability {
  syncAccount(args: {
    walletId?: string;
    options?: SyncAccountHooksOptions;
  }): Promise<SyncAccountResult>;

  getCodeStatus(args: {
    walletId: string;
    authorization: WalletRecoveryOwnerFactor;
  }): Promise<WalletRecoveryCodeStatusResult>;

  confirmBackup(args: {
    walletId: string;
    authorization: WalletRecoveryOwnerFactor;
  }): Promise<WalletRecoveryBackupAcknowledgementResult>;

  requestWalletCustodyEmailOtpChallenge(args: {
    walletId: string;
    providerSubjectId: string;
    operation: WalletOwnerAdminOperation;
    payload: Record<string, unknown>;
    requestOrigin?: string;
  }): Promise<WalletCustodyEmailOtpChallengeResult>;

  rotateCodes(args: {
    walletId: string;
    authorization: WalletRecoveryRotationAuthorization;
  }): Promise<WalletRecoveryRotationOutcome>;
}

export interface DevicesCapability {
  startLinking(args: StartDevice2LinkingFlowArgs): Promise<StartDevice2LinkingFlowResults>;

  cancelLinking(): Promise<void>;

  approveLinking(
    qrData: QrLinkedDeviceSessionPayloadV5,
    options: ScanAndLinkDeviceOptionsDevice1,
  ): Promise<LinkDeviceResult>;

  list(args: {
    walletId: string;
    limit: number;
    cursor: string | null;
  }): Promise<LinkedDeviceListResultV1>;

  remove(args: {
    walletId: string;
    walletAuthMethodId: string;
  }): Promise<LinkedDeviceRevokeResultV1>;
}

type KeyExportUiOptions = SigningEngineExportKeypairWithUIInput['options'];

/**
 * What `exportKey` did. A missing export lane or material rejects with an exact
 * export-lane or material error instead.
 */
export type KeyExportOutcome = { kind: 'exported' };

export type ExportKeyInput = ExclusiveUnion<
  | {
      kind: 'ed25519';
      /** A `WalletSessionRef` or bare wallet id. Omitted, resolves to the authenticated wallet. */
      walletSession?: WalletSessionInput;
      /** Omitted, resolves to the authenticated wallet's NEAR account. */
      nearAccount?: NearAccountRef | string;
      options?: KeyExportUiOptions;
    }
  | {
      kind: 'ecdsa';
      /** A `WalletSessionRef` or bare wallet id. Omitted, resolves to the authenticated wallet. */
      walletSession?: WalletSessionInput;
      /** A configured EVM-family network slug, or an exact target. */
      chainTarget: EcdsaChainSelector;
      options?: KeyExportUiOptions;
    }
>;

export interface KeyExportCapability {
  /**
   * Resolve the exact export lane, then open the wallet-origin export viewer.
   */
  exportKey(input: ExportKeyInput): Promise<KeyExportOutcome>;
}

export interface PreferencesCapability {
  /** Wait for writes queued before this call; reject if any of them failed. */
  flush(): Promise<void>;
  setCurrentWallet(walletId: WalletId): void;
  getCurrentWalletId(): WalletId | null;
  onConfirmationConfigChange(callback: (config: ConfirmationConfig) => void): () => void;
  onCurrentWalletChange(callback: (walletId: WalletId | null) => void): () => void;
  setConfirmationBehavior(behavior: ConfirmationBehavior): void;
  setConfirmationConfig(config: Partial<ConfirmationConfig>): void;
  getConfirmationConfig(): ConfirmationConfig;
}
