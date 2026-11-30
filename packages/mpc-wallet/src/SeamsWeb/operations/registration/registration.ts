import { walletWebAuthnChallengeB64u } from '@protocol/walletAudience';
import type { AccountMethod } from '@/account/walletAccount';
import type { WalletEmailOtpEnrollmentMaterialV1 } from '@protocol/registration/registrationAuthMethodInput';
import { openPasskeyRegistrationEd25519Material, passkeyRegistrationLocalMaterialIdentity, prepareOwnerRegistrationPublication } from './registrationPasskeyMaterial';
import { publicationInputFromPending } from './pendingRegistrationRecovery';
import type { WalletSessionHome } from '@protocol/device-linking/contracts';
import {
  buildWalletHomeRoutingHeaders,
  buildWalletSessionAuthorizationHeaders,
} from '../../../core/rpcClients/relayer/relayerHttp';
import { recordWalletCustodyTiming } from '@/core/signingEngine/walletCustody/ceremonyDriver';
import { registrationSelectionIncludesNear } from './registrationSignerSet';
import { walletSessionPreservesCapabilities } from '@protocol/device-linking/activeWalletSession';
import { listConfiguredThresholdEcdsaPublicationTargets } from '@/SeamsWeb/operations/session/thresholdEcdsaProvisioning';
import type {
  ActiveWalletSessionV1,
  WalletSessionOperationCredentialV1,
} from '@protocol/device-linking/contracts';
import { walletSessionAuthorizations } from '@/core/indexedDB';
import {
  registrationProjectionFromPending,
  restorePendingNearRegistrationMaterial,
} from './pendingRegistrationRecovery';
import {
  planPendingNearRegistration,
  preparePendingNearRegistration,
  type PendingNearRegistrationContinuationV1,
} from '@/core/indexedDB/pendingWalletRegistrationCommit';
import { isObject } from '@shared/utils/validation';
import { scheduleEcdsaSessionPresignaturePrefill } from '../auth/scheduleEcdsaSessionPresignaturePrefill';
import { resolveConfiguredWalletSessionBudget } from '../auth/unlockSessionPolicy';
import { WalletSessionStatusReadScope } from '@/core/rpcClients/relayer/walletSessionAuthorizationStatus';
import {
  parseCorrelationId,
  parseDigestB64u,
  parseIsoTimestamp,
  type CorrelationId,
} from '@shared/utils/canonicalPrimitives';
import {
  parseWalletAuthMethodId,
  parseThresholdEd25519SessionId,
  type WebAuthnRpId,
} from '@protocol/domainIds';
import type {
  CreateRegistrationFlowEventInput,
  RegistrationFlowEvent,
  RegistrationHooksOptions,
  WalletRecoveryCodeBackupAcknowledgementV1,
  WalletRecoveryCodeBackupDuringRegistrationV1,
  WalletRecoveryCodeBackupRequestV1,
  WalletFlowAuthMethod,
} from '@/core/types/sdkSentEvents';
import type {
  NearProvisioningErrorCode,
  NearProvisioningState,
  RegistrationNearProvisioningState,
  RegistrationResult,
} from '@/core/types/seams';
import {
  publishNearProvisioningState,
  runSingleFlightNearProvisioning,
} from '@/core/signingEngine/flows/registration/nearProvisioningRegistry';
import { resolveManagedRuntimeScopeBootstrap } from '@/core/config/managedRuntimeScope';
import {
  cloneAuthenticatorOptions,
  type AuthenticatorOptions,
} from '@/core/types/authenticatorOptions';
import { createRegistrationFlowEvent, RegistrationEventPhase } from '@/core/types/sdkSentEvents';
import type { RegistrationWebContext } from '@/SeamsWeb/signingSurface/types';
import type {
  NearRegistrationContinuationSigningSurface,
  JoinedWalletCustodyNearEd25519KeySetV1,
} from '@/SeamsWeb/signingSurface/ports';
import type { WorkerResourceWarmupDiagnostics } from '@/core/signingEngine/assembly/warmup';
import type {
  EmailOtpEd25519YaoRecoveryBootstrapV1,
  EmailOtpYaoPrewarmOutcome,
} from '@/core/signingEngine/workerManager/workerTypes';
import { type ConfirmationConfig } from '@/core/types/signer-worker';
import { getUserFriendlyErrorMessage } from '@shared/utils/errors';
import { alphabetizeStringify, sha256BytesUtf8, sha256HexUtf8 } from '@shared/utils/digests';
import { redactCredentialExtensionOutputs } from '@/core/signingEngine/webauthnAuth/credentials/credentialExtensions';
import { IndexedDBManager } from '@/core/indexedDB';
import { exactPasskeyWalletAuthAuthorityRefForCredential } from '@/SeamsWeb/operations/authMethods/passkey/exactPasskeyAuthority';
import type { WebAuthnAuthenticationCredential } from '@/core/types/webauthn';
import type {
  WalletIframeAuthMenuSessionId,
  WalletIframeRequestId,
} from '@/core/types/walletIframeIdentity';
import {
  webAuthnPromptCoordinator,
  type HostedAuthMenuRegistrationWebAuthnPromptOwner,
  type ReservedRegistrationWebAuthnPrompt,
  type WebAuthnPromptCancellation,
} from '@/core/signingEngine/stepUpConfirmation/passkeyPrompt/webauthnPromptCoordinator';
import type { WalletId } from '@protocol/registration/registrationIntent';
import type { ActiveWalletAuthMethodRecordV2 } from '@protocol/walletAuthMethodRecord';
import type {
  AddSignerSelection,
  RegistrationEvmFamilyEcdsaSignerPlan,
  RegistrationNearEd25519SignerPlan,
  RegistrationSignerPlan,
  RegistrationSignerRequest,
  RegistrationSignerSetSelection,
  RegistrationNearAccountProvisioning,
} from '@protocol/registration/registrationSignerPlan';
import type {
  RegistrationAuthMethodInput,
  RegisterWalletInput,
} from '@protocol/registration/registrationAuthMethodInput';
import { parseNearEd25519SigningKeyId, walletIdFromString } from '@protocol/registration/registrationIds';
import {
  findRegistrationSignerPlanEvmFamilyEcdsaBranch,
  findRegistrationSignerPlanNearEd25519Branch,
  registrationEvmFamilyEcdsaBranchKey,
  registrationSignerPlanFromSelection,
} from '@protocol/registration/registrationSignerPlan';
import { base64UrlDecode, base64UrlEncode } from '@shared/utils/base64';
import { base58Encode } from '@shared/utils/base58';
import { parseWebAuthnCredentialIdB64u } from '@protocol/domainIds';
import {
  buildEmailOtpEnvelopeFactor,
  buildPasskeyEnvelopeFactor,
  walletCustodyCommitPayloadWithRecoveryBackupAcknowledgement,
  type PasskeyCustodyEnvelopeRecord,
  type WalletCustodyCeremonyCommitPayload,
} from '@protocol/passkey-custody';
import {
  WALLET_CUSTODY_ED25519_MATERIAL_KEY_KIND,
  type LoadedWalletCustodyEd25519MaterialV1,
} from '@/core/signingEngine/walletCustody/ed25519SeedMaterial';
import {
  joinCustodyJsonFromEstablishedCommitPayload,
  walletCustodyCommitPayloadForWire,
} from '@/core/signingEngine/walletCustody/registrationCeremony';
import {
  openWalletCustodyEd25519ActiveClientV1,
  walletCustodyCacheEnvelopeFromRecordV1,
} from '@/core/signingEngine/walletCustody/openCustodyCache';
import { buildRecoveredCustodyEnvelopeRecord } from '@/core/signingEngine/walletCustody/recoveryReplacementEnvelope';
import { rememberPasskeyCustodySessionEnvelope } from '@/core/signingEngine/session/passkey/passkeyCustodySessionCache';
import { nearEd25519SignerBindingFromBoundaryFields } from '@/core/signingEngine/session/identity/exactSigningLaneIdentity';
import {
  toParticipantId,
  toRpId,
} from '@/core/signingEngine/session/identity/evmFamilyEcdsaIdentity';
import {
  parseEcdsaClientVerifyingPublicKey33B64u,
  parseEcdsaRelayerKeyId,
  parseEcdsaRoleLocalBindingDigest,
  parseEcdsaThresholdKeyId,
} from '@/core/signingEngine/session/keyMaterialBrands';
import {
  parseSdkEcdsaDerivationSigningRootId,
  parseSdkEcdsaDerivationSigningRootVersion,
} from '@protocol/threshold/ecdsaDerivationRoleLocalBootstrap';
import { requireEvmFamilySigningKeySlotId } from '@protocol/signing-lanes';
import {
  thresholdEcdsaChainTargetFromChainFamily,
  toWalletId,
  type ThresholdEcdsaChainTarget,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { computeAddSignerIntentDigest } from '@/utils/intentDigest';
import {
  setupWalletRegistration,
  prewarmWalletRegistrationRoutes,
  createWalletAddSignerIntent,
  finalizeWalletAddSigner,
  isEmailOtpWalletRegistrationFinalizeResponse,
  parseWalletRegistrationEcdsaDerivationRespond,
  activateWalletRegistration,
  completeWalletRegistrationNearProvisioning,
  respondWalletRegistration,
  startWalletAddSigner,
  type WalletRegistrationActivateResponseV2,
  type WalletRegistrationSetupEcdsaPreparePayload,
  type WalletRegistrationRespondEd25519DeferredWork,
  type WalletRegistrationEcdsaPreparePayload,
  type WalletRegistrationSetupSuccessV2,
  type WalletAddSignerFinalizeResponse,
  type WalletAddSignerStartResponse,
} from '@/core/rpcClients/relayer/walletRegistration';
import {
  collectAccountPasskeyAuthority,
  collectPasskeyRegistrationAuthority,
  collectPasskeyRegistrationAuthorityFromCredential,
  type RegistrationPasskeyProof,
} from '@/SeamsWeb/operations/authMethods/passkey/registrationAuthority';
import { showWalletRecoveryCodeBackupUi } from '@/SeamsWeb/operations/recovery/walletRecoveryCodeBackup';
import {
  pendingWalletRecoveryCodeBackupRepository,
  type PendingWalletRecoveryBackupRef,
} from '@/core/indexedDB/seamsWalletDB/pendingWalletRecoveryCodeBackup';
import type { RegistrationFinalizeIdempotencyKey } from '@/SeamsWeb/publicApi/types';
import { registrationFinalizeIdempotencyKeyFromString } from '@/SeamsWeb/publicApi/types';
import type { RegistrationEmailProof } from '@/SeamsWeb/operations/authMethods/emailOtp/registrationAuthority';
import { collectEmailOtpRegistrationAuthority } from '@/SeamsWeb/operations/authMethods/emailOtp/registrationAuthority';
import type { PrepareEmailOtpRegistrationEnrollmentMaterialInternalResult as EmailOtpRegistrationEnrollmentMaterial } from '@/core/signingEngine/flows/signEvmFamily/emailOtpPublic';
import { requirePasskeyPrfFirstB64u } from '@/SeamsWeb/operations/authMethods/passkey/ecdsaBootstrap';
import {
  buildEmailOtpAuthContext,
  emailOtpAuthContextEmailHashHex,
  emailOtpAuthContextProvider,
  emailOtpAuthContextProviderUserId,
  type ThresholdEcdsaEmailOtpAuthContext,
} from '@/core/signingEngine/session/identity/laneIdentity';
import {
  buildEmailOtpWalletAuthAuthority,
  parseEmailOtpWalletAuthAuthority,
  walletAuthAuthorityRef,
  type EmailOtpProvider,
  type WalletAuthAuthorityRef,
} from '@protocol/walletAuthAuthority';
import { parseCanonicalEcdsaServerActivationRequest } from '@protocol/router-ab/ecdsaCapabilityActivation';
import { admitVerifiedPasskeyEd25519YaoAddSignerV1 } from '@/core/signingEngine/flows/registration/services/passkeyEd25519YaoAddSigner';
import { joinCustodyWireFromEnvelopeRecord } from '@/core/signingEngine/walletCustody/joinCustodyWire';
import type { WalletCustodyCacheEnvelopeV1 } from '@/core/signingEngine/walletCustody/openCustodyCache';
import { nearEd25519YaoMaterialActivationFromMetadata } from '@/core/signingEngine/session/material/nearEd25519YaoMaterialActivation';
import { persistPasskeyEd25519YaoSignerMaterialV1 } from '@/core/signingEngine/session/passkey/ed25519YaoLocalMaterial';
import type { StoreWalletSignerFinalizeRollbackReceipt } from '@/core/indexedDB/seamsWalletDB/repositories';
import { toAccountId } from '@/core/types/accountIds';
import { normalizeRuntimePolicyScope } from '@protocol/threshold/signingRootScope';
import type { ActiveWalletAuthorityV1 } from '@protocol/authorization/walletAuthority';
import type {
  RegistrationEstablishedSessionResultV2,
  RegistrationEstablishedSessionV2,
} from '@protocol/registration/registrationEstablishedSession';
import {
  prepareWalletEcdsaRegistrationPublication,
  prepareWalletEd25519RegistrationPublication,
  prepareWalletEmailOtpEd25519RegistrationPublication,
} from '@/core/signingEngine/flows/registration/accountLifecycle';
import {
  establishUnlockedWalletEd25519ExportRootCapabilityV1,
  walletCustodyCeremonyTransportFromWorkerContextV1,
} from '@/core/signingEngine/walletCustody/unlockedEd25519ExportRootCapability';
import { deriveImplicitNearAccountIdFromEd25519PublicKey } from '@shared/utils/near';
import {
  createRouterAbTraceContextV1,
  type RouterAbTraceContextV1,
} from '@protocol/router-ab/routerAbTraceContext';
import {
  parseRouterAbEcdsaVerifiedClientActivationFactsV1,
  type RouterAbEcdsaVerifiedClientActivationFactsV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import {
  RegistrationTimingRecorder,
  RegistrationWarmupDiagnostics,
  assertNever,
  createFailedRegistrationTimingSummary,
  createSucceededRegistrationTimingSummary,
  emitRegistrationTimingSpan,
  emitRegistrationTimingSummary,
  emitNearRegistrationTiming,
  recordRegistrationServerTimingBuckets,
  recordStrictEcdsaServerTimingBuckets,
  registrationTimingSignerSetFromPlan,
  roundDurationMs,
  zeroEmailOtpYaoPrewarmDiagnostics,
} from './registrationTiming';
import {
  RegistrationEcdsaSession,
  buildStrictRegistrationClientBootstrap,
  closeStrictEcdsaRegistrationCeremony,
  finalizeStrictEcdsaFamilyLocalActivation,
  measureStrictEcdsaCeremonyStep,
  requireIssuedRegistrationEstablishedSession,
  registrationRouteHeaders,
  runStrictEcdsaFamilyCeremony,
} from './registrationStrictEcdsa';
import {
  admitDeferredNearRegistration,
  buildRegistrationEmailOtpEd25519SessionState,
  RegistrationPasskeyAuthority,
  passkeyWalletAuthAuthorityFromCredential,
  prewarmPasskeyNearRegistration,
  registrationEd25519MaterialFacts,
  buildRegistrationPasskeyEd25519SessionHydration,
  requireEd25519YaoRegistrationPublicResultMatches,
  requireEmailOtpEd25519YaoRegistrationPublicResultMatches,
  requireEmailOtpRegistrationEnrollmentMaterial,
  requirePasskeyRegistrationIntent,
} from './registrationEd25519Yao';
import {
  buildRegistrationPersistenceAuth,
  buildRegistrationPersistenceEcdsa,
  buildRegistrationPersistencePlan,
  buildPendingRegistrationCommit,
  commitRegistrationPersistencePlan,
  finalizeRegistrationEcdsaSessions,
  finalizeResponseViewFromActivatedEcdsa,
  requireFinalizedPasskeyCredentialPublicKeyB64u,
  requireWebAuthnRpId,
  type RegistrationPersistenceAuth,
  type RegistrationPersistencePlan,
} from './registrationTerminalCommit';
import type { PendingWalletRegistrationCommitV1 } from '@/core/indexedDB';
import type { PendingWalletRegistrationEd25519MetadataV1 } from '@/core/indexedDB/pendingWalletRegistrationCommit';
import { walletHasOtherNearKey } from './pendingEcdsaRegistrationRecoveryValidation';
import {
  ROUTER_AB_ED25519_YAO_EMAIL_OTP_RECOVERY_BOOTSTRAP_KIND_V1,
  sameRouterAbEd25519YaoRegistrationAdmissionRequestV1,
  sameRouterAbEd25519YaoActivationBindingV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
// Re-exported so this module's public surface is unchanged by the move.
export {
  REGISTRATION_TIMING_LABEL,
  emitRegistrationTimingSpan,
  parseYaoServerTimingBuckets,
  recordStrictEcdsaServerTimingBuckets,
} from './registrationTiming';

// Registration forces a visible, clickable confirmation for cross-origin safety.

async function confirmWalletRecoveryCodesBackedUp(
  context: RegistrationWebContext,
  walletId: string,
  backup: WalletRecoveryCodeBackupDuringRegistrationV1 | undefined,
  recoveryCodes: readonly string[],
): Promise<PendingWalletRecoveryBackupRef | null> {
  if (recoveryCodes.length !== 10 || new Set(recoveryCodes).size !== 10) {
    throw new Error('Wallet custody must issue exactly ten distinct recovery codes');
  }
  const request = {
    kind: 'wallet_recovery_code_backup_request_v1' as const,
    walletId,
    recoveryCodes,
    continuation: 'registration_may_defer' as const,
  };
  const acknowledgement = await resolveRegistrationRecoveryCodeBackup({
    backup,
    context,
    request,
  });
  switch (acknowledgement?.kind) {
    case 'wallet_recovery_codes_backed_up_v1':
      return null;
    case 'wallet_recovery_code_backup_deferred_v1':
      return await pendingWalletRecoveryCodeBackupRepository.write({ walletId, recoveryCodes });
    default:
      throw new Error('Wallet recovery-code backup result is invalid');
  }
}

type PendingRecoveryBackupRefHolder = { value: PendingWalletRecoveryBackupRef | null };

async function confirmWalletRecoveryCodesBackedUpInto(
  holder: PendingRecoveryBackupRefHolder,
  context: RegistrationWebContext,
  walletId: string,
  backup: WalletRecoveryCodeBackupDuringRegistrationV1 | undefined,
  recoveryCodes: readonly string[],
): Promise<void> {
  holder.value = await confirmWalletRecoveryCodesBackedUp(
    context,
    walletId,
    backup,
    recoveryCodes,
  );
}

async function resolveRegistrationRecoveryCodeBackup(input: {
  readonly backup: WalletRecoveryCodeBackupDuringRegistrationV1 | undefined;
  readonly context: RegistrationWebContext;
  readonly request: WalletRecoveryCodeBackupRequestV1;
}): Promise<WalletRecoveryCodeBackupAcknowledgementV1> {
  if (!input.backup) return { kind: 'wallet_recovery_code_backup_deferred_v1' };
  switch (input.backup.kind) {
    case 'defer_to_account_menu':
      return { kind: 'wallet_recovery_code_backup_deferred_v1' };
    case 'show_builtin_dialog':
      return await showWalletRecoveryCodeBackupUi(
        input.request,
        input.context.signingEngine.getWalletIframeSurfaceMeasurementBinding(),
      );
    case 'custom_handler':
      return await input.backup.handler(input.request);
    default:
      return assertNever(input.backup);
  }
}

function zeroizeArrayBuffer(buffer: ArrayBuffer): void {
  if (buffer.byteLength > 0) new Uint8Array(buffer).fill(0);
}

function walletCustodyRegistrationMaterial(args: {
  established: JoinedWalletCustodyNearEd25519KeySetV1;
  walletId: string;
  nearAccountId: string;
  nearEd25519SigningKeyId: string;
  signerSlot: number;
}): LoadedWalletCustodyEd25519MaterialV1 {
  const metadata = args.established.metadata;
  return {
    binding: {
      kind: WALLET_CUSTODY_ED25519_MATERIAL_KEY_KIND,
      applicationBindingDigestB64u: args.established.localMaterial.applicationBindingDigestB64u,
      registeredPublicKeyB64u: base64UrlEncode(metadata.registeredPublicKey),
      participantIds: metadata.participantIds,
      stateEpoch: String(metadata.stateEpoch),
      walletId: args.walletId,
      nearAccountId: args.nearAccountId,
      nearEd25519SigningKeyId: args.nearEd25519SigningKeyId,
      signerSlot: args.signerSlot,
      signingWorkerId: metadata.scope.signing_worker_id,
      signingWorkerVerifyingShareB64u: base64UrlEncode(metadata.signingWorkerVerifyingShare),
    },
    sealed: {
      ciphertextB64u: args.established.localMaterial.b64u,
      nonceB64u: args.established.localMaterial.nonceB64u,
    },
  };
}

function pendingRegistrationEd25519MetadataFromJoined(
  joined: Pick<JoinedWalletCustodyNearEd25519KeySetV1, 'metadata'>,
): PendingWalletRegistrationEd25519MetadataV1 {
  const metadata = joined.metadata;
  return {
    materialActivation: nearEd25519YaoMaterialActivationFromMetadata(metadata),
    registeredPublicKeyB64u: base64UrlEncode(metadata.registeredPublicKey),
    signingWorkerVerifyingShareB64u: base64UrlEncode(metadata.signingWorkerVerifyingShare),
    stateEpoch: String(metadata.stateEpoch),
    signingWorkerId: metadata.scope.signing_worker_id,
    participantIds: metadata.participantIds,
    nearEd25519SigningKeyId: metadata.applicationBinding.near_ed25519_signing_key_id,
    signerSlot: metadata.applicationBinding.key_creation_signer_slot,
  };
}

function walletCustodyCacheEnvelopeFromRegistrationCommit(
  commit: WalletCustodyCeremonyCommitPayload,
): WalletCustodyCacheEnvelopeV1 {
  const established = commit.establishedCustody;
  if (!established) {
    throw new Error('Mixed registration custody commit is missing its established envelope');
  }
  return {
    bindingJson: established.envelopeBindingJson,
    nonceB64u: established.envelopeNonceB64u,
    ciphertextB64u: established.sealedCustodySecretB64u,
    aadHashB64u: established.envelopeAadHashB64u,
    ciphertextDigestB64u: established.envelopeCiphertextDigestB64u,
  };
}

function custodyEnvelopeFromRegistrationCommit(args: {
  readonly commit: WalletCustodyCeremonyCommitPayload;
  readonly walletId: string;
  readonly activatedAtMs: number;
}): PasskeyCustodyEnvelopeRecord {
  const established = args.commit.establishedCustody;
  if (!established) {
    throw new Error('Passkey registration custody commit is missing its established envelope');
  }
  return buildRecoveredCustodyEnvelopeRecord({
    expectedWalletId: args.walletId,
    replacement: established,
    activatedAtMs: args.activatedAtMs,
  });
}

/* ECDSA-only and deferred mixed registration share this
   post-persistence capability handoff. */
async function establishPasskeyRegistrationEd25519ExportRootCapability(args: {
  readonly signingEngine: Pick<
    RegistrationWebContext['signingEngine'],
    'establishUnlockedWalletEd25519ExportRootCapabilityV1'
  >;
  readonly commit: WalletCustodyCeremonyCommitPayload;
  readonly passkeyPrfFirstB64u: string;
  readonly walletId: string;
  readonly walletAuthMethodId: string;
  readonly walletSessionId: string;
  readonly expiresAtMs: number;
}): Promise<void> {
  await args.signingEngine.establishUnlockedWalletEd25519ExportRootCapabilityV1({
    existingEnvelope: custodyEnvelopeFromRegistrationCommit({
      commit: args.commit,
      walletId: args.walletId,
      activatedAtMs: Date.now(),
    }),
    passkeyPrfFirstB64u: args.passkeyPrfFirstB64u,
    walletId: args.walletId,
    walletAuthMethodId: args.walletAuthMethodId,
    walletSessionId: args.walletSessionId,
    expiresAtMs: args.expiresAtMs,
  });
}

async function establishEmailOtpRegistrationEd25519ExportRootCapability(args: {
  readonly context: RegistrationWebContext;
  readonly commit: WalletCustodyCeremonyCommitPayload;
  readonly factorSecret32: Uint8Array;
  readonly emailOtpAuthContext: ThresholdEcdsaEmailOtpAuthContext;
  readonly walletId: string;
  readonly walletSessionId: string;
  readonly expiresAtMs: number;
}): Promise<void> {
  try {
    await establishUnlockedWalletEd25519ExportRootCapabilityV1(
      walletCustodyCeremonyTransportFromWorkerContextV1(
        args.context.signingEngine.getSignerWorkerContext(),
      ),
      {
        existingEnvelope: custodyEnvelopeFromRegistrationCommit({
          commit: args.commit,
          walletId: args.walletId,
          activatedAtMs: Date.now(),
        }),
        existingFactorSecret: args.factorSecret32,
        walletId: args.walletId,
        walletAuthMethodId: String(args.emailOtpAuthContext.authority.bindingId),
        walletSessionId: args.walletSessionId,
        expiresAtMs: args.expiresAtMs,
      },
    );
  } catch (error: unknown) {
    console.warn(
      '[registration][email-otp] unlocked Ed25519 export-root capability was not established:',
      error instanceof Error ? error.message : String(error || 'unknown error'),
    );
  }
}

async function rememberPasskeyRegistrationCustodyEnvelope(args: {
  readonly commit: WalletCustodyCeremonyCommitPayload;
  readonly walletId: string;
  readonly activatedAtMs: number;
}): Promise<void> {
  const envelope = custodyEnvelopeFromRegistrationCommit(args);
  if (envelope.factor.kind !== 'passkey') {
    throw new Error('Passkey registration custody commit has a non-passkey factor');
  }
  await rememberPasskeyCustodySessionEnvelope({
    walletId: args.walletId,
    credentialIdB64u: envelope.factor.credentialIdB64u,
    envelope,
  });
}

function buildRegistrationEmailOtpEd25519RecoveryBootstrap(args: {
  walletId: WalletId;
  nearAccountId: string;
  nearEd25519SigningKeyId: string;
  sessionState: Awaited<ReturnType<typeof buildRegistrationEmailOtpEd25519SessionState>>;
  joined: JoinedWalletCustodyNearEd25519KeySetV1;
  deferredNear: WalletRegistrationRespondEd25519DeferredWork;
  admissionReceipt: Awaited<ReturnType<typeof admitDeferredNearRegistration>>;
  authContext: ThresholdEcdsaEmailOtpAuthContext;
}): EmailOtpEd25519YaoRecoveryBootstrapV1 {
  const metadata = args.joined.metadata;
  const thresholdSessionId = parseThresholdEd25519SessionId(metadata.scope.threshold_session_id);
  if (!thresholdSessionId.ok) {
    throw new Error('Registration Ed25519 capability has an invalid threshold session');
  }
  return {
    kind: ROUTER_AB_ED25519_YAO_EMAIL_OTP_RECOVERY_BOOTSTRAP_KIND_V1,
    session: {
      walletId: args.walletId,
      nearAccountId: args.nearAccountId,
      nearEd25519SigningKeyId: args.nearEd25519SigningKeyId,
      authorityScope: {
        kind: 'email_otp',
        provider: emailOtpAuthContextProvider(args.authContext),
        providerUserId: emailOtpAuthContextProviderUserId(args.authContext),
      },
      thresholdSessionId: thresholdSessionId.value,
      authorizationId: args.sessionState.signingWalletSession.authorizationId,
      walletSessionId: args.sessionState.walletSessionId,
      quotaId: args.sessionState.quotaId,
      expiresAtMs: args.sessionState.signingWalletSession.expiresAtMs,
      participantIds: metadata.participantIds,
      remainingUses: args.sessionState.signingWalletSession.remainingUses,
      signingRootId: args.sessionState.signingRootId,
      signingRootVersion: args.sessionState.signingRootVersion,
      runtimePolicyScope: args.sessionState.runtimePolicyScope,
      routerAbNormalSigning: args.sessionState.routerAbNormalSigning,
    },
    capability: {
      kind: 'router_ab_ed25519_yao_active_capability_v1',
      materialActivation: metadata.materialActivation,
      activeCapabilityBinding: metadata.activeCapabilityBinding,
      registeredPublicKey: [...metadata.registeredPublicKey],
      signingWorkerVerifyingShare: [...metadata.signingWorkerVerifyingShare],
      nearAccountId: args.nearAccountId,
      applicationBinding: metadata.applicationBinding,
      runtimePolicyScope: args.sessionState.runtimePolicyScope,
      participantIds: metadata.participantIds,
      lifecycle: {
        lifecycleId: metadata.scope.lifecycle_id,
        rootShareEpoch: metadata.scope.root_share_epoch,
        accountId: metadata.scope.account_id,
        thresholdSessionId: thresholdSessionId.value,
        signerSetId: metadata.scope.signer_set_id,
        signingWorkerId: metadata.scope.signing_worker_id,
      },
      stateEpoch: Number(metadata.stateEpoch),
      registrationContinuity: {
        kind: 'registration',
        admissionRequest: args.deferredNear.admissionRequest,
        admissionReceipt: args.admissionReceipt,
        activationTranscript: [...metadata.transcript],
      },
    },
  };
}

type EmitRegistrationEventInput = Omit<
  CreateRegistrationFlowEventInput,
  'accountId' | 'flowId' | 'authMethod'
> & {
  authMethod: WalletFlowAuthMethod;
};

type EmailOtpRegistrationAuthMethod = Extract<RegistrationAuthMethodInput, { kind: 'email_otp' }>;

type RegisterWalletOperationInput = {
  completion: import('@protocol/registration/registrationIntent').RegistrationCompletion;
  context: RegistrationWebContext;
  authMethod: RegistrationAuthMethodInput;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  options: RegistrationHooksOptions;
  authenticatorOptions: AuthenticatorOptions;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
};

const hostedPasskeyRegistrationPreparedBrand: unique symbol = Symbol(
  'hostedPasskeyRegistrationPrepared',
);

export type HostedPasskeyRegistrationPrepared = Readonly<{
  kind: 'hosted_passkey_registration_prepared_v1';
  walletId: WalletId;
  signerSlot: number;
  rpId: WebAuthnRpId;
  challengeB64u: string;
  registrationIntentDigestB64u: string;
  expiresAtMs: number;
  owner: HostedAuthMenuRegistrationWebAuthnPromptOwner;
  reservation: ReservedRegistrationWebAuthnPrompt<HostedAuthMenuRegistrationWebAuthnPromptOwner>;
  cancellation: {
    kind: 'abort_signal';
    signal: AbortSignal;
  };
  [hostedPasskeyRegistrationPreparedBrand]: true;
}>;

export type HostedPasskeyRegistrationPreparationInput = {
  context: RegistrationWebContext;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  authMethod: Extract<RegistrationAuthMethodInput, { kind: 'passkey' }>;
  authMenuSessionId: WalletIframeAuthMenuSessionId;
  requestId: WalletIframeRequestId;
  cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>;
  options?: RegistrationHooksOptions;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
  expiresInMs?: number;
};

type HostedPasskeyRegistrationPreparationState = {
  prepared: HostedPasskeyRegistrationPrepared;
  context: RegistrationWebContext;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  authMethod: Extract<RegistrationAuthMethodInput, { kind: 'passkey' }>;
  options: RegistrationHooksOptions;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
  setup: Awaited<ReturnType<typeof setupThreeRouteRegistration>>;
  controller: AbortController;
  removeExternalCancellationListener: (() => void) | null;
  binding: string;
  lifecycle: 'ready' | 'consuming' | 'consumed' | 'cancelled' | 'finished';
  authority: Promise<RegistrationPasskeyAuthority> | null;
  registrationStarted: boolean;
  ecdsaClientCeremony: HostedPreparedEcdsaClientCeremony;
};

type HostedPreparedEcdsaClientCeremony =
  | {
      kind: 'not_required';
    }
  | {
      kind: 'started';
      ceremonyId: string;
      operation: ReturnType<
        RegistrationWebContext['signingEngine']['createRouterAbEcdsaRegistrationCeremony']
      >;
    };

type EcdsaRegistrationClientCeremony =
  | {
      kind: 'create_after_authority';
    }
  | {
      kind: 'use_hosted_preparation';
      ceremonyId: string;
      operation: ReturnType<
        RegistrationWebContext['signingEngine']['createRouterAbEcdsaRegistrationCeremony']
      >;
    };

type EcdsaRegistrationClientCeremonyResult = Awaited<
  ReturnType<RegistrationWebContext['signingEngine']['createRouterAbEcdsaRegistrationCeremony']>
>;

const hostedPasskeyRegistrationStates = new WeakMap<
  HostedPasskeyRegistrationPrepared,
  HostedPasskeyRegistrationPreparationState
>();

type RegisterWalletPasskeyExecution =
  | { kind: 'collect_during_registration'; account: AccountMethod | null }
  | {
      kind: 'use_hosted_preparation';
      prepared: HostedPasskeyRegistrationPrepared;
      authority: Promise<RegistrationPasskeyAuthority>;
    };

type EvmFamilyEcdsaRegistrationBranch = RegistrationEvmFamilyEcdsaSignerPlan;

function registrationSignerPlanFromSignerSet(
  selection: RegistrationSignerSetSelection,
): RegistrationSignerPlan {
  const plan = registrationSignerPlanFromSelection(selection);
  if (!plan.ok) {
    throw new Error(plan.message);
  }
  return plan.value;
}

function sameRegistrationParticipantIds(
  left: readonly number[],
  right: readonly number[],
): boolean {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function sameRegistrationNearAccountProvisioning(
  left: RegistrationNearAccountProvisioning,
  right: RegistrationNearAccountProvisioning,
): boolean {
  if (left.kind !== right.kind) return false;
  switch (left.kind) {
    case 'implicit_account':
      return right.kind === 'implicit_account' && left.accountIdSource === right.accountIdSource;
    case 'sponsored_named_account':
      return (
        right.kind === 'sponsored_named_account' &&
        left.requestedAccountId === right.requestedAccountId &&
        left.sponsor === right.sponsor
      );
    default:
      return assertNever(left);
  }
}

function sameRegistrationSignerRequest(
  left: RegistrationSignerRequest,
  right: RegistrationSignerRequest,
): boolean {
  if (left.kind !== right.kind) return false;
  switch (left.kind) {
    case 'near_ed25519':
      return (
        right.kind === 'near_ed25519' &&
        sameRegistrationNearAccountProvisioning(
          left.accountProvisioning,
          right.accountProvisioning,
        ) &&
        left.signerSlot === right.signerSlot &&
        sameRegistrationParticipantIds(left.participantIds, right.participantIds) &&
        left.derivationVersion === right.derivationVersion
      );
    case 'evm_family_ecdsa':
      return (
        right.kind === 'evm_family_ecdsa' &&
        sameRegistrationParticipantIds(left.participantIds, right.participantIds) &&
        registrationEvmFamilyEcdsaBranchKey(left.chainTargets) ===
          registrationEvmFamilyEcdsaBranchKey(right.chainTargets)
      );
    default:
      return assertNever(left);
  }
}

function sameRegistrationSignerSelection(
  left: RegistrationSignerSetSelection,
  right: RegistrationSignerSetSelection,
): boolean {
  if (left.kind !== right.kind || left.signers.length !== right.signers.length) return false;
  for (let index = 0; index < left.signers.length; index += 1) {
    const leftSigner = left.signers[index];
    const rightSigner = right.signers[index];
    if (!leftSigner || !rightSigner || !sameRegistrationSignerRequest(leftSigner, rightSigner)) {
      return false;
    }
  }
  return true;
}

type RegistrationWarmupOutcome =
  | {
      kind: 'completed';
      diagnostics: RegistrationWarmupDiagnostics;
      error?: never;
    }
  | {
      kind: 'failed';
      error: unknown;
    };

function registrationWarmupWork(
  context: RegistrationWebContext,
): () => Promise<WorkerResourceWarmupDiagnostics> {
  return context.signingEngine.warmCriticalResources.bind(context.signingEngine, { kind: 'none' });
}

function noEmailOtpYaoPrewarm(): Promise<EmailOtpYaoPrewarmOutcome> {
  return Promise.resolve(zeroEmailOtpYaoPrewarmDiagnostics());
}

function registrationSelectionIncludesEcdsa(
  signerSelection: RegistrationSignerSetSelection,
): boolean {
  return signerSelection.signers.some((signer) => signer.kind === 'evm_family_ecdsa');
}

function registrationEmailOtpYaoPrewarmWork(input: {
  context: RegistrationWebContext;
  authMethod: RegistrationAuthMethodInput;
  signerSelection: RegistrationSignerSetSelection;
}): () => Promise<EmailOtpYaoPrewarmOutcome> {
  if (
    input.authMethod.kind !== 'email_otp' ||
    !registrationSelectionIncludesNear(input.signerSelection)
  ) {
    return noEmailOtpYaoPrewarm;
  }
  return executeRegistrationEmailOtpYaoPrewarm.bind(undefined, {
    prewarm: input.context.signingEngine.prewarmEmailOtpYao.bind(input.context.signingEngine),
  });
}

function recoverEmailOtpYaoPrewarmFailure(
  _error: unknown,
  startedAt: number,
): EmailOtpYaoPrewarmOutcome {
  const elapsedMs = roundDurationMs(startedAt);
  return {
    kind: 'failed',
    elapsedMs,
    workerPrewarmMs: elapsedMs,
    yaoWasmInitMs: 0,
    failureStage: 'worker_ready',
  };
}

function executeRegistrationEmailOtpYaoPrewarm(input: {
  prewarm: () => Promise<EmailOtpYaoPrewarmOutcome>;
}): Promise<EmailOtpYaoPrewarmOutcome> {
  const startedAt = performance.now();
  return input
    .prewarm()
    .catch((error: unknown) => recoverEmailOtpYaoPrewarmFailure(error, startedAt));
}

function completedRegistrationWarmup(
  results: [WorkerResourceWarmupDiagnostics, EmailOtpYaoPrewarmOutcome],
): RegistrationWarmupOutcome {
  const [diagnostics, emailOtpYao] = results;
  return {
    kind: 'completed',
    diagnostics: {
      ...diagnostics,
      emailOtpWorkerPrewarmMs: emailOtpYao.workerPrewarmMs,
      emailOtpYaoWasmInitMs: emailOtpYao.yaoWasmInitMs,
      emailOtpYaoPrewarm: emailOtpYao,
    },
  };
}

function failedRegistrationWarmup(error: unknown): RegistrationWarmupOutcome {
  return { kind: 'failed', error };
}

function startRegistrationWarmup(input: {
  recorder: RegistrationTimingRecorder;
  context: RegistrationWebContext;
  relayerUrl: string;
  authMethod: RegistrationAuthMethodInput;
  signerSelection: RegistrationSignerSetSelection;
}): Promise<RegistrationWarmupOutcome> {
  prewarmWalletRegistrationRoutes({
    relayerUrl: input.relayerUrl,
    nearEd25519: input.signerSelection.signers.some((signer) => signer.kind === 'near_ed25519'),
    evmFamilyEcdsa: registrationSelectionIncludesEcdsa(input.signerSelection),
  });
  if (registrationSelectionIncludesNear(input.signerSelection)) {
    void prewarmPasskeyNearRegistration(
      input.authMethod,
      input.context.signingEngine.prewarmNearSigner.bind(input.context.signingEngine),
    );
  }
  const genericWarmup = input.recorder.measure(
    'registrationWarmupMs',
    registrationWarmupWork(input.context),
  );
  const emailOtpYaoWarmup = input.recorder.measure(
    'registrationWarmupEmailOtpYaoWasmInitMs',
    registrationEmailOtpYaoPrewarmWork({
      context: input.context,
      authMethod: input.authMethod,
      signerSelection: input.signerSelection,
    }),
  );
  /* ECDSA WASM init pays 654 ms cold on the first ceremony call; starting it
     here lets the authentication prompt absorb it. Not awaited by the warmup
     barrier: the create path still lazily initializes, so a failed or slow
     prewarm changes nothing. */
  if (registrationSelectionIncludesEcdsa(input.signerSelection)) {
    void input.context.signingEngine.prewarmEcdsaRegistrationCrypto?.().catch(() => {});
  }
  return Promise.all([genericWarmup, emailOtpYaoWarmup]).then(
    completedRegistrationWarmup,
    failedRegistrationWarmup,
  );
}

function observeRegistrationWarmup(input: {
  recorder: RegistrationTimingRecorder;
  warmup: Promise<RegistrationWarmupOutcome>;
}): void {
  void input.warmup.then((outcome) => {
    if (outcome.kind === 'completed') input.recorder.captureWarmupDiagnostics(outcome.diagnostics);
  });
}

function registrationPreparationSignerSlot(
  signerSelection: RegistrationSignerSetSelection,
): number {
  const signerPlan = registrationSignerPlanFromSignerSet(signerSelection);
  return findRegistrationSignerPlanNearEd25519Branch(signerPlan)?.signerSlot ?? 1;
}

async function resolvePasskeyRegistrationAuthority(args: {
  context: RegistrationWebContext;
  walletId: WalletId;
  signerSlot: number;
  registrationIntentDigestB64u: string;
  options: RegistrationHooksOptions;
  confirmationConfigOverride: Partial<ConfirmationConfig>;
  passkeyExecution?: RegisterWalletPasskeyExecution;
}): Promise<Awaited<ReturnType<typeof collectPasskeyRegistrationAuthority>>> {
  if (args.passkeyExecution?.kind === 'use_hosted_preparation') {
    return await args.passkeyExecution.authority;
  }
  if (args.passkeyExecution?.account) {
    return await collectAccountPasskeyAuthority({
      context: args.context,
      account: args.passkeyExecution.account,
      registrationIntentDigestB64u: args.registrationIntentDigestB64u,
    });
  }
  return await collectPasskeyRegistrationAuthority({
    context: args.context,
    walletId: args.walletId,
    signerSlot: args.signerSlot,
    registrationIntentDigestB64u: args.registrationIntentDigestB64u,
    options: args.options,
    confirmationConfigOverride: args.confirmationConfigOverride,
  });
}

function hostedPasskeyRegistrationState(
  prepared: HostedPasskeyRegistrationPrepared,
): HostedPasskeyRegistrationPreparationState {
  if (prepared[hostedPasskeyRegistrationPreparedBrand] !== true) {
    throw new Error('Invalid hosted passkey registration preparation');
  }
  const state = hostedPasskeyRegistrationStates.get(prepared);
  if (!state) throw new Error('Hosted passkey registration preparation is unknown');
  return state;
}

function assertHostedPasskeyRegistrationLive(
  state: HostedPasskeyRegistrationPreparationState,
): void {
  if (state.lifecycle !== 'ready') {
    throw new Error('Hosted passkey registration preparation is no longer usable');
  }
  if (Date.now() >= state.prepared.expiresAtMs) {
    cancelHostedPasskeyRegistration(state.prepared);
    throw new Error('Hosted passkey registration preparation expired');
  }
  if (state.controller.signal.aborted) {
    throw new Error('Hosted passkey registration preparation was cancelled');
  }
  if (
    !webAuthnPromptCoordinator.isLiveReservation({
      reservation: state.prepared.reservation,
      owner: state.prepared.owner,
    })
  ) {
    cancelHostedPasskeyRegistration(state.prepared);
    throw new Error('Hosted passkey registration prompt reservation is no longer active');
  }
}

function hostedPasskeyRegistrationBinding(args: {
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  authMethod: Extract<RegistrationAuthMethodInput, { kind: 'passkey' }>;
  walletId: WalletId;
  signerSlot: number;
  rpId: WebAuthnRpId;
  challengeB64u: string;
}): string {
  return alphabetizeStringify({
    wallet: args.wallet,
    signerSelection: args.signerSelection,
    authMethod: args.authMethod,
    walletId: args.walletId,
    signerSlot: args.signerSlot,
    rpId: args.rpId,
    challengeB64u: args.challengeB64u,
  });
}

function hostedPasskeyRegistrationCancellationError(): Error {
  return new Error('Hosted passkey registration preparation was cancelled');
}

function throwIfHostedPasskeyRegistrationCancelled(signal: AbortSignal): void {
  if (signal.aborted) throw hostedPasskeyRegistrationCancellationError();
}

function awaitHostedPasskeyRegistrationStage<T>(args: {
  operation: Promise<T>;
  cancellation: Extract<WebAuthnPromptCancellation, { kind: 'abort_signal' }>;
}): Promise<T> {
  const signal = args.cancellation.signal;
  throwIfHostedPasskeyRegistrationCancelled(signal);
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const onAbort = (): void => {
      rejectOnce(hostedPasskeyRegistrationCancellationError());
    };
    const cleanup = (): void => {
      signal.removeEventListener('abort', onAbort);
    };
    const resolveOnce = (value: T): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };
    const rejectOnce = (error: unknown): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    signal.addEventListener('abort', onAbort, { once: true });
    void args.operation.then(resolveOnce, rejectOnce);
  });
}

function startHostedPreparedEcdsaClientCeremony(args: {
  context: RegistrationWebContext;
  setup: WalletRegistrationSetupSuccessV2;
}): HostedPreparedEcdsaClientCeremony {
  switch (args.setup.kind) {
    case 'near_ed25519':
      return { kind: 'not_required' };
    case 'evm_family_ecdsa':
    case 'near_ed25519_and_evm_family_ecdsa': {
      const ceremonyId = args.setup.registrationCeremonyId;
      const ecdsaPrepare = materializeWalletRegistrationSetupEcdsaPrepare(args.setup.ecdsa);
      const operation = args.context.signingEngine.createRouterAbEcdsaRegistrationCeremony({
        kind: 'create_router_ab_ecdsa_registration_ceremony_v1',
        ceremonyId,
        registration: ecdsaPrepare.strictRegistration,
      });
      void operation.catch(() => undefined);
      return {
        kind: 'started',
        ceremonyId,
        operation,
      };
    }
    default:
      return assertNever(args.setup);
  }
}

function closeHostedPreparedEcdsaClientCeremony(args: {
  context: RegistrationWebContext;
  ceremony: HostedPreparedEcdsaClientCeremony;
}): void {
  if (args.ceremony.kind === 'not_required') return;
  void closeStrictEcdsaRegistrationCeremony({
    context: args.context,
    ceremonyId: args.ceremony.ceremonyId,
  });
}

export async function prepareHostedPasskeyRegistration(
  args: HostedPasskeyRegistrationPreparationInput,
): Promise<HostedPasskeyRegistrationPrepared> {
  const authMethod = args.authMethod;
  const rpId = requireWebAuthnRpId(String(authMethod.rpId));
  const runtimeRpId = requireWebAuthnRpId(String(args.context.signingEngine.getRpId() || ''));
  if (runtimeRpId !== rpId) {
    throw new Error('Hosted passkey registration rpId does not match the wallet runtime');
  }
  const signerSlot = registrationPreparationSignerSlot(args.signerSelection);
  const expiresInMs = args.expiresInMs ?? 5 * 60 * 1000;
  if (!Number.isSafeInteger(expiresInMs) || expiresInMs <= 0) {
    throw new Error('Hosted passkey registration expiry must be a positive safe integer');
  }
  const expiresAtMs = Date.now() + expiresInMs;
  const owner: HostedAuthMenuRegistrationWebAuthnPromptOwner = {
    kind: 'hosted_auth_menu_registration',
    authMenuSessionId: args.authMenuSessionId,
    requestId: args.requestId,
  };
  const controller = new AbortController();
  let prepared: HostedPasskeyRegistrationPrepared | null = null;
  let reservation: ReservedRegistrationWebAuthnPrompt<HostedAuthMenuRegistrationWebAuthnPromptOwner> | null =
    null;
  let ecdsaClientCeremony: HostedPreparedEcdsaClientCeremony = { kind: 'not_required' };
  const onHostCancellation = (): void => {
    controller.abort();
    if (prepared) cancelHostedPasskeyRegistration(prepared);
  };
  const removeExternalCancellationListener = (): void => {
    args.cancellation.signal.removeEventListener('abort', onHostCancellation);
  };
  throwIfHostedPasskeyRegistrationCancelled(args.cancellation.signal);
  args.cancellation.signal.addEventListener('abort', onHostCancellation, { once: true });
  const recorder = new RegistrationTimingRecorder(performance.now());
  try {
    const setup = await awaitHostedPasskeyRegistrationStage({
      operation: setupThreeRouteRegistration({
        completion: 'wallet_session',        context: args.context,
        authMethod,
        wallet: args.wallet,
        signerSelection: args.signerSelection,
        recorder,
        account: null,
      }),
      cancellation: args.cancellation,
    });
    const intent = requirePasskeyRegistrationIntent(setup.setup.intent);
    if (
      String(intent.authMethod.rpId) !== String(rpId) ||
      !sameRegistrationSignerSelection(intent.signerSelection, args.signerSelection)
    ) {
      throw new Error('Hosted passkey registration setup changed its authority binding');
    }
    const walletId = walletIdFromString(String(intent.walletId));
    const challengeB64u = String(setup.setup.registrationIntentDigestB64u || '').trim();
    if (!challengeB64u) throw new Error('Hosted passkey registration setup returned no challenge');
    const expectedSignerSlot = registrationPreparationSignerSlot(args.signerSelection);
    if (signerSlot !== expectedSignerSlot) {
      throw new Error('Hosted passkey registration signer slot changed during preparation');
    }
    ecdsaClientCeremony = startHostedPreparedEcdsaClientCeremony({
      context: args.context,
      setup: setup.setup,
    });
    observeRegistrationWarmup({
      recorder,
      warmup: setup.registrationWarmup,
    });
    if (Date.now() >= expiresAtMs) {
      throw new Error('Hosted passkey registration preparation expired before reservation');
    }
    const acquiredReservation = await webAuthnPromptCoordinator.reserveRegistrationPrompt({
      owner,
      expiresAtMs,
      cancellation: args.cancellation,
    });
    reservation = acquiredReservation;
    const binding = hostedPasskeyRegistrationBinding({
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      authMethod,
      walletId,
      signerSlot,
      rpId,
      challengeB64u,
    });
    const preparedValue: HostedPasskeyRegistrationPrepared = Object.freeze({
      kind: 'hosted_passkey_registration_prepared_v1',
      walletId,
      signerSlot,
      rpId,
      challengeB64u,
      registrationIntentDigestB64u: challengeB64u,
      expiresAtMs,
      owner,
      reservation: acquiredReservation,
      cancellation: {
        kind: 'abort_signal' as const,
        signal: controller.signal,
      },
      [hostedPasskeyRegistrationPreparedBrand]: true as const,
    });
    hostedPasskeyRegistrationStates.set(preparedValue, {
      prepared: preparedValue,
      context: args.context,
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      authMethod,
      options: args.options ?? {},
      ...(args.confirmationConfigOverride
        ? { confirmationConfigOverride: args.confirmationConfigOverride }
        : {}),
      setup,
      controller,
      removeExternalCancellationListener,
      binding,
      lifecycle: 'ready',
      authority: null,
      registrationStarted: false,
      ecdsaClientCeremony,
    });
    prepared = preparedValue;
    return preparedValue;
  } catch (error) {
    controller.abort();
    removeExternalCancellationListener();
    closeHostedPreparedEcdsaClientCeremony({
      context: args.context,
      ceremony: ecdsaClientCeremony,
    });
    if (prepared) cancelHostedPasskeyRegistration(prepared);
    else if (reservation) webAuthnPromptCoordinator.releaseReservation(reservation);
    throw error;
  }
}

export function cancelHostedPasskeyRegistration(prepared: HostedPasskeyRegistrationPrepared): void {
  const state = hostedPasskeyRegistrationState(prepared);
  if (state.lifecycle === 'finished' || state.lifecycle === 'cancelled') return;
  state.lifecycle = 'cancelled';
  state.controller.abort();
  state.removeExternalCancellationListener?.();
  state.removeExternalCancellationListener = null;
  closeHostedPreparedEcdsaClientCeremony({
    context: state.context,
    ceremony: state.ecdsaClientCeremony,
  });
  webAuthnPromptCoordinator.releaseReservation(prepared.reservation);
}

/**
 * Starts WebAuthn synchronously from the caller's wallet-origin activation.
 * The adapter call intentionally occurs before this function awaits anything.
 */
export function startHostedPasskeyRegistrationCredential(
  prepared: HostedPasskeyRegistrationPrepared,
): Promise<RegistrationPasskeyAuthority> {
  const state = hostedPasskeyRegistrationState(prepared);
  assertHostedPasskeyRegistrationLive(state);
  state.lifecycle = 'consuming';
  const credentialPromise = state.context.signingEngine.startPreparedPasskeyRegistrationCredential({
    walletId: String(prepared.walletId),
    signerSlot: prepared.signerSlot,
    challengeB64u: prepared.challengeB64u,
    expectedRpId: String(prepared.rpId),
    reservation: prepared.reservation,
    owner: prepared.owner,
    cancellation: prepared.cancellation,
  });
  const authority = collectPasskeyRegistrationAuthorityFromCredential(credentialPromise);
  state.authority = authority;
  void authority.then(
    () => {
      if (state.lifecycle === 'consuming') state.lifecycle = 'consumed';
    },
    () => {
      cancelHostedPasskeyRegistration(prepared);
    },
  );
  return authority;
}

export async function registerPreparedHostedPasskeyRegistration(args: {
  prepared: HostedPasskeyRegistrationPrepared;
}): Promise<RegistrationResult> {
  const state = hostedPasskeyRegistrationState(args.prepared);
  if ((state.lifecycle !== 'consuming' && state.lifecycle !== 'consumed') || !state.authority) {
    throw new Error('Hosted passkey registration credential must be started by its CTA');
  }
  if (state.registrationStarted) {
    throw new Error('Hosted passkey registration continuation was already consumed');
  }
  state.registrationStarted = true;
  try {
    return await registerWalletInternal({
      completion: 'wallet_session',
      context: state.context,
      authMethod: state.authMethod,
      wallet: state.wallet,
      signerSelection: state.signerSelection,
      options: state.options,
      authenticatorOptions: cloneAuthenticatorOptions(
        state.context.configs.webauthn.authenticatorOptions,
      ),
      ...(state.confirmationConfigOverride
        ? { confirmationConfigOverride: state.confirmationConfigOverride }
        : {}),
      passkeyExecution: {
        kind: 'use_hosted_preparation',
        prepared: args.prepared,
        authority: state.authority,
      },
    });
  } finally {
    state.lifecycle = 'finished';
    closeHostedPreparedEcdsaClientCeremony({
      context: state.context,
      ceremony: state.ecdsaClientCeremony,
    });
    state.controller.abort();
    state.removeExternalCancellationListener?.();
    state.removeExternalCancellationListener = null;
    webAuthnPromptCoordinator.releaseReservation(args.prepared.reservation);
  }
}

/**
 * Near-provisioning retries must present the SAME operation identity.
 *
 * The server's Yao consume writes a first-writer consumer binding derived from
 * the request fingerprint, which includes this key. A fresh key per attempt
 * would permanently poison the activation on any ambiguous first attempt —
 * the retry would arrive as a different consumer and hit `activation_consumed`
 * forever. Deriving the key from the ceremony and activation reference makes
 * every retry the same consumer, so takeover resume works instead.
 */
async function deriveNearProvisioningIdempotencyKey(input: {
  readonly registrationCeremonyId: string;
  readonly activationReference: {
    readonly lifecycle_id: string;
    readonly session_id: readonly number[];
  };
}): Promise<RegistrationFinalizeIdempotencyKey> {
  const digestHex = await sha256HexUtf8(
    [
      'wallet-registration-near-provisioning',
      input.registrationCeremonyId,
      input.activationReference.lifecycle_id,
      input.activationReference.session_id
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join(''),
    ].join(':'),
  );
  return registrationFinalizeIdempotencyKeyFromString(
    `wallet-registration-near-provisioning:${digestHex}`,
  );
}

function createRegistrationOperationIdempotencyKey(
  label: string,
): RegistrationFinalizeIdempotencyKey {
  const cryptoApi = globalThis.crypto;
  if (cryptoApi && typeof cryptoApi.randomUUID === 'function') {
    return registrationFinalizeIdempotencyKeyFromString(`${label}:${cryptoApi.randomUUID()}`);
  }
  const bytes = new Uint8Array(16);
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') {
    throw new Error('Secure randomness is required for registration finalization');
  }
  cryptoApi.getRandomValues(bytes);
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return registrationFinalizeIdempotencyKeyFromString(`${label}:${hex}`);
}

function startEmailOtpRegistrationEnrollmentMaterial(input: {
  recorder: RegistrationTimingRecorder;
  context: RegistrationWebContext;
  authMethod: EmailOtpRegistrationAuthMethod;
  relayerUrl: string;
  walletId: string;
  providerSubject: string;
  clientSecret32: Uint8Array;
}): Promise<EmailOtpRegistrationEnrollmentMaterial> {
  return input.recorder.measure('emailOtpEnrollmentMaterialMs', () =>
    resolveEmailOtpRegistrationEnrollmentMaterial({
      context: input.context,
      authMethod: input.authMethod,
      relayerUrl: input.relayerUrl,
      walletId: input.walletId,
      providerSubject: input.providerSubject,
      clientSecret32: input.clientSecret32,
    }),
  );
}

function assertEmailOtpRegistrationHasNoLegacyEcdsaRoot(
  material: EmailOtpRegistrationEnrollmentMaterial,
): void {
  if (material.emailOtpSessionHandle.kind !== 'not_requested') {
    throw new Error('Strict ECDSA registration received obsolete Email OTP root-share material');
  }
}

async function resolveEmailOtpRegistrationEnrollmentMaterial(input: {
  context: RegistrationWebContext;
  authMethod: RegistrationAuthMethodInput;
  relayerUrl: string;
  walletId: string;
  providerSubject: string;
  clientSecret32: Uint8Array;
}): Promise<EmailOtpRegistrationEnrollmentMaterial> {
  if (input.authMethod.kind !== 'email_otp') {
    throw new Error('Email OTP enrollment material requires Email OTP auth');
  }
  try {
    const material =
      await input.context.signingEngine.prepareEmailOtpRegistrationEnrollmentMaterialInternal({
        relayUrl: input.relayerUrl,
        walletId: toWalletId(input.walletId),
        userId: input.providerSubject,
        clientSecret32: input.clientSecret32,
      });
    assertEmailOtpRegistrationHasNoLegacyEcdsaRoot(material);
    return material;
  } finally {
    input.clientSecret32.fill(0);
  }
}

function createRegistrationLifecycleEvent(input: {
  accountId: string;
  event: EmitRegistrationEventInput;
}): RegistrationFlowEvent {
  const authMethod = input.event.authMethod;
  const accountId = registrationEventAccountId(input.accountId);
  return createRegistrationFlowEvent({
    ...input.event,
    flowId: `registration:${authMethod}:${accountId}`,
    accountId,
    authMethod,
  });
}

function registrationEventAccountId(value: string): string {
  const accountId = String(value || '').trim();
  if (!accountId) {
    throw new Error('Registration event account id is required');
  }
  return accountId;
}

function registrationErrorCodeFromUnknown(error: unknown): string {
  return isObject(error) && 'code' in error ? String(error.code || '').trim() : '';
}

function registrationErrorWithCode(message: string, errorCode: string): Error & { code?: string } {
  return Object.assign(new Error(message), errorCode ? { code: errorCode } : {});
}

function webAuthnTransportsFromRaw(value: unknown): AuthenticatorTransport[] {
  if (!Array.isArray(value)) return [];
  return value.filter((transport): transport is AuthenticatorTransport => {
    switch (transport) {
      case 'ble':
      case 'hybrid':
      case 'internal':
      case 'nfc':
      case 'smart-card':
      case 'usb':
        return true;
      default:
        return false;
    }
  });
}

function emitRegistrationEvent(
  onEvent: RegistrationHooksOptions['onEvent'] | undefined,
  accountId: string,
  event: EmitRegistrationEventInput,
): void {
  onEvent?.(createRegistrationLifecycleEvent({ accountId, event }));
}

/** How long a registration request runs before the user is told that it is slow. */
const REGISTRATION_DELAY_NOTICE_MS = 5_000;

/**
 * Watches the requests of one registration step. The first watched request
 * that has not settled after `REGISTRATION_DELAY_NOTICE_MS` emits `phase`;
 * the step emits it at most once. The requests themselves are not changed.
 */
function registrationDelayNotice(
  onEvent: RegistrationHooksOptions['onEvent'] | undefined,
  accountId: string,
  phase:
    | RegistrationEventPhase.STEP_05_ED25519_SIGNER_PROVISION_DELAYED
    | RegistrationEventPhase.STEP_06_RELAY_BOOTSTRAP_DELAYED,
): <T>(request: Promise<T>) => Promise<T> {
  let shown = false;
  return async (request) => {
    if (!onEvent || shown) return await request;
    const notice = setTimeout(() => {
      if (shown) return;
      shown = true;
      emitRegistrationEvent(onEvent, accountId, { authMethod: 'passkey', phase, status: 'running' });
    }, REGISTRATION_DELAY_NOTICE_MS);
    try {
      return await request;
    } finally {
      clearTimeout(notice);
    }
  };
}

async function emailOtpEmailHashHex(email: string): Promise<string> {
  const normalizedEmail = String(email || '')
    .trim()
    .toLowerCase();
  if (!normalizedEmail) {
    throw new Error('Email OTP registration auth context requires email');
  }
  return sha256HexUtf8(normalizedEmail);
}

function emailOtpProviderFromRegistrationProof(proof: RegistrationEmailProof): EmailOtpProvider {
  return proof.kind === 'new' &&
    proof.emailOtpRegistrationProof.proofKind === 'google_sso_registration'
    ? 'google'
    : 'email';
}

/** The account of a registration that a signed-in account founds, with the prompt for its code. */
function registrationAccount(
  context: RegistrationWebContext,
  execution: RegisterWalletPasskeyExecution,
): Parameters<typeof collectEmailOtpRegistrationAuthority>[0]['account'] {
  if (execution.kind !== 'collect_during_registration' || !execution.account) return null;
  return { account: execution.account, surface: context.signingEngine };
}

/**
 * The registration ceremony over the three routes.
 *
 * Linear and registration-specific on purpose. Add-signer keeps the shared
 * `runStrictEcdsaFamilyCeremony`, which still has its own respond, activate,
 * and finalize legs; forcing both through one function is what made the shared
 * version hard to follow, and add-signer's semantics are not changing here.
 *
 * The ordering that matters: mixed registration joins NEAR before the ECDSA
 * activation row is written, then persists that row before activate runs. The
 * user-facing NEAR projection remains deferred after the ECDSA wallet is ready.
 */
type RegistrationThreeRouteAuthority =
  | {
      kind: 'passkey';
      proof: RegistrationPasskeyProof;
      walletCustodyFactorJson: string;
      walletCustodyFactorSecret: ArrayBuffer;
    }
  | {
      kind: 'email_otp';
      proof: RegistrationEmailProof;
      walletCustodyFactorSecret: ArrayBuffer;
    };

function registrationThreeRouteAuthorityPayload(authority: RegistrationThreeRouteAuthority) {
  switch (authority.kind) {
    case 'passkey':
      return {
        kind: 'passkey' as const,
        proof: authority.proof,
      };
    case 'email_otp':
      return {
        kind: 'email_otp' as const,
        proof: authority.proof,
      };
    default:
      return assertNever(authority);
  }
}

type NearRegistrationAdmission = {
  readonly deferredNear: WalletRegistrationRespondEd25519DeferredWork;
  readonly admissionReceipt: Awaited<ReturnType<typeof admitDeferredNearRegistration>>;
};

async function startNearRegistrationAdmission(args: {
  readonly home: WalletSessionHome;
  readonly relayerUrl: string;
  readonly registrationCeremonyId: string;
  readonly signedSetup: string;
  readonly deferredNear: WalletRegistrationRespondEd25519DeferredWork;
  readonly traceContext?: RouterAbTraceContextV1;
}): Promise<NearRegistrationAdmission> {
  const startedAt = performance.now();
  try {
    const admissionReceipt = await admitDeferredNearRegistration(args.deferredNear, {
      routerOrigin: new URL(args.relayerUrl).origin,
      routing: args.home,
      authorization: { kind: 'bearer', value: `Bearer ${args.signedSetup}` },
      fetch: globalThis.fetch,
      ...(args.traceContext ? { traceContext: args.traceContext } : {}),
    });
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'early_admission',
      startedAt,
      outcome: 'success',
    });
    return { deferredNear: args.deferredNear, admissionReceipt };
  } catch (error) {
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'early_admission',
      startedAt,
      outcome: 'failure',
    });
    throw error;
  }
}

function requireNearRegistrationAdmission(
  admission: Promise<NearRegistrationAdmission> | null,
): Promise<NearRegistrationAdmission> {
  if (!admission) throw new Error('Mixed registration did not start NEAR admission');
  return admission;
}

function registrationEd25519LaneAuthorization(
  auth: DeferredRegistrationFinalizeAuthMaterial,
  passkeyCredentialIdB64u: string,
  session: { remainingUses: number; expiresAtMs: number },
) {
  switch (auth.kind) {
    case 'passkey':
      return {
        auth: {
          kind: 'passkey' as const,
          rpId: toRpId(auth.rpId),
          credentialIdB64u: passkeyCredentialIdB64u,
        },
      };
    case 'email_otp':
      return {
        auth: {
          kind: 'email_otp' as const,
          providerSubjectId: emailOtpAuthContextProviderUserId(auth.emailOtpAuthContext),
        },
        remainingUses: session.remainingUses,
        expiresAtMs: session.expiresAtMs,
      };
    default:
      return assertNever(auth);
  }
}

async function buildThreeRouteCanonicalActivationCommand(args: {
  registrationCeremonyId: string;
  activationCorrelationId: CorrelationId;
  idempotencyKey: string;
  publicFacts: RouterAbEcdsaVerifiedClientActivationFactsV1;
}) {
  const canonicalRequest = parseCanonicalEcdsaServerActivationRequest(
    alphabetizeStringify({
      operation: 'wallet_registration_activate_v2',
      registrationCeremonyId: args.registrationCeremonyId,
      activationCorrelationId: args.activationCorrelationId,
      idempotencyKey: args.idempotencyKey,
      publicFacts: args.publicFacts,
    }),
  );
  return {
    canonicalRequest,
    requestDigest: parseDigestB64u(
      base64UrlEncode(await sha256BytesUtf8(String(canonicalRequest))),
    ),
  };
}

async function persistThreeRouteCanonicalActivation(args: {
  context: RegistrationWebContext;
  ceremonyId: string;
  materialAuthority: WalletAuthAuthorityRef;
  ecdsaPrepare: WalletRegistrationEcdsaPreparePayload;
  chainTargets: readonly [ThresholdEcdsaChainTarget, ...ThresholdEcdsaChainTarget[]];
  activationCorrelationId: CorrelationId;
  activationCommand: Awaited<ReturnType<typeof buildThreeRouteCanonicalActivationCommand>>;
  clientActivation: RouterAbEcdsaVerifiedClientActivationFactsV1;
}) {
  const planInput = {
    authority: args.materialAuthority,
    targetMemberships: args.chainTargets,
    evmFamilySigningKeySlotId: requireEvmFamilySigningKeySlotId(
      args.ecdsaPrepare.prepare.evmFamilySigningKeySlotId,
      'registration ECDSA signing key slot',
    ),
    ecdsaThresholdKeyId: parseEcdsaThresholdKeyId(args.ecdsaPrepare.prepare.ecdsaThresholdKeyId),
    signingRootId: parseSdkEcdsaDerivationSigningRootId(args.ecdsaPrepare.prepare.signingRootId),
    signingRootVersion: parseSdkEcdsaDerivationSigningRootVersion(
      args.ecdsaPrepare.prepare.signingRootVersion,
    ),
    runtimePolicyScope: args.ecdsaPrepare.prepare.runtimePolicyScope,
    clientVerifyingPublicKey33B64u: parseEcdsaClientVerifyingPublicKey33B64u(
      args.clientActivation.derivationClientSharePublicKey33B64u,
    ),
    participantIds: [
      toParticipantId(args.ecdsaPrepare.prepare.participantIds[0]),
      toParticipantId(args.ecdsaPrepare.prepare.participantIds[1]),
    ] as const,
    relayerKeyId: parseEcdsaRelayerKeyId(args.ecdsaPrepare.prepare.relayerKeyId),
    bindingDigest: parseEcdsaRoleLocalBindingDigest(args.clientActivation.contextBinding32B64u),
    journalId: args.activationCorrelationId,
    requestDigest: args.activationCommand.requestDigest,
    canonicalRequest: args.activationCommand.canonicalRequest,
    createdAt: parseIsoTimestamp(new Date().toISOString()),
  };
  const persisted = await args.context.signingEngine.persistInitialCanonicalEcdsaActivation({
    kind: 'persist_initial_canonical_ecdsa_activation_v1',
    bootstrapOwner: 'wallet_custody',
    clientActivation: args.clientActivation,
    ceremonyId: args.ceremonyId,
    planInput,
  });
  if (!persisted.ok) {
    throw new Error(
      `Canonical ECDSA activation persistence failed (${persisted.code}): ${persisted.message}`,
    );
  }
  return persisted;
}

function ethereumAddressFromAddress20B64u(value: string): `0x${string}` {
  const bytes = base64UrlDecode(value);
  if (bytes.length !== 20) throw new Error('ECDSA activation address must contain 20 bytes');
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * Calls `/wallets/register/setup`, which replaces the bootstrap grant, the
 * registration intent, and registration start.
 *
 * Runs before the authenticator prompt, because its response carries the
 * challenge that prompt must sign — so the Router's ECDSA preparation overlaps
 * the user's interaction instead of being serialized after it.
 */
async function setupThreeRouteRegistration(args: {
  completion: import('@protocol/registration/registrationIntent').RegistrationCompletion;
  context: RegistrationWebContext;
  authMethod: RegistrationAuthMethodInput;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  recorder: RegistrationTimingRecorder;
  account: AccountMethod | null;
}): Promise<{
  relayerUrl: string;
  setup: WalletRegistrationSetupSuccessV2;
  registrationWarmup: Promise<RegistrationWarmupOutcome>;
}> {
  const relayerUrl = String(args.context.configs.network.relayer.url || '').trim();
  if (!relayerUrl) throw new Error('registerWallet requires relayer.url');
  const registration = args.context.configs.registration;
  const publishableKey = String(registration?.publishableKey || '').trim();
  const environmentId = String(registration?.projectEnvironmentId || '').trim();
  if (!publishableKey || !environmentId) {
    throw new Error(
      'registerWallet requires registration.publishableKey and registration.projectEnvironmentId',
    );
  }
  const registrationWarmup = startRegistrationWarmup({
    recorder: args.recorder,
    context: args.context,
    relayerUrl,
    authMethod: args.authMethod,
    signerSelection: args.signerSelection,
  });
  // Only a registration that gives a Wallet Session asks for the app's budget.
  const walletSessionBudget =
    args.completion === 'wallet_session'
      ? resolveConfiguredWalletSessionBudget(args.context.configs)
      : null;
  const accountToken = args.account && (await args.account.loginToken());
  const setup = await args.recorder.measure('registrationIntentMs', () =>
    setupWalletRegistration({
      relayerUrl,
      request: {
        completion: args.completion,
        ...(args.wallet.kind === 'provided' ? { wallet: args.wallet } : {}),
        signerSelection: args.signerSelection,
        authMethod: args.authMethod,
        ...(walletSessionBudget ? { walletSessionBudget } : {}),
      },
      auth: { publishableKey, environmentId },
      accountToken,
    }),
  );
  if (!setup.ok) {
    throw registrationErrorWithCode(setup.message, setup.code);
  }
  return { relayerUrl, setup, registrationWarmup };
}

async function setupRegistrationForPasskeyExecution(args: {
  completion: import('@protocol/registration/registrationIntent').RegistrationCompletion;
  context: RegistrationWebContext;
  authMethod: RegistrationAuthMethodInput;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  recorder: RegistrationTimingRecorder;
  passkeyExecution: RegisterWalletPasskeyExecution;
}): Promise<Awaited<ReturnType<typeof setupThreeRouteRegistration>>> {
  if (args.passkeyExecution.kind === 'collect_during_registration') {
    return await setupThreeRouteRegistration({
      completion: args.completion,      context: args.context,
      authMethod: args.authMethod,
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      recorder: args.recorder,
      account: args.passkeyExecution.account,
    });
  }
  if (args.authMethod.kind !== 'passkey') {
    throw new Error('Hosted passkey preparation requires passkey registration');
  }
  const state = hostedPasskeyRegistrationState(args.passkeyExecution.prepared);
  if (state.context !== args.context || state.lifecycle === 'cancelled') {
    throw new Error('Hosted passkey registration preparation belongs to a different operation');
  }
  const setup = state.setup;
  const intent = requirePasskeyRegistrationIntent(setup.setup.intent);
  const challengeB64u = String(setup.setup.registrationIntentDigestB64u || '').trim();
  const signerSlot = registrationPreparationSignerSlot(args.signerSelection);
  const binding = hostedPasskeyRegistrationBinding({
    wallet: args.wallet,
    signerSelection: args.signerSelection,
    authMethod: args.authMethod,
    walletId: walletIdFromString(String(intent.walletId)),
    signerSlot,
    rpId: requireWebAuthnRpId(String(args.authMethod.rpId)),
    challengeB64u,
  });
  if (
    binding !== state.binding ||
    String(intent.walletId) !== String(args.passkeyExecution.prepared.walletId) ||
    challengeB64u !== args.passkeyExecution.prepared.challengeB64u
  ) {
    throw new Error('Hosted passkey registration preparation binding changed');
  }
  return setup;
}

function ecdsaRegistrationClientCeremonyForExecution(args: {
  passkeyExecution: RegisterWalletPasskeyExecution;
  ceremonyId: string;
}): EcdsaRegistrationClientCeremony {
  if (args.passkeyExecution.kind === 'collect_during_registration') {
    return { kind: 'create_after_authority' };
  }
  const state = hostedPasskeyRegistrationState(args.passkeyExecution.prepared);
  if (
    state.ecdsaClientCeremony.kind !== 'started' ||
    state.ecdsaClientCeremony.ceremonyId !== args.ceremonyId
  ) {
    throw new Error('Hosted passkey registration has no matching ECDSA client ceremony');
  }
  return {
    kind: 'use_hosted_preparation',
    ceremonyId: state.ecdsaClientCeremony.ceremonyId,
    operation: state.ecdsaClientCeremony.operation,
  };
}

async function awaitHostedPreparedEcdsaClientCeremony(
  operation: Promise<EcdsaRegistrationClientCeremonyResult>,
): Promise<EcdsaRegistrationClientCeremonyResult> {
  return await operation;
}

function ecdsaRegistrationClientCeremonyOperation(args: {
  context: RegistrationWebContext;
  ceremonyId: string;
  registration: WalletRegistrationEcdsaPreparePayload['strictRegistration'];
  clientCeremony: EcdsaRegistrationClientCeremony;
}): () => Promise<EcdsaRegistrationClientCeremonyResult> {
  switch (args.clientCeremony.kind) {
    case 'create_after_authority':
      return args.context.signingEngine.createRouterAbEcdsaRegistrationCeremony.bind(
        args.context.signingEngine,
        {
          kind: 'create_router_ab_ecdsa_registration_ceremony_v1',
          ceremonyId: args.ceremonyId,
          registration: args.registration,
        },
      );
    case 'use_hosted_preparation':
      if (args.clientCeremony.ceremonyId !== args.ceremonyId) {
        throw new Error('Prepared ECDSA client ceremony identity changed');
      }
      return awaitHostedPreparedEcdsaClientCeremony.bind(undefined, args.clientCeremony.operation);
    default:
      return assertNever(args.clientCeremony);
  }
}

/* Mixed registration joins and journals both custody
   branches before Route 3, while user-facing NEAR provisioning remains
   deferred after the ECDSA branch is committed. */
async function runEcdsaEnabledThreeRouteRegistrationCeremony(args: {
  readonly home: WalletSessionHome;
  context: RegistrationWebContext;
  relayerUrl: string;
  registrationCeremonyId: string;
  signerPlanKind: 'evm_family_ecdsa' | 'near_ed25519_and_evm_family_ecdsa';
  signedSetup: string;
  ecdsaPrepare: WalletRegistrationEcdsaPreparePayload;
  clientCeremony: EcdsaRegistrationClientCeremony;
  authority: RegistrationThreeRouteAuthority;
  materialAuthority: WalletAuthAuthorityRef;
  idempotencyKey: string;
  /**
   * Resolved just before activate rather than before respond: this material is
   * only needed by activate, and awaiting it earlier would serialize it ahead
   * of the Router legs it can overlap.
   */
  resolveActivateEmailOtp: () => Promise<{
    enrollment: WalletEmailOtpEnrollmentMaterialV1 | null;
    walletCustodyFactorJson: string | null;
  }>;
  traceContext?: RouterAbTraceContextV1;
  registrationTiming: RegistrationTimingRecorder | null;
  confirmRecoveryCodesBackedUp: (recoveryCodes: readonly string[]) => Promise<void>;
  /** Durable local recovery point written immediately before Route 3. */
  persistPendingCommit: (input: PendingRegistrationActivationPersistenceInput) => Promise<void>;
  startDeferredNearCustody: (input: {
    admission: Promise<NearRegistrationAdmission>;
    establishedEvmCustodyCommit: Awaited<
      ReturnType<RegistrationWebContext['signingEngine']['establishWalletCustodyEvmFamilyKeySet']>
    >['commitPayload'];
  }) => Promise<DeferredNearCustodyWork>;
}): Promise<{
  session: RegistrationEcdsaSession;
  activated: WalletRegistrationActivateResponseV2;
  deferredNear: WalletRegistrationRespondEd25519DeferredWork | null;
  /** Returned so the deferred NEAR commit reuses it instead of resolving twice. */
  activateEmailOtp: {
    enrollment: WalletEmailOtpEnrollmentMaterialV1 | null;
  };
  walletCustody: Awaited<
    ReturnType<RegistrationWebContext['signingEngine']['establishWalletCustodyEvmFamilyKeySet']>
  >;
  deferredNearCustodyWork: Promise<DeferredNearCustodyWork> | null;
}> {
  const [firstChainTarget, ...remainingChainTargets] = args.ecdsaPrepare.chainTargets;
  if (!firstChainTarget) {
    throw new Error('Strict ECDSA ceremony requires at least one EVM-family target');
  }
  const ceremonyId = args.registrationCeremonyId;
  const activationCorrelationId = parseCorrelationId(ceremonyId);
  let deferredNearCustodyWork: Promise<DeferredNearCustodyWork> | null = null;
  try {
    const created = await measureStrictEcdsaCeremonyStep({
      registrationTiming: args.registrationTiming,
      bucket: 'ecdsaRegistrationClientCreateMs',
      operation: ecdsaRegistrationClientCeremonyOperation({
        context: args.context,
        ceremonyId,
        registration: args.ecdsaPrepare.strictRegistration,
        clientCeremony: args.clientCeremony,
      }),
    });

    const responded = await measureStrictEcdsaCeremonyStep({
      registrationTiming: args.registrationTiming,
      bucket: 'ecdsaRegistrationGatewayRespondMs',
      operation: respondWalletRegistration.bind(undefined, {
        relayerUrl: args.relayerUrl,
        headers: registrationRouteHeaders(args.traceContext),
        registrationCeremonyId: ceremonyId,
        signerPlanKind: args.signerPlanKind,
        signedSetup: args.signedSetup,
        ecdsa: {
          kind: 'router_ab_ecdsa_registration_v1',
          strictRegistration: created.registrationRequest,
          requestDigestB64u: created.registrationRequestDigestB64u,
        },
        ...registrationThreeRouteAuthorityPayload(args.authority),
        onServerTiming: (header) =>
          recordStrictEcdsaServerTimingBuckets(args.registrationTiming, 'respond', header),
      }),
    });

    if (responded.kind === 'near_ed25519') {
      /* This ceremony exists to drive the ECDSA legs; an Ed25519-only plan has
         none and runs its own path. Reaching here means setup and respond
         disagreed about the plan, which must fail rather than proceed with a
         wallet whose signer was never prepared. */
      throw new Error('ECDSA registration ceremony received an Ed25519-only respond result');
    }
    const deferredNear =
      responded.kind === 'near_ed25519_and_evm_family_ecdsa' ? responded.ed25519 : null;
    const nearAdmission = deferredNear
      ? startNearRegistrationAdmission({
          home: args.home,
          relayerUrl: args.relayerUrl,
          registrationCeremonyId: ceremonyId,
          signedSetup: args.signedSetup,
          deferredNear,
          traceContext: args.traceContext,
        })
      : null;
    void nearAdmission?.catch(ignoreNearCustodyFailure);

    const verified = await measureStrictEcdsaCeremonyStep({
      registrationTiming: args.registrationTiming,
      bucket: 'ecdsaRegistrationClientProofVerifyMs',
      operation: args.context.signingEngine.verifyRouterAbEcdsaRegistrationClientProofs.bind(
        args.context.signingEngine,
        {
          kind: 'verify_router_ab_ecdsa_registration_client_proofs_v1',
          bootstrapOwner: 'wallet_custody',
          ceremonyId,
          clientProofFinalization: {
            kind: 'finalize_encrypted_client_proof_bundles_v2',
            bundles: responded.ecdsa.strictResult.response.bundles,
          },
        },
      ),
    });
    const activateEmailOtp = await args.resolveActivateEmailOtp();
    const chainTargets = [firstChainTarget, ...remainingChainTargets] as const;
    const walletCustodyFactorJson =
      args.authority.kind === 'passkey'
        ? args.authority.walletCustodyFactorJson
        : activateEmailOtp.walletCustodyFactorJson;
    if (!walletCustodyFactorJson) {
      throw new Error('ECDSA registration has no wallet custody factor binding');
    }
    const walletCustodyFactorSecret = args.authority.walletCustodyFactorSecret;
    const activationHolder: {
      value?: Extract<WalletRegistrationActivateResponseV2, { ok: true; kind: 'evm_family_ecdsa' }>;
      journalId?: CorrelationId;
    } = {};
    const established = await args.context.signingEngine.establishWalletCustodyEvmFamilyKeySet({
      walletId: args.ecdsaPrepare.prepare.walletId,
      factorJson: walletCustodyFactorJson,
      factorSecret: walletCustodyFactorSecret,
      evmFamilySigningKeySlotId: args.ecdsaPrepare.prepare.evmFamilySigningKeySlotId,
      applicationBindingDigestB64u: verified.applicationBindingDigestB64u,
      confirmRecoveryCodesBackedUp: args.confirmRecoveryCodesBackedUp,
      runRelayerRound: async (bootstrap) => {
        const clientActivation = parseRouterAbEcdsaVerifiedClientActivationFactsV1({
          registrationRequestDigestB64u: verified.registrationRequestDigestB64u,
          proofTranscriptDigestB64u: verified.proofTranscriptDigestB64u,
          contextBinding32B64u: bootstrap.contextBinding32B64u,
          derivationClientSharePublicKey33B64u: bootstrap.clientSharePublicKey33B64u,
          clientShareRetryCounter: bootstrap.clientShareRetryCounter,
          participantId: 1,
        });
        const activationCommand = await buildThreeRouteCanonicalActivationCommand({
          registrationCeremonyId: ceremonyId,
          activationCorrelationId,
          idempotencyKey: args.idempotencyKey,
          publicFacts: clientActivation,
        });
        const ecdsaCustodyCommit = walletCustodyCommitPayloadForWire(
          bootstrap.preActivationCommitPayload,
        );
        const ecdsaReplay = {
          activationJournalId: activationCorrelationId,
          clientActivation,
          activationRequestDigestB64u: activationCommand.requestDigest,
        } as const;
        if (args.signerPlanKind === 'near_ed25519_and_evm_family_ecdsa') {
          if (!deferredNear) throw new Error('Mixed registration has no NEAR continuation');
          await args.persistPendingCommit({
            signerPlanKind: args.signerPlanKind,
            localMaterial: {
              keyFamilies: ['ecdsa_secp256k1'],
              custodyCommit: ecdsaCustodyCommit,
              ecdsa: ecdsaReplay,
            },
            emailOtpEnrollment: activateEmailOtp.enrollment,
            deferredNear,
          });
          deferredNearCustodyWork = args.startDeferredNearCustody({
            admission: requireNearRegistrationAdmission(nearAdmission),
            establishedEvmCustodyCommit: bootstrap.preActivationCommitPayload,
          });
          void deferredNearCustodyWork.catch(ignoreNearCustodyFailure);
        } else {
          await args.persistPendingCommit({
            signerPlanKind: args.signerPlanKind,
            localMaterial: {
              keyFamilies: ['ecdsa_secp256k1'],
              custodyCommit: ecdsaCustodyCommit,
              ecdsa: ecdsaReplay,
            },
            emailOtpEnrollment: activateEmailOtp.enrollment,
          });
        }
        const persisted = await persistThreeRouteCanonicalActivation({
          context: args.context,
          ceremonyId,
          materialAuthority: args.materialAuthority,
          ecdsaPrepare: args.ecdsaPrepare,
          chainTargets,
          activationCorrelationId,
          activationCommand,
          clientActivation,
        });
        if (String(persisted.journalId) !== String(activationCorrelationId)) {
          throw new Error('ECDSA activation journal identity changed before activate');
        }
        const response = await measureStrictEcdsaCeremonyStep({
          registrationTiming: args.registrationTiming,
          bucket: 'ecdsaRegistrationGatewayActivateMs',
          operation: activateWalletRegistration.bind(undefined, {
            relayerUrl: args.relayerUrl,
            headers: registrationRouteHeaders(args.traceContext),
            registrationCeremonyId: ceremonyId,
            signerPlanKind: args.signerPlanKind,
            signedSetup: args.signedSetup,
            idempotencyKey: args.idempotencyKey,
            ecdsa: {
              clientActivation,
              activationCorrelationId,
              activationRequestDigestB64u: activationCommand.requestDigest,
            },
            walletCustodyCommit: bootstrap.preActivationCommitPayload,
            ...(activateEmailOtp.enrollment
              ? { emailOtpEnrollment: activateEmailOtp.enrollment }
              : {}),
            onServerTiming: (header) =>
              recordStrictEcdsaServerTimingBuckets(args.registrationTiming, 'activate', header),
          }),
        });
        if (response.kind !== 'evm_family_ecdsa' || !response.ecdsa) {
          throw new Error('ECDSA registration ceremony received a non-ECDSA activate result');
        }
        activationHolder.value = response;
        activationHolder.journalId = persisted.journalId;
        const identity = response.ecdsa.activation.ecdsa_activation.public_identity;
        return JSON.stringify({
          relayerKeyId: args.ecdsaPrepare.prepare.relayerKeyId,
          relayerPublicKey33B64u: identity.server_public_key33_b64u,
          groupPublicKey33B64u: identity.threshold_public_key33_b64u,
          ethereumAddress: ethereumAddressFromAddress20B64u(identity.ethereum_address20_b64u),
          relayerShareRetryCounter: identity.server_share_retry_counter,
        });
      },
    });
    if (!activationHolder.value || !activationHolder.journalId) {
      throw new Error('Wallet custody ECDSA activation did not return its committed receipt');
    }
    const activated = activationHolder.value;
    if (activated.walletCustody?.status !== 'committed') {
      const status = activated.walletCustody?.status ?? 'not_reported';
      throw new Error(`Wallet custody did not commit during ECDSA activation (${status})`);
    }
    const clientBootstrap = buildStrictRegistrationClientBootstrap({
      prepare: args.ecdsaPrepare.prepare,
      verified: established.clientBootstrap,
    });
    const registrationBootstrap = parseWalletRegistrationEcdsaDerivationRespond({
      clientBootstrap,
      serverBootstrap: activated.ecdsa.bootstrap,
      activationEpoch: activated.ecdsa.activation.ecdsa_activation.activation_epoch,
    });
    const finalized = await args.context.signingEngine.finalizeRouterAbEcdsaRegistrationActivation({
      kind: 'finalize_router_ab_ecdsa_registration_activation_v1',
      bootstrapOwner: 'wallet_custody',
      journalId: activationHolder.journalId,
      activationReceipt: activated.ecdsa.activation,
      routerAbEcdsaDerivationNormalSigning:
        registrationBootstrap.routerAbEcdsaDerivationNormalSigning,
      readyStateBlobB64u: established.localMaterial.readyStateBlobB64u,
      walletCustodyPublicFacts: established.localMaterial.publicFacts,
    });

    return {
      session: {
        chainTargets: [firstChainTarget, ...remainingChainTargets],
        clientBootstrap,
        bootstrap: registrationBootstrap,
        activatedThresholdSessionId: activated.ecdsa.bootstrap.thresholdSessionId,
        roleLocalMaterial: finalized.roleLocalMaterial,
        authority: await walletAuthAuthorityRef({ authority: activated.authority }),
        materialActivation: finalized.materialActivation,
        clientPublicFacts: finalized.publicFacts,
        publicCapability: finalized.publicCapability,
        registrationEstablishedSession: requireIssuedRegistrationEstablishedSession(
          activated.registrationEstablishedSession,
        ),
      },
      activated,
      deferredNear,
      activateEmailOtp: {
        enrollment: activateEmailOtp.enrollment,
      },
      walletCustody: established,
      deferredNearCustodyWork,
    };
  } catch (error: unknown) {
    void discardDeferredNearCustodyWork(deferredNearCustodyWork);
    await closeStrictEcdsaRegistrationCeremony({ context: args.context, ceremonyId });
    throw error;
  }
}

type RegisterEcdsaOrMixedWalletBaseArgs = {
  context: RegistrationWebContext;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  signerPlan: RegistrationSignerPlan;
  ecdsaSelection: EvmFamilyEcdsaRegistrationBranch;
  options: RegistrationHooksOptions;
  passkeyExecution: RegisterWalletPasskeyExecution;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
};

type RegisterEcdsaOrMixedWalletArgs = RegisterEcdsaOrMixedWalletBaseArgs &
  (
    | {
        kind: 'evm_family_ecdsa';
        authMethod: RegistrationAuthMethodInput;
        ed25519Selection?: never;
      }
    | {
        kind: 'near_ed25519_and_evm_family_ecdsa';
        authMethod: RegistrationAuthMethodInput;
        ed25519Selection: RegistrationNearEd25519SignerPlan;
      }
  );

type EcdsaRegistrationSetupResponse = Extract<
  WalletRegistrationSetupSuccessV2,
  { kind: 'evm_family_ecdsa' | 'near_ed25519_and_evm_family_ecdsa' }
>;

type WalletRegistrationSetupChainTarget =
  WalletRegistrationSetupEcdsaPreparePayload['chainTargets'][number];

function materializeWalletRegistrationSetupChainTarget(
  target: WalletRegistrationSetupChainTarget,
): ThresholdEcdsaChainTarget {
  switch (target.kind) {
    case 'evm':
      return thresholdEcdsaChainTargetFromChainFamily({
        chain: 'evm',
        chainId: target.chainId,
        networkSlug: target.networkSlug,
      });
    case 'tempo':
      return thresholdEcdsaChainTargetFromChainFamily({
        chain: 'tempo',
        chainId: target.chainId,
        networkSlug: target.networkSlug,
      });
    default:
      return assertNever(target);
  }
}

function materializeWalletRegistrationSetupEcdsaPrepare(
  setup: WalletRegistrationSetupEcdsaPreparePayload,
): WalletRegistrationEcdsaPreparePayload {
  const [firstTarget, ...remainingTargets] = setup.chainTargets;
  if (!firstTarget) throw new Error('Registration setup ECDSA chain targets are required');
  return {
    kind: setup.kind,
    chainTargets: [
      materializeWalletRegistrationSetupChainTarget(firstTarget),
      ...remainingTargets.map(materializeWalletRegistrationSetupChainTarget),
    ],
    prepare: setup.prepare,
    strictRegistration: setup.strictRegistration,
  };
}

function requireEcdsaRegistrationSetup(
  setup: WalletRegistrationSetupSuccessV2,
  expectedKind: RegisterEcdsaOrMixedWalletArgs['kind'],
): EcdsaRegistrationSetupResponse {
  switch (setup.kind) {
    case 'near_ed25519':
      throw new Error('Registration setup returned an Ed25519-only signer branch');
    case 'evm_family_ecdsa':
    case 'near_ed25519_and_evm_family_ecdsa':
      if (setup.kind !== expectedKind) {
        throw new Error('Registration setup returned a different signer branch');
      }
      return setup;
    default:
      return assertNever(setup);
  }
}

function registrationPasskeySignerSlot(args: RegisterEcdsaOrMixedWalletArgs): number {
  switch (args.kind) {
    case 'evm_family_ecdsa':
      return 1;
    case 'near_ed25519_and_evm_family_ecdsa':
      return args.ed25519Selection.signerSlot;
    default:
      return assertNever(args);
  }
}

type DeferredRegistrationFinalizeAuthMaterial =
  | {
      kind: 'passkey';
      rpId: string;
      credentialIdB64u: string;
      prfFirstB64u: string;
    }
  | {
      kind: 'email_otp';
      enrollment: WalletEmailOtpEnrollmentMaterialV1;
      emailOtpAuthContext: ThresholdEcdsaEmailOtpAuthContext;
    };

/** The Email OTP enrollment that a registration's NEAR custody envelope is sealed for. */
function emailOtpCustodyEnvelopeEnrollment(envelope: PasskeyCustodyEnvelopeRecord) {
  if (envelope.factor.kind !== 'email_otp') {
    throw new Error('Email OTP registration custody is sealed for another factor');
  }
  return {
    enrollmentId: envelope.factor.enrollmentId,
    enrollmentSealKeyVersion: envelope.factor.enrollmentSealKeyVersion,
  };
}

type DeferredNearCustodyWork = {
  readonly admissionRequest: WalletRegistrationRespondEd25519DeferredWork['admissionRequest'];
  readonly admissionReceipt: Awaited<ReturnType<typeof admitDeferredNearRegistration>>;
  readonly joined: JoinedWalletCustodyNearEd25519KeySetV1;
  readonly envelope: PasskeyCustodyEnvelopeRecord;
  readonly factorSecret32: ArrayBuffer;
};

function pendingRegistrationAuthFromRegistrationInputs(args: {
  authMethod: RegistrationAuthMethodInput;
  passkeyAuthority: RegistrationPasskeyAuthority | null;
  email: string;
  registrationAuthorityId: string;
  providerSubject: string;
  emailOtpEnrollment: WalletEmailOtpEnrollmentMaterialV1 | null;
}): Parameters<typeof buildPendingRegistrationCommit>[0]['auth'] {
  if (args.authMethod.kind === 'passkey') {
    if (!args.passkeyAuthority) {
      throw new Error('Passkey registration authority was not collected');
    }
    return {
      kind: 'passkey',
      rpId: args.authMethod.rpId,
      credentialIdB64u: String(
        args.passkeyAuthority.credential.rawId || args.passkeyAuthority.credential.id || '',
      ).trim(),
      transports: [...args.passkeyAuthority.credential.response.transports],
    };
  }
  return {
    kind: 'email_otp',
    email: args.email,
    registrationAuthorityId: args.registrationAuthorityId,
    providerSubject: args.providerSubject,
    enrollment: requirePendingEmailOtpEnrollment(args.emailOtpEnrollment),
  };
}

function requirePendingEmailOtpEnrollment(
  enrollment: WalletEmailOtpEnrollmentMaterialV1 | null,
): WalletEmailOtpEnrollmentMaterialV1 {
  if (!enrollment) {
    throw new Error('Email OTP registration has no enrollment material for pending recovery');
  }
  return enrollment;
}

type WithoutPendingCommitTimestamps<T> = T extends unknown
  ? Omit<T, 'createdAtMs' | 'updatedAtMs'>
  : never;

type PendingRegistrationCommitInput = WithoutPendingCommitTimestamps<
  Parameters<typeof buildPendingRegistrationCommit>[0]
>;

type PendingRegistrationActivationInput = Extract<
  PendingRegistrationCommitInput,
  { readonly operation: 'registration_activate' }
>;

type PendingRegistrationActivationPersistenceInput =
  | (Pick<
      Extract<PendingRegistrationActivationInput, { readonly signerPlanKind: 'evm_family_ecdsa' }>,
      'signerPlanKind' | 'localMaterial'
    > & {
      readonly emailOtpEnrollment: WalletEmailOtpEnrollmentMaterialV1 | null;
    })
  | (Pick<
      Extract<
        PendingRegistrationActivationInput,
        { readonly signerPlanKind: 'near_ed25519_and_evm_family_ecdsa' }
      >,
      'signerPlanKind' | 'localMaterial'
    > & {
      readonly deferredNear: WalletRegistrationRespondEd25519DeferredWork;
      readonly emailOtpEnrollment: WalletEmailOtpEnrollmentMaterialV1 | null;
    });

async function persistPendingRegistrationCommit(
  input: PendingRegistrationCommitInput,
): Promise<PendingWalletRegistrationCommitV1> {
  const nowMs = Date.now();
  const pending = buildPendingRegistrationCommit({
    ...input,
    createdAtMs: nowMs,
    updatedAtMs: nowMs,
  });
  await IndexedDBManager.putPendingWalletRegistrationCommit(pending);
  return pending;
}

type MixedRegistrationActivatePendingCommit = Extract<
  PendingWalletRegistrationCommitV1,
  {
    readonly operation: 'registration_activate';
    readonly signerPlanKind: 'near_ed25519_and_evm_family_ecdsa';
  }
>;

function requireMixedRegistrationActivatePendingCommit(
  pending: PendingWalletRegistrationCommitV1 | null,
): MixedRegistrationActivatePendingCommit {
  if (
    !pending ||
    pending.operation !== 'registration_activate' ||
    pending.signerPlanKind !== 'near_ed25519_and_evm_family_ecdsa'
  ) {
    throw new Error('Mixed registration activation commit was not persisted');
  }
  return pending;
}

async function prepareRegistrationEcdsaPublication(args: {
  auth: RegistrationPersistenceAuth;
  walletId: WalletId;
  walletKeys: Awaited<
    ReturnType<RegistrationWebContext['signingEngine']['finalizeWalletRegistrationEcdsaSessions']>
  >;
}): Promise<Awaited<ReturnType<typeof prepareWalletEcdsaRegistrationPublication>>> {
  const walletKeys = args.walletKeys;
  if (args.auth.kind === 'passkey') {
    const credentialIdB64u = String(
      args.auth.credential.rawId || args.auth.credential.id || '',
    ).trim();
    if (!credentialIdB64u) {
      throw new Error('Passkey registration publication has no credential id');
    }
    return await prepareWalletEcdsaRegistrationPublication({
      kind: 'passkey',
      walletId: args.walletId,
      rpId: requireWebAuthnRpId(args.auth.rpId),
      credentialIdB64u,
      credentialPublicKeyB64u: args.auth.credentialPublicKeyB64u,
      transports: args.auth.credential.response?.transports ?? [],
      walletKeys,
    });
  }
  return await prepareWalletEcdsaRegistrationPublication({
    kind: 'email_otp',
    walletId: args.walletId,
    email: args.auth.email,
    registrationAuthorityId: args.auth.registrationAuthorityId,
    authority: args.auth.authority,
    walletKeys,
  });
}

async function publishMixedEcdsaRegistrationCommit(args: {
  context: RegistrationWebContext;
  relayerUrl: string;
  registrationTiming: RegistrationTimingRecorder;
  pending: MixedRegistrationActivatePendingCommit;
  plan: RegistrationPersistencePlan;
  activated: Extract<WalletRegistrationActivateResponseV2, { ok: true; kind: 'evm_family_ecdsa' }>;
}): Promise<void> {
  const walletKeys = await finalizeRegistrationEcdsaSessions({
    context: args.context,
    relayerUrl: args.relayerUrl,
    registrationTiming: args.registrationTiming,
    plan: args.plan,
  });
  const registration = await prepareRegistrationEcdsaPublication({
    auth: args.plan.auth,
    walletId: args.plan.walletId,
    walletKeys,
  });
  const registrationSession = args.plan.ecdsa.session.registrationEstablishedSession;
  await IndexedDBManager.publishPendingWalletRegistrationCommit({
    pending: args.pending,
    authority: args.activated.authority,
    foundingAuthority: {
      authority: args.activated.foundingAuthority,
      authMethod: args.activated.foundingAuthMethod,
    },
    request: {
      operation: args.pending.operation,
      registrationCeremonyId: args.pending.registrationCeremonyId,
      idempotencyKey: args.pending.idempotencyKey,
      walletId: args.pending.walletId,
      walletAuthMethodId: args.pending.walletAuthMethodId,
    },
    walletSessionPublication: {
      kind: 'issued',
      walletSession: registrationSession.walletSession,
      operationCredential: registrationSession.operationCredential,
    },
    ecdsaContinuity: [],
    registration,
  });
}

async function discardDeferredNearCustodyWork(
  work: Promise<DeferredNearCustodyWork> | null,
): Promise<void> {
  if (!work) return;
  try {
    const completed = await work;
    zeroizeArrayBuffer(completed.factorSecret32);
  } catch {
    // The join path owns zeroization when it fails.
  }
}

function buildDeferredRegistrationFinalizeAuthMaterial(args: {
  auth: RegistrationPersistenceAuth;
  emailOtpEnrollment: WalletEmailOtpEnrollmentMaterialV1 | null;
  passkeyAuthority: RegistrationPasskeyAuthority | null;
}): DeferredRegistrationFinalizeAuthMaterial {
  switch (args.auth.kind) {
    case 'passkey': {
      if (!args.passkeyAuthority) {
        throw new Error('Deferred passkey registration requires authority material');
      }
      const credentialIdB64u = String(
        args.passkeyAuthority.credential.rawId || args.passkeyAuthority.credential.id || '',
      ).trim();
      const prfFirstB64u = String(args.passkeyAuthority.prfFirstB64u || '').trim();
      if (!credentialIdB64u || !prfFirstB64u) {
        throw new Error('Deferred passkey registration requires credential PRF material');
      }
      return {
        kind: 'passkey',
        rpId: args.auth.rpId,
        credentialIdB64u,
        prfFirstB64u,
      };
    }
    case 'email_otp':
      if (!args.emailOtpEnrollment) {
        throw new Error('Deferred Email OTP registration requires enrollment material');
      }
      return {
        kind: 'email_otp',
        enrollment: args.emailOtpEnrollment,
        emailOtpAuthContext: args.auth.emailOtpAuthContext,
      };
    default:
      return assertNever(args.auth);
  }
}

async function persistPreparedNearRegistration(
  pending: Extract<PendingNearRegistrationContinuationV1, { readonly phase: 'planned' }>,
  receipt: DeferredNearCustodyWork['admissionReceipt'],
  checkpointJson: string,
): Promise<void> {
  const startedAt = performance.now();
  await IndexedDBManager.advancePendingNearRegistration({
    expected: pending,
    next: preparePendingNearRegistration(pending, receipt, checkpointJson),
  });
  recordWalletCustodyTiming(pending.registrationCeremonyId, 'journal_prepared', startedAt);
}

function ignoreNearCustodyFailure(): void {}

async function startDeferredNearWalletCustody(
  base: {
    readonly home: WalletSessionHome;
    context: RegistrationWebContext;
    factorSecretOwner: { value: ArrayBuffer | null };
    registrationCeremonyId: string;
    relayerUrl: string;
    signedSetup: string;
    traceContext: RouterAbTraceContextV1;
  },
  input: {
    admission: Promise<NearRegistrationAdmission>;
    establishedEvmCustodyCommit: Awaited<
      ReturnType<RegistrationWebContext['signingEngine']['establishWalletCustodyEvmFamilyKeySet']>
    >['commitPayload'];
  },
): Promise<DeferredNearCustodyWork> {
  const factorSecret = base.factorSecretOwner.value;
  if (!factorSecret) {
    throw new Error('Mixed registration has no NEAR custody factor secret');
  }
  base.factorSecretOwner.value = null;
  const startedAt = performance.now();
  let outcome: 'success' | 'failure' = 'failure';
  try {
    const pending = await IndexedDBManager.getPendingWalletRegistrationCommit({
      registrationCeremonyId: base.registrationCeremonyId,
      operation: 'near_provisioning',
    });
    if (!pending || pending.operation !== 'near_provisioning' || pending.phase !== 'planned') {
      throw new Error('NEAR registration has no planned continuation');
    }
    let preAdmittedReceipt: NearRegistrationAdmission['admissionReceipt'] | undefined;
    try {
      const admitted = await input.admission;
      if (
        !sameRouterAbEd25519YaoRegistrationAdmissionRequestV1(
          admitted.deferredNear.admissionRequest,
          pending.admissionRequest,
        )
      ) {
        throw new Error('NEAR admission changed the authorized request');
      }
      preAdmittedReceipt = admitted.admissionReceipt;
    } catch (error) {
      if (
        error instanceof Error &&
        error.message === 'NEAR admission changed the authorized request'
      ) {
        throw error;
      }
      preAdmittedReceipt = undefined;
    }
    const { joined, admissionReceipt } = await continueNearRegistrationCustody({
      home: base.home,
      pending,
      signingEngine: base.context.signingEngine,
      relayerUrl: base.relayerUrl,
      credential: base.signedSetup,
      traceContext: base.traceContext,
      factorSecret,
      ...(preAdmittedReceipt ? { admitted: preAdmittedReceipt } : {}),
    });
    outcome = 'success';
    return {
      admissionReceipt,
      joined,
      admissionRequest: pending.admissionRequest,
      envelope: custodyEnvelopeFromRegistrationCommit({
        commit: input.establishedEvmCustodyCommit,
        walletId: pending.walletId,
        activatedAtMs: Date.now(),
      }),
      factorSecret32: factorSecret,
    };
  } catch (error) {
    zeroizeArrayBuffer(factorSecret);
    throw error;
  } finally {
    emitNearRegistrationTiming({
      ceremonyId: base.registrationCeremonyId,
      stage: 'custody_join',
      startedAt,
      outcome,
    });
  }
}

async function resolveNearRegistrationAdmissionReceipt(args: {
  readonly home: WalletSessionHome;
  readonly pending: PendingNearRegistrationContinuationV1;
  readonly admitted?: Awaited<ReturnType<typeof admitDeferredNearRegistration>>;
  readonly relayerUrl: string;
  readonly credential: string;
  readonly traceContext: RouterAbTraceContextV1;
}): Promise<Awaited<ReturnType<typeof admitDeferredNearRegistration>>> {
  if (args.pending.phase === 'execution_prepared') return args.pending.admissionReceipt;
  if (args.admitted) return args.admitted;
  return await admitDeferredNearRegistration(
    { status: 'deferred', admissionRequest: args.pending.admissionRequest },
    {
      routerOrigin: new URL(args.relayerUrl).origin,
      routing: args.home,
      authorization: { kind: 'bearer', value: `Bearer ${args.credential}` },
      fetch: globalThis.fetch,
      traceContext: args.traceContext,
    },
  );
}

async function continueNearRegistrationCustody(args: {
  readonly home: WalletSessionHome;
  readonly pending:
    | PendingNearRegistrationContinuationV1
    | Extract<PendingWalletRegistrationCommitV1, { readonly phase: 'joined' }>;
  readonly signingEngine: Pick<
    RegistrationWebContext['signingEngine'],
    'joinWalletCustodyNearEd25519KeySet'
  >;
  readonly relayerUrl: string;
  readonly credential: string;
  readonly traceContext: RouterAbTraceContextV1;
  readonly factorSecret: ArrayBuffer;
  readonly admitted?: Awaited<ReturnType<typeof admitDeferredNearRegistration>>;
}) {
  const journal = args.pending;
  if (journal.phase === 'joined' && journal.completion.kind !== 'encrypted_checkpoint') {
    throw new Error('Joined material has no encrypted execution checkpoint');
  }
  const pending =
    journal.phase === 'joined' && journal.completion.kind === 'encrypted_checkpoint'
      ? journal.completion.prepared
      : journal;
  if (pending.phase === 'joined') throw new Error('Invalid NEAR continuation phase');
  const admission = pending.admissionRequest;
  const admissionStartedAt = performance.now();
  const admissionReceipt = await resolveNearRegistrationAdmissionReceipt({
    home: args.home,
    pending,
    relayerUrl: args.relayerUrl,
    credential: args.credential,
    traceContext: args.traceContext,
    ...(args.admitted ? { admitted: args.admitted } : {}),
  });
  recordWalletCustodyTiming(pending.registrationCeremonyId, 'admission', admissionStartedAt);
  const joined = await args.signingEngine.joinWalletCustodyNearEd25519KeySet({
    routing: args.home,
    ...(pending.phase === 'planned'
      ? {
          preparation: { kind: 'fresh' as const },
          beforeRouterRound: persistPreparedNearRegistration.bind(
            undefined,
            pending,
            admissionReceipt,
          ),
        }
      : { preparation: { kind: 'checkpoint' as const, checkpointJson: pending.checkpointJson } }),
    custodyJson: joinCustodyJsonFromEstablishedCommitPayload(pending.baseCustodyCommit),
    factorSecret: args.factorSecret,
    nearEd25519SigningKeyId: admission.application_binding.near_ed25519_signing_key_id,
    registrationCeremonyId: pending.registrationCeremonyId,
    admissionRequest: admission,
    admissionReceipt,
    participantIds: admission.participant_ids,
    routerOrigin: new URL(args.relayerUrl).origin,
    authorization: `Bearer ${args.credential}`,
    traceContext: args.traceContext,
  });
  if (journal.phase === 'joined') {
    if (
      base64UrlEncode(joined.metadata.registeredPublicKey) !==
        journal.localMaterial.ed25519.metadata.registeredPublicKeyB64u ||
      JSON.stringify(joined.activationReference) !==
        JSON.stringify(journal.localMaterial.ed25519.activationReference)
    ) {
      throw new Error('Restored NEAR checkpoint changed the joined key');
    }
    return { joined, admissionReceipt };
  }
  const journalStartedAt = performance.now();
  const prepared = await IndexedDBManager.getPendingWalletRegistrationCommit({
    registrationCeremonyId: pending.registrationCeremonyId,
    operation: 'near_provisioning',
  });
  if (
    !prepared ||
    prepared.operation !== 'near_provisioning' ||
    prepared.phase !== 'execution_prepared'
  ) {
    throw new Error('NEAR execution checkpoint was not persisted');
  }
  const joinedPending = buildPendingRegistrationCommit({
    operation: 'near_provisioning',
    signerPlanKind: 'near_ed25519_and_evm_family_ecdsa',
    completion: { kind: 'encrypted_checkpoint', prepared },
    registrationCeremonyId: prepared.registrationCeremonyId,
    idempotencyKey: await deriveNearProvisioningIdempotencyKey({
      registrationCeremonyId: prepared.registrationCeremonyId,
      activationReference: joined.activationReference,
    }),
    walletId: prepared.walletId,
    walletAuthMethodId: prepared.walletAuthMethodId,
    signedSetup: prepared.signedSetup,
    auth: prepared.auth,
    createdAtMs: prepared.createdAtMs,
    updatedAtMs: Date.now(),
    localMaterial: {
      keyFamilies: ['ed25519'],
      custodyCommit: joined.commitPayload,
      ed25519: {
        activationReference: joined.activationReference,
        localMaterial: joined.localMaterial,
        metadata: pendingRegistrationEd25519MetadataFromJoined(joined),
      },
    },
  });
  if (joinedPending.operation !== 'near_provisioning' || joinedPending.phase !== 'joined') {
    throw new Error('Invalid joined NEAR continuation');
  }
  await IndexedDBManager.advancePendingNearRegistration({
    expected: prepared,
    next: joinedPending,
  });
  recordWalletCustodyTiming(pending.registrationCeremonyId, 'journal_joined', journalStartedAt);
  return { joined, admissionReceipt };
}

function nearRegistrationChainTarget(target: {
  readonly chainTarget: ThresholdEcdsaChainTarget;
}): ThresholdEcdsaChainTarget {
  return target.chainTarget;
}

type UnlockedNearRegistrationFactor =
  | {
      readonly kind: 'passkey';
      readonly rpId: string;
      readonly credentialIdB64u: string;
      readonly prfFirstB64u: string;
    }
  | {
      readonly kind: 'email_otp';
      readonly provider: EmailOtpProvider;
      readonly providerSubject: string;
      readonly emailHashHex: string;
    };

function resumedNearRegistrationAuth(
  pending: PendingWalletRegistrationCommitV1,
  factor: UnlockedNearRegistrationFactor,
): DeferredRegistrationFinalizeAuthMaterial {
  if (
    pending.auth.kind === 'passkey' &&
    factor.kind === 'passkey' &&
    pending.auth.rpId === factor.rpId &&
    pending.auth.credentialIdB64u === factor.credentialIdB64u
  ) {
    return {
      kind: 'passkey',
      rpId: factor.rpId,
      credentialIdB64u: factor.credentialIdB64u,
      prfFirstB64u: factor.prfFirstB64u,
    };
  }
  if (
    pending.auth.kind === 'email_otp' &&
    factor.kind === 'email_otp' &&
    pending.auth.providerSubject === factor.providerSubject
  ) {
    const authority = parseEmailOtpWalletAuthAuthority({
      walletId: pending.walletId,
      bindingId: pending.walletAuthMethodId,
      factor: {
        kind: 'email_otp',
        provider: factor.provider,
        providerUserId: factor.providerSubject,
      },
      verifier: { kind: 'email_otp_wallet_auth_method', emailHashHex: factor.emailHashHex },
    });
    if (!authority) throw new Error('NEAR continuation requires its founding Email OTP method');
    return {
      kind: 'email_otp',
      enrollment: pending.auth.enrollment,
      emailOtpAuthContext: buildEmailOtpAuthContext({
        policy: 'session',
        retention: 'session',
        reason: 'login',
        authority,
      }),
    };
  }
  throw new Error('NEAR continuation requires its founding authentication method');
}

async function resumeNearRegistrationCustodyWork(args: {
  readonly context: NearRegistrationContext;
  readonly pending:
    | PendingNearRegistrationContinuationV1
    | Extract<PendingWalletRegistrationCommitV1, { readonly phase: 'joined' }>;
  readonly relayerUrl: string;
  readonly sessionAuthority: NearRegistrationSessionAuthority;
  readonly factorSecret: ArrayBuffer;
  readonly envelope: PasskeyCustodyEnvelopeRecord;
}): Promise<DeferredNearCustodyWork> {
  await requireCurrentNearRegistrationSession(args.sessionAuthority);
  if (args.pending.phase === 'joined' && args.pending.completion.kind === 'sealed_material') {
    const restored = await restorePendingNearRegistrationMaterial({
      pending: args.pending,
      relayerUrl: args.relayerUrl,
      operationCredential: args.sessionAuthority.operationCredential,
    });
    return {
      joined: restored.joined,
      admissionRequest: restored.admissionRequest,
      admissionReceipt: restored.admissionReceipt,
      envelope: args.envelope,
      factorSecret32: args.factorSecret,
    };
  }
  const prepared =
    args.pending.phase === 'joined' ? args.pending.completion.prepared : args.pending;
  if (!prepared) throw new Error('NEAR continuation has no encrypted checkpoint');
  const result = await continueNearRegistrationCustody({
    home: args.sessionAuthority.operationCredential.home,
    pending: args.pending,
    signingEngine: args.context.signingEngine,
    relayerUrl: args.relayerUrl,
    credential: args.sessionAuthority.operationCredential.token,
    traceContext: createRouterAbTraceContextV1(),
    factorSecret: args.factorSecret,
  });
  return {
    joined: result.joined,
    admissionReceipt: result.admissionReceipt,
    admissionRequest: prepared.admissionRequest,
    envelope: args.envelope,
    factorSecret32: args.factorSecret,
  };
}

/** Owns the factor copy; ordinary unlock is already complete when this starts. */
export async function resumeNearRegistrationAfterUnlock(args: {
  readonly context: NearRegistrationContext & {
    readonly configs: RegistrationWebContext['configs'];
  };
  readonly sessionAuthority: NearRegistrationSessionAuthority;
  readonly factor: UnlockedNearRegistrationFactor;
  readonly ownedFactorSecret: ArrayBuffer;
  readonly custodyEnvelope: PasskeyCustodyEnvelopeRecord;
}): Promise<void> {
  const startedAt = performance.now();
  try {
    const rows = await IndexedDBManager.listPendingWalletRegistrationCommits();
    for (const pending of rows) {
      if (
        pending.operation !== 'near_provisioning' ||
        pending.walletId !== args.sessionAuthority.record.walletId ||
        pending.walletAuthMethodId !== args.sessionAuthority.record.authMethodId ||
        pending.signerPlanKind !== 'near_ed25519_and_evm_family_ecdsa'
      )
        continue;
      const activation = await IndexedDBManager.getPendingWalletRegistrationCommit({
        registrationCeremonyId: pending.registrationCeremonyId,
        operation: 'registration_activate',
      });
      if (activation) continue;
      // The wallet has the NEAR key of another registration, which replaced this one.
      if (walletHasOtherNearKey(args.sessionAuthority.record, pending)) {
        await IndexedDBManager.deletePendingWalletRegistration(pending.registrationCeremonyId);
        continue;
      }
      const relayerUrl = args.context.configs.network.relayer.url;
      const authMaterial = resumedNearRegistrationAuth(pending, args.factor);
      const work = resumeNearRegistrationCustodyWork.bind(undefined, {
        context: args.context,
        pending,
        envelope: args.custodyEnvelope,
        relayerUrl,
        sessionAuthority: args.sessionAuthority,
        factorSecret: args.ownedFactorSecret,
      });
      await runDeferredEd25519Provisioning({
        context: args.context,
        walletId: pending.walletId,
        commit: {
          context: args.context,
          registrationTiming: null,
          registrationStartedAt: startedAt,
          relayerUrl,
          registrationCeremonyId: pending.registrationCeremonyId,
          signedSetup: pending.signedSetup,
          headers: registrationRouteHeaders(),
          nearCustodyWork: work,
          sessionAuthority: args.sessionAuthority,
          expectedChainTargets: listConfiguredThresholdEcdsaPublicationTargets(
            args.context.configs.network.chains,
          ).map(nearRegistrationChainTarget),
          walletId: pending.walletId,
          authMaterial,
        },
      });
    }
  } catch (error) {
    console.warn(
      '[registration] NEAR continuation remains pending',
      error instanceof Error ? error.message : 'continuation failed',
    );
  } finally {
    zeroizeArrayBuffer(args.ownedFactorSecret);
  }
}

function requireDeferredNearCustodyWork(
  work: Promise<DeferredNearCustodyWork> | null,
): Promise<DeferredNearCustodyWork> {
  if (!work) throw new Error('Mixed registration did not start its NEAR custody join');
  return work;
}

type NearRegistrationContext = {
  readonly signingEngine: NearRegistrationContinuationSigningSurface;
  readonly nearClient: RegistrationWebContext['nearClient'];
};

type NearRegistrationSessionAuthority = {
  readonly record: ActiveWalletSessionV1;
  readonly operationCredential: WalletSessionOperationCredentialV1;
};

function mixedRegistrationSessionFromDeferredResult(
  existing: NearRegistrationSessionAuthority,
  result: RegistrationEstablishedSessionResultV2,
  finalAuthority: ActiveWalletAuthorityV1,
  finalAuthMethod: ActiveWalletAuthMethodRecordV2,
): RegistrationEstablishedSessionV2 {
  if (
    result.kind !== 'already_committed' ||
    result.session.tokens.kind !== 'near_ed25519_and_evm_family_ecdsa'
  ) {
    throw new NearRegistrationSessionError('NEAR completion must extend the current Wallet Session');
  }
  const projection = result.session;
  const current = existing.record;
  const next = projection.walletSession;
  if (
    projection.walletId !== current.walletId ||
    projection.authorizationId !== current.authorizationId ||
    projection.quotaId !== current.quotaId ||
    projection.walletSessionId !== existing.operationCredential.walletSessionId ||
    next.authorityId !== current.authorityId ||
    next.authMethodId !== current.authMethodId ||
    next.issuedAtMs !== current.issuedAtMs ||
    next.expiresAtMs !== current.expiresAtMs ||
    next.authorityRevocationEpoch !== current.authorityRevocationEpoch ||
    next.expiresAtMs <= Date.now() ||
    !walletSessionPreservesCapabilities(current, next) ||
    finalAuthority.authorityId !== next.authorityId ||
    finalAuthority.walletId !== next.walletId ||
    finalAuthority.authorityDigestB64u !== next.authorityDigestB64u ||
    finalAuthority.revocationEpoch !== next.authorityRevocationEpoch ||
    finalAuthMethod.walletAuthMethodId !== next.authMethodId ||
    finalAuthMethod.walletId !== next.walletId ||
    finalAuthMethod.walletAuthorityId !== next.authorityId
  ) {
    throw new NearRegistrationSessionError('NEAR completion changed the current Wallet Session authority');
  }
  return {
    kind: 'registration_established_wallet_session_v2',
    walletId: projection.walletId,
    authorizationId: projection.authorizationId,
    walletSessionId: projection.walletSessionId,
    quotaId: projection.quotaId,
    expiresAtMs: projection.expiresAtMs,
    remainingUses: projection.remainingUses,
    walletSession: next,
    operationCredential: existing.operationCredential,
    tokens: projection.tokens,
  };
}

async function requireCurrentNearRegistrationSession(
  expected: NearRegistrationSessionAuthority,
): Promise<void> {
  const current = await walletSessionAuthorizations.readExactWithOperationCredential({
    walletId: expected.record.walletId,
    authorityId: expected.record.authorityId,
    authMethodId: expected.record.authMethodId,
  });
  if (
    current.kind !== 'found' ||
    current.record.expiresAtMs <= Date.now() ||
    current.record.authorizationId !== expected.record.authorizationId ||
    current.record.authorityRevocationEpoch !== expected.record.authorityRevocationEpoch ||
    current.operationCredential.token !== expected.operationCredential.token
  ) {
    throw new NearRegistrationSessionError('NEAR continuation requires the current unlocked Wallet Session');
  }
}

async function readJoinedNearRegistrationCommit(args: {
  registrationCeremonyId: string;
  walletId: WalletId;
  walletAuthMethodId: string;
}) {
  const pending = await IndexedDBManager.getPendingWalletRegistrationCommit({
    registrationCeremonyId: args.registrationCeremonyId,
    operation: 'near_provisioning',
  });
  if (
    !pending ||
    pending.operation !== 'near_provisioning' ||
    pending.phase !== 'joined' ||
    pending.walletId !== args.walletId ||
    pending.walletAuthMethodId !== args.walletAuthMethodId
  ) {
    throw new Error('NEAR joined checkpoint was not persisted');
  }
  return pending;
}

async function activatePasskeyRegistrationEd25519Material(args: {
  signingEngine: NearRegistrationContinuationSigningSurface;
  sessionAuthority: NearRegistrationSessionAuthority;
  metadata: JoinedWalletCustodyNearEd25519KeySetV1['metadata'];
  material: LoadedWalletCustodyEd25519MaterialV1;
  materialFacts: ReturnType<typeof registrationEd25519MaterialFacts>;
  envelope: WalletCustodyCacheEnvelopeV1;
  ownedFactorSecret: Uint8Array;
  rpId: string;
  credentialIdB64u: string;
  passkeyPrfFirstB64u: string;
  relayerUrl: string;
}): Promise<void> {
  const { materialFacts } = args;
  let activeClient: Awaited<ReturnType<typeof openWalletCustodyEd25519ActiveClientV1>> | null =
    null;
  try {
    activeClient = await openPasskeyRegistrationEd25519Material(args);
    await persistPasskeyEd25519YaoSignerMaterialV1({
      store: IndexedDBManager,
      activeClient,
      identity: passkeyRegistrationLocalMaterialIdentity(materialFacts, args.rpId, args.credentialIdB64u),
      stableServerScope: materialFacts.stableServerScope,
      passkeyPrfFirstB64u: args.passkeyPrfFirstB64u,
    });
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    await args.signingEngine.activateVerifiedNearEd25519YaoMaterial({
      activeClient,
      facts: {
        thresholdSessionId: materialFacts.identity.thresholdSessionId,
        signer: nearEd25519SignerBindingFromBoundaryFields({
          walletId: toWalletId(materialFacts.identity.walletId),
          nearAccountId: toAccountId(materialFacts.identity.nearAccountId),
          nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
            materialFacts.identity.nearEd25519SigningKeyId,
          ),
          signerSlot: materialFacts.identity.signerSlot,
        }),
        signingRootId: materialFacts.identity.signingRootId,
        signingRootVersion: materialFacts.identity.signingRootVersion,
        routerAbNormalSigning: materialFacts.stableServerScope.routerAbNormalSigning,
        runtimePolicyScope: materialFacts.stableServerScope.runtimePolicyScope,
        relayerUrl: args.relayerUrl,
      },
    });
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    activeClient = null;
  } catch (error) {
    activeClient?.dispose();
    throw error;
  } finally {
    args.ownedFactorSecret.fill(0);
  }
}

type NearRegistrationHydrationResult =
  | { readonly kind: 'completed' }
  | { readonly kind: 'failed'; readonly error: unknown };

async function hydrateDeferredNearRegistrationSession(args: {
  signingEngine: Pick<NearRegistrationContinuationSigningSurface, 'hydrateSigningSession'>;
  ceremonyId: string;
  input: Parameters<NearRegistrationContinuationSigningSurface['hydrateSigningSession']>[0];
}): Promise<NearRegistrationHydrationResult> {
  const startedAt = performance.now();
  let outcome: 'success' | 'failure' = 'failure';
  try {
    await args.signingEngine.hydrateSigningSession(args.input);
    outcome = 'success';
    return { kind: 'completed' };
  } catch (error: unknown) {
    return { kind: 'failed', error };
  } finally {
    emitNearRegistrationTiming({
      ceremonyId: args.ceremonyId,
      stage: 'session_hydration',
      startedAt,
      outcome,
    });
  }
}

async function prepareDeferredNearSessionHydration(args: {
  signingEngine: NearRegistrationContinuationSigningSurface;
  ceremonyId: string;
  input: Parameters<
    NearRegistrationContinuationSigningSurface['prepareSigningSessionHydration']
  >[0];
}): Promise<NearRegistrationHydrationResult> {
  const startedAt = performance.now();
  let outcome: 'success' | 'failure' = 'failure';
  try {
    await args.signingEngine.prepareSigningSessionHydration(args.input);
    outcome = 'success';
    return { kind: 'completed' };
  } catch (error: unknown) {
    return { kind: 'failed', error };
  } finally {
    emitNearRegistrationTiming({
      ceremonyId: args.ceremonyId,
      stage: 'session_seal_preparation',
      startedAt,
      outcome,
    });
  }
}

type NearRegistrationSealPreparation =
  | { readonly kind: 'none' }
  | { readonly kind: 'consumed' }
  | {
      readonly kind: 'preparing';
      readonly thresholdSessionId: string;
      readonly preparationId: string;
      readonly result: Promise<NearRegistrationHydrationResult>;
    };

function startNearRegistrationSealPreparation(args: {
  signingEngine: NearRegistrationContinuationSigningSurface;
  ceremonyId: string;
  thresholdSessionId: string;
}): NearRegistrationSealPreparation {
  const sessionId = parseThresholdEd25519SessionId(args.thresholdSessionId);
  if (!sessionId.ok) throw new Error('Invalid admitted NEAR session identity');
  const preparationId = createRegistrationOperationIdempotencyKey('near-session-client-seal');
  return {
    kind: 'preparing',
    thresholdSessionId: String(sessionId.value),
    preparationId,
    result: prepareDeferredNearSessionHydration({
      signingEngine: args.signingEngine,
      ceremonyId: args.ceremonyId,
      input: {
        preparationId,
        thresholdSessionId: String(sessionId.value),
      },
    }),
  };
}

async function prepareNearSessionSealWhileCustodyRuns(args: {
  signingEngine: NearRegistrationContinuationSigningSurface;
  ceremonyId: string;
  sessionAuthority: NearRegistrationSessionAuthority;
}): Promise<NearRegistrationSealPreparation> {
  try {
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    const pending = await IndexedDBManager.getPendingWalletRegistrationCommit({
      registrationCeremonyId: args.ceremonyId,
      operation: 'near_provisioning',
    });
    if (!pending || pending.operation !== 'near_provisioning' || pending.phase === 'joined')
      return { kind: 'none' };
    if (
      pending.walletId !== args.sessionAuthority.record.walletId ||
      pending.walletAuthMethodId !== args.sessionAuthority.record.authMethodId
    )
      return { kind: 'none' };
    return startNearRegistrationSealPreparation({
      signingEngine: args.signingEngine,
      ceremonyId: args.ceremonyId,
      thresholdSessionId: pending.admissionRequest.scope.threshold_session_id,
    });
  } catch {
    // The normal continuation still validates the joined journal and current authority.
    return { kind: 'none' };
  }
}

function nearRegistrationProfileUnavailable(): null {
  return null;
}

/** NEAR failures retain their repair journal while the committed ECDSA wallet stays usable. */
async function commitDeferredEd25519Registration(args: {
  context: NearRegistrationContext;
  registrationTiming: RegistrationTimingRecorder | null;
  registrationStartedAt: number;
  relayerUrl: string;
  registrationCeremonyId: string;
  /* Route 4 verifies the same payload the earlier legs carried. */
  signedSetup: string;
  headers: Record<string, string> | undefined;
  nearCustodyWork: () => Promise<DeferredNearCustodyWork>;
  sessionAuthority: NearRegistrationSessionAuthority;
  expectedChainTargets: readonly ThresholdEcdsaChainTarget[];
  walletId: WalletId;
  authMaterial: DeferredRegistrationFinalizeAuthMaterial;
}): Promise<NearProvisioningState> {
  const auth = args.authMaterial;
  const startedAt = performance.now();
  let outcome: 'success' | 'failure' = 'failure';
  let retainedFactorSecret32: ArrayBuffer | null = null;
  let hydration: Promise<NearRegistrationHydrationResult> = Promise.resolve({ kind: 'completed' });
  let preparation: NearRegistrationSealPreparation = { kind: 'none' };
  try {
    if (auth.kind === 'passkey') {
      preparation = await prepareNearSessionSealWhileCustodyRuns({
        signingEngine: args.context.signingEngine,
        ceremonyId: args.registrationCeremonyId,
        sessionAuthority: args.sessionAuthority,
      });
    }
    const nearCustody = await args.nearCustodyWork();
    retainedFactorSecret32 = nearCustody.factorSecret32;
    const joined = nearCustody.joined;
    const clientPublicKey = `ed25519:${base58Encode(joined.metadata.registeredPublicKey)}`;
    const activationReference = joined.activationReference;
    const nearProvisioningIdempotencyKey = await deriveNearProvisioningIdempotencyKey({
      registrationCeremonyId: args.registrationCeremonyId,
      activationReference,
    });
    const pending = await readJoinedNearRegistrationCommit({
      registrationCeremonyId: args.registrationCeremonyId,
      walletId: args.walletId,
      walletAuthMethodId: String(args.sessionAuthority.record.authMethodId),
    });
    /* Route 4 uses its own deterministic server idempotency key, while local
       publication remains bound to the retained activation row. */
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    if (auth.kind === 'passkey' && preparation.kind === 'none') {
      preparation = startNearRegistrationSealPreparation({
        signingEngine: args.context.signingEngine,
        ceremonyId: args.registrationCeremonyId,
        thresholdSessionId: joined.metadata.scope.threshold_session_id,
      });
    }
    let preparedSessionSeal:
      | {
          readonly preparationId: string;
          readonly thresholdSessionId: string;
          readonly blindedElementB64u: string;
        }
      | undefined;
    if (preparation.kind === 'preparing') {
      const preparationWaitStartedAt = performance.now();
      const prepared = await preparation.result;
      emitNearRegistrationTiming({
        ceremonyId: args.registrationCeremonyId,
        stage: 'session_seal_preparation_wait',
        startedAt: preparationWaitStartedAt,
        outcome: prepared.kind === 'completed' ? 'success' : 'failure',
      });
      if (prepared.kind === 'failed') throw prepared.error;
      await requireCurrentNearRegistrationSession(args.sessionAuthority);
      const clientSeal = await args.context.signingEngine.readPreparedSigningSessionHydration({
        thresholdSessionId: preparation.thresholdSessionId,
        preparationId: preparation.preparationId,
      });
      preparedSessionSeal = {
        preparationId: preparation.preparationId,
        thresholdSessionId: preparation.thresholdSessionId,
        blindedElementB64u: clientSeal.blindedElementB64u,
      };
    }
    const finalizationStartedAt = performance.now();
    const nearProvisioningRequest = {
      relayerUrl: args.relayerUrl,
      registrationCeremonyId: args.registrationCeremonyId,
      signedSetup: args.signedSetup,
      headers: {
        ...args.headers,
        ...buildWalletSessionAuthorizationHeaders(args.sessionAuthority.operationCredential),
      },
      /* Deterministic, and distinct from activate's key: the server derives
         its side-effect key from {ceremonyId, idempotencyKey}, so sharing
         activate's key would replay activate's commit, while a random key
         would poison the Yao consume on retry. */
      idempotencyKey: nearProvisioningIdempotencyKey,
      ed25519: { activationReference },
      walletCustodyCommit: joined.commitPayload,
      onServerTiming: recordRegistrationServerTimingBuckets.bind(
        undefined,
        args.registrationTiming,
      ),
    };
    let completed;
    if (preparedSessionSeal) {
      if (args.authMaterial.kind !== 'passkey') {
        throw new Error('Prepared session sealing requires a passkey authority');
      }
      completed = await completeWalletRegistrationNearProvisioning({
        ...nearProvisioningRequest,
        auth: { kind: 'passkey' },
        sessionSeal: {
          thresholdSessionId: preparedSessionSeal.thresholdSessionId,
          blindedElementB64u: preparedSessionSeal.blindedElementB64u,
        },
      });
    } else {
      completed = await completeWalletRegistrationNearProvisioning({
        ...nearProvisioningRequest,
        auth: args.authMaterial,
      });
    }
    if (!completed.ok) {
      throw new Error('Deferred NEAR provisioning did not complete');
    }
    const finalized = completed;
    if (finalized.kind !== 'near_ed25519') {
      throw new Error('Deferred Ed25519 finalize returned a different signer branch');
    }
    if (finalized.walletCustody?.status !== 'joined') {
      const status = finalized.walletCustody?.status ?? 'not_reported';
      throw new Error(`Deferred NEAR custody join did not commit (${status})`);
    }
    if (preparedSessionSeal && !finalized.sessionSeal) {
      throw new Error('Deferred NEAR finalization did not return the prepared session seal');
    }
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'server_finalize',
      startedAt: finalizationStartedAt,
      outcome: 'success',
    });
    const registrationSession = mixedRegistrationSessionFromDeferredResult(
      args.sessionAuthority,
      finalized.registrationEstablishedSession,
      finalized.foundingAuthority,
      finalized.foundingAuthMethod,
    );
    const nearAccountId = toAccountId(finalized.ed25519.nearAccountId);
    const passkeyCredentialIdB64u =
      args.authMaterial.kind === 'passkey' ? args.authMaterial.credentialIdB64u : '';
    if (auth.kind === 'passkey') {
      requireEd25519YaoRegistrationPublicResultMatches({
        clientPublicKey,
        finalized,
        expectedRpId: auth.rpId,
        expectedWalletId: args.walletId,
      });
    } else {
      requireEmailOtpEd25519YaoRegistrationPublicResultMatches({
        clientPublicKey,
        finalized,
        expectedRegistrationAuthorityId:
          pending.auth.kind === 'email_otp' ? pending.auth.registrationAuthorityId : '',
        expectedWalletId: args.walletId,
      });
    }
    const materialFacts = registrationEd25519MaterialFacts({
      admissionRequest: nearCustody.admissionRequest,
      finalized: finalized.ed25519,
      walletId: args.walletId,
      expectedRuntimePolicyScope: normalizeRuntimePolicyScope(finalized.ed25519.runtimePolicyScope),
    });
    const metadata = joined.metadata;
    const materialActivation = nearEd25519YaoMaterialActivationFromMetadata(metadata);
    const custodyMaterial = walletCustodyRegistrationMaterial({
      established: joined,
      walletId: String(args.walletId),
      nearAccountId: String(nearAccountId),
      nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
      signerSlot: finalized.ed25519.signerSlot,
    });
    const publicationStartedAt = performance.now();
    const registration = await registrationProjectionFromPending(pending, finalized);
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    const stored = await IndexedDBManager.publishPendingWalletRegistrationCommitAndRetain({
      pending,
      ecdsaContinuity: [],
      authority: finalized.authority,
      foundingAuthority: {
        authority: finalized.foundingAuthority,
        authMethod: finalized.foundingAuthMethod,
      },
      request: {
        operation: pending.operation,
        registrationCeremonyId: args.registrationCeremonyId,
        idempotencyKey: pending.idempotencyKey,
        walletId: args.walletId,
        walletAuthMethodId: finalized.foundingAuthMethod.walletAuthMethodId,
      },
      walletSessionPublication: {
        kind: 'credential_free_projection',
        walletSession: registrationSession.walletSession,
      },
      registration,
    });
    const storedNearActivation = stored.signerActivations[0];
    if (!storedNearActivation || storedNearActivation.signerSlot !== finalized.ed25519.signerSlot) {
      throw new Error('Deferred Ed25519 registration persisted a different signer slot');
    }
    // Publication can supersede the authority used by the first ECDSA prefill.
    // Resolve the newly committed context even when its credential is unchanged.
    const prefillStatusReads = new WalletSessionStatusReadScope();
    for (const chainTarget of args.expectedChainTargets) {
      void scheduleEcdsaSessionPresignaturePrefill({
        signingEngine: args.context.signingEngine,
        walletId: args.walletId,
        chainTarget,
        trigger: 'registration',
        statusReads: prefillStatusReads,
      });
    }
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'local_publication',
      startedAt: publicationStartedAt,
      outcome: 'success',
    });
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    // Hydration owns refresh persistence; signer installation uses the joined custody material.
    if (args.authMaterial.kind === 'passkey' && registrationSession.remainingUses > 0) {
      hydration = hydrateDeferredNearRegistrationSession({
        signingEngine: args.context.signingEngine,
        ceremonyId: args.registrationCeremonyId,
        input: buildRegistrationPasskeyEd25519SessionHydration({
          session: registrationSession,
          ceremonyId: args.registrationCeremonyId,
          walletId: String(args.walletId),
          relayerUrl: args.relayerUrl,
          prfFirstB64u: args.authMaterial.prfFirstB64u,
          preparedServerSeal:
            preparedSessionSeal && finalized.sessionSeal
              ? { preparationId: preparedSessionSeal.preparationId, ...finalized.sessionSeal }
              : null,
          restore: {
            rpId: args.authMaterial.rpId,
            nearAccountId: String(nearAccountId),
            nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
            relayerKeyId: finalized.ed25519.relayerKeyId,
            participantIds: finalized.ed25519.participantIds,
            signerSlot: finalized.ed25519.signerSlot,
            credentialIdB64u: args.authMaterial.credentialIdB64u,
            materialActivation,
          },
        }),
      });
    }
    const sessionStartedAt = performance.now();
    await args.context.signingEngine.activateAuthenticatedWalletState({
      walletId: args.walletId,
      nearAccountId,
      signerSlot: finalized.ed25519.signerSlot,
      nearClient: args.context.nearClient,
    });
    await args.context.signingEngine.upsertEd25519YaoPublicCapabilityLaneReference({
      walletId: args.walletId,
      nearAccountId,
      thresholdSessionId: materialFacts.identity.thresholdSessionId,
      runtimePolicyScope: materialFacts.stableServerScope.runtimePolicyScope,
      materialActivation,
      ...registrationEd25519LaneAuthorization(auth, passkeyCredentialIdB64u, registrationSession),
      nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
        finalized.ed25519.nearEd25519SigningKeyId,
      ),
      signerSlot: finalized.ed25519.signerSlot,
    });
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'session_install',
      startedAt: sessionStartedAt,
      outcome: 'success',
    });
    const activationStartedAt = performance.now();
    // An exhausted Email OTP session installs its signer during exact-operation step-up.
    if (auth.kind === 'email_otp' && registrationSession.remainingUses > 0) {
      const walletSessionState = await buildRegistrationEmailOtpEd25519SessionState({
        registrationEstablishedSession: registrationSession,
        walletId: args.walletId,
        nearAccountId: String(nearAccountId),
        nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
        thresholdSessionId: materialFacts.identity.thresholdSessionId,
        runtimePolicyScope: materialFacts.stableServerScope.runtimePolicyScope,
        signerSlot: finalized.ed25519.signerSlot,
        relayerUrl: args.relayerUrl,
        emailOtpAuthContext: auth.emailOtpAuthContext,
      });
      const bootstrap = buildRegistrationEmailOtpEd25519RecoveryBootstrap({
        walletId: args.walletId,
        nearAccountId: String(nearAccountId),
        nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
        sessionState: walletSessionState,
        joined,
        deferredNear: { status: 'deferred', admissionRequest: nearCustody.admissionRequest },
        admissionReceipt: nearCustody.admissionReceipt,
        authContext: auth.emailOtpAuthContext,
      });
      await args.context.signingEngine.activateEmailOtpEd25519RegistrationMaterialInternal({
        walletSession: {
          walletId: args.walletId,
          walletSessionUserId: String(args.walletId),
        },
        providerSubject: emailOtpAuthContextProviderUserId(auth.emailOtpAuthContext),
        emailHashHex: emailOtpAuthContextEmailHashHex(auth.emailOtpAuthContext),
        signerSlot: finalized.ed25519.signerSlot,
        expectedOperationalPublicKey: clientPublicKey,
        expectedThresholdSessionId: materialFacts.identity.thresholdSessionId,
        bootstrap,
        material: custodyMaterial,
        envelope: walletCustodyCacheEnvelopeFromRecordV1(nearCustody.envelope),
        enrollment: emailOtpCustodyEnvelopeEnrollment(nearCustody.envelope),
        operationCredential: registrationSession.operationCredential,
        factorSecret32: retainedFactorSecret32,
      });
      retainedFactorSecret32 = null;
    } else if (auth.kind === 'passkey') {
      if (args.authMaterial.kind !== 'passkey') {
        throw new Error('Deferred passkey registration has no Passkey authorization material');
      }
      if (!retainedFactorSecret32) {
        throw new Error('Deferred passkey registration has no custody factor secret');
      }
      await activatePasskeyRegistrationEd25519Material({
        signingEngine: args.context.signingEngine,
        sessionAuthority: args.sessionAuthority,
        metadata,
        material: custodyMaterial,
        materialFacts,
        envelope: walletCustodyCacheEnvelopeFromRecordV1(nearCustody.envelope),
        ownedFactorSecret: new Uint8Array(retainedFactorSecret32),
        rpId: args.authMaterial.rpId,
        credentialIdB64u: args.authMaterial.credentialIdB64u,
        passkeyPrfFirstB64u: args.authMaterial.prfFirstB64u,
        relayerUrl: args.relayerUrl,
      });
      retainedFactorSecret32 = null;
    }
    if (args.authMaterial.kind === 'passkey') {
      await rememberPasskeyCustodySessionEnvelope({
        walletId: String(args.walletId),
        credentialIdB64u: args.authMaterial.credentialIdB64u,
        envelope: nearCustody.envelope,
      });
    }
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'signer_activation',
      startedAt: activationStartedAt,
      outcome: 'success',
    });
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    const hydrationWaitStartedAt = performance.now();
    const hydrated = await hydration;
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'session_hydration_wait',
      startedAt: hydrationWaitStartedAt,
      outcome: hydrated.kind === 'completed' ? 'success' : 'failure',
    });
    if (hydrated.kind === 'failed') throw hydrated.error;
    await requireCurrentNearRegistrationSession(args.sessionAuthority);
    const readyStartedAt = performance.now();
    await IndexedDBManager.completePendingNearRegistration({
      pending,
      walletSession: registrationSession.walletSession,
      operationCredential: registrationSession.operationCredential,
      nearAccountId: String(nearAccountId),
    });
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'durable_ready',
      startedAt: readyStartedAt,
      outcome: 'success',
    });
    outcome = 'success';
    return {
      status: 'near_ready',
      updatedAtMs: Date.now(),
      nearAccountId: String(nearAccountId),
    };
  } catch (error: unknown) {
    const profile = await IndexedDBManager.getProfile(String(args.walletId)).catch(
      nearRegistrationProfileUnavailable,
    );
    if (profile?.nearProvisioning?.status === 'near_ready') return profile.nearProvisioning;
    /* The ECDSA wallet is already durable, so this is reported as a retryable
       provisioning state rather than raised. */
    const errorCode = nearProvisioningErrorCode(error);
    try {
      await args.context.signingEngine.setWalletNearProvisioningState({
        walletId: String(args.walletId),
        status: 'near_failed_retryable',
        errorCode,
      });
    } catch {
      /* The page still learns the outcome even if the record could not be
         written; it must not be upgraded to ready either way. */
    }
    return {
      status: 'near_failed_retryable',
      updatedAtMs: Date.now(),
      error: getUserFriendlyErrorMessage(error, 'registration', String(args.walletId)),
      errorCode,
    };
  } finally {
    // A failed or locked installation must settle its sibling before the continuation exits.
    await hydration;
    if (preparation.kind === 'preparing') {
      await preparation.result;
      await args.context.signingEngine
        .discardSigningSessionHydration({
          thresholdSessionId: preparation.thresholdSessionId,
          preparationId: preparation.preparationId,
        })
        .catch(ignoreNearCustodyFailure);
    }
    if (retainedFactorSecret32) zeroizeArrayBuffer(retainedFactorSecret32);
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'provisioning_total',
      startedAt,
      outcome,
    });
    emitNearRegistrationTiming({
      ceremonyId: args.registrationCeremonyId,
      stage: 'registration_total',
      startedAt: args.registrationStartedAt,
      outcome,
    });
  }
}

/* The persist-before-publish ordering below is the
   lifecycle's core guarantee and is only observable by driving this runner. */
async function runDeferredEd25519Provisioning(args: {
  context: NearRegistrationContext;
  walletId: WalletId;
  commit: Parameters<typeof commitDeferredEd25519Registration>[0];
}): Promise<void> {
  try {
    await args.context.signingEngine.setWalletNearProvisioningState({
      walletId: String(args.walletId),
      status: 'near_provisioning',
    });
  } catch (error: unknown) {
    const errorCode = nearProvisioningErrorCode(error);
    const state: NearProvisioningState = {
      status: 'near_failed_retryable',
      updatedAtMs: Date.now(),
      error: getUserFriendlyErrorMessage(error, 'registration', String(args.walletId)),
      errorCode,
    };
    try {
      await args.context.signingEngine.setWalletNearProvisioningState({
        walletId: String(args.walletId),
        status: 'near_failed_retryable',
        errorCode,
      });
    } catch {
      // The live state remains retryable when durable persistence is unavailable.
    }
    publishNearProvisioningState(args.walletId, state);
    return;
  }
  await runSingleFlightNearProvisioning({
    walletId: args.walletId,
    nowMs: Date.now,
    attempt: commitDeferredEd25519Registration.bind(undefined, args.commit),
  });
}

/** A deferred NEAR commit that cannot use the current Wallet Session. */
class NearRegistrationSessionError extends Error {
  override readonly name = 'NearRegistrationSessionError';
}

/** Maps a deferred-commit throw onto the closed set of provisioning codes. */
function nearProvisioningErrorCode(error: unknown): NearProvisioningErrorCode {
  // A typed error, not message text: the old match on 'wallet session' never
  // matched the capitalized "Wallet Session" that these errors say.
  if (error instanceof NearRegistrationSessionError) return 'near_capability_persist_failed';
  const message = error instanceof Error ? error.message : String(error);
  if (message.includes('finalize')) return 'near_finalize_failed';
  if (message.includes('seal') || message.includes('Yao')) return 'near_seal_failed';
  return 'near_provisioning_failed';
}

async function markMixedNearProvisioningRetryable(args: {
  context: RegistrationWebContext;
  walletId: WalletId;
  error: unknown;
}): Promise<RegistrationNearProvisioningState> {
  const errorCode = nearProvisioningErrorCode(args.error);
  const errorMessage = getUserFriendlyErrorMessage(
    args.error,
    'registration',
    String(args.walletId),
  );
  try {
    await args.context.signingEngine.setWalletNearProvisioningState({
      walletId: String(args.walletId),
      status: 'near_failed_retryable',
      errorCode,
    });
  } catch {
    // The pending registration row remains the recovery source of truth.
  }
  publishNearProvisioningState(args.walletId, {
    status: 'near_failed_retryable',
    updatedAtMs: Date.now(),
    error: errorMessage,
    errorCode,
  });
  return { status: 'retryable', error: errorMessage, errorCode };
}

async function markMixedNearProvisioningPending(args: {
  context: RegistrationWebContext;
  walletId: WalletId;
}): Promise<RegistrationNearProvisioningState> {
  try {
    await args.context.signingEngine.setWalletNearProvisioningState({
      walletId: String(args.walletId),
      status: 'near_pending',
    });
    publishNearProvisioningState(args.walletId, {
      status: 'near_pending',
      updatedAtMs: Date.now(),
    });
    return { status: 'pending' };
  } catch (error: unknown) {
    return await markMixedNearProvisioningRetryable({
      context: args.context,
      walletId: args.walletId,
      error,
    });
  }
}

async function registerEcdsaOrMixedWallet(
  args: RegisterEcdsaOrMixedWalletArgs,
): Promise<RegistrationResult> {
  const { context, wallet, signerSelection } = args;
  const options = args.options || {};
  const { onEvent, onError, afterCall } = options;
  const startedAt = performance.now();
  const registrationTiming = new RegistrationTimingRecorder(startedAt);
  const traceContext = createRouterAbTraceContextV1();
  let postTouchIdCompletedAt: number | null = null;
  let emailOtpCustodyCapabilityFactorSecret32: Uint8Array | null = null;
  const initialEventAccountId = registrationEventAccountId(
    wallet.kind === 'provided' ? String(wallet.walletId) : 'wallet-registration',
  );

  emitRegistrationEvent(onEvent, initialEventAccountId, {
    authMethod: args.authMethod.kind,
    phase: RegistrationEventPhase.STEP_01_STARTED,
    status: 'started',
  });

  try {
    const finalizeIdempotencyKey = createRegistrationOperationIdempotencyKey(
      'wallet-registration-finalize',
    );
    const prepared = await setupRegistrationForPasskeyExecution({
      completion: 'wallet_session',      context,
      authMethod: args.authMethod,
      wallet,
      signerSelection,
      recorder: registrationTiming,
      passkeyExecution: args.passkeyExecution,
    });
    if (args.authMethod.kind === 'email_otp') {
      observeRegistrationWarmup({
        recorder: registrationTiming,
        warmup: prepared.registrationWarmup,
      });
    }
    const { relayerUrl, setup } = prepared;
    const ecdsaSetup = requireEcdsaRegistrationSetup(setup, args.kind);
    const ecdsaPrepare = materializeWalletRegistrationSetupEcdsaPrepare(ecdsaSetup.ecdsa);
    const ecdsaClientCeremony = ecdsaRegistrationClientCeremonyForExecution({
      passkeyExecution: args.passkeyExecution,
      ceremonyId: setup.registrationCeremonyId,
    });
    const intentResponse = {
      intent: setup.intent,
      registrationIntentDigestB64u: setup.registrationIntentDigestB64u,
    };

    const walletId = intentResponse.intent.walletId;
    const eventAccountId = registrationEventAccountId(String(walletId));
    let emailOtpEnrollmentMaterial: Promise<EmailOtpRegistrationEnrollmentMaterial> | null = null;
    let emailOtpRegistrationAuthorityId = '';
    let emailOtpEmail = '';
    let emailOtpProviderSubject = '';
    let emailOtpProvider: EmailOtpProvider | null = null;
    let emailOtpWalletCustodyFactorSecret: ArrayBuffer | null = null;
    let passkeyAuthority: RegistrationPasskeyAuthority | null = null;
    let startAuthority: RegistrationThreeRouteAuthority;
    if (args.authMethod.kind === 'passkey') {
      emitRegistrationEvent(onEvent, eventAccountId, {
        authMethod: args.authMethod.kind,
        phase: RegistrationEventPhase.STEP_04_PASSKEY_CREATE_STARTED,
        status: 'waiting_for_user',
        interaction: {
          kind: 'passkey_create',
          overlay: 'show',
        },
      });
      const confirmationConfig: Partial<ConfirmationConfig> = {
        uiMode: 'modal',
        behavior: 'requireClick',
        ...(args.confirmationConfigOverride ?? options?.confirmationConfig ?? {}),
      };
      passkeyAuthority = await registrationTiming.measure('authProofMs', () =>
        resolvePasskeyRegistrationAuthority({
          context,
          walletId,
          signerSlot: registrationPasskeySignerSlot(args),
          registrationIntentDigestB64u: intentResponse.registrationIntentDigestB64u,
          options,
          confirmationConfigOverride: confirmationConfig,
          passkeyExecution: args.passkeyExecution,
        }),
      );
      registrationTiming.capturePasskeyAuthDiagnostics(passkeyAuthority.diagnostics);
      postTouchIdCompletedAt = performance.now();
      const custodyCredentialId = parseWebAuthnCredentialIdB64u(
        String(passkeyAuthority.credential.rawId || passkeyAuthority.credential.id || '').trim(),
      );
      if (!custodyCredentialId.ok) {
        throw new Error(`passkey credential id ${custodyCredentialId.error.message}`);
      }
      startAuthority = {
        kind: 'passkey',
        proof: passkeyAuthority.proof,
        walletCustodyFactorJson: JSON.stringify({
          envelopeId: `wallet-custody-envelope:${crypto.randomUUID()}`,
          factor: buildPasskeyEnvelopeFactor({
            rpId: requireWebAuthnRpId(args.authMethod.rpId),
            credentialIdB64u: custodyCredentialId.value,
          }),
          /* The wallet's first auth method, from the intent that allocated it. */
          walletAuthMethodId: intentResponse.intent.foundingWalletAuthMethodId,
        }),
        walletCustodyFactorSecret: base64UrlDecode(passkeyAuthority.prfFirstB64u).buffer,
      };
      emitRegistrationEvent(onEvent, eventAccountId, {
        authMethod: args.authMethod.kind,
        phase: RegistrationEventPhase.STEP_04_PASSKEY_CREATE_SUCCEEDED,
        status: 'succeeded',
        interaction: {
          kind: 'passkey_create',
          overlay: 'hide',
        },
      });
    } else {
      const emailOtpAuthMethod = args.authMethod;
      const emailOtpEnrollmentSecret = crypto.getRandomValues(new Uint8Array(32));
      emailOtpCustodyCapabilityFactorSecret32 = emailOtpEnrollmentSecret.slice();
      emailOtpWalletCustodyFactorSecret = emailOtpEnrollmentSecret.slice().buffer;
      const emailAuthority = await registrationTiming.measure('authProofMs', () =>
        collectEmailOtpRegistrationAuthority({
          authMethod: emailOtpAuthMethod,
          relayUrl: relayerUrl,
          walletId: String(walletId),
          registrationIntentDigestB64u: intentResponse.registrationIntentDigestB64u,
          account: registrationAccount(context, args.passkeyExecution),
        }),
      );
      emailOtpEnrollmentMaterial = startEmailOtpRegistrationEnrollmentMaterial({
        recorder: registrationTiming,
        context,
        authMethod: emailOtpAuthMethod,
        relayerUrl,
        walletId: String(walletId),
        providerSubject: emailAuthority.providerSubject,
        clientSecret32: emailOtpEnrollmentSecret,
      });
      emailOtpRegistrationAuthorityId = emailAuthority.registrationAuthorityId;
      emailOtpEmail = emailAuthority.email;
      emailOtpProviderSubject = emailAuthority.providerSubject;
      emailOtpProvider = emailOtpProviderFromRegistrationProof(emailAuthority.proof);
      startAuthority = {
        kind: 'email_otp',
        proof: emailAuthority.proof,
        walletCustodyFactorSecret: emailOtpWalletCustodyFactorSecret,
      };
    }

    const setupWalletAuthMethodId = parseWalletAuthMethodId(setup.walletAuthMethodId);
    if (!setupWalletAuthMethodId.ok) {
      throw new Error(
        `Registration setup auth-method identity is invalid: ${setupWalletAuthMethodId.error.message}`,
      );
    }
    let materialAuthority: WalletAuthAuthorityRef;
    if (args.authMethod.kind === 'passkey') {
      if (!passkeyAuthority) {
        throw new Error('ECDSA registration is missing its verified passkey authority');
      }
      materialAuthority = await walletAuthAuthorityRef({
        authority: {
          ...passkeyWalletAuthAuthorityFromCredential({
            walletId,
            rpId: args.authMethod.rpId,
            credential: passkeyAuthority.credential,
          }),
          bindingId: setupWalletAuthMethodId.value,
        },
      });
    } else {
      if (!emailOtpProvider) {
        throw new Error('Email OTP registration is missing its verified provider');
      }
      materialAuthority = await walletAuthAuthorityRef({
        authority: {
          ...buildEmailOtpWalletAuthAuthority({
            walletId,
            provider: emailOtpProvider,
            providerUserId: emailOtpProviderSubject,
            emailHashHex: await emailOtpEmailHashHex(emailOtpEmail),
          }),
          bindingId: setupWalletAuthMethodId.value,
        },
      });
    }

    emitRegistrationEvent(onEvent, eventAccountId, {
      authMethod: args.authMethod.kind,
      phase: RegistrationEventPhase.STEP_05_ED25519_SIGNER_PREPARE_STARTED,
      status: 'running',
    });
    const walletCustodyNearJoinFactorSecretOwner = {
      value:
        args.kind === 'near_ed25519_and_evm_family_ecdsa'
          ? startAuthority.walletCustodyFactorSecret.slice(0)
          : null,
    };
    let persistedPendingCommit: PendingWalletRegistrationCommitV1 | null = null;
    const pendingBackupRefHolder: PendingRecoveryBackupRefHolder = { value: null };
    let ceremony: Awaited<ReturnType<typeof runEcdsaEnabledThreeRouteRegistrationCeremony>>;
    try {
      ceremony = await registrationTiming.measure('ecdsaRegistrationTotalMs', () =>
        runEcdsaEnabledThreeRouteRegistrationCeremony({
          home: setup.home,
          context,
          relayerUrl,
          registrationCeremonyId: setup.registrationCeremonyId,
          signerPlanKind: args.kind,
          signedSetup: setup.signedSetup,
          ecdsaPrepare,
          clientCeremony: ecdsaClientCeremony,
          authority: startAuthority,
          materialAuthority,
          idempotencyKey: finalizeIdempotencyKey,
          resolveActivateEmailOtp: async () => {
            let enrollment: WalletEmailOtpEnrollmentMaterialV1 | null = null;
            let walletCustodyFactorJson: string | null = null;
            if (args.authMethod.kind === 'email_otp') {
              const material = await requireEmailOtpRegistrationEnrollmentMaterial({
                material: emailOtpEnrollmentMaterial,
                operation: 'activate',
              });
              enrollment = material.emailOtpEnrollment ?? null;
              walletCustodyFactorJson = JSON.stringify({
                envelopeId: `wallet-custody-envelope:${crypto.randomUUID()}`,
                factor: buildEmailOtpEnvelopeFactor({
                  enrollmentId: material.enrollmentId,
                  enrollmentSealKeyVersion: material.enrollmentSealKeyVersion,
                }),
                walletAuthMethodId: intentResponse.intent.foundingWalletAuthMethodId,
              });
            }
            return {
              enrollment,
              walletCustodyFactorJson,
            };
          },
          traceContext,
          registrationTiming,
          confirmRecoveryCodesBackedUp: confirmWalletRecoveryCodesBackedUpInto.bind(
            undefined,
            pendingBackupRefHolder,
            context,
            String(walletId),
            options.recoveryCodeBackup,
          ),
          persistPendingCommit: async (input) => {
            const common = {
              operation: 'registration_activate' as const,
              registrationCeremonyId: setup.registrationCeremonyId,
              idempotencyKey: finalizeIdempotencyKey,
              walletId: String(walletId),
              walletAuthMethodId: String(intentResponse.intent.foundingWalletAuthMethodId),
              signedSetup: String(setup.signedSetup),
              auth: pendingRegistrationAuthFromRegistrationInputs({
                authMethod: args.authMethod,
                passkeyAuthority,
                email: emailOtpEmail,
                registrationAuthorityId: emailOtpRegistrationAuthorityId,
                providerSubject: emailOtpProviderSubject,
                emailOtpEnrollment: input.emailOtpEnrollment,
              }),
            };
            if (input.signerPlanKind === 'near_ed25519_and_evm_family_ecdsa') {
              const nowMs = Date.now();
              const activation = requireMixedRegistrationActivatePendingCommit(
                buildPendingRegistrationCommit({
                  ...common,
                  signerPlanKind: input.signerPlanKind,
                  localMaterial: input.localMaterial,
                  createdAtMs: nowMs,
                  updatedAtMs: nowMs,
                }),
              );
              const continuation = planPendingNearRegistration(
                activation,
                input.deferredNear.admissionRequest,
              );
              await IndexedDBManager.putPendingWalletRegistrationCommits([
                activation,
                continuation,
              ]);
              persistedPendingCommit = activation;
              return;
            }
            persistedPendingCommit = await persistPendingRegistrationCommit({
              ...common,
              signerPlanKind: input.signerPlanKind,
              localMaterial: input.localMaterial,
            });
          },
          startDeferredNearCustody: startDeferredNearWalletCustody.bind(undefined, {
            home: setup.home,
            context,
            factorSecretOwner: walletCustodyNearJoinFactorSecretOwner,
            registrationCeremonyId: setup.registrationCeremonyId,
            relayerUrl,
            signedSetup: String(setup.signedSetup),
            traceContext,
          }),
        }),
      );
    } finally {
      zeroizeArrayBuffer(startAuthority.walletCustodyFactorSecret);
      if (walletCustodyNearJoinFactorSecretOwner.value) {
        zeroizeArrayBuffer(walletCustodyNearJoinFactorSecretOwner.value);
        walletCustodyNearJoinFactorSecretOwner.value = null;
      }
    }
    if (pendingBackupRefHolder.value) {
      const committed = ceremony.activated.walletCustody;
      if (committed?.status !== 'committed') {
        throw new Error('Deferred recovery codes lack a committed server issuance');
      }
      await pendingWalletRecoveryCodeBackupRepository.bindIssuedAtMs(
        pendingBackupRefHolder.value,
        committed.issuedAtMs,
      );
    }
    const ecdsaSession = ceremony.session;
    /* Activate's response is the finalize terminal wallet plus the activation
       payload the ceremony already consumed to build the local session, so it
       is a subtype: downstream consumers read the wallet and ignore the rest. */
    if (ceremony.activated.kind !== 'evm_family_ecdsa') {
      throw new Error('Wallet registration activate returned a different signer branch');
    }
    const finalized = finalizeResponseViewFromActivatedEcdsa(ceremony.activated);
    const emailOtpEnrollment = ceremony.activateEmailOtp.enrollment;
    /* Commit #1 finalizes the ECDSA branch alone, on both the ECDSA-only and
       the mixed plan, so this no longer compares against `args.kind`. */
    if (finalized.kind !== 'evm_family_ecdsa') {
      throw new Error('Wallet registration finalize returned a different signer branch');
    }
    if (args.authMethod.kind === 'email_otp') {
      if (!isEmailOtpWalletRegistrationFinalizeResponse(finalized)) {
        throw new Error('Email OTP registration finalize returned a different auth method');
      }
    }
    registrationTiming.captureRouteDiagnostics(finalized.registrationDiagnostics);
    const walletKeys = finalized.ecdsa.walletKeys;
    if (walletKeys.length === 0) {
      throw new Error('Wallet registration finalize did not return ECDSA wallet keys');
    }
    const persistenceAuth = await buildRegistrationPersistenceAuth({
      authMethod: args.authMethod,
      configs: context.configs,
      walletId: toWalletId(finalized.walletId),
      finalized,
      passkeyAuthority,
      email: emailOtpEmail,
      providerSubject: emailOtpProviderSubject,
      registrationAuthorityId: emailOtpRegistrationAuthorityId,
    });
    const persistencePlan = buildRegistrationPersistencePlan({
      walletId: toWalletId(finalized.walletId),
      auth: persistenceAuth,
      foundingAuthority: finalized.foundingAuthority,
      foundingAuthMethod: finalized.foundingAuthMethod,
      ecdsa: buildRegistrationPersistenceEcdsa({
        session: ecdsaSession,
        walletKeys,
        expectedChainTargets: ecdsaSession.chainTargets,
      }),
    });
    emitRegistrationEvent(onEvent, eventAccountId, {
      authMethod: args.authMethod.kind,
      phase: RegistrationEventPhase.STEP_05_ED25519_SIGNER_PREPARE_SUCCEEDED,
      status: 'succeeded',
    });

    emitRegistrationEvent(onEvent, eventAccountId, {
      authMethod: args.authMethod.kind,
      phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_STARTED,
      status: 'running',
    });
    const deferredWalletId = toWalletId(finalized.walletId);
    let registrationNearProvisioning: RegistrationNearProvisioningState = { status: 'pending' };
    /* Commit #1 makes the ECDSA branch usable immediately. Mixed registration
       retains the separate NEAR continuation for deferred publication. */
    if (args.kind === 'near_ed25519_and_evm_family_ecdsa') {
      await publishMixedEcdsaRegistrationCommit({
        context,
        relayerUrl,
        registrationTiming,
        pending: requireMixedRegistrationActivatePendingCommit(persistedPendingCommit),
        plan: persistencePlan,
        activated: ceremony.activated,
      });
      registrationNearProvisioning = await markMixedNearProvisioningPending({
        context,
        walletId: deferredWalletId,
      });
    } else {
      await commitRegistrationPersistencePlan({
        context,
        relayerUrl,
        registrationTiming,
        plan: persistencePlan,
      });
    }
    /* Commit #1 has made the exact ECDSA capability and Wallet Session durable.
       Start preprocessing now so it overlaps export-root setup, deferred NEAR
       setup, and completion bookkeeping. Registration still reports success
       independently of this fire-and-forget work. The issued response already
       contains the exact session facts needed to start this first refill. */
    const prefillStatusReads = WalletSessionStatusReadScope.fromRegistration(
      relayerUrl,
      persistencePlan.ecdsa.session.registrationEstablishedSession,
    );
    for (const chainTarget of ecdsaSession.chainTargets) {
      void scheduleEcdsaSessionPresignaturePrefill({
        signingEngine: context.signingEngine,
        walletId: deferredWalletId,
        chainTarget,
        trigger: 'registration',
        statusReads: prefillStatusReads,
      });
    }
    const primaryEcdsaKey = persistencePlan.ecdsa.walletKeys[0];
    /* Commit #2 defers NEAR finalization and local signer installation. Both
       custody branches were joined and journaled before Route 3. A failure
       here remains retryable while the ECDSA wallet stays usable. */
    if (args.authMethod.kind === 'passkey') {
      if (!passkeyAuthority) {
        throw new Error('Passkey registration authority was not collected');
      }
      const registrationSession = persistencePlan.ecdsa.session.registrationEstablishedSession;
      try {
        await establishPasskeyRegistrationEd25519ExportRootCapability({
          signingEngine: context.signingEngine,
          commit: ceremony.walletCustody.commitPayload,
          passkeyPrfFirstB64u: passkeyAuthority.prfFirstB64u,
          walletId: String(walletId),
          walletAuthMethodId: String(persistencePlan.foundingAuthMethod.walletAuthMethodId),
          walletSessionId: String(registrationSession.walletSessionId),
          expiresAtMs: registrationSession.expiresAtMs,
        });
      } catch (error: unknown) {
        if (args.kind !== 'near_ed25519_and_evm_family_ecdsa') throw error;
        registrationNearProvisioning = await markMixedNearProvisioningRetryable({
          context,
          walletId: deferredWalletId,
          error,
        });
      }
    } else {
      if (persistenceAuth.kind !== 'email_otp' || !emailOtpCustodyCapabilityFactorSecret32) {
        throw new Error('Email OTP registration has no custody capability material');
      }
      const registrationSession = persistencePlan.ecdsa.session.registrationEstablishedSession;
      await establishEmailOtpRegistrationEd25519ExportRootCapability({
        context,
        commit: ceremony.walletCustody.commitPayload,
        factorSecret32: emailOtpCustodyCapabilityFactorSecret32,
        emailOtpAuthContext: persistenceAuth.emailOtpAuthContext,
        walletId: String(walletId),
        walletSessionId: String(registrationSession.walletSessionId),
        expiresAtMs: registrationSession.expiresAtMs,
      });
    }
    if (args.kind === 'near_ed25519_and_evm_family_ecdsa') {
      const deferredAuthMaterial = buildDeferredRegistrationFinalizeAuthMaterial({
        auth: persistencePlan.auth,
        emailOtpEnrollment,
        passkeyAuthority,
      });
      try {
        void runDeferredEd25519Provisioning({
          context,
          walletId: deferredWalletId,
          commit: {
            context,
            registrationTiming,
            registrationStartedAt: startedAt,
            relayerUrl,
            registrationCeremonyId: setup.registrationCeremonyId,
            signedSetup: setup.signedSetup,
            headers: registrationRouteHeaders(traceContext),
            nearCustodyWork: requireDeferredNearCustodyWork.bind(
              undefined,
              ceremony.deferredNearCustodyWork,
            ),
            sessionAuthority: {
              record: persistencePlan.ecdsa.session.registrationEstablishedSession.walletSession,
              operationCredential:
                persistencePlan.ecdsa.session.registrationEstablishedSession.operationCredential,
            },
            expectedChainTargets: persistencePlan.ecdsa.expectedChainTargets,
            walletId: deferredWalletId,
            authMaterial: deferredAuthMaterial,
          },
        });
      } catch (error: unknown) {
        const errorCode = nearProvisioningErrorCode(error);
        registrationNearProvisioning = {
          status: 'retryable',
          error: getUserFriendlyErrorMessage(error, 'registration', String(deferredWalletId)),
          errorCode,
        };
        publishNearProvisioningState(deferredWalletId, {
          status: 'near_failed_retryable',
          updatedAtMs: Date.now(),
          error: registrationNearProvisioning.error,
          errorCode,
        });
      }
    }
    if (args.kind === 'evm_family_ecdsa') {
      await IndexedDBManager.deletePendingWalletRegistrationCommit({
        registrationCeremonyId: setup.registrationCeremonyId,
        operation: 'registration_activate',
      });
    }
    const result: RegistrationResult =
      args.kind === 'near_ed25519_and_evm_family_ecdsa'
        ? {
            success: true,
            kind: 'ecdsa_wallet_registered_near_pending',
            walletId: finalized.walletId,
            capabilities: [
              {
                kind: 'evm_family_ecdsa',
                thresholdEcdsaEthereumAddress: primaryEcdsaKey.thresholdOwnerAddress,
                thresholdEcdsaPublicKeyB64u: primaryEcdsaKey.thresholdEcdsaPublicKeyB64u,
              },
            ],
            nearProvisioning: registrationNearProvisioning,
          }
        : {
            success: true,
            kind: 'wallet_registered',
            walletId: finalized.walletId,
            capabilities: [
              {
                kind: 'evm_family_ecdsa',
                thresholdEcdsaEthereumAddress: primaryEcdsaKey.thresholdOwnerAddress,
                thresholdEcdsaPublicKeyB64u: primaryEcdsaKey.thresholdEcdsaPublicKeyB64u,
              },
            ],
          };
    emitRegistrationEvent(onEvent, eventAccountId, {
      authMethod: args.authMethod.kind,
      phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_SUCCEEDED,
      status: 'succeeded',
    });
    emitRegistrationEvent(onEvent, eventAccountId, {
      authMethod: args.authMethod.kind,
      phase: RegistrationEventPhase.STEP_11_COMPLETED,
      status: 'succeeded',
    });
    if (postTouchIdCompletedAt !== null) {
      const walletReadyAt = performance.now();
      emitRegistrationTimingSpan({
        callback: options.onTimingSpan,
        span: 'registration.post_touch_id',
        outcome: 'success',
        durationMs: walletReadyAt - postTouchIdCompletedAt,
        traceContext,
      });
      emitRegistrationTimingSpan({
        callback: options.onTimingSpan,
        span: 'frontend.wallet_ready',
        outcome: 'success',
        durationMs: 0,
        traceContext,
      });
    }
    emitRegistrationTimingSummary(
      createSucceededRegistrationTimingSummary({
        recorder: registrationTiming,
        authMethod: args.authMethod.kind,
        signerSet: registrationTimingSignerSetFromPlan(args.signerPlan),
      }),
    );
    commitSuccessfulWalletAuthentication(args.context, result, args.authMethod.kind);
    afterCall?.(true, result);
    return result;
  } catch (error: unknown) {
    const errorCode = registrationErrorCodeFromUnknown(error);
    const errorMessage = getUserFriendlyErrorMessage(error, 'registration', initialEventAccountId);
    if (postTouchIdCompletedAt !== null) {
      emitRegistrationTimingSpan({
        callback: options.onTimingSpan,
        span: 'registration.post_touch_id',
        outcome: 'failure',
        durationMs: performance.now() - postTouchIdCompletedAt,
        traceContext,
      });
    }
    const errorObject = registrationErrorWithCode(errorMessage, errorCode);
    onError?.(errorObject);
    emitRegistrationEvent(onEvent, initialEventAccountId, {
      authMethod: args.authMethod.kind,
      phase: RegistrationEventPhase.FAILED,
      status: 'failed',
      message: errorMessage,
      interaction: {
        kind: 'passkey_create',
        overlay: 'hide',
      },
      error: {
        ...(errorCode ? { code: errorCode } : {}),
        message: errorMessage,
      },
    });
    const result: RegistrationResult = {
      success: false,
      error: errorMessage,
      ...(errorCode ? { errorCode } : {}),
    };
    emitRegistrationTimingSummary(
      createFailedRegistrationTimingSummary({
        recorder: registrationTiming,
        authMethod: args.authMethod.kind,
        signerSet: registrationTimingSignerSetFromPlan(args.signerPlan),
        errorCode: errorCode || null,
      }),
    );
    afterCall?.(false);
    return result;
  } finally {
    emailOtpCustodyCapabilityFactorSecret32?.fill(0);
  }
}

type RegisterEmailOtpEd25519YaoWalletOnlyArgs = {
  context: RegistrationWebContext;
  authMethod: Extract<RegistrationAuthMethodInput, { kind: 'email_otp' }>;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  signerPlan: RegistrationSignerPlan;
  ed25519Selection: RegistrationNearEd25519SignerPlan;
  options: RegistrationHooksOptions;
  passkeyExecution: Extract<
    RegisterWalletPasskeyExecution,
    { kind: 'collect_during_registration' }
  >;
};

async function registerEmailOtpEd25519YaoWalletOnly(
  args: RegisterEmailOtpEd25519YaoWalletOnlyArgs,
): Promise<RegistrationResult> {
  const { context, options } = args;
  const initialEventAccountId = registrationEventAccountId(
    args.wallet.kind === 'provided' ? String(args.wallet.walletId) : 'wallet-registration',
  );
  const registrationTiming = new RegistrationTimingRecorder(performance.now());
  let emailOtpCustodyCapabilityFactorSecret32: Uint8Array | null = null;
  emitRegistrationEvent(options.onEvent, initialEventAccountId, {
    authMethod: 'email_otp',
    phase: RegistrationEventPhase.STEP_01_STARTED,
    status: 'started',
  });

  try {
    const prepared = await setupThreeRouteRegistration({
      completion: 'wallet_session',      context,
      authMethod: args.authMethod,
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      recorder: registrationTiming,
      account: args.passkeyExecution.account,
    });
    observeRegistrationWarmup({
      recorder: registrationTiming,
      warmup: prepared.registrationWarmup,
    });
    const { relayerUrl, setup } = prepared;
    const walletId = setup.intent.walletId;
    const eventAccountId = registrationEventAccountId(String(walletId));
    const emailAuthority = await registrationTiming.measure(
      'authProofMs',
      collectEmailOtpRegistrationAuthority.bind(undefined, {
        authMethod: args.authMethod,
        relayUrl: relayerUrl,
        walletId: String(walletId),
        registrationIntentDigestB64u: setup.registrationIntentDigestB64u,
        account: registrationAccount(context, args.passkeyExecution),
      }),
    );
    const emailOtpEnrollmentSecret = crypto.getRandomValues(new Uint8Array(32));
    emailOtpCustodyCapabilityFactorSecret32 = emailOtpEnrollmentSecret.slice();
    const emailOtpWalletCustodyFactorSecret = emailOtpEnrollmentSecret.slice().buffer;
    const enrollmentMaterial = startEmailOtpRegistrationEnrollmentMaterial({
      recorder: registrationTiming,
      context,
      authMethod: args.authMethod,
      relayerUrl,
      walletId: String(walletId),
      providerSubject: emailAuthority.providerSubject,
      clientSecret32: emailOtpEnrollmentSecret,
    });
    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'email_otp',
      phase: RegistrationEventPhase.STEP_05_ED25519_SIGNER_PREPARE_STARTED,
      status: 'running',
    });
    const responded = await registrationTiming.measure(
      'walletRegisterStartMs',
      respondWalletRegistration.bind(undefined, {
        relayerUrl,
        registrationCeremonyId: setup.registrationCeremonyId,
        signerPlanKind: 'near_ed25519',
        signedSetup: setup.signedSetup,
        headers: { ...registrationRouteHeaders(), ...buildWalletHomeRoutingHeaders(setup.home) },
        kind: 'email_otp',
        proof: emailAuthority.proof,
      }),
    );
    if (responded.kind !== 'near_ed25519') {
      throw new Error('Ed25519-only registration respond returned a different signer branch');
    }
    const materialForFinalize = await requireEmailOtpRegistrationEnrollmentMaterial({
      material: enrollmentMaterial,
      operation: 'finalize',
    });
    let established: Awaited<
      ReturnType<RegistrationWebContext['signingEngine']['establishWalletCustodyNearEd25519KeySet']>
    >;
    try {
      established = await context.signingEngine.establishWalletCustodyNearEd25519KeySet({
        home: setup.home,
        walletId: String(walletId),
        factor: {
          factorJson: JSON.stringify({
            envelopeId: `wallet-custody-envelope:${crypto.randomUUID()}`,
            factor: buildEmailOtpEnvelopeFactor({
              enrollmentId: materialForFinalize.enrollmentId,
              enrollmentSealKeyVersion: materialForFinalize.enrollmentSealKeyVersion,
            }),
            /* The wallet's first auth method, from the intent that allocated it.
               The seal binds the envelope to this exact method, and finalize
               commits the same id — so the envelope has an owner from the moment
               it exists. */
            walletAuthMethodId: setup.intent.foundingWalletAuthMethodId,
          }),
          factorSecret: emailOtpWalletCustodyFactorSecret,
        },
        nearEd25519SigningKeyId:
          responded.ed25519.admissionRequest.application_binding.near_ed25519_signing_key_id,
        registrationCeremonyId: setup.registrationCeremonyId,
        admissionRequest: responded.ed25519.admissionRequest,
        admissionReceipt: responded.ed25519.admissionReceipt,
        participantIds: responded.ed25519.admissionRequest.participant_ids,
        routerOrigin: new URL(relayerUrl).origin,
        authorization: `Bearer ${String(setup.signedSetup)}`,
      });
    } finally {
      zeroizeArrayBuffer(emailOtpWalletCustodyFactorSecret);
    }
    const pendingBackupRef = await confirmWalletRecoveryCodesBackedUp(
      context,
      String(walletId),
      options.recoveryCodeBackup,
      established.recoveryCodes,
    );
    const walletCustodyCommit = walletCustodyCommitPayloadWithRecoveryBackupAcknowledgement(
      established.commitPayload,
    );
    if (!established.localMaterial) {
      throw new Error('Email OTP registration produced no sealed local custody material');
    }
    const nearProvisioningIdempotencyKey = await deriveNearProvisioningIdempotencyKey({
      registrationCeremonyId: setup.registrationCeremonyId,
      activationReference: established.activationReference,
    });
    const nearProvisioningPending = await persistPendingRegistrationCommit({
      operation: 'near_provisioning',
      completion: { kind: 'sealed_material' },
      signerPlanKind: 'near_ed25519',
      registrationCeremonyId: setup.registrationCeremonyId,
      idempotencyKey: nearProvisioningIdempotencyKey,
      walletId: String(walletId),
      walletAuthMethodId: String(setup.intent.foundingWalletAuthMethodId),
      signedSetup: String(setup.signedSetup),
      auth: {
        kind: 'email_otp',
        email: emailAuthority.email,
        registrationAuthorityId: emailAuthority.registrationAuthorityId,
        providerSubject: emailAuthority.providerSubject,
        enrollment: materialForFinalize.emailOtpEnrollment,
      },
      localMaterial: {
        keyFamilies: ['ed25519'],
        custodyCommit: walletCustodyCommit,
        ed25519: {
          activationReference: established.activationReference,
          localMaterial: established.localMaterial,
          metadata: pendingRegistrationEd25519MetadataFromJoined(established),
        },
      },
    });
    const clientPublicKey = `ed25519:${base58Encode(established.metadata.registeredPublicKey)}`;
    const finalized = await registrationTiming.measure(
      'walletRegisterFinalizeMs',
      completeWalletRegistrationNearProvisioning.bind(undefined, {
        relayerUrl,
        registrationCeremonyId: setup.registrationCeremonyId,
        signedSetup: setup.signedSetup,
        headers: { ...registrationRouteHeaders(), ...buildWalletHomeRoutingHeaders(setup.home) },
        /* Its own key: a separate effect from activate's. */
        idempotencyKey: nearProvisioningIdempotencyKey,
        ed25519: { activationReference: established.activationReference },
        auth: {
          kind: 'email_otp',
          enrollment: materialForFinalize.emailOtpEnrollment,
        },
        walletCustodyCommit,
      }),
    );
    if (!finalized.ok) {
      throw new Error('Deferred NEAR provisioning did not complete');
    }
    registrationTiming.captureRouteDiagnostics(finalized.registrationDiagnostics);
    if (finalized.kind !== 'near_ed25519') {
      throw new Error('Wallet registration finalize returned a different signer branch');
    }
    if (!isEmailOtpWalletRegistrationFinalizeResponse(finalized)) {
      throw new Error('Email OTP registration finalize returned a different auth method');
    }
    if (finalized.walletCustody?.status !== 'committed') {
      const status = finalized.walletCustody?.status ?? 'not_reported';
      throw new Error(`Wallet custody did not commit (${status})`);
    }
    if (pendingBackupRef) {
      await pendingWalletRecoveryCodeBackupRepository.bindIssuedAtMs(
        pendingBackupRef,
        finalized.walletCustody.issuedAtMs,
      );
    }
    if (finalized.ed25519.signerSlot !== args.ed25519Selection.signerSlot) {
      throw new Error('Ed25519 Yao finalize returned a different signer slot');
    }
    const registrationSession = requireIssuedRegistrationEstablishedSession(
      finalized.registrationEstablishedSession,
    );
    requireEmailOtpEd25519YaoRegistrationPublicResultMatches({
      clientPublicKey,
      finalized,
      expectedRegistrationAuthorityId: emailAuthority.registrationAuthorityId,
      expectedWalletId: walletId,
    });
    const persistenceAuth = await buildRegistrationPersistenceAuth({
      authMethod: args.authMethod,
      configs: context.configs,
      walletId: toWalletId(finalized.walletId),
      finalized,
      passkeyAuthority: null,
      email: emailAuthority.email,
      providerSubject: emailAuthority.providerSubject,
      registrationAuthorityId: emailAuthority.registrationAuthorityId,
    });
    if (persistenceAuth.kind !== 'email_otp') {
      throw new Error('Email OTP Ed25519 registration produced a different persistence authority');
    }

    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'email_otp',
      phase: RegistrationEventPhase.STEP_05_ED25519_SIGNER_PREPARE_SUCCEEDED,
      status: 'succeeded',
    });
    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'email_otp',
      phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_STARTED,
      status: 'running',
    });
    const materialFacts = registrationEd25519MaterialFacts({
      admissionRequest: responded.ed25519.admissionRequest,
      finalized: finalized.ed25519,
      walletId,
      expectedRuntimePolicyScope: normalizeRuntimePolicyScope(setup.intent.runtimePolicyScope),
    });
    const metadata = established.metadata;
    const nearAccountId = toAccountId(finalized.ed25519.nearAccountId);
    const custodyMaterial = walletCustodyRegistrationMaterial({
      established,
      walletId: String(finalized.walletId),
      nearAccountId: String(nearAccountId),
      nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
      signerSlot: finalized.ed25519.signerSlot,
    });
    const registration = await prepareWalletEmailOtpEd25519RegistrationPublication({
      walletId: finalized.walletId,
      nearAccountId,
      nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
      email: persistenceAuth.email,
      registrationAuthorityId: persistenceAuth.registrationAuthorityId,
      authority: persistenceAuth.authority,
      signerSlot: finalized.ed25519.signerSlot,
      operationalPublicKey: clientPublicKey,
      relayerKeyId: finalized.ed25519.relayerKeyId,
      keyVersion: finalized.ed25519.keyVersion,
      participantIds: [...finalized.ed25519.participantIds],
      custodyMaterial,
    });
    const stored = await IndexedDBManager.publishPendingWalletRegistrationCommit({
      pending: nearProvisioningPending,
      ecdsaContinuity: [],
      authority: finalized.authority,
      foundingAuthority: {
        authority: finalized.foundingAuthority,
        authMethod: finalized.foundingAuthMethod,
      },
      request: {
        operation: 'near_provisioning',
        registrationCeremonyId: setup.registrationCeremonyId,
        idempotencyKey: nearProvisioningIdempotencyKey,
        walletId: finalized.walletId,
        walletAuthMethodId: finalized.foundingAuthMethod.walletAuthMethodId,
      },
      walletSessionPublication: {
        kind: 'issued',
        walletSession: registrationSession.walletSession,
        operationCredential: registrationSession.operationCredential,
      },
      registration,
    });
    WalletSessionStatusReadScope.acceptRegistrationSession(relayerUrl, registrationSession);
    const storedNearActivation = stored.signerActivations[1];
    if (!storedNearActivation || storedNearActivation.signerSlot !== finalized.ed25519.signerSlot) {
      throw new Error('Ed25519 Yao registration persisted a different signer slot');
    }
    await context.signingEngine.activateAuthenticatedWalletState({
      walletId: finalized.walletId,
      nearAccountId,
      signerSlot: finalized.ed25519.signerSlot,
      nearClient: context.nearClient,
    });
    await context.signingEngine.upsertEd25519YaoPublicCapabilityLaneReference({
      walletId: finalized.walletId,
      nearAccountId,
      thresholdSessionId: materialFacts.identity.thresholdSessionId,
      runtimePolicyScope: materialFacts.stableServerScope.runtimePolicyScope,
      materialActivation: nearEd25519YaoMaterialActivationFromMetadata(metadata),
      auth: {
        kind: 'email_otp',
        providerSubjectId: emailAuthority.providerSubject,
      },
      nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
        finalized.ed25519.nearEd25519SigningKeyId,
      ),
      signerSlot: finalized.ed25519.signerSlot,
      remainingUses: registrationSession.remainingUses,
      expiresAtMs: registrationSession.expiresAtMs,
    });
    if (!emailOtpCustodyCapabilityFactorSecret32) {
      throw new Error('Email OTP registration has no custody capability material');
    }
    await establishEmailOtpRegistrationEd25519ExportRootCapability({
      context,
      commit: walletCustodyCommit,
      factorSecret32: emailOtpCustodyCapabilityFactorSecret32,
      emailOtpAuthContext: persistenceAuth.emailOtpAuthContext,
      walletId: String(finalized.walletId),
      walletSessionId: String(registrationSession.walletSessionId),
      expiresAtMs: registrationSession.expiresAtMs,
    });
    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'email_otp',
      phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_SUCCEEDED,
      status: 'succeeded',
    });
    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'email_otp',
      phase: RegistrationEventPhase.STEP_11_COMPLETED,
      status: 'succeeded',
    });
    const result: RegistrationResult = {
      success: true,
      kind: 'wallet_registered',
      walletId: finalized.walletId,
      capabilities: [
        {
          kind: 'near_ed25519',
          accountProvisioning: finalized.accountProvisioning,
          resolvedAccount: finalized.resolvedAccount,
          nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
            finalized.ed25519.nearEd25519SigningKeyId,
          ),
          operationalPublicKey: clientPublicKey,
          nearAccountId: toAccountId(finalized.ed25519.nearAccountId),
          transactionId:
            finalized.resolvedAccount.kind === 'sponsored_named_account'
              ? finalized.resolvedAccount.transactionHash
              : null,
        },
      ],
    };
    emitRegistrationTimingSummary(
      createSucceededRegistrationTimingSummary({
        recorder: registrationTiming,
        authMethod: 'email_otp',
        signerSet: registrationTimingSignerSetFromPlan(args.signerPlan),
      }),
    );
    commitSuccessfulWalletAuthentication(context, result, 'email_otp');
    options.afterCall?.(true, result);
    return result;
  } catch (error: unknown) {
    const errorCode = registrationErrorCodeFromUnknown(error);
    const message = getUserFriendlyErrorMessage(error, 'registration', initialEventAccountId);
    options.onError?.(registrationErrorWithCode(message, errorCode));
    emitRegistrationEvent(options.onEvent, initialEventAccountId, {
      authMethod: 'email_otp',
      phase: RegistrationEventPhase.FAILED,
      status: 'failed',
      message,
      error: { ...(errorCode ? { code: errorCode } : {}), message },
    });
    const result: RegistrationResult = {
      success: false,
      error: message,
      ...(errorCode ? { errorCode } : {}),
    };
    emitRegistrationTimingSummary(
      createFailedRegistrationTimingSummary({
        recorder: registrationTiming,
        authMethod: 'email_otp',
        signerSet: registrationTimingSignerSetFromPlan(args.signerPlan),
        errorCode: errorCode || null,
      }),
    );
    options.afterCall?.(false);
    return result;
  } finally {
    emailOtpCustodyCapabilityFactorSecret32?.fill(0);
  }
}

function ignoreCustodyRunFailureUntilAwaited(): void {
  return;
}

async function registerPasskeyEd25519YaoWalletOnly(args: {
  completion: import('@protocol/registration/registrationIntent').RegistrationCompletion;
  context: RegistrationWebContext;
  authMethod: Extract<RegistrationAuthMethodInput, { kind: 'passkey' }>;
  wallet: RegisterWalletInput;
  signerSelection: RegistrationSignerSetSelection;
  signerPlan: RegistrationSignerPlan;
  ed25519Selection: RegistrationNearEd25519SignerPlan;
  options: RegistrationHooksOptions;
  passkeyExecution: RegisterWalletPasskeyExecution;
  confirmationConfigOverride?: Partial<ConfirmationConfig>;
}): Promise<RegistrationResult> {
  const { context, options } = args;
  const initialEventAccountId = registrationEventAccountId(
    args.wallet.kind === 'provided' ? String(args.wallet.walletId) : 'wallet-registration',
  );
  const traceContext = createRouterAbTraceContextV1();
  let postTouchIdCompletedAt: number | null = null;
  let sealPreparation: NearRegistrationSealPreparation = { kind: 'none' };
  emitRegistrationEvent(options.onEvent, initialEventAccountId, {
    authMethod: 'passkey',
    phase: RegistrationEventPhase.STEP_01_STARTED,
    status: 'started',
  });
  try {
    const registrationTiming = new RegistrationTimingRecorder(performance.now());
    const prepared = await setupRegistrationForPasskeyExecution({
      completion: args.completion,      context,
      authMethod: args.authMethod,
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      recorder: registrationTiming,
      passkeyExecution: args.passkeyExecution,
    });
    const { relayerUrl, setup } = prepared;
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.setup');
    const intent = requirePasskeyRegistrationIntent(setup.intent);
    const eventAccountId = registrationEventAccountId(String(intent.walletId));
    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_04_PASSKEY_CREATE_STARTED,
      status: 'waiting_for_user',
      interaction: { kind: 'passkey_create', overlay: 'show' },
    });
    const described =
      setup.kind === 'near_ed25519' && setup.ed25519.status === 'described' ? setup.ed25519 : null;
    const passkeyAuthorityPending = resolvePasskeyRegistrationAuthority({
      context,
      walletId: intent.walletId,
      signerSlot: args.ed25519Selection.signerSlot,
      registrationIntentDigestB64u: setup.registrationIntentDigestB64u,
      options,
      confirmationConfigOverride: {
        uiMode: 'modal',
        behavior: 'requireClick',
        ...(args.confirmationConfigOverride ?? options.confirmationConfig ?? {}),
      },
      passkeyExecution: args.passkeyExecution,
    }).then((authority) => {
      postTouchIdCompletedAt = performance.now();
      registrationTiming.capturePasskeyAuthDiagnostics(authority.diagnostics);
      registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.authentication');
      emitRegistrationEvent(options.onEvent, eventAccountId, {
        authMethod: 'passkey',
        phase: RegistrationEventPhase.STEP_04_PASSKEY_CREATE_SUCCEEDED,
        status: 'succeeded',
        interaction: { kind: 'passkey_create', overlay: 'hide' },
      });
      return authority;
    });
    type PasskeyAuthority = Awaited<typeof passkeyAuthorityPending>;
    /* The custody execution runs in respond, or after it through the execute
       route, which waits out a Router claim that respond kept. */
    const signerDelay = registrationDelayNotice(
      options.onEvent,
      eventAccountId,
      RegistrationEventPhase.STEP_05_ED25519_SIGNER_PROVISION_DELAYED,
    );
    const respond = async (
      authority: PasskeyAuthority,
      ed25519Execution?: Parameters<typeof respondWalletRegistration>[0]['ed25519Execution'],
    ) => {
      const answer = await signerDelay(
        respondWalletRegistration({
          relayerUrl,
          registrationCeremonyId: setup.registrationCeremonyId,
          signerPlanKind: 'near_ed25519',
          signedSetup: setup.signedSetup,
          headers: {
            ...registrationRouteHeaders(traceContext),
            ...buildWalletHomeRoutingHeaders(setup.home),
          },
          kind: 'passkey',
          proof: authority.proof,
          ...(ed25519Execution ? { ed25519Execution } : {}),
          onServerTiming: recordRegistrationServerTimingBuckets.bind(undefined, registrationTiming),
        }),
      );
      registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.respond');
      if (answer.kind !== 'near_ed25519') {
        throw new Error('Ed25519-only registration respond returned a different signer branch');
      }
      return answer.ed25519;
    };
    const credentialIdOf = (authority: PasskeyAuthority) => {
      const parsed = parseWebAuthnCredentialIdB64u(
        String(authority.credential.rawId || authority.credential.id || '').trim(),
      );
      if (!parsed.ok) throw new Error(`passkey credential id ${parsed.error.message}`);
      return parsed.value;
    };
    let walletCustodyFactorSecret: ArrayBuffer | null = null;
    const custodyFactorOf = (authority: PasskeyAuthority) => {
      walletCustodyFactorSecret = base64UrlDecode(authority.prfFirstB64u).buffer as ArrayBuffer;
      return {
        factorJson: JSON.stringify({
          envelopeId: `wallet-custody-envelope:${crypto.randomUUID()}`,
          factor: buildPasskeyEnvelopeFactor({
            rpId: requireWebAuthnRpId(args.authMethod.rpId),
            credentialIdB64u: credentialIdOf(authority),
          }),
          walletAuthMethodId: setup.intent.foundingWalletAuthMethodId,
        }),
        factorSecret: walletCustodyFactorSecret,
      };
    };
    const startSealPreparation = startRegistrationSealForCompletion.bind(null, context.signingEngine, setup.registrationCeremonyId, args.completion);
    type Admission = Pick<Awaited<ReturnType<typeof respond>>, 'admissionRequest' | 'admissionReceipt'>;
    const custodyRunFor = (admission: Admission) => ({
      home: setup.home,
      walletId: String(intent.walletId),
      nearEd25519SigningKeyId: admission.admissionRequest.application_binding.near_ed25519_signing_key_id,
      registrationCeremonyId: setup.registrationCeremonyId,
      admissionRequest: admission.admissionRequest,
      admissionReceipt: admission.admissionReceipt,
      participantIds: admission.admissionRequest.participant_ids,
      routerOrigin: new URL(relayerUrl).origin,
      authorization: `Bearer ${String(setup.signedSetup)}`,
      traceContext,
    });
    let passkeyAuthority: PasskeyAuthority;
    let admission: Admission;
    let established: Awaited<
      ReturnType<RegistrationWebContext['signingEngine']['establishWalletCustodyNearEd25519KeySet']>
    >;
    try {
      if (described) {
        /* Setup described the admission, so the custody run prepares its
           execute request while the user answers the prompt. Its Router
           round then waits for the proof and sends both in one request. */
        admission = described;
        const custodyRun = context.signingEngine.establishWalletCustodyNearEd25519KeySet({
          ...custodyRunFor(described),
          factor: {
            factorAfterRouterRound: async () => custodyFactorOf(await passkeyAuthorityPending),
          },
          executeWithProof: async (yaoExecuteRequestJson) => {
            const answer = await respond(
              await passkeyAuthorityPending,
              JSON.parse(yaoExecuteRequestJson),
            );
            if (
              !sameRouterAbEd25519YaoActivationBindingV1(
                answer.admissionReceipt.binding,
                described.admissionReceipt.binding,
              )
            ) {
              throw new Error('Registration respond issued another admission than setup described');
            }
            return answer.status === 'executed' ? JSON.stringify(answer.activationResult) : null;
          },
        });
        // A failed prompt is reported by the line below, before the run that waited for it.
        custodyRun.catch(ignoreCustodyRunFailureUntilAwaited);
        passkeyAuthority = await passkeyAuthorityPending;
        sealPreparation = startSealPreparation(
          described.admissionRequest.scope.threshold_session_id,
        );
        established = await signerDelay(custodyRun);
      } else {
        passkeyAuthority = await passkeyAuthorityPending;
        admission = await respond(passkeyAuthority);
        sealPreparation = startSealPreparation(
          admission.admissionRequest.scope.threshold_session_id,
        );
        established = await signerDelay(
          context.signingEngine.establishWalletCustodyNearEd25519KeySet({
            ...custodyRunFor(admission),
            factor: custodyFactorOf(passkeyAuthority),
          }),
        );
      }
    } finally {
      if (walletCustodyFactorSecret) zeroizeArrayBuffer(walletCustodyFactorSecret);
    }
    const parsedCredentialId = { value: credentialIdOf(passkeyAuthority) };
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.custody');
    const pendingBackupRef = await confirmWalletRecoveryCodesBackedUp(
      context,
      String(intent.walletId),
      options.recoveryCodeBackup,
      established.recoveryCodes,
    );
    const walletCustodyCommit = walletCustodyCommitPayloadWithRecoveryBackupAcknowledgement(
      established.commitPayload,
    );
    if (!established.localMaterial) {
      throw new Error('Passkey registration produced no sealed local custody material');
    }
    const nearProvisioningIdempotencyKey = await deriveNearProvisioningIdempotencyKey({
      registrationCeremonyId: setup.registrationCeremonyId,
      activationReference: established.activationReference,
    });
    const nearProvisioningPending = await persistPendingRegistrationCommit({
      operation: 'near_provisioning',
      completion: { kind: 'sealed_material' },
      signerPlanKind: 'near_ed25519',
      registrationCeremonyId: setup.registrationCeremonyId,
      idempotencyKey: nearProvisioningIdempotencyKey,
      walletId: String(intent.walletId),
      walletAuthMethodId: String(setup.intent.foundingWalletAuthMethodId),
      signedSetup: String(setup.signedSetup),
      auth: {
        kind: 'passkey',
        rpId: args.authMethod.rpId,
        credentialIdB64u: parsedCredentialId.value,
        transports: [...passkeyAuthority.credential.response.transports],
      },
      localMaterial: {
        keyFamilies: ['ed25519'],
        custodyCommit: walletCustodyCommit,
        ed25519: {
          activationReference: established.activationReference,
          localMaterial: established.localMaterial,
          metadata: pendingRegistrationEd25519MetadataFromJoined(established),
        },
      },
    });
    if (nearProvisioningPending.operation !== 'near_provisioning' || nearProvisioningPending.phase !== 'joined') throw new Error('Invalid pending owner registration branch');
    const clientPublicKey = `ed25519:${base58Encode(established.metadata.registeredPublicKey)}`;
    registrationTiming.markNearStage(
      setup.registrationCeremonyId,
      'near_only.provision_checkpoint',
    );
    let serverSeal: { thresholdSessionId: string; blindedElementB64u: string } | null = null;
    if (args.completion === 'wallet_session') {
      if (sealPreparation.kind !== 'preparing') throw new Error('NEAR registration session seal preparation is missing');
      const sealPreparationResult = await sealPreparation.result;
      if (sealPreparationResult.kind === 'failed') throw sealPreparationResult.error;
      const clientSeal = await context.signingEngine.readPreparedSigningSessionHydration({ thresholdSessionId: sealPreparation.thresholdSessionId, preparationId: sealPreparation.preparationId });
      serverSeal = {
        thresholdSessionId: sealPreparation.thresholdSessionId,
        blindedElementB64u: clientSeal.blindedElementB64u,
      };
    }
    const finalized = await registrationDelayNotice(
      options.onEvent,
      eventAccountId,
      RegistrationEventPhase.STEP_06_RELAY_BOOTSTRAP_DELAYED,
    )(
      completeWalletRegistrationNearProvisioning({
        relayerUrl,
        registrationCeremonyId: setup.registrationCeremonyId,
        signedSetup: setup.signedSetup,
        headers: {
          ...registrationRouteHeaders(traceContext),
          ...buildWalletHomeRoutingHeaders(setup.home),
        },
        idempotencyKey: nearProvisioningIdempotencyKey,
        ed25519: { activationReference: established.activationReference },
        auth: { kind: 'passkey' },
        ...(serverSeal ? { sessionSeal: serverSeal } : {}),
        /* The projection, not the ceremony's output: the continuity cache and
           any role-local material stay on this device. */
        walletCustodyCommit,
      }),
    );
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.finalize');
    if (!finalized.ok || finalized.kind !== 'near_ed25519') {
      throw new Error('Deferred NEAR provisioning returned a different signer branch');
    }
    if (args.completion === 'wallet_session' && !finalized.sessionSeal) {
      throw new Error('NEAR finalization did not return the prepared session seal');
    }
    // A reported-ready wallet must have committed its recovery material.
    if (established.commitPayload && finalized.walletCustody?.status !== 'committed') {
      const status = finalized.walletCustody?.status ?? 'not_reported';
      const reason =
        finalized.walletCustody?.status === 'rejected' ? `: ${finalized.walletCustody.reason}` : '';
      throw new Error(
        `Wallet custody did not commit (${status})${reason}. The recovery codes shown are not usable.`,
      );
    }
    if (pendingBackupRef) {
      if (finalized.walletCustody?.status !== 'committed') {
        throw new Error('Deferred recovery codes lack a committed server issuance');
      }
      await pendingWalletRecoveryCodeBackupRepository.bindIssuedAtMs(
        pendingBackupRef,
        finalized.walletCustody.issuedAtMs,
      );
    }
    const finalizedPasskey = requireEd25519YaoRegistrationPublicResultMatches({
      clientPublicKey,
      finalized,
      expectedRpId: args.authMethod.rpId,
      expectedWalletId: intent.walletId,
    });
    const nearAccountId = toAccountId(finalized.ed25519.nearAccountId);
    const credentialPublicKeyB64u = requireFinalizedPasskeyCredentialPublicKeyB64u({
      finalized,
      credential: passkeyAuthority.credential,
    });
    const materialFacts = registrationEd25519MaterialFacts({
      admissionRequest: admission.admissionRequest,
      finalized: finalized.ed25519,
      walletId: intent.walletId,
      expectedRuntimePolicyScope: normalizeRuntimePolicyScope(intent.runtimePolicyScope),
    });
    const metadata = established.metadata;
    const custodyMaterial = walletCustodyRegistrationMaterial({
      established,
      walletId: String(finalized.walletId),
      nearAccountId: String(nearAccountId),
      nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
      signerSlot: finalized.ed25519.signerSlot,
    });
    await rememberPasskeyRegistrationCustodyEnvelope({
      commit: established.commitPayload,
      walletId: String(finalized.walletId),
      activatedAtMs: Date.now(),
    });
    await context.signingEngine.upsertEd25519YaoPublicCapabilityLaneReference({
      walletId: finalized.walletId,
      nearAccountId: toAccountId(finalized.ed25519.nearAccountId),
      thresholdSessionId: materialFacts.identity.thresholdSessionId,
      runtimePolicyScope: materialFacts.stableServerScope.runtimePolicyScope,
      materialActivation: nearEd25519YaoMaterialActivationFromMetadata(metadata),
      auth: {
        kind: 'passkey',
        rpId: toRpId(finalizedPasskey.rpId),
        credentialIdB64u: finalizedPasskey.credentialIdB64u,
      },
      nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
        finalized.ed25519.nearEd25519SigningKeyId,
      ),
      signerSlot: finalized.ed25519.signerSlot,
    });
    const registration = prepareWalletEd25519RegistrationPublication({
      walletId: finalized.walletId,
      nearAccountId,
      nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
      rpId: requireWebAuthnRpId(finalizedPasskey.rpId),
      credential: passkeyAuthority.credential,
      credentialPublicKeyB64u,
      signerSlot: finalized.ed25519.signerSlot,
      operationalPublicKey: clientPublicKey,
      relayerKeyId: finalized.ed25519.relayerKeyId,
      keyVersion: finalized.ed25519.keyVersion,
      participantIds: [...finalized.ed25519.participantIds],
      custodyMaterial,
    });
    if (args.completion === 'owner_operations') {
      if (finalized.registrationEstablishedSession.kind !== 'owner_operations') throw new Error('Owner onboarding unexpectedly issued a Wallet Session');
      const ownerPublication = await prepareOwnerRegistrationPublication({
        registration,
        metadata,
        material: custodyMaterial,
        materialFacts,
        envelope: walletCustodyCacheEnvelopeFromRegistrationCommit(established.commitPayload),
        ownedFactorSecret: base64UrlDecode(passkeyAuthority.prfFirstB64u),
        rpId: finalizedPasskey.rpId,
        credentialIdB64u: finalizedPasskey.credentialIdB64u,
        passkeyPrfFirstB64u: passkeyAuthority.prfFirstB64u,
      });
      await IndexedDBManager.publishPendingWalletRegistrationCommit(publicationInputFromPending(nearProvisioningPending, finalized, ownerPublication));
      const result: RegistrationResult = {
        success: true,
        kind: 'wallet_owner_registered',
        walletId: finalized.walletId,
        capabilities: [registeredNearCapability(finalized, clientPublicKey)],
      };
      emitRegistrationEvent(options.onEvent, eventAccountId, { authMethod: 'passkey', phase: RegistrationEventPhase.STEP_11_COMPLETED, status: 'succeeded' });
      options.afterCall?.(true, result);
      return result;
    }
    const registrationSession = requireIssuedRegistrationEstablishedSession(finalized.registrationEstablishedSession);
    const stored = await IndexedDBManager.publishPendingWalletRegistrationCommit(publicationInputFromPending(nearProvisioningPending, finalized, registration));
    WalletSessionStatusReadScope.acceptRegistrationSession(relayerUrl, registrationSession);
    const storedNearActivation = stored.signerActivations[1];
    if (!storedNearActivation || storedNearActivation.signerSlot !== finalized.ed25519.signerSlot) {
      throw new Error('Ed25519 Yao registration persisted a different signer slot');
    }
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.publication');
    if (sealPreparation.kind !== 'preparing' || !finalized.sessionSeal) throw new Error('Registration session seal is unavailable');
    const hydration = await hydrateDeferredNearRegistrationSession({
      signingEngine: context.signingEngine,
      ceremonyId: setup.registrationCeremonyId,
      input: buildRegistrationPasskeyEd25519SessionHydration({
        session: registrationSession,
        ceremonyId: setup.registrationCeremonyId,
        walletId: String(finalized.walletId),
        relayerUrl,
        prfFirstB64u: passkeyAuthority.prfFirstB64u,
        preparedServerSeal: {
          preparationId: sealPreparation.preparationId,
          ...finalized.sessionSeal,
        },
        restore: {
          rpId: finalizedPasskey.rpId,
          nearAccountId: String(nearAccountId),
          nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
          relayerKeyId: finalized.ed25519.relayerKeyId,
          participantIds: finalized.ed25519.participantIds,
          signerSlot: finalized.ed25519.signerSlot,
          credentialIdB64u: finalizedPasskey.credentialIdB64u,
          materialActivation: nearEd25519YaoMaterialActivationFromMetadata(metadata),
        },
      }),
    });
    if (hydration.kind === 'failed') throw hydration.error;
    sealPreparation = { kind: 'consumed' };
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.session_hydration');
    await activatePasskeyRegistrationEd25519Material({
      signingEngine: context.signingEngine,
      sessionAuthority: {
        record: registrationSession.walletSession,
        operationCredential: registrationSession.operationCredential,
      },
      metadata,
      material: custodyMaterial,
      materialFacts,
      envelope: walletCustodyCacheEnvelopeFromRegistrationCommit(established.commitPayload),
      ownedFactorSecret: base64UrlDecode(passkeyAuthority.prfFirstB64u),
      rpId: finalizedPasskey.rpId,
      credentialIdB64u: finalizedPasskey.credentialIdB64u,
      passkeyPrfFirstB64u: passkeyAuthority.prfFirstB64u,
      relayerUrl,
    });
    /* The owner factor was presented for this registration and the atomic
       publication above made the owner Wallet Session active, so the linking
       capability can be established here from the envelope this ceremony just
       sealed — never later, and never from the linking flow. */
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.material_activation');
    await establishPasskeyRegistrationEd25519ExportRootCapability({
      signingEngine: context.signingEngine,
      commit: established.commitPayload,
      passkeyPrfFirstB64u: passkeyAuthority.prfFirstB64u,
      walletId: String(finalized.walletId),
      walletAuthMethodId: String(finalized.foundingAuthMethod.walletAuthMethodId),
      walletSessionId: String(registrationSession.walletSessionId),
      expiresAtMs: registrationSession.expiresAtMs,
    });
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.export_capability');
    await context.signingEngine.activateAuthenticatedWalletState({
      walletId: finalized.walletId,
      nearAccountId,
      signerSlot: finalized.ed25519.signerSlot,
      nearClient: context.nearClient,
    });
    emitRegistrationEvent(options.onEvent, eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_11_COMPLETED,
      status: 'succeeded',
    });
    if (postTouchIdCompletedAt !== null) {
      const walletReadyAt = performance.now();
      emitRegistrationTimingSpan({
        callback: options.onTimingSpan,
        span: 'registration.post_touch_id',
        outcome: 'success',
        durationMs: walletReadyAt - postTouchIdCompletedAt,
        traceContext,
      });
      emitRegistrationTimingSpan({
        callback: options.onTimingSpan,
        span: 'frontend.wallet_ready',
        outcome: 'success',
        durationMs: 0,
        traceContext,
      });
    }
    registrationTiming.markNearStage(setup.registrationCeremonyId, 'near_only.wallet_ready');
    emitRegistrationTimingSummary(
      createSucceededRegistrationTimingSummary({
        recorder: registrationTiming,
        authMethod: 'passkey',
        signerSet: registrationTimingSignerSetFromPlan(args.signerPlan),
      }),
    );
    const result: RegistrationResult = {
      success: true,
      kind: 'wallet_registered',
      walletId: finalized.walletId,
      capabilities: [registeredNearCapability(finalized, clientPublicKey)],
    };
    commitSuccessfulWalletAuthentication(context, result, 'passkey');
    options.afterCall?.(true, result);
    return result;
  } catch (error) {
    const errorCode = registrationErrorCodeFromUnknown(error);
    const message = getUserFriendlyErrorMessage(error, 'registration', initialEventAccountId);
    if (postTouchIdCompletedAt !== null) {
      emitRegistrationTimingSpan({
        callback: options.onTimingSpan,
        span: 'registration.post_touch_id',
        outcome: 'failure',
        durationMs: performance.now() - postTouchIdCompletedAt,
        traceContext,
      });
    }
    options.onError?.(registrationErrorWithCode(message, errorCode));
    emitRegistrationEvent(options.onEvent, initialEventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.FAILED,
      status: 'failed',
      message,
      interaction: { kind: 'passkey_create', overlay: 'hide' },
      error: { ...(errorCode ? { code: errorCode } : {}), message },
    });
    const result: RegistrationResult = {
      success: false,
      error: message,
      ...(errorCode ? { errorCode } : {}),
    };
    options.afterCall?.(false);
    return result;
  } finally {
    if (sealPreparation.kind === 'preparing') {
      await sealPreparation.result;
      await context.signingEngine
        .discardSigningSessionHydration({
          thresholdSessionId: sealPreparation.thresholdSessionId,
          preparationId: sealPreparation.preparationId,
        })
        .catch(ignoreNearCustodyFailure);
    }
  }
}

async function registerWalletInternal(
  args: RegisterWalletOperationInput & { passkeyExecution: RegisterWalletPasskeyExecution },
): Promise<RegistrationResult> {
  const signerPlan = registrationSignerPlanFromSignerSet(args.signerSelection);
  const ed25519Branch = findRegistrationSignerPlanNearEd25519Branch(signerPlan);
  if (args.completion === 'owner_operations' && (args.authMethod.kind !== 'passkey' || !ed25519Branch || findRegistrationSignerPlanEvmFamilyEcdsaBranch(signerPlan))) throw new Error('Owner-operation onboarding requires a NEAR-only wallet and a wallet-origin passkey.');
  if (ed25519Branch) {
    const ecdsaBranch = findRegistrationSignerPlanEvmFamilyEcdsaBranch(signerPlan);
    if (ecdsaBranch) {
      const result = await registerEcdsaOrMixedWallet({
        kind: 'near_ed25519_and_evm_family_ecdsa',
        context: args.context,
        authMethod: args.authMethod,
        wallet: args.wallet,
        signerSelection: args.signerSelection,
        signerPlan,
        ed25519Selection: ed25519Branch,
        ecdsaSelection: ecdsaBranch,
        options: args.options,
        passkeyExecution: args.passkeyExecution,
        ...(args.confirmationConfigOverride
          ? { confirmationConfigOverride: args.confirmationConfigOverride }
          : {}),
      });
      return result;
    }
    if (args.authMethod.kind === 'email_otp') {
      if (args.passkeyExecution.kind !== 'collect_during_registration') {
        throw new Error('Prepared registration authority requires passkey authentication');
      }
      const result = await registerEmailOtpEd25519YaoWalletOnly({
        context: args.context,
        authMethod: args.authMethod,
        wallet: args.wallet,
        signerSelection: args.signerSelection,
        signerPlan,
        ed25519Selection: ed25519Branch,
        options: args.options,
        passkeyExecution: args.passkeyExecution,
      });
      return result;
    }
    return await registerPasskeyEd25519YaoWalletOnly({
      completion: args.completion,      context: args.context,
      authMethod: args.authMethod,
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      signerPlan,
      ed25519Selection: ed25519Branch,
      options: args.options,
      passkeyExecution: args.passkeyExecution,
      ...(args.confirmationConfigOverride
        ? { confirmationConfigOverride: args.confirmationConfigOverride }
        : {}),
    });
  }
  const ecdsaBranch = findRegistrationSignerPlanEvmFamilyEcdsaBranch(signerPlan);
  if (!ecdsaBranch) throw new Error('Wallet registration requires an ECDSA signer branch');
  const result = await registerEcdsaOrMixedWallet({
    kind: 'evm_family_ecdsa',
    context: args.context,
    authMethod: args.authMethod,
    wallet: args.wallet,
    signerSelection: args.signerSelection,
    signerPlan,
    ecdsaSelection: ecdsaBranch,
    options: args.options,
    passkeyExecution: args.passkeyExecution,
    ...(args.confirmationConfigOverride
      ? { confirmationConfigOverride: args.confirmationConfigOverride }
      : {}),
  });
  return result;
}

function commitSuccessfulWalletAuthentication(
  context: RegistrationWebContext,
  result: Extract<RegistrationResult, { success: true }>,
  authMethod: RegistrationAuthMethodInput['kind'],
): void {
  context.signingEngine.setWalletAuthenticated({
    kind: 'authenticated',
    walletId: result.walletId,
    authMethod,
  });
}

export async function registerWallet(
  args: RegisterWalletOperationInput & { readonly account: AccountMethod | null },
): Promise<RegistrationResult> {
  try {
    const result = await registerWalletInternal({
      completion: args.completion,
      context: args.context,
      authMethod: args.authMethod,
      wallet: args.wallet,
      signerSelection: args.signerSelection,
      options: args.options,
      authenticatorOptions: args.authenticatorOptions,
      ...(args.confirmationConfigOverride
        ? { confirmationConfigOverride: args.confirmationConfigOverride }
        : {}),
      passkeyExecution: {
        kind: 'collect_during_registration',
        account: args.account,
      },
    });
    return result;
  } finally {
    args.context.signingEngine.closeRegistrationPreparationModal();
  }
}

type AddWalletSignerOperationArgs = {
  context: RegistrationWebContext;
  walletId: WalletId | string;
  rpId: string;
  signerSelection: AddSignerSelection;
  options: RegistrationHooksOptions;
};

type AddWalletSignerBranchInput = {
  context: RegistrationWebContext;
  walletId: WalletId;
  rpId: WebAuthnRpId;
  relayerUrl: string;
  intentResponse: Awaited<ReturnType<typeof createWalletAddSignerIntent>>;
  credential: WebAuthnAuthenticationCredential;
  credentialIdB64u: string;
  passkeyPrfFirstB64u: string;
  eventAccountId: string;
  onEvent: RegistrationHooksOptions['onEvent'];
};

function emitAddSignerEventSafely(
  onEvent: RegistrationHooksOptions['onEvent'],
  accountId: string,
  event: EmitRegistrationEventInput,
): void {
  try {
    emitRegistrationEvent(onEvent, accountId, event);
  } catch {}
}

function notifyAddSignerErrorSafely(
  onError: RegistrationHooksOptions['onError'],
  error: Error,
): void {
  try {
    onError?.(error);
  } catch {}
}

function notifyAddSignerAfterCallSafely(
  afterCall: RegistrationHooksOptions['afterCall'],
  success: boolean,
  result?: RegistrationResult,
): void {
  try {
    if (success && result) afterCall?.(true, result);
    else afterCall?.(false);
  } catch {}
}

function addSignerAllowCredentials(
  authenticators: Awaited<ReturnType<typeof IndexedDBManager.listProfileAuthenticators>>,
): Array<{ id: string; type: 'public-key'; transports: AuthenticatorTransport[] }> {
  const credentials: Array<{
    id: string;
    type: 'public-key';
    transports: AuthenticatorTransport[];
  }> = [];
  for (const authenticator of authenticators) {
    const credentialId = String(authenticator.credentialId || '').trim();
    if (!credentialId) continue;
    credentials.push({
      id: credentialId,
      type: 'public-key',
      transports: webAuthnTransportsFromRaw(authenticator.transports),
    });
  }
  if (credentials.length === 0) {
    throw new Error('Wallet add-signer requires an existing passkey credential');
  }
  return credentials;
}

function requireSelectedAddSignerCredentialId(
  credential: WebAuthnAuthenticationCredential,
  allowCredentials: readonly { id: string }[],
): string {
  const id = String(credential.id || '').trim();
  const rawId = String(credential.rawId || '').trim();
  if (!id || !rawId || id !== rawId) {
    throw new Error('Wallet add-signer selected an invalid passkey credential identity');
  }
  for (const allowed of allowCredentials) {
    if (allowed.id === rawId) return rawId;
  }
  throw new Error('Wallet add-signer selected a passkey outside the authorized wallet');
}

async function requireMatchingStartedAddSignerIntent(args: {
  started: WalletAddSignerStartResponse;
  walletId: WalletId;
  expectedDigestB64u: string;
}): Promise<void> {
  if (args.started.intent.walletId !== args.walletId) {
    throw new Error('Wallet add-signer start returned a different wallet');
  }
  const returnedDigest = await computeAddSignerIntentDigest(args.started.intent);
  if (returnedDigest !== args.expectedDigestB64u) {
    throw new Error('Wallet add-signer start returned a different intent');
  }
  if (!String(args.started.addSignerCeremonyId || '').trim()) {
    throw new Error('Wallet add-signer start returned an invalid ceremony ID');
  }
}

function sameParticipantIds(left: readonly number[], right: readonly number[]): boolean {
  return left.length === 2 && right.length === 2 && left[0] === right[0] && left[1] === right[1];
}

function requireVerifiedEd25519AddSignerFinalize(args: {
  finalized: Extract<WalletAddSignerFinalizeResponse, { kind: 'near_ed25519' }>;
  started: Extract<WalletAddSignerStartResponse, { kind: 'near_ed25519' }>;
  walletId: WalletId;
  rpId: WebAuthnRpId;
  credentialIdB64u: string;
  clientPublicKey: string;
}): Extract<WalletAddSignerFinalizeResponse, { kind: 'near_ed25519' }> {
  const selection = args.started.intent.signerSelection;
  if (selection.mode !== 'ed25519') {
    throw new Error('Wallet add-signer start intent changed signer branch');
  }
  const requested = selection.ed25519;
  const admission = args.started.ed25519.admissionRequest;
  const finalized = args.finalized;
  const signer = finalized.ed25519;
  const expectedNearAccountId = deriveImplicitNearAccountIdFromEd25519PublicKey(
    args.clientPublicKey,
  );
  if (
    finalized.walletId !== args.walletId ||
    finalized.rpId !== args.rpId ||
    finalized.credentialIdB64u !== args.credentialIdB64u ||
    signer.publicKey !== args.clientPublicKey ||
    signer.nearAccountId !== expectedNearAccountId ||
    signer.signerSlot !== requested.signerSlot ||
    signer.keyVersion !== requested.keyVersion ||
    signer.recoveryExportCapable !== true ||
    !sameParticipantIds(signer.participantIds, requested.participantIds) ||
    signer.nearEd25519SigningKeyId !== admission.application_binding.near_ed25519_signing_key_id ||
    signer.relayerKeyId !== admission.scope.signing_worker_id ||
    admission.application_binding.wallet_id !== args.walletId ||
    admission.application_binding.key_creation_signer_slot !== requested.signerSlot
  ) {
    throw new Error('Wallet add-signer finalize returned mismatched Ed25519 Yao identity');
  }
  return finalized;
}

function verifiedEd25519AddSignerIntent(
  started: Extract<WalletAddSignerStartResponse, { kind: 'near_ed25519' }>,
): Omit<typeof started.intent, 'signerSelection'> & {
  signerSelection: Extract<AddSignerSelection, { mode: 'ed25519' }>;
} {
  const selection = started.intent.signerSelection;
  if (selection.mode !== 'ed25519') {
    throw new Error('Wallet add-signer start intent changed signer branch');
  }
  return {
    version: started.intent.version,
    walletId: started.intent.walletId,
    signerSelection: selection,
    ...(started.intent.runtimePolicyScope
      ? { runtimePolicyScope: started.intent.runtimePolicyScope }
      : {}),
    nonceB64u: started.intent.nonceB64u,
  };
}

async function addPasskeyEd25519YaoWalletSigner(
  input: AddWalletSignerBranchInput & {
    started: Extract<WalletAddSignerStartResponse, { kind: 'near_ed25519' }>;
  },
): Promise<RegistrationResult> {
  const selection = input.started.intent.signerSelection;
  if (selection.mode !== 'ed25519') {
    throw new Error('Wallet add-signer start returned a different signer branch');
  }
  let persistedSignerRollbackReceipt: StoreWalletSignerFinalizeRollbackReceipt | null = null;
  let persistedMaterialTarget: { nearAccountId: string; signerSlot: number } | null = null;
  let factorSecret: ArrayBuffer | null = null;
  try {
    if (input.started.authorizationKind !== 'webauthn_assertion') {
      throw new Error('Wallet custody Ed25519 add-signer requires WebAuthn authorization');
    }
    const admitted = await admitVerifiedPasskeyEd25519YaoAddSignerV1({
      kind: 'verified_passkey_ed25519_yao_add_signer_input_v1',
      verifiedIntent: {
        kind: 'verified_passkey_ed25519_add_signer_intent_v1',
        intent: verifiedEd25519AddSignerIntent(input.started),
        addSignerIntentDigestB64u: input.intentResponse.addSignerIntentDigestB64u,
        addSignerIntentGrant: input.intentResponse.addSignerIntentGrant,
        addSignerCeremonyId: input.started.addSignerCeremonyId,
      },
      verifiedAuthority: {
        kind: 'verified_passkey_ed25519_add_signer_authority_v1',
        walletId: input.walletId,
        addSignerIntentDigestB64u: input.intentResponse.addSignerIntentDigestB64u,
        credentialIdB64u: input.credentialIdB64u,
      },
      admissionRequest: input.started.ed25519.admissionRequest,
      httpTransport: {
        kind: 'passkey_ed25519_yao_http_transport_v1',
        routerOrigin: new URL(input.relayerUrl).origin,
        fetch: globalThis.fetch,
      },
    });
    const custodyWire = joinCustodyWireFromEnvelopeRecord(input.started.ed25519.custodyEnvelope);
    if (!custodyWire.ok) throw new Error(custodyWire.reason);
    factorSecret = Uint8Array.from(base64UrlDecode(input.passkeyPrfFirstB64u)).buffer;
    const joined = await input.context.signingEngine.joinWalletCustodyNearEd25519KeySet({
      routing: { kind: 'discovery' },
      preparation: { kind: 'fresh' },
      custodyJson: custodyWire.custodyJson,
      factorSecret,
      nearEd25519SigningKeyId: admitted.request.application_binding.near_ed25519_signing_key_id,
      registrationCeremonyId: input.started.addSignerCeremonyId,
      admissionRequest: admitted.request,
      admissionReceipt: admitted.receipt,
      participantIds: admitted.request.participant_ids,
      routerOrigin: new URL(input.relayerUrl).origin,
      authorization: `Bearer ${String(input.intentResponse.addSignerIntentGrant)}`,
    });
    const clientPublicKey = `ed25519:${base58Encode(joined.metadata.registeredPublicKey)}`;
    const finalizedRaw = await finalizeWalletAddSigner({
      relayerUrl: input.relayerUrl,
      walletId: input.walletId,
      addSignerCeremonyId: input.started.addSignerCeremonyId,
      idempotencyKey: createRegistrationOperationIdempotencyKey(
        'wallet-ed25519-add-signer-finalize',
      ),
      kind: 'near_ed25519',
      ed25519: { activationReference: joined.activationReference },
      custodyKeySet: {
        kind: 'near_ed25519_v1',
        keyManifestDigestB64u: joined.commitPayload.keyManifestDigestB64u,
        registeredPublicKeyB64u: base64UrlEncode(joined.metadata.registeredPublicKey),
      },
    });
    if (finalizedRaw.kind !== 'near_ed25519') {
      throw new Error('Wallet add-signer finalize returned a different signer branch');
    }
    const finalized = requireVerifiedEd25519AddSignerFinalize({
      finalized: finalizedRaw,
      started: input.started,
      walletId: input.walletId,
      rpId: input.rpId,
      credentialIdB64u: input.credentialIdB64u,
      clientPublicKey,
    });

    emitAddSignerEventSafely(input.onEvent, input.eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_STARTED,
      status: 'running',
    });
    const stored = await input.context.signingEngine.finalizeWalletEd25519SignerRegistration({
      walletId: input.walletId,
      nearAccountId: toAccountId(finalized.ed25519.nearAccountId),
      nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
      auth: { kind: 'passkey', credential: input.credential },
      signerSlot: finalized.ed25519.signerSlot,
      operationalPublicKey: clientPublicKey,
      relayerKeyId: finalized.ed25519.relayerKeyId,
      keyVersion: finalized.ed25519.keyVersion,
      participantIds: [...finalized.ed25519.participantIds],
    });
    if (stored.signerSlot !== finalized.ed25519.signerSlot) {
      throw new Error('Wallet add-signer persisted a different Ed25519 signer slot');
    }
    persistedSignerRollbackReceipt = stored.rollbackReceipt;
    const admission = input.started.ed25519.admissionRequest;
    const thresholdSessionId = parseThresholdEd25519SessionId(admission.scope.threshold_session_id);
    if (!thresholdSessionId.ok) {
      throw new Error('Wallet add-signer threshold-session identity is invalid');
    }
    const metadata = joined.metadata;
    await input.context.signingEngine.persistWalletCustodyEd25519Material({
      binding: {
        kind: WALLET_CUSTODY_ED25519_MATERIAL_KEY_KIND,
        applicationBindingDigestB64u: joined.localMaterial.applicationBindingDigestB64u,
        registeredPublicKeyB64u: base64UrlEncode(metadata.registeredPublicKey),
        participantIds: metadata.participantIds,
        stateEpoch: String(metadata.stateEpoch),
        walletId: String(finalized.walletId),
        nearAccountId: String(finalized.ed25519.nearAccountId),
        nearEd25519SigningKeyId: finalized.ed25519.nearEd25519SigningKeyId,
        signerSlot: finalized.ed25519.signerSlot,
        signingWorkerId: metadata.scope.signing_worker_id,
        signingWorkerVerifyingShareB64u: base64UrlEncode(metadata.signingWorkerVerifyingShare),
      },
      sealed: {
        ciphertextB64u: joined.localMaterial.b64u,
        nonceB64u: joined.localMaterial.nonceB64u,
      },
    });
    persistedMaterialTarget = {
      nearAccountId: finalized.ed25519.nearAccountId,
      signerSlot: finalized.ed25519.signerSlot,
    };
    await input.context.signingEngine.upsertEd25519YaoPublicCapabilityLaneReference({
      walletId: finalized.walletId,
      nearAccountId: toAccountId(finalized.ed25519.nearAccountId),
      thresholdSessionId: thresholdSessionId.value,
      runtimePolicyScope: normalizeRuntimePolicyScope(input.started.intent.runtimePolicyScope),
      materialActivation: nearEd25519YaoMaterialActivationFromMetadata(metadata),
      auth: {
        kind: 'passkey',
        rpId: toRpId(input.rpId),
        credentialIdB64u: input.credentialIdB64u,
      },
      nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
        finalized.ed25519.nearEd25519SigningKeyId,
      ),
      signerSlot: finalized.ed25519.signerSlot,
    });
    persistedSignerRollbackReceipt = null;
    emitAddSignerEventSafely(input.onEvent, input.eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_SUCCEEDED,
      status: 'succeeded',
    });
    return {
      success: true,
      kind: 'wallet_signer_added',
      walletId: finalized.walletId,
      capabilities: [
        {
          kind: 'near_ed25519',
          nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(
            finalized.ed25519.nearEd25519SigningKeyId,
          ),
          operationalPublicKey: clientPublicKey,
          nearAccountId: toAccountId(finalized.ed25519.nearAccountId),
        },
      ],
    };
  } catch (error: unknown) {
    const cleanupErrors: string[] = [];
    if (persistedMaterialTarget) {
      try {
        await input.context.signingEngine.deleteWalletCustodyEd25519Material({
          nearAccountId: persistedMaterialTarget.nearAccountId,
          signerSlot: persistedMaterialTarget.signerSlot,
        });
      } catch (cleanupError: unknown) {
        cleanupErrors.push(
          cleanupError instanceof Error ? cleanupError.message : String(cleanupError),
        );
      }
    }
    if (persistedSignerRollbackReceipt) {
      try {
        await input.context.signingEngine.rollbackWalletEd25519SignerRegistration(
          persistedSignerRollbackReceipt,
        );
      } catch (cleanupError: unknown) {
        cleanupErrors.push(
          cleanupError instanceof Error ? cleanupError.message : String(cleanupError),
        );
      }
    }
    if (cleanupErrors.length > 0) {
      const primary = error instanceof Error ? error.message : String(error);
      throw new Error(`${primary}; add-signer cleanup failed: ${cleanupErrors.join('; ')}`);
    }
    throw error;
  } finally {
    if (factorSecret) zeroizeArrayBuffer(factorSecret);
  }
}

async function addPasskeyEcdsaWalletSigner(
  input: AddWalletSignerBranchInput & {
    started: Extract<WalletAddSignerStartResponse, { kind: 'evm_family_ecdsa' }>;
  },
): Promise<RegistrationResult> {
  if (input.started.authorizationKind !== 'webauthn_assertion') {
    throw new Error('Wallet custody ECDSA add-signer requires WebAuthn authorization');
  }
  // The added signer is bound to the wallet's own passkey method, the one its
  // Wallet Sessions and signing lanes resolve, not an id derived from the
  // credential.
  const authority = await exactPasskeyWalletAuthAuthorityRefForCredential({
    walletId: input.walletId,
    rpId: input.rpId,
    credentialIdB64u: input.credentialIdB64u,
  });
  const factorSecret = Uint8Array.from(base64UrlDecode(input.passkeyPrfFirstB64u)).buffer;
  let pendingLocalFinalization: Awaited<ReturnType<typeof runStrictEcdsaFamilyCeremony>>;
  try {
    pendingLocalFinalization = await runStrictEcdsaFamilyCeremony({
      context: input.context,
      relayerUrl: input.relayerUrl,
      walletId: input.walletId,
      addSignerCeremonyId: input.started.addSignerCeremonyId,
      started: input.started.ecdsa,
      custodyEnvelope: input.started.ecdsa.custodyEnvelope,
      factorSecret,
      authority,
      registrationTiming: null,
    });
  } finally {
    zeroizeArrayBuffer(factorSecret);
  }
  const finalizeRequest: Parameters<typeof finalizeWalletAddSigner>[0] = {
    relayerUrl: input.relayerUrl,
    walletId: input.walletId,
    addSignerCeremonyId: input.started.addSignerCeremonyId,
    idempotencyKey: createRegistrationOperationIdempotencyKey('wallet-add-signer-finalize'),
    kind: 'evm_family_ecdsa',
    ecdsa: { expectedKeyHandles: [pendingLocalFinalization.bootstrap.keyHandle] },
    custodyKeySet: pendingLocalFinalization.custodyKeySet,
  };
  let finalized: Awaited<ReturnType<typeof finalizeWalletAddSigner>>;
  try {
    finalized = await finalizeWalletAddSigner(finalizeRequest);
  } catch (error: unknown) {
    /* The Gateway commits finalize once per ceremony and replays that outcome
       under the same idempotency key, so a lost response (fetch rejects with a
       TypeError) is recovered by asking again rather than by redoing the
       ceremony. A Gateway answer, even a refusal, is final. */
    if (!(error instanceof TypeError)) throw error;
    finalized = await finalizeWalletAddSigner(finalizeRequest);
  }
  if (
    finalized.kind !== 'evm_family_ecdsa' ||
    finalized.walletId !== input.walletId ||
    finalized.rpId !== input.rpId
  ) {
    throw new Error('Wallet add-signer finalize returned a different ECDSA identity');
  }
  const walletKeys = finalized.ecdsa.walletKeys;
  const primaryKey = walletKeys[0];
  if (!primaryKey) {
    throw new Error('Wallet add-signer finalize did not return ECDSA wallet keys');
  }
  const session = await finalizeStrictEcdsaFamilyLocalActivation({
    context: input.context,
    pending: pendingLocalFinalization,
  });
  emitAddSignerEventSafely(input.onEvent, input.eventAccountId, {
    authMethod: 'passkey',
    phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_STARTED,
    status: 'running',
  });
  const localEcdsaWalletKeys =
    await input.context.signingEngine.finalizeWalletRegistrationEcdsaSessions({
      walletId: toWalletId(input.walletId),
      session,
      walletKeys: [primaryKey, ...walletKeys.slice(1)],
    });
  await input.context.signingEngine.storeWalletEcdsaSignerRecords({
    walletId: input.walletId,
    walletKeys: localEcdsaWalletKeys,
  });
  await IndexedDBManager.adoptAddedEcdsaSignerAuthority({
    authority: finalized.authority,
    materialActivation: session.materialActivation,
  });
  emitAddSignerEventSafely(input.onEvent, input.eventAccountId, {
    authMethod: 'passkey',
    phase: RegistrationEventPhase.STEP_08_STORAGE_PERSIST_SUCCEEDED,
    status: 'succeeded',
  });
  return {
    success: true,
    kind: 'wallet_signer_added',
    walletId: input.walletId,
    capabilities: [
      {
        kind: 'evm_family_ecdsa',
        thresholdEcdsaEthereumAddress: primaryKey.thresholdOwnerAddress,
        thresholdEcdsaPublicKeyB64u: primaryKey.thresholdEcdsaPublicKeyB64u,
      },
    ],
  };
}

async function dispatchPasskeyWalletAddSigner(args: {
  input: AddWalletSignerBranchInput;
  signerSelection: AddSignerSelection;
  started: WalletAddSignerStartResponse;
}): Promise<RegistrationResult> {
  switch (args.signerSelection.mode) {
    case 'ed25519':
      if (args.started.kind !== 'near_ed25519') {
        throw new Error('Wallet add-signer start returned a different signer branch');
      }
      return await addPasskeyEd25519YaoWalletSigner({
        context: args.input.context,
        walletId: args.input.walletId,
        rpId: args.input.rpId,
        relayerUrl: args.input.relayerUrl,
        intentResponse: args.input.intentResponse,
        credential: args.input.credential,
        credentialIdB64u: args.input.credentialIdB64u,
        passkeyPrfFirstB64u: args.input.passkeyPrfFirstB64u,
        eventAccountId: args.input.eventAccountId,
        onEvent: args.input.onEvent,
        started: args.started,
      });
    case 'ecdsa':
      if (args.started.kind !== 'evm_family_ecdsa') {
        throw new Error('Wallet add-signer start returned a different signer branch');
      }
      return await addPasskeyEcdsaWalletSigner({
        context: args.input.context,
        walletId: args.input.walletId,
        rpId: args.input.rpId,
        relayerUrl: args.input.relayerUrl,
        intentResponse: args.input.intentResponse,
        credential: args.input.credential,
        credentialIdB64u: args.input.credentialIdB64u,
        passkeyPrfFirstB64u: args.input.passkeyPrfFirstB64u,
        eventAccountId: args.input.eventAccountId,
        onEvent: args.input.onEvent,
        started: args.started,
      });
    default:
      return assertNever(args.signerSelection);
  }
}

export async function addSigner(args: AddWalletSignerOperationArgs): Promise<RegistrationResult> {
  const { context, signerSelection } = args;
  const options = args.options || {};
  const walletId = walletIdFromString(String(args.walletId || '').trim());
  const eventAccountId = registrationEventAccountId(String(walletId));
  const rpId = requireWebAuthnRpId(String(args.rpId || '').trim());
  emitAddSignerEventSafely(options.onEvent, eventAccountId, {
    authMethod: 'passkey',
    phase: RegistrationEventPhase.STEP_01_STARTED,
    status: 'started',
  });

  try {
    const relayerUrl = String(context.configs.network.relayer.url || '').trim();
    if (!relayerUrl) throw new Error('addSigner requires relayer.url');
    const managedRuntimeScope = resolveManagedRuntimeScopeBootstrap(context.configs);
    if (!managedRuntimeScope) {
      throw new Error(
        'addSigner requires registration.publishableKey and registration.projectEnvironmentId',
      );
    }
    const intentResponse = await createWalletAddSignerIntent({
      relayerUrl,
      walletId,
      request: { walletId, rpId, signerSelection },
      auth: {
        publishableKey: managedRuntimeScope.publishableKey,
        environmentId: managedRuntimeScope.projectEnvironmentId,
      },
    });
    const localDigestB64u = await computeAddSignerIntentDigest(intentResponse.intent);
    if (localDigestB64u !== intentResponse.addSignerIntentDigestB64u) {
      throw new Error('Add-signer intent digest mismatch');
    }

    emitAddSignerEventSafely(options.onEvent, eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_04_PASSKEY_CREATE_STARTED,
      status: 'waiting_for_user',
      interaction: { kind: 'passkey_assert', overlay: 'show' },
    });
    const authenticators = await IndexedDBManager.listProfileAuthenticators(String(walletId));
    const allowCredentials = addSignerAllowCredentials(authenticators);
    const credential = await context.signingEngine.getAuthenticationCredentialsSerialized({
      subjectId: String(walletId),
      challengeB64u: await walletWebAuthnChallengeB64u(intentResponse.addSignerIntentDigestB64u),
      allowCredentials,
      includeSecondPrfOutput: false,
    });
    const credentialIdB64u = requireSelectedAddSignerCredentialId(credential, allowCredentials);
    const passkeyPrfFirstB64u = requirePasskeyPrfFirstB64u(
      credential,
      'Wallet add-signer authorization',
    );
    emitAddSignerEventSafely(options.onEvent, eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_04_PASSKEY_CREATE_SUCCEEDED,
      status: 'succeeded',
      interaction: { kind: 'passkey_assert', overlay: 'hide' },
    });
    const started = await startWalletAddSigner({
      relayerUrl,
      walletId,
      addSignerIntentGrant: intentResponse.addSignerIntentGrant,
      addSignerIntentDigestB64u: intentResponse.addSignerIntentDigestB64u,
      intent: intentResponse.intent,
      auth: {
        kind: 'webauthn_assertion',
        rpId,
        credential: redactCredentialExtensionOutputs(credential),
        expectedChallengeDigestB64u: intentResponse.addSignerIntentDigestB64u,
      },
    });
    await requireMatchingStartedAddSignerIntent({
      started,
      walletId,
      expectedDigestB64u: intentResponse.addSignerIntentDigestB64u,
    });
    const result = await dispatchPasskeyWalletAddSigner({
      input: {
        context,
        walletId,
        rpId,
        relayerUrl,
        intentResponse,
        credential,
        credentialIdB64u,
        passkeyPrfFirstB64u,
        eventAccountId,
        onEvent: options.onEvent,
      },
      signerSelection,
      started,
    });
    emitAddSignerEventSafely(options.onEvent, eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.STEP_11_COMPLETED,
      status: 'succeeded',
    });
    notifyAddSignerAfterCallSafely(options.afterCall, true, result);
    return result;
  } catch (error: unknown) {
    const errorCode = registrationErrorCodeFromUnknown(error);
    const errorMessage = getUserFriendlyErrorMessage(error, 'registration', eventAccountId);
    notifyAddSignerErrorSafely(options.onError, registrationErrorWithCode(errorMessage, errorCode));
    emitAddSignerEventSafely(options.onEvent, eventAccountId, {
      authMethod: 'passkey',
      phase: RegistrationEventPhase.FAILED,
      status: 'failed',
      message: errorMessage,
      interaction: { kind: 'passkey_assert', overlay: 'hide' },
      error: { ...(errorCode ? { code: errorCode } : {}), message: errorMessage },
    });
    const result: RegistrationResult = {
      success: false,
      error: errorMessage,
      ...(errorCode ? { errorCode } : {}),
    };
    notifyAddSignerAfterCallSafely(options.afterCall, false);
    return result;
  }
}

function startRegistrationSealForCompletion(
  signingEngine: Parameters<typeof startNearRegistrationSealPreparation>[0]['signingEngine'],
  ceremonyId: string,
  completion: import('@protocol/registration/registrationIntent').RegistrationCompletion,
  thresholdSessionId: string,
): NearRegistrationSealPreparation {
  if (completion === 'owner_operations') return { kind: 'none' };
  return startNearRegistrationSealPreparation({ signingEngine, ceremonyId, thresholdSessionId });
}

function registeredNearCapability(finalized: Extract<Awaited<ReturnType<typeof completeWalletRegistrationNearProvisioning>>, { ok: true; kind: 'near_ed25519' }>, publicKey: string): import('@/core/types/seams').RegisteredNearEd25519Capability {
  return {
    kind: 'near_ed25519',
    accountProvisioning: finalized.accountProvisioning,
    resolvedAccount: finalized.resolvedAccount,
    nearEd25519SigningKeyId: parseNearEd25519SigningKeyId(finalized.ed25519.nearEd25519SigningKeyId),
    operationalPublicKey: publicKey,
    nearAccountId: toAccountId(finalized.ed25519.nearAccountId),
    transactionId: finalized.resolvedAccount.kind === 'sponsored_named_account' ? finalized.resolvedAccount.transactionHash : null,
  };
}
