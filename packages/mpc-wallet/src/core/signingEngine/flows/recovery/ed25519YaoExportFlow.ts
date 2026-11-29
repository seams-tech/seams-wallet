import type { AccountId } from '@/core/types/accountIds';
import { KeyExportEventPhase } from '@/core/types/sdkSentEvents';
import {
  ROUTER_AB_ED25519_YAO_EXPORT_ARTIFACT_KIND_V1,
  type RouterAbEd25519YaoExportWorkerPayloadV1,
} from '@/core/types/secure-confirm-worker';
import type {
  PasskeyMpcExportPort,
  UiConfirmRuntimeBridgePort,
} from '../../uiConfirm/uiConfirm.types';
import type { ExactEd25519ExportMaterialIdentity } from '../../session/identity/exactSigningLaneIdentity';
import {
  createExportUiRequestId,
  emitKeyExportEvent,
  type KeyExportEventCallback,
} from './keyExportFlow';
import type { WalletId } from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { base58Encode } from '@shared/utils/base58';
import type { EmailOtpExportAuthorizationDeps } from './keyExportConfirmation';
import {
  isExportViewerSessionOpen,
  removeExportViewerHostIfPresent,
  requestEmailOtpEd25519KeyExportAuthorization,
  showEd25519ExportViewer,
} from './keyExportConfirmation';
import type { ResolvedWalletCustodyEd25519ExportV1 } from '../../session/emailOtp/ed25519ExportContext';
import type {
  PasskeyEd25519YaoExportContextResolutionV1,
  PasskeyEd25519YaoExportContextV1,
} from '../../session/passkey/ed25519YaoWarmRecovery';
import { resolveThresholdEd25519CommitQueueKey } from '../../threshold/ed25519/commitQueue';
import { routerAbMpcMaterialActivationRefToWire } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import {
  mpcMaterialActivationRefsEqual,
  type MpcMaterialActivationRef,
} from '@protocol/domainIds';
import type { VoiceIdOperationConfirm } from '@/core/authMethods/voiceId/operationProof';
import {
  exportVoiceIdEd25519YaoSeed,
  type VoiceIdEd25519YaoExportContextV1,
} from './voiceIdEd25519YaoExport';

export type Ed25519YaoExportFlowDeps = {
  touchConfirm: Pick<UiConfirmRuntimeBridgePort, 'initialize' | 'requestUserConfirmation'>;
  passkeyMpcExport: PasskeyMpcExportPort;
  resolvePasskeyExportContext: (args: {
    laneIdentity: ExactEd25519ExportMaterialIdentity<PasskeyEd25519LaneAuth>;
    materialActivation: MpcMaterialActivationRef;
  }) => Promise<PasskeyEd25519YaoExportContextResolutionV1>;
  withThresholdEd25519CommitQueue: <T>(args: {
    queueKey: string;
    nearAccountId: AccountId;
    enabled: boolean;
    task: () => Promise<T>;
  }) => Promise<T>;
  emailOtp: {
    requestExportChallenge: EmailOtpExportAuthorizationDeps['requestExportChallenge'];
    resolveExportContext: (args: {
      laneIdentity: ExactEd25519ExportMaterialIdentity<EmailOtpEd25519LaneAuth>;
      materialActivation: MpcMaterialActivationRef;
    }) => Promise<ResolvedWalletCustodyEd25519ExportV1>;
    exportSeedWithFreshAuthorization: (args: {
      challengeId: string;
      otpCode: string;
      exportContext: ResolvedWalletCustodyEd25519ExportV1;
    }) => Promise<{
      artifactKind: 'near-ed25519-seed-v1';
      publicKey: string;
      privateKey: string;
    }>;
  };
  voiceId: {
    /** The fresh voice check that the Wallet host runs; never a passkey or Email OTP. */
    confirmOperation: VoiceIdOperationConfirm;
    resolveExportContext: (args: {
      laneIdentity: ExactEd25519ExportMaterialIdentity<VoiceIdEd25519LaneAuth>;
      materialActivation: MpcMaterialActivationRef;
    }) => Promise<VoiceIdEd25519YaoExportContextV1>;
  };
  theme?: 'dark' | 'light';
};

type ExportEd25519YaoKeyArgs = {
  walletId: WalletId;
  nearAccountId: AccountId;
  laneIdentity: ExactEd25519ExportMaterialIdentity;
  materialActivation: MpcMaterialActivationRef;
  options: {
    variant?: 'drawer' | 'modal';
    theme?: 'dark' | 'light';
  };
  flowId: string;
  onEvent?: KeyExportEventCallback;
};

type ResolvedPasskeyEd25519YaoExportContext = {
  laneIdentity: ExactEd25519ExportMaterialIdentity<PasskeyEd25519LaneAuth>;
  relayerUrl: string;
  walletSessionToken: string;
  walletCustodyEnvelope: PasskeyEd25519YaoExportContextV1['walletCustodyEnvelope'];
  capability: RouterAbEd25519YaoExportWorkerPayloadV1['capability'];
};

function passkeyEd25519ExportMaterialActivation(resolved: ResolvedPasskeyEd25519YaoExportContext) {
  return resolved.capability.materialActivation;
}

function emailOtpEd25519ExportMaterialActivation(context: ResolvedWalletCustodyEd25519ExportV1) {
  return context.material.materialActivation;
}

type PasskeyEd25519LaneAuth = Extract<
  ExactEd25519ExportMaterialIdentity['auth'],
  { kind: 'passkey' }
>;

type EmailOtpEd25519LaneAuth = Extract<
  ExactEd25519ExportMaterialIdentity['auth'],
  { kind: 'email_otp' }
>;

type VoiceIdEd25519LaneAuth = Extract<
  ExactEd25519ExportMaterialIdentity['auth'],
  { kind: 'voiceid' }
>;

function isExactVoiceIdEd25519SigningLaneIdentity(
  laneIdentity: ExactEd25519ExportMaterialIdentity,
): laneIdentity is ExactEd25519ExportMaterialIdentity<VoiceIdEd25519LaneAuth> {
  return laneIdentity.auth.kind === 'voiceid';
}

function isExactPasskeyEd25519SigningLaneIdentity(
  laneIdentity: ExactEd25519ExportMaterialIdentity,
): laneIdentity is ExactEd25519ExportMaterialIdentity<PasskeyEd25519LaneAuth> {
  return laneIdentity.auth.kind === 'passkey';
}

function requirePasskeyExportLaneIdentity(
  args: ExportEd25519YaoKeyArgs,
): ExactEd25519ExportMaterialIdentity<PasskeyEd25519LaneAuth> {
  if (!isExactPasskeyEd25519SigningLaneIdentity(args.laneIdentity)) {
    throw new Error('[SigningEngine][ed25519-export] export requires a passkey Yao lane');
  }
  if (
    args.laneIdentity.signer.account.wallet.walletId !== args.walletId ||
    String(args.laneIdentity.signer.account.nearAccountId) !== String(args.nearAccountId)
  ) {
    throw new Error('[SigningEngine][ed25519-export] exact lane subject mismatch');
  }
  return args.laneIdentity;
}

function isExactEmailOtpEd25519SigningLaneIdentity(
  laneIdentity: ExactEd25519ExportMaterialIdentity,
): laneIdentity is ExactEd25519ExportMaterialIdentity<EmailOtpEd25519LaneAuth> {
  return laneIdentity.auth.kind === 'email_otp';
}

function requireEmailOtpExportLaneIdentity(
  args: ExportEd25519YaoKeyArgs,
): ExactEd25519ExportMaterialIdentity<EmailOtpEd25519LaneAuth> {
  if (!isExactEmailOtpEd25519SigningLaneIdentity(args.laneIdentity)) {
    throw new Error('[SigningEngine][ed25519-export] export requires an Email OTP Yao lane');
  }
  if (
    args.laneIdentity.signer.account.wallet.walletId !== args.walletId ||
    String(args.laneIdentity.signer.account.nearAccountId) !== String(args.nearAccountId)
  ) {
    throw new Error('[SigningEngine][ed25519-export] exact lane subject mismatch');
  }
  return args.laneIdentity;
}

function passkeyExportMaterialIdentityMatches(args: {
  selected: ExactEd25519ExportMaterialIdentity<PasskeyEd25519LaneAuth>;
  context: PasskeyEd25519YaoExportContextV1;
}): boolean {
  const signer = args.selected.signer;
  const material = args.context.material;
  return (
    String(signer.account.wallet.walletId) === String(material.walletId) &&
    String(signer.account.nearAccountId) === String(material.nearAccountId) &&
    String(signer.nearEd25519SigningKeyId) === String(material.nearEd25519SigningKeyId) &&
    signer.signerSlot === material.signerSlot &&
    String(args.selected.auth.rpId) === args.context.rpId &&
    args.selected.auth.credentialIdB64u === material.credentialIdB64u
  );
}

function requireDurablePasskeyExportContext(args: {
  context: PasskeyEd25519YaoExportContextV1;
  selectedLaneIdentity: ExactEd25519ExportMaterialIdentity<PasskeyEd25519LaneAuth>;
  selectedMaterialActivation: MpcMaterialActivationRef;
}): ResolvedPasskeyEd25519YaoExportContext {
  if (
    !passkeyExportMaterialIdentityMatches({
      selected: args.selectedLaneIdentity,
      context: args.context,
    })
  ) {
    throw new Error('[SigningEngine][ed25519-export] durable Yao context identity mismatch');
  }
  const descriptor = args.context.material;
  if (
    !mpcMaterialActivationRefsEqual(
      args.selectedMaterialActivation,
      args.context.selectedLaneMaterialActivation,
    )
  ) {
    throw new Error('[SigningEngine][ed25519-export] durable Yao context activation mismatch');
  }
  const walletSessionToken = args.context.authorization.operationCredential.token;
  if (!walletSessionToken) {
    throw new Error(
      '[SigningEngine][ed25519-export] active Wallet Session authorization is unavailable',
    );
  }
  const lifecycle = descriptor.capability.lifecycle;
  return {
    laneIdentity: args.selectedLaneIdentity,
    relayerUrl: args.context.relayerUrl,
    walletSessionToken,
    walletCustodyEnvelope: args.context.walletCustodyEnvelope,
    capability: {
      materialActivation: descriptor.capability.materialActivation,
      scope: {
        lifecycle_id: lifecycle.lifecycleId,
        root_share_epoch: lifecycle.rootShareEpoch,
        account_id: lifecycle.accountId,
        threshold_session_id: lifecycle.thresholdSessionId,
        signer_set_id: lifecycle.signerSetId,
        signing_worker_id: lifecycle.signingWorkerId,
        material_activation: routerAbMpcMaterialActivationRefToWire(
          descriptor.capability.materialActivation,
        ),
      },
      applicationBinding: descriptor.capability.applicationBinding,
      participantIds: descriptor.capability.participantIds,
      registeredPublicKey: descriptor.capability.registeredPublicKey,
      stateEpoch: descriptor.capability.stateEpoch,
      activeCapabilityBinding: descriptor.capability.activeCapabilityBinding,
      runtimePolicyScope: descriptor.capability.runtimePolicyScope,
    },
  };
}

async function resolveExactPasskeyExportContext(
  deps: Ed25519YaoExportFlowDeps,
  args: ExportEd25519YaoKeyArgs,
): Promise<ResolvedPasskeyEd25519YaoExportContext> {
  const laneIdentity = requirePasskeyExportLaneIdentity(args);
  const durableContext = await deps.resolvePasskeyExportContext({
    laneIdentity,
    materialActivation: args.materialActivation,
  });
  switch (durableContext.kind) {
    case 'ready':
      return requireDurablePasskeyExportContext({
        context: durableContext.context,
        selectedLaneIdentity: laneIdentity,
        selectedMaterialActivation: args.materialActivation,
      });
    case 'capability_recovery_required':
      throw new Error(
        '[SigningEngine][ed25519-export] passkey material recovery did not publish durable context',
      );
  }
  durableContext satisfies never;
  throw new Error('[SigningEngine][ed25519-export] unsupported passkey export context state');
}

async function resolveExactEmailOtpExportContext(
  deps: Ed25519YaoExportFlowDeps,
  args: ExportEd25519YaoKeyArgs,
): Promise<{
  context: ResolvedWalletCustodyEd25519ExportV1;
  laneIdentity: ExactEd25519ExportMaterialIdentity<EmailOtpEd25519LaneAuth>;
}> {
  const laneIdentity = requireEmailOtpExportLaneIdentity(args);
  const context = await deps.emailOtp.resolveExportContext({
    laneIdentity,
    materialActivation: args.materialActivation,
  });
  if (
    !mpcMaterialActivationRefsEqual(args.materialActivation, context.material.materialActivation) &&
    context.material.kind !== 'sealed_export_root'
  ) {
    throw new Error('[SigningEngine][ed25519-export] Email OTP Yao context activation mismatch');
  }
  return { context, laneIdentity };
}

function buildWorkerPayload(args: {
  resolved: ResolvedPasskeyEd25519YaoExportContext;
  viewerSessionId: string;
  input: ExportEd25519YaoKeyArgs;
  theme?: 'dark' | 'light';
}): RouterAbEd25519YaoExportWorkerPayloadV1 {
  const signer = args.resolved.laneIdentity.signer;
  return {
    artifactKind: ROUTER_AB_ED25519_YAO_EXPORT_ARTIFACT_KIND_V1,
    walletId: String(args.input.walletId),
    nearAccountId: String(args.input.nearAccountId),
    relayerUrl: args.resolved.relayerUrl,
    authorization: {
      kind: 'opaque_wallet_session',
      walletSessionToken: args.resolved.walletSessionToken,
    },
    flowId: args.input.flowId,
    viewerSessionId: args.viewerSessionId,
    exactLane: {
      nearEd25519SigningKeyId: String(signer.nearEd25519SigningKeyId),
      signerSlot: signer.signerSlot,
      credentialIdB64u: args.resolved.laneIdentity.auth.credentialIdB64u,
      materialActivation: passkeyEd25519ExportMaterialActivation(args.resolved),
    },
    walletCustodyEnvelope: args.resolved.walletCustodyEnvelope,
    capability: args.resolved.capability,
    variant: args.input.options.variant,
    theme: args.input.options.theme ?? args.theme,
  };
}

type Ed25519ExportViewerLifecycleContext = {
  flowId: string;
  walletId: WalletId;
  onEvent?: KeyExportEventCallback;
};

function emitEd25519ExportViewerLifecycle(
  context: Ed25519ExportViewerLifecycleContext,
  event: 'opened' | 'closed',
): void {
  const accountId = String(context.walletId);
  emitKeyExportEvent(context.onEvent, {
    phase:
      event === 'opened'
        ? KeyExportEventPhase.STEP_04_VIEWER_OPENED
        : KeyExportEventPhase.STEP_05_VIEWER_CLOSED,
    status: event === 'opened' ? 'waiting_for_user' : 'succeeded',
    flowId: context.flowId,
    accountId,
    interaction: {
      kind: 'key_export_viewer',
      overlay: event === 'opened' ? 'show' : 'hide',
    },
    data: { chain: 'near', curve: 'ed25519' },
  });
  if (event !== 'closed') return;
  emitKeyExportEvent(context.onEvent, {
    phase: KeyExportEventPhase.STEP_06_COMPLETED,
    status: 'succeeded',
    flowId: context.flowId,
    accountId,
    interaction: { kind: 'none', overlay: 'hide' },
    data: { chain: 'near', curve: 'ed25519' },
  });
}

export async function exportEd25519YaoKeyWithFreshAuthorization(
  deps: Ed25519YaoExportFlowDeps,
  args: ExportEd25519YaoKeyArgs,
): Promise<{ accountId: string; exportedSchemes: Array<'ed25519'> }> {
  switch (args.laneIdentity.auth.kind) {
    case 'voiceid':
      return await exportEd25519YaoKeyWithFreshVoiceId(deps, args);
    case 'passkey':
      break;
    case 'email_otp':
      return await exportEd25519YaoKeyWithFreshEmailOtp(deps, args);
    default:
      args.laneIdentity.auth satisfies never;
      throw new Error('[SigningEngine][ed25519-export] unsupported lane authorization method');
  }
  const contextResolution = resolveExactPasskeyExportContext(deps, args);
  const uiInitialization = deps.touchConfirm.initialize();
  const [resolved] = await Promise.all([contextResolution, uiInitialization]);
  const eventAccountId = String(args.walletId);
  const viewerSessionId = createExportUiRequestId('export-ed25519-yao-viewer-session');
  const onViewerLifecycle = emitEd25519ExportViewerLifecycle.bind(undefined, {
    flowId: args.flowId,
    walletId: args.walletId,
    onEvent: args.onEvent,
  });
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_02_AUTH_PASSKEY_PROMPT_STARTED,
    status: 'waiting_for_user',
    flowId: args.flowId,
    accountId: eventAccountId,
    authMethod: 'passkey',
    interaction: { kind: 'passkey_assert', overlay: 'show' },
    data: { intent: 'ed25519_export', chain: 'near', curve: 'ed25519' },
  });
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_03_MATERIAL_PREPARE_STARTED,
    status: 'running',
    flowId: args.flowId,
    accountId: eventAccountId,
    interaction: { kind: 'none', overlay: 'none' },
    data: { chain: 'near', curve: 'ed25519' },
  });
  const result = await deps.withThresholdEd25519CommitQueue({
    queueKey: resolveThresholdEd25519CommitQueueKey({
      materialActivation: passkeyEd25519ExportMaterialActivation(resolved),
    }),
    nearAccountId: args.nearAccountId,
    enabled: true,
    task: () =>
      deps.passkeyMpcExport.exportPrivateKeysWithUi(
        buildWorkerPayload({
          resolved,
          viewerSessionId,
          input: args,
          theme: deps.theme,
        }),
        { onViewerLifecycle },
      ),
  });
  if (result.kind !== 'completed') throw new Error(result.error);
  if (result.exportedSchemes.length !== 1 || result.exportedSchemes[0] !== 'ed25519') {
    throw new Error('[SigningEngine][ed25519-export] secure export failed');
  }
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_02_AUTH_PASSKEY_PROMPT_SUCCEEDED,
    status: 'succeeded',
    flowId: args.flowId,
    accountId: eventAccountId,
    authMethod: 'passkey',
    interaction: { kind: 'passkey_assert', overlay: 'none' },
    data: { intent: 'ed25519_export', chain: 'near', curve: 'ed25519' },
  });
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_03_MATERIAL_PREPARE_SUCCEEDED,
    status: 'succeeded',
    flowId: args.flowId,
    accountId: eventAccountId,
    interaction: { kind: 'none', overlay: 'none' },
    data: { chain: 'near', curve: 'ed25519' },
  });
  return { accountId: String(args.nearAccountId), exportedSchemes: ['ed25519'] };
}

async function exportEd25519YaoKeyWithFreshEmailOtp(
  deps: Ed25519YaoExportFlowDeps,
  args: ExportEd25519YaoKeyArgs,
): Promise<{ accountId: string; exportedSchemes: Array<'ed25519'> }> {
  const resolved = await resolveExactEmailOtpExportContext(deps, args);
  const publicKey = `ed25519:${base58Encode(
    Uint8Array.from(resolved.context.material.capability.registeredPublicKey),
  )}`;
  const authorization = await requestEmailOtpEd25519KeyExportAuthorization(
    {
      touchConfirm: deps.touchConfirm,
      requestExportChallenge: deps.emailOtp.requestExportChallenge,
    },
    {
      kind: 'email_otp_ed25519_export_auth',
      walletId: args.walletId,
      nearAccountId: String(args.nearAccountId),
      nearEd25519SigningKeyId: String(resolved.laneIdentity.signer.nearEd25519SigningKeyId),
      signerSlot: resolved.laneIdentity.signer.signerSlot,
      publicKey,
      curve: 'ed25519',
      chain: 'near',
      flowId: args.flowId,
      onEvent: args.onEvent,
    },
  );
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_03_MATERIAL_PREPARE_STARTED,
    status: 'running',
    flowId: args.flowId,
    accountId: String(args.nearAccountId),
    interaction: { kind: 'none', overlay: 'none' },
    data: { chain: 'near', curve: 'ed25519' },
  });
  const viewerSessionId = createExportUiRequestId('export-ed25519-yao-viewer-session');
  try {
    await showEd25519ExportViewer(
      { touchConfirm: deps.touchConfirm, theme: deps.theme },
      {
        state: 'loading',
        walletId: String(args.walletId),
        nearAccountId: String(args.nearAccountId),
        publicKey,
        variant: args.options.variant,
        theme: args.options.theme,
        viewerSessionId,
        flowId: args.flowId,
        onEvent: args.onEvent,
      },
    );
    const artifact = await deps.withThresholdEd25519CommitQueue({
      queueKey: resolveThresholdEd25519CommitQueueKey({
        materialActivation: emailOtpEd25519ExportMaterialActivation(resolved.context),
      }),
      nearAccountId: args.nearAccountId,
      enabled: resolved.context.material.kind === 'active_capability',
      task: () =>
        deps.emailOtp.exportSeedWithFreshAuthorization({
          challengeId: authorization.challengeId,
          otpCode: authorization.otpCode,
          exportContext: resolved.context,
        }),
    });
    emitKeyExportEvent(args.onEvent, {
      phase: KeyExportEventPhase.STEP_03_MATERIAL_PREPARE_SUCCEEDED,
      status: 'succeeded',
      flowId: args.flowId,
      accountId: String(args.nearAccountId),
      interaction: { kind: 'none', overlay: 'none' },
      data: { chain: 'near', curve: 'ed25519' },
    });
    if (isExportViewerSessionOpen(viewerSessionId)) {
      await showEd25519ExportViewer(
        { touchConfirm: deps.touchConfirm, theme: deps.theme },
        {
          state: 'ready',
          walletId: String(args.walletId),
          nearAccountId: String(args.nearAccountId),
          publicKey: artifact.publicKey,
          privateKey: artifact.privateKey,
          variant: args.options.variant,
          theme: args.options.theme,
          viewerSessionId,
          flowId: args.flowId,
          onEvent: args.onEvent,
        },
      );
    }
    return { accountId: String(args.nearAccountId), exportedSchemes: ['ed25519'] };
  } catch (error: unknown) {
    removeExportViewerHostIfPresent();
    throw error;
  }
}

async function exportEd25519YaoKeyWithFreshVoiceId(
  deps: Ed25519YaoExportFlowDeps,
  args: ExportEd25519YaoKeyArgs,
): Promise<{ accountId: string; exportedSchemes: Array<'ed25519'> }> {
  const laneIdentity = args.laneIdentity;
  if (
    !isExactVoiceIdEd25519SigningLaneIdentity(laneIdentity) ||
    laneIdentity.signer.account.wallet.walletId !== args.walletId ||
    String(laneIdentity.signer.account.nearAccountId) !== String(args.nearAccountId)
  ) {
    throw new Error('[SigningEngine][ed25519-export] exact VoiceID lane subject mismatch');
  }
  const context = await deps.voiceId.resolveExportContext({
    laneIdentity,
    materialActivation: args.materialActivation,
  });
  if (!mpcMaterialActivationRefsEqual(args.materialActivation, context.capability.materialActivation)) {
    throw new Error('[SigningEngine][ed25519-export] VoiceID Yao context activation mismatch');
  }
  const accountId = String(args.nearAccountId);
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_03_MATERIAL_PREPARE_STARTED,
    status: 'running',
    flowId: args.flowId,
    accountId,
    interaction: { kind: 'none', overlay: 'none' },
    data: { chain: 'near', curve: 'ed25519' },
  });
  const artifact = await deps.withThresholdEd25519CommitQueue({
    queueKey: resolveThresholdEd25519CommitQueueKey({
      materialActivation: context.capability.materialActivation,
    }),
    nearAccountId: args.nearAccountId,
    enabled: true,
    task: () =>
      exportVoiceIdEd25519YaoSeed({
        walletId: args.walletId,
        walletAuthMethodId: laneIdentity.auth.walletAuthMethodId,
        deviceKeyId: laneIdentity.auth.deviceKeyId,
        context,
        confirmOperation: deps.voiceId.confirmOperation,
      }),
  });
  emitKeyExportEvent(args.onEvent, {
    phase: KeyExportEventPhase.STEP_03_MATERIAL_PREPARE_SUCCEEDED,
    status: 'succeeded',
    flowId: args.flowId,
    accountId,
    interaction: { kind: 'none', overlay: 'none' },
    data: { chain: 'near', curve: 'ed25519' },
  });
  await deps.touchConfirm.initialize();
  const viewerSessionId = createExportUiRequestId('export-ed25519-yao-viewer-session');
  try {
    await showEd25519ExportViewer(
      { touchConfirm: deps.touchConfirm, theme: deps.theme },
      {
        state: 'ready',
        walletId: String(args.walletId),
        nearAccountId: accountId,
        publicKey: artifact.publicKey,
        privateKey: artifact.privateKey,
        variant: args.options.variant,
        theme: args.options.theme,
        viewerSessionId,
        flowId: args.flowId,
        onEvent: args.onEvent,
      },
    );
  } catch (error: unknown) {
    removeExportViewerHostIfPresent();
    throw error;
  }
  return { accountId, exportedSchemes: ['ed25519'] };
}
