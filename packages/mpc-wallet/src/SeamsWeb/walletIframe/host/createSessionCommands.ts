import { prepareVoiceIdUnlock } from '@/core/authMethods/voiceId/prepareUnlock';
import {
  prepareVoiceIdOperation,
  type VoiceIdOperationProof,
  type VoiceIdOperationRequest,
} from '@/core/authMethods/voiceId/operationProof';
import { unlockPendingRegistration } from '@/SeamsWeb/operations/auth/unlockPendingRegistration';
import { resolveConfiguredWalletSessionBudget } from '@/SeamsWeb/operations/auth/unlockSessionPolicy';
import { HostedExternalAuth } from './externalAuth';
import {
  readPendingEcdsaRegistrationForWallet,
  resumePendingNearRegistrations,
  type PendingRegistrationRecoverySigningSurface,
} from '@/SeamsWeb/operations/registration/pendingRegistrationRecovery';
import { WalletSessionStatusReadScope } from '@/core/rpcClients/relayer/walletSessionAuthorizationStatus';
import type { Variant } from '@shared/utils/variant';
import type { RouterAbEcdsaDerivationLoginPresignaturePrefillResult } from '@/core/signingEngine/session/warmCapabilities/ecdsaLoginPrefill';
import type {
  ThresholdEcdsaChainTarget,
  WalletSessionRef,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { toWalletId } from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import type { LoginHooksOptions } from '@/core/types/sdkSentEvents';
import type {
  GetRecentUnlocksResult,
  LoginAndCreateSessionResult,
  WalletSession,
} from '@/core/types/seams';
import {
  getWalletSession as getSessionCore,
  getRecentUnlocks as getRecentUnlocksCore,
  unlockResolvedWalletSubjectSet as unlockCoreWithSubjectSet,
  lock as lockCore,
  resolveLinkedDevicePasskeyAuthoritySelection,
  unlockLinkedDevicePasskey,
} from '@/SeamsWeb/operations/auth/login';
import { IndexedDBManager } from '@/core/indexedDB';
import type {
  AuthMethodSessionInstaller,
  AuthMethodCaptureMount,
} from '@/core/authMethods/hostPlugin';
import { loadWalletAuthMethodHostPlugin } from '@/core/authMethods/hostRegistry';
import { parseWalletAuthMethodId } from '@protocol/domainIds';
import type {
  WalletAuthenticationSurface,
  WalletIframeSurfaceMeasurementSurface,
} from '@/SeamsWeb/signingSurface/ports';
import type { LocalWalletAuthMethodRecordV2 } from '@/core/indexedDB/passkeyClientDB.types';
import { SIGNER_AUTH_METHODS } from '@protocol/signerDomain';
import type {
  WalletAuthWebContext,
  WalletIframeWarmupSurface,
} from '@/SeamsWeb/signingSurface/types';
import type { WalletSessionCommands } from '@/SeamsWeb/publicApi/auth';
import { approveExternalOwnerOperation } from './externalOwnerApproval';
import {
  resolveWalletUnlockSubjectSet,
  type WalletUnlockCapabilityFamilyScope,
  type WalletUnlockSubject,
  type WalletUnlockSubjectSet,
} from '@/SeamsWeb/operations/auth/walletUnlockSubject';

type WalletHostAuthContext = WalletAuthWebContext & {
  signingEngine: Pick<WalletIframeWarmupSurface, 'warmCriticalResources'> &
    PendingRegistrationRecoverySigningSurface &
    WalletIframeSurfaceMeasurementSurface &
    Pick<WalletAuthenticationSurface, 'installAuthMethodSession'>;
};

export type WalletHostSessionCommands = Omit<
  WalletSessionCommands,
  | 'unlockAccount'
  | 'unlockWithAuthMethod'
  | 'authenticate'
  | 'associateExternalAuth'
  | 'removeExternalAuth'
> & {
  authenticate(
    input: Parameters<WalletSessionCommands['authenticate']>[0],
    assertActive?: () => void,
  ): ReturnType<WalletSessionCommands['authenticate']>;
  associateExternalAuth(
    input: Parameters<WalletSessionCommands['associateExternalAuth']>[0],
    assertActive?: () => void,
  ): ReturnType<WalletSessionCommands['associateExternalAuth']>;
  removeExternalAuth(
    input: Parameters<WalletSessionCommands['removeExternalAuth']>[0],
    assertActive?: () => void,
  ): ReturnType<WalletSessionCommands['removeExternalAuth']>;
  readExternalSession(walletId?: string): Promise<WalletSession | null>;
  captureExternalOwnerOperation: HostedExternalAuth['captureOwnerOperation'];
  unlockWithAuthMethod(
    args: Parameters<WalletSessionCommands['unlockWithAuthMethod']>[0],
    assertActive?: () => void,
    mountCapture?: AuthMethodCaptureMount,
  ): ReturnType<WalletSessionCommands['unlockWithAuthMethod']>;
  confirmVoiceIdOperation(request: VoiceIdOperationRequest): Promise<VoiceIdOperationProof>;
};

export function createWalletHostSessionCommands(
  getContext: () => WalletHostAuthContext,
  parentOrigin: string,
): WalletHostSessionCommands {
  const external = new HostedExternalAuth(
    getContext().configs,
    lockCore.bind(null, getContext()),
    approveExternalOwnerOperation.bind(null, getContext),
    parentOrigin,
  );
  return {
    readExternalSession: readExternalSession.bind(null, getContext, external),
    captureExternalOwnerOperation: external.captureOwnerOperation.bind(external),
    authenticate: external.authenticate.bind(external),
    prepareExternalAuth: external.prepare.bind(external),
    prepareExternalAssociation: external.prepareAssociation.bind(external),
    associateExternalAuth: external.associate.bind(external),
    removeExternalAuth: external.remove.bind(external),
    unlock: unlock.bind(null, getContext, external),
    unlockWithAuthMethod: unlockWithAuthMethod.bind(null, getContext, external),
    confirmVoiceIdOperation: confirmVoiceIdOperation.bind(null, getContext),
    lock: lock.bind(null, getContext, external),
    getSession: getSession.bind(null, getContext, external),
    getRecentUnlocks: getRecentUnlocks.bind(null, getContext),
    hasPasskey: hasPasskey,
  };
}

function isActivePasskey(record: LocalWalletAuthMethodRecordV2): boolean {
  return record.kind === SIGNER_AUTH_METHODS.passkey && record.status === 'active';
}

async function unlockWithAuthMethod(
  getContext: () => WalletHostAuthContext,
  external: HostedExternalAuth,
  args: Parameters<WalletSessionCommands['unlockWithAuthMethod']>[0],
  assertActive: () => void = allowActiveRequest,
  mountCapture?: AuthMethodCaptureMount,
): ReturnType<WalletSessionCommands['unlockWithAuthMethod']> {
  await external.lock();
  const context = getContext();
  const walletId = toWalletId(args.walletId);
  const methodId = parseWalletAuthMethodId(args.walletAuthMethodId);
  if (!methodId.ok) throw new Error('Wallet unlock method ID is invalid.');
  const plugin = await loadWalletAuthMethodHostPlugin(context.configs.authMethods, args.method);
  assertActive();
  return await plugin.unlock({
    walletId,
    walletAuthMethodId: methodId.value,
    purpose: args.purpose === 'step_up' ? 'step_up' : 'unlock',
    mountCapture,
    surfaceMeasurementBinding: context.signingEngine.getWalletIframeSurfaceMeasurementBinding(),
    prepareUnlock: prepareVoiceIdUnlock.bind(null, {
      walletId,
      walletAuthMethodId: methodId.value,
      relayerUrl: context.configs.network.relayer.url,
      walletSessionBudget: resolveConfiguredWalletSessionBudget(context.configs),
      assertActive,
      prepareSession: prepareAuthMethodSession.bind(null, context, walletId, assertActive),
    }),
  });
}

/** A fresh voice check for one operation; it leaves the Wallet Session as it is. */
async function confirmVoiceIdOperation(
  getContext: () => WalletHostAuthContext,
  request: VoiceIdOperationRequest,
): Promise<VoiceIdOperationProof> {
  const context = getContext();
  const plugin = await loadWalletAuthMethodHostPlugin(context.configs.authMethods, 'voiceid');
  return await plugin.confirmOperation({
    walletId: request.walletId,
    walletAuthMethodId: request.walletAuthMethodId,
    purpose: request.operationKind.endsWith('.export_key') ? 'export' : 'step_up',
    ...(request.mountCapture ? { mountCapture: request.mountCapture } : {}),
    surfaceMeasurementBinding: context.signingEngine.getWalletIframeSurfaceMeasurementBinding(),
    prepareOperation: prepareVoiceIdOperation.bind(null, request),
  });
}

async function prepareAuthMethodSession(
  context: WalletHostAuthContext,
  walletId: ReturnType<typeof toWalletId>,
  assertActive: () => void,
  signal: AbortSignal,
): Promise<AuthMethodSessionInstaller> {
  signal.throwIfAborted();
  assertActive();
  await lockCore(context);
  signal.throwIfAborted();
  assertActive();
  const generation = await context.signingEngine.advanceWalletLockGeneration(walletId);
  signal.throwIfAborted();
  assertActive();
  return context.signingEngine.installAuthMethodSession.bind(context.signingEngine, generation);
}

function allowActiveRequest(): void {}

function walletUnlockCapabilityScope(
  selection: LoginHooksOptions['unlockSelection'] | undefined,
): WalletUnlockCapabilityFamilyScope {
  switch (selection?.mode) {
    case 'ed25519_only':
      return { kind: 'near_ed25519_only' };
    case 'ecdsa_only':
      return { kind: 'evm_family_ecdsa_only' };
    case 'ed25519_and_ecdsa':
    case undefined:
      return { kind: 'all_registered_mpc' };
  }
  throw new Error('wallet unlock selection is unsupported');
}

async function requireWalletUnlockSubjectSet(args: {
  relayerUrl: string;
  walletId: string;
  selection: LoginHooksOptions['unlockSelection'] | undefined;
}): Promise<WalletUnlockSubjectSet> {
  let resolution = await resolveWalletUnlockSubjectSet({
    walletId: args.walletId,
    requestedCapabilityFamilies: walletUnlockCapabilityScope(args.selection),
  });
  if (resolution.kind === 'missing_requested_capability_subject') {
    await resumePendingNearRegistrations({ relayerUrl: args.relayerUrl });
    resolution = await resolveWalletUnlockSubjectSet({
      walletId: args.walletId,
      requestedCapabilityFamilies: walletUnlockCapabilityScope(args.selection),
    });
  }
  switch (resolution.kind) {
    case 'resolved':
      return resolution.subjectSet;
    case 'missing_requested_capability_subject':
      throw new Error('wallet unlock is missing the requested capability subject');
    case 'capability_subject_resolution_failed':
      throw new Error(`wallet unlock subject resolution failed: ${resolution.reason}`);
  }
  resolution satisfies never;
  throw new Error('wallet unlock subject resolution returned an unknown result');
}

function selectNearSubjectForActivation(
  subjectSet: WalletUnlockSubjectSet,
): Variant<WalletUnlockSubject, 'kind', 'near_ed25519_wallet'> | null {
  let match: Variant<WalletUnlockSubject, 'kind', 'near_ed25519_wallet'> | null = null;
  for (const subject of subjectSet.subjects) {
    if (subject.kind !== 'near_ed25519_wallet') continue;
    if (match) {
      throw new Error('wallet unlock resolved multiple NEAR Ed25519 subjects');
    }
    match = subject;
  }
  return match;
}

async function unlock(
  getContext: () => WalletHostAuthContext,
  external: HostedExternalAuth,
  walletId: string,
  options?: LoginHooksOptions,
): Promise<LoginAndCreateSessionResult> {
  await external.lock();
  const resolvedWalletId = String(walletId || '').trim();
  if (!resolvedWalletId) throw new Error('unlock requires walletId');

  const context = getContext();
  const pending = await readPendingEcdsaRegistrationForWallet(toWalletId(resolvedWalletId));
  const resumed = pending ? await unlockPendingRegistration({ context, pending, options }) : null;
  if (resumed) return resumed;

  // A linked device has an authority of its own, and its unlock opens what that authority has.
  if (await resolveLinkedDevicePasskeyAuthoritySelection(resolvedWalletId)) {
    return await unlockLinkedDevicePasskey(context, resolvedWalletId, options);
  }
  const subjectSet = await requireWalletUnlockSubjectSet({
    relayerUrl: context.configs.network.relayer.url,
    walletId: resolvedWalletId,
    selection: options?.unlockSelection,
  });
  const result = await unlockCoreWithSubjectSet(context, subjectSet, options);
  if (result?.success) {
    const nearSubject = selectNearSubjectForActivation(subjectSet);
    if (nearSubject) {
      await context.signingEngine.activateAuthenticatedWalletState({
        walletId: nearSubject.walletId,
        nearAccountId: nearSubject.nearAccountId,
        signerSlot: nearSubject.signerSlot,
        nearClient: context.nearClient,
      });
    }
  }
  await context.signingEngine.warmCriticalResources({ kind: 'none' });

  return result;
}

async function lock(
  getContext: () => WalletHostAuthContext,
  external: HostedExternalAuth,
): Promise<void> {
  try {
    await external.lock();
  } finally {
    await lockCore(getContext());
  }
}

async function getSession(
  getContext: () => WalletHostAuthContext,
  external: HostedExternalAuth,
  walletId?: string,
): Promise<WalletSession> {
  const externalSession = await readExternalSession(getContext, external, walletId);
  if (externalSession) return externalSession;
  return await getSessionCore(getContext(), walletId, new WalletSessionStatusReadScope());
}

async function readExternalSession(
  getContext: () => WalletHostAuthContext,
  external: HostedExternalAuth,
  walletId?: string,
): Promise<WalletSession | null> {
  if (getContext().signingEngine.readWalletAuthenticationState().kind === 'authenticated') {
    await external.releaseForOwner();
    return null;
  }
  return external.getSession(walletId);
}

async function hasPasskey(walletId: string): Promise<boolean> {
  const resolvedWalletId = String(walletId || '').trim();
  if (!resolvedWalletId) return false;

  try {
    const records = await IndexedDBManager.listWalletAuthMethodsV2ForWallet(resolvedWalletId);
    return records.some(isActivePasskey);
  } catch {
    return false;
  }
}

async function getRecentUnlocks(
  getContext: () => WalletHostAuthContext,
): Promise<GetRecentUnlocksResult> {
  return await getRecentUnlocksCore(getContext());
}

export async function prefillWalletHostPresignatures(
  getContext: () => WalletHostAuthContext,
  args: {
    walletSession: WalletSessionRef;
    chainTarget: ThresholdEcdsaChainTarget;
  },
  statusReads: WalletSessionStatusReadScope,
): Promise<RouterAbEcdsaDerivationLoginPresignaturePrefillResult> {
  const walletId = toWalletId(args.walletSession.walletId);
  return await getContext().signingEngine.scheduleRouterAbEcdsaDerivationLoginPresignaturePrefill(
    {
      walletId,
      chainTarget: args.chainTarget,
    },
    statusReads,
  );
}
