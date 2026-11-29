import { parseWalletId } from '@protocol/domainIds';
import type { WalletExecutionAuthority } from '../../walletRegistration/walletRegistrationReservation';
import {
  ROUTER_AB_ED25519_YAO_RECOVERY_CHALLENGE_ID_HEADER_V1,
  sameRouterAbEd25519YaoByteSequence,
  type RouterAbEd25519YaoRecoveryAdmissionRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import { base64UrlEncode } from '@shared/utils/base64';
import { deriveWalletRecoveryKeyLifecycleId } from '@protocol/wallet-recovery/recoveryCodeReservation';
import type {
  RouterApiAuthorizationSessionService,
  RouterApiWalletRegistrationService,
  RouterApiWalletSessionAuthorizationV2ExhaustedCandidateContext,
} from '../../../framework/authServicePort';
import { extractBearerCredential } from '@shared/utils/requestHeaders';
import { walletSessionFailureMessage } from '../../../auth/walletSessionFailure';
import { NEAR_ED25519_MPC_OPERATION_KINDS } from '@protocol/authorization/capabilityKinds';
import {
  routerAbMpcMaterialActivationRefToWire,
  sameRouterAbMpcMaterialActivationRef,
} from '@protocol/router-ab/routerAbNormalSigningIdentity';
import type { PreparedEd25519RecoveryAdmissionV1 } from '../../passkeyCustody/walletRecoveryKeyManifest';
import type {
  RouterAbEd25519YaoRecoveryAuthorizationAdapter,
  RouterAbEd25519YaoRecoveryAuthorizationInput,
  RouterAbEd25519YaoRecoveryAuthorizationResult,
} from './routerAbEd25519YaoRecovery';
import { resolveWalletSessionAuthorizationV2Admission } from '../../signingOperations/walletExecutionAdmission';
import {
  activeEd25519AdmissionMatchesWalletSession,
  resolveExactEd25519OperationCredentialAdmission,
  resolveExactEd25519OperationCredentialMaterial,
  sameRouterAbEd25519YaoApplicationBindingV1,
  walletSessionAuthorizationFailure as authorizationFailure,
  type ActiveEd25519MaterialResolution,
  type ExactEd25519OperationCredentialMaterialResolution,
} from '../session/walletSessionEd25519Material';

type RecoveryAuthorizationFailure = Extract<
  RouterAbEd25519YaoRecoveryAuthorizationResult,
  { readonly ok: false }
>;

interface PreparedEd25519RecoveryAdmissionReaderV1 {
  readPreparedEd25519RecoveryAdmission(input: {
    readonly challengeId: string;
    readonly nowMs: number;
  }): Promise<PreparedEd25519RecoveryAdmissionV1 | null>;
}

type RecoveryCredentialAuthorizationResult =
  | {
      readonly ok: true;
      readonly authorization: Extract<
        RouterAbEd25519YaoRecoveryAuthorizationResult,
        { readonly ok: true }
      >['authorization'];
    }
  | RecoveryAuthorizationFailure;

export type RouterAbEd25519YaoRecoveryAuthorizationServicesV1 = {
  readonly admitEstablishedHome: WalletExecutionAuthority['admitEstablishedHome'];
  readonly authorizationSessions: RouterApiAuthorizationSessionService;
  readonly preparedRecoveryAdmission: PreparedEd25519RecoveryAdmissionReaderV1;
  readonly resolveEd25519MaterialActivation: RouterApiWalletRegistrationService['resolveEd25519MaterialActivation'];
};

async function entryMatchesAdmission(input: {
  readonly prepared: PreparedEd25519RecoveryAdmissionV1;
  readonly entry: PreparedEd25519RecoveryAdmissionV1['entries'][number];
  readonly request: RouterAbEd25519YaoRecoveryAdmissionRequestV1;
}): Promise<boolean> {
  const expectedLifecycleId = await deriveWalletRecoveryKeyLifecycleId({
    reservationId: input.prepared.reservationId,
    keySetId: input.entry.keySetId,
  });
  const basis = input.entry.recoveryBasis;
  return (
    String(input.prepared.walletId) === input.request.scope.account_id &&
    String(input.prepared.walletId) === input.request.application_binding.wallet_id &&
    input.request.scope.lifecycle_id === expectedLifecycleId &&
    input.request.scope.threshold_session_id === `${expectedLifecycleId}:threshold-session` &&
    input.request.scope.root_share_epoch === basis.scope.root_share_epoch &&
    input.request.scope.account_id === basis.scope.account_id &&
    input.request.scope.signer_set_id === basis.scope.signer_set_id &&
    input.request.scope.signing_worker_id === basis.scope.signing_worker_id &&
    sameRouterAbMpcMaterialActivationRef(
      input.request.active_material_activation,
      basis.activeMaterialActivation,
    ) &&
    sameRouterAbEd25519YaoApplicationBindingV1(
      input.request.application_binding,
      basis.applicationBinding,
    ) &&
    input.request.participant_ids[0] === basis.participantIds[0] &&
    input.request.participant_ids[1] === basis.participantIds[1] &&
    sameRouterAbEd25519YaoByteSequence(
      input.request.active_capability_binding,
      basis.activeCapabilityBinding,
    ) &&
    sameRouterAbEd25519YaoByteSequence(
      input.request.registered_public_key,
      basis.registeredPublicKey,
    )
  );
}

async function authorizePreparedRecovery(input: {
  readonly request: Extract<
    RouterAbEd25519YaoRecoveryAuthorizationInput,
    { readonly kind: 'admit' }
  >;
  readonly services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1;
}): Promise<RecoveryCredentialAuthorizationResult> {
  const challengeId = String(
    input.request.request.headers.get(ROUTER_AB_ED25519_YAO_RECOVERY_CHALLENGE_ID_HEADER_V1) || '',
  ).trim();
  if (!challengeId) {
    return authorizationFailure({
      status: 401,
      code: 'wallet_recovery_challenge_missing',
      message: 'wallet recovery admission is unavailable',
    });
  }
  let prepared: PreparedEd25519RecoveryAdmissionV1 | null;
  try {
    prepared = await input.services.preparedRecoveryAdmission.readPreparedEd25519RecoveryAdmission({
      challengeId,
      nowMs: Date.now(),
    });
  } catch {
    return authorizationFailure({
      status: 503,
      code: 'wallet_recovery_unavailable',
      message: 'wallet recovery admission is unavailable',
    });
  }
  if (!prepared) {
    return authorizationFailure({
      status: 401,
      code: 'wallet_recovery_challenge_invalid',
      message: 'wallet recovery admission is unavailable',
    });
  }
  const matches = await Promise.all(
    prepared.entries.map((entry) =>
      entryMatchesAdmission({ prepared, entry, request: input.request.body }),
    ),
  );
  if (matches.filter(Boolean).length !== 1) {
    return authorizationFailure({
      status: 403,
      code: 'wallet_recovery_scope_mismatch',
      message: 'wallet recovery admission is unavailable',
    });
  }
  return {
    ok: true,
    authorization: { kind: 'wallet_recovery', walletId: String(prepared.walletId) },
  };
}

type ExhaustedEd25519OperationCredentialMaterialResolution =
  | {
      readonly kind: 'authorized';
      readonly candidate: RouterApiWalletSessionAuthorizationV2ExhaustedCandidateContext;
      readonly admission: Extract<
        ReturnType<typeof resolveWalletSessionAuthorizationV2Admission>,
        { readonly ok: true; readonly keyFamily: 'ed25519' }
      >;
      readonly activeMaterial: ActiveEd25519MaterialResolution;
      readonly materialActivation: ActiveEd25519MaterialResolution['materialActivation'];
    }
  | {
      readonly kind: 'rejected';
      readonly result: RecoveryAuthorizationFailure;
    };

async function resolveExhaustedEd25519OperationCredentialMaterial(input: {
  readonly request: Request;
  readonly services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1;
}): Promise<ExhaustedEd25519OperationCredentialMaterialResolution | null> {
  const token = extractBearerCredential(input.request.headers);
  if (!token) return null;
  let candidate: RouterApiWalletSessionAuthorizationV2ExhaustedCandidateContext | null;
  try {
    candidate =
      await input.services.authorizationSessions.readExhaustedWalletSessionAuthorizationV2CandidateByOperationCredential(
        {
          tenantId: input.services.authorizationSessions.tenantId,
          token,
          nowMs: Date.now(),
        },
      );
  } catch {
    return {
      kind: 'rejected',
      result: authorizationFailure({
        status: 503,
        code: 'wallet_session_unavailable',
        message: walletSessionFailureMessage('wallet_session_unavailable'),
      }),
    };
  }
  if (!candidate) return null;
  const session = candidate.status.session;
  const admission = resolveWalletSessionAuthorizationV2Admission({
    authorization: session,
    authority: candidate.authority,
    authMethod: candidate.authMethod,
    operation: {
      tenantId: session.tenantId,
      principalId: session.principalId,
      walletId: session.walletId,
      keyFamily: 'ed25519',
      operationKind: NEAR_ED25519_MPC_OPERATION_KINDS.signTransaction,
    },
    retiredAtMs: candidate.retiredAtMs,
    nowMs: Date.now(),
  });
  if (!admission.ok || admission.keyFamily !== 'ed25519') {
    return {
      kind: 'rejected',
      result: authorizationFailure({
        status: 403,
        code: 'wallet_session_scope_mismatch',
        message: walletSessionFailureMessage('wallet_session_scope_mismatch'),
      }),
    };
  }
  const materialActivation = routerAbMpcMaterialActivationRefToWire(admission.materialActivation);
  let activeMaterial: Awaited<
    ReturnType<RouterApiWalletRegistrationService['resolveEd25519MaterialActivation']>
  >;
  try {
    activeMaterial = await input.services.resolveEd25519MaterialActivation({
      walletId: String(session.walletId),
      materialActivation,
    });
  } catch {
    return {
      kind: 'rejected',
      result: authorizationFailure({
        status: 503,
        code: 'wallet_session_unavailable',
        message: walletSessionFailureMessage('wallet_session_unavailable'),
      }),
    };
  }
  if (!activeMaterial.ok) {
    const code =
      activeMaterial.code === 'internal'
        ? 'wallet_session_unavailable'
        : 'wallet_session_scope_mismatch';
    return {
      kind: 'rejected',
      result: authorizationFailure({
        status: activeMaterial.code === 'internal' ? 503 : 403,
        code,
        message: walletSessionFailureMessage(code),
      }),
    };
  }
  return { kind: 'authorized', candidate, admission, activeMaterial, materialActivation };
}

async function authorizeV2RecoveryAdmission(input: {
  readonly request: Extract<
    RouterAbEd25519YaoRecoveryAuthorizationInput,
    { readonly kind: 'admit' }
  >;
  readonly services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1;
}): Promise<RecoveryCredentialAuthorizationResult> {
  const resolved = await resolveExactEd25519OperationCredentialMaterial({
    request: input.request.request,
    services: input.services,
  });
  if (resolved.kind === 'rejected') return resolved.result;
  if (!activeEd25519AdmissionMatchesWalletSession({ request: input.request.body, ...resolved })) {
    return authorizationFailure({
      status: 403,
      code: 'wallet_session_scope_mismatch',
      message: walletSessionFailureMessage('wallet_session_scope_mismatch'),
    });
  }
  return {
    ok: true,
    authorization: {
      kind: 'wallet_session_v2',
      context: resolved.admission.context,
    },
  };
}

async function authorizeV2WarmBootstrap(input: {
  readonly request: Extract<
    RouterAbEd25519YaoRecoveryAuthorizationInput,
    { readonly kind: 'bootstrap' }
  >;
  readonly services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1;
}): Promise<RecoveryCredentialAuthorizationResult> {
  const active = await resolveExactEd25519OperationCredentialMaterial({
    request: input.request.request,
    services: input.services,
  });
  let resolution:
    | Extract<ExactEd25519OperationCredentialMaterialResolution, { readonly kind: 'authorized' }>
    | Extract<
        ExhaustedEd25519OperationCredentialMaterialResolution,
        { readonly kind: 'authorized' }
      >;
  if (active.kind === 'authorized') {
    resolution = active;
  } else {
    if (active.result.code !== 'wallet_session_unavailable') return active.result;
    const exhausted = await resolveExhaustedEd25519OperationCredentialMaterial({
      request: input.request.request,
      services: input.services,
    });
    if (!exhausted) return active.result;
    if (exhausted.kind === 'rejected') return exhausted.result;
    resolution = exhausted;
  }
  const admission =
    'candidate' in resolution ? resolution.admission : resolution.admission.admission;
  const activeMaterial = resolution.activeMaterial;
  const materialActivation = resolution.materialActivation;
  const session =
    'candidate' in resolution
      ? resolution.candidate.status.session
      : resolution.admission.context.authorization.session;
  const walletId = String(session.walletId);
  const request = input.request.body;
  const identity = activeMaterial.exportIdentity;
  const registeredPublicKeyB64u = base64UrlEncode(Uint8Array.from(identity.registered_public_key));
  if (
    walletId !== request.walletId ||
    String(admission.signer.walletId) !== walletId ||
    registeredPublicKeyB64u !== admission.signer.registeredPublicKeyB64u ||
    !sameRouterAbMpcMaterialActivationRef(activeMaterial.materialActivation, materialActivation) ||
    !sameRouterAbMpcMaterialActivationRef(identity.scope.material_activation, materialActivation) ||
    identity.scope.account_id !== walletId ||
    identity.application_binding.wallet_id !== walletId ||
    activeMaterial.nearAccountId !== request.nearAccountId ||
    identity.application_binding.near_ed25519_signing_key_id !== request.nearEd25519SigningKeyId ||
    activeMaterial.signerSlot !== request.signerSlot ||
    identity.application_binding.key_creation_signer_slot !== request.signerSlot ||
    identity.scope.threshold_session_id !== request.thresholdSessionId ||
    activeMaterial.signingWorkerId !== request.signingWorkerId ||
    identity.scope.signing_worker_id !== request.signingWorkerId ||
    activeMaterial.participantIds[0] !== request.participantIds[0] ||
    activeMaterial.participantIds[1] !== request.participantIds[1] ||
    identity.participant_ids[0] !== request.participantIds[0] ||
    identity.participant_ids[1] !== request.participantIds[1]
  ) {
    return authorizationFailure({
      status: 403,
      code: 'wallet_session_scope_mismatch',
      message: walletSessionFailureMessage('wallet_session_scope_mismatch'),
    });
  }
  if ('candidate' in resolution) {
    return {
      ok: true,
      authorization: {
        kind: 'wallet_session_v2_exhausted_candidate',
        context: resolution.candidate,
      },
    };
  }
  return {
    ok: true,
    authorization: {
      kind: 'wallet_session_v2',
      context: resolution.admission.context,
    },
  };
}

async function authorizeRecoveryContinuation(input: {
  readonly request: Extract<
    RouterAbEd25519YaoRecoveryAuthorizationInput,
    { readonly kind: 'execute' | 'activate' }
  >;
  readonly services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1;
}): Promise<RecoveryCredentialAuthorizationResult> {
  if (!extractBearerCredential(input.request.request.headers)) {
    return {
      ok: true,
      authorization: {
        kind: 'wallet_recovery',
        walletId: input.request.body.binding.lifecycle.account_id,
      },
    };
  }
  const resolved = await resolveExactEd25519OperationCredentialAdmission({
    request: input.request.request,
    services: input.services,
  });
  if (resolved.kind === 'rejected') return resolved.result;
  const context = resolved.admission.context;
  const session = context.authorization.session;
  const walletId = String(session.walletId);
  if (
    walletId !== input.request.body.binding.lifecycle.account_id ||
    String(context.authority.walletId) !== walletId ||
    String(context.authMethod.walletId) !== walletId ||
    context.authority.authorityId !== session.authorityId ||
    context.authMethod.walletAuthMethodId !== session.walletAuthMethodId
  ) {
    return authorizationFailure({
      status: 403,
      code: 'wallet_session_scope_mismatch',
      message: walletSessionFailureMessage('wallet_session_scope_mismatch'),
    });
  }
  return {
    ok: true,
    authorization: {
      kind: 'wallet_session_v2',
      context,
    },
  };
}

async function authorizeRecoveryCredential(
  input: RouterAbEd25519YaoRecoveryAuthorizationInput,
  services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1,
): Promise<RecoveryCredentialAuthorizationResult> {
  switch (input.kind) {
    case 'bootstrap': {
      return await authorizeV2WarmBootstrap({ request: input, services });
    }
    case 'admit': {
      const challengeId = String(
        input.request.headers.get(ROUTER_AB_ED25519_YAO_RECOVERY_CHALLENGE_ID_HEADER_V1) || '',
      ).trim();
      if (challengeId) return await authorizePreparedRecovery({ request: input, services });
      if (extractBearerCredential(input.request.headers)) {
        return await authorizeV2RecoveryAdmission({ request: input, services });
      }
      return await authorizePreparedRecovery({ request: input, services });
    }
    case 'execute':
    case 'activate': {
      return await authorizeRecoveryContinuation({ request: input, services });
    }
  }
}

export class RouterAbEd25519YaoRecoveryWalletSessionAuthorizationAdapter implements RouterAbEd25519YaoRecoveryAuthorizationAdapter {
  constructor(
    private readonly resolveServices: () => Promise<RouterAbEd25519YaoRecoveryAuthorizationServicesV1>,
  ) {}

  async authorize(
    input: RouterAbEd25519YaoRecoveryAuthorizationInput,
  ): Promise<RouterAbEd25519YaoRecoveryAuthorizationResult> {
    let services: RouterAbEd25519YaoRecoveryAuthorizationServicesV1;
    try {
      services = await this.resolveServices();
    } catch {
      return authorizationFailure({
        status: 503,
        code: 'wallet_recovery_unavailable',
        message: 'wallet recovery admission is unavailable',
      });
    }
    const credential = await authorizeRecoveryCredential(input, services);
    if (!credential.ok) return credential;
    const authorization = credential.authorization;
    if (input.kind === 'execute' || input.kind === 'activate') {
      return { ok: true, ownershipGeneration: input.ownershipGeneration, authorization };
    }
    let walletIdentity: string;
    switch (authorization.kind) {
      case 'wallet_recovery':
        walletIdentity = authorization.walletId;
        break;
      case 'wallet_session_v2':
        walletIdentity = authorization.context.authorization.session.walletId;
        break;
      case 'wallet_session_v2_exhausted_candidate':
        walletIdentity = authorization.context.status.session.walletId;
        break;
    }
    const walletId = parseWalletId(walletIdentity);
    if (!walletId.ok) {
      return authorizationFailure({
        status: 403,
        code: 'wallet_recovery_scope_mismatch',
        message: 'Recovery wallet identity is invalid',
      });
    }
    let home: Awaited<ReturnType<WalletExecutionAuthority['admitEstablishedHome']>>;
    try {
      home = await services.admitEstablishedHome({ walletId: walletId.value });
    } catch {
      return authorizationFailure({
        status: 503,
        code: 'wallet_home_unavailable',
        message: 'Recovery wallet home is unavailable',
      });
    }
    if (!home.ok) {
      return authorizationFailure({ status: 409, code: home.code, message: home.message });
    }
    return { ok: true, ownershipGeneration: home.ownershipGeneration, authorization };
  }
}
