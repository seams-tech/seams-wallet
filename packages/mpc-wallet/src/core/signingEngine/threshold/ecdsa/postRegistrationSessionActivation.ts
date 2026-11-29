import type { EcdsaRoleLocalPublicFacts } from '@/core/platform';
import {
  activateRouterAbEcdsaPostRegistrationSession,
  type ThresholdEcdsaDerivationRouteAuth,
} from '@/core/rpcClients/relayer/thresholdEcdsa';
import {
  parseRouterAbEcdsaPostRegistrationSessionActivationRequestV1,
  type RouterAbEcdsaDerivationPublicCapabilityV1,
  type RouterAbEcdsaCredentialFreeSessionActivationResponseV1,
  type RouterAbEcdsaPostRegistrationSessionActivationRequestV1,
  type RouterAbEcdsaPostRegistrationSessionActivationResponseV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import { base64UrlDecode } from '@shared/utils/base64';
import { mpcMaterialActivationRefsEqual, type ThresholdEcdsaSessionId } from '@protocol/domainIds';
import type { WalletSessionMintId } from '@protocol/authorization/capabilityKinds';
import { routerAbMpcMaterialActivationRefFromWire } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import type { ExactWalletSessionAuthorization } from '../../session/persistence/walletSessionAuthorizationProjection';
import type {
  EcdsaRoleLocalPersistedMaterialRef,
  EcdsaRoleLocalWorkerHandle,
} from '../../session/keyMaterialBrands';
import type { WorkerOperationContext } from '../../workerManager/executeWorkerOperation';
import {
  ecdsaRoleLocalPersistedMaterialSource,
  resolveEcdsaRoleLocalMaterial,
  type EcdsaRoleLocalMaterialResolution,
  type PersistedEcdsaRoleLocalMaterial,
} from '../../session/material/ecdsaRoleLocalMaterialResolver';
import { isGrantedWithinRequestedBudget, type ThresholdRuntimePolicyScope } from '../sessionPolicy';
import { bytesToHex } from '../../chains/evm/bytes';
import { routerAbEcdsaDerivationPublicCapabilitiesEqual } from '../../session/material/ecdsaCapabilityManifest';

export type ExistingEcdsaRoleLocalActivation = {
  readonly kind: 'existing_ecdsa_role_local_material_activated_v1';
  readonly roleLocalMaterial: EcdsaRoleLocalWorkerHandle;
  readonly roleLocalMaterialRef: EcdsaRoleLocalPersistedMaterialRef;
  readonly publicFacts: EcdsaRoleLocalPublicFacts;
  readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
};

export type ActivateStrictEcdsaPostRegistrationSessionInput = {
  readonly relayerUrl: string;
  readonly routeAuth: Extract<
    ThresholdEcdsaDerivationRouteAuth,
    { kind: 'opaque_wallet_session_operation_credential_v1' }
  >;
  readonly workerCtx: WorkerOperationContext;
  readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
  readonly persistedRoleLocalMaterial: PersistedEcdsaRoleLocalMaterial;
  readonly walletId: string;
  readonly thresholdSessionId: ThresholdEcdsaSessionId;
  readonly walletSessionMintId: WalletSessionMintId;
  readonly ttlMs: number;
  readonly remainingUses: number;
  readonly runtimePolicyScope: ThresholdRuntimePolicyScope;
};

type ActivateStrictEcdsaPostRegistrationSessionResult = {
  readonly sessionActivation: RouterAbEcdsaPostRegistrationSessionActivationResponseV1;
  readonly roleLocalActivation: ExistingEcdsaRoleLocalActivation;
};

export type EcdsaCredentialFreeSessionActivationAuthorization = {
  readonly kind: 'credential_free_ecdsa_session_activation_authorization_v1';
  readonly activation: RouterAbEcdsaCredentialFreeSessionActivationResponseV1;
  readonly authorization: ExactWalletSessionAuthorization;
};

export type EcdsaPreauthorizedSessionActivation =
  | RouterAbEcdsaPostRegistrationSessionActivationResponseV1
  | EcdsaCredentialFreeSessionActivationAuthorization;

type AdoptStrictEcdsaPostRegistrationSessionInput = Omit<
  ActivateStrictEcdsaPostRegistrationSessionInput,
  'relayerUrl' | 'routeAuth' | 'walletSessionMintId'
> & {
  readonly sessionActivation: RouterAbEcdsaPostRegistrationSessionActivationResponseV1;
};

type AdoptStrictEcdsaCredentialFreePostRegistrationSessionInput = Omit<
  ActivateStrictEcdsaPostRegistrationSessionInput,
  'relayerUrl' | 'routeAuth' | 'walletSessionMintId'
> & {
  readonly sessionActivation: EcdsaCredentialFreeSessionActivationAuthorization;
};

type AdoptStrictEcdsaCredentialFreePostRegistrationSessionResult = {
  readonly sessionActivation: RouterAbEcdsaCredentialFreeSessionActivationResponseV1;
  readonly authorization: ExactWalletSessionAuthorization;
  readonly roleLocalActivation: ExistingEcdsaRoleLocalActivation;
};

type StrictEcdsaPostRegistrationSessionInput = Pick<
  ActivateStrictEcdsaPostRegistrationSessionInput,
  'workerCtx' | 'persistedRoleLocalMaterial' | 'publicCapability'
>;

export function isEcdsaCredentialFreeSessionActivationAuthorization(
  value: EcdsaPreauthorizedSessionActivation,
): value is EcdsaCredentialFreeSessionActivationAuthorization {
  return value.kind === 'credential_free_ecdsa_session_activation_authorization_v1';
}

/** The session that the server issued, with its granted budget, for either activation kind. */
export function ecdsaPreauthorizedActivationSession(
  value: EcdsaPreauthorizedSessionActivation,
):
  | RouterAbEcdsaCredentialFreeSessionActivationResponseV1['session']
  | RouterAbEcdsaPostRegistrationSessionActivationResponseV1['session'] {
  return isEcdsaCredentialFreeSessionActivationAuthorization(value)
    ? value.activation.session
    : value.session;
}

function routeFailureMessage(
  result: { readonly code?: string; readonly message?: string; readonly error?: string },
  fallback: string,
): string {
  return result.error || result.message || result.code || fallback;
}

export function buildStrictEcdsaPostRegistrationSessionActivationRequest(input: {
  readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
  readonly thresholdSessionId: ThresholdEcdsaSessionId;
  readonly walletSessionMintId: WalletSessionMintId;
  readonly ttlMs: number;
  readonly remainingUses: number;
  readonly runtimePolicyScope: ThresholdRuntimePolicyScope;
}): RouterAbEcdsaPostRegistrationSessionActivationRequestV1 {
  return parseRouterAbEcdsaPostRegistrationSessionActivationRequestV1({
    kind: 'router_ab_ecdsa_post_registration_session_activation_v1',
    public_capability: input.publicCapability,
    session_policy: {
      threshold_session_id: input.thresholdSessionId,
      wallet_session_mint_id: input.walletSessionMintId,
      ttl_ms: input.ttlMs,
      remaining_uses: input.remainingUses,
      runtime_policy_scope: input.runtimePolicyScope,
    },
  });
}

function roleLocalPublicFactsMatchCapability(
  publicFacts: EcdsaRoleLocalPublicFacts,
  capability: RouterAbEcdsaDerivationPublicCapabilityV1,
): boolean {
  const identity = capability.public_identity;
  return (
    publicFacts.applicationBindingDigestB64u ===
      capability.context.application_binding_digest_b64u &&
    publicFacts.contextBinding32B64u === identity.context_binding_b64u &&
    publicFacts.derivationClientSharePublicKey33B64u ===
      identity.derivation_client_share_public_key33_b64u &&
    publicFacts.relayerPublicKey33B64u === identity.server_public_key33_b64u &&
    publicFacts.groupPublicKey33B64u === identity.threshold_public_key33_b64u &&
    publicFacts.ethereumAddress.toLowerCase() ===
      bytesToHex(base64UrlDecode(identity.ethereum_address20_b64u)) &&
    routerAbEcdsaDerivationPublicCapabilitiesEqual(publicFacts.publicCapability, capability)
  );
}

function normalSigningMatchesRoleLocalFacts(
  activation: Pick<RouterAbEcdsaPostRegistrationSessionActivationResponseV1, 'normal_signing'>,
  publicFacts: EcdsaRoleLocalPublicFacts,
): boolean {
  const scope = activation.normal_signing.scope;
  return (
    scope.wallet_id === String(publicFacts.walletId) &&
    scope.ecdsa_threshold_key_id === String(publicFacts.ecdsaThresholdKeyId) &&
    scope.signing_root_id === String(publicFacts.signingRootId) &&
    scope.signing_root_version === String(publicFacts.signingRootVersion)
  );
}

type StrictEcdsaSessionActivationIdentity = Pick<
  RouterAbEcdsaPostRegistrationSessionActivationResponseV1,
  'public_capability' | 'normal_signing'
> & {
  readonly session: Pick<
    RouterAbEcdsaPostRegistrationSessionActivationResponseV1['session'],
    'threshold_session_id'
  >;
};

function validateStrictSessionActivationIdentity(input: {
  readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
  readonly persistedRoleLocalMaterial: PersistedEcdsaRoleLocalMaterial;
  readonly thresholdSessionId: ThresholdEcdsaSessionId;
  readonly sessionActivation: StrictEcdsaSessionActivationIdentity;
}): void {
  const roleLocalPublicFacts = input.persistedRoleLocalMaterial.publicFacts;
  if (
    !routerAbEcdsaDerivationPublicCapabilitiesEqual(
      input.sessionActivation.public_capability,
      input.publicCapability,
    ) ||
    input.sessionActivation.session.threshold_session_id !== input.thresholdSessionId ||
    !normalSigningMatchesRoleLocalFacts(input.sessionActivation, roleLocalPublicFacts)
  ) {
    throw new Error('Strict ECDSA session activation returned a different registered key identity');
  }
}

function validateCredentialFreeSessionAuthorization(input: {
  readonly walletId: string;
  readonly thresholdSessionId: ThresholdEcdsaSessionId;
  readonly ttlMs: number;
  readonly remainingUses: number;
  readonly publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
  readonly persistedRoleLocalMaterial: PersistedEcdsaRoleLocalMaterial;
  readonly sessionActivation: EcdsaCredentialFreeSessionActivationAuthorization;
}): void {
  const activation = input.sessionActivation.activation;
  const authorization = input.sessionActivation.authorization;
  const record = authorization.record;
  const materialActivation = routerAbMpcMaterialActivationRefFromWire(
    activation.public_capability.material_activation,
  );
  let matchingEcdsaSubjectCount = 0;
  for (const subject of record.capabilitySubjects) {
    if (
      subject.kind === 'sign' &&
      subject.keyFamily === 'ecdsa_secp256k1' &&
      mpcMaterialActivationRefsEqual(subject.materialActivation, materialActivation)
    ) {
      matchingEcdsaSubjectCount += 1;
    }
  }
  validateStrictSessionActivationIdentity({
    publicCapability: input.publicCapability,
    persistedRoleLocalMaterial: input.persistedRoleLocalMaterial,
    thresholdSessionId: input.thresholdSessionId,
    sessionActivation: activation,
  });
  if (
    String(record.walletId) !== input.walletId ||
    String(record.walletId) !== String(activation.public_capability.client_id) ||
    record.authMethodId !== input.persistedRoleLocalMaterial.authority.walletAuthMethodId ||
    record.authorizationId !== activation.session.authorization_id ||
    record.quotaId !== activation.session.quota_id ||
    record.expiresAtMs !== activation.session.expires_at_ms ||
    !isGrantedWithinRequestedBudget(
      { ttlMs: input.ttlMs, remainingUses: input.remainingUses },
      { remainingUses: activation.session.remaining_uses, lifetimeMs: null },
    ) ||
    authorization.operationCredential.walletSessionId !== activation.session.wallet_session_id ||
    !mpcMaterialActivationRefsEqual(
      materialActivation,
      input.persistedRoleLocalMaterial.materialActivation,
    ) ||
    matchingEcdsaSubjectCount !== 1
  ) {
    throw new Error('Strict ECDSA credential-free activation authority does not match its session');
  }
}

function validateStrictSessionInput(
  input: Pick<
    ActivateStrictEcdsaPostRegistrationSessionInput,
    | 'publicCapability'
    | 'persistedRoleLocalMaterial'
    | 'walletId'
    | 'thresholdSessionId'
    | 'ttlMs'
    | 'remainingUses'
  >,
): void {
  const publicFacts = input.persistedRoleLocalMaterial.publicFacts;
  if (!input.walletId || !input.thresholdSessionId) {
    throw new Error('Strict ECDSA session activation requires exact wallet and session identity');
  }
  if (!Number.isSafeInteger(input.ttlMs) || input.ttlMs < 1) {
    throw new Error('Strict ECDSA session activation requires a positive ttlMs');
  }
  if (!Number.isSafeInteger(input.remainingUses) || input.remainingUses < 1) {
    throw new Error('Strict ECDSA session activation requires positive remainingUses');
  }
  if (
    String(publicFacts.walletId) !== input.walletId ||
    !roleLocalPublicFactsMatchCapability(publicFacts, input.publicCapability)
  ) {
    throw new Error(
      'Strict ECDSA session activation requires exact registered role-local material',
    );
  }
}

function requireResolvedRegistrationMaterial(
  resolution: EcdsaRoleLocalMaterialResolution,
): Extract<EcdsaRoleLocalMaterialResolution, { kind: 'rehydrated' }> {
  switch (resolution.kind) {
    case 'rehydrated':
      return resolution;
    case 'device_link_required':
      throw new Error(
        'device_link_required: registered ECDSA role-local material is unavailable on this device',
      );
    case 'corrupt':
      throw new Error(
        `Registered ECDSA role-local material is corrupt (${resolution.reason}): ${resolution.message}`,
      );
    default: {
      const exhaustive: never = resolution;
      throw new Error(`Unsupported ECDSA role-local material resolution: ${String(exhaustive)}`);
    }
  }
}

async function activateExistingEcdsaRoleLocalMaterial(
  input: StrictEcdsaPostRegistrationSessionInput,
): Promise<ExistingEcdsaRoleLocalActivation> {
  const materialResolution = await resolveEcdsaRoleLocalMaterial({
    purpose: 'registration_activation',
    source: ecdsaRoleLocalPersistedMaterialSource(input.persistedRoleLocalMaterial),
    workerCtx: input.workerCtx,
  });
  const resolvedRoleLocalMaterial = requireResolvedRegistrationMaterial(materialResolution);
  return {
    kind: 'existing_ecdsa_role_local_material_activated_v1',
    roleLocalMaterial: resolvedRoleLocalMaterial.liveHandle,
    roleLocalMaterialRef: resolvedRoleLocalMaterial.materialRef,
    publicFacts: input.persistedRoleLocalMaterial.publicFacts,
    publicCapability: input.publicCapability,
  };
}

export async function activateStrictEcdsaPostRegistrationSession(
  input: ActivateStrictEcdsaPostRegistrationSessionInput,
): Promise<ActivateStrictEcdsaPostRegistrationSessionResult> {
  validateStrictSessionInput(input);
  const activated = await activateRouterAbEcdsaPostRegistrationSession(input.relayerUrl, {
    auth: input.routeAuth,
    request: buildStrictEcdsaPostRegistrationSessionActivationRequest(input),
  });
  if (!activated.ok) {
    throw new Error(routeFailureMessage(activated, 'Strict ECDSA session activation failed'));
  }
  return await adoptStrictEcdsaPostRegistrationSession({
    workerCtx: input.workerCtx,
    publicCapability: input.publicCapability,
    persistedRoleLocalMaterial: input.persistedRoleLocalMaterial,
    walletId: input.walletId,
    thresholdSessionId: input.thresholdSessionId,
    ttlMs: input.ttlMs,
    remainingUses: input.remainingUses,
    runtimePolicyScope: input.runtimePolicyScope,
    sessionActivation: activated.value,
  });
}

export async function adoptStrictEcdsaPostRegistrationSession(
  input: AdoptStrictEcdsaPostRegistrationSessionInput,
): Promise<ActivateStrictEcdsaPostRegistrationSessionResult> {
  validateStrictSessionInput(input);
  validateStrictSessionActivationIdentity({
    publicCapability: input.publicCapability,
    persistedRoleLocalMaterial: input.persistedRoleLocalMaterial,
    thresholdSessionId: input.thresholdSessionId,
    sessionActivation: input.sessionActivation,
  });
  if (
    !isGrantedWithinRequestedBudget(
      { ttlMs: input.ttlMs, remainingUses: input.remainingUses },
      { remainingUses: input.sessionActivation.session.remaining_uses, lifetimeMs: null },
    )
  ) {
    throw new Error('Strict ECDSA session activation granted a budget outside its request');
  }
  return {
    sessionActivation: input.sessionActivation,
    roleLocalActivation: await activateExistingEcdsaRoleLocalMaterial(input),
  };
}

export async function adoptStrictEcdsaCredentialFreePostRegistrationSession(
  input: AdoptStrictEcdsaCredentialFreePostRegistrationSessionInput,
): Promise<AdoptStrictEcdsaCredentialFreePostRegistrationSessionResult> {
  validateStrictSessionInput(input);
  validateCredentialFreeSessionAuthorization(input);
  return {
    sessionActivation: input.sessionActivation.activation,
    authorization: input.sessionActivation.authorization,
    roleLocalActivation: await activateExistingEcdsaRoleLocalMaterial(input),
  };
}
