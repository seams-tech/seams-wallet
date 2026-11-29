import { createHash } from 'node:crypto';
import type { RegistrationAuthority } from '@protocol/registration/registrationAuthMethodInput';
import { deriveWebAuthnAuthenticatorDeviceInfo } from '@protocol/webauthnDeviceInfo';
import {
  parseWalletAuthMethodId,
  parseWalletId,
  parseWebAuthnRpId,
  type DomainIdParseResult,
} from '@protocol/domainIds';
import { routerAbMpcMaterialActivationRefToWire } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import {
  parseRouterAbEd25519YaoRegistrationActivationAdmissionReceiptV1,
  parseRouterAbEd25519YaoRegistrationActivationResultV1,
  parseRouterAbEd25519YaoRegistrationAdmissionRequestV1,
  parseRouterAbEd25519YaoRecoveryAdmissionRequestV1,
  type RouterAbEd25519YaoRegistrationAdmissionRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import {
  registrationIntentGrantFromString,
  type RegistrationIntentV1,
} from '@protocol/registration/registrationIntent';
import { buildMpcMaterialActivationRefFixture } from './ecdsaMaterialRef.fixtures';
import {
  InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationAdapter,
  InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationStateV1,
} from '../../../packages/mpc-wallet-server/src/router/domains/ed25519Yao/registration/routerAbEd25519YaoRegistrationIntentAuthorization';

function required<T>(parsed: DomainIdParseResult<T>): T {
  if (!parsed.ok) throw new Error(parsed.error.message);
  return parsed.value;
}

export function buildPasskeyRegistrationAuthorityFixture(label: string): RegistrationAuthority {
  return {
    kind: 'passkey',
    walletId: required(parseWalletId(`wallet-${label}`)),
    rpId: required(parseWebAuthnRpId('localhost')),
    credentialIdB64u: createHash('sha256').update(label).digest('base64url'),
    credentialPublicKeyB64u: 'AQID',
    counter: 0,
    device: deriveWebAuthnAuthenticatorDeviceInfo({}),
    registrationIntentDigestB64u: createHash('sha256').update(`intent-${label}`).digest('base64url'),
  };
}

export async function buildNearRegistrationAuthorityFixture(label: string) {
  const walletId = required(parseWalletId(`wallet-${label}`));
  const admission = parseRouterAbEd25519YaoRegistrationAdmissionRequestV1({
    scope: {
      lifecycle_id: `ceremony-${label}`,
      root_share_epoch: 'v1',
      account_id: walletId,
      threshold_session_id: `ceremony-${label}`,
      signer_set_id: 'near',
      signing_worker_id: 'worker',
      material_activation: routerAbMpcMaterialActivationRefToWire(
        buildMpcMaterialActivationRefFixture(label, walletId, 'worker'),
      ),
    },
    application_binding: {
      wallet_id: walletId,
      near_ed25519_signing_key_id: `near-key-${label}`,
      signing_root_id: 'project:dev',
      key_creation_signer_slot: 1,
    },
    participant_ids: [1, 2],
  });
  if (!admission.ok) throw new Error(admission.message);
  const intent: RegistrationIntentV1 = {
    version: 'registration_intent_v1',
    walletId,
    authMethod: { kind: 'passkey', rpId: required(parseWebAuthnRpId('localhost')) },
    signerSelection: {
      kind: 'signer_set',
      signers: [
        {
          kind: 'near_ed25519',
          accountProvisioning: { kind: 'implicit_account', accountIdSource: 'ed25519_public_key' },
          signerSlot: 1,
          participantIds: [1, 2],
          derivationVersion: 1,
        },
      ],
    },
    foundingWalletAuthMethodId: required(parseWalletAuthMethodId(`method-${label}`)),
    runtimePolicyScope: {
      orgId: 'organization',
      projectId: 'project',
      envId: 'dev',
      signingRootVersion: 'v1',
    },
    nonceB64u: 'AQ',
  };
  const state = new InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationStateV1();
  const adapter = new InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationAdapter(state);
  const credential = `original-grant-${label}`;
  const expiresAtMs = Date.now() + 60_000;
  const ownershipGeneration = 1;
  const bound = await adapter.bindVerifiedIntent({
    kind: 'verified_registration_intent',
    ownershipGeneration,
    registrationIntentGrant: registrationIntentGrantFromString(credential),
    intent,
    admissionRequest: admission.value,
    expiresAtMs,
  });
  if (!bound.ok) throw new Error(bound.message);
  return {
    adapter,
    state,
    admission: admission.value,
    credential,
    intent,
    expiresAtMs,
    ownershipGeneration,
  };
}

function activationClientPackage(deriver: 'deriver_a' | 'deriver_b') {
  return {
    kind: 'activation_client',
    deriver,
    session: new Array(32).fill(1),
    transcript: new Array(32).fill(1),
    encapsulated_key: new Array(32).fill(1),
    ciphertext: new Array(16).fill(1),
  };
}

/** The admission receipt and the activation result of a registration over `admission`. */
export function buildNearRegistrationActivationFixture(
  admission: RouterAbEd25519YaoRegistrationAdmissionRequestV1,
  registeredPublicKey: readonly number[],
) {
  const scope = admission.scope;
  const binding = {
    lifecycle: {
      lifecycle_id: scope.lifecycle_id,
      work_kind: 'registration_prepare',
      primitive_request_kind: 'registration',
      root_share_epoch: scope.root_share_epoch,
      account_id: scope.account_id,
      session_id: scope.threshold_session_id,
      signer_set_id: scope.signer_set_id,
      selected_server_id: scope.signing_worker_id,
    },
    operation: 'registration',
    session_id: new Array(32).fill(1),
    stable_key_context_binding: new Array(32).fill(1),
    material_activation: scope.material_activation,
  };
  const receipt = parseRouterAbEd25519YaoRegistrationActivationAdmissionReceiptV1({
    binding,
    keyset: {
      deriver_a_input_public_key: new Array(32).fill(1),
      deriver_b_input_public_key: new Array(32).fill(2),
      signing_worker_recipient_public_key: new Array(32).fill(3),
    },
  });
  if (!receipt.ok) throw new Error(receipt.message);
  const result = parseRouterAbEd25519YaoRegistrationActivationResultV1({
    binding,
    deriver_a_client_package: activationClientPackage('deriver_a'),
    deriver_b_client_package: activationClientPackage('deriver_b'),
    public_receipt: {
      transcript: new Array(32).fill(1),
      registered_public_key: [...registeredPublicKey],
      joined_client_commitment: new Array(32).fill(1),
      joined_signing_worker_commitment: new Array(32).fill(1),
      signing_worker_verifying_share: new Array(32).fill(1),
      state_epoch: 1,
      material_activation: scope.material_activation,
    },
  });
  if (!result.ok) throw new Error(result.message);
  return { receipt: receipt.value, result: result.value };
}

export function buildNearRecoveryAdmissionFixture(
  registration: RouterAbEd25519YaoRegistrationAdmissionRequestV1,
) {
  const active = registration.scope.material_activation;
  const parsed = parseRouterAbEd25519YaoRecoveryAdmissionRequestV1({
    scope: {
      lifecycle_id: `${registration.scope.lifecycle_id}-recovery`,
      root_share_epoch: registration.scope.root_share_epoch,
      account_id: registration.scope.account_id,
      threshold_session_id: `${registration.scope.threshold_session_id}-recovery`,
      signer_set_id: registration.scope.signer_set_id,
      signing_worker_id: registration.scope.signing_worker_id,
      material_activation: routerAbMpcMaterialActivationRefToWire({
        kind: active.kind,
        activationId: `${active.activation_id}-recovery`,
        capability: active.capability,
        materialOwner: active.material_owner,
        keyBinding: active.key_binding,
        lifecycleBinding: `${active.lifecycle_binding}-recovery`,
        signingWorker: active.signing_worker,
      }),
    },
    active_material_activation: active,
    application_binding: registration.application_binding,
    participant_ids: registration.participant_ids,
    active_capability_binding: new Array(32).fill(1),
    replacement_capability_binding: Array.from(
      createHash('sha256').update(registration.application_binding.wallet_id).digest(),
    ),
    registered_public_key: new Array(32).fill(3),
  });
  if (!parsed.ok) throw new Error(parsed.message);
  return parsed.value;
}

export async function replaceNearFixtureAuthority(
  authority: import('@protocol/authorization/walletAuthority').ActiveCombinedWalletAuthorityV1,
  change: 'revocation_epoch' | 'ecdsa_material',
) {
  const {
    buildActiveWalletAuthorityV1,
    buildWalletSignerActivationSetV1,
    computeWalletAuthorityDigestB64u,
    computeWalletSignerActivationSetDigestB64u,
  } = await import('@protocol/authorization/walletAuthority');
  const { parseExactAdministeredSignerManifestV1 } =
    await import('@protocol/device-linking/delegatedActivationPlan');
  const manifest = parseExactAdministeredSignerManifestV1({
    kind: 'exact_administered_signer_manifest_v1',
    keyFamilies: ['ed25519', 'ecdsa_secp256k1'],
    signers: [authority.signerActivations.ed25519.signer, authority.signerActivations.ecdsa.signer],
  });
  const signerActivations = buildWalletSignerActivationSetV1({
    manifest,
    materialActivations: {
      keyFamilies: ['ed25519', 'ecdsa_secp256k1'],
      ed25519: authority.signerActivations.ed25519.materialActivation,
      ecdsa:
        change === 'ecdsa_material'
          ? buildMpcMaterialActivationRefFixture('replacement', authority.walletId, 'worker')
          : authority.signerActivations.ecdsa.materialActivation,
    },
  });
  const fields = {
    kind: authority.kind,
    authorityId: authority.authorityId,
    walletId: authority.walletId,
    principal: authority.principal,
    provenance: authority.provenance,
    permissions: authority.permissions,
    signerActivations,
    signerActivationSetDigestB64u:
      await computeWalletSignerActivationSetDigestB64u(signerActivations),
    revocationEpoch: authority.revocationEpoch + (change === 'revocation_epoch' ? 1 : 0),
    createdAtMs: authority.createdAtMs,
    updatedAtMs: authority.updatedAtMs + 1,
    state: authority.state,
    activatedAtMs: authority.activatedAtMs,
  };
  const draft = buildActiveWalletAuthorityV1({
    kind: fields.kind,
    authorityId: fields.authorityId,
    walletId: fields.walletId,
    principal: fields.principal,
    provenance: fields.provenance,
    permissions: fields.permissions,
    signerActivations: fields.signerActivations,
    signerActivationSetDigestB64u: fields.signerActivationSetDigestB64u,
    authorityDigestB64u: authority.authorityDigestB64u,
    revocationEpoch: fields.revocationEpoch,
    createdAtMs: fields.createdAtMs,
    updatedAtMs: fields.updatedAtMs,
    state: fields.state,
    activatedAtMs: fields.activatedAtMs,
  });
  return buildActiveWalletAuthorityV1({
    kind: draft.kind,
    authorityId: draft.authorityId,
    walletId: draft.walletId,
    principal: draft.principal,
    provenance: draft.provenance,
    permissions: draft.permissions,
    signerActivations: draft.signerActivations,
    signerActivationSetDigestB64u: draft.signerActivationSetDigestB64u,
    authorityDigestB64u: await computeWalletAuthorityDigestB64u(draft),
    revocationEpoch: draft.revocationEpoch,
    createdAtMs: draft.createdAtMs,
    updatedAtMs: draft.updatedAtMs,
    state: draft.state,
    activatedAtMs: draft.activatedAtMs,
  });
}
