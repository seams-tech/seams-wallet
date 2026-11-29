import {
  computeSdkEcdsaDerivationApplicationBindingDigestB64u,
  computeEcdsaDerivationRoleLocalRelayerKeyId,
  computeEcdsaDerivationRoleLocalThresholdKeyId,
  parseSdkEcdsaDerivationSigningRootId,
  parseSdkEcdsaDerivationSigningRootVersion,
  parseSdkEcdsaDerivationThresholdKeyId,
} from '@protocol/threshold/ecdsaDerivationRoleLocalBootstrap';
import { DEFAULT_WALLET_SESSION_REMAINING_USES } from '@protocol/threshold/sessionPolicy';
import { secureRandomBase64Url } from '@shared/utils/secureRandomId';
import { parseRootShareEpoch } from '@protocol/domainIds';
import { buildRouterAbEcdsaDerivationActiveStateIdV1 } from '@protocol/router-ab/routerAbEcdsaDerivation';
import type { WalletId } from '@protocol/registration/registrationIntent';
import { failure } from '@shared/utils/failure';
import type { ThresholdEcdsaChainTarget, ThresholdRuntimePolicyScope } from '../../../../core/types';
import type {
  RegistrationPreparationId,
  WalletRegistrationEcdsaPreparePayload,
} from '../../../../core/registrationContracts';
import { deriveEvmFamilySigningKeySlotId } from './d1RegistrationCeremonyRecords';
import type { RouterAbEcdsaStrictRegistrationPort } from '../../../domains/ecdsa/routerAbEcdsaStrictRegistration';

const REGISTRATION_WALLET_SIGNING_SESSION_REMAINING_USES = DEFAULT_WALLET_SESSION_REMAINING_USES;
const ROUTER_AB_ECDSA_REGISTRATION_REQUEST_TTL_MS = 5 * 60_000;

function requireRegistrationRootShareEpoch(value: unknown) {
  const parsed = parseRootShareEpoch(value);
  if (!parsed.ok) {
    throw new Error('ECDSA registration signingRootVersion must identify a root-share epoch');
  }
  return parsed.value;
}

export async function buildD1EvmFamilyEcdsaRegistrationPrepare(input: {
  readonly registrationPurpose: 'wallet_registration' | 'wallet_add_signer';
  readonly registrationCeremonyId: string;
  readonly registrationPreparationId: RegistrationPreparationId;
  readonly walletId: WalletId;
  readonly signingRootId: string;
  readonly signingRootVersion: string;
  readonly chainTargets: readonly ThresholdEcdsaChainTarget[] | null;
  readonly participantIds: readonly number[];
  readonly runtimePolicyScope: ThresholdRuntimePolicyScope;
  readonly strictRegistration: RouterAbEcdsaStrictRegistrationPort;
}): Promise<
  | { ok: true; ecdsa: WalletRegistrationEcdsaPreparePayload }
  | { ok: false; code: string; message: string }
> {
  if (!input.chainTargets) {
    return failure('invalid_body', 'ECDSA registration contains an invalid chain target');
  }
  if (input.chainTargets.length === 0) {
    return failure('invalid_body', 'ECDSA registration requires at least one chain target');
  }
  const firstChainTarget = input.chainTargets[0];
  if (!firstChainTarget) {
    return failure('invalid_body', 'ECDSA registration requires at least one chain target');
  }
  const chainTargets: readonly [ThresholdEcdsaChainTarget, ...ThresholdEcdsaChainTarget[]] = [
    firstChainTarget,
    ...input.chainTargets.slice(1),
  ];
  if (
    input.participantIds.length !== 2 ||
    input.participantIds[0] !== 1 ||
    input.participantIds[1] !== 2
  ) {
    return failure('invalid_body', 'ECDSA registration requires participant pair [1, 2]');
  }
  const evmFamilySigningKeySlotId = deriveEvmFamilySigningKeySlotId({
    walletId: input.walletId,
    signingRootId: input.signingRootId,
    signingRootVersion: input.signingRootVersion,
  });
  const ecdsaThresholdKeyId = await computeEcdsaDerivationRoleLocalThresholdKeyId({
    walletId: input.walletId,
    evmFamilySigningKeySlotId,
    signingRootId: input.signingRootId,
    signingRootVersion: input.signingRootVersion,
  });
  const relayerKeyId = await computeEcdsaDerivationRoleLocalRelayerKeyId({
    walletId: input.walletId,
    signingRootId: input.signingRootId,
    signingRootVersion: input.signingRootVersion,
  });
  const rootShareEpoch = requireRegistrationRootShareEpoch(input.signingRootVersion);
  const activeStateId = buildRouterAbEcdsaDerivationActiveStateIdV1({
    ecdsaThresholdKeyId,
    signingRootId: input.signingRootId,
    signingRootVersion: input.signingRootVersion,
    activationEpoch: rootShareEpoch,
  });
  const thresholdSessionId = `tederivation_${secureRandomBase64Url(24)}`;
  const ttlMs = 10 * 60_000;
  const requestId = `${input.registrationCeremonyId}:ecdsa:evm-family`;
  const prepare = {
    formatVersion: 'ecdsa-derivation-role-local',
    walletId: input.walletId,
    evmFamilySigningKeySlotId,
    ecdsaThresholdKeyId,
    signingRootId: input.signingRootId,
    signingRootVersion: input.signingRootVersion,
    keyScope: 'evm-family',
    relayerKeyId,
    registrationPreparationId: input.registrationPreparationId,
    requestId,
    thresholdSessionId,
    ttlMs,
    remainingUses: REGISTRATION_WALLET_SIGNING_SESSION_REMAINING_USES,
    participantIds: [1, 2],
    runtimePolicyScope: input.runtimePolicyScope,
  } satisfies WalletRegistrationEcdsaPreparePayload['prepare'];
  const topology = input.strictRegistration.topology();
  const applicationBindingDigestB64u = await computeSdkEcdsaDerivationApplicationBindingDigestB64u({
    walletId: input.walletId,
    ecdsaThresholdKeyId: parseSdkEcdsaDerivationThresholdKeyId(ecdsaThresholdKeyId),
    signingRootId: parseSdkEcdsaDerivationSigningRootId(input.signingRootId),
    signingRootVersion: parseSdkEcdsaDerivationSigningRootVersion(input.signingRootVersion),
  });
  return {
    ok: true,
    ecdsa: {
      kind: 'evm_family_ecdsa_keygen',
      chainTargets,
      prepare,
      strictRegistration: {
        registration_purpose: input.registrationPurpose,
        context: {
          application_binding_digest_b64u: applicationBindingDigestB64u,
        },
        lifecycle: {
          lifecycle_id: input.registrationCeremonyId,
          work_kind: 'registration_prepare',
          primitive_request_kind: 'registration',
          root_share_epoch: rootShareEpoch,
          account_id: String(input.walletId),
          session_id: activeStateId,
          signer_set_id: topology.signerSet.signer_set_id,
          selected_server_id: topology.signerSet.selected_server.server_id,
        },
        signer_set: topology.signerSet,
        router_id: topology.routerId,
        client_id: String(input.walletId),
        replay_nonce: secureRandomBase64Url(24),
        expires_at_ms: Date.now() + ROUTER_AB_ECDSA_REGISTRATION_REQUEST_TTL_MS,
        deriver_recipient_keys: topology.deriverRecipientKeys,
      },
    },
  };
}
