import {
  requireRouterAbEcdsaDerivationNormalSigningStateV1,
  routerAbEcdsaDerivationActiveStateId,
  type RouterAbEcdsaDerivationNormalSigningStateV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import {
  parseEcdsaClientVerifyingShareB64u,
  parseEcdsaThresholdKeyId,
  type EcdsaClientVerifyingShareB64u,
  type EcdsaThresholdKeyId,
} from '../../session/keyMaterialBrands';
import type { EcdsaActiveStateId } from '@protocol/domainIds';

export type RouterAbEcdsaDerivationSigningMaterialRef = {
  kind: 'router_ab_ecdsa_derivation_signing_material_ref_v1';
  activeStateId: EcdsaActiveStateId;
  ecdsaThresholdKeyId: EcdsaThresholdKeyId;
  clientVerifier33B64u: EcdsaClientVerifyingShareB64u;
  serverVerifier33B64u: string;
  thresholdVerifier33B64u: string;
  keyHandle?: never;
  clientVerifyingShareB64u?: never;
  derivation_client_share_public_key33_b64u?: never;
  clientSigningShare32?: never;
};

export function buildRouterAbEcdsaDerivationSigningMaterialRef(args: {
  routerAbState: RouterAbEcdsaDerivationNormalSigningStateV1;
}): RouterAbEcdsaDerivationSigningMaterialRef {
  const routerAbState = requireRouterAbEcdsaDerivationNormalSigningStateV1(args.routerAbState);
  return {
    kind: 'router_ab_ecdsa_derivation_signing_material_ref_v1',
    activeStateId: routerAbEcdsaDerivationActiveStateId(routerAbState),
    ecdsaThresholdKeyId: parseEcdsaThresholdKeyId(routerAbState.scope.ecdsa_threshold_key_id),
    clientVerifier33B64u: parseEcdsaClientVerifyingShareB64u(
      routerAbState.scope.public_identity.derivation_client_share_public_key33_b64u,
    ),
    serverVerifier33B64u: routerAbState.scope.public_identity.server_public_key33_b64u,
    thresholdVerifier33B64u: routerAbState.scope.public_identity.threshold_public_key33_b64u,
  };
}
