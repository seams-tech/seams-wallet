import type { EcdsaThresholdKeyId } from '@protocol/threshold/ecdsaDerivationRoleLocalBootstrap';

export type { EcdsaThresholdKeyId };
export {
  formatEcdsaKeyHandleForWire,
  formatSigningSessionSealKeyVersionForWire,
  parseEcdsaClientVerifyingShareB64u,
  parseEcdsaKeyHandle,
  parseEcdsaRelayerKeyId,
  parseSigningSessionSealKeyVersion,
  type EcdsaClientVerifyingShareB64u,
  type EcdsaKeyHandle,
  type EcdsaRelayerKeyId,
  type SigningSessionSealKeyVersion,
} from '@protocol/threshold/keyMaterialBrands';
