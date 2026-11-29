import type { EmailOtpWorkerIssuedSessionHandle } from '@/core/platform';
import type {
  ThresholdEcdsaChainTarget,
  WalletId,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import type {
  RouterAbEcdsaDerivationPublicCapabilityV1,
  RouterAbEcdsaCredentialFreeSessionActivationResponseV1,
  RouterAbEcdsaPostRegistrationSessionActivationResponseV1,
} from '@protocol/router-ab/routerAbEcdsaDerivation';
import type { EcdsaCredentialFreeSessionActivationAuthorization } from '../../threshold/ecdsa/postRegistrationSessionActivation';
import { buildEmailOtpAuthContextForCanonicalWallet } from '../identity/laneIdentity';
import type {
  EvmFamilyEcdsaKeyHandle,
  EvmFamilyEcdsaKeyIdentity,
  EvmFamilyEcdsaSessionLanePolicy,
} from '../identity/evmFamilyEcdsaIdentity';
import type { PersistedEcdsaRoleLocalMaterial } from '../material/ecdsaRoleLocalMaterialResolver';
import type { EcdsaBootstrapRequest } from './ecdsaBootstrap';
import type { WalletSessionOperationCredentialV1 } from '@protocol/device-linking';
import type { WalletAuthAuthorityRef } from '@protocol/walletAuthAuthority';
import type { ExactWalletSessionAuthorityIdentity } from '../persistence/walletSessionAuthorizationProjection';

declare const walletId: WalletId;
declare const subjectId: WalletId;
declare const chainTarget: ThresholdEcdsaChainTarget;
declare const emailOtpWorkerSessionHandle: Extract<
  EmailOtpWorkerIssuedSessionHandle,
  { action: 'threshold_ecdsa_bootstrap' }
>;
declare const keyHandle: EvmFamilyEcdsaKeyHandle;
declare const key: EvmFamilyEcdsaKeyIdentity;
declare const lanePolicy: EvmFamilyEcdsaSessionLanePolicy;
declare const passkeyCredentialIdB64u: string;
declare const publicCapability: RouterAbEcdsaDerivationPublicCapabilityV1;
declare const sessionActivation: RouterAbEcdsaPostRegistrationSessionActivationResponseV1;
declare const credentialFreeSessionActivation: EcdsaCredentialFreeSessionActivationAuthorization;
declare const rawCredentialFreeSessionActivation: RouterAbEcdsaCredentialFreeSessionActivationResponseV1;
declare const existingRoleLocalMaterial: PersistedEcdsaRoleLocalMaterial;
declare const authorizationAuthority: WalletAuthAuthorityRef;
declare const authorizationIdentity: ExactWalletSessionAuthorityIdentity;
declare const operationCredential: WalletSessionOperationCredentialV1;

const validReuseBootstrap = {
  kind: 'reuse_warm_ecdsa_bootstrap',
  walletId,
  chainTarget,
  source: 'manual-bootstrap',
} satisfies EcdsaBootstrapRequest;
void validReuseBootstrap;

const invalidReuseBootstrapWithSubjectId: EcdsaBootstrapRequest = {
  kind: 'reuse_warm_ecdsa_bootstrap',
  walletId,
  chainTarget,
  // @ts-expect-error Warm discovery derives its subject from walletId.
  subjectId,
};
void invalidReuseBootstrapWithSubjectId;

const validPasskeyFreshBootstrap = {
  kind: 'passkey_fresh_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  source: 'login',
  passkeyCredentialIdB64u,
  routeAuth: operationCredential,
} satisfies EcdsaBootstrapRequest;
void validPasskeyFreshBootstrap;

const validPasskeyPreauthorizedBootstrap = {
  kind: 'passkey_preauthorized_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  authorizationAuthority,
  authorizationIdentity,
  source: 'login',
  passkeyCredentialIdB64u,
  sessionActivation,
} satisfies EcdsaBootstrapRequest;
void validPasskeyPreauthorizedBootstrap;

const validCredentialFreePasskeyPreauthorizedBootstrap = {
  ...validPasskeyPreauthorizedBootstrap,
  sessionActivation: credentialFreeSessionActivation,
} satisfies EcdsaBootstrapRequest;
void validCredentialFreePasskeyPreauthorizedBootstrap;

const invalidRawCredentialFreePasskeyPreauthorizedBootstrap: EcdsaBootstrapRequest = {
  ...validPasskeyPreauthorizedBootstrap,
  // @ts-expect-error Credential-free activation requires its exact authorization wrapper.
  sessionActivation: rawCredentialFreeSessionActivation,
};
void invalidRawCredentialFreePasskeyPreauthorizedBootstrap;

// @ts-expect-error Preauthorized bootstrap requires the already-authorized session activation.
const invalidPasskeyPreauthorizedBootstrapWithoutActivation: EcdsaBootstrapRequest = {
  kind: 'passkey_preauthorized_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  authorizationAuthority,
  authorizationIdentity,
  source: 'login',
  passkeyCredentialIdB64u,
};
void invalidPasskeyPreauthorizedBootstrapWithoutActivation;

// @ts-expect-error Preauthorized bootstrap cannot trigger another route authorization.
const invalidPasskeyPreauthorizedBootstrapWithRouteAuth: EcdsaBootstrapRequest = {
  kind: 'passkey_preauthorized_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  authorizationAuthority,
  authorizationIdentity,
  source: 'login',
  passkeyCredentialIdB64u,
  sessionActivation,
  routeAuth: operationCredential,
};
void invalidPasskeyPreauthorizedBootstrapWithRouteAuth;

// @ts-expect-error Fresh passkey bootstrap requires an exact existing key and material.
const invalidTargetPasskeyFreshBootstrap: EcdsaBootstrapRequest = {
  kind: 'passkey_fresh_ecdsa_bootstrap',
  walletId,
  chainTarget,
  passkeyCredentialIdB64u,
};
void invalidTargetPasskeyFreshBootstrap;

const validWalletSessionReconnectBootstrap = {
  kind: 'wallet_session_reconnect_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  authorizationAuthority,
  passkeyCredentialIdB64u,
  routeAuth: operationCredential,
} satisfies EcdsaBootstrapRequest;
void validWalletSessionReconnectBootstrap;

const emailOtpAuthContext = buildEmailOtpAuthContextForCanonicalWallet({
  walletId: 'wallet.testnet',
  emailHashHex: 'email-hash',
  policy: 'session',
  retention: 'session',
  reason: 'sign',
  provider: 'google',
  providerUserId: 'google-subject-1',
});

const validEmailOtpBootstrap = {
  kind: 'email_otp_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  source: 'email_otp',
  emailOtpWorkerSessionHandle,
  emailOtpAuthContext,
} satisfies EcdsaBootstrapRequest;
void validEmailOtpBootstrap;

// @ts-expect-error Email OTP bootstrap requires an exact existing key and material.
const invalidTargetEmailOtpBootstrap: EcdsaBootstrapRequest = {
  kind: 'email_otp_ecdsa_bootstrap',
  walletId,
  chainTarget,
  source: 'email_otp',
  emailOtpWorkerSessionHandle,
  emailOtpAuthContext,
};
void invalidTargetEmailOtpBootstrap;

// @ts-expect-error Email OTP bootstrap requires its verified auth context.
const invalidEmailOtpBootstrapWithoutAuthContext: EcdsaBootstrapRequest = {
  kind: 'email_otp_ecdsa_bootstrap',
  keyHandle,
  key,
  lanePolicy,
  publicCapability,
  existingRoleLocalMaterial,
  source: 'email_otp',
  emailOtpWorkerSessionHandle,
};
void invalidEmailOtpBootstrapWithoutAuthContext;
