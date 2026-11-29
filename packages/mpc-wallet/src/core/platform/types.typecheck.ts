import {
  thresholdEcdsaChainTargetFromChainFamily,
  toWalletId,
} from '../signingEngine/interfaces/ecdsaChainTarget';
import { toRpId } from '../signingEngine/session/identity/evmFamilyEcdsaIdentity';
import { deriveEvmFamilySigningKeySlotId, parseWalletKeyId } from '@protocol/signing-lanes';
import {
  toEcdsaDerivationSigningRootId,
  toEcdsaDerivationSigningRootVersion,
  toEcdsaDerivationThresholdKeyId,
  toEmailOtpAuthSubjectId,
} from '../signingEngine/session/identity/emailOtpEcdsaDerivationIdentity';
import {
  buildEcdsaRoleLocalEmailOtpAuthMethod,
  buildEcdsaRoleLocalPasskeyAuthMethod,
} from '@/core/signingEngine/session/persistence/ecdsaRoleLocalRecords';
import {
  buildEmailOtpWorkerIssuedSessionHandle,
  parseEmailOtpEcdsaExportWorkerIssuedSessionHandle,
} from './types';
import type {
  AuthenticatorResult,
  EcdsaRoleLocalPendingStateBlob,
  EcdsaRoleLocalPublicFacts,
  EcdsaRoleLocalReadyRecord,
  EcdsaRoleLocalReadyStateBlob,
  EmailOtpEcdsaExportWorkerIssuedSessionHandle,
  EmailOtpWorkerIssuedSessionHandle,
  LoadEcdsaRoleLocalReadyRecordInput,
  PersistEcdsaRoleLocalReadyRecordInput,
  PlatformResult,
  RuntimePorts,
  PrepareEcdsaClientBootstrapInput,
  RequiredPrfAuthenticatorSuccess,
  SignerCryptoResult,
  WebAuthnPrfFirstSecretSource,
} from './types';
import type {
  DerivationClientSharePublicKey33B64u,
  EcdsaDerivationRelayerPublicKey33B64u,
} from '@protocol/threshold/ecdsaDerivationRoleLocalBootstrap';
import type {
  WebAuthnAuthenticationCredential,
  WebAuthnRegistrationCredential,
} from '../types/webauthn';

declare const runtime: RuntimePorts;
declare const platformResult: PlatformResult<{ value: string }, 'failed'>;
declare const signerResult: SignerCryptoResult<{ value: string }, 'invalid_context'>;
declare const bootstrapSecretSource: PrepareEcdsaClientBootstrapInput['secretSource'];
declare const registrationCredential: WebAuthnRegistrationCredential;
declare const authenticationCredential: WebAuthnAuthenticationCredential;
declare const derivationClientSharePublicKey33B64u: DerivationClientSharePublicKey33B64u;
declare const relayerPublicKey33B64u: EcdsaDerivationRelayerPublicKey33B64u;
declare const pendingBlob: EcdsaRoleLocalPendingStateBlob;
declare const readyBlob: EcdsaRoleLocalReadyStateBlob;
declare const publicFacts: EcdsaRoleLocalPublicFacts;
declare const passkeyReadyRecord: Extract<
  EcdsaRoleLocalReadyRecord,
  { kind: 'ecdsa_role_local_ready_passkey_v1' }
>;
const walletId = toWalletId('wallet_alice');
const evmFamilySigningKeySlotId = deriveEvmFamilySigningKeySlotId({
  walletId,
  signingRootId: 'project:dev',
  signingRootVersion: 'default',
});
const genericWalletKeyIdResult = parseWalletKeyId('wallet-key-generic');
if (!genericWalletKeyIdResult.ok) throw new Error(genericWalletKeyIdResult.error.message);
const genericWalletKeyId = genericWalletKeyIdResult.value;

const emailOtpWorkerIssuedSessionHandleFromBuilder = buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-session',
  walletId,
  keyHandle: 'ecdsa-key-handle',
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ecdsa_bootstrap',
  operation: 'sign',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
});

declare const parsedEmailOtpEcdsaExportHandle: ReturnType<
  typeof parseEmailOtpEcdsaExportWorkerIssuedSessionHandle
>;
parsedEmailOtpEcdsaExportHandle satisfies EmailOtpEcdsaExportWorkerIssuedSessionHandle;

// @ts-expect-error A general/signing worker handle cannot enter the export-only lane.
const invalidEmailOtpEcdsaExportHandle: EmailOtpEcdsaExportWorkerIssuedSessionHandle =
  emailOtpWorkerIssuedSessionHandleFromBuilder;
void invalidEmailOtpEcdsaExportHandle;

const prepareInput = {
  kind: 'prepare_ecdsa_client_bootstrap_v1',
  algorithm: 'router_ab_ecdsa_derivation_secp256k1_role_local_v1',
  context: {
    applicationBindingDigestB64u: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc',
  },
  participants: {
    clientParticipantId: 1,
    relayerParticipantId: 2,
    participantIds: [1, 2],
  },
  secretSource: bootstrapSecretSource,
} satisfies PrepareEcdsaClientBootstrapInput;

runtime.signerCrypto.prepareEcdsaClientBootstrap(prepareInput);
runtime.signerCrypto.finalizeEcdsaClientBootstrap({
  kind: 'finalize_ecdsa_client_bootstrap_v1',
  pendingStateBlob: pendingBlob,
  relayerPublicIdentity: {
    relayerKeyId: 'relayer',
    relayerPublicKey33B64u,
    groupPublicKey33B64u: 'group',
    ethereumAddress: '0x0000000000000000000000000000000000000001',
    relayerShareRetryCounter: 0,
  },
});

if (platformResult.ok) {
  platformResult.value.value;
  // @ts-expect-error failure fields cannot be assigned from successful platform results
  const code: 'failed' = platformResult.code;
  void code;
} else {
  platformResult.code;
  // @ts-expect-error success values cannot be assigned from failed platform results
  const value: { value: string } = platformResult.value;
  void value;
}

if (signerResult.ok) {
  signerResult.value.value;
  // @ts-expect-error signer-crypto success branches do not carry failure kind
  const failure: 'command' = signerResult.failure;
  void failure;
} else if (signerResult.failure === 'command') {
  signerResult.code satisfies 'invalid_context';
} else {
  signerResult.code satisfies
    | 'unavailable'
    | 'worker_transport_failure'
    | 'native_binding_failure'
    | 'timeout';
}

runtime.signerCrypto.prepareEcdsaClientBootstrap({
  ...prepareInput,
  // @ts-expect-error ECDSA bootstrap participants are fixed to client=1, relayer=2.
  participants: { clientParticipantId: 0, relayerParticipantId: 2, participantIds: [0, 2] },
});

runtime.signerCrypto.finalizeEcdsaClientBootstrap({
  kind: 'finalize_ecdsa_client_bootstrap_v1',
  // @ts-expect-error finalize requires a pending state blob, not a ready state blob
  pendingStateBlob: readyBlob,
  relayerPublicIdentity: {
    relayerKeyId: 'relayer',
    relayerPublicKey33B64u,
    groupPublicKey33B64u: 'group',
    ethereumAddress: '0x0000000000000000000000000000000000000001',
    relayerShareRetryCounter: 0,
  },
});

const requiredPrfCreate = {
  ok: true,
  operation: 'create_passkey',
  requirePrfFirst: true,
  credential: registrationCredential,
  credentialIdB64u: 'credential',
  rawIdB64u: 'raw',
  rpId: toRpId('wallet.example'),
  prf: {
    kind: 'required',
    prfFirstB64u: 'first',
  },
} satisfies RequiredPrfAuthenticatorSuccess;
void requiredPrfCreate;

const requiredPrfGet = {
  ok: true,
  operation: 'get_passkey',
  requirePrfFirst: true,
  credential: authenticationCredential,
  credentialIdB64u: 'credential',
  rawIdB64u: 'raw',
  rpId: toRpId('wallet.example'),
  prf: {
    kind: 'required',
    prfFirstB64u: 'first',
  },
} satisfies RequiredPrfAuthenticatorSuccess;
void requiredPrfGet;

const missingRequiredPrf = {
  ok: true,
  operation: 'get_passkey',
  requirePrfFirst: true,
  credential: authenticationCredential,
  credentialIdB64u: 'credential',
  rawIdB64u: 'raw',
  rpId: toRpId('wallet.example'),
  prf: {
    // @ts-expect-error required PRF authenticator success must include prfFirstB64u
    kind: 'not_requested_or_unavailable',
  },
} satisfies AuthenticatorResult;
void missingRequiredPrf;

const missingSecretSourceIdentity = {
  kind: 'webauthn_prf_first',
  prfFirstB64u: 'first',
  credentialIdB64u: 'credential',
};
// @ts-expect-error WebAuthn PRF secret sources require rpId
missingSecretSourceIdentity satisfies WebAuthnPrfFirstSecretSource;
void missingSecretSourceIdentity;

const directWebAuthnSecretSource = {
  kind: 'webauthn_prf_first',
  prfFirstB64u: 'first',
  rpId: toRpId('wallet.example'),
  credentialIdB64u: 'credential',
};
// @ts-expect-error secret sources are builder-only and carry a private brand
directWebAuthnSecretSource satisfies WebAuthnPrfFirstSecretSource;

const broadSpreadSecretSource = {
  ...directWebAuthnSecretSource,
};
// @ts-expect-error broad object spreads cannot forge builder-only secret sources
broadSpreadSecretSource satisfies WebAuthnPrfFirstSecretSource;

const directEmailOtpWorkerSessionHandle = {
  kind: 'email_otp_worker_session_handle_v1',
  sessionId: 'otp-session',
  walletId,
  keyHandle: 'ecdsa-key-handle',
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ecdsa_bootstrap',
  operation: 'sign',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
};
// @ts-expect-error Worker-issued handle branches are builder-only and carry a private brand
directEmailOtpWorkerSessionHandle satisfies EmailOtpWorkerIssuedSessionHandle;

const broadSpreadEmailOtpWorkerSessionHandle = {
  ...directEmailOtpWorkerSessionHandle,
};
// @ts-expect-error broad object spreads cannot forge worker-issued handle branches
broadSpreadEmailOtpWorkerSessionHandle satisfies EmailOtpWorkerIssuedSessionHandle;

// @ts-expect-error Email OTP worker-session handle requires authSubjectId.
buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-session',
  walletId,
  keyHandle: 'ecdsa-key-handle',
  action: 'threshold_ecdsa_bootstrap',
  operation: 'sign',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
});

// @ts-expect-error ECDSA worker-session handles require chainTarget.
buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-session',
  walletId,
  keyHandle: 'ecdsa-key-handle',
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ecdsa_bootstrap',
  operation: 'sign',
});

buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-session',
  walletId,
  // @ts-expect-error Runtime ECDSA worker-session handles forbid provisioning slots.
  evmFamilySigningKeySlotId: genericWalletKeyId,
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ecdsa_bootstrap',
  operation: 'sign',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
});

// @ts-expect-error Generic ECDSA registration worker-session handles are retired.
buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-registration-session',
  walletId,
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ecdsa_bootstrap',
  operation: 'registration',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
});

buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-export-session',
  walletId,
  // @ts-expect-error Runtime ECDSA handles cannot carry provisioning slots.
  evmFamilySigningKeySlotId,
  keyHandle: 'ecdsa-key-handle',
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ecdsa_bootstrap',
  operation: 'export',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
});

// @ts-expect-error Ed25519 worker-session handles must not include chainTarget.
buildEmailOtpWorkerIssuedSessionHandle({
  sessionId: 'otp-session',
  walletId: toWalletId('wallet_alice'),
  rpId: toRpId('wallet.example'),
  authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  action: 'threshold_ed25519_session',
  operation: 'wallet_unlock',
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
});

declare function useReadyBlob(blob: EcdsaRoleLocalReadyStateBlob): void;
// @ts-expect-error pending ECDSA blobs cannot be used as ready signing/export material
useReadyBlob(pendingBlob);
useReadyBlob(readyBlob);

const passkeyReadyBlobRoleLocalState = {
  kind: 'ready_passkey_role_local_material_v1',
  authMethod: buildEcdsaRoleLocalPasskeyAuthMethod({
    credentialIdB64u: 'credential',
    rpId: toRpId('wallet.example'),
  }),
  publicFacts,
  readyRecord: passkeyReadyRecord,
  inlineSigningMaterial: {
    kind: 'role_local_ready_state_blob',
    stateBlob: readyBlob,
  },
};
void passkeyReadyBlobRoleLocalState;

const passkeyReadyRecordLiteral = {
  kind: 'ecdsa_role_local_ready_passkey_v1',
  stateBlob: readyBlob,
  publicFacts,
  authMethod: buildEcdsaRoleLocalPasskeyAuthMethod({
    credentialIdB64u: 'credential',
    rpId: toRpId('wallet.example'),
  }),
} satisfies EcdsaRoleLocalReadyRecord;
void passkeyReadyRecordLiteral;

const readyRecordWithPendingBlob = {
  kind: 'ecdsa_role_local_ready_passkey_v1',
  stateBlob: pendingBlob,
  publicFacts,
  authMethod: buildEcdsaRoleLocalPasskeyAuthMethod({
    credentialIdB64u: 'credential',
    rpId: toRpId('wallet.example'),
  }),
};
// @ts-expect-error ready ECDSA records require ready state blobs
readyRecordWithPendingBlob satisfies EcdsaRoleLocalReadyRecord;

const mixedAuthReadyRecord = {
  kind: 'ecdsa_role_local_ready_passkey_v1',
  stateBlob: readyBlob,
  publicFacts,
  authMethod: buildEcdsaRoleLocalEmailOtpAuthMethod({
    authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  }),
};
// @ts-expect-error passkey ready-record branches reject Email OTP auth methods
mixedAuthReadyRecord satisfies EcdsaRoleLocalReadyRecord;

const broadSpreadMixedReadyRecord = {
  ...passkeyReadyRecordLiteral,
  authMethod: buildEcdsaRoleLocalEmailOtpAuthMethod({
    authSubjectId: toEmailOtpAuthSubjectId('google:alice'),
  }),
};
// @ts-expect-error broad spreads cannot mix ready-record branch and auth method
broadSpreadMixedReadyRecord satisfies EcdsaRoleLocalReadyRecord;

const validEcdsaLoadInput = {
  walletId: toWalletId('wallet_alice'),
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
  keyHandle: 'key-handle',
  ecdsaThresholdKeyId: toEcdsaDerivationThresholdKeyId('ederivation-key'),
  signingRootId: toEcdsaDerivationSigningRootId('root'),
  signingRootVersion: toEcdsaDerivationSigningRootVersion('v1'),
  participantIds: [1, 2],
  authMethod: buildEcdsaRoleLocalPasskeyAuthMethod({
    credentialIdB64u: 'credential',
    rpId: toRpId('wallet.example'),
  }),
} satisfies LoadEcdsaRoleLocalReadyRecordInput;
void validEcdsaLoadInput;

const ecdsaLoadInputWithoutAuth = {
  walletId: toWalletId('wallet_alice'),
  evmFamilySigningKeySlotId,
  chainTarget: thresholdEcdsaChainTargetFromChainFamily({ chain: 'tempo', chainId: 42431 }),
  keyHandle: 'key-handle',
  ecdsaThresholdKeyId: toEcdsaDerivationThresholdKeyId('ederivation-key'),
  signingRootId: toEcdsaDerivationSigningRootId('root'),
  signingRootVersion: toEcdsaDerivationSigningRootVersion('v1'),
  participantIds: [1, 2],
};
// @ts-expect-error ECDSA role-local lookups require branch-specific authMethod
ecdsaLoadInputWithoutAuth satisfies LoadEcdsaRoleLocalReadyRecordInput;

const ecdsaPersistWithoutStorageKeyFacts = {
  record: passkeyReadyRecordLiteral,
};
// @ts-expect-error ECDSA ready-record persistence requires explicit storageKeyFacts
ecdsaPersistWithoutStorageKeyFacts satisfies PersistEcdsaRoleLocalReadyRecordInput;

const incompleteRuntimePorts = {
  kind: 'browser',
  storage: runtime.storage,
  signerCrypto: runtime.signerCrypto,
};
// @ts-expect-error runtime port construction requires every port
incompleteRuntimePorts satisfies RuntimePorts;

void derivationClientSharePublicKey33B64u;
