import { allocateWalletAuthMethodId } from '@protocol/domainIds';
import type {
  CreateAddAuthMethodIntentRequest,
  CreateAddSignerIntentRequest,
  WalletAddAuthMethodStartRequest,
  WalletRegistrationEcdsaPreparePayload,
  WalletRegistrationFinalizeRequest,
  WalletRegistrationFinalizeResponse,
  WalletRegistrationFinalizeSuccess,
  WalletRegistrationStartResponse,
  WalletRegistrationStartRequest,
} from './registrationContracts';
import type { CreateRegistrationIntentRequest } from '@protocol/registration/registrationContracts';
import {
  addAuthMethodIntentGrantFromString,
  registrationIntentGrantFromString,
  type AddAuthMethodIntentV1,
  type RegistrationIntentV1,
} from '@protocol/registration/registrationIntent';
import { walletIdFromString } from '@protocol/registration/registrationIds';
import { implicitNearAccountProvisioning } from '@protocol/registration/registrationSignerPlan';
import {
  parseWalletAuthMethodId,
  parseWalletAuthorityId,
  parseWebAuthnRpId,
} from '@protocol/domainIds';

const materialActivation = {
  kind: 'mpc_material_activation_ref' as const,
  activation_id: 'registration-activation-1',
  capability: 'registration-capability-1',
  material_owner: 'wallet_alice',
  key_binding: 'near-key-1',
  lifecycle_binding: 'registration-lifecycle',
  signing_worker: 'signing-worker-1',
};

function unwrapDomainId<T>(result: { ok: true; value: T } | { ok: false }): T {
  if (!result.ok) throw new Error('invalid type fixture domain id');
  return result.value;
}

const webAuthnRpId = unwrapDomainId(parseWebAuthnRpId('wallet.example.test'));

/* Registration allocates the wallet's first auth method with the intent; a
   fixture without one describes an intent no custody seal could use. */
const foundingAuthMethodIdFixture = allocateWalletAuthMethodId('founding-fixture');

const registrationIntent = {
  version: 'registration_intent_v1',
  completion: 'wallet_session',
  foundingWalletAuthMethodId: foundingAuthMethodIdFixture,
  walletId: walletIdFromString('wallet_alice'),
  authMethod: {
    kind: 'passkey',
    rpId: webAuthnRpId,
  },
  signerSelection: {
    kind: 'signer_set',
    signers: [
      {
        kind: 'near_ed25519',
        accountProvisioning: implicitNearAccountProvisioning(),
        signerSlot: 1,
        participantIds: [1, 2],
        derivationVersion: 1,
      },
    ],
  },
  nonceB64u: 'nonce',
} satisfies RegistrationIntentV1;

function unwrapFixtureDomainId<T>(result: { ok: true; value: T } | { ok: false }): T {
  if (!result.ok) throw new Error('invalid type fixture domain id');
  return result.value;
}
const addAuthMethodTargetId = unwrapFixtureDomainId(
  parseWalletAuthMethodId('wallet-auth-method:fixture-target'),
);
const addAuthMethodSourceAuthorityId = unwrapFixtureDomainId(
  parseWalletAuthorityId('wallet-authority:fixture-source'),
);

const addAuthMethodIntent = {
  version: 'add_auth_method_intent_v1',
  walletId: walletIdFromString('wallet_alice'),
  authMethod: {
    kind: 'passkey',
    rpId: webAuthnRpId,
  },
  targetWalletAuthMethodId: addAuthMethodTargetId,
  caller: 'linked_device_ceremony',
  nonceB64u: 'nonce',
} satisfies AddAuthMethodIntentV1;

/* A same-device intent cannot omit the source it is minted for. */
// @ts-expect-error same_device_addition requires its source block
const sameDeviceIntentWithoutSource: AddAuthMethodIntentV1 = {
  version: 'add_auth_method_intent_v1',
  walletId: walletIdFromString('wallet_alice'),
  authMethod: { kind: 'passkey', rpId: webAuthnRpId },
  targetWalletAuthMethodId: addAuthMethodTargetId,
  caller: 'same_device_addition',
  nonceB64u: 'nonce',
};
void sameDeviceIntentWithoutSource;

/* A linked-device intent cannot smuggle one in. */
// @ts-expect-error the linked-device branch carries no source claim
const linkedIntentWithSource: AddAuthMethodIntentV1 = {
  version: 'add_auth_method_intent_v1',
  walletId: walletIdFromString('wallet_alice'),
  authMethod: { kind: 'passkey', rpId: webAuthnRpId },
  targetWalletAuthMethodId: addAuthMethodTargetId,
  caller: 'linked_device_ceremony',
  nonceB64u: 'nonce',
  source: {
    walletAuthorityId: addAuthMethodSourceAuthorityId,
    walletAuthMethodId: addAuthMethodTargetId,
    authorityDigestB64u: 'digest',
    revocationEpoch: 0,
  },
};
void linkedIntentWithSource;

const mixedAuthoritySpread = {
  emailOtpRegistrationProof: {
    version: 'email_otp_registration_proof_v1' as const,
    providerSubject: 'google:alice',
    email: 'alice@example.test',
    challengeId: 'challenge-1',
    otpCode: '123456',
    otpChannel: 'email_otp' as const,
    registrationIntentDigestB64u: 'digest',
  },
};

const passkeyAuthoritySpread = {
  kind: 'passkey' as const,
  webauthnRegistration: { id: 'new-passkey-registration' },
  ...mixedAuthoritySpread,
};

const rawRegistrationIntentBody = {
  walletId: 'wallet_alice',
  rpId: 'wallet.example.test',
  authMethod: {
    kind: 'passkey' as const,
  },
  signerSelection: {
    kind: 'signer_set' as const,
    signers: [] as const,
  },
};

const rawAddSignerIntentBody = {
  walletId: 'wallet_alice',
  rpId: 'wallet.example.test',
  signerSelection: {
    mode: 'ed25519' as const,
  },
};

const rawAddAuthMethodIntentBody = {
  walletId: 'wallet_alice',
  rpId: 'wallet.example.test',
  authMethod: {
    kind: 'passkey' as const,
  },
};

const invalidRegistrationStart: WalletRegistrationStartRequest = {
  registrationIntentGrant: registrationIntentGrantFromString('rig_1'),
  registrationIntentDigestB64u: 'digest',
  intent: registrationIntent,
  // @ts-expect-error registration start authority must stay branch-specific after broad spreads.
  authority: passkeyAuthoritySpread,
};
void invalidRegistrationStart;

const invalidAddAuthMethodStart: WalletAddAuthMethodStartRequest = {
  walletId: walletIdFromString('wallet_alice'),
  addAuthMethodIntentGrant: addAuthMethodIntentGrantFromString('waig_1'),
  addAuthMethodIntentDigestB64u: 'digest',
  intent: addAuthMethodIntent,
  auth: {
    // @ts-expect-error authorization kinds are restricted to active factors.
    kind: 'invalid_authorization',
  },
  // @ts-expect-error add-auth-method start authority must stay branch-specific after broad spreads.
  authority: passkeyAuthoritySpread,
};
void invalidAddAuthMethodStart;

// @ts-expect-error raw route bodies must be normalized before createRegistrationIntent.
const invalidCreateRegistrationIntentRequest: CreateRegistrationIntentRequest =
  rawRegistrationIntentBody;
void invalidCreateRegistrationIntentRequest;

// @ts-expect-error raw route bodies must be normalized before createAddSignerIntent.
const invalidCreateAddSignerIntentRequest: CreateAddSignerIntentRequest = rawAddSignerIntentBody;
void invalidCreateAddSignerIntentRequest;

// @ts-expect-error raw route bodies must be normalized before createAddAuthMethodIntent.
const invalidCreateAddAuthMethodIntentRequest: CreateAddAuthMethodIntentRequest =
  rawAddAuthMethodIntentBody;
void invalidCreateAddAuthMethodIntentRequest;

declare const ecdsaPrepare: WalletRegistrationEcdsaPreparePayload;
declare const yaoAdmissionReceipt: import('@protocol/router-ab/routerAbEd25519Yao').RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;

const yaoAdmissionRequest = {
  scope: {
    lifecycle_id: 'registration-lifecycle',
    root_share_epoch: 'root-epoch-1',
    account_id: 'alice.testnet',
    threshold_session_id: 'threshold-session-1',
    signer_set_id: 'signer-set-1',
    signing_worker_id: 'signing-worker-1',
    material_activation: materialActivation,
  },
  application_binding: {
    wallet_id: 'wallet_alice',
    near_ed25519_signing_key_id: 'near-key-1',
    signing_root_id: 'signing-root-1',
    key_creation_signer_slot: 1,
  },
  participant_ids: [1, 2] as const,
};

const validEd25519StartResponse = {
  ok: true,
  kind: 'near_ed25519',
  registrationCeremonyId: 'registration-ceremony-1',
  intent: registrationIntent,
  ed25519: { admissionRequest: yaoAdmissionRequest, admissionReceipt: yaoAdmissionReceipt },
} satisfies WalletRegistrationStartResponse;
void validEd25519StartResponse;

const validMixedStartResponse = {
  ok: true,
  kind: 'near_ed25519_and_evm_family_ecdsa',
  registrationCeremonyId: 'registration-ceremony-2',
  intent: registrationIntent,
  ed25519: { admissionRequest: yaoAdmissionRequest, admissionReceipt: yaoAdmissionReceipt },
  ecdsa: ecdsaPrepare,
} satisfies WalletRegistrationStartResponse;
void validMixedStartResponse;

const invalidEd25519StartWithEcdsa: WalletRegistrationStartResponse = {
  ok: true,
  kind: 'near_ed25519',
  registrationCeremonyId: 'registration-ceremony-invalid',
  intent: registrationIntent,
  ed25519: { admissionRequest: yaoAdmissionRequest, admissionReceipt: yaoAdmissionReceipt },
  // @ts-expect-error near_ed25519 start cannot carry ECDSA preparation work.
  ecdsa: ecdsaPrepare,
};
void invalidEd25519StartWithEcdsa;

const invalidStartResponseWithoutSignerWork = {
  ok: true,
  registrationCeremonyId: 'registration-ceremony-3',
  intent: registrationIntent,
  // @ts-expect-error successful registration start must carry Ed25519 or ECDSA work.
} satisfies WalletRegistrationStartResponse;
void invalidStartResponseWithoutSignerWork;

const validEd25519FinalizeRequest = {
  registrationCeremonyId: 'registration-ceremony-1',
  idempotencyKey: 'registration-finalize-1',
  kind: 'near_ed25519',
  ed25519: {
    activationReference: {
      kind: 'router_ab_ed25519_yao_activation_reference_v1',
      lifecycle_id: 'registration-lifecycle',
      session_id: Array.from({ length: 32 }, () => 1),
    },
  },
} satisfies WalletRegistrationFinalizeRequest;
void validEd25519FinalizeRequest;

const invalidFinalizeWithoutIdempotency = {
  registrationCeremonyId: 'registration-ceremony-1',
  kind: 'near_ed25519',
  ed25519: validEd25519FinalizeRequest.ed25519,
  // @ts-expect-error wallet registration finalize requires a durable idempotency key.
} satisfies WalletRegistrationFinalizeRequest;
void invalidFinalizeWithoutIdempotency;

const invalidEd25519FinalizeWithEcdsa: WalletRegistrationFinalizeRequest = {
  registrationCeremonyId: 'registration-ceremony-1',
  idempotencyKey: 'registration-finalize-1',
  kind: 'near_ed25519' as const,
  ed25519: validEd25519FinalizeRequest.ed25519,
  // @ts-expect-error near_ed25519 finalize must not carry ECDSA work.
  ecdsa: {},
};
void invalidEd25519FinalizeWithEcdsa;

const invalidEd25519FinalizeWithoutActivation = {
  registrationCeremonyId: 'registration-ceremony-1',
  idempotencyKey: 'registration-finalize-1',
  kind: 'near_ed25519' as const,
  // @ts-expect-error Ed25519 finalize requires an opaque activation reference.
  ed25519: {},
} satisfies WalletRegistrationFinalizeRequest;
void invalidEd25519FinalizeWithoutActivation;

declare const validEd25519FinalizeSuccess: Extract<
  WalletRegistrationFinalizeSuccess,
  { kind: 'near_ed25519' }
>;
declare const validEcdsaFinalizeSuccess: Extract<
  WalletRegistrationFinalizeSuccess,
  { kind: 'evm_family_ecdsa' }
>;

// @ts-expect-error Ed25519-only success cannot carry ECDSA wallet keys.
const invalidEd25519FinalizeSuccessWithEcdsa: WalletRegistrationFinalizeResponse = {
  ...validEd25519FinalizeSuccess,
  ecdsa: validEcdsaFinalizeSuccess.ecdsa,
};
void invalidEd25519FinalizeSuccessWithEcdsa;

const invalidEd25519FinalizeSuccessWithSession = {
  ...validEd25519FinalizeSuccess.ed25519,
  // @ts-expect-error registration returns durable material facts and cannot mint a Wallet Session.
  session: {},
} satisfies typeof validEd25519FinalizeSuccess.ed25519;
void invalidEd25519FinalizeSuccessWithSession;

const invalidEcdsaFinalizeSuccessWithNearIdentity: WalletRegistrationFinalizeResponse = {
  ...validEcdsaFinalizeSuccess,
  // @ts-expect-error ECDSA-only success cannot carry a NEAR account provisioning identity.
  accountProvisioning: validEd25519FinalizeSuccess.accountProvisioning,
};
void invalidEcdsaFinalizeSuccessWithNearIdentity;

export {};
