import type { StepUpEmailCode } from '@protocol/emailOtpDomain';
import type { WalletSessionHome } from '@protocol/device-linking/contracts';
import { buildWalletHomeRoutingHeaders } from '@/core/rpcClients/relayer/relayerHttp';
import {
  WasmActivatedClientV1,
  WasmEd25519YaoClientRootExportSessionV1,
  WasmWalletCustodySeedExportSessionV1,
  openWalletCustodyEd25519MaterialV1,
  default as initializeYaoClientWasm,
} from '../../../../../../../crates/router-ab-ed25519-yao-client/pkg/router_ab_ed25519_yao_client.js';
import {
  ROUTER_AB_ED25519_YAO_RECOVERY_ACTIVATE_PATH_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_CHALLENGE_ID_HEADER_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_EXECUTE_PATH_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_STATUS_PATH_V1,
  ROUTER_AB_ED25519_YAO_REISSUE_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_REISSUE_EXECUTE_PATH_V1,
  ROUTER_AB_ED25519_YAO_EXPORT_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_EXPORT_EXECUTE_PATH_V1,
  ROUTER_AB_ED25519_YAO_REGISTRATION_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1,
  parseRouterAbEd25519YaoExportAdmissionReceiptV1,
  parseRouterAbEd25519YaoExportExecuteRequestV1,
  parseRouterAbEd25519YaoExportResultV1,
  type RouterAbEd25519YaoApplicationBindingFactsV1,
  type RouterAbEd25519YaoActivationPublicReceiptV1,
  type RouterAbEd25519YaoBytes32V1,
  type RouterAbEd25519YaoActivationExecuteRequestV1,
  type RouterAbEd25519YaoRecoveryActivationRequestV1,
  type RouterAbEd25519YaoRecoveryAdmissionRequestV1,
  type RouterAbEd25519YaoRecoveryStatusRequestV1,
  type RouterAbEd25519YaoReissueAdmissionRequestV1,
  type RouterAbEd25519YaoRegistrationAdmissionRequestV1,
  type RouterAbEd25519YaoExportAdmissionRequestV1,
  type RouterAbEd25519YaoExportAdmissionReceiptV1,
  type RouterAbEd25519YaoExportExecuteRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import type { WebAuthnAuthenticationCredential } from '@/core/types/webauthn';
import type { VoiceIdOperationAssertion } from '@protocol/authorization/voiceIdDeviceAssertion';
import { base64UrlEncode } from '@shared/utils/base64';
import { type MpcMaterialActivationRef } from '@protocol/domainIds';
import { sameRouterAbMpcMaterialActivationRef } from '@protocol/router-ab/routerAbNormalSigningIdentity';
import { redactCredentialExtensionOutputs } from '@/core/signingEngine/webauthnAuth/credentials/credentialExtensions';
import {
  createRouterAbTraceContextV1,
  parseRouterAbTraceContextV1,
  ROUTER_AB_TRACE_ID_HEADER_V1,
  type RouterAbTraceContextV1,
} from '@protocol/router-ab/routerAbTraceContext';
import { asRecord } from '@shared/utils/validation';

type RecoveryExecuteRequestV1 = RouterAbEd25519YaoActivationExecuteRequestV1<'recovery'>;

export const ROUTER_AB_ED25519_YAO_ACTIVE_CLIENT_KIND_V1 =
  'router_ab_ed25519_yao_active_client_v1' as const;

type RouterAbEd25519YaoRegistrationTransportFailureV1 = {
  ok: false;
  message: string;
  /** The failure code of the answer, when the answering service gave one. */
  code?: string;
};

type RouterAbEd25519YaoRegistrationTransportResultV1 =
  | {
      ok: true;
      value: unknown;
      /**
       * Raw `Server-Timing` header from the Router, when present. Diagnostics
       * only: it is never parsed into lifecycle control flow, and callers must
       * treat it as absent-by-default.
       */
      serverTiming?: string | null;
    }
  | RouterAbEd25519YaoRegistrationTransportFailureV1;

type RouterAbEd25519YaoRegistrationAdmissionTransportRequestV1 =
  | {
      readonly kind: 'admit';
      readonly path: typeof ROUTER_AB_ED25519_YAO_REGISTRATION_ADMISSION_PATH_V1;
      readonly body: RouterAbEd25519YaoRegistrationAdmissionRequestV1;
    }
  | {
      readonly kind: 'execute';
      readonly path: typeof ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1;
      readonly body: RouterAbEd25519YaoActivationExecuteRequestV1<'registration'>;
    };

interface RouterAbEd25519YaoRegistrationAdmissionTransportV1 {
  send(
    request: RouterAbEd25519YaoRegistrationAdmissionTransportRequestV1,
  ): Promise<RouterAbEd25519YaoRegistrationTransportResultV1>;
}

type RouterAbEd25519YaoRecoveryTransportRequestV1 =
  | {
      kind: 'recovery_admit';
      path: typeof ROUTER_AB_ED25519_YAO_RECOVERY_ADMISSION_PATH_V1;
      body: RouterAbEd25519YaoRecoveryAdmissionRequestV1;
    }
  | {
      kind: 'recovery_execute';
      path: typeof ROUTER_AB_ED25519_YAO_RECOVERY_EXECUTE_PATH_V1;
      body: RecoveryExecuteRequestV1;
    }
  | {
      kind: 'recovery_activate';
      path: typeof ROUTER_AB_ED25519_YAO_RECOVERY_ACTIVATE_PATH_V1;
      body: RouterAbEd25519YaoRecoveryActivationRequestV1;
    }
  | {
      kind: 'recovery_status';
      path: typeof ROUTER_AB_ED25519_YAO_RECOVERY_STATUS_PATH_V1;
      body: RouterAbEd25519YaoRecoveryStatusRequestV1;
    }
  | {
      kind: 'reissue_admit';
      path: typeof ROUTER_AB_ED25519_YAO_REISSUE_ADMISSION_PATH_V1;
      body: RouterAbEd25519YaoReissueAdmissionRequestV1;
    }
  | {
      kind: 'reissue_execute';
      path: typeof ROUTER_AB_ED25519_YAO_REISSUE_EXECUTE_PATH_V1;
      body: RouterAbEd25519YaoActivationExecuteRequestV1<'reissue'>;
    };

export interface RouterAbEd25519YaoRecoveryTransportV1 {
  send(
    request: RouterAbEd25519YaoRecoveryTransportRequestV1,
  ): Promise<RouterAbEd25519YaoRegistrationTransportResultV1>;
}

type RouterAbEd25519YaoExportTransportRequestV1 =
  | {
      kind: 'export_admit';
      path: typeof ROUTER_AB_ED25519_YAO_EXPORT_ADMISSION_PATH_V1;
      body: {
        protocol: RouterAbEd25519YaoExportAdmissionRequestV1;
        authorization: RouterAbEd25519YaoExportFreshAuthorizationV1;
      };
    }
  | {
      kind: 'export_execute';
      path: typeof ROUTER_AB_ED25519_YAO_EXPORT_EXECUTE_PATH_V1;
      body: {
        protocol: RouterAbEd25519YaoExportExecuteRequestV1;
      };
    };

interface RouterAbEd25519YaoExportTransportV1 {
  send(
    request: RouterAbEd25519YaoExportTransportRequestV1,
  ): Promise<RouterAbEd25519YaoRegistrationTransportResultV1>;
}

type RouterAbEd25519YaoExportFreshAuthorizationV1 =
  | {
      kind: 'passkey';
      webauthnAuthentication: WebAuthnAuthenticationCredential;
      providerSubjectId?: never;
    }
  | ({
      kind: 'email_otp_factor';
      providerSubjectId: string;
      /** The exact method this export acts as; linked wallets have several. */
      walletAuthMethodId: string;
      webauthnAuthentication?: never;
    } & StepUpEmailCode)
  | {
      kind: 'voiceid_device';
      walletAuthMethodId: string;
      assertion: VoiceIdOperationAssertion;
      providerSubjectId?: never;
      webauthnAuthentication?: never;
    };

export type RouterAbEd25519YaoExportArtifactV1 = {
  artifactKind: 'near-ed25519-seed-v1';
  publicKey: string;
  privateKey: string;
};

export type RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 = {
  readonly kind: 'email_otp_login_grant';
  readonly challengeId: string;
  readonly loginGrant: string;
};

type RouterAbEd25519YaoExportCustodyEnvelopeFieldsV1 = {
  factorSecret: Uint8Array;
  bindingJson: string;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  aadHash: Uint8Array;
  ciphertextDigest: Uint8Array;
};

export type RouterAbEd25519YaoExportCustodyEnvelopeV1 =
  | (RouterAbEd25519YaoExportCustodyEnvelopeFieldsV1 & {
      readonly kind: 'wallet_custody_seed_v1';
    })
  | (RouterAbEd25519YaoExportCustodyEnvelopeFieldsV1 & {
      readonly kind: 'ed25519_yao_client_root_v1';
    });

function buildRouterAbEd25519YaoExportAdmissionBodyV1(args: {
  protocol: RouterAbEd25519YaoExportAdmissionRequestV1;
  authorization: RouterAbEd25519YaoExportFreshAuthorizationV1;
}): Extract<RouterAbEd25519YaoExportTransportRequestV1, { kind: 'export_admit' }>['body'] {
  switch (args.authorization.kind) {
    case 'passkey':
      return {
        protocol: args.protocol,
        authorization: {
          kind: 'passkey',
          webauthnAuthentication:
            redactCredentialExtensionOutputs<WebAuthnAuthenticationCredential>(
              args.authorization.webauthnAuthentication,
            ),
        },
      };
    case 'email_otp_factor':
      return {
        protocol: args.protocol,
        authorization: {
          kind: 'email_otp_factor',
          providerSubjectId: args.authorization.providerSubjectId,
          walletAuthMethodId: args.authorization.walletAuthMethodId,
          ...(args.authorization.statement !== undefined
            ? {
                challengeId: args.authorization.challengeId,
                statement: args.authorization.statement,
              }
            : { challengeId: args.authorization.challengeId, otpCode: args.authorization.otpCode }),
        },
      };
    case 'voiceid_device':
      return {
        protocol: args.protocol,
        authorization: {
          kind: 'voiceid_device',
          walletAuthMethodId: args.authorization.walletAuthMethodId,
          assertion: args.authorization.assertion,
        },
      };
  }
}

type RouterAbEd25519YaoExportResultClientV1 =
  | { ok: true; artifact: RouterAbEd25519YaoExportArtifactV1 }
  | RouterAbEd25519YaoRegistrationFailureV1;

type RouterAbEd25519YaoRegistrationFailureV1 = {
  ok: false;
  message: string;
};

export type RouterAbEd25519YaoActiveClientMetadataV1 = {
  kind: typeof ROUTER_AB_ED25519_YAO_ACTIVE_CLIENT_KIND_V1;
  scope: RouterAbEd25519YaoRegistrationAdmissionRequestV1['scope'];
  applicationBinding: RouterAbEd25519YaoApplicationBindingFactsV1;
  participantIds: readonly [number, number];
  registeredPublicKey: Uint8Array;
  signingWorkerVerifyingShare: Uint8Array;
  stateEpoch: bigint;
  transcript: Uint8Array;
  activeCapabilityBinding: RouterAbEd25519YaoBytes32V1;
  materialActivation: MpcMaterialActivationRef;
};

type RouterAbEd25519YaoSealedLocalMaterialV1 = {
  kind: 'router_ab_ed25519_yao_sealed_local_material_v1';
  nonce: Uint8Array;
  ciphertext: Uint8Array;
};

type RouterAbEd25519YaoSealLocalMaterialInputV1 = {
  ownedPasskeyPrfFirst: Uint8Array;
  binding: Uint8Array;
  nonce: Uint8Array;
};

type RouterAbEd25519YaoImportLocalMaterialInputV1 = {
  ownedPasskeyPrfFirst: Uint8Array;
  binding: Uint8Array;
  sealed: RouterAbEd25519YaoSealedLocalMaterialV1;
  metadata: RouterAbEd25519YaoActiveClientMetadataV1;
};

type RouterAbEd25519YaoImportLinkedMaterialInputV1 = {
  ownedClientScalarShare: Uint8Array;
  publicReceipt: RouterAbEd25519YaoActivationPublicReceiptV1;
  metadata: RouterAbEd25519YaoActiveClientMetadataV1;
};

/**
 * Opening the wallet's continuity cache with any enrolled factor.
 *
 * Carries no `binding`, unlike the per-factor inputs above. The seal binding
 * is rebuilt inside wasm from the record's own fields, because it is both
 * HKDF input and AEAD associated data — a caller that assembled it even
 * slightly differently would hold a record that never opens, and the failure
 * would read as a bad factor rather than a bad binding.
 *
 * The factor secret is whatever opened the custody envelope: `PRF.first`, or
 * the Email OTP factor key. Which one is immaterial here, and that is the
 * point of sealing the cache under the custody seed.
 */
type RouterAbEd25519YaoOpenCustodyCacheInputV1 = {
  ownedFactorSecret: Uint8Array;
  /** The custody envelope, as stored, and its sealed seed. */
  envelope: {
    bindingJson: string;
    nonce: Uint8Array;
    ciphertext: Uint8Array;
    aadHash: Uint8Array;
    ciphertextDigest: Uint8Array;
  };
  applicationBindingDigest: Uint8Array;
  sealed: RouterAbEd25519YaoSealedLocalMaterialV1;
  metadata: RouterAbEd25519YaoActiveClientMetadataV1;
};

/**
 * Re-binds a cache record from an older SigningWorker state epoch. `metadata`
 * describes the current epoch and the server's verifying share; the record is
 * opened at `oldStateEpoch`.
 */
type RouterAbEd25519YaoRebindCustodyCacheInputV1 = RouterAbEd25519YaoOpenCustodyCacheInputV1 & {
  oldStateEpoch: bigint;
};

export type RouterAbEd25519YaoReboundCustodyCacheV1 = {
  activeClient: RouterAbEd25519YaoSealableActiveClientV1;
  /** The record sealed at the new epoch; persist it in place of the old one. */
  sealed: { nonceB64u: string; ciphertextB64u: string };
};

export type RouterAbEd25519YaoClientSigningInputV1 = {
  admittedDigest: Uint8Array;
  signingWorkerCommitments: Readonly<{ hiding: string; binding: string }>;
  signingWorkerVerifyingShare: Uint8Array;
};

export type RouterAbEd25519YaoClientSigningShareV1 = {
  clientCommitments: Readonly<{ hiding: string; binding: string }>;
  clientVerifyingShare: Uint8Array;
  clientSignatureShareB64u: string;
};

type RouterAbEd25519YaoHttpAuthorizationV1 =
  | { readonly kind: 'bearer'; readonly value: string }
  | { readonly kind: 'recovery_challenge'; readonly challengeId: string }
  | { readonly kind: 'cookies' };

export type RouterAbEd25519YaoHttpTransportConfigV1 = {
  readonly routerOrigin: string;
  readonly routing: WalletSessionHome | { readonly kind: 'discovery' };
  readonly authorization: RouterAbEd25519YaoHttpAuthorizationV1;
  readonly fetch: typeof fetch;
  readonly traceContext?: RouterAbTraceContextV1;
};

type ParsedHttpTransportConfigV1 = {
  readonly routerOrigin: string;
  readonly routing: WalletSessionHome | { readonly kind: 'discovery' };
  readonly authorization: RouterAbEd25519YaoHttpAuthorizationV1;
  readonly fetch: typeof fetch;
  readonly traceContext: RouterAbTraceContextV1;
};

type RouterAbEd25519YaoActiveClientLifecycleV1 =
  | { kind: 'active'; activated: WasmActivatedClientV1 }
  | { kind: 'disposed'; activated?: never };

export type RouterAbEd25519YaoActiveClientStatusV1 = { kind: 'active' } | { kind: 'disposed' };

export interface RouterAbEd25519YaoActiveClientV1 {
  createSigningShare(
    input: RouterAbEd25519YaoClientSigningInputV1,
  ): Promise<RouterAbEd25519YaoClientSigningShareV1>;
  metadata(): RouterAbEd25519YaoActiveClientMetadataV1;
  status(): RouterAbEd25519YaoActiveClientStatusV1;
  dispose(): void;
}

export interface RouterAbEd25519YaoSealableActiveClientV1 extends RouterAbEd25519YaoActiveClientV1 {
  sealLocalMaterial(
    input: RouterAbEd25519YaoSealLocalMaterialInputV1,
  ): RouterAbEd25519YaoSealedLocalMaterialV1;
}

const ACTIVE_CLIENT_CONSTRUCTION = Symbol('router-ab-ed25519-yao-active-client-construction');

type RouterAbEd25519YaoActiveClientConstructionV1 = {
  [ACTIVE_CLIENT_CONSTRUCTION]: true;
  metadata: RouterAbEd25519YaoActiveClientMetadataV1;
  activated: WasmActivatedClientV1;
};

function requireBytes32(value: Uint8Array, label: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new Error(`${label} must contain 32 bytes`);
  }
  return value;
}

type RouterAbEd25519YaoPasskeyExportSeedInputV1 = {
  request: RouterAbEd25519YaoExportAdmissionRequestV1;
  transport: RouterAbEd25519YaoExportTransportV1;
  authorization: Extract<RouterAbEd25519YaoExportFreshAuthorizationV1, { kind: 'passkey' }>;
  custodyEnvelope: RouterAbEd25519YaoExportCustodyEnvelopeV1;
  resolveCustodyEnvelope?: never;
};

type RouterAbEd25519YaoEmailOtpExportSeedInputV1 = {
  request: RouterAbEd25519YaoExportAdmissionRequestV1;
  transport: RouterAbEd25519YaoExportTransportV1;
  authorization: Extract<
    RouterAbEd25519YaoExportFreshAuthorizationV1,
    { kind: 'email_otp_factor' }
  >;
  custodyEnvelope?: never;
  resolveCustodyEnvelope: (
    factorRelease: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1,
  ) => Promise<RouterAbEd25519YaoExportCustodyEnvelopeV1>;
};

type RouterAbEd25519YaoVoiceIdExportSeedInputV1 = {
  request: RouterAbEd25519YaoExportAdmissionRequestV1;
  transport: RouterAbEd25519YaoExportTransportV1;
  authorization: Extract<RouterAbEd25519YaoExportFreshAuthorizationV1, { kind: 'voiceid_device' }>;
  custodyEnvelope?: never;
  /** Opens the VoiceID seed envelope that the admission released after the voice check. */
  resolveCustodyEnvelope: (
    releasedEnvelope: unknown,
  ) => Promise<RouterAbEd25519YaoExportCustodyEnvelopeV1>;
};

export type RouterAbEd25519YaoExportSeedInputV1 =
  | RouterAbEd25519YaoPasskeyExportSeedInputV1
  | RouterAbEd25519YaoEmailOtpExportSeedInputV1
  | RouterAbEd25519YaoVoiceIdExportSeedInputV1;

function isVoiceIdExportSeedInput(
  input: RouterAbEd25519YaoExportSeedInputV1,
): input is RouterAbEd25519YaoVoiceIdExportSeedInputV1 {
  return input.authorization.kind === 'voiceid_device';
}

function isPasskeyExportSeedInput(
  input: RouterAbEd25519YaoExportSeedInputV1,
): input is RouterAbEd25519YaoPasskeyExportSeedInputV1 {
  return input.authorization.kind === 'passkey';
}

type WasmExportSessionV1 =
  | WasmWalletCustodySeedExportSessionV1
  | WasmEd25519YaoClientRootExportSessionV1;

type WasmExportSessionConstructorV1 =
  | typeof WasmWalletCustodySeedExportSessionV1
  | typeof WasmEd25519YaoClientRootExportSessionV1;

function exportSessionConstructorForCustodyEnvelopeV1(envelope: {
  readonly kind: RouterAbEd25519YaoExportCustodyEnvelopeV1['kind'];
}): WasmExportSessionConstructorV1 {
  switch (envelope.kind) {
    case 'wallet_custody_seed_v1':
      return WasmWalletCustodySeedExportSessionV1;
    case 'ed25519_yao_client_root_v1':
      return WasmEd25519YaoClientRootExportSessionV1;
    default:
      return assertNever(envelope.kind);
  }
}

function createExportSession(args: {
  admission: unknown;
  applicationBinding: RouterAbEd25519YaoApplicationBindingFactsV1;
  participantIds: readonly [number, number];
  custodyEnvelope: RouterAbEd25519YaoExportCustodyEnvelopeV1;
  entropy: RouterAbEd25519YaoActivationEntropyV1;
}): WasmExportSessionV1 {
  const common = [
    JSON.stringify(args.admission),
    JSON.stringify(args.applicationBinding),
    args.participantIds[0],
    args.participantIds[1],
    args.custodyEnvelope.factorSecret,
    args.custodyEnvelope.bindingJson,
    args.custodyEnvelope.nonce,
    args.custodyEnvelope.ciphertext,
    args.custodyEnvelope.aadHash,
    args.custodyEnvelope.ciphertextDigest,
    args.entropy.recipientKeyMaterial,
    args.entropy.deriverASealSeed,
    args.entropy.deriverBSealSeed,
  ] as const;
  const ExportSession = exportSessionConstructorForCustodyEnvelopeV1(args.custodyEnvelope);
  return new ExportSession(...common);
}

type RouterAbEd25519YaoExportAdmissionEnvelopeV1 =
  | {
      readonly kind: 'protocol_only';
      readonly protocol: RouterAbEd25519YaoExportAdmissionReceiptV1;
    }
  | {
      readonly kind: 'protocol_with_factor_release';
      readonly protocol: RouterAbEd25519YaoExportAdmissionReceiptV1;
      readonly factorRelease: RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 | null;
    }
  | {
      readonly kind: 'protocol_with_voiceid_envelope';
      readonly protocol: RouterAbEd25519YaoExportAdmissionReceiptV1;
      readonly voiceIdCustodyEnvelope: unknown;
    };

function parseRouterAbEd25519YaoClientEmailOtpFactorReleaseV1(
  value: unknown,
): RouterAbEd25519YaoExportEmailOtpFactorReleaseV1 | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const fields = Object.keys(value);
  if (
    fields.length !== 4 ||
    !['kind', 'challengeId', 'loginGrant', 'expiresAtMs'].every((field) =>
      fields.includes(field),
    ) ||
    Reflect.get(value, 'kind') !== 'email_otp_login_grant'
  ) {
    return null;
  }
  const challengeId = Reflect.get(value, 'challengeId');
  const loginGrant = Reflect.get(value, 'loginGrant');
  const expiresAtMs = Reflect.get(value, 'expiresAtMs');
  if (
    typeof challengeId !== 'string' ||
    challengeId.trim().length === 0 ||
    typeof loginGrant !== 'string' ||
    loginGrant.trim().length === 0 ||
    typeof expiresAtMs !== 'number' ||
    !Number.isSafeInteger(expiresAtMs) ||
    expiresAtMs <= 0
  ) {
    return null;
  }
  return {
    kind: 'email_otp_login_grant',
    challengeId,
    loginGrant,
  };
}

function parseRouterAbEd25519YaoClientExportAdmissionEnvelopeV1(
  value: unknown,
): RouterAbEd25519YaoExportAdmissionEnvelopeV1 {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Router export admission response must be an object');
  }
  const fields = Object.keys(value);
  const protocolOnly = fields.length === 1 && fields[0] === 'protocol';
  const protocolWithFactorRelease =
    fields.length === 2 && fields.includes('protocol') && fields.includes('factorRelease');
  const protocolWithVoiceIdEnvelope =
    fields.length === 2 && fields.includes('protocol') && fields.includes('voiceIdCustodyEnvelope');
  if (!protocolOnly && !protocolWithFactorRelease && !protocolWithVoiceIdEnvelope) {
    throw new Error('Router export admission response contains unexpected fields');
  }
  const admission = parseRouterAbEd25519YaoExportAdmissionReceiptV1(Reflect.get(value, 'protocol'));
  if (!admission.ok) throw new Error(admission.message);
  if (protocolOnly) {
    return { kind: 'protocol_only', protocol: admission.value };
  }
  if (protocolWithVoiceIdEnvelope) {
    return {
      kind: 'protocol_with_voiceid_envelope',
      protocol: admission.value,
      voiceIdCustodyEnvelope: Reflect.get(value, 'voiceIdCustodyEnvelope'),
    };
  }
  return {
    kind: 'protocol_with_factor_release',
    protocol: admission.value,
    factorRelease: parseRouterAbEd25519YaoClientEmailOtpFactorReleaseV1(
      Reflect.get(value, 'factorRelease'),
    ),
  };
}

type RouterAbEd25519YaoActivationEntropyV1 = {
  recipientKeyMaterial: Uint8Array;
  deriverASealSeed: Uint8Array;
  deriverBSealSeed: Uint8Array;
};

function createRouterAbEd25519YaoActivationEntropyV1(): RouterAbEd25519YaoActivationEntropyV1 {
  return {
    recipientKeyMaterial: randomNonzeroBytes32(),
    deriverASealSeed: randomNonzeroBytes32(),
    deriverBSealSeed: randomNonzeroBytes32(),
  };
}

function zeroizeRouterAbEd25519YaoActivationEntropyV1(
  entropy: RouterAbEd25519YaoActivationEntropyV1,
): void {
  entropy.recipientKeyMaterial.fill(0);
  entropy.deriverASealSeed.fill(0);
  entropy.deriverBSealSeed.fill(0);
}

function equalBytes(
  left: Uint8Array | readonly number[],
  right: Uint8Array | readonly number[],
): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

function assertNever(value: never): never {
  throw new Error(`Unhandled Ed25519 Yao Client lifecycle: ${String(value)}`);
}

function requireActiveRegistration(
  lifecycle: RouterAbEd25519YaoActiveClientLifecycleV1,
): WasmActivatedClientV1 {
  switch (lifecycle.kind) {
    case 'active':
      return lifecycle.activated;
    case 'disposed':
      throw new Error('Ed25519 Yao Client state is disposed');
    default:
      return assertNever(lifecycle);
  }
}

function randomNonzeroBytes32(): Uint8Array {
  const output = new Uint8Array(32);
  do {
    globalThis.crypto.getRandomValues(output);
  } while (output.every(isZeroByte));
  return output;
}

function isZeroByte(byte: number): boolean {
  return byte === 0;
}

function parseRouterAbEd25519YaoClientCommitmentsV1(
  value: string,
): Readonly<{ hiding: string; binding: string }> {
  const parsed: unknown = JSON.parse(value);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Client commitments must be an object');
  }
  const fields = Object.keys(parsed);
  if (fields.length !== 2 || !fields.includes('hiding') || !fields.includes('binding')) {
    throw new Error('Client commitments contain unexpected fields');
  }
  const hiding = Reflect.get(parsed, 'hiding');
  const binding = Reflect.get(parsed, 'binding');
  if (typeof hiding !== 'string' || typeof binding !== 'string') {
    throw new Error('Client commitments must contain hiding and binding strings');
  }
  return { hiding, binding };
}

function exportAdmissionMatchesRequest(
  request: RouterAbEd25519YaoExportAdmissionRequestV1,
  receipt: RouterAbEd25519YaoExportAdmissionReceiptV1,
): boolean {
  const lifecycle = receipt.binding.ceremony.lifecycle;
  return (
    lifecycle.lifecycle_id === request.scope.lifecycle_id &&
    lifecycle.root_share_epoch === request.scope.root_share_epoch &&
    lifecycle.account_id === request.scope.account_id &&
    lifecycle.session_id === request.scope.threshold_session_id &&
    lifecycle.signer_set_id === request.scope.signer_set_id &&
    lifecycle.selected_server_id === request.scope.signing_worker_id &&
    sameRouterAbMpcMaterialActivationRef(
      receipt.binding.ceremony.material_activation,
      request.scope.material_activation,
    ) &&
    receipt.binding.state_epoch === request.state_epoch &&
    equalBytes(receipt.binding.registered_public_key, request.registered_public_key) &&
    equalBytes(receipt.binding.runtime_policy_binding, request.runtime_policy_binding) &&
    equalBytes(receipt.binding.authorization_digest, request.authorization.authorization_digest)
  );
}

function parseRouterAbEd25519YaoClientExportArtifactV1(
  value: string,
): RouterAbEd25519YaoExportArtifactV1 {
  const parsed: unknown = JSON.parse(value);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Ed25519 Yao export artifact must be an object');
  }
  const keys = Object.keys(parsed).sort();
  const expectedKeys = ['artifactKind', 'privateKey', 'publicKey'];
  if (
    keys.length !== expectedKeys.length ||
    keys.some((key, index) => key !== expectedKeys[index])
  ) {
    throw new Error('Ed25519 Yao export artifact contains unexpected fields');
  }
  if (
    Reflect.get(parsed, 'artifactKind') !== 'near-ed25519-seed-v1' ||
    typeof Reflect.get(parsed, 'publicKey') !== 'string' ||
    typeof Reflect.get(parsed, 'privateKey') !== 'string' ||
    !String(Reflect.get(parsed, 'publicKey')).startsWith('ed25519:') ||
    !String(Reflect.get(parsed, 'privateKey')).startsWith('ed25519:')
  ) {
    throw new Error('Ed25519 Yao export artifact is invalid');
  }
  const publicKey = Reflect.get(parsed, 'publicKey');
  const privateKey = Reflect.get(parsed, 'privateKey');
  if (typeof publicKey !== 'string' || typeof privateKey !== 'string') {
    throw new Error('Ed25519 Yao export artifact is invalid');
  }
  return {
    artifactKind: 'near-ed25519-seed-v1',
    publicKey,
    privateKey,
  };
}

function parseHttpTransportConfig(
  config: RouterAbEd25519YaoHttpTransportConfigV1,
): ParsedHttpTransportConfigV1 {
  const origin = new URL(config.routerOrigin);
  if ((origin.protocol !== 'http:' && origin.protocol !== 'https:') || origin.pathname !== '/') {
    throw new Error('Router origin must be an HTTP origin without a path');
  }
  if (origin.search || origin.hash) throw new Error('Router origin must not contain query or hash');
  if (typeof config.fetch !== 'function') throw new Error('Router fetch is required');
  switch (config.authorization.kind) {
    case 'bearer':
      if (!config.authorization.value.trim()) {
        throw new Error('Router bearer authorization is required');
      }
      break;
    case 'recovery_challenge':
      if (!config.authorization.challengeId.trim()) {
        throw new Error('Router recovery challenge ID is required');
      }
      break;
    case 'cookies':
      break;
  }
  return {
    routerOrigin: origin.origin,
    routing: config.routing,
    authorization: config.authorization,
    fetch: config.fetch,
    traceContext: resolveHttpTraceContext(config.traceContext),
  };
}

function resolveHttpTraceContext(
  traceContext: RouterAbTraceContextV1 | undefined,
): RouterAbTraceContextV1 {
  if (!traceContext) return createRouterAbTraceContextV1();
  if (traceContext.kind !== 'router_ab_trace_context_v1') {
    throw new Error('Router trace context kind is invalid');
  }
  const parsed = parseRouterAbTraceContextV1(traceContext.value);
  if (!parsed.ok) throw new Error(parsed.message);
  return parsed.value;
}

async function parseHttpResponse(
  response: Response,
): Promise<RouterAbEd25519YaoRegistrationTransportResultV1> {
  const rawServerTiming = response.headers.get('Server-Timing');
  let value: unknown;
  try {
    value = await response.json();
  } catch (error) {
    return {
      ok: false,
      message: error instanceof Error ? error.message : String(error),
    };
  }
  if (response.ok) {
    const serverTiming = rawServerTiming || resourceServerTiming(response.url);
    return { ok: true, value, ...(serverTiming ? { serverTiming } : {}) };
  }
  const code = asRecord(value)?.code;
  return {
    ok: false,
    message: JSON.stringify(value),
    ...(typeof code === 'string' ? { code } : {}),
  };
}

function resourceServerTiming(responseUrl: string): string | null {
  // Dedicated workers may expose cross-origin metrics through Resource Timing
  // even when their Fetch header list omits Server-Timing.
  if (
    !responseUrl ||
    typeof performance === 'undefined' ||
    typeof performance.getEntriesByName !== 'function'
  ) {
    return null;
  }
  const entries = performance.getEntriesByName(responseUrl, 'resource');
  for (let index = entries.length - 1; index >= 0; index -= 1) {
    const entry = entries[index];
    if (!entry || entry.entryType !== 'resource') continue;
    const serialized = serializePerformanceServerTiming(Reflect.get(entry, 'serverTiming'));
    if (serialized) return serialized;
  }
  return null;
}

function serializePerformanceServerTiming(value: unknown): string | null {
  if (!Array.isArray(value)) return null;
  const serialized: string[] = [];
  for (const rawMetric of value) {
    if (typeof rawMetric !== 'object' || rawMetric === null) continue;
    const name = String(Reflect.get(rawMetric, 'name') || '').trim();
    const duration = Number(Reflect.get(rawMetric, 'duration'));
    if (!/^[a-z0-9_]+$/.test(name)) continue;
    if (!Number.isFinite(duration) || duration < 0) continue;
    serialized.push(`${name};dur=${duration}`);
  }
  return serialized.length > 0 ? serialized.join(', ') : null;
}

export class RouterAbEd25519YaoHttpActivationTransportV1
  implements
    RouterAbEd25519YaoRegistrationAdmissionTransportV1,
    RouterAbEd25519YaoRecoveryTransportV1,
    RouterAbEd25519YaoExportTransportV1
{
  private readonly config: ParsedHttpTransportConfigV1;

  constructor(config: RouterAbEd25519YaoHttpTransportConfigV1) {
    this.config = parseHttpTransportConfig(config);
  }

  async send(
    request:
      | RouterAbEd25519YaoRegistrationAdmissionTransportRequestV1
      | RouterAbEd25519YaoRecoveryTransportRequestV1
      | RouterAbEd25519YaoExportTransportRequestV1,
  ): Promise<RouterAbEd25519YaoRegistrationTransportResultV1> {
    let response: Response;
    try {
      const isExportRequest = request.kind === 'export_admit' || request.kind === 'export_execute';
      const bearerAuthorization =
        !isExportRequest && this.config.authorization.kind === 'bearer'
          ? this.config.authorization.value
          : null;
      const recoveryChallengeId =
        request.kind === 'recovery_admit' && this.config.authorization.kind === 'recovery_challenge'
          ? this.config.authorization.challengeId
          : null;
      const usesCookies = this.config.authorization.kind === 'cookies';
      response = await this.config.fetch.call(
        globalThis,
        new URL(request.path, this.config.routerOrigin),
        {
          method: 'POST',
          headers: {
            ...yaoRoutingHeaders(this.config.routing),
            ...(bearerAuthorization ? { authorization: bearerAuthorization } : {}),
            ...(recoveryChallengeId
              ? {
                  [ROUTER_AB_ED25519_YAO_RECOVERY_CHALLENGE_ID_HEADER_V1]: recoveryChallengeId,
                }
              : {}),
            'content-type': 'application/json',
            [ROUTER_AB_TRACE_ID_HEADER_V1]: this.config.traceContext.value,
          },
          credentials: usesCookies ? 'include' : 'omit',
          body: JSON.stringify(request.body),
        },
      );
    } catch (error) {
      return {
        ok: false,
        message: error instanceof Error ? error.message : String(error),
      };
    }
    return parseHttpResponse(response);
  }
}

class WasmRouterAbEd25519YaoActiveClientV1 implements RouterAbEd25519YaoSealableActiveClientV1 {
  private readonly activeMetadata: RouterAbEd25519YaoActiveClientMetadataV1;
  private lifecycle: RouterAbEd25519YaoActiveClientLifecycleV1;

  constructor(args: RouterAbEd25519YaoActiveClientConstructionV1) {
    if (args[ACTIVE_CLIENT_CONSTRUCTION] !== true) {
      throw new Error('Ed25519 Yao Client state requires verified WASM completion');
    }
    this.activeMetadata = {
      kind: args.metadata.kind,
      scope: {
        lifecycle_id: args.metadata.scope.lifecycle_id,
        root_share_epoch: args.metadata.scope.root_share_epoch,
        account_id: args.metadata.scope.account_id,
        threshold_session_id: args.metadata.scope.threshold_session_id,
        signer_set_id: args.metadata.scope.signer_set_id,
        signing_worker_id: args.metadata.scope.signing_worker_id,
        material_activation: args.metadata.scope.material_activation,
      },
      applicationBinding: {
        wallet_id: args.metadata.applicationBinding.wallet_id,
        near_ed25519_signing_key_id: args.metadata.applicationBinding.near_ed25519_signing_key_id,
        signing_root_id: args.metadata.applicationBinding.signing_root_id,
        key_creation_signer_slot: args.metadata.applicationBinding.key_creation_signer_slot,
      },
      participantIds: [args.metadata.participantIds[0], args.metadata.participantIds[1]],
      registeredPublicKey: args.metadata.registeredPublicKey.slice(),
      signingWorkerVerifyingShare: args.metadata.signingWorkerVerifyingShare.slice(),
      stateEpoch: args.metadata.stateEpoch,
      transcript: args.metadata.transcript.slice(),
      activeCapabilityBinding: [...args.metadata.activeCapabilityBinding],
      materialActivation: args.metadata.materialActivation,
    };
    this.lifecycle = {
      kind: 'active',
      activated: args.activated,
    };
  }

  sealLocalMaterial(
    input: RouterAbEd25519YaoSealLocalMaterialInputV1,
  ): RouterAbEd25519YaoSealedLocalMaterialV1 {
    const activated = requireActiveRegistration(this.lifecycle);
    try {
      return {
        kind: 'router_ab_ed25519_yao_sealed_local_material_v1',
        nonce: input.nonce.slice(),
        ciphertext: activated.seal_local_material(
          requireBytes32(input.ownedPasskeyPrfFirst, 'passkey PRF.first'),
          input.binding,
          input.nonce,
        ),
      };
    } finally {
      input.ownedPasskeyPrfFirst.fill(0);
    }
  }

  async createSigningShare(
    input: RouterAbEd25519YaoClientSigningInputV1,
  ): Promise<RouterAbEd25519YaoClientSigningShareV1> {
    const activated = requireActiveRegistration(this.lifecycle);
    const admittedDigest = requireBytes32(input.admittedDigest, 'admitted digest');
    const signingWorkerVerifyingShare = requireBytes32(
      input.signingWorkerVerifyingShare,
      'SigningWorker verifying share',
    );
    if (!equalBytes(signingWorkerVerifyingShare, this.activeMetadata.signingWorkerVerifyingShare)) {
      throw new Error('SigningWorker verifying share does not match activated Client state');
    }
    const output = activated.create_signing_share(
      this.activeMetadata.participantIds[0],
      this.activeMetadata.participantIds[1],
      admittedDigest,
      JSON.stringify(input.signingWorkerCommitments),
      signingWorkerVerifyingShare,
    );
    try {
      return {
        clientCommitments: parseRouterAbEd25519YaoClientCommitmentsV1(
          output.client_commitments_json(),
        ),
        clientVerifyingShare: output.client_verifying_share(),
        clientSignatureShareB64u: output.client_signature_share_b64u(),
      };
    } finally {
      output.free();
    }
  }

  metadata(): RouterAbEd25519YaoActiveClientMetadataV1 {
    return {
      kind: this.activeMetadata.kind,
      scope: {
        lifecycle_id: this.activeMetadata.scope.lifecycle_id,
        root_share_epoch: this.activeMetadata.scope.root_share_epoch,
        account_id: this.activeMetadata.scope.account_id,
        threshold_session_id: this.activeMetadata.scope.threshold_session_id,
        signer_set_id: this.activeMetadata.scope.signer_set_id,
        signing_worker_id: this.activeMetadata.scope.signing_worker_id,
        material_activation: this.activeMetadata.scope.material_activation,
      },
      applicationBinding: {
        wallet_id: this.activeMetadata.applicationBinding.wallet_id,
        near_ed25519_signing_key_id:
          this.activeMetadata.applicationBinding.near_ed25519_signing_key_id,
        signing_root_id: this.activeMetadata.applicationBinding.signing_root_id,
        key_creation_signer_slot: this.activeMetadata.applicationBinding.key_creation_signer_slot,
      },
      participantIds: [
        this.activeMetadata.participantIds[0],
        this.activeMetadata.participantIds[1],
      ],
      registeredPublicKey: this.activeMetadata.registeredPublicKey.slice(),
      signingWorkerVerifyingShare: this.activeMetadata.signingWorkerVerifyingShare.slice(),
      stateEpoch: this.activeMetadata.stateEpoch,
      transcript: this.activeMetadata.transcript.slice(),
      activeCapabilityBinding: [...this.activeMetadata.activeCapabilityBinding],
      materialActivation: this.activeMetadata.materialActivation,
    };
  }

  status(): RouterAbEd25519YaoActiveClientStatusV1 {
    switch (this.lifecycle.kind) {
      case 'active':
        return { kind: 'active' };
      case 'disposed':
        return { kind: 'disposed' };
      default:
        return assertNever(this.lifecycle);
    }
  }

  dispose(): void {
    switch (this.lifecycle.kind) {
      case 'active': {
        const activated = this.lifecycle.activated;
        this.lifecycle = { kind: 'disposed' };
        activated.free();
        return;
      }
      case 'disposed':
        return;
      default:
        return assertNever(this.lifecycle);
    }
  }
}

function importVerifiedActiveClient(
  input: RouterAbEd25519YaoImportLocalMaterialInputV1,
): WasmRouterAbEd25519YaoActiveClientV1 {
  let activated: WasmActivatedClientV1 | null = null;
  try {
    activated = WasmActivatedClientV1.import_local_material(
      requireBytes32(input.ownedPasskeyPrfFirst, 'passkey PRF.first'),
      input.binding,
      input.sealed.nonce,
      input.sealed.ciphertext,
      input.metadata.registeredPublicKey,
      input.metadata.stateEpoch,
      input.metadata.participantIds[0],
      input.metadata.participantIds[1],
      input.metadata.signingWorkerVerifyingShare,
    );
    return new WasmRouterAbEd25519YaoActiveClientV1({
      [ACTIVE_CLIENT_CONSTRUCTION]: true,
      metadata: input.metadata,
      activated,
    });
  } catch (error) {
    activated?.free();
    throw error;
  } finally {
    input.ownedPasskeyPrfFirst.fill(0);
  }
}

function importVerifiedLinkedActiveClient(
  input: RouterAbEd25519YaoImportLinkedMaterialInputV1,
): WasmRouterAbEd25519YaoActiveClientV1 {
  let activated: WasmActivatedClientV1 | null = null;
  try {
    activated = WasmActivatedClientV1.import_linked_material(
      requireBytes32(input.ownedClientScalarShare, 'linked-device Ed25519 Client share'),
      input.metadata.participantIds[0],
      input.metadata.participantIds[1],
      JSON.stringify(input.publicReceipt),
    );
    if (
      activated.state_epoch() !== input.metadata.stateEpoch ||
      !equalBytes(activated.registered_public_key(), input.metadata.registeredPublicKey) ||
      !equalBytes(
        input.publicReceipt.signing_worker_verifying_share,
        input.metadata.signingWorkerVerifyingShare,
      )
    ) {
      throw new Error('linked-device Ed25519 material metadata does not match its receipt');
    }
    return new WasmRouterAbEd25519YaoActiveClientV1({
      [ACTIVE_CLIENT_CONSTRUCTION]: true,
      metadata: input.metadata,
      activated,
    });
  } catch (error) {
    activated?.free();
    throw error;
  } finally {
    input.ownedClientScalarShare.fill(0);
  }
}

/**
 * Opens a cache record sealed at `recordStateEpoch` for the epoch in
 * `metadata`. An older record is re-bound in wasm and its new sealed bytes are
 * returned for the caller to persist.
 */
function openVerifiedCustodyCache(
  input: RouterAbEd25519YaoOpenCustodyCacheInputV1,
  recordStateEpoch: bigint,
): RouterAbEd25519YaoReboundCustodyCacheV1 | RouterAbEd25519YaoSealableActiveClientV1 {
  let activated: WasmActivatedClientV1 | null = null;
  const rebindNonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  try {
    const opened = openWalletCustodyEd25519MaterialV1(
      input.ownedFactorSecret,
      input.envelope.bindingJson,
      input.envelope.nonce,
      input.envelope.ciphertext,
      input.envelope.aadHash,
      input.envelope.ciphertextDigest,
      input.applicationBindingDigest,
      input.metadata.registeredPublicKey,
      input.metadata.participantIds[0],
      input.metadata.participantIds[1],
      input.metadata.signingWorkerVerifyingShare,
      recordStateEpoch,
      input.sealed.nonce,
      input.sealed.ciphertext,
      input.metadata.stateEpoch,
      rebindNonce,
    );
    let reboundCiphertext: Uint8Array | undefined;
    try {
      reboundCiphertext = opened.rebound_ciphertext();
      activated = opened.take_client();
    } finally {
      opened.free();
    }
    const activeClient = new WasmRouterAbEd25519YaoActiveClientV1({
      [ACTIVE_CLIENT_CONSTRUCTION]: true,
      metadata: input.metadata,
      activated,
    });
    if (!reboundCiphertext) return activeClient;
    return {
      activeClient,
      sealed: {
        nonceB64u: base64UrlEncode(rebindNonce),
        ciphertextB64u: base64UrlEncode(reboundCiphertext),
      },
    };
  } catch (error) {
    activated?.free();
    throw error;
  } finally {
    /* Zeroed on every path, like the per-factor importers. The factor secret
       opened the custody envelope moments ago; leaving it in a live buffer
       would outlast the one call it was needed for. */
    input.ownedFactorSecret.fill(0);
  }
}

let yaoClientInitialization: ReturnType<typeof initializeYaoClientWasm> | null = null;

function resetYaoClientInitialization(error: unknown): never {
  yaoClientInitialization = null;
  throw error;
}

export class RouterAbEd25519YaoClientV1 {
  private constructor() {}

  static async initializeBundled(): Promise<RouterAbEd25519YaoClientV1> {
    yaoClientInitialization ??= initializeYaoClientWasm().catch(resetYaoClientInitialization);
    await yaoClientInitialization;
    return new RouterAbEd25519YaoClientV1();
  }

  importLocalMaterial(
    input: RouterAbEd25519YaoImportLocalMaterialInputV1,
  ): RouterAbEd25519YaoActiveClientV1 {
    return importVerifiedActiveClient(input);
  }

  importLinkedMaterial(
    input: RouterAbEd25519YaoImportLinkedMaterialInputV1,
  ): RouterAbEd25519YaoActiveClientV1 {
    return importVerifiedLinkedActiveClient(input);
  }

  /**
   * Opens the wallet continuity cache with any factor that opens its custody
   * envelope — the read side cold and warm unlock share.
   */
  openCustodyCache(
    input: RouterAbEd25519YaoOpenCustodyCacheInputV1,
  ): RouterAbEd25519YaoSealableActiveClientV1 {
    const opened = openVerifiedCustodyCache(input, input.metadata.stateEpoch);
    if ('sealed' in opened) throw new Error('a current custody cache record was re-bound');
    return opened;
  }

  /**
   * Re-binds a continuity cache record from an older state epoch to the
   * server's current one. A recovery keeps the shares, so the record still
   * holds the current share; the wasm side checks it against the current
   * SigningWorker verifying share before it seals the new record.
   */
  rebindCustodyCache(
    input: RouterAbEd25519YaoRebindCustodyCacheInputV1,
  ): RouterAbEd25519YaoReboundCustodyCacheV1 {
    const opened = openVerifiedCustodyCache(input, input.oldStateEpoch);
    if (!('sealed' in opened)) throw new Error('an older custody cache record was not re-bound');
    return opened;
  }

  async exportSeed(
    args: RouterAbEd25519YaoExportSeedInputV1,
  ): Promise<RouterAbEd25519YaoExportResultClientV1> {
    const admissionResponse = await args.transport.send({
      kind: 'export_admit',
      path: ROUTER_AB_ED25519_YAO_EXPORT_ADMISSION_PATH_V1,
      body: buildRouterAbEd25519YaoExportAdmissionBodyV1({
        protocol: args.request,
        authorization: args.authorization,
      }),
    });
    if (!admissionResponse.ok) {
      return admissionResponse;
    }
    let admissionEnvelope: RouterAbEd25519YaoExportAdmissionEnvelopeV1;
    try {
      admissionEnvelope = parseRouterAbEd25519YaoClientExportAdmissionEnvelopeV1(
        admissionResponse.value,
      );
    } catch (error: unknown) {
      return {
        ok: false,
        message: error instanceof Error ? error.message : String(error),
      };
    }
    if (!exportAdmissionMatchesRequest(args.request, admissionEnvelope.protocol)) {
      return {
        ok: false,
        message: 'Router export admission does not match the requested exact capability',
      };
    }

    let custodyEnvelope: RouterAbEd25519YaoExportCustodyEnvelopeV1;
    if (isVoiceIdExportSeedInput(args)) {
      if (admissionEnvelope.kind !== 'protocol_with_voiceid_envelope') {
        return {
          ok: false,
          message: 'VoiceID export admission did not return the VoiceID custody envelope',
        };
      }
      try {
        custodyEnvelope = await args.resolveCustodyEnvelope(
          admissionEnvelope.voiceIdCustodyEnvelope,
        );
      } catch (error) {
        return {
          ok: false,
          message: error instanceof Error ? error.message : String(error),
        };
      }
    } else if (isPasskeyExportSeedInput(args)) {
      if (admissionEnvelope.kind !== 'protocol_only') {
        return {
          ok: false,
          message: 'Passkey export admission returned an Email OTP factor release',
        };
      }
      custodyEnvelope = args.custodyEnvelope;
    } else {
      if (admissionEnvelope.kind !== 'protocol_with_factor_release') {
        return {
          ok: false,
          message: 'Email OTP export admission did not return the matching factor release',
        };
      }
      const factorRelease = admissionEnvelope.factorRelease;
      if (!factorRelease || factorRelease.challengeId !== args.authorization.challengeId) {
        return {
          ok: false,
          message: 'Email OTP export admission did not return the matching factor release',
        };
      }
      try {
        custodyEnvelope = await args.resolveCustodyEnvelope(factorRelease);
      } catch (error) {
        return {
          ok: false,
          message: error instanceof Error ? error.message : String(error),
        };
      }
    }

    const entropy = createRouterAbEd25519YaoActivationEntropyV1();
    let session: WasmExportSessionV1;
    try {
      session = createExportSession({
        admission: admissionEnvelope.protocol,
        applicationBinding: args.request.application_binding,
        participantIds: args.request.participant_ids,
        custodyEnvelope,
        entropy,
      });
    } catch (error) {
      return {
        ok: false,
        message: error instanceof Error ? error.message : String(error),
      };
    } finally {
      custodyEnvelope.factorSecret.fill(0);
      zeroizeRouterAbEd25519YaoActivationEntropyV1(entropy);
    }

    try {
      const executeRequest = parseRouterAbEd25519YaoExportExecuteRequestV1(
        JSON.parse(session.execute_request_json()),
      );
      if (!executeRequest.ok) {
        return {
          ok: false,
          message: executeRequest.message,
        };
      }
      const executeResponse = await args.transport.send({
        kind: 'export_execute',
        path: ROUTER_AB_ED25519_YAO_EXPORT_EXECUTE_PATH_V1,
        body: {
          protocol: executeRequest.value,
        },
      });
      if (!executeResponse.ok) return executeResponse;
      const result = parseRouterAbEd25519YaoExportResultV1(executeResponse.value);
      if (!result.ok) {
        return { ok: false, message: result.message };
      }
      const exported = session.complete(JSON.stringify(result.value));
      try {
        return {
          ok: true,
          artifact: parseRouterAbEd25519YaoClientExportArtifactV1(
            exported.take_export_artifact_json(),
          ),
        };
      } finally {
        exported.free();
      }
    } catch (error) {
      return {
        ok: false,
        message: error instanceof Error ? error.message : String(error),
      };
    } finally {
      session.free();
    }
  }
}

function yaoRoutingHeaders(routing: ParsedHttpTransportConfigV1['routing']): Record<string, string> {
  switch (routing.kind) {
    case 'discovery':
      return {};
    case 'direct':
    case 'regional':
      return buildWalletHomeRoutingHeaders(routing);
    default:
      return assertNever(routing);
  }
}
