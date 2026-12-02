/** The worker's request protocol: turns a posted message into a typed request, or rejects it. */
import { parseMpcMaterialActivationRef } from '@protocol/domainIds';
import {
  asRecord,
  asRecordOrArray,
  requirePositiveSafeInteger,
  toOptionalTrimmedNonEmptyString,
} from '@shared/utils/validation';
import {
  normalizeNonNegativeInteger,
  normalizeOptionalTrimmedString,
  normalizePositiveInteger,
} from '@shared/utils/normalize';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import { parseWalletSessionOperationCredentialV1 } from '@protocol/device-linking';
import { parseOptionalWalletSessionBudget } from '@protocol/threshold/walletSessionBudget';
import type {
  EmailOtpAuthClient,
  EmailOtpWorkerOperationMap,
  EmailOtpWorkerOperationRequestEnvelope,
} from '@/core/signingEngine/workerManager/workerTypes';
import { isWalletEmailOtpStatementOperation } from '@protocol/emailOtpDomain';
import { parseRouterAbEcdsaPostRegistrationSessionActivationPolicyV1 } from '@protocol/router-ab/routerAbEcdsaDerivation';
import {
  parseEmailOtpWarmMaterialTarget,
  parseOptionalEmailOtpChannel,
  parseOptionalWorkerEcdsaSessionBootstrapHandleBinding,
  parseWorkerChainTarget,
  parseWorkerRuntimePolicyScope,
  parseWorkerSealTransport,
  parseWorkerWalletRegistrationEcdsaPrepareHandleRequest,
  readEmailOtpAuthoritySelector,
  readNumber,
  readRegistrationRoutePlan,
  readRoutePlan,
  readString,
  readThresholdEd25519SessionId,
  rejectUnknownEmailOtpYaoFields,
  requireFixed32ArrayBuffer,
} from './payloadParsing';
import {
  EMAIL_OTP_ED25519_RECOVERY_LANE_FIELDS,
  parseEmailOtpEd25519RecoveryLane,
  parseEmailOtpEd25519YaoExportMaterial,
  parseEmailOtpEd25519YaoRecoveryAugmentation,
  parseEmailOtpEd25519YaoRecoveryBootstrap,
  parseEmailOtpEd25519YaoSigningInput,
  parseEmailOtpWalletUnlockMaterialRequest,
  parseWalletCustodyCacheEnvelope,
  parseWalletCustodyEd25519MaterialRequest,
} from './materialParsing';
import {
  parseEmailOtpOperationNormalSigningRequest,
  parseEmailOtpOperationStepUpProof,
} from './operationRequestParsing';
import type { EmailOtpWalletCustodySeedUnlock, EmailOtpWalletUnlockVerification } from './unlock';

type EmailOtpWorkerRequest = EmailOtpWorkerOperationRequestEnvelope;

function parseEmailOtpWalletUnlockVerification(value: unknown): EmailOtpWalletUnlockVerification {
  const verification = asRecord(value);
  if (!verification) throw new Error('loginWithEmailOtpWallet.verification is required');
  const kind = readString(verification.kind, 'verification.kind');
  switch (kind) {
    case 'otp': {
      rejectUnknownEmailOtpYaoFields(
        verification,
        ['kind', 'challengeId', 'otpCode'],
        'loginWithEmailOtpWallet.verification',
      );
      const challengeId = toOptionalTrimmedNonEmptyString(verification.challengeId);
      const otpCode = readString(verification.otpCode, 'verification.otpCode');
      if (challengeId) {
        return { kind: 'otp', challengeId, otpCode };
      }
      return {
        kind: 'otp',
        otpCode,
      };
    }
    case 'email_otp_unseal_grant': {
      rejectUnknownEmailOtpYaoFields(
        verification,
        ['kind', 'grant', 'challengeId'],
        'loginWithEmailOtpWallet.verification',
      );
      return {
        kind: 'email_otp_unseal_grant',
        grant: readString(verification.grant, 'verification.grant'),
        challengeId: readString(verification.challengeId, 'verification.challengeId'),
      };
    }
    default:
      throw new Error('loginWithEmailOtpWallet.verification.kind is invalid');
  }
}

const EMAIL_OTP_CUSTODY_SEED_UNLOCK_FIELDS = [
  'relayUrl',
  'walletId',
  'walletAuthMethodId',
  'userId',
  'routePlan',
  'verification',
] as const;

const EMAIL_OTP_ED25519_REHYDRATE_LANE_FIELDS = [
  'relayUrl',
  'walletId',
  'walletAuthMethodId',
  'orgId',
  'providerSubjectId',
  'nearAccountId',
  'signerSlot',
] as const;

function parseEmailOtpWalletCustodySeedUnlock(
  payload: Record<string, unknown>,
  type: string,
  missingOtpMessage: string,
): EmailOtpWalletCustodySeedUnlock {
  const verification = asRecord(payload.verification);
  if (!verification || verification.kind !== 'otp') throw new Error(missingOtpMessage);
  rejectUnknownEmailOtpYaoFields(
    verification,
    ['kind', 'challengeId', 'otpCode'],
    `${type}.verification`,
  );
  return {
    relayUrl: readString(payload.relayUrl, 'relayUrl'),
    walletId: readString(payload.walletId, 'walletId'),
    walletAuthMethodId: readString(payload.walletAuthMethodId, 'walletAuthMethodId'),
    userId: readString(payload.userId, 'userId'),
    routePlan: readRoutePlan(payload.routePlan, type),
    verification: {
      kind: 'otp',
      challengeId: readString(verification.challengeId, 'verification.challengeId'),
      otpCode: readString(verification.otpCode, 'verification.otpCode'),
    },
  };
}

/**
 * The request id alone, recovered from a message this worker refused to parse,
 * so a rejected request can be answered instead of leaving its caller to time
 * out with nothing to report.
 */
export function workerRequestIdFromRawMessage(raw: unknown): string | null {
  const obj = asRecordOrArray(raw);
  if (!obj) return null;
  return normalizeOptionalTrimmedString(obj.id) || null;
}

export function parseEmailOtpWorkerRequest(raw: unknown): EmailOtpWorkerRequest | null {
  const obj = asRecordOrArray(raw);
  if (!obj) return null;
  const id = normalizeOptionalTrimmedString(obj.id);
  const type = normalizeOptionalTrimmedString(obj.type);
  const payload = asRecord(obj.payload);
  if (!id || !type || !payload) return null;
  rejectUnknownEmailOtpYaoFields(obj, ['id', 'type', 'payload'], 'Email OTP worker request');

  switch (type) {
    case 'prewarmEmailOtpRegistrationCrypto':
      rejectUnknownEmailOtpYaoFields(payload, [], type);
      return { id, type, payload: {} };
    case 'requestEmailOtpChallenge': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          'relayUrl',
          'walletId',
          'walletAuthMethodId',
          'routePlan',
          'otpChannel',
          'operationFingerprintDigest',
          'authClient',
        ],
        type,
      );
      const otpChannel = parseOptionalEmailOtpChannel(payload.otpChannel, `${type}.otpChannel`);
      const authClient = asRecord(payload.authClient);
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          ...(toOptionalTrimmedNonEmptyString(payload.walletAuthMethodId)
            ? { walletAuthMethodId: toOptionalTrimmedNonEmptyString(payload.walletAuthMethodId)! }
            : {}),
          routePlan: readRoutePlan(payload.routePlan, type),
          ...(otpChannel === undefined ? {} : { otpChannel }),
          ...(toOptionalTrimmedNonEmptyString(payload.operationFingerprintDigest)
            ? {
                operationFingerprintDigest: parseDigestB64u(
                  toOptionalTrimmedNonEmptyString(payload.operationFingerprintDigest)!,
                ),
              }
            : {}),
          ...(authClient ? { authClient: readAuthClient(authClient) } : {}),
        },
      };
    }
    case 'sendAuthWorkerCode': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        ['authClient', 'proofChallenge', 'walletId', 'walletAuthMethodId', 'operation'],
        type,
      );
      const authClient = asRecord(payload.authClient);
      const operation = readString(payload.operation, 'operation');
      if (!authClient || !isWalletEmailOtpStatementOperation(operation)) {
        throw new Error(`${type} needs the Auth Worker client and an operation of a code`);
      }
      return {
        id,
        type,
        payload: {
          authClient: readAuthClient(authClient),
          proofChallenge: payload.proofChallenge,
          walletId: readString(payload.walletId, 'walletId'),
          walletAuthMethodId: readString(payload.walletAuthMethodId, 'walletAuthMethodId'),
          operation,
        },
      };
    }
    case 'proveStepUpEmailCode':
      rejectUnknownEmailOtpYaoFields(payload, ['challengeId', 'otpCode'], type);
      return {
        id,
        type,
        payload: {
          challengeId: readString(payload.challengeId, 'challengeId'),
          otpCode: readString(payload.otpCode, 'otpCode'),
        },
      };
    case 'requestEmailOtpEnrollmentChallenge': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        ['relayUrl', 'walletId', 'routePlan', 'otpChannel'],
        type,
      );
      const otpChannel = parseOptionalEmailOtpChannel(payload.otpChannel, `${type}.otpChannel`);
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          routePlan: readRegistrationRoutePlan(payload.routePlan, type),
          ...(otpChannel === undefined ? {} : { otpChannel }),
        },
      };
    }
    case 'prepareEmailOtpRegistrationEnrollmentMaterial': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          'relayUrl',
          'walletId',
          'userId',
          'routePlan',
          'otpChannel',
          'clientSecret32',
          'ecdsaSessionHandle',
        ],
        type,
      );
      const handleRequest = parseWorkerWalletRegistrationEcdsaPrepareHandleRequest(
        payload.ecdsaSessionHandle,
      );
      const otpChannel = parseOptionalEmailOtpChannel(payload.otpChannel, `${type}.otpChannel`);
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          userId: readString(payload.userId, 'userId'),
          routePlan: readRegistrationRoutePlan(payload.routePlan, type),
          ...(otpChannel === undefined ? {} : { otpChannel }),
          ...(payload.clientSecret32 instanceof ArrayBuffer
            ? { clientSecret32: payload.clientSecret32 }
            : {}),
          ecdsaSessionHandle: handleRequest,
        },
      };
    }
    case 'createEmailOtpEd25519YaoSigningShare':
      rejectUnknownEmailOtpYaoFields(payload, ['activeClientHandle', 'input'], type);
      return {
        id,
        type,
        payload: {
          activeClientHandle: readString(payload.activeClientHandle, 'activeClientHandle'),
          input: parseEmailOtpEd25519YaoSigningInput(payload.input),
        },
      };
    case 'hasEmailOtpDeviceFactor':
      rejectUnknownEmailOtpYaoFields(payload, ['walletId'], type);
      return { id, type, payload: { walletId: readString(payload.walletId, 'walletId') } };
    case 'disposeEmailOtpEd25519YaoActiveClient':
      rejectUnknownEmailOtpYaoFields(payload, ['activeClientHandle'], type);
      return {
        id,
        type,
        payload: {
          activeClientHandle: readString(payload.activeClientHandle, 'activeClientHandle'),
        },
      };
    case 'rotateEmailOtpWalletRecoverySet': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [...EMAIL_OTP_CUSTODY_SEED_UNLOCK_FIELDS, 'recoveryCodesJson'],
        type,
      );
      return {
        id,
        type,
        payload: {
          ...parseEmailOtpWalletCustodySeedUnlock(
            payload,
            type,
            'Email OTP recovery rotation requires OTP verification',
          ),
          recoveryCodesJson: readString(payload.recoveryCodesJson, 'recoveryCodesJson'),
        },
      };
    }
    case 'loginWithEmailOtpWallet': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          'relayUrl',
          'walletId',
          'authoritySelector',
          'userId',
          'routePlan',
          'otpChannel',
          'verification',
          'material',
          'walletSessionBudget',
        ],
        type,
      );
      const otpChannel = parseOptionalEmailOtpChannel(payload.otpChannel, `${type}.otpChannel`);
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          authoritySelector: readEmailOtpAuthoritySelector(payload.authoritySelector),
          userId: readString(payload.userId, 'userId'),
          routePlan: readRoutePlan(payload.routePlan, type),
          ...(otpChannel === undefined ? {} : { otpChannel }),
          verification: parseEmailOtpWalletUnlockVerification(payload.verification),
          material: parseEmailOtpWalletUnlockMaterialRequest(payload.material),
          walletSessionBudget: parseOptionalWalletSessionBudget(
            payload.walletSessionBudget,
            `${type}.walletSessionBudget`,
          ),
        },
      };
    }
    case 'unlockEmailOtpAuthorityWallet': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          'relayUrl',
          'walletId',
          'walletAuthMethodId',
          'challengeId',
          'otpCode',
          'walletSessionBudget',
          'ed25519',
        ],
        type,
      );
      const ed25519Payload = asRecord(payload.ed25519);
      if (!ed25519Payload) throw new Error(`${type}.ed25519 is required`);
      const branch = readString(ed25519Payload.kind, `${type}.ed25519.kind`);
      const parsedEd25519 = (() => {
        switch (branch) {
          case 'no_ed25519':
            rejectUnknownEmailOtpYaoFields(ed25519Payload, ['kind'], `${type}.ed25519`);
            return { kind: 'no_ed25519' as const };
          case 'linked_device': {
            rejectUnknownEmailOtpYaoFields(
              ed25519Payload,
              ['kind', 'signerSlot'],
              `${type}.ed25519`,
            );
            return {
              kind: 'linked_device' as const,
              signerSlot: normalizePositiveInteger(ed25519Payload.signerSlot) || 0,
            };
          }
          case 'owner_authority': {
            rejectUnknownEmailOtpYaoFields(
              ed25519Payload,
              ['kind', 'signerSlot', 'recovery'],
              `${type}.ed25519`,
            );
            const recovery = asRecord(ed25519Payload.recovery);
            if (!recovery) throw new Error(`${type}.ed25519.recovery is required`);
            rejectUnknownEmailOtpYaoFields(
              recovery,
              ['ed25519YaoRecovery', ...EMAIL_OTP_ED25519_RECOVERY_LANE_FIELDS],
              `${type}.ed25519.recovery`,
            );
            return {
              kind: 'owner_authority' as const,
              signerSlot: normalizePositiveInteger(ed25519Payload.signerSlot) || 0,
              recovery: {
                ed25519YaoRecovery: parseEmailOtpEd25519YaoRecoveryAugmentation(
                  recovery.ed25519YaoRecovery,
                ),
                ...parseEmailOtpEd25519RecoveryLane(recovery, `${type}.ed25519.recovery`),
              },
            };
          }
          default:
            return null;
        }
      })();
      if (
        !parsedEd25519 ||
        (parsedEd25519.kind !== 'no_ed25519' && parsedEd25519.signerSlot <= 0)
      ) {
        throw new Error(`${type}.ed25519 is invalid`);
      }
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          walletAuthMethodId: readString(payload.walletAuthMethodId, 'walletAuthMethodId'),
          challengeId: readString(payload.challengeId, 'challengeId'),
          otpCode: readString(payload.otpCode, 'otpCode'),
          walletSessionBudget: parseOptionalWalletSessionBudget(
            payload.walletSessionBudget,
            `${type}.walletSessionBudget`,
          ),
          ed25519: parsedEd25519,
        },
      };
    }
    case 'getEmailOtpWarmSessionStatus':
    case 'clearEmailOtpWarmSessionMaterial':
      rejectUnknownEmailOtpYaoFields(payload, ['target'], type);
      return {
        id,
        type,
        payload: { target: parseEmailOtpWarmMaterialTarget(payload.target) },
      };
    case 'consumeEmailOtpWarmSessionUses':
      rejectUnknownEmailOtpYaoFields(payload, ['target', 'uses'], type);
      return {
        id,
        type,
        payload: {
          target: parseEmailOtpWarmMaterialTarget(payload.target),
          ...(payload.uses === undefined
            ? {}
            : { uses: requirePositiveSafeInteger(payload.uses, `${type}.uses`) }),
        },
      };
    case 'sealEmailOtpWarmSessionMaterial': {
      rejectUnknownEmailOtpYaoFields(payload, ['target', 'transport'], type);
      const target = parseEmailOtpWarmMaterialTarget(payload.target);
      if (target.kind !== 'ecdsa') {
        throw new Error('Email OTP warm seal for the main thread requires an ECDSA target');
      }
      return {
        id,
        type,
        payload: {
          target,
          transport: parseWorkerSealTransport(payload.transport),
        },
      };
    }
    case 'rehydrateEmailOtpEcdsaWarmSessionMaterial': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        ['target', 'sealedSecretB64u', 'remainingUses', 'expiresAtMs', 'transport', 'restore'],
        type,
      );
      const restore = asRecord(payload.restore);
      if (!restore) throw new Error('Email OTP ECDSA rehydrate requires restore payload');
      rejectUnknownEmailOtpYaoFields(
        restore,
        ['thresholdSessionId', 'walletId', 'keyHandle', 'chainTarget', 'authSubjectId'],
        `${type}.restore`,
      );
      const target = parseEmailOtpWarmMaterialTarget(payload.target);
      if (target.kind !== 'ecdsa') {
        throw new Error('Email OTP ECDSA rehydrate requires an ECDSA target');
      }
      return {
        id,
        type,
        payload: {
          target,
          sealedSecretB64u: readString(payload.sealedSecretB64u, 'sealedSecretB64u'),
          remainingUses: normalizeNonNegativeInteger(payload.remainingUses) ?? 0,
          expiresAtMs: readNumber(payload.expiresAtMs, 'expiresAtMs'),
          transport: parseWorkerSealTransport(payload.transport),
          restore: {
            thresholdSessionId: readString(
              restore.thresholdSessionId,
              'restore.thresholdSessionId',
            ),
            walletId: readString(restore.walletId, 'restore.walletId'),
            keyHandle: readString(restore.keyHandle, 'restore.keyHandle'),
            chainTarget: parseWorkerChainTarget(restore.chainTarget),
            authSubjectId: readString(restore.authSubjectId, 'restore.authSubjectId'),
          },
        },
      };
    }
    case 'rehydrateEmailOtpEd25519YaoOperationMaterial': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          ...EMAIL_OTP_ED25519_REHYDRATE_LANE_FIELDS,
          'expectedOperationalPublicKey',
          'expectedThresholdSessionId',
          'expectedMaterialActivation',
          'ed25519YaoRecovery',
          'walletCustodyEd25519Material',
          'normalSigningRequest',
          'displayDigest',
          'proof',
          'operationCredential',
          'bootstrap',
        ],
        type,
      );
      const activation = parseMpcMaterialActivationRef(payload.expectedMaterialActivation);
      if (!activation.ok) throw new Error(activation.error.message);
      const recovery = parseEmailOtpEd25519YaoRecoveryAugmentation(payload.ed25519YaoRecovery);
      const orgId = readString(payload.orgId, 'orgId');
      if (recovery.orgId !== orgId) {
        throw new Error('Email OTP operation material orgId does not match recovery facts');
      }
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          orgId,
          providerSubjectId: readString(payload.providerSubjectId, 'providerSubjectId'),
          nearAccountId: readString(payload.nearAccountId, 'nearAccountId'),
          signerSlot: normalizePositiveInteger(payload.signerSlot) || 0,
          expectedOperationalPublicKey: readString(
            payload.expectedOperationalPublicKey,
            'expectedOperationalPublicKey',
          ),
          expectedThresholdSessionId: readThresholdEd25519SessionId(
            payload.expectedThresholdSessionId,
            'expectedThresholdSessionId',
          ),
          expectedMaterialActivation: activation.value,
          ed25519YaoRecovery: recovery,
          walletCustodyEd25519Material: parseWalletCustodyEd25519MaterialRequest(
            payload.walletCustodyEd25519Material,
          ),
          normalSigningRequest: parseEmailOtpOperationNormalSigningRequest(
            payload.normalSigningRequest,
          ),
          displayDigest: readString(payload.displayDigest, 'displayDigest'),
          proof: parseEmailOtpOperationStepUpProof(payload.proof),
          operationCredential: parseWalletSessionOperationCredentialV1(payload.operationCredential),
          bootstrap: parseEmailOtpEd25519YaoRecoveryBootstrap(payload.bootstrap, {
            kind: 'operation_step_up_payload',
          }),
        },
      };
    }
    case 'rehydrateActiveEmailOtpEd25519YaoSessionMaterial': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          ...EMAIL_OTP_ED25519_REHYDRATE_LANE_FIELDS,
          'expectedOperationalPublicKey',
          'expectedThresholdSessionId',
          'operationCredential',
          'ecdsa',
          'walletCustodyEd25519Material',
        ],
        type,
      );
      const ecdsa = parseNearRestoreEcdsa(payload.ecdsa);
      const material = parseWalletCustodyEd25519MaterialRequest(
        payload.walletCustodyEd25519Material,
      );
      if (material.kind !== 'found') {
        throw new Error('Active Email OTP restore requires wallet custody Ed25519 material');
      }
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          walletId: readString(payload.walletId, 'walletId'),
          walletAuthMethodId: readString(payload.walletAuthMethodId, 'walletAuthMethodId'),
          orgId: readString(payload.orgId, 'orgId'),
          providerSubjectId: readString(payload.providerSubjectId, 'providerSubjectId'),
          nearAccountId: readString(payload.nearAccountId, 'nearAccountId'),
          signerSlot: normalizePositiveInteger(payload.signerSlot) || 0,
          expectedOperationalPublicKey: readString(
            payload.expectedOperationalPublicKey,
            'expectedOperationalPublicKey',
          ),
          expectedThresholdSessionId: readThresholdEd25519SessionId(
            payload.expectedThresholdSessionId,
            'expectedThresholdSessionId',
          ),
          operationCredential: parseWalletSessionOperationCredentialV1(payload.operationCredential),
          ecdsa,
          walletCustodyEd25519Material: material,
        },
      };
    }
    case 'activateEmailOtpEd25519YaoRegistrationMaterial': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        [
          'relayUrl',
          'material',
          'bootstrap',
          'envelope',
          'enrollment',
          'operationCredential',
          'factorSecret32',
        ],
        type,
      );
      const enrollment = asRecord(payload.enrollment);
      if (!enrollment) throw new Error('Registration activation requires its factor enrollment');
      rejectUnknownEmailOtpYaoFields(
        enrollment,
        ['enrollmentId', 'enrollmentSealKeyVersion'],
        `${type}.enrollment`,
      );
      const material = parseWalletCustodyEd25519MaterialRequest({
        kind: 'found',
        material: payload.material,
      });
      if (material.kind !== 'found') {
        throw new Error('Registration activation requires wallet custody Ed25519 material');
      }
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          material: material.material,
          bootstrap: parseEmailOtpEd25519YaoRecoveryBootstrap(payload.bootstrap, {
            kind: 'resolved_worker_payload',
          }),
          envelope: parseWalletCustodyCacheEnvelope(payload.envelope),
          enrollment: {
            enrollmentId: readString(enrollment.enrollmentId, 'enrollment.enrollmentId'),
            enrollmentSealKeyVersion: readString(
              enrollment.enrollmentSealKeyVersion,
              'enrollment.enrollmentSealKeyVersion',
            ),
          },
          operationCredential: parseWalletSessionOperationCredentialV1(payload.operationCredential),
          factorSecret32: requireFixed32ArrayBuffer(payload.factorSecret32, 'factorSecret32')
            .buffer,
        },
      };
    }
    case 'exportEmailOtpEd25519YaoSeed': {
      rejectUnknownEmailOtpYaoFields(
        payload,
        ['relayUrl', 'challengeId', 'otpCode', 'lane', 'material'],
        type,
      );
      const lane = asRecord(payload.lane);
      const material = asRecord(payload.material);
      if (!lane || !material) {
        throw new Error(`${type} requires canonical lane and material`);
      }
      rejectUnknownEmailOtpYaoFields(
        lane,
        [
          'walletId',
          'providerSubjectId',
          'walletAuthMethodId',
          'nearAccountId',
          'nearEd25519SigningKeyId',
          'signerSlot',
        ],
        `${type}.lane`,
      );
      rejectUnknownEmailOtpYaoFields(
        material,
        [
          'kind',
          'materialActivation',
          'capability',
          'walletCustodyEd25519Material',
          'bootstrap',
          'exportRootEnvelope',
        ],
        `${type}.material`,
      );
      return {
        id,
        type,
        payload: {
          relayUrl: readString(payload.relayUrl, 'relayUrl'),
          challengeId: readString(payload.challengeId, 'challengeId'),
          otpCode: readString(payload.otpCode, 'otpCode'),
          lane: {
            walletId: readString(lane.walletId, `${type}.lane.walletId`),
            providerSubjectId: readString(lane.providerSubjectId, `${type}.lane.providerSubjectId`),
            walletAuthMethodId: readString(
              lane.walletAuthMethodId,
              `${type}.lane.walletAuthMethodId`,
            ),
            nearAccountId: readString(lane.nearAccountId, `${type}.lane.nearAccountId`),
            nearEd25519SigningKeyId: readString(
              lane.nearEd25519SigningKeyId,
              `${type}.lane.nearEd25519SigningKeyId`,
            ),
            signerSlot: normalizePositiveInteger(lane.signerSlot) || 0,
          },
          material: parseEmailOtpEd25519YaoExportMaterial(material),
        },
      };
    }
    default:
      return null;
  }
}

function parseNearRestoreEcdsa(
  value: unknown,
): EmailOtpWorkerOperationMap['rehydrateActiveEmailOtpEd25519YaoSessionMaterial']['payload']['ecdsa'] {
  const ecdsa = asRecord(value);
  if (!ecdsa) throw new Error('Active Email OTP restore requires an ECDSA selection');
  switch (ecdsa.kind) {
    case 'absent':
      rejectUnknownEmailOtpYaoFields(ecdsa, ['kind'], 'NEAR-only Email OTP restore');
      return { kind: 'absent' };
    case 'required': {
      rejectUnknownEmailOtpYaoFields(
        ecdsa,
        ['kind', 'sessionHandleBinding', 'runtimePolicyScope', 'sessionPolicy'],
        'Combined Email OTP restore',
      );
      const binding = parseOptionalWorkerEcdsaSessionBootstrapHandleBinding(
        ecdsa.sessionHandleBinding,
      );
      if (!binding || binding.operation !== 'wallet_unlock') {
        throw new Error('Active Email OTP restore requires wallet-unlock ECDSA binding');
      }
      return {
        kind: 'required',
        sessionHandleBinding: binding,
        runtimePolicyScope: parseWorkerRuntimePolicyScope(
          ecdsa.runtimePolicyScope,
          'Active Email OTP restore',
        ),
        sessionPolicy: parseRouterAbEcdsaPostRegistrationSessionActivationPolicyV1(
          ecdsa.sessionPolicy,
        ),
      };
    }
    default:
      throw new Error('Active Email OTP restore has an invalid ECDSA selection');
  }
}

function readAuthClient(value: Record<string, unknown>): EmailOtpAuthClient {
  return {
    publishableKey: readString(value.publishableKey, 'publishableKey'),
    environmentId: readString(value.environmentId, 'environmentId'),
    appOrigin: readString(value.appOrigin, 'appOrigin'),
  };
}
