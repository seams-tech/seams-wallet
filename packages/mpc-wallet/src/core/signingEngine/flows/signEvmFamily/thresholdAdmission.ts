import type { WorkerOperationContext } from '../../workerManager/executeWorkerOperation';
import { stepUpEmailCode, stepUpEmailCodeWire } from '../../session/emailOtp/stepUpEmailCode';
import type { WalletSessionOperationCredentialV1 } from '@protocol/device-linking/contracts';
import type { OperationDigestSet } from '@protocol/authorization/operationFingerprint';
import type { TransactionSigningIntent } from '../../session/operationState/transactionState';
import type { SigningAuthPlan } from '../../stepUpConfirmation/types';
import type {
  EvmFamilyEcdsaEmailOtpStepUpAuthorization,
  EvmFamilyEcdsaPasskeyStepUpAuthorization,
  EvmFamilyEcdsaVoiceIdStepUpAuthorization,
} from './stepUpAuthorization';
import {
  isEmailOtpWalletAuthAuthority,
  isVoiceIdWalletAuthAuthority,
  isPasskeyWalletAuthAuthority,
  type WalletAuthAuthority,
} from '@protocol/walletAuthAuthority';
import {
  issueEcdsaOperationStepUpAuthorization,
  prepareEcdsaOperationStepUp,
  type PreparedEcdsaOperationStepUp,
} from '../../threshold/ecdsa/operationStepUp';
import type { HydratedEcdsaSignerMaterial } from '../../session/identity/evmFamilyEcdsaIdentity';
import {
  buildReadySecp256k1SigningMaterial,
  type ReadySecp256k1SigningMaterial,
} from './readySecp256k1Material';

/** The operation a step-up authorizes: the intent it was prepared for, and the
 * plan that will authorize it. It carries no `SelectedEcdsaLane` — an
 * auth-neutral candidate has none, and nothing here ever read one. */
export type EvmFamilyThresholdEcdsaOperation = {
  readonly intent: TransactionSigningIntent;
  readonly authPlan: SigningAuthPlan;
};

type EvmFamilyEcdsaOperationStepUpAuthorization =
  | EvmFamilyEcdsaEmailOtpStepUpAuthorization
  | EvmFamilyEcdsaPasskeyStepUpAuthorization
  | EvmFamilyEcdsaVoiceIdStepUpAuthorization;

export async function prepareEvmFamilyEcdsaOperationStepUp(args: {
  readonly operation: EvmFamilyThresholdEcdsaOperation;
  readonly operationDigests: OperationDigestSet;
  readonly material: HydratedEcdsaSignerMaterial;
  readonly sessionExpiresAtMs: number;
}): Promise<PreparedEcdsaOperationStepUp> {
  const signerSession = args.material;
  const participantIds = signerSession.publicFacts.participantIds;
  if (participantIds.length !== 2) {
    throw new Error('[chains] ECDSA operation step-up requires exactly two participants');
  }
  const operationId = String(args.operation.intent.operationId || '').trim();
  const expiresAtMs = Math.min(Date.now() + 5 * 60_000, args.sessionExpiresAtMs);
  return await prepareEcdsaOperationStepUp({
    walletId: signerSession.walletId,
    operationKind: 'evm.sign_transaction',
    operationId,
    operationDigests: args.operationDigests,
    materialActivation: signerSession.materialActivation,
    normalSigningScope: signerSession.routerAbEcdsaDerivationNormalSigning.state.scope,
    keyHandle: signerSession.publicFacts.keyHandle,
    relayerKeyId: signerSession.transport.relayerKeyId,
    participantIds: [Number(participantIds[0]), Number(participantIds[1])],
    expiresAtMs,
  });
}

export async function authorizeEvmFamilyEcdsaOperationStepUp(args: {
  readonly relayerUrl: string;
  readonly authority: WalletAuthAuthority;
  readonly authorization: EvmFamilyEcdsaOperationStepUpAuthorization;
  readonly prepared: PreparedEcdsaOperationStepUp;
  readonly material: HydratedEcdsaSignerMaterial;
  readonly operationCredential: WalletSessionOperationCredentialV1;
  /** The email worker, which holds the codes that the Auth Worker sent. */
  readonly workerCtx: WorkerOperationContext | null | undefined;
}): Promise<ReadySecp256k1SigningMaterial> {
  const proof = await operationStepUpProof({
    authority: args.authority,
    authorization: args.authorization,
    workerCtx: args.workerCtx,
  });
  const authorization = await issueEcdsaOperationStepUpAuthorization({
    relayerUrl: args.relayerUrl,
    transport: { kind: 'wallet_session', credential: args.operationCredential },
    request: {
      kind: 'router_ab_ecdsa_operation_step_up_v1',
      operation: args.prepared.operation,
      proof,
    },
  });
  const credential = {
    kind: 'operation_step_up' as const,
    walletSessionToken: args.operationCredential.token,
    home: args.operationCredential.home,
    ownershipGeneration: args.operationCredential.ownershipGeneration,
  };
  return buildReadySecp256k1SigningMaterial({
    walletId: args.material.walletId,
    signerSession: args.material,
    authorization: { kind: 'operation_step_up' },
    credential,
    expiresAtMs: authorization.expires_at_ms,
    singleUseEmailOtpSession: false,
    operationStepUpPreparation: args.prepared.operation,
  });
}

async function operationStepUpProof(args: {
  readonly authority: WalletAuthAuthority;
  readonly authorization: EvmFamilyEcdsaOperationStepUpAuthorization;
  readonly workerCtx: WorkerOperationContext | null | undefined;
}) {
  switch (args.authorization.kind) {
    case 'passkey': {
      if (!isPasskeyWalletAuthAuthority(args.authority)) {
        throw new Error('[chains] passkey step-up requires the exact passkey authority');
      }
      const credential = args.authorization.credential;
      return {
        kind: 'passkey' as const,
        authority: args.authority,
        webauthn_authentication: {
          id: credential.id,
          rawId: credential.rawId,
          type: credential.type,
          authenticatorAttachment: credential.authenticatorAttachment ?? null,
          response: {
            clientDataJSON: credential.response.clientDataJSON,
            authenticatorData: credential.response.authenticatorData,
            signature: credential.response.signature,
            userHandle: credential.response.userHandle ?? null,
          },
          clientExtensionResults: null,
        },
      };
    }
    case 'email_otp':
      if (!isEmailOtpWalletAuthAuthority(args.authority)) {
        throw new Error('[chains] Email OTP step-up requires the exact Email OTP authority');
      }
      return {
        kind: 'email_otp' as const,
        authority: args.authority,
        ...stepUpEmailCodeWire(await stepUpEmailCode(args.workerCtx, args.authorization)),
      };
    case 'voiceid':
      if (!isVoiceIdWalletAuthAuthority(args.authority)) {
        throw new Error('[chains] VoiceID step-up requires the exact VoiceID authority');
      }
      return {
        kind: 'voiceid' as const,
        authority: args.authority,
        assertion: args.authorization.assertion,
      };
  }
}
