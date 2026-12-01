import type { AccountId } from '@/core/types/accountIds';
import {
  emailOtpAuthContextEmailHashHex,
  emailOtpAuthContextProvider,
  emailOtpAuthContextProviderUserId,
  type ThresholdEcdsaEmailOtpAuthContext,
} from '@/core/signingEngine/session/identity/laneIdentity';
import type { LoadedWalletCustodyEd25519MaterialV1 } from '@/core/signingEngine/walletCustody/ed25519SeedMaterial';
import { walletCustodyCacheEnvelopeFromRecordV1 } from '@/core/signingEngine/walletCustody/openCustodyCache';
import type { EmailOtpEd25519YaoRecoveryBootstrapV1 } from '@/core/signingEngine/workerManager/workerTypes';
import type { JoinedWalletCustodyNearEd25519KeySetV1 } from '@/SeamsWeb/signingSurface/ports';
import type { RegistrationWebContext } from '@/SeamsWeb/signingSurface/types';
import { parseThresholdEd25519SessionId } from '@protocol/domainIds';
import type { PasskeyCustodyEnvelopeRecord } from '@protocol/passkey-custody';
import type { RegistrationEstablishedSessionV2 } from '@protocol/registration/registrationEstablishedSession';
import type { WalletId } from '@protocol/registration/registrationIntent';
import { ROUTER_AB_ED25519_YAO_EMAIL_OTP_RECOVERY_BOOTSTRAP_KIND_V1 } from '@protocol/router-ab/routerAbEd25519Yao';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import {
  buildRegistrationEmailOtpEd25519SessionState,
  type admitDeferredNearRegistration,
  type registrationEd25519MaterialFacts,
} from './registrationEd25519Yao';

type EmailOtpRegistrationMaterial = {
  signingEngine: Pick<
    RegistrationWebContext['signingEngine'],
    'activateEmailOtpEd25519RegistrationMaterialInternal'
  >;
  relayerUrl: string;
  walletId: WalletId;
  nearAccountId: AccountId;
  nearEd25519SigningKeyId: string;
  signerSlot: number;
  clientPublicKey: string;
  materialFacts: ReturnType<typeof registrationEd25519MaterialFacts>;
  session: RegistrationEstablishedSessionV2;
  metadata: JoinedWalletCustodyNearEd25519KeySetV1['metadata'];
  admissionRequest: Parameters<typeof registrationEd25519MaterialFacts>[0]['admissionRequest'];
  admissionReceipt: Awaited<ReturnType<typeof admitDeferredNearRegistration>>;
  authContext: ThresholdEcdsaEmailOtpAuthContext;
  material: LoadedWalletCustodyEd25519MaterialV1;
  /** The envelope of the wallet's custody, which the Email OTP factor opens. */
  envelope: PasskeyCustodyEnvelopeRecord;
};

async function recoveryBootstrap(
  args: EmailOtpRegistrationMaterial,
): Promise<EmailOtpEd25519YaoRecoveryBootstrapV1> {
  const { metadata } = args;
  // From the key itself: the activation compares it with the session of the admission.
  const thresholdSessionId = parseThresholdEd25519SessionId(metadata.scope.threshold_session_id);
  if (!thresholdSessionId.ok) {
    throw new Error('Registration Ed25519 capability has an invalid threshold session');
  }
  const nearAccountId = String(args.nearAccountId);
  const state = await buildRegistrationEmailOtpEd25519SessionState({
    registrationEstablishedSession: args.session,
    walletId: args.walletId,
    nearAccountId,
    nearEd25519SigningKeyId: args.nearEd25519SigningKeyId,
    thresholdSessionId: args.materialFacts.identity.thresholdSessionId,
    runtimePolicyScope: args.materialFacts.stableServerScope.runtimePolicyScope,
    signerSlot: args.signerSlot,
    relayerUrl: args.relayerUrl,
    emailOtpAuthContext: args.authContext,
  });
  return {
    kind: ROUTER_AB_ED25519_YAO_EMAIL_OTP_RECOVERY_BOOTSTRAP_KIND_V1,
    session: {
      walletId: args.walletId,
      nearAccountId,
      nearEd25519SigningKeyId: args.nearEd25519SigningKeyId,
      authorityScope: {
        kind: WALLET_AUTH_METHODS.emailOtp,
        provider: emailOtpAuthContextProvider(args.authContext),
        providerUserId: emailOtpAuthContextProviderUserId(args.authContext),
      },
      thresholdSessionId: thresholdSessionId.value,
      authorizationId: state.signingWalletSession.authorizationId,
      walletSessionId: state.walletSessionId,
      quotaId: state.quotaId,
      expiresAtMs: state.signingWalletSession.expiresAtMs,
      participantIds: metadata.participantIds,
      remainingUses: state.signingWalletSession.remainingUses,
      signingRootId: state.signingRootId,
      signingRootVersion: state.signingRootVersion,
      runtimePolicyScope: state.runtimePolicyScope,
      routerAbNormalSigning: state.routerAbNormalSigning,
    },
    capability: {
      kind: 'router_ab_ed25519_yao_active_capability_v1',
      materialActivation: metadata.materialActivation,
      activeCapabilityBinding: metadata.activeCapabilityBinding,
      registeredPublicKey: [...metadata.registeredPublicKey],
      signingWorkerVerifyingShare: [...metadata.signingWorkerVerifyingShare],
      nearAccountId,
      applicationBinding: metadata.applicationBinding,
      runtimePolicyScope: state.runtimePolicyScope,
      participantIds: metadata.participantIds,
      lifecycle: {
        lifecycleId: metadata.scope.lifecycle_id,
        rootShareEpoch: metadata.scope.root_share_epoch,
        accountId: metadata.scope.account_id,
        thresholdSessionId: thresholdSessionId.value,
        signerSetId: metadata.scope.signer_set_id,
        signingWorkerId: metadata.scope.signing_worker_id,
      },
      stateEpoch: Number(metadata.stateEpoch),
      registrationContinuity: {
        kind: 'registration',
        admissionRequest: args.admissionRequest,
        admissionReceipt: args.admissionReceipt,
        activationTranscript: [...metadata.transcript],
      },
    },
  };
}

/**
 * Makes the NEAR key of an Email OTP registration ready to sign in its Wallet Session: the Email
 * OTP worker opens the key and keeps the factor under the warm seal of the session. Without it,
 * nothing can open the key before the next unlock. `factorSecret32` moves to the worker.
 */
export async function activateEmailOtpRegistrationEd25519Material(
  args: EmailOtpRegistrationMaterial & { factorSecret32: ArrayBuffer },
): Promise<void> {
  const { factor } = args.envelope;
  if (factor.kind !== WALLET_AUTH_METHODS.emailOtp) {
    throw new Error('Email OTP registration custody is sealed for another factor');
  }
  await args.signingEngine.activateEmailOtpEd25519RegistrationMaterialInternal({
    walletSession: { walletId: args.walletId, walletSessionUserId: String(args.walletId) },
    providerSubject: emailOtpAuthContextProviderUserId(args.authContext),
    emailHashHex: emailOtpAuthContextEmailHashHex(args.authContext),
    signerSlot: args.signerSlot,
    expectedOperationalPublicKey: args.clientPublicKey,
    expectedThresholdSessionId: args.materialFacts.identity.thresholdSessionId,
    bootstrap: await recoveryBootstrap(args),
    material: args.material,
    envelope: walletCustodyCacheEnvelopeFromRecordV1(args.envelope),
    enrollment: {
      enrollmentId: factor.enrollmentId,
      enrollmentSealKeyVersion: factor.enrollmentSealKeyVersion,
    },
    operationCredential: args.session.operationCredential,
    factorSecret32: args.factorSecret32,
  });
}
