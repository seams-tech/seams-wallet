import { walletWebAuthnChallengeB64u } from '@protocol/walletAudience';
import type { CapabilityOperationEnvelope } from '@protocol/authorization/operationFingerprint';
import { parseAuthFactorId } from '@protocol/authorization/capabilityKinds';
import {
  parseEmailOtpChallengeId,
  parseOrgId,
  parseProviderSubject,
  type WalletId,
} from '@protocol/domainIds';
import type { WalletAuthAuthorityRef } from '@protocol/walletAuthAuthority';
import type { RouterAbEcdsaOperationStepUpAuthorizationRequestV1Wire } from '@protocol/router-ab/routerAbEcdsaDerivation';
import {
  EMAIL_OTP_CHANNEL,
  WALLET_EMAIL_OTP_EXPORT_OPERATION,
  WALLET_EMAIL_OTP_TRANSACTION_SIGN_OPERATION,
} from '@protocol/emailOtpDomain';
import { alphabetizeStringify, sha256BytesUtf8 } from '@shared/utils/digests';
import { base64UrlEncode } from '@shared/utils/encoders';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import {
  buildVerifiedWalletOperationEmailOtpFactorResult,
  buildVerifiedWalletOperationPasskeyFactorResult,
  buildVerifiedWalletOperationVoiceIdFactorResult,
  type VerifiedWalletOperationFactorResult,
} from '../../../../authorization/factorEvidence';
import type { SessionOrigin } from '../../../../authorization/domain';
import type { WalletExecutionLaneAuthSource } from '../../../../core/signingLanes/WalletExecutionLaneProjection';
import type {
  RouterApiEmailOtpRouteService,
  RouterApiWalletUnlockService,
  RouterApiWebAuthnService,
} from '../../../framework/authServicePort';
import { walletAuthAuthoritiesMatch } from '@protocol/walletAuthAuthority';
import {
  hashEmailOtpOperationBinding,
  verifyStepUpEmailCode,
} from '../../../domains/emailOtp/emailOtpSessionRouteHelpers';
import { json, jsonFailure } from '../../../framework/http';
import { webAuthnCredentialIdB64uFromCredential } from '../../../auth/webAuthnCredentialCodecs';
import { operationStepUpFactorExpiredResponse } from '../../../domains/signingOperations/routerAbOperationStepUp';

type StepUpUnseal =
  | { readonly kind: 'not_requested' }
  | { readonly kind: 'email_otp_grant'; readonly grant: string; readonly challenge_id: string };

type VerifiedStepUpFactorResult =
  | {
      readonly ok: true;
      readonly factor: VerifiedWalletOperationFactorResult;
      readonly unseal: StepUpUnseal;
    }
  | { readonly ok: false; readonly response: Response };

export async function verifyEcdsaOperationStepUpFactor(input: {
  readonly proof: RouterAbEcdsaOperationStepUpAuthorizationRequestV1Wire['proof'];
  readonly operation: CapabilityOperationEnvelope;
  readonly walletId: WalletId;
  readonly authorityRef: WalletAuthAuthorityRef;
  readonly authSource: WalletExecutionLaneAuthSource;
  readonly requestOrigin: SessionOrigin;
  readonly expectedChallenge: string;
  readonly expiresAtMs: number;
  readonly webAuthn: Pick<RouterApiWebAuthnService, 'verifyWebAuthnAuthenticationLite'>;
  readonly emailOtp: Pick<
    RouterApiEmailOtpRouteService,
    'verifyEmailOtpChallenge' | 'verifyEmailStatement' | 'consumeEmailOtpGrant'
  >;
  readonly voiceId: Pick<RouterApiWalletUnlockService, 'verifyVoiceIdOperation'>;
}): Promise<VerifiedStepUpFactorResult> {
  const proof = input.proof;
  switch (proof.kind) {
    case 'passkey': {
      if (
        input.authSource.kind !== 'passkey' ||
        proof.authority.factor.credentialIdB64u !== input.authSource.credentialIdB64u
      ) {
        return {
          ok: false,
          response: jsonFailure(403, 'scope_mismatch', 'Passkey authority changed'),
        };
      }
      const credential = proof.webauthn_authentication;
      const credentialId = webAuthnCredentialIdB64uFromCredential(credential);
      if (!credentialId.ok || credentialId.credentialIdB64u !== input.authSource.credentialIdB64u) {
        return {
          ok: false,
          response: jsonFailure(401, 'unauthorized', 'Passkey credential changed'),
        };
      }
      const verified = await input.webAuthn.verifyWebAuthnAuthenticationLite({
        userId: input.walletId,
        rpId: proof.authority.verifier.rpId,
        expectedChallenge: await walletWebAuthnChallengeB64u(input.expectedChallenge),
        expected_origin: input.requestOrigin,
        webauthn_authentication: credential,
      });
      if (!verified.success || !verified.verified) {
        return {
          ok: false,
          response: jsonFailure(
            401,
            verified.code || 'not_verified',
            verified.message || 'WebAuthn authentication verification failed',
          ),
        };
      }
      const assertionDigest = parseDigestB64u(
        base64UrlEncode(await sha256BytesUtf8(alphabetizeStringify(credential))),
      );
      const verifiedAtMs = Date.now();
      if (input.expiresAtMs <= verifiedAtMs) {
        return expiredStepUpFactor();
      }
      const factorId = parseAuthFactorId(`passkey:${input.authSource.credentialIdB64u}`);
      if (!factorId.ok) throw new Error(factorId.error.message);
      return {
        ok: true,
        factor: buildVerifiedWalletOperationPasskeyFactorResult({
          tenantId: input.operation.tenantId,
          principalId: input.operation.principalId,
          walletId: input.walletId,
          requestOrigin: input.requestOrigin,
          audience: input.requestOrigin,
          factorId: factorId.value,
          authorityRef: input.authorityRef,
          operation: input.operation,
          credentialIdB64u: proof.authority.factor.credentialIdB64u,
          assertionDigest,
          verifiedAtMs,
          expiresAtMs: input.expiresAtMs,
        }),
        unseal: { kind: 'not_requested' },
      };
    }
    case 'email_otp': {
      const isExport = input.operation.operation.operationKind === 'evm.export_key';
      const emailOtpOperation = isExport
        ? WALLET_EMAIL_OTP_EXPORT_OPERATION
        : WALLET_EMAIL_OTP_TRANSACTION_SIGN_OPERATION;
      const operationBinding = await hashEmailOtpOperationBinding({
        walletId: input.walletId,
        providerUserId: proof.authority.factor.providerUserId,
        orgId: input.operation.tenantId,
        operation: emailOtpOperation,
        requestOrigin: input.requestOrigin,
        audience: input.requestOrigin,
        authorityRef: input.authorityRef,
        ...(isExport ? {} : { operationFingerprintDigest: input.operation.digests.laneDigest }),
      });
      const verified = await verifyStepUpEmailCode(input.emailOtp, {
        code:
          proof.statement !== undefined
            ? { challengeId: proof.challenge_id, statement: proof.statement }
            : { challengeId: proof.challenge_id, otpCode: proof.otp_code },
        walletId: input.walletId,
        walletAuthMethodId: proof.authority.bindingId,
        providerUserId: proof.authority.factor.providerUserId,
        orgId: input.operation.tenantId,
        ownerProofBindingDigest: operationBinding,
        operation: emailOtpOperation,
      });
      if (!verified.ok) {
        return {
          ok: false,
          response: json(verified, { status: verified.code === 'invalid_body' ? 400 : 401 }),
        };
      }
      let verifiedChallengeId = verified.challengeId;
      if (!isExport) {
        const orgId = parseOrgId(input.operation.tenantId);
        const providerSubject = parseProviderSubject(proof.authority.factor.providerUserId);
        if (!orgId.ok) throw new Error(orgId.error.message);
        if (!providerSubject.ok) throw new Error(providerSubject.error.message);
        const consumed = await input.emailOtp.consumeEmailOtpGrant({
          subject: {
            kind: 'provider_identity',
            orgId: orgId.value,
            providerSubject: providerSubject.value,
            walletId: input.walletId,
          },
          loginGrant: verified.loginGrant,
          otpChannel: EMAIL_OTP_CHANNEL,
          operation: emailOtpOperation,
        });
        if (!consumed.ok) {
          return {
            ok: false,
            response: json(consumed, { status: consumed.code === 'invalid_body' ? 400 : 401 }),
          };
        }
        verifiedChallengeId = consumed.challengeId;
      }
      const verificationReceipt = {
        challengeId: verifiedChallengeId,
        operationFingerprint: input.expectedChallenge,
      };
      const verificationReceiptDigest = parseDigestB64u(
        base64UrlEncode(await sha256BytesUtf8(alphabetizeStringify(verificationReceipt))),
      );
      const verifiedAtMs = Date.now();
      const expiresAtMs = Math.min(input.expiresAtMs, verified.grantExpiresAtMs);
      if (expiresAtMs <= verifiedAtMs) {
        return expiredStepUpFactor();
      }
      const factorId = parseAuthFactorId(
        `email_otp:${proof.authority.factor.provider}:${proof.authority.factor.providerUserId}`,
      );
      const challengeId = parseEmailOtpChallengeId(verifiedChallengeId);
      if (!factorId.ok) throw new Error(factorId.error.message);
      if (!challengeId.ok) throw new Error(challengeId.error.message);
      return {
        ok: true,
        factor: buildVerifiedWalletOperationEmailOtpFactorResult({
          tenantId: input.operation.tenantId,
          principalId: input.operation.principalId,
          walletId: input.walletId,
          requestOrigin: input.requestOrigin,
          audience: input.requestOrigin,
          factorId: factorId.value,
          authorityRef: input.authorityRef,
          operation: input.operation,
          challengeId: challengeId.value,
          verificationReceiptDigest,
          verifiedAtMs,
          expiresAtMs,
        }),
        unseal: isExport
          ? {
              kind: 'email_otp_grant',
              grant: verified.loginGrant,
              challenge_id: verified.challengeId,
            }
          : { kind: 'not_requested' },
      };
    }
    case 'voiceid': {
      /* A VoiceID session signs without a step-up; a fresh voice check covers export only. */
      if (
        input.operation.operation.operationKind !== 'evm.export_key' ||
        input.authSource.kind !== 'voiceid' ||
        proof.authority.factor.deviceKeyId !== input.authSource.deviceKeyId
      ) {
        return {
          ok: false,
          response: jsonFailure(403, 'scope_mismatch', 'VoiceID authority changed'),
        };
      }
      const verified = await input.voiceId.verifyVoiceIdOperation({
        walletId: input.walletId,
        walletAuthMethodId: proof.authority.bindingId,
        assertion: proof.assertion,
        operationKind: 'evm.export_key',
        operationChallenge: parseDigestB64u(input.expectedChallenge),
        requestOrigin: input.requestOrigin,
        nowMs: Date.now(),
      });
      if (verified.kind === 'rejected' || !walletAuthAuthoritiesMatch(verified.authority, proof.authority)) {
        return {
          ok: false,
          response: jsonFailure(401, 'not_verified', 'VoiceID operation proof was not verified'),
        };
      }
      const verifiedAtMs = Date.now();
      const expiresAtMs = Math.min(input.expiresAtMs, verified.proof.statement.expiresAtMs);
      if (expiresAtMs <= verifiedAtMs) {
        return expiredStepUpFactor();
      }
      const factorId = parseAuthFactorId(`voiceid:${proof.authority.factor.deviceKeyId}`);
      if (!factorId.ok) throw new Error(factorId.error.message);
      return {
        ok: true,
        factor: buildVerifiedWalletOperationVoiceIdFactorResult({
          tenantId: input.operation.tenantId,
          principalId: input.operation.principalId,
          walletId: input.walletId,
          requestOrigin: input.requestOrigin,
          audience: input.requestOrigin,
          factorId: factorId.value,
          authorityRef: input.authorityRef,
          operation: input.operation,
          proof: verified.proof,
          verifiedAtMs,
          expiresAtMs,
        }),
        unseal: { kind: 'not_requested' },
      };
    }
    default:
      proof satisfies never;
      throw new Error('Unsupported ECDSA operation step-up proof');
  }
}

function expiredStepUpFactor(): VerifiedStepUpFactorResult {
  return { ok: false, response: operationStepUpFactorExpiredResponse() };
}
