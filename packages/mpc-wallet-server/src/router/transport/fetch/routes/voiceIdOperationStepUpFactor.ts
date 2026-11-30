import type { CapabilityOperationEnvelope } from '@protocol/authorization/operationFingerprint';
import { parseAuthFactorId } from '@protocol/authorization/capabilityKinds';
import type { VoiceIdOperationKind } from '@protocol/authorization/voiceIdDeviceAssertion';
import type { WalletId } from '@protocol/domainIds';
import {
  walletAuthAuthoritiesMatch,
  type VoiceIdWalletAuthAuthority,
  type WalletAuthAuthorityRef,
} from '@protocol/walletAuthAuthority';
import type { DigestB64u } from '@shared/utils/canonicalPrimitives';
import {
  buildVerifiedWalletOperationVoiceIdFactorResult,
  type VerifiedWalletOperationFactorResult,
} from '../../../../authorization/factorEvidence';
import type { SessionOrigin } from '../../../../authorization/domain';
import type { RouterApiWalletUnlockService } from '../../../framework/authServicePort';
import { jsonFailure } from '../../../framework/http';
import { operationStepUpFactorExpiredResponse } from '../../../domains/signingOperations/routerAbOperationStepUp';

/**
 * Checks the voice check of one operation: the enrolled device key signed the operation's
 * challenge after a local voice match. The ECDSA and NEAR step-ups, and the ECDSA export, take
 * it as they take a passkey assertion over the same challenge.
 */
export async function verifyVoiceIdOperationStepUpFactor(input: {
  readonly voiceId: Pick<RouterApiWalletUnlockService, 'verifyVoiceIdOperation'>;
  readonly authority: VoiceIdWalletAuthAuthority;
  readonly assertion: unknown;
  readonly operationKind: VoiceIdOperationKind;
  readonly operationChallenge: DigestB64u;
  readonly operation: CapabilityOperationEnvelope;
  readonly walletId: WalletId;
  readonly requestOrigin: SessionOrigin;
  readonly authorityRef: WalletAuthAuthorityRef;
  readonly expiresAtMs: number;
}): Promise<
  | { readonly ok: true; readonly factor: VerifiedWalletOperationFactorResult }
  | { readonly ok: false; readonly response: Response }
> {
  const verified = await input.voiceId.verifyVoiceIdOperation({
    walletId: input.walletId,
    walletAuthMethodId: input.authority.bindingId,
    assertion: input.assertion,
    operationKind: input.operationKind,
    operationChallenge: input.operationChallenge,
    requestOrigin: input.requestOrigin,
    nowMs: Date.now(),
  });
  if (
    verified.kind === 'rejected' ||
    !walletAuthAuthoritiesMatch(verified.authority, input.authority)
  ) {
    return {
      ok: false,
      response: jsonFailure(401, 'not_verified', 'VoiceID operation proof was not verified'),
    };
  }
  const verifiedAtMs = Date.now();
  const expiresAtMs = Math.min(input.expiresAtMs, verified.proof.statement.expiresAtMs);
  if (expiresAtMs <= verifiedAtMs) {
    return { ok: false, response: operationStepUpFactorExpiredResponse() };
  }
  const factorId = parseAuthFactorId(`voiceid:${input.authority.factor.deviceKeyId}`);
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
  };
}
