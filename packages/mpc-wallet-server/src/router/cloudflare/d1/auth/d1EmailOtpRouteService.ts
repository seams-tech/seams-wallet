import { WALLET_EMAIL_OTP_ACTIONS } from '@protocol/emailOtpDomain';
import { D1_BATCH_CAS_GUARD_SQL } from '../../../../storage/d1Sql';
import {
  createEmailStatementService,
  type EmailStatementService,
} from '../../../../accountLayer/emailStatementProofs';
import type { ScopedD1Prepare } from '../../../../core/emailOtpD1Statements';
import type { D1WalletAuthMethodStore } from '../../../../core/d1WalletAuthMethodStore';
import type { RouterApiServiceBag } from '../../../framework/authServicePort';
import { CloudflareD1EmailOtpGrantStore } from '../emailOtp/d1EmailOtpGrantStore';
import { maskEmail } from '../emailOtp/d1EmailOtpRecords';
import { createD1EmailOtpRateLimits } from './d1AuthorizationAssembly';
import type { NormalizedCloudflareD1RouterApiAuthServiceOptions } from './d1RouterApiAuthConfig';
import type { CloudflareD1EmailOtpServerSealRuntime } from '../emailOtp/d1EmailOtpServerSealRuntime';
import type { CloudflareD1EmailOtpChallengeService } from '../emailOtp/d1EmailOtpChallengeService';
import type { CloudflareD1EmailOtpRecoveryService } from '../emailOtp/d1EmailOtpRecoveryService';
import type { CloudflareD1GoogleEmailOtpSessionResolver } from '../emailOtp/d1GoogleEmailOtpSessionResolver';
import type { CloudflareD1OidcVerificationService } from '../oidc/d1OidcVerificationService';

type D1EmailOtpRouteServiceAssembly = {
  readonly options: NormalizedCloudflareD1RouterApiAuthServiceOptions;
  readonly emailStatements: EmailStatementService;
  readonly walletAuthMethodStore: Pick<D1WalletAuthMethodStore, 'readByIdV2'>;
  readonly emailOtpServerSeal: CloudflareD1EmailOtpServerSealRuntime;
  readonly emailOtpChallengeService: CloudflareD1EmailOtpChallengeService;
  readonly emailOtpRecoveryService: CloudflareD1EmailOtpRecoveryService;
  readonly googleEmailOtpSessions: CloudflareD1GoogleEmailOtpSessionResolver;
  readonly oidcVerification: CloudflareD1OidcVerificationService;
};

/** The proofs of Email OTP methods by statements of the Auth Worker, over this deployment's D1. */
export function createD1EmailStatementService(
  assembly: Pick<D1EmailOtpRouteServiceAssembly, 'options' | 'walletAuthMethodStore'>,
): EmailStatementService {
  const { options } = assembly;
  const prepare: ScopedD1Prepare = (sql, values) =>
    options.database
      .prepare(sql)
      .bind(options.namespace, options.orgId, options.projectId, options.envId, ...values);
  const grants = new CloudflareD1EmailOtpGrantStore({ prepare });
  const rateLimits = createD1EmailOtpRateLimits(options, prepare);
  return createEmailStatementService({
    authWorker: options.authWorker ?? null,
    prepare,
    batchGuard: () => options.database.prepare(D1_BATCH_CAS_GUARD_SQL),
    readMethod: (walletAuthMethodId) =>
      assembly.walletAuthMethodStore.readByIdV2({ walletAuthMethodId }),
    consumeRateLimit: ({ walletId, userId, orgId, clientIp }) =>
      rateLimits.consume({
        kind: 'wallet',
        scope: 'challenge',
        action: WALLET_EMAIL_OTP_ACTIONS.login,
        walletId,
        userId,
        orgId,
        clientIp,
      }),
    issueLoginGrant: (proof) => grants.issueLoginGrant(options.emailOtp.grantTtlMs, proof),
    maskEmail,
    now: Date.now,
  });
}

export function createD1EmailOtpRouteService(
  assembly: D1EmailOtpRouteServiceAssembly,
): RouterApiServiceBag['emailOtp'] {
  return {
    ...assembly.emailStatements,
    prepareEmailOtpOwnerProof: assembly.emailOtpChallengeService.prepareEmailOtpOwnerProof.bind(
      assembly.emailOtpChallengeService,
    ),
    enrollEmailOtpFactor: assembly.emailOtpServerSeal.enrollEmailOtpFactor.bind(
      assembly.emailOtpServerSeal,
    ),
    consumeEmailOtpGrant: assembly.emailOtpRecoveryService.consumeEmailOtpGrant.bind(
      assembly.emailOtpRecoveryService,
    ),
    createEmailOtpChallenge: assembly.emailOtpChallengeService.createEmailOtpChallenge.bind(
      assembly.emailOtpChallengeService,
    ),
    createEmailOtpEnrollmentChallenge:
      assembly.emailOtpChallengeService.createEmailOtpEnrollmentChallenge.bind(
        assembly.emailOtpChallengeService,
      ),
    isEmailOtpStrongAuthRequired:
      assembly.emailOtpRecoveryService.isEmailOtpStrongAuthRequired.bind(
        assembly.emailOtpRecoveryService,
      ),
    markEmailOtpStrongAuthSatisfied:
      assembly.emailOtpRecoveryService.markEmailOtpStrongAuthSatisfied.bind(
        assembly.emailOtpRecoveryService,
      ),
    readActiveEmailOtpEnrollment:
      assembly.emailOtpRecoveryService.readActiveEmailOtpEnrollment.bind(
        assembly.emailOtpRecoveryService,
      ),
    readEmailOtpEnrollment: assembly.emailOtpRecoveryService.readEmailOtpEnrollment.bind(
      assembly.emailOtpRecoveryService,
    ),
    readEmailOtpOutboxEntry: assembly.emailOtpChallengeService.readEmailOtpOutboxEntry.bind(
      assembly.emailOtpChallengeService,
    ),
    evaluateEmailOtpFactor: assembly.emailOtpServerSeal.evaluateEmailOtpFactor.bind(
      assembly.emailOtpServerSeal,
    ),
    validateGoogleEmailOtpRegistrationCandidateWallet:
      assembly.googleEmailOtpSessions.validateRegistrationCandidateWallet.bind(
        assembly.googleEmailOtpSessions,
      ),
    verifyEmailOtpChallenge: assembly.emailOtpChallengeService.verifyEmailOtpChallenge.bind(
      assembly.emailOtpChallengeService,
    ),
    verifyEmailOtpWalletRecoveryChallenge:
      assembly.emailOtpChallengeService.verifyEmailOtpWalletRecoveryChallenge.bind(
        assembly.emailOtpChallengeService,
      ),
    verifyGoogleLogin: assembly.oidcVerification.verifyGoogleLogin.bind(assembly.oidcVerification),
  };
}
