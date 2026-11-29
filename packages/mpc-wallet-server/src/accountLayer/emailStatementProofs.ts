import type { WalletAuthMethodId, WalletId } from '@shared/utils/domainIds';
import type { WalletEmailOtpLoginOperation } from '@shared/utils/emailOtpDomain';
import { failure } from '@shared/utils/failure';
import { secureRandomBase64Url } from '@shared/utils/secureRandomId';
import type { WalletAuthMethodRecordV2 } from '@shared/utils/walletAuthMethodRecord';
import type { ScopedD1Prepare } from '../core/emailOtpD1Statements';
import type { AuthWorkerTrust } from './authWorkerTrust';
import { verifyWalletFactorProof } from './walletFactorProof';

// The proof of an Email OTP method by a statement of the Auth Worker. The Auth Worker sends and
// checks the code. This server issues the challenge, checks the statement against the method
// that it pinned, and answers a login grant, which is the proof that each Email OTP operation
// takes. The factor release and its POPRF key stay here.

const CHALLENGE_TTL_MS = 10 * 60_000;

type EmailStatementScope = {
  readonly walletId: WalletId;
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly operation: WalletEmailOtpLoginOperation;
  /** Binds the wallet, the provider identity, the operation and the request origin. */
  readonly ownerProofBindingDigest: string;
};

type Refusal = { readonly ok: false; readonly code: string; readonly message: string };

/** The browser sends the code request to the Auth Worker with this challenge. */
type EmailStatementChallenge = {
  readonly challenge: string;
  readonly expiresAtMs: number;
  readonly authUrl: string;
  readonly emailHint: string;
};

type EmailLoginGrant = { readonly loginGrant: string; readonly grantExpiresAtMs: number };

export interface EmailStatementService {
  createEmailStatementChallenge(
    input: EmailStatementScope & {
      readonly userId: string;
      readonly orgId: string;
      readonly email: string;
      readonly clientIp?: string;
    },
  ): Promise<({ readonly ok: true } & EmailStatementChallenge) | Refusal>;
  verifyEmailStatement(
    input: EmailStatementScope & {
      readonly userId: string;
      readonly orgId: string;
      readonly challenge: string;
      readonly statement: string;
    },
  ): Promise<({ readonly ok: true; readonly challengeId: string } & EmailLoginGrant) | Refusal>;
}

export type EmailStatementPorts = {
  /** Null: this deployment trusts no Auth Worker. */
  readonly authWorker: AuthWorkerTrust | null;
  readonly prepare: ScopedD1Prepare;
  readMethod(walletAuthMethodId: WalletAuthMethodId): Promise<WalletAuthMethodRecordV2 | null>;
  consumeRateLimit(input: {
    readonly walletId: string;
    readonly userId: string;
    readonly orgId: string;
    readonly clientIp?: string;
  }): Promise<{ readonly ok: true } | Refusal>;
  issueLoginGrant(input: {
    readonly userId: string;
    readonly walletId: string;
    readonly orgId: string;
    readonly challengeId: string;
    readonly ownerProofBindingDigest: string;
    readonly operation: WalletEmailOtpLoginOperation;
  }): Promise<EmailLoginGrant>;
  maskEmail(email: string): string;
  now(): number;
};

const NOT_CONFIGURED = failure('not_configured', 'This deployment has no Auth Worker');

export function createEmailStatementService(ports: EmailStatementPorts): EmailStatementService {
  return {
    async createEmailStatementChallenge(input) {
      if (!ports.authWorker) return NOT_CONFIGURED;
      const allowed = await ports.consumeRateLimit(input);
      if (!allowed.ok) return allowed;
      const nowMs = ports.now();
      const challenge = secureRandomBase64Url(32, 'wallet proof challenges');
      const expiresAtMs = nowMs + CHALLENGE_TTL_MS;
      await ports
        .prepare(
          `DELETE FROM wallet_proof_challenges
            WHERE namespace = ? AND org_id = ? AND project_id = ? AND env_id = ?
              AND expires_at_ms <= ?`,
          [nowMs],
        )
        .run();
      await ports
        .prepare(
          `INSERT INTO wallet_proof_challenges (
             namespace, org_id, project_id, env_id, challenge, wallet_id, wallet_auth_method_id,
             operation, owner_proof_binding_digest, expires_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [challenge, ...scopeValues(input), expiresAtMs],
        )
        .run();
      return {
        ok: true,
        challenge,
        expiresAtMs,
        authUrl: ports.authWorker.issuer,
        emailHint: ports.maskEmail(input.email),
      };
    },

    async verifyEmailStatement(input) {
      if (!ports.authWorker) return NOT_CONFIGURED;
      const method = await ports.readMethod(input.walletAuthMethodId);
      if (!method || method.walletId !== input.walletId) {
        return failure('challenge_wallet_mismatch', 'The method is not a method of this wallet');
      }
      const nowMs = ports.now();
      const proven = await verifyWalletFactorProof({
        method,
        challenge: input.challenge,
        proof: { factor: 'email_code', statement: input.statement },
        context: {
          passkeyOrigins: [],
          authJwks: ports.authWorker.jwks,
          authIssuer: ports.authWorker.issuer,
          nowMs,
        },
      });
      if (!proven.ok) return failure('challenge_expired_or_invalid', proven.message);
      // The delete uses the challenge at most once, and only for the scope that it was issued for.
      const used = await ports
        .prepare(
          `DELETE FROM wallet_proof_challenges
            WHERE namespace = ? AND org_id = ? AND project_id = ? AND env_id = ?
              AND challenge = ? AND wallet_id = ? AND wallet_auth_method_id = ? AND operation = ?
              AND owner_proof_binding_digest = ? AND expires_at_ms > ?
          RETURNING challenge`,
          [input.challenge, ...scopeValues(input), nowMs],
        )
        .first<{ challenge: string }>();
      if (!used) {
        return failure('challenge_expired_or_invalid', 'The proof challenge is used or expired');
      }
      const grant = await ports.issueLoginGrant({
        userId: input.userId,
        walletId: input.walletId,
        orgId: input.orgId,
        challengeId: input.challenge,
        ownerProofBindingDigest: input.ownerProofBindingDigest,
        operation: input.operation,
      });
      return { ok: true, challengeId: input.challenge, ...grant };
    },
  };
}

function scopeValues(scope: EmailStatementScope): readonly string[] {
  return [scope.walletId, scope.walletAuthMethodId, scope.operation, scope.ownerProofBindingDigest];
}
