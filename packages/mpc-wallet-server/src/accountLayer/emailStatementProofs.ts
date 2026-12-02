import type { WalletAuthMethodId, WalletId } from '@protocol/domainIds';
import type {
  WalletEmailOtpLoginOperation,
  WalletEmailOtpStatementOperation,
} from '@protocol/emailOtpDomain';
import { isAccountWalletId } from '@protocol/registration/registrationIds';
import { failure } from '@shared/utils/failure';
import { secureRandomBase64Url } from '@shared/utils/secureRandomId';
import type { WalletAuthMethodRecordV2 } from '@protocol/walletAuthMethodRecord';
import type { ScopedD1Prepare } from '../core/emailOtpD1Statements';
import type { D1PreparedStatementLike } from '../storage/tenantRoute';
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
  readonly operation: WalletEmailOtpStatementOperation;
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
    input: StatementInput & { readonly operation: WalletEmailOtpLoginOperation },
  ): Promise<({ readonly ok: true; readonly challengeId: string } & EmailLoginGrant) | Refusal>;
  /**
   * Checks the statement and uses its challenge, with no login grant: the proof of an operation
   * that releases no factor, such as the source of an addition.
   */
  consumeEmailStatement(
    input: StatementInput,
  ): Promise<{ readonly ok: true; readonly challengeId: string } | Refusal>;
  /**
   * Checks the statement, and gives the statements that use its challenge in the caller's batch,
   * with no login grant. A batch that does not commit leaves the challenge for a retry.
   */
  prepareEmailStatement(input: StatementInput): Promise<
    | {
        readonly ok: true;
        readonly challengeId: string;
        readonly consumeInBatch: readonly D1PreparedStatementLike[];
      }
    | Refusal
  >;
}

type StatementInput = EmailStatementScope & {
  readonly userId: string;
  readonly orgId: string;
  readonly challenge: string;
  readonly statement: string;
};

export type EmailStatementPorts = {
  /** Null: this deployment trusts no Auth Worker. */
  readonly authWorker: AuthWorkerTrust | null;
  readonly prepare: ScopedD1Prepare;
  /** The statement that aborts a batch when the statement before it changed no row. */
  batchGuard(): D1PreparedStatementLike;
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
/**
 * The old sign-in makes a wallet with no account, also while this server trusts an Auth Worker. The
 * Auth Worker sends no code for it, so this server does. The ID says which one it is: only Seams
 * Auth makes the ID of an account. A copied account keeps the ID and the code of its old wallet.
 */
const NO_ACCOUNT_WALLET = failure('not_configured', 'The wallet is not the wallet of an account');

export function createEmailStatementService(ports: EmailStatementPorts): EmailStatementService {
  /** Checks the statement against the method that this server pinned. */
  async function checkStatement(input: StatementInput): Promise<{ readonly ok: true } | Refusal> {
    if (!ports.authWorker) return NOT_CONFIGURED;
    const method = await ports.readMethod(input.walletAuthMethodId);
    if (!method || method.walletId !== input.walletId) {
      return failure('challenge_wallet_mismatch', 'The method is not a method of this wallet');
    }
    const proven = await verifyWalletFactorProof({
      method,
      challenge: input.challenge,
      proof: { factor: 'email_code', statement: input.statement },
      emailPurpose: input.operation,
      context: {
        passkeyOrigins: [],
        authWorker: ports.authWorker,
        nowMs: ports.now(),
      },
    });
    return proven.ok ? { ok: true } : failure('challenge_expired_or_invalid', proven.message);
  }

  // The delete uses the challenge at most once, and only for the scope that it was issued for.
  const deleteChallenge = (input: StatementInput, nowMs: number, returning: string) =>
    ports.prepare(
      `DELETE FROM wallet_proof_challenges
        WHERE namespace = ? AND org_id = ? AND project_id = ? AND env_id = ?
          AND challenge = ? AND wallet_id = ? AND wallet_auth_method_id = ? AND operation = ?
          AND owner_proof_binding_digest = ? AND expires_at_ms > ?${returning}`,
      [input.challenge, ...scopeValues(input), nowMs],
    );

  async function consumeEmailStatement(
    input: StatementInput,
  ): Promise<{ readonly ok: true; readonly challengeId: string } | Refusal> {
    const checked = await checkStatement(input);
    if (!checked.ok) return checked;
    const used = await deleteChallenge(input, ports.now(), '\n        RETURNING challenge').first<{
      challenge: string;
    }>();
    if (!used) {
      return failure('challenge_expired_or_invalid', 'The proof challenge is used or expired');
    }
    return { ok: true, challengeId: input.challenge };
  }

  return {
    consumeEmailStatement,
    async prepareEmailStatement(input) {
      const checked = await checkStatement(input);
      if (!checked.ok) return checked;
      const nowMs = ports.now();
      const open = await ports
        .prepare(
          `SELECT challenge FROM wallet_proof_challenges
            WHERE namespace = ? AND org_id = ? AND project_id = ? AND env_id = ?
              AND challenge = ? AND wallet_id = ? AND wallet_auth_method_id = ? AND operation = ?
              AND owner_proof_binding_digest = ? AND expires_at_ms > ?`,
          [input.challenge, ...scopeValues(input), nowMs],
        )
        .first<{ challenge: string }>();
      if (!open) {
        return failure('challenge_expired_or_invalid', 'The proof challenge is used or expired');
      }
      // The guard aborts the caller's batch when the delete finds the challenge already used.
      return {
        ok: true,
        challengeId: input.challenge,
        consumeInBatch: [deleteChallenge(input, nowMs, ''), ports.batchGuard()],
      };
    },
    async createEmailStatementChallenge(input) {
      if (!ports.authWorker) return NOT_CONFIGURED;
      if (!isAccountWalletId(input.walletId)) return NO_ACCOUNT_WALLET;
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
      const consumed = await consumeEmailStatement(input);
      if (!consumed.ok) return consumed;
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

/**
 * Issues the challenge of a code that the Auth Worker sends, for a client that takes one. Null:
 * this server sends the code itself, because it trusts no Auth Worker or the wallet is not the
 * wallet of an account.
 */
export async function issueAuthWorkerChallenge(
  statements: Pick<EmailStatementService, 'createEmailStatementChallenge'>,
  input: Parameters<EmailStatementService['createEmailStatementChallenge']>[0],
): Promise<
  | {
      readonly ok: true;
      readonly proofChallenge: EmailStatementChallenge & {
        readonly ownerProofBindingDigest: string;
      };
    }
  | Refusal
  | null
> {
  const issued = await statements.createEmailStatementChallenge(input);
  if (!issued.ok) return issued.code === 'not_configured' ? null : issued;
  const { ok: _ok, ...challenge } = issued;
  return {
    ok: true,
    proofChallenge: { ...challenge, ownerProofBindingDigest: input.ownerProofBindingDigest },
  };
}
