import { secureRandomBase64Url } from '@shared/utils/secureRandomId';
import type { EmailOtpGrantRecord } from '../../../../core/EmailOtpStores';
import { emailOtpGrantRows, type ScopedD1Prepare } from '../../../../core/emailOtpD1Statements';
import type { D1PreparedStatementLike } from '../../../../storage/tenantRoute';
import {
  emailOtpGrantRecord,
  parseEmailOtpGrantRow,
  type D1EmailOtpGrantRow,
} from './d1EmailOtpRecords';

export class CloudflareD1EmailOtpGrantStore {
  private readonly prepare: ScopedD1Prepare;

  constructor(input: { readonly prepare: ScopedD1Prepare }) {
    this.prepare = input.prepare;
  }

  /** Stores a new login grant: the proof of one code for one operation. A consumer uses it once. */
  async issueLoginGrant(
    ttlMs: number,
    proof: Pick<
      EmailOtpGrantRecord,
      'userId' | 'walletId' | 'challengeId' | 'ownerProofBindingDigest' | 'operation'
    > & { readonly orgId: string },
  ): Promise<{ readonly loginGrant: string; readonly grantExpiresAtMs: number }> {
    const issuedAtMs = Date.now();
    const grantExpiresAtMs = issuedAtMs + ttlMs;
    const loginGrant = secureRandomBase64Url(24, 'email otp login grants');
    await emailOtpGrantRows
      .insert(
        this.prepare,
        emailOtpGrantRecord({
          grantToken: loginGrant,
          userId: proof.userId,
          walletId: proof.walletId,
          orgId: proof.orgId,
          challengeId: proof.challengeId,
          ownerProofBindingDigest: proof.ownerProofBindingDigest,
          operation: proof.operation,
          issuedAtMs,
          expiresAtMs: grantExpiresAtMs,
        }),
      )
      .run();
    return { loginGrant, grantExpiresAtMs };
  }

  async read(grantToken: string): Promise<EmailOtpGrantRecord | null> {
    const row = await emailOtpGrantRows.read(this.prepare, grantToken).first<D1EmailOtpGrantRow>();
    return parseEmailOtpGrantRow(row);
  }

  prepareConsumeMatching(record: EmailOtpGrantRecord, nowMs: number): D1PreparedStatementLike {
    return emailOtpGrantRows.consumeMatching(this.prepare, record, nowMs);
  }
}
