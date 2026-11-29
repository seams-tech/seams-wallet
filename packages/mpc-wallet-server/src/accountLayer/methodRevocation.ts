import {
  parseWalletAuthMethodId,
  type WalletAuthMethodId,
  type WalletId,
} from '@shared/utils/domainIds';
import type { WalletAuthMethodRecordV2 } from '@shared/utils/walletAuthMethodRecord';
import type { AuthWorkerTrust } from './authWorkerTrust';
import { answerMethodRemoval } from './walletFactorProof';
import type { D1WalletAuthMethodStore } from '../core/d1WalletAuthMethodStore';
import type { WalletRevokeAuthMethodResponse } from '../core/registrationContracts';
import type { CloudflareD1EmailOtpChallengeVerifier } from '../router/cloudflare/d1/emailOtp/d1EmailOtpChallengeVerifier';
import type { CloudflareD1PasskeyCustodyEnvelopeStore } from '../router/cloudflare/d1/passkeyCustody/d1PasskeyCustodyEnvelopeStore';
import type { D1WalletAuthorityStore } from '../router/cloudflare/d1/wallet/d1WalletAuthorityStore';
import type { D1PreparedStatementLike } from '../storage/tenantRoute';

// The revocation of one wallet method: the method, its envelope, its sessions and its Email OTP
// factor go in one batch. Two callers decide who can ask for it: the owner with a fresh proof of
// another method, and the Auth Worker with a removal notice.

export type OwnerWalletSessionRevocationStatementsV1 = (input: {
  readonly walletId: WalletId;
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly requestedAtMs: number;
}) => readonly D1PreparedStatementLike[];

export type MethodRevocationPorts = {
  readonly methods: Pick<D1WalletAuthMethodStore, 'readByIdV2' | 'listForWalletV2'>;
  readonly authorities: Pick<D1WalletAuthorityStore, 'readById' | 'revokeWalletAuthMethod'>;
  readonly envelopes: Pick<
    CloudflareD1PasskeyCustodyEnvelopeStore,
    'prepareMethodEnvelopeRevocationStatements'
  >;
  readonly emailOtp: Pick<CloudflareD1EmailOtpChallengeVerifier, 'prepareRevokedMethodStatements'>;
  readonly prepareOwnerWalletSessionRevocation: OwnerWalletSessionRevocationStatementsV1;
};

type Failure = Extract<WalletRevokeAuthMethodResponse, { readonly ok: false }>;

function refused(code: Failure['code'], message: string): Failure {
  return { ok: false, code, message };
}

/** The answer to a revocation of `record`. A caller can store it in the batch that revokes. */
export function walletAuthMethodRevokedResponse(
  record: WalletAuthMethodRecordV2,
): WalletRevokeAuthMethodResponse {
  const { walletId } = record;
  switch (record.kind) {
    case 'passkey':
      return {
        ok: true,
        walletId,
        authMethod: { kind: 'passkey', status: 'revoked' },
        rpId: record.rpId,
      };
    case 'email_otp':
      return { ok: true, walletId, authMethod: { kind: 'email_otp', status: 'revoked' } };
    case 'voiceid':
      return { ok: true, walletId, authMethod: { kind: 'voiceid', status: 'revoked' } };
  }
}

/** Revokes an active method. `commitStatements` runs in the same batch, or nothing runs. */
export async function revokeWalletMethod(
  ports: MethodRevocationPorts,
  input: {
    readonly method: WalletAuthMethodRecordV2;
    readonly requestedAtMs: number;
    readonly commitStatements: (
      response: WalletRevokeAuthMethodResponse,
    ) => readonly D1PreparedStatementLike[];
  },
): Promise<WalletRevokeAuthMethodResponse> {
  const { method, requestedAtMs } = input;
  const { walletId, walletAuthMethodId } = method;
  if (method.status !== 'active') {
    return refused('invalid_state', 'wallet auth method is not active');
  }
  const authority = await ports.authorities.readById(method.walletAuthorityId);
  if (!authority || authority.walletId !== walletId || authority.state !== 'active') {
    return refused('invalid_state', 'wallet auth method authority is not active');
  }
  /* The method's sealed envelope becomes unusable in the same transaction as the method and its
     sessions. The statements ride in the authority store's batch, because a second batch is a
     second outcome. */
  const envelope = await ports.envelopes.prepareMethodEnvelopeRevocationStatements({
    walletId,
    walletAuthMethodId,
    revokedAtMs: requestedAtMs,
  });
  if (envelope.kind === 'refused') return refused('invalid_state', envelope.reason);
  if (envelope.kind === 'version_mismatch') {
    return refused('conflict', 'wallet custody envelope changed; retry revocation');
  }
  const response = walletAuthMethodRevokedResponse(method);
  const revoked = await ports.authorities.revokeWalletAuthMethod({
    walletId,
    authorityId: authority.authorityId,
    walletAuthMethodId,
    expectedAuthorityRevocationEpoch: authority.revocationEpoch,
    requestedAtMs,
    sessionRevocationStatements: [
      ...ports.prepareOwnerWalletSessionRevocation({ walletId, walletAuthMethodId, requestedAtMs }),
      ...envelope.statements,
      ...input.commitStatements(response),
      /* Last, so the reference count it tests already excludes the method this batch just
         revoked. The revoked method's factor goes; the shared enrollment goes only with its
         last factor or method. */
      ...(method.kind === 'email_otp'
        ? ports.emailOtp.prepareRevokedMethodStatements({
            walletId: String(walletId),
            walletAuthMethodId: String(walletAuthMethodId),
            revokedAtMs: requestedAtMs,
          })
        : []),
    ],
  });
  switch (revoked.kind) {
    case 'would_remove_last_wallet_auth_method':
      return refused('invalid_state', 'wallet must retain at least one active auth method');
    case 'conflict':
      return refused('conflict', 'wallet auth method changed; retry revocation');
    default:
      return response;
  }
}

export type MethodRemovalReply = { readonly status: number; readonly body: object };

/**
 * The removal subscriber of the wallet server. The Auth Worker removes the method only after a
 * 200. A revocation that did not commit is a 503, and the owner can remove the method again.
 */
export async function answerRemovalNotice(
  authWorker: AuthWorkerTrust | null,
  ports: MethodRevocationPorts,
  input: { readonly notice: unknown; readonly subscriberUrl: string },
): Promise<MethodRemovalReply> {
  if (!authWorker) return { status: 503, body: { ok: false, code: 'not_configured' } };
  const nowMs = Date.now();
  const answer = await answerMethodRemoval({
    ...input,
    context: { authJwks: authWorker.jwks, authIssuer: authWorker.issuer, nowMs },
    readMethod: async (methodId) => {
      const id = parseWalletAuthMethodId(methodId);
      return id.ok ? await ports.methods.readByIdV2({ walletAuthMethodId: id.value }) : null;
    },
    activeMethodsOfWallet: async (walletId) =>
      (await ports.methods.listForWalletV2({ walletId })).filter(
        (method) => method.status === 'active',
      ),
  });
  if (answer.status !== 200 || !answer.revoke) return { status: answer.status, body: answer.body };
  const revoked = await revokeWalletMethod(ports, {
    method: answer.revoke,
    requestedAtMs: nowMs,
    commitStatements: () => [],
  });
  return revoked.ok
    ? { status: 200, body: { ok: true } }
    : { status: 503, body: { ok: false, code: revoked.code } };
}
