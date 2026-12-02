import {
  reconcileWalletPlacementSession,
  type WalletPlacementSession,
} from './reconcileWalletPlacement';
import { saveWalletMoveRequest } from './walletMoveLocator';
import type { Variant } from '@shared/utils/variant';
import { requireRecord, requireCanonicalString } from '@shared/utils/validation';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import {
  parseWalletMoveRequest,
  parseWalletMoveStatus,
  type WalletMoveRequest,
  type WalletMoveStatus,
  type WalletMoveStatusResult,
} from '@/SeamsWeb/publicApi/placement';
import { IndexedDBManager } from '@/core/indexedDB';
import type { WalletAuthenticationState } from '@/core/types/seams';
import type { BrowserSigningSurface } from '@/SeamsWeb/signingSurface/BrowserSigningSurface';
import {
  WalletHostOwnerRequestTransportError,
  type WalletHostManagementRequestV1,
} from '@/SeamsWeb/operations/devices/walletHostOwnerAuthority';
import { redactCredentialExtensionOutputs } from '@/core/signingEngine/webauthnAuth/credentials/credentialExtensions';
import { WALLET_EMAIL_OTP_RELOCATION_OPERATION } from '@protocol/emailOtpDomain';
import {
  codeSenderField,
  confirmOwnerEmailCode,
  ownerEmailChallenge,
} from '@/SeamsWeb/operations/authMethods/emailOtp/ownerEmailCode';

const PATH = '/wallet/placement/v1/relocations';
type Context = WalletPlacementSession & {
  readonly managementRequest: WalletHostManagementRequestV1;
  readonly signingEngine: Pick<
    BrowserSigningSurface,
    | 'getAuthenticationCredentialsSerialized'
    | 'requestEmailOtpOwnerConfirmation'
    | 'getEmailOtpAuthClient'
    | 'getSignerWorkerContext'
  >;
};
type EmailChallenge = Awaited<ReturnType<typeof ownerEmailChallenge>>;
type Challenge = {
  readonly challengeB64u: string;
  readonly expiresAtMs: number;
  readonly factor: { readonly kind: 'passkey' } | ({ readonly kind: 'email_otp' } & EmailChallenge);
};
/** The email factor as the Gateway answers it: its own code, or a code of the Auth Worker. */
type EmailFactorAnswer = {
  readonly kind: 'email_otp';
  readonly answer: Parameters<typeof ownerEmailChallenge>[1];
  readonly walletAuthMethodId: string;
};
type MoveContext = {
  readonly host: Context;
  readonly request: WalletMoveRequest;
  readonly authentication: Variant<WalletAuthenticationState, 'kind', 'authenticated'>;
};

function assertAuthentication(context: MoveContext): void {
  if (context.host.readAuthentication() !== context.authentication)
    throw new Error('Wallet authentication changed during relocation approval');
}

function parseChallenge(
  raw: unknown,
  request: WalletMoveRequest,
): Omit<Challenge, 'factor'> & {
  readonly factor: { readonly kind: 'passkey' } | EmailFactorAnswer;
} {
  const value = requireRecord(raw, 'Wallet relocation challenge');
  if (
    value.kind !== 'challenge' ||
    value.walletId !== request.walletId ||
    value.moveId !== request.moveId ||
    value.destinationRegion !== request.destinationRegion ||
    value.expectedGeneration !== request.expectedGeneration ||
    typeof value.requestDigest !== 'string' ||
    !/^[a-f0-9]{64}$/u.test(value.requestDigest) ||
    typeof value.expiresAtMs !== 'number' ||
    !Number.isSafeInteger(value.expiresAtMs) ||
    value.expiresAtMs <= Date.now()
  )
    throw new Error('Wallet relocation challenge does not match the requested move');
  const challengeB64u = parseDigestB64u(value.challengeB64u);
  const factor = requireRecord(value.factor, 'Wallet relocation factor');
  if (factor.kind === 'passkey')
    return { challengeB64u, expiresAtMs: value.expiresAtMs, factor: { kind: 'passkey' } };
  if (factor.kind !== 'email_otp') throw new Error('Wallet relocation factor is unsupported');
  if (Object.hasOwn(factor, 'proofChallenge'))
    return {
      challengeB64u,
      expiresAtMs: value.expiresAtMs,
      factor: {
        kind: 'email_otp',
        answer: { proofChallenge: requireRecord(factor.proofChallenge, 'Proof challenge') },
        walletAuthMethodId: requireCanonicalString(factor.walletAuthMethodId, 'Email method'),
      },
    };
  const delivery = requireRecord(factor.delivery, 'Wallet relocation email delivery');
  return {
    challengeB64u,
    expiresAtMs: value.expiresAtMs,
    factor: {
      kind: 'email_otp',
      answer: {
        challengeId: requireCanonicalString(factor.challengeId, 'OTP challenge'),
        emailHint: requireCanonicalString(delivery.emailHint, 'Email hint'),
      },
      walletAuthMethodId: '',
    },
  };
}

async function requestChallenge(context: MoveContext): Promise<Challenge> {
  assertAuthentication(context);
  const response = await context.host.managementRequest.request({
    walletId: context.request.walletId,
    method: 'POST',
    canonicalPath: `${PATH}/challenge`,
    body: { ...context.request, ...codeSenderField(context.host.signingEngine) },
  });
  assertAuthentication(context);
  if (response.status !== 200)
    throw new Error(`Wallet relocation challenge failed (${response.status})`);
  const { factor, ...challenge } = parseChallenge(response.body, context.request);
  if (factor.kind === 'passkey') return { ...challenge, factor };
  // For a code of the Auth Worker, the email worker asks the Auth Worker to send it.
  const email = await ownerEmailChallenge(context.host.signingEngine, factor.answer, {
    walletId: context.request.walletId,
    walletAuthMethodId: factor.walletAuthMethodId,
    operation: WALLET_EMAIL_OTP_RELOCATION_OPERATION,
  });
  assertAuthentication(context);
  return { ...challenge, factor: { kind: 'email_otp', ...email } };
}

async function resend(context: MoveContext): Promise<EmailChallenge> {
  const { factor } = await requestChallenge(context);
  if (factor.kind !== 'email_otp') throw new Error('Wallet relocation factor changed');
  const { kind: _kind, ...email } = factor;
  return email;
}

async function collectProof(context: MoveContext, challenge: Challenge) {
  switch (challenge.factor.kind) {
    case 'passkey': {
      const selected = await IndexedDBManager.resolveSelectedWalletAuthority(
        context.request.walletId,
      );
      assertAuthentication(context);
      if (selected.kind !== 'resolved' || selected.authMethod.kind !== 'passkey')
        throw new Error('Wallet relocation requires the selected owner passkey');
      const credential = await context.host.signingEngine.getAuthenticationCredentialsSerialized({
        subjectId: context.request.walletId,
        challengeB64u: challenge.challengeB64u,
        allowCredentials: [
          { id: selected.authMethod.credentialIdB64u, type: 'public-key', transports: [] },
        ],
        includeSecondPrfOutput: false,
      });
      return { kind: 'passkey' as const, credential: redactCredentialExtensionOutputs(credential) };
    }
    case 'email_otp': {
      const { kind: _kind, ...email } = challenge.factor;
      const code = await confirmOwnerEmailCode(context.host.signingEngine, {
        purpose: 'move_wallet',
        walletId: context.request.walletId,
        challenge: email,
        resend: resend.bind(null, context),
        confirmerText: {
          title: 'Move wallet region',
          body: `Enter the code to move this wallet to ${context.request.destinationRegion}.`,
        },
      });
      return { kind: 'email_otp' as const, ...code };
    }
    default:
      return assertNever(challenge.factor);
  }
}

function assertNever(value: never): never {
  throw new Error(`Unsupported wallet relocation factor: ${String(value)}`);
}

async function submit(
  context: MoveContext,
  body: WalletMoveRequest & {
    readonly sourceProof: Awaited<ReturnType<typeof collectProof>> | null;
  },
) {
  assertAuthentication(context);
  return context.host.managementRequest.request({
    walletId: context.request.walletId,
    method: 'POST',
    canonicalPath: PATH,
    body,
  });
}

export async function requestWalletMove(
  host: Context,
  raw: WalletMoveRequest,
): Promise<WalletMoveStatusResult> {
  const request = parseWalletMoveRequest(raw);
  const authentication = host.readAuthentication();
  if (authentication.kind !== 'authenticated' || authentication.walletId !== request.walletId)
    return { ok: false, code: 'wallet_unlock_required' };
  const context: MoveContext = { host, request, authentication };
  const existing = await host.managementRequest.request({
    walletId: request.walletId,
    method: 'GET',
    canonicalPath: `${PATH}/${encodeURIComponent(request.moveId)}?walletId=${encodeURIComponent(request.walletId)}`,
  });
  assertAuthentication(context);
  if (existing.status === 200) return matchingMove(existing.body, context);
  if (existing.status === 401 || existing.status === 403)
    return { ok: false, code: 'unauthorized' };
  if (existing.status !== 404) return { ok: false, code: 'transport_unavailable' };
  await saveWalletMoveRequest(request);
  assertAuthentication(context);
  const resumed = await submit(context, {
    walletId: request.walletId,
    moveId: request.moveId,
    destinationRegion: request.destinationRegion,
    expectedGeneration: request.expectedGeneration,
    sourceProof: null,
  });
  assertAuthentication(context);
  if (resumed.status === 200) return matchingMove(resumed.body, context);
  if (resumed.status === 401 || resumed.status === 403) return { ok: false, code: 'unauthorized' };
  if (!requiresOwnerApproval(resumed)) return { ok: false, code: 'transport_unavailable' };
  const challenge = await requestChallenge(context);
  const sourceProof = await collectProof(context, challenge);
  assertAuthentication(context);
  if (challenge.expiresAtMs <= Date.now()) throw new Error('Wallet relocation approval expired');
  const body = {
    walletId: request.walletId,
    moveId: request.moveId,
    destinationRegion: request.destinationRegion,
    expectedGeneration: request.expectedGeneration,
    sourceProof,
  };
  let response: Awaited<ReturnType<typeof submit>>;
  try {
    response = await submit(context, body);
  } catch (error) {
    if (!(error instanceof WalletHostOwnerRequestTransportError) || error.code !== 'network_error')
      throw error;
    response = await submit(context, body);
  }
  assertAuthentication(context);
  if (response.status === 401 || response.status === 403)
    return { ok: false, code: 'unauthorized' };
  if (response.status !== 200) return { ok: false, code: 'transport_unavailable' };
  return matchingMove(response.body, context);
}

async function matchingMove(raw: unknown, context: MoveContext): Promise<WalletMoveStatusResult> {
  const request = context.request;
  let status: WalletMoveStatus;
  try {
    status = parseWalletMoveStatus(raw, request.moveId);
    const identity = status.state === 'moving' ? status.move : status;
    if (
      identity.destinationRegion !== request.destinationRegion ||
      identity.sourceGeneration !== request.expectedGeneration
    )
      throw new Error('Wallet relocation conflicts with the request');
  } catch {
    return { ok: false, code: 'invalid_response' };
  }
  await reconcileWalletPlacementSession(context.host, request.walletId, status);
  if (context.host.readAuthentication() !== context.authentication)
    return { ok: false, code: 'wallet_unlock_required' };
  return { ok: true, status };
}

function requiresOwnerApproval(response: {
  readonly status: number;
  readonly body: unknown;
}): boolean {
  if (response.status !== 409) return false;
  try {
    const body = requireRecord(response.body, 'Wallet relocation approval result');
    return body.ok === false && body.code === 'owner_approval_required';
  } catch {
    return false;
  }
}
