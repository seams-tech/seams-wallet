import { sha256HexUtf8 } from '@shared/utils/digests';
import {
  parseWalletAuthMethodId,
  type WalletAuthMethodId,
  type WalletId,
} from '@shared/utils/domainIds';
import { hasExactKeys } from '@shared/utils/exactKeys';
import type { WalletAuthMethodRecordV2 } from '@shared/utils/walletAuthMethodRecord';
import { verifyMethodRequest } from '../../../auth/src/proofs/tokens';
import { json, readJson } from '../router/framework/http';
import type { FetchRouterApiContext } from '../router/transport/fetch/createFetchRouter';
import type { AuthWorkerTrust } from './authWorkerTrust';

// The answer of the wallet server about a method of a wallet. Two cases ask. The wallet made the
// method itself, in a recovery or on a linked device: auth has no login session there, so it
// adds the method of this answer. Or the owner removed the method from the wallet: auth then
// stops the sign-ins with it.

const METHOD_SOURCE_PATH = '/wallet/method-source';

type MethodAnswer = { readonly status: number; readonly body: object };

export type MethodSourcePorts = {
  readMethod(id: WalletAuthMethodId): Promise<WalletAuthMethodRecordV2 | null>;
  /** The verified address of the wallet's email enrollment. */
  readVerifiedEmail(walletId: WalletId): Promise<string | null>;
  now(): number;
};

export async function answerMethodRequest(
  authWorker: AuthWorkerTrust | null,
  ports: MethodSourcePorts,
  input: { readonly request: unknown; readonly sourceUrl: string },
): Promise<MethodAnswer> {
  if (!authWorker) return { status: 503, body: { ok: false, code: 'not_configured' } };
  const request = await verifyMethodRequest(input.request, {
    ...authWorker,
    audience: input.sourceUrl,
    nowMs: ports.now(),
  });
  if (!request.ok) return { status: 401, body: { ok: false, code: 'invalid_request' } };
  const id = parseWalletAuthMethodId(request.methodId);
  const method = id.ok ? await ports.readMethod(id.value) : null;
  const notFound = { status: 404, body: { ok: false, code: 'not_found' } };
  // The account ID of a wallet's account is the wallet ID.
  if (!method || method.walletId !== request.accountId) return notFound;
  if (method.status === 'revoked') {
    return { status: 404, body: { ok: false, code: 'method_revoked' } };
  }
  if (method.status !== 'active') return notFound;
  switch (method.kind) {
    case 'passkey': {
      const { rpId, credentialIdB64u, counter } = method;
      const publicKeyB64u = method.credentialPublicKeyB64u;
      const passkey = { kind: 'passkey', rpId, credentialIdB64u, publicKeyB64u, counter };
      return { status: 200, body: { ok: true, method: passkey } };
    }
    case 'email_otp': {
      const email = (await ports.readVerifiedEmail(method.walletId))?.toLowerCase();
      // Auth sends codes to the address, so it must be the address of the method.
      if (!email || (await sha256HexUtf8(email)) !== method.emailHashHex) return notFound;
      return { status: 200, body: { ok: true, method: { kind: 'email_otp', email } } };
    }
    case 'voiceid':
      // Auth makes the device key of VoiceID itself.
      return notFound;
  }
}

export async function handleAuthMethodSource(ctx: FetchRouterApiContext): Promise<Response | null> {
  if (ctx.method !== 'POST' || ctx.pathname !== METHOD_SOURCE_PATH) return null;
  const body: unknown = await readJson(ctx.request);
  if (!hasExactKeys(body, ['accountId', 'request'])) {
    return json({ ok: false, code: 'invalid_body' }, { status: 400 });
  }
  const { origin } = new URL(ctx.request.url);
  const reply = await ctx.service.walletAuthMethods.answerMethodRequest({
    request: body.request,
    sourceUrl: `${origin}${METHOD_SOURCE_PATH}`,
  });
  return json(reply.body, { status: reply.status });
}
