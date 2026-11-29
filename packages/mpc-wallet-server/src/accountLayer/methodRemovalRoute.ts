import { hasExactKeys } from '@shared/utils/exactKeys';
import { json, readJson } from '../router/framework/http';
import type { FetchRouterApiContext } from '../router/transport/fetch/createFetchRouter';

const METHOD_REMOVAL_PATH = '/wallet/method-removal';

/**
 * The removal subscriber that the Auth Worker calls before it removes a method. The notice is
 * signed for the URL of this route. The account of a wallet has the ID of the wallet. The body also
 * names the account, so that a router can send the request to the wallet's home region.
 */
export async function handleAuthMethodRemoval(
  ctx: FetchRouterApiContext,
): Promise<Response | null> {
  if (ctx.method !== 'POST' || ctx.pathname !== METHOD_REMOVAL_PATH) return null;
  const body: unknown = await readJson(ctx.request);
  if (!hasExactKeys(body, ['accountId', 'notice'])) {
    return json({ ok: false, code: 'invalid_body' }, { status: 400 });
  }
  const { origin } = new URL(ctx.request.url);
  const reply = await ctx.service.walletAuthMethods.answerMethodRemoval({
    notice: body.notice,
    subscriberUrl: `${origin}${METHOD_REMOVAL_PATH}`,
  });
  return json(reply.body, { status: reply.status });
}
