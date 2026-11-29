import { CHECKOUT_ROUTES, type CheckoutOrder } from '../shared/api';
import { isPlainObject, isString } from '@shared/utils/validation';
import { connectRail, projectConfig, type CheckoutContext } from './context';
import { CheckoutError, loadOrder, orderView, settleOrder } from './payments';
import { decideRefund, refundOrder } from './refunds';
import {
  clearReview,
  getOrder,
  getProject,
  listProjectOrderIds,
  listRailAccounts,
  listUnexpectedPayments,
} from './store';

const PAGE = 50;

/**
 * What the operator's screens read and do for one project: the configuration, the connected
 * accounts with their webhook URLs, the orders, and the review of unexpected payments. No
 * answer holds a provider key.
 */
export async function operatorRead(
  context: CheckoutContext,
  projectId: string,
  segments: readonly string[],
  query: URLSearchParams,
): Promise<unknown> {
  const project = await getProject(context.db, projectId);
  if (!project) throw new CheckoutError('not_found', 'No such project');
  const [area, orderId] = segments;
  if (!area) {
    const accounts = await listRailAccounts(context.db, projectId);
    return {
      projectId,
      config: projectConfig(project),
      // Each rail that this Worker loads, with the methods that a route can send to it.
      rails: [...context.rails.values()].map((rail) => ({
        rail: rail.id,
        methods: [...rail.methods],
      })),
      accounts: accounts.map((account) => ({
        rail: account.rail_id,
        public: JSON.parse(account.public_json),
        // The merchant gives this URL to the provider.
        webhookUrl: `${context.checkoutOrigin}${CHECKOUT_ROUTES.webhooks}/${account.rail_id}/${encodeURIComponent(projectId)}`,
      })),
    };
  }
  if (area !== 'orders') throw new CheckoutError('not_found', 'No such route');
  if (!orderId) {
    const before = Number(query.get('before')) || Number.MAX_SAFE_INTEGER;
    const ids = await listProjectOrderIds(context.db, projectId, {
      needsReview: query.get('needsReview') === '1',
      beforeMs: before,
      limit: PAGE,
    });
    const orders = [];
    for (const id of ids) orders.push(orderView(await settleOrder(context, id)));
    return { orders };
  }
  const loaded = await settleOrder(context, await projectOrder(context, projectId, orderId));
  return {
    order: orderView(loaded),
    unexpectedPayments: await listUnexpectedPayments(context.db, orderId),
    // Read before the payments, so the review of a newer payment stays open.
    reviewVersion: loaded.order.review_version,
  };
}

async function projectOrder(
  context: CheckoutContext,
  projectId: string,
  orderId: string,
): Promise<string> {
  const order = await getOrder(context.db, orderId);
  if (order?.project_id !== projectId) throw new CheckoutError('not_found', 'No such order');
  return orderId;
}

/** The orders of one customer in a project, newest first, for the merchant's server. */
export async function customerOrders(
  context: CheckoutContext,
  projectId: string,
  subject: string,
  query: URLSearchParams,
): Promise<{ readonly orders: CheckoutOrder[] }> {
  const ids = await listProjectOrderIds(context.db, projectId, {
    needsReview: false,
    customer: subject,
    beforeMs: Number(query.get('before')) || Number.MAX_SAFE_INTEGER,
    limit: PAGE,
  });
  const orders = [];
  for (const id of ids) orders.push(orderView(await settleOrder(context, id)));
  return { orders };
}

/** An action of the operator on one order: a refund, the end of one, or the end of a review. */
export async function operatorAct(
  context: CheckoutContext,
  projectId: string,
  segments: readonly string[],
  body: unknown,
): Promise<unknown> {
  const [area, orderId, action] = segments;
  if (area === 'wallet-domains') {
    const domain =
      isPlainObject(body) && isString(body.domain) ? body.domain.trim().toLowerCase() : '';
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain))
      throw new CheckoutError('invalid_request', 'domain is a host name');
    const registered: string[] = [];
    for (const account of await listRailAccounts(context.db, projectId)) {
      const rail = await connectRail(context, projectId, account.rail_id);
      if (!rail?.registerWalletDomain) continue;
      await rail.registerWalletDomain(domain);
      registered.push(account.rail_id);
    }
    return { domain, rails: registered };
  }
  if (area !== 'orders' || !orderId) throw new CheckoutError('not_found', 'No such route');
  const order = await projectOrder(context, projectId, orderId);
  if (action === 'refunds') return orderView(await refundOrder(context, order, body));
  if (action === 'refund-result') return orderView(await decideRefund(context, order, body));
  if (action === 'review') {
    // The merchant refunded or accepted the unexpected payments. The records stay. A payment that
    // came after the operator read the order, or a refund that came back, keeps the review open.
    const version = isPlainObject(body) ? body.reviewVersion : null;
    if (!Number.isInteger(version))
      throw new CheckoutError('invalid_request', 'The review needs a reviewVersion');
    if (!(await clearReview(context.db, order, Number(version)))) {
      throw new CheckoutError('review_outdated', 'The order changed after the review was read');
    }
    const loaded = await loadOrder(context, order);
    if (loaded) return orderView(loaded);
  }
  throw new CheckoutError('not_found', 'No such route');
}
