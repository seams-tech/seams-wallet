import { CHECKOUT_ROUTES, type CheckoutOrder } from '../shared/api';
import { isPlainObject, isString } from '@shared/utils/validation';
import { connectRail, projectConfig, type CheckoutContext } from './context';
import { newEventSecret } from './events';
import { CheckoutError, loadOrder, orderView, settleOrder } from './payments';
import {
  canDecideRefund,
  decideRefund,
  recordProviderRefund,
  refundOrder,
  refundsOnlyAtProvider,
} from './refunds';
import {
  clearReview,
  getOrder,
  getProject,
  listProjectOrderIds,
  listRailAccounts,
  listUnexpectedPayments,
  replaceEventSecret,
} from './store';

const PAGE = 50;

/**
 * What the operator's screens read and do for one project: the configuration, the rails with their
 * webhook URLs, the connected accounts, the orders, and the review of unexpected payments. A
 * project that is not made yet has no configuration. No answer holds a provider key.
 */
export async function operatorRead(
  context: CheckoutContext,
  projectId: string,
  segments: readonly string[],
  query: URLSearchParams,
): Promise<unknown> {
  const project = await getProject(context.db, projectId);
  const [area, orderId] = segments;
  if (!area) {
    const accounts = await listRailAccounts(context.db, projectId);
    return {
      projectId,
      config: project ? projectConfig(project) : null,
      // A change of the configuration names this version. 0: no configuration yet.
      configVersion: project?.config_version ?? 0,
      // Each rail that this Worker loads, with the methods that a route can send to it.
      rails: [...context.rails.values()].map((rail) => ({
        rail: rail.id,
        methods: [...rail.methods],
        // The merchant gives this URL to the provider, which then gives the secret of the webhook.
        webhookUrl: `${context.checkoutOrigin}${CHECKOUT_ROUTES.webhooks}/${rail.id}/${encodeURIComponent(projectId)}`,
      })),
      accounts: accounts.map((account) => ({
        rail: account.rail_id,
        public: JSON.parse(account.public_json),
      })),
    };
  }
  if (area !== 'orders') throw new CheckoutError('not_found', 'No such route');
  if (!orderId) {
    const needsReview = query.get('needsReview') === '1';
    return listOrders(context, projectId, query, { needsReview });
  }
  const loaded = await settleOrder(context, await projectOrder(context, projectId, orderId));
  return {
    order: orderView(loaded),
    unexpectedPayments: await listUnexpectedPayments(context.db, orderId),
    // The references of the refunds that have no result, and that only the operator can end.
    refundsToDecide: loaded.refunds
      .filter((refund) => canDecideRefund(context, refund) && !refund.accepted)
      .map((refund) => refund.reference),
    // Read before the payments, so the review of a newer payment stays open.
    reviewVersion: loaded.order.review_version,
    // Only the provider can refund this payment. The operator records each such refund.
    refundAtProvider: refundsOnlyAtProvider(context, loaded),
  };
}

/** One page of the orders, newest first. `before` is the last order of the page before. */
async function listOrders(
  context: CheckoutContext,
  projectId: string,
  query: URLSearchParams,
  filter: { readonly needsReview: boolean; readonly customer?: string },
): Promise<{ readonly orders: CheckoutOrder[] }> {
  const before = query.get('before');
  const ids = await listProjectOrderIds(context.db, projectId, { ...filter, before, limit: PAGE });
  const orders = [];
  for (const id of ids) orders.push(orderView(await settleOrder(context, id)));
  return { orders };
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
export function customerOrders(
  context: CheckoutContext,
  projectId: string,
  subject: string,
  query: URLSearchParams,
): Promise<{ readonly orders: CheckoutOrder[] }> {
  return listOrders(context, projectId, query, { needsReview: false, customer: subject });
}

/**
 * An action of the operator: on one order, a refund, the end of one or the end of a review; on the
 * project, a domain for the device wallets or a new event secret.
 */
export async function operatorAct(
  context: CheckoutContext,
  projectId: string,
  segments: readonly string[],
  body: unknown,
): Promise<unknown> {
  const [area, orderId, action] = segments;
  if (area === 'event-secret') {
    // The merchant sees a secret once. This one replaces a secret that was lost or that leaked.
    const { eventSecret, sealed } = await newEventSecret(context, projectId);
    if (!(await replaceEventSecret(context.db, projectId, sealed, context.now())))
      throw new CheckoutError('not_found', 'No such project');
    return { projectId, eventSecret };
  }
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
  if (action === 'provider-refunds') {
    return orderView(await recordProviderRefund(context, order, body));
  }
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
