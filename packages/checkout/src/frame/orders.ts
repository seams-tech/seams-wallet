import type { CustomerOrder } from '../shared/api';
import { formatAmount } from '../shared/money';
import { withFreshToken, type FrameContext } from './context';
import { paymentFacts } from './screens';
import { el, type Child } from './view';

type Waiting = NonNullable<CustomerOrder['waiting']>;

/** A screen of the order list: a back button and a heading, then its parts. */
function showListScreen(
  context: FrameContext,
  heading: string,
  back: { readonly label: string; readonly go: () => void },
  ...parts: Child[]
) {
  const title = el('h2', { textContent: heading, tabIndex: -1 });
  const button = el('button', {
    className: 'co-back',
    type: 'button',
    textContent: '←',
    attrs: { 'aria-label': back.label },
    onclick: back.go,
  });
  const screen = context.shell.show(
    [el('div', { className: 'co-orders-head' }, button, title), ...parts],
    { focus: title, announce: heading },
  );
  return { screen, title };
}

/**
 * The signed-in customer's orders at this shop, newest first, a page at a time. Back returns to
 * the payment. A voucher or bank details that wait show again, with a way back to the list.
 */
export function showOrders(context: FrameContext, email: string | null): void {
  const { texts, open, api } = context;
  const money = (amount: number, currency: CustomerOrder['currency']): string =>
    formatAmount(amount, currency, open.locale);
  const date = new Intl.DateTimeFormat(open.locale, { dateStyle: 'medium' });
  const list = el('ul', { className: 'co-orders', hidden: true });
  const empty = el('p', { className: 'co-note', textContent: texts.noOrders, hidden: true });
  const error = el('p', { className: 'co-error', attrs: { role: 'alert' } });
  const more = el('button', { className: 'co-link', type: 'button', hidden: true });
  const { screen, title } = showListScreen(
    context,
    texts.yourOrders,
    { label: texts.backToPayment, go: () => void context.chooseAgain() },
    email ? el('p', { className: 'co-note', textContent: texts.signedInAs(email) }) : null,
    list,
    empty,
    error,
    more,
  );
  let count = 0;
  /** A read runs. The button keeps its place and the focus, and it does nothing meanwhile. */
  let reading = false;

  function showWaiting(order: CustomerOrder, waiting: Waiting): void {
    const amount = money(order.amount, order.currency);
    const { heading, deadline, facts, instructions } = paymentFacts(
      context,
      waiting.method,
      waiting.step,
      amount,
    );
    showListScreen(
      context,
      heading,
      { label: texts.backToOrders, go: () => showOrders(context, email) },
      el('p', { className: 'co-note', textContent: order.reference }),
      deadline ? el('p', { className: 'co-note', textContent: deadline }) : null,
      facts,
      instructions,
    );
  }

  /** The state that the list shows, or null for an order that the list does not show. */
  function badgeOf(order: CustomerOrder): readonly [string, string] | null {
    if (order.waiting) return ['waiting', texts.orderStates.waiting];
    if (order.state === 'paid') return ['paid', texts.orderStates.paid];
    if (order.state === 'refunded') return ['refunded', texts.orderStates.refunded];
    if (order.state !== 'partially_refunded') return null;
    const refunded = money(order.refundedAmount, order.currency);
    return ['refunded', texts.orderStates.partlyRefunded(refunded)];
  }

  function showLabel({ method, step }: Waiting): string {
    if (step.kind === 'bank_details') return texts.showBankDetails;
    return method === 'pay_easy' ? texts.showPaymentNumbers : texts.showVoucher;
  }

  function row(order: CustomerOrder): HTMLElement | null {
    const badge = badgeOf(order);
    if (!badge) return null;
    const [state, label] = badge;
    const { waiting } = order;
    const show = waiting
      ? el('button', {
          className: 'co-link',
          type: 'button',
          textContent: showLabel(waiting),
          onclick: () => showWaiting(order, waiting),
        })
      : null;
    return el(
      'li',
      { className: 'co-order' },
      el(
        'div',
        { className: 'co-order-main' },
        el('span', { className: 'co-order-name', textContent: order.reference }),
        el('small', { textContent: date.format(order.createdAtMs) }),
        show,
      ),
      el(
        'div',
        { className: 'co-order-side' },
        el('span', { className: 'co-amount', textContent: money(order.amount, order.currency) }),
        el('span', { className: 'co-state', textContent: label, attrs: { 'data-state': state } }),
      ),
    );
  }

  /** Reads the page after `before`. A read that fails can be tried again from the same place. */
  async function load(before: string | null): Promise<void> {
    if (reading) return;
    reading = true;
    error.textContent = '';
    context.shell.status.textContent = texts.ordersLoading;
    let next: string | null = null;
    try {
      const page = await withFreshToken(context, () => api.customerOrders(before));
      if (!screen.isCurrent()) return;
      const rows = page.orders.map(row).filter((item) => item !== null);
      list.append(...rows);
      count += rows.length;
      next = page.next;
      more.textContent = texts.olderOrders;
      more.onclick = () => void load(next);
    } catch {
      if (!screen.isCurrent()) return;
      error.textContent = texts.ordersFailed;
      more.textContent = texts.retry;
      more.onclick = () => void load(before);
    } finally {
      reading = false;
    }
    context.shell.status.textContent = '';
    const again = next !== null || error.textContent !== '';
    // The focus stays on the button while it is there, and goes to the heading when it goes.
    if (!again && document.activeElement === more) title.focus();
    more.hidden = !again;
    list.hidden = count === 0;
    empty.hidden = count > 0 || again;
  }
  void load(null);
}
