import { createElement, useEffect, useRef, type ReactNode } from 'react';
import type { Checkout, CheckoutOptions, CheckoutResult } from '../client/index';

// React bindings for the checkout: a component that holds the inline checkout.

export type CheckoutHostProps = CheckoutOptions & {
  /** The object of `createCheckout`. Make it once, outside the component. */
  readonly checkout: Checkout;
  /**
   * How the checkout ended in the browser. It is a hint: the merchant's server learns the result
   * from the signed order event. It is not called when the component goes away.
   */
  readonly onResult?: (result: CheckoutResult) => void;
  readonly className?: string;
};

/** The checkout inside the page. It starts again only when an option of the checkout changes. */
export function CheckoutHost(props: CheckoutHostProps): ReactNode {
  const { checkout, onResult, className, ...options } = props;
  const element = useRef<HTMLDivElement>(null);
  const latest = useRef({ options, onResult });
  useEffect(() => {
    latest.current = { options, onResult };
  });
  // A parent that renders again makes new objects with the same values. The values decide.
  const key = JSON.stringify(options);
  useEffect(() => {
    const host = element.current;
    if (!host) return undefined;
    let current = true;
    const mounted = checkout.mount(host, latest.current.options);
    void mounted.result.then((result) => {
      if (current) latest.current.onResult?.(result);
    });
    return () => {
      current = false;
      mounted.unmount();
    };
  }, [checkout, key]);
  return createElement('div', { ref: element, className });
}
