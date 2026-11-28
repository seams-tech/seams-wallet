import { createCheckoutService, type CheckoutServiceEnv } from './checkoutService';

// The entry of the checkout Worker. The script of the frame is a static asset of this Worker,
// so the asset handler serves `/checkout-frame.js` before this code runs.

type ExecutionContext = { waitUntil(work: Promise<unknown>): void };

let service: { env: CheckoutServiceEnv; handler: ReturnType<typeof createCheckoutService> } | null =
  null;

function serviceOf(env: CheckoutServiceEnv) {
  if (service?.env !== env) service = { env, handler: createCheckoutService(env) };
  return service.handler;
}

export default {
  fetch(request: Request, env: CheckoutServiceEnv, context: ExecutionContext): Promise<Response> {
    return serviceOf(env).fetch(request, context.waitUntil.bind(context));
  },
  scheduled(_event: unknown, env: CheckoutServiceEnv, context: ExecutionContext): void {
    context.waitUntil(serviceOf(env).scheduled());
  },
};
