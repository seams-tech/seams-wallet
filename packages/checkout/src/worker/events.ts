import { SIGNATURE_HEADER } from '../shared/events';
import { signTimestamped } from '../shared/signature';
import { eventSecretSlot, projectConfig, type CheckoutContext } from './context';
import { claimEvent, getProject, listDueEvents, recordEventDelivery, type EventRow } from './store';
import { unseal } from './vault';

const DELIVERY_TIMEOUT_MS = 10_000;
const FIRST_RETRY_MS = 30_000;
const LONGEST_RETRY_MS = 60 * 60_000;
/** An event that no server took in this time is sent no more. */
const LIFETIME_MS = 30 * 24 * 60 * 60_000;
/** How many events one tick sends, in all and for each project, and how many at one time. */
const BATCH = 50;
const PROJECT_BATCH = 5;
const AT_ONE_TIME = 5;
/** An event that one delivery took is due again after this time, if the Worker stopped. */
const CLAIM_MS = 3 * DELIVERY_TIMEOUT_MS;

/** The wait before the next delivery: it doubles from 30 seconds up to one hour. */
function retryDelayMs(attempts: number): number {
  return Math.min(FIRST_RETRY_MS * 2 ** Math.min(attempts, 10), LONGEST_RETRY_MS);
}

async function deliver(context: CheckoutContext, event: EventRow): Promise<boolean> {
  const project = await getProject(context.db, event.project_id);
  const url = project ? projectConfig(project).eventUrl : null;
  if (!project || !url) return false;
  const secret = await unseal(
    context.keys.events,
    eventSecretSlot(event.project_id),
    project.event_secret_sealed,
  );
  try {
    const response = await context.fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        [SIGNATURE_HEADER]: await signTimestamped(secret, event.payload_json, context.now()),
      },
      body: event.payload_json,
      // A redirect is not an answer of the merchant: the event would go to another page.
      redirect: 'manual',
      signal: AbortSignal.timeout(DELIVERY_TIMEOUT_MS),
    });
    return response.ok;
  } catch {
    return false;
  }
}

/** Delivers one event, if no other request or tick took it. */
async function deliverOnce(context: CheckoutContext, event: EventRow): Promise<void> {
  if (!(await claimEvent(context.db, event, context.now() + CLAIM_MS))) return;
  const delivered = await deliver(context, event).catch(() => false);
  const nowMs = context.now();
  const next = delivered ? null : nowMs + retryDelayMs(event.delivery_attempts);
  await recordEventDelivery(context.db, event.event_id, nowMs, next);
}

/**
 * Sends the due events to their merchants, signed. An event stays due until the merchant's
 * server answers 2xx or 30 days passed, and the wait between two tries grows up to one hour. A
 * merchant whose server fails or is slow does not hold back the events of the others.
 */
export async function deliverDueEvents(context: CheckoutContext): Promise<void> {
  const nowMs = context.now();
  const due = await listDueEvents(context.db, {
    nowMs,
    afterMs: nowMs - LIFETIME_MS,
    projectLimit: PROJECT_BATCH,
    limit: BATCH,
  });
  const next = due.values();
  const sendAll = async (): Promise<void> => {
    for (const event of next) await deliverOnce(context, event);
  };
  // The Workers runtime has 6 connections for one request. More would only wait for each other.
  await Promise.all(Array.from({ length: AT_ONE_TIME }, sendAll));
}
