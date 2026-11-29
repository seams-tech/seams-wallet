import type { CheckoutSession } from '../shared/api';
import type { FrameApi } from './api';

/** How often the frame asks for the result of a payment that was just made. */
export const POLL_MS = 1500;

type SessionAttempt = CheckoutSession['attempt'];

/** True for a payment that the customer or the provider has to continue. */
export function isInFlight(attempt: SessionAttempt): boolean {
  return attempt !== null && attempt.state !== 'created';
}

/** A name for the last refusal of an attempt, or null. A second refusal has another name. */
export function refusalOf(attempt: SessionAttempt): string | null {
  return attempt?.failure ? JSON.stringify([attempt.id, attempt.failure]) : null;
}

const KEPT_REFUSAL = 'seams-checkout-refusal';

/**
 * Keeps the refusal that the customer saw, for the document that the frame loads after the
 * provider. A browser with no storage loses it: then the customer sees the refusal again.
 */
export function keepRefusal(refusal: string | null): void {
  try {
    if (refusal) sessionStorage.setItem(KEPT_REFUSAL, refusal);
    else sessionStorage.removeItem(KEPT_REFUSAL);
  } catch {
    // The storage is blocked.
  }
}

export function keptRefusal(): string | null {
  try {
    return sessionStorage.getItem(KEPT_REFUSAL);
  } catch {
    return null;
  }
}

/**
 * What a payment came to. `refused`: the customer can try again. `known` is the refusal that the
 * frame already showed: the rail can report it again after the next try was submitted.
 */
export function outcomeOf(
  session: CheckoutSession,
  known: string | null,
): 'ended' | 'refused' | 'waiting' {
  if (session.order.state !== 'open') return 'ended';
  const { attempt } = session;
  if (!attempt) return 'refused';
  if (attempt.received) return 'waiting';
  const refusal = refusalOf(attempt);
  return attempt.state === 'created' && refusal !== null && refusal !== known
    ? 'refused'
    : 'waiting';
}

/**
 * Reads the session again and again until `stop` or until `onSession` answers true. A read that
 * fails is tried again. A page in the background does not read. The first read, and then each
 * `refreshEvery`, also asks the provider. `askedAt` is the time of the request, so that an answer
 * can be older than another one that came before it.
 */
export function poll(
  api: Pick<FrameApi, 'session'>,
  everyMs: number,
  onSession: (session: CheckoutSession, round: number, askedAt: number) => boolean,
  refreshEvery = Infinity,
): { stop(): void } {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let round = 0;
  const next = (): void => {
    timer = setTimeout(() => void read(), everyMs);
  };
  const read = async (): Promise<void> => {
    const askedAt = performance.now();
    const asks = refreshEvery !== Infinity && round % refreshEvery === 0;
    const session = document.hidden
      ? null
      : await api.session(asks ? 'refresh' : 'poll').catch(() => null);
    if (stopped) return;
    if (!document.hidden) round += 1;
    if (session && onSession(session, round, askedAt)) stopped = true;
    if (!stopped) next();
  };
  next();
  return {
    stop() {
      stopped = true;
      if (timer !== null) clearTimeout(timer);
    },
  };
}
