import type { StartAttemptInput, StartedAttempt } from '../shared/api';
import type { FrameApi } from './api';

/**
 * The starts of one checkout. They reach the Worker one at a time and in the order of the
 * customer, so the payment that stays active is the one on the screen. A newer start replaces
 * one that did not go out yet.
 */
export type StartQueue = {
  /** Null: a newer start, or `drop`, replaced this one. */
  start(input: StartAttemptInput): Promise<StartedAttempt | null>;
  /** The screen of the last start is gone, so its answer counts no more. */
  drop(): void;
};

export function createStartQueue(api: Pick<FrameApi, 'start'>): StartQueue {
  let newest = 0;
  let last: Promise<unknown> = Promise.resolve();
  return {
    async start(input) {
      const own = ++newest;
      const before = last;
      const run = before.then(() => (own === newest ? api.start(input) : null));
      last = run.catch(() => null);
      try {
        const attempt = await run;
        return own === newest ? attempt : null;
      } catch (error) {
        if (own === newest) throw error;
        return null;
      }
    },
    drop() {
      newest += 1;
    },
  };
}
