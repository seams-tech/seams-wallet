import type { Browser, BrowserContext } from '@playwright/test';
import type { IntendedBehaviourHarness } from '../../e2e/intended-behaviours/harness';
import { openAuthDevice } from './authDriver';
import type { Journey } from './journeys';
import { SeamsWebDevice } from './seamsWebDriver';

/** The body of a test that runs one journey. SEAMS_CONFORMANCE_DRIVER=auth selects the driver. */
export function runJourney(journey: Journey) {
  return async ({
    harness,
    browser,
    context,
  }: {
    harness: IntendedBehaviourHarness;
    browser: Browser;
    context: BrowserContext;
  }) => {
    const device =
      process.env.SEAMS_CONFORMANCE_DRIVER === 'auth'
        ? await openAuthDevice(harness, browser, context)
        : new SeamsWebDevice(harness, browser, 'post_registration');
    await journey.run(device);
  };
}
