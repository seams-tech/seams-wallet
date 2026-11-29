import type { Browser, BrowserContext } from '@playwright/test';
import type { IntendedBehaviourHarness } from '../../e2e/intended-behaviours/harness';
import type { Journey } from './journeys';
import { openWalletDevice } from './walletDevice';

/** The body of a test that runs one journey. */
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
    await journey.run(openWalletDevice(harness, browser, context));
  };
}
