import { intendedTest as test } from '../../e2e/intended-behaviours/harness';
import { JOURNEYS } from './journeys';
import { runJourney } from './runJourney';

// Key export must not leave secret-bearing DOM or network captures in the evidence.
test.use({ trace: 'off', screenshot: 'off', video: 'off' });

for (const journey of JOURNEYS) {
  if (journey.method === 'email_otp') test(journey.title, runJourney(journey));
}
