import { expect, test } from '@playwright/test';
import { runOrder, type ProviderFaults } from './interleavings';

// The rules of the money under random interleavings of one order's requests, webhooks and
// schedule ticks. A failure shows its seed and each step of the run.

const SEEDS = 400;
const FAULTS: Readonly<Record<string, ProviderFaults>> = {
  'a provider that always answers': {},
  'cancels without an answer': { cancel: 0.25 },
  'charges and refunds that fail, or have no answer': { charge: 0.3, refund: 0.3, cancel: 0.1 },
  'a provider that often gives no answer': { start: 0.2, cancel: 0.2, charge: 0.2, refund: 0.2 },
};

for (const [index, [name, faults]] of Object.entries(FAULTS).entries()) {
  test(`money is never lost or taken twice: ${name}`, async () => {
    const seen = { paid: 0, refunded: 0, unexpected: 0 };
    for (let seed = index * SEEDS; seed < (index + 1) * SEEDS; seed++) {
      const { problems, trace, ...run } = await runOrder(seed, faults);
      expect(problems, `seed ${seed}\n${trace.join('\n')}`).toEqual([]);
      for (const kind of ['paid', 'refunded', 'unexpected'] as const)
        if (run[kind]) seen[kind] += 1;
    }
    // The runs reach each part of the code that the rules are about.
    for (const [kind, runs] of Object.entries(seen)) expect(runs, kind).toBeGreaterThan(0);
  });
}
