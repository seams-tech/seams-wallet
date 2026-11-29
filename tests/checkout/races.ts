import type { D1Statement } from '../../packages/checkout/src/worker/d1';
import type { TestCheckout } from './harness';

/**
 * Runs `work` once, just before the next query of the Worker whose text has `text`, as another
 * request does that comes between a read and a write.
 */
export function beforeNext(
  checkout: TestCheckout,
  text: string,
  work: () => Promise<unknown>,
): { readonly happened: () => boolean } {
  const { db } = checkout;
  const { prepare, batch } = db;
  /** The statement of the database for each statement that a test watches. */
  const real = new Map<D1Statement, D1Statement>();
  let done = false;
  async function interrupt(): Promise<void> {
    if (done) return;
    done = true;
    await work();
  }
  function watch(statement: D1Statement): D1Statement {
    const watched: D1Statement = {
      bind: (...values) => watch(statement.bind(...values)),
      first: async () => (await interrupt(), statement.first()),
      all: async () => (await interrupt(), statement.all()),
      run: async () => (await interrupt(), statement.run()),
    };
    real.set(watched, statement);
    return watched;
  }
  db.prepare = (query) => (!done && query.includes(text) ? watch(prepare(query)) : prepare(query));
  db.batch = async (statements) => {
    if (statements.some((statement) => real.has(statement))) await interrupt();
    return batch(statements.map((statement) => real.get(statement) ?? statement));
  };
  return { happened: () => done };
}

/** The next query of the Worker whose text has `text` fails, as a database error does. */
export function failNext(checkout: TestCheckout, text: string): void {
  beforeNext(checkout, text, async () => {
    throw new Error('The database failed');
  });
}
