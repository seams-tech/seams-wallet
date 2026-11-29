/** For a log: the kind of an error. A message can hold data of a request. */
function errorName(error: unknown): string {
  return error instanceof Error ? error.name : 'unknown';
}

/** Runs one part of the work of a schedule tick. Its failure does not stop the other parts. */
export async function runPart(name: string, work: () => Promise<void>): Promise<void> {
  try {
    await work();
  } catch (error) {
    console.error(`checkout: ${name} failed`, errorName(error));
  }
}

/**
 * Does `work` for each item, 5 at one time: the Workers runtime has 6 connections for one request,
 * and more would only wait for each other. One item that fails does not stop the others.
 */
export async function forEachItem<T>(
  name: string,
  items: readonly T[],
  work: (item: T) => Promise<unknown>,
): Promise<void> {
  const next = items.values();
  const run = async (): Promise<void> => {
    for (const item of next) await runPart(name, async () => void (await work(item)));
  };
  await Promise.all(Array.from({ length: 5 }, run));
}
