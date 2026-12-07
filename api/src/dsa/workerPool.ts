/**
 * Bounded Concurrency Worker Pool + AbortController Timeout Guard.
 *
 * Complexity:
 * - Scheduling: O(N) over N tasks with strictly bounded memory O(concurrency).
 * - Guarantees at most `maxConcurrency` tasks execute simultaneously (default: 5).
 */

export class TimeoutError extends Error {
  public readonly code = 'ETIMEDOUT';
  public readonly timeoutMs: number;

  constructor(label: string, timeoutMs: number) {
    super(`${label} timed out after ${timeoutMs}ms`);
    this.name = 'TimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

export async function withTimeout<T>(
  task: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  label: string
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | null = null;

  const taskPromise = task(controller.signal);
  // Prevent unhandled rejection if timeout settles first and task rejects later
  taskPromise.catch(() => {});

  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new TimeoutError(label, timeoutMs));
      controller.abort();
    }, timeoutMs);
    timer.unref();
  });

  try {
    return await Promise.race([timeoutPromise, taskPromise]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

export async function runWorkerPool<T, R>(
  items: readonly T[],
  maxConcurrency: number,
  worker: (item: T, index: number) => Promise<R>,
  onItemComplete?: (result: R, item: T, index: number) => void | Promise<void>
): Promise<R[]> {
  if (maxConcurrency <= 0) {
    throw new Error('maxConcurrency must be > 0');
  }
  if (items.length === 0) {
    return [];
  }

  const results = new Array<R>(items.length);
  let nextIndex = 0;

  const workerCount = Math.min(maxConcurrency, items.length);

  async function runNext(): Promise<void> {
    while (true) {
      const current = nextIndex;
      if (current >= items.length) {
        return;
      }
      nextIndex++;

      const item = items[current] as T;
      const result = await worker(item, current);
      results[current] = result;
      if (onItemComplete) {
        await onItemComplete(result, item, current);
      }
    }
  }

  const runners: Promise<void>[] = [];
  for (let i = 0; i < workerCount; i++) {
    runners.push(runNext());
  }

  await Promise.all(runners);
  return results;
}
