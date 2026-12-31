/** Decide from memory samples whether usage grows with work done. */

export interface Growth {
  /** Least-squares slope in bytes per operation, over the second half of the run. */
  readonly perOp: number;
  /** Median of the last quarter minus the median of the second quarter. */
  readonly risen: number;
}

const median = (xs: ReadonlyArray<number>): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

/** The first half is warm-up: compilation, caches, and allocator pools all settle there. */
export function growth(samples: ReadonlyArray<number>, opsPerSample: number): Growth {
  const tail = samples.slice(Math.floor(samples.length / 2));
  const mx = (tail.length - 1) / 2;
  const my = tail.reduce((a, b) => a + b, 0) / tail.length;
  const [num, den] = tail.reduce<readonly [number, number]>(([n, d], y, x) => [n + (x - mx) * (y - my), d + (x - mx) ** 2], [0, 0]);
  const q = Math.floor(samples.length / 4);
  return { perOp: num / den / opsPerSample, risen: median(samples.slice(-q)) - median(samples.slice(q, 2 * q)) };
}
