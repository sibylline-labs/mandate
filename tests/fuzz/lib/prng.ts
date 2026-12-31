/** Seeded generator. Pure ES2022, so the same seed gives the same inputs in Bun, Node, workerd and Chromium. */

export interface Rng {
  /** Uniform in [0, 1). */
  readonly next: () => number;
  /** Uniform integer in [lo, hi]. */
  readonly int: (lo: number, hi: number) => number;
  readonly chance: (p: number) => boolean;
  readonly pick: <T>(items: ReadonlyArray<T>) => T;
  readonly shuffle: <T>(items: ReadonlyArray<T>) => Array<T>;
  /** A sorted, non-empty subset without repeats. */
  readonly subset: (items: ReadonlyArray<string>) => Array<string>;
  readonly bytes: (n: number) => Uint8Array<ArrayBuffer>;
}

/** Spread neighbouring seeds apart, so seed 1 and seed 2 do not start in similar states. */
const mix = (seed: number): number => {
  let h = seed >>> 0;
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return (h ^ (h >>> 16)) >>> 0;
};

export function createRng(seed: number): Rng {
  let a = mix(seed);
  const next = (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), a | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
  const int = (lo: number, hi: number): number => lo + Math.floor(next() * (hi - lo + 1));
  const shuffle = <T>(items: ReadonlyArray<T>): Array<T> => {
    const out = [...items];
    for (let i = out.length - 1; i > 0; i -= 1) {
      const j = int(0, i);
      [out[i], out[j]] = [out[j]!, out[i]!];
    }
    return out;
  };
  return {
    next,
    int,
    chance: (p) => next() < p,
    pick: (items) => items[int(0, items.length - 1)]!,
    shuffle,
    subset: (items) => shuffle(items).slice(0, int(1, items.length)).sort(),
    bytes: (n) => {
      const out = new Uint8Array(new ArrayBuffer(n));
      for (let i = 0; i < n; i += 1) out[i] = int(0, 255);
      return out;
    },
  };
}
