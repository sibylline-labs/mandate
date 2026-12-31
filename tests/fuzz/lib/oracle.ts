/** Collects outcomes from the doors: every check, and every code that was really returned. */

import type { Recorder } from "./report.js";

export class Oracle {
  readonly codes = new Set<string>();

  constructor(readonly rec: Recorder) {}

  same(name: string, actual: unknown, expected: unknown): void {
    this.rec.same(actual, expected, "door", null, name);
  }

  code(name: string, actual: string, expected: string): void {
    this.codes.add(actual);
    this.rec.check(actual === expected, "door", null, () => `${name}: got ${actual}, want ${expected}`);
  }

  async throws(name: string, expected: string, run: () => Promise<unknown>): Promise<void> {
    let got = "nothing";
    try {
      await run();
    } catch (error) {
      got = error instanceof Error ? error.name : typeof error;
    }
    this.rec.check(got === expected, "door", null, () => `${name}: threw ${got}, want ${expected}`);
  }
}
