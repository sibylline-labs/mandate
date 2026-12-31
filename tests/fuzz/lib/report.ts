/** Failure collection for a campaign: every failure names the seed that reproduces it. */

export interface Failure {
  readonly seed: number | null;
  readonly check: string;
  readonly detail: string;
}

export interface CampaignResult {
  readonly campaign: string;
  readonly checks: number;
  readonly hazards: Readonly<Record<string, number>>;
  readonly failures: ReadonlyArray<Failure>;
  readonly notes: ReadonlyArray<string>;
}

const MAX_KEPT = 20;

export class Recorder {
  private checks = 0;
  private failed = 0;
  private readonly kept: Array<Failure> = [];
  private readonly hits = new Map<string, number>();
  private readonly notes: Array<string> = [];

  constructor(readonly campaign: string) {}

  /** Record one check. `detail` is only built on failure. */
  check(ok: boolean, check: string, seed: number | null, detail: () => string): boolean {
    this.checks += 1;
    if (!ok) {
      this.failed += 1;
      if (this.kept.length < MAX_KEPT) this.kept.push({ seed, check, detail: detail().slice(0, 600) });
    }
    return ok;
  }

  same(actual: unknown, expected: unknown, check: string, seed: number | null, context = ""): boolean {
    const [a, b] = [JSON.stringify(actual), JSON.stringify(expected)];
    return this.check(a === b, check, seed, () => `got ${a}, want ${b}${context === "" ? "" : ` (${context})`}`);
  }

  /** Count that a hazard occurred. `require` fails the campaign when a hazard never did. */
  hit(name: string, by = 1): void {
    this.hits.set(name, (this.hits.get(name) ?? 0) + by);
  }

  require(names: ReadonlyArray<string>): void {
    for (const name of names) {
      this.check((this.hits.get(name) ?? 0) > 0, "hazard-reached", null, () => `"${name}" never occurred, so this run proves less than it claims`);
    }
  }

  note(text: string): void {
    this.notes.push(text);
  }

  get failures(): number {
    return this.failed;
  }

  result(): CampaignResult {
    return {
      campaign: this.campaign,
      checks: this.checks,
      hazards: Object.fromEntries([...this.hits].sort(([a], [b]) => (a < b ? -1 : 1))),
      failures: this.kept,
      notes: this.failed > this.kept.length ? [...this.notes, `${this.failed} failures, first ${this.kept.length} shown`] : this.notes,
    };
  }
}
