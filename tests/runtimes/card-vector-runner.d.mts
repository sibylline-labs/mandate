export function runCardVectors(
  payments: unknown,
  suite: unknown,
): Promise<{ total: number; failures: ReadonlyArray<{ id: string; ok: boolean; detail: string }> }>;
