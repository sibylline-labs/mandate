export function runCardVectors(
  payments: unknown,
  suite: unknown,
  createHolds?: (caseId: string) => unknown,
): Promise<{ total: number; failures: ReadonlyArray<{ id: string; ok: boolean; detail: string }> }>;
