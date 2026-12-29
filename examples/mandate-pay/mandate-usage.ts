import type { SqlReader } from "apps";
import { base64UrlDecode, canonicalJson, sha256Base64Url, utf8Decode } from "@sibylline-labs/mandate";
import { toMandateDto, type ActiveMandateRow, type MandateUsage, type SqlRowBase } from "./dto.js";

/** The digest the payment gate keys this Mandate's own hop by: its last link, or the root when it has none. */
async function ownHopDigest(row: ActiveMandateRow): Promise<string | null> {
  try {
    const { links } = JSON.parse(row.proof_json) as { links: ReadonlyArray<string> };
    const leaf = links.at(-1);
    if (leaf === undefined) return row.root_digest;
    const payload = utf8Decode(base64UrlDecode(leaf.split(".")[1]!)!)!;
    return await sha256Base64Url(canonicalJson(JSON.parse(payload)));
  } catch {
    return null;
  }
}

function readUsage(sql: SqlReader, hopId: string): MandateUsage {
  const spent = sql
    .exec<{ total: number } & SqlRowBase>(
      "SELECT COALESCE(SUM(spent_cents), 0) AS total FROM spend_buckets WHERE hop_id = ?",
      hopId,
    )
    .one();
  const used = sql
    .exec<{ total: number } & SqlRowBase>(
      "SELECT COALESCE(SUM(uses), 0) AS total FROM mandate_uses WHERE hop_id = ?",
      hopId,
    )
    .one();
  return { spentCents: spent.total, usesCount: used.total };
}

/**
 * Spend and uses come from the buckets the gate enforces, so they cannot drift from it. Each Mandate
 * shows its own draws plus its sub-agents'; a parent's draws show on the parent only. The
 * `spent_cents` and `uses_count` columns of `active_mandates` are not used.
 */
export function withUsage(sql: SqlReader, rows: ReadonlyArray<ActiveMandateRow>) {
  return Promise.all(
    rows.map(async (row) => {
      const hopId = await ownHopDigest(row);
      return toMandateDto(row, hopId === null ? { spentCents: 0, usesCount: 0 } : readUsage(sql, hopId));
    }),
  );
}
