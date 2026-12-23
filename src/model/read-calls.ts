import { EVENT_FAMILY_KEYS, STREAM_ONLY_FAMILIES } from "./event.js";
import { RECON_KEYS } from "./lane-forward.js";
import type { EventRead } from "./manifest.js";
import type { CollectorReceipt } from "./receipt.js";

export type ReadKind = EventRead["verified"][number];
export type ReadCalls = boolean | readonly ReadKind[];

const kinds = new Map<string, ReadKind>();
for (const family of STREAM_ONLY_FAMILIES) for (const call of EVENT_FAMILY_KEYS[family]) kinds.set(call, family);
for (const call of RECON_KEYS) kinds.set(call, "management");

export function callKind(call: string) {
  return kinds.get(call);
}
export function callAvailable(call: string, reads: ReadCalls = false): boolean {
  const kind = kinds.get(call);
  return kind === undefined || reads === true || (reads !== false && reads.includes(kind));
}

export function verifiedReadCalls(
  reads: readonly EventRead[],
  receipts: readonly CollectorReceipt[],
  regions: Readonly<Record<string, readonly string[]>>,
  window?: { from: number; to: number },
): ReadKind[] {
  const cells = new Map(reads.map((r) => [`${r.account}/${r.region}`, r]));
  const ok = new Set(
    receipts
      .filter((r) => r.collector === "cloudtrail-events" && r.status === "OK" && r.next_token_exhausted)
      .map((r) => `${r.account}/${r.region}`),
  );
  const scopes = Object.entries(regions).flatMap(([a, rs]) => rs.map((r) => `${a}/${r}`));
  if (!scopes.length || cells.size !== reads.length || Object.values(regions).some((rs) => !rs.length)) return [];
  const available: ReadKind[] = STREAM_ONLY_FAMILIES.filter((f) =>
    scopes.every((key) => {
      const r = cells.get(key);
      if (!r || !ok.has(key) || (r.source !== "cwlogs" && r.source !== "mixed") || !r.verified.includes(f))
        return false;
      const from = Date.parse(r.from),
        to = Date.parse(r.to);
      return from < to && (!window || (from <= window.from && to >= window.to));
    }),
  );
  if (
    reads.some(
      (r) => r.verified.includes("management") && r.region === "us-east-1" && regions[r.account]?.includes(r.region),
    )
  )
    available.push("management");
  return available;
}
