import { z } from "zod";
import { RevocationKeyed } from "./config.js";
import type { EventRecord } from "./event.js";
import { IsoDateTime, KeyedHash, RunId, Sha256Hex } from "./primitives.js";

// resolved/index.json (S3 layout): fingerprint → resolved_at for every finding RESOLVED inside the reopen window.
export const ResolvedIndex = z.strictObject({
  v: z.literal(1),
  // The run that wrote it.
  run_id: RunId,
  entries: z.record(Sha256Hex, IsoDateTime),
});
export type ResolvedIndex = z.infer<typeof ResolvedIndex>;

export interface ResolvedEntry {
  fingerprint: Sha256Hex;
  resolved_at: IsoDateTime;
}

const DAY_MS = 24 * 3600 * 1000;

// Only a successful control-plane operation establishes the point. A board resolution never does.
export function eventRevocations(e: EventRecord): RevocationKeyed[] {
  if (e.error_code !== undefined) return [];
  if (
    e.event_source === "iam.amazonaws.com" &&
    (e.event_name === "DeleteAccessKey" || (e.event_name === "UpdateAccessKey" && e.request.status === "Inactive"))
  ) {
    const subject = KeyedHash.safeParse(e.request.accessKeyId);
    return subject.success ? [{ kind: "access_key", h: subject.data, revoked_at: e.time }] : [];
  }
  if (e.event_source !== "kms.amazonaws.com" || e.event_name !== "ScheduleKeyDeletion") return [];
  return e.resources
    .filter((r) => r.type === "AWS::KMS::Key")
    .map((r) => ({ kind: "kms_key", h: r.arn_h, revoked_at: e.time }));
}

export function verifiedRevocations(events: readonly EventRecord[]): RevocationKeyed[] {
  return events.flatMap(eventRevocations);
}

// The entries of `index` still inside `days` of `now`, newest resolution per fingerprint — what the lifecycle
// reads as the REOPENED history.
export function resolvedEntries(index: ResolvedIndex, now: IsoDateTime, days: number): ResolvedEntry[] {
  const since = Date.parse(now) - days * DAY_MS;
  return Object.entries(index.entries)
    .filter(([, at]) => Date.parse(at) >= since)
    .map(([fingerprint, resolved_at]) => ({ fingerprint, resolved_at }));
}

// The next index: the previous entries and this run's RESOLVED rows, the newest resolution per fingerprint, pruned.
export function rollResolvedIndex(
  run_id: RunId,
  previous: readonly ResolvedEntry[],
  resolved: readonly ResolvedEntry[],
  now: IsoDateTime,
  days: number,
): ResolvedIndex {
  const since = Date.parse(now) - days * DAY_MS;
  const entries: Record<string, IsoDateTime> = {};
  for (const e of [...previous, ...resolved]) {
    if (Date.parse(e.resolved_at) < since) continue;
    const prev = entries[e.fingerprint];
    // Parsed, not compared as text: two valid timestamps may carry different fractional precision.
    if (prev === undefined || Date.parse(prev) < Date.parse(e.resolved_at)) entries[e.fingerprint] = e.resolved_at;
  }
  const ordered: Record<string, IsoDateTime> = {};
  for (const k of Object.keys(entries).sort()) ordered[k] = entries[k] as IsoDateTime;
  return { v: 1, run_id, entries: ordered };
}

// An optional file on the same sealed run keeps the strict resolved index readable by earlier installations.
export const RevocationHistory = z.array(RevocationKeyed);
export type RevocationHistory = z.infer<typeof RevocationHistory>;

// An Active or Cancel operation ends only an earlier revocation of that exact subject.
export function reactivationKeys(e: EventRecord): string[] {
  if (e.error_code !== undefined) return [];
  if (e.event_source === "iam.amazonaws.com" && e.event_name === "UpdateAccessKey" && e.request.status === "Active") {
    const key = KeyedHash.safeParse(e.request.accessKeyId);
    return key.success ? [`access_key|${key.data}`] : [];
  }
  if (e.event_source !== "kms.amazonaws.com" || e.event_name !== "CancelKeyDeletion") return [];
  return e.resources.filter((r) => r.type === "AWS::KMS::Key").map((r) => `kms_key|${r.arn_h}`);
}

export function rollRevocations(
  points: readonly RevocationKeyed[],
  now: IsoDateTime,
  days: number,
  events: readonly EventRecord[] = [],
): RevocationHistory {
  const until = Date.parse(now);
  const active = new Map<string, number>();
  for (const e of events) {
    const time = Date.parse(e.time);
    if (time > until) continue;
    for (const key of reactivationKeys(e)) active.set(key, Math.max(active.get(key) ?? 0, time));
  }
  const since = Date.parse(now) - days * DAY_MS;
  const unique = new Map<string, RevocationKeyed>();
  for (const point of [...points, ...verifiedRevocations(events)]) {
    const time = Date.parse(point.revoked_at);
    const key = `${point.kind}|${point.h}`;
    if (time >= since && time <= until && time >= (active.get(key) ?? 0)) unique.set(`${key}|${time}`, point);
  }
  const revocations = [...unique.values()].sort((a, b) => Date.parse(b.revoked_at) - Date.parse(a.revoked_at));
  return revocations;
}
