// The matches still open after a run, and the ones it closed.

import { z } from "zod";
import {
  type IsoDateTime,
  IsoDateTime as IsoDateTimeSchema,
  type JsonValue,
  Sha256Hex,
  sha256Hex,
} from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import type { PlatformRaw } from "./inventory.js";
import { platformKey } from "./inventory.js";
import type { VulnMatch } from "./match/index.js";
import { LOST_SIGHT, type LostSight, type OpenMatch, type Resolution, resolve } from "./match/resolve.js";

const Text = z.string().min(1).max(600);

export const OpenRecord = z.strictObject({
  resource: Text,
  advisory: z.string().min(1).max(64),
  // The platform row the match stands on (inventory.ts platformKey): how the next run finds what runs there now.
  platform: Text,
  raised_at: IsoDateTimeSchema,
  last_seen_at: IsoDateTimeSchema,
  // The version that ran when the match was raised.
  version: Text,
  // `affected` while the matcher still reports it; otherwise the label the last resolve gave it.
  label: z.enum([
    "affected",
    "withdrawn_by_source",
    "reported_fixed_by_instance",
    "reported_fixed_by_node",
    "last_seen_affected",
  ]),
  reason: z.enum(LOST_SIGHT).optional(),
});
export type OpenRecord = z.infer<typeof OpenRecord>;

export const CLOSED_BY = ["scanner", "package_list", "new_digest", "new_ami", "new_version", "disposition"] as const;
export const ClosedRecord = z.strictObject({
  resource: Text,
  advisory: z.string().min(1).max(64),
  raised_at: IsoDateTimeSchema,
  closed_at: IsoDateTimeSchema,
  run_id: z.string().min(1).max(64),
  by: z.enum(CLOSED_BY),
  // The evidence that closed it: what ran when it was raised and what runs now, as an AWS API reported them.
  was: Text,
  now_runs: Text.optional(),
});
export type ClosedRecord = z.infer<typeof ClosedRecord>;

export const OPEN_MAX = 20_000;
export const CLOSED_MAX = 500;

export const OpenState = z.strictObject({
  v: z.literal(1),
  run_id: z.string().min(1).max(64),
  at: IsoDateTimeSchema,
  open: z.array(OpenRecord).max(OPEN_MAX),
  // The most recent closures, newest last, bounded: the ledger keeps the full history.
  closed: z.array(ClosedRecord).max(CLOSED_MAX),
  // The digest of the matches this run wrote, the one its ledger record carries.
  matches_sha256: Sha256Hex,
});
export type OpenState = z.infer<typeof OpenState>;

/** The digest of a run's matches: canonical JSON of the list in the matcher's order. */
export function matchesDigest(matches: readonly VulnMatch[]): string {
  return sha256Hex(canonicalJson(matches as unknown as JsonValue));
}

const key = (resource: string, advisory: string): string => `${resource}\u0000${advisory}`;

const versionOf = (p: PlatformRaw): string | undefined => p.version ?? p.version_reported;

/** The platform row a match stands on: the resource's row whose version is the one installed, else its first. */
export function platformOfMatch(m: VulnMatch, platforms: readonly PlatformRaw[]): PlatformRaw | undefined {
  const rows = platforms
    .filter((p) => p.resource === m.resource)
    .sort((a, b) => (platformKey(a) < platformKey(b) ? -1 : platformKey(a) > platformKey(b) ? 1 : 0));
  return rows.find((p) => versionOf(p) === m.installed) ?? rows[0];
}

export interface AdvanceInput {
  prior: OpenState | null;
  matches: readonly VulnMatch[];
  platforms: readonly PlatformRaw[];
  now: IsoDateTime;
  run_id: string;
  /**
   * when a tick's re-match first saw a match this run opens (run/tick-vuln-hits.ts); a new open record is raised then,
   * not at this run. Never later than `now`; a match the prior state holds keeps its own raised_at.
   */
  first_seen?: (resource: string, advisory: string) => IsoDateTime | undefined;
}

/** The open matches after this run. */
const earliest = (a: IsoDateTime | undefined, b: IsoDateTime): IsoDateTime =>
  a !== undefined && Date.parse(a) < Date.parse(b) ? a : b;

export function advanceOpen(i: AdvanceInput): OpenState {
  const affected = i.matches.filter((m) => m.status === "affected" && m.installed !== undefined);
  const current = new Map(affected.map((m) => [key(m.resource, m.advisory), m]));
  const out = new Map<string, OpenRecord>();
  const closed: ClosedRecord[] = [...(i.prior?.closed ?? [])];
  for (const o of i.prior?.open ?? []) {
    const k = key(o.resource, o.advisory);
    const still = current.get(k);
    if (still !== undefined) continue; // re-entered below with its raised_at kept
    const row = i.platforms.find((p) => platformKey(p) === o.platform);
    const m: OpenMatch = {
      resource: o.resource,
      advisory: o.advisory,
      raised_by: "version",
      raised_at: o.raised_at,
      last_seen_at: o.last_seen_at,
      version: o.version,
    };
    const rowVersion = row === undefined ? undefined : versionOf(row);
    const r: Resolution = resolve(m, {
      at: i.now,
      matched: false,
      ...(rowVersion === undefined || row === undefined
        ? { sight: "unfinished" as const }
        : { now_runs: { version: rowVersion, reported_by: row.reported_by } }),
    });
    if (r.state === "closed") {
      closed.push({
        resource: o.resource,
        advisory: o.advisory,
        raised_at: o.raised_at,
        closed_at: i.now,
        run_id: i.run_id,
        by: r.by,
        was: o.version,
        ...(rowVersion === undefined ? {} : { now_runs: rowVersion }),
      });
      continue;
    }
    out.set(k, {
      ...o,
      label: r.label,
      ...(r.label === "last_seen_affected" ? { reason: r.reason satisfies LostSight } : {}),
    });
  }
  const priorOpen = new Map((i.prior?.open ?? []).map((o) => [key(o.resource, o.advisory), o]));
  for (const [k, m] of current) {
    const was = priorOpen.get(k);
    const row = platformOfMatch(m, i.platforms);
    out.set(k, {
      resource: m.resource,
      advisory: m.advisory,
      platform: row === undefined ? m.resource : platformKey(row),
      raised_at: was?.raised_at ?? earliest(i.first_seen?.(m.resource, m.advisory), i.now),
      last_seen_at: i.now,
      version: m.installed as string,
      label: "affected",
    });
  }
  const open = [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);
  return {
    v: 1,
    run_id: i.run_id,
    at: i.now,
    open: open.slice(0, OPEN_MAX),
    closed: closed.slice(-CLOSED_MAX),
    matches_sha256: matchesDigest(i.matches),
  };
}
