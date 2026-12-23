// The one place a match, its facts and the record it stands on become what the rules read.

import type { Eid, Tid } from "../model/index.js";
import type { PendingAwsUpdate } from "./aws-updates.js";
import { exploitedByFeed, type FactInput, factsOf } from "./facts.js";
import type { HereEvidence } from "./here.js";
import type { Knowledge } from "./knowledge.js";
import type { VulnMatch } from "./match/index.js";
import type { Resolution } from "./match/resolve.js";
import type { Lifecycle } from "./rank.js";
import { cellStatusOf, type VulnReceipts } from "./receipts.js";
import {
  type VulnBlindRow,
  VulnBlindRow as VulnBlindRowSchema,
  type VulnCellView,
  VulnCellView as VulnCellViewSchema,
  type VulnItem,
  VulnItem as VulnItemSchema,
  type VulnUpdate,
  VulnUpdate as VulnUpdateSchema,
} from "./view.js";

/**
 * Post-exploitation evidence together with the record that holds it (a GuardDuty record or a V-029 event), and when it
 * last showed activity (a GuardDuty finding's last activity; absent, its own time).
 */
export type RefEvidence = HereEvidence & { ref: Eid | Tid; last?: string };

const MAX_HERE = 8;

// The refs of the evidence a match is `here` by, at most MAX_HERE, in the order factsOf found them. Past the cap the
// newest activity is kept: a row is timed by the latest of its evidence, so the cap must never drop the latest.
function hereRefs(found: readonly RefEvidence[]): (Eid | Tid)[] {
  const latest = new Map<Eid | Tid, number>();
  for (const h of found) {
    const t = Date.parse(h.last ?? h.at);
    const ms = Number.isNaN(t) ? Number.NEGATIVE_INFINITY : t;
    latest.set(h.ref, Math.max(latest.get(h.ref) ?? Number.NEGATIVE_INFINITY, ms));
  }
  const refs = [...latest.keys()];
  if (refs.length <= MAX_HERE) return refs;
  const at = (r: Eid | Tid) => latest.get(r) ?? Number.NEGATIVE_INFINITY;
  const kept = new Set([...refs].sort((a, b) => at(b) - at(a) || (a < b ? -1 : a > b ? 1 : 0)).slice(0, MAX_HERE));
  return refs.filter((r) => kept.has(r));
}

export interface ItemInput extends Omit<FactInput, "match" | "evidence"> {
  /** The record the finding cites for this match. */
  eid: Eid;
  evidence: readonly RefEvidence[];
  /** The records the exposure and power facts stand on, at most 8. */
  path: readonly Eid[];
  life?: Lifecycle;
  /** The advisory group (src/vulns/match/groups.ts); the advisory's own id when it joins none. */
  group?: string;
  held: boolean;
  corroborated: boolean;
}

export function buildItem(match: VulnMatch, input: ItemInput): VulnItem {
  const { eid, evidence, path, life, group, held, corroborated, ...rest } = input;
  const f = factsOf({ ...rest, match, evidence });
  // factsOf keeps the very objects it counted, so their refs come back in the order it found them.
  const here = hereRefs(f.here as RefEvidence[]);
  return VulnItemSchema.parse({
    match,
    eid,
    facts: {
      exploited: f.exploited,
      ...(f.exploited === "here" ? { exploited_by_feed: exploitedByFeed(rest.advisory, rest.inspector) } : {}),
      strength: f.strength,
      exposure: f.exposure,
      ...(f.exposure_reason === undefined ? {} : { exposure_reason: f.exposure_reason }),
      power: f.power,
      impact: f.impact,
      running: f.running,
      network_vector: f.network_vector,
      epss: f.epss,
      malicious: f.malicious,
      here,
      path: [...new Set(path)].slice(0, 8),
    },
    ...(life === undefined ? {} : { life }),
    group: group ?? match.advisory,
    first_in_feed: input.advisory.first_in_feed,
    held,
    corroborated,
    fix_available: match.fixed !== undefined,
  });
}

/**
 * The view's record of one of AWS's pending updates (src/vulns/aws-updates.ts), on the evidence record that stands for
 * its resource.
 */
export function updateItem(u: PendingAwsUpdate, eid: Eid): VulnUpdate {
  switch (u.check) {
    case "CACHE_SECURITY_UPDATE":
      return VulnUpdateSchema.parse({
        eid,
        check: u.check,
        service: u.service,
        severity: u.severity,
        recommended_apply_by: u.recommended_apply_by,
      });
    case "DB_MAINTENANCE_PENDING":
      return VulnUpdateSchema.parse({ eid, check: u.check, action: u.action, forced_apply_date: u.forced_apply_date });
    case "SEARCH_SOFTWARE_UPDATE":
      return VulnUpdateSchema.parse({ eid, check: u.check, automated_update_date: u.automated_update_date });
  }
}

/** The blind-spot row of a resource whose software is not known, or none when the reason is not V-050's (a gap in
 * reading is V-025's). */
export function blindRowOfKnowledge(k: Knowledge, eid: Eid, reach: boolean): VulnBlindRow | null {
  if (k.state !== "none" || k.reason === undefined) return null;
  return VulnBlindRowSchema.parse({
    row: "none",
    eid,
    resource: k.kind,
    reason: k.reason,
    ...(k.scan_status === undefined ? {} : { scan_status: k.scan_status }),
    reach,
  });
}

/** The row of a match kept open as "last seen affected", or none for any other resolution. */
export function blindRowOfResolution(
  r: Resolution,
  eid: Eid,
  o: { fix_now: boolean; reach: boolean },
): VulnBlindRow | null {
  if (r.state !== "open" || r.label !== "last_seen_affected") return null;
  return VulnBlindRowSchema.parse({ row: "lost", eid, lost: r.reason, fix_now: o.fix_now, reach: o.reach });
}

/** The receipts' cells as the rules read them, each with the oldest scan or capture behind it. */
export function cellViews(doc: VulnReceipts): VulnCellView[] {
  return doc.receipts.map((r) =>
    VulnCellViewSchema.parse({
      cell: `vuln.${r.source}`,
      account: r.scope.account,
      ...("cluster" in r.scope ? { cluster: r.scope.cluster } : { region: r.scope.region }),
      status: cellStatusOf(r),
      ...(r.source === "images" ? { resources_seen: r.resources_seen } : {}),
      ...(r.oldest_scan === undefined ? {} : { oldest_scan: r.oldest_scan }),
    }),
  );
}
