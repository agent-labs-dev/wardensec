import canonicalize from "canonicalize";
import { assignedWithFloor, assignedWithout } from "../calibrate/severity.js";
import {
  type Allowlists,
  type Finding,
  type PolicyDelta,
  type PolicyDeltaSummary,
  type PolicyHashes,
  Sev,
  type Suppression,
  type SuppressionId,
  sevRank,
} from "../model/index.js";

export interface PolicySnapshot {
  hashes: PolicyHashes;
  suppressions: readonly Suppression[];
  allowlists: Allowlists;
}

export interface PolicyDeltaReport {
  summary: PolicyDeltaSummary;
  // Static tokens for the `policy:` line; the renderer joins them. Empty on the first run.
  lines: string[];
  demoting: { suppressions: SuppressionId[]; allowlist_keys: string[] };
}

const ALLOWLIST_KEYS = [
  "deployer_principals",
  "known_external_accounts",
  "intentionally_public_buckets",
  "weak_imds_asgs",
  "image_registries",
  "dormant_by_design",
  "cluster_admins",
] as const;

function keyOf(key: (typeof ALLOWLIST_KEYS)[number], entry: unknown): string {
  if (typeof entry === "string") return entry;
  const o = entry as Record<string, unknown>;
  if (key === "known_external_accounts") return String(o.id);
  if (key === "weak_imds_asgs") return String(o.asg_or_lt_tag);
  // One identity per entry: a renewed review or expiry reads as the entry changing, not as one added and one removed.
  if (key === "dormant_by_design" || key === "cluster_admins") return String(o.arn);
  return canonicalize(entry) ?? "";
}

function listDelta(
  key: (typeof ALLOWLIST_KEYS)[number],
  current: readonly unknown[],
  baseline: readonly unknown[],
): PolicyDelta {
  const cur = new Map(current.map((e) => [keyOf(key, e), canonicalize(e) ?? ""]));
  const base = new Map(baseline.map((e) => [keyOf(key, e), canonicalize(e) ?? ""]));
  let added = 0;
  let removed = 0;
  let changed = 0;
  for (const [k, v] of cur) {
    const b = base.get(k);
    if (b === undefined) added += 1;
    else if (b !== v) changed += 1;
  }
  for (const k of base.keys()) if (!cur.has(k)) removed += 1;
  return { added, removed, changed };
}

function sum(deltas: readonly PolicyDelta[]): PolicyDelta {
  return deltas.reduce(
    (acc, d) => ({ added: acc.added + d.added, removed: acc.removed + d.removed, changed: acc.changed + d.changed }),
    { added: 0, removed: 0, changed: 0 },
  );
}

function suppressionDelta(
  current: readonly Suppression[],
  baseline: readonly Suppression[],
): { delta: PolicyDelta; touched: Suppression[] } {
  const base = new Map(baseline.map((s) => [s.id, canonicalize(s) ?? ""]));
  const cur = new Set(current.map((s) => s.id));
  const touched: Suppression[] = [];
  let added = 0;
  let changed = 0;
  for (const s of current) {
    const b = base.get(s.id);
    if (b === undefined) {
      added += 1;
      touched.push(s);
    } else if (b !== (canonicalize(s) ?? "")) {
      changed += 1;
      touched.push(s);
    }
  }
  const removed = baseline.filter((s) => !cur.has(s.id)).length;
  return { delta: { added, removed, changed }, touched };
}

// The allowlists that act on a floor inside the rule rather than through calibration, which cannot go below a floor
// (calibrate/severity.ts): a known external account floors V-009's trust at HIGH, a dormant_by_design entry lowers
// V-041's floor by one, an intentionally_public_buckets entry lowers V-015's public-exposure floor by one. Such a rule states the floor it would have had as facts.floor_without_allowlist, and `marker` is
// the fact it sets when the entry applied. Recalibrating cannot recover what these lowered; that fact can.
const FLOOR_ALLOWLISTS = [
  { key: "known_external_accounts", marker: "known_external" },
  { key: "dormant_by_design", marker: "dormant_by_design" },
  { key: "cluster_admins", marker: "cluster_admin" },
  { key: "intentionally_public_buckets", marker: "intentionally_public" },
] as const;
export type FloorAllowlistKey = (typeof FLOOR_ALLOWLISTS)[number]["key"];

// Whether an allowlist lowered this finding's floor away from CRITICAL: from the floor it says it would have had, the
// same modifiers assign critical. Today's severity is not consulted. A modifier from evidence can hold a lowered finding
// at critical today (V-009's external principal) and drop tomorrow without any policy edit, and the finding would then
// fall with nothing on a policy line to say which list let it.
export function floorDemotedFromCritical(f: Finding): boolean {
  const without = Sev.safeParse(f.facts.floor_without_allowlist);
  if (!without.success) return false;
  return sevRank(without.data) > sevRank(f.severity.floor) && assignedWithFloor(f, without.data) === "critical";
}

// The floor-lowering lists holding a would-be CRITICAL down, in ALLOWLIST_KEYS order. A finding that lowered its floor
// without the marker of the list that did it counts against every such list: a demotion is never dropped for want of a
// name.
export function floorDemotions(findings: readonly Finding[]): FloorAllowlistKey[] {
  const hit = new Set<FloorAllowlistKey>();
  for (const f of findings) {
    if (!floorDemotedFromCritical(f)) continue;
    const marked = FLOOR_ALLOWLISTS.filter((a) => f.facts[a.marker] === true);
    for (const a of marked.length > 0 ? marked : FLOOR_ALLOWLISTS) hit.add(a.key);
  }
  return FLOOR_ALLOWLISTS.map((a) => a.key).filter((k) => hit.has(k));
}

// What the rule that raises the use alert saw of this run's estate (V-041 `dormantUseState`). An alert absent from this
// run ends for many reasons that are not a policy edit — the identity was deleted, its use aged past the window, the
// last-use read did not answer, the rule was skipped or threw — and none of those is a demotion.
export interface UseAlertView {
  // The rule decided this run. False when it was skipped or errored: it ended nothing.
  ran: boolean;
  // eid of every identity whose recorded use this run can still see inside the window that carries the alert.
  alertable: ReadonlySet<string>;
  // eid of every identity whose use raises no alert today only because a live entry's review postdates it.
  withheld: ReadonlySet<string>;
  // eid of every identity the list still names at all, a lapsed entry included: one that is absent here and declared on
  // the baseline board was dropped from the list rather than left to expire.
  declared: ReadonlySet<string>;
}
export const NO_USE_ALERTS: UseAlertView = {
  ran: false,
  alertable: new Set(),
  withheld: new Set(),
  declared: new Set(),
};

// A floor-lowering list can also end a finding outright. V-041 judges a use of a declared identity against the entry's
// review, so an edit that moves `reviewed` past the use, or drops the entry, ends a CRITICAL "identity kept idle by
// design was used" and leaves nothing in this run's findings for floorDemotions to read.
//
// Three shapes count. Each needs the identity's own use as evidence, never the mere absence of the alert, and each
// needs the baseline board to show that something of that identity's ended this run:
//   - a CRITICAL use alert on the baseline board that this run does not emit, whose identity is still here with a use
//     still inside the window (`alertable`): the entry is what stopped it;
//   - an identity whose use is withheld by a live entry reviewed after it (`withheld`), where the board carried an open
//     finding that entry marked and this run emits none: the alert a renewal silences between two runs was never on any
//     board, so the marked finding that ended is what says the entry moved. Without that record the clause has no
//     per-run evidence at all — only the three hashes persist (manifest), so a run's per-key `listDelta` is 0 in
//     production and `allowlists_hash` is the whole signal; it moves on any edit to the allowlists, and a bare
//     `withheld.size > 0` would turn an unrelated edit into a CRITICAL POLICY_DEMOTES_CRITICAL over a demotion that did
//     not happen. What this gives up is a use and a renewal inside one inter-run interval on an identity the board
//     holds nothing for;
//   - an identity the baseline board shows was declared, whose use this run can still see, and that the list does not
//     names at all: the entry was dropped, and with it the tripwire over that use. Only the hashes of the baseline's
//     allowlists persist (manifest), so the board's own `dormant_by_design` marker is what says it was declared.
// known_external_accounts floors a trust and never ends a finding, so only dormant_by_design clears one.
// Whether a dormant_by_design edit ended any finding on the baseline board.
function clearsAny(board: readonly Finding[], findings: readonly Finding[], use: UseAlertView): boolean {
  if (!use.ran) return false;
  const emitted = new Set(findings.map((f) => f.fingerprint));
  const anchor = (b: Finding): string => b.evidence[0]?.ref ?? "";
  return board.some((b) => {
    if (b.state === "RESOLVED") return false;
    const at = anchor(b);
    const gone = !emitted.has(b.fingerprint);
    if (b.facts.dormant_by_design !== undefined && gone && use.withheld.has(at)) return true;
    if (
      b.severity.assigned === "critical" &&
      b.facts.freshness_sensitive === true &&
      b.facts.dormant_by_design !== undefined &&
      gone &&
      use.alertable.has(at)
    ) {
      return true;
    }
    return b.facts.dormant_by_design === true && use.alertable.has(at) && !use.declared.has(at);
  });
}

export function floorClearances(
  board: readonly Finding[],
  findings: readonly Finding[],
  use: UseAlertView = NO_USE_ALERTS,
): FloorAllowlistKey[] {
  return clearsAny(board, findings, use) ? ["dormant_by_design"] : [];
}

// I10: any change of config/suppressions/allowlists hashes vs baseline renders a `policy:` line; one that demotes or
// exempts a current CRITICAL is POLICY_DEMOTES_CRITICAL, an allowlist that lowers a floor inside a rule included, and one
// that ends a CRITICAL the baseline board holds. `findings` are the calibrated findings of this run, before
// suppression, so `severity.assigned` is what the policy would silence.
export function policyDelta(
  current: PolicySnapshot,
  baseline: PolicySnapshot | null,
  findings: readonly Finding[],
  // The baseline run's board: a CRITICAL an edit ended outright is found there, not among this run's findings.
  board: readonly Finding[] = [],
  // What this run saw of the use behind those alerts (floorClearances).
  use: UseAlertView = NO_USE_ALERTS,
): PolicyDeltaReport {
  const none: PolicyDelta = { added: 0, removed: 0, changed: 0 };
  if (baseline === null) {
    return {
      summary: { config_changed: false, suppressions: none, allowlists: none, demotes_critical: false },
      lines: [],
      demoting: { suppressions: [], allowlist_keys: [] },
    };
  }
  const configChanged = current.hashes.config_hash !== baseline.hashes.config_hash;
  const sup = suppressionDelta(current.suppressions, baseline.suppressions);
  const perKey = ALLOWLIST_KEYS.map((k) => ({
    key: k,
    delta: listDelta(k, current.allowlists[k], baseline.allowlists[k]),
  }));
  const cdnChanged = current.allowlists.cdn_provider !== baseline.allowlists.cdn_provider;
  const allowlists = sum([...perKey.map((p) => p.delta), cdnChanged ? { added: 0, removed: 0, changed: 1 } : none]);

  const criticalByFingerprint = new Set(
    findings.filter((f) => f.severity.assigned === "critical").map((f) => f.fingerprint),
  );
  const demotingSuppressions = sup.touched.filter((s) => criticalByFingerprint.has(s.fingerprint)).map((s) => s.id);
  const deployerEdited = (perKey.find((p) => p.key === "deployer_principals")?.delta.added ?? 0) > 0;
  const deployerDemotes =
    deployerEdited &&
    findings.some((f) => assignedWithout(f, "deployer:-1") === "critical" && f.severity.assigned !== "critical");
  // A floor-lowering list counts as edited when an entry was added or changed, or when the allowlists hash moved: a
  // run's baseline keeps only the three hashes (manifest), so in production the hash is all a git edit leaves.
  const allowlistsMoved = current.hashes.allowlists_hash !== baseline.hashes.allowlists_hash;
  const floorEdited = (key: FloorAllowlistKey): boolean => {
    const d = perKey.find((p) => p.key === key)?.delta;
    return allowlistsMoved || (d !== undefined && d.added + d.changed > 0);
  };
  // Dropping an entry ends a use alert as surely as renewing it, so a clearance also counts a removal.
  const listEdited = (key: FloorAllowlistKey): boolean => {
    const d = perKey.find((p) => p.key === key)?.delta;
    return floorEdited(key) || (d !== undefined && d.removed > 0);
  };
  const floorKeys = new Set<FloorAllowlistKey>([
    ...floorDemotions(findings).filter(floorEdited),
    ...floorClearances(board, findings, use).filter(listEdited),
  ]);
  const demotingKeys = [
    ...(deployerDemotes ? ["deployer_principals"] : []),
    ...FLOOR_ALLOWLISTS.map((a) => a.key).filter((k) => floorKeys.has(k)),
  ];

  const lines: string[] = [];
  if (configChanged) lines.push("config changed");
  for (const p of perKey) {
    if (p.delta.added > 0) lines.push(`+${p.delta.added} ${p.key}`);
    if (p.delta.removed > 0) lines.push(`-${p.delta.removed} ${p.key}`);
    if (p.delta.changed > 0) lines.push(`~${p.delta.changed} ${p.key}`);
  }
  if (cdnChanged) lines.push("~1 cdn_provider");
  const supChanged = sup.delta.added + sup.delta.removed + sup.delta.changed > 0;
  lines.push(
    supChanged
      ? `suppressions +${sup.delta.added}/-${sup.delta.removed}/~${sup.delta.changed}`
      : "suppressions unchanged",
  );
  return {
    summary: {
      config_changed: configChanged,
      suppressions: sup.delta,
      allowlists,
      demotes_critical: demotingSuppressions.length > 0 || demotingKeys.length > 0,
    },
    lines,
    demoting: { suppressions: demotingSuppressions, allowlist_keys: demotingKeys },
  };
}
