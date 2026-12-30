// How a suppression and a class acceptance bind a finding (I8; 4.2). A suppression binds the fingerprint and the
// material hash of the cited fields; a class binds the rule and the whole facts map. Both are signed kernel records
// (`suppress`, `accept_class`: policy/effective.ts `kernelExceptions`); the decision ledger's older ones bind the same
// way until freezes it.

import canonicalize from "canonicalize";
import type {
  ChangeRecord,
  ClassAcceptance,
  Eid,
  EvidenceRecord,
  Finding,
  FindingChange,
  FindingId,
  IsoDateTime,
  JsonValue,
  Sev,
  Sha256Hex,
  Suppression,
  SuppressionId,
} from "../model/index.js";
import { citedFieldsChanged, sevRank, sha256Hex, withoutChange } from "../model/index.js";
import { cappedChanges, SEVERITY_PATH, severityRise } from "../model/severity-rise.js";
import { leafPaths } from "../normalise/canonical.js";
import { isDerivedLeaf } from "../normalise/derived.js";

const DAY_MS = 24 * 3600 * 1000;
export const EXPIRY_WARNING_DAYS = 7;

// Where the cited records live: the run's snapshot for the engine, the bundle's evidence/ files for the console's draft.
export interface CitedRecords {
  byEid(eid: Eid): EvidenceRecord | undefined;
}

function citedLeaves(record: EvidenceRecord, field: string): [string, JsonValue][] {
  const leaves = leafPaths(record.material, "material");
  leafPaths(record.fingerprints, "fingerprints", leaves);
  // A derived leaf is left out (normalise/derived.ts), so a suppression taken under one build still binds under the
  // build that starts deriving it.
  return [...leaves].filter(
    ([p]) => !isDerivedLeaf(p) && (p === field || p.startsWith(`${field}.`) || p.startsWith(`${field}[`)),
  );
}

// I8: a suppression binds to the fingerprint AND the material ahash of the cited fields — the leaf values under
// each citation's `fields` on the cited record, hashed canonically, so an uncited material change on a cited
// record never lapses it and a cited change always does. An event citation (no material) or a record absent from
// `records` contributes its `ahash_at_eval`. The console's draft and the engine call this with the same records.
export function materialAhashOf(f: Pick<Finding, "evidence">, records?: CitedRecords): Sha256Hex {
  const cited = f.evidence
    .map((c) => {
      const fields = [...c.fields].sort();
      const record = c.ref.startsWith("e/") ? records?.byEid(c.ref as Eid) : undefined;
      if (record === undefined) return { ref: c.ref, fields, ahash: c.ahash_at_eval };
      return { ref: c.ref, fields: fields.map((field) => ({ field, values: citedLeaves(record, field) })) };
    })
    .sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
  return sha256Hex(canonicalize(cited) ?? "null");
}

export type SuppressionOutcome =
  | "applied"
  | "expired"
  | "ahash_mismatch"
  | "rule_mismatch"
  | "severity_exceeds"
  | "state_not_suppressible";

export interface SuppressionDecision {
  finding_id: FindingId;
  suppression_id: SuppressionId;
  outcome: SuppressionOutcome;
}

export interface ExpiringSuppression {
  id: SuppressionId;
  expires: IsoDateTime;
  days_left: number;
}

export interface SuppressionReport {
  findings: Finding[];
  decisions: SuppressionDecision[];
  // Unexpired suppressions whose fingerprint matches no finding at all: a V-025 line.
  orphans: SuppressionId[];
  expiring: ExpiringSuppression[];
  applied: number;
}

export interface SuppressionContext {
  records?: CitedRecords;
  // The baseline board by fingerprint: a baseline SUPPRESSED finding whose cited material moved is CHANGED.
  baseline?: ReadonlyMap<Sha256Hex, Finding>;
  // This run's evidence diff, for the changed paths a lapsed suppression renders with.
  changeOf?: (eid: Eid) => ChangeRecord | undefined;
}

// States a suppression may silence. RESOLVED/UNOBSERVED carry no item; meta findings are never silenced (coverage is
// never silent, 5c).
const SUPPRESSIBLE: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN", "BASELINE"]);

function suppressible(f: Finding): boolean {
  return f.mode !== "meta" && SUPPRESSIBLE.has(f.state);
}

function bind(f: Finding, s: Suppression, nowMs: number, records: CitedRecords | undefined): SuppressionOutcome {
  if (s.rule_id !== f.rule_id) return "rule_mismatch";
  if (Date.parse(s.expires) <= nowMs) return "expired";
  if (s.ahash_at_suppression !== materialAhashOf(f, records)) return "ahash_mismatch";
  if (sevRank(f.severity.assigned) > sevRank(s.max_severity)) return "severity_exceeds";
  if (!suppressible(f)) return "state_not_suppressible";
  return "applied";
}

// The change a suppression lapsed on: the differ's changed paths under the cited fields, or one synthetic entry
// from the suppression's hash to the current one when no path is known (a rotation, a missing diff).
function lapsedChange(f: Finding, s: Suppression, ctx: SuppressionContext): FindingChange[] {
  const out: FindingChange[] = [];
  for (const c of f.evidence) {
    if (!c.ref.startsWith("e/")) continue;
    const change = ctx.changeOf?.(c.ref as Eid);
    if (change === undefined || change.kind !== "CHANGED") continue;
    for (const p of change.changed_paths) {
      if (citedFieldsChanged([p.path], c.fields))
        out.push({ path: p.path, from_hash: p.from_hash, to_hash: p.to_hash });
    }
  }
  if (out.length > 0) return out;
  const field = f.evidence[0]?.fields[0] ?? "material";
  return [{ path: field, from_hash: s.ahash_at_suppression, to_hash: materialAhashOf(f, ctx.records) }];
}

// Whether the board held the finding silenced: SUPPRESSED, or unread since and still carrying its decision.
function silenced(b: Finding | undefined): b is Finding {
  return b?.state === "SUPPRESSED" || (b?.state === "UNOBSERVED" && b.suppression !== undefined);
}

// The change a finding returns with when it rose above the severity its decision covers.
function overCap(f: Finding, before: Finding, cap: Sev): FindingChange {
  const rise = severityRise(f, before);
  if (rise !== undefined) return rise;
  const to = f.severity.assigned;
  return { path: SEVERITY_PATH, from_hash: sha256Hex(cap), to_hash: sha256Hex(to), from: cap, to };
}

function returned(f: Finding, change: readonly FindingChange[]): Finding {
  const { suppression: _dropped, ...rest } = withoutChange(f);
  return { ...rest, state: "CHANGED", ...cappedChanges(change) };
}

// Applies signed suppressions to calibrated findings. An expired entry leaves the finding in its lifecycle state (NEW
// on expiry comes from diff/lifecycle.ts); one the baseline held silenced that its entry does not bind, for its cited
// material or for a severity above the cap, is CHANGED with what moved, never a silent PERSISTING.
export function applySuppressions(
  findings: readonly Finding[],
  suppressions: readonly Suppression[],
  now: IsoDateTime,
  ctx: SuppressionContext = {},
): SuppressionReport {
  const nowMs = Date.parse(now);
  const byFingerprint = new Map<Sha256Hex, Suppression[]>();
  for (const s of suppressions) {
    const list = byFingerprint.get(s.fingerprint);
    if (list === undefined) byFingerprint.set(s.fingerprint, [s]);
    else list.push(s);
  }
  const decisions: SuppressionDecision[] = [];
  const matchedIds = new Set<SuppressionId>();
  let applied = 0;
  const out = findings.map((f) => {
    const candidates = byFingerprint.get(f.fingerprint) ?? [];
    let result = f;
    let mismatched: Suppression | undefined;
    let exceeded: Suppression | undefined;
    for (const s of candidates) {
      matchedIds.add(s.id);
      const outcome = bind(f, s, nowMs, ctx.records);
      decisions.push({ finding_id: f.finding_id, suppression_id: s.id, outcome });
      if (outcome === "applied" && result.state !== "SUPPRESSED") {
        result = { ...withoutChange(f), state: "SUPPRESSED", suppression: { id: s.id, expires: s.expires } };
        applied += 1;
      }
      if (outcome === "ahash_mismatch" && mismatched === undefined) mismatched = s;
      if (outcome === "severity_exceeds" && exceeded === undefined) exceeded = s;
    }
    const before = ctx.baseline?.get(f.fingerprint);
    if (result.state !== "SUPPRESSED" && suppressible(f) && f.state !== "CHANGED" && silenced(before)) {
      if (mismatched !== undefined) result = returned(f, lapsedChange(f, mismatched, ctx));
      else if (exceeded !== undefined) result = returned(f, [overCap(f, before, exceeded.max_severity)]);
    }
    return result;
  });
  const orphans = suppressions.filter((s) => Date.parse(s.expires) > nowMs && !matchedIds.has(s.id)).map((s) => s.id);
  const expiring = suppressions
    .filter((s) => {
      const left = Date.parse(s.expires) - nowMs;
      return left > 0 && left <= EXPIRY_WARNING_DAYS * DAY_MS;
    })
    .map((s) => ({ id: s.id, expires: s.expires, days_left: Math.ceil((Date.parse(s.expires) - nowMs) / DAY_MS) }));
  return { findings: out, decisions, orphans, expiring, applied };
}

export interface ClassReport {
  findings: Finding[];
  applied: number;
}

// Checks no console class decision may accept, by rule and `facts.check` (V-041). Each is a way in that a class would
// tolerate wholesale: a trust an outside account or a recreated provider can use, a live key nobody uses, a quarantine
// that did not hold, a break-glass identity that was used. One of them is decided finding by finding, by a suppression
// that binds its material and expires. The list is literal here so policy code imports no rule; V-041's test holds it
// equal to the rule's own NO_CLASS_ACCEPTANCE.
export const CLASS_ACCEPTANCE_REFUSED: Readonly<Record<string, ReadonlySet<string>>> = {
  "V-041": new Set([
    "role_external_trust_idle",
    "role_trusts_missing_provider",
    "quarantined_role_assumed",
    "user_access_key_idle",
    "dormant_by_design_used",
  ]),
  // V-045: nothing about a decoy may be accepted as a class; each check is held equal to the rule's NO_CLASS_ACCEPTANCE
  // by V-045.test.ts.
  "V-045": new Set([
    "EMBER_KEY_USED",
    "EMBER_ROLE_ASSUMED",
    "EMBER_PARAMETER_READ",
    "EMBER_SECRET_READ",
    "EMBER_KMS_USED",
    "EMBER_INSPECTED",
    "EMBER_LAST_USED_CHANGED",
    "EMBER_ALTERED",
    "EMBER_STATE",
  ]),
  // V-047: a vulnerability is excepted by the kernel's floor row, one advisory on one resource with a reason and an
  // expiry, never by a class of whole facts; each check is held equal to the rule's NO_CLASS_ACCEPTANCE by
  // V-047.test.ts.
  "V-047": new Set([
    "EXPLOITED_EXPOSED",
    "EXPLOITED_POWERFUL",
    "TAKEOVER_EXPOSED_POWERFUL",
    "EXPLOITATION_HERE",
    "MALICIOUS_PACKAGE",
  ]),
};

export function classAcceptable(f: Pick<Finding, "rule_id" | "facts">): boolean {
  return CLASS_ACCEPTANCE_REFUSED[f.rule_id]?.has(String(f.facts.check)) !== true;
}

// Console class decisions: a finding whose rule and whole facts map equal an active class's, at or
// under its severity cap, is SUPPRESSED under the class's id. Whole-map equality is the binding: a second feature
// turned off, a flag flipped, a fact the rule newly measures — any of them leaves the class, and the finding is back.
// Meta findings, the states a suppression may not silence and the refused checks above are never touched. One the
// baseline held silenced under a class still in force, which it has now left, is CHANGED with what moved.
/** A finding id as a pass names it: without the `f/` prefix. */
export function bareFindingId(id: string): string {
  return id.startsWith("f/") ? id.slice(2) : id;
}

// What took a finding out of the class it was silenced under: a severity above the cap, the facts that differ, else the
// class's own terms. A text fact is told by its hashes alone: the class's side is a signed record's, not this run's.
function leftClass(f: Finding, before: Finding, c: ClassAcceptance): FindingChange[] {
  const out = sevRank(f.severity.assigned) > sevRank(c.max_severity) ? [overCap(f, before, c.max_severity)] : [];
  const hash = (v: JsonValue | undefined) => sha256Hex(canonicalize(v) ?? "null");
  const plain = (v: JsonValue | undefined) => typeof v === "number" || typeof v === "boolean";
  for (const key of [...new Set([...Object.keys(c.facts), ...Object.keys(f.facts)])].sort()) {
    const from = Object.hasOwn(c.facts, key) ? c.facts[key] : undefined;
    const to = Object.hasOwn(f.facts, key) ? f.facts[key] : undefined;
    if (from === to) continue;
    out.push({
      path: `facts.${key}`,
      from_hash: hash(from),
      to_hash: hash(to),
      ...(plain(from) ? { from } : {}),
      ...(plain(to) ? { to } : {}),
    });
  }
  return out.length > 0 ? out : [{ path: "suppression.id", from_hash: hash(c.id), to_hash: hash(null) }];
}

export function applyClassAcceptances(
  findings: readonly Finding[],
  classes: readonly ClassAcceptance[],
  now: IsoDateTime,
  baseline?: ReadonlyMap<Sha256Hex, Finding>,
): ClassReport {
  const nowMs = Date.parse(now);
  const live = classes.filter((c) => Date.parse(c.expires) > nowMs);
  if (live.length === 0) return { findings: [...findings], applied: 0 };
  let applied = 0;
  const named = new Map(live.map((c) => [c, c.only === undefined ? null : new Set(c.only)] as const));
  const out = findings.map((f): Finding => {
    if (f.state === "SUPPRESSED" || !suppressible(f) || !classAcceptable(f)) return f;
    const keys = Object.keys(f.facts);
    const bare = bareFindingId(f.finding_id);
    const match = live.find(
      (c) =>
        c.rule_id === f.rule_id &&
        (named.get(c)?.has(bare) ?? true) &&
        sevRank(f.severity.assigned) <= sevRank(c.max_severity) &&
        keys.length === Object.keys(c.facts).length &&
        keys.every((k) => Object.hasOwn(c.facts, k) && c.facts[k] === f.facts[k]),
    );
    if (match === undefined) {
      const before = baseline?.get(f.fingerprint);
      const left = silenced(before) ? live.find((c) => c.id === before.suppression?.id) : undefined;
      if (before === undefined || left === undefined || f.state !== "PERSISTING") return f;
      return returned(f, leftClass(f, before, left));
    }
    applied += 1;
    return { ...withoutChange(f), state: "SUPPRESSED", suppression: { id: match.id, expires: match.expires } };
  });
  return { findings: out, applied };
}
