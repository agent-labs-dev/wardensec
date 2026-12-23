import canonicalize from "canonicalize";
import { admitValue } from "../fieldpolicy/finding-value.js";
import type {
  AccountId,
  Attack,
  ClusterName,
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Exposure,
  Facts,
  FieldPath,
  Finding,
  FindingMode,
  FindingResource,
  IsoDateTime,
  RegionOrGlobal,
  Sev,
  Sha256Hex,
  StructuralNonuse,
} from "../model/index.js";
import { findingIdFor, fingerprintFor, Handle, ruleMajor, sha256Hex, type TemplateId } from "../model/index.js";
import type { Clock, Rule } from "./types.js";

export interface FindingSpec {
  // Sorted into the fingerprint: eids for state rules, (principal_h, stable_id_h) for log rules.
  conditionKeys: readonly string[];
  mode: FindingMode;
  title?: string;
  account: AccountId;
  region?: RegionOrGlobal;
  cluster?: ClusterName;
  resources: FindingResource[];
  evidence: EvidenceCitation[];
  facts: Facts;
  // Narrows the rule band; defaults to it.
  floor?: Sev;
  ceiling?: Sev;
  attack: Attack;
  exposure: Exposure;
  coverage_note?: string;
  structural_nonuse?: StructuralNonuse;
  // A template from rule.remediations for a sub-finding whose fix differs from the rule's own; defaults to it.
  remediation?: TemplateId;
}

// Builds a NEW finding at assigned = floor; lifecycle and calibration rewrite state and assigned later.
export function makeFinding(rule: Rule, clock: Clock, spec: FindingSpec): Finding {
  const substitutions = new Map<string, string>();
  const digests = new Set(spec.evidence.map((cite) => cite.ahash_at_eval));
  function admit(value: string, field?: string): string {
    const out = admitValue(value, field);
    if (out !== value) substitutions.set(value, out);
    return out;
  }
  const facts: Facts = Object.create(null);
  for (const [key, value] of Object.entries(spec.facts)) {
    const name = admit(key);
    // These identifiers are computed from the signed feed and ember registry. Their hex is a digest by construction.
    const digest =
      ((key === "feed_sha256" && (rule.id === "V-046" || rule.id === "V-047")) ||
        ((key === "ember_h" || key === "ember_decision") && rule.id === "V-045")) &&
      typeof value === "string" &&
      /^[a-f0-9]{64}$/.test(value);
    if (digest) digests.add(value);
    facts[name === key ? key : name.replaceAll("-", "_")] =
      typeof value === "string" && !digest ? admit(value, key) : value;
  }
  const evidence = spec.evidence.map((cite) => ({ ...cite, fields: cite.fields.map((field) => admitValue(field)) }));
  const resources = spec.resources.map((resource) => ({ ...resource, type: admitValue(resource.type) }));
  const cluster = spec.cluster === undefined ? undefined : admit(spec.cluster);
  const note = spec.coverage_note === undefined ? undefined : admitValue(spec.coverage_note);
  const region = spec.region === undefined ? undefined : admit(spec.region);
  const title = admit(spec.title ?? rule.title);
  // A condition key can embed several facts. Substitute the longest first so a protected prefix
  // cannot change the commitment of a longer value. Keep the rule's own namespace around each.
  const replacements = [...substitutions].sort(([a], [b]) => b.length - a.length);
  const keys = spec.conditionKeys.map((key) => {
    const exact = substitutions.get(key);
    if (exact !== undefined) return exact;
    let safe = key;
    for (const [raw, admitted] of replacements) safe = safe.replaceAll(raw, admitted);
    if (safe !== key) return admitValue(safe);
    // A condition may include a verified evidence hash with a namespace of its own.
    const lastColon = key.lastIndexOf(":");
    const atom = key.slice(lastColon + 1);
    if (digests.has(atom)) {
      if (lastColon < 0) return key;
      return `${admitValue(key.slice(0, lastColon))}:${atom}`;
    }
    return admitValue(key);
  });
  const fingerprint = fingerprintFor(rule.id, ruleMajor(rule.version), keys);
  const floor = spec.floor ?? rule.band[0];
  const ceiling = spec.ceiling ?? rule.band[1];
  const f: Finding = {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule.id,
    rule_version: rule.version,
    title,
    mode: spec.mode,
    pack: rule.pack,
    severity: { floor, ceiling, assigned: floor, reasons: [] },
    state: "NEW",
    first_seen: clock.now,
    last_seen: clock.now,
    age_days: 0,
    account: spec.account,
    resources,
    evidence,
    facts,
    attack: spec.attack,
    exposure: spec.exposure,
    remediation_template: spec.remediation ?? rule.remediation,
  };
  if (region !== undefined) f.region = region;
  if (cluster !== undefined) f.cluster = cluster;
  if (note !== undefined) f.coverage_note = note;
  if (spec.structural_nonuse !== undefined) f.structural_nonuse = spec.structural_nonuse;
  return f;
}

// When the latest of the calls, Kubernetes audit rows or GuardDuty activity a finding rests on was made: every one the
// rule grouped, never only the ones it cites (citations are capped). The engine calls a finding history by this time
// (engine.ts historyOf); nothing to time leaves the fact out, and the finding is judged.
export function lastCallAt(times: Iterable<string | undefined>): { last_call_at?: IsoDateTime } {
  let last: number | undefined;
  for (const t of times) {
    const ms = t === undefined ? Number.NaN : Date.parse(t);
    if (Number.isFinite(ms) && (last === undefined || ms > last)) last = ms;
  }
  return last === undefined ? {} : { last_call_at: new Date(last).toISOString() };
}

// Whether a time is before the install's watch start: the one comparison that makes a finding history. No time, or no
// known watch start: never.
export function beforeWatch(at: string | undefined, watching: string | undefined): boolean {
  return at !== undefined && watching !== undefined && Date.parse(at) < Date.parse(watching);
}

// The same over events.
export function lastCallOf(events: Iterable<{ readonly time: string }>): { last_call_at?: IsoDateTime } {
  const times: string[] = [];
  for (const e of events) times.push(e.time);
  return lastCallAt(times);
}

// A GuardDuty finding's last activity: when GuardDuty last saw the activity it reports, else when it last updated the
// finding.
export function guardDutyActivityAt(record: EvidenceRecord): string | undefined {
  const service = record.volatile.Service;
  const seen =
    typeof service === "object" && service !== null ? (service as Record<string, unknown>).EventLastSeen : undefined;
  if (typeof seen === "string") return seen;
  return typeof record.volatile.UpdatedAt === "string" ? record.volatile.UpdatedAt : undefined;
}

// A Kubernetes audit row's last request: the row counts every request of its shape over the read, first to last.
export function auditRowAt(record: EvidenceRecord): string | undefined {
  return typeof record.volatile.last === "string" ? record.volatile.last : undefined;
}

export function cite(record: EvidenceRecord, fields: FieldPath[]): EvidenceCitation {
  return { ref: record.eid, fields, ahash_at_eval: record.ahash };
}

function isHandle(v: unknown): boolean {
  return typeof v === "string" && Handle.safeParse(v).success;
}

// Events carry no ahash; the citation hashes the canonical record so a replaced event is CHANGED.
export function eventAhash(e: EventRecord): Sha256Hex {
  const principal = Object.fromEntries(Object.entries(e.principal).filter(([k]) => k !== "handle"));
  const request = Object.fromEntries(Object.entries(e.request).filter(([, v]) => !isHandle(v)));
  const resources = e.resources.map((r) => ({ type: r.type, arn_h: r.arn_h }));
  return sha256Hex(canonicalize({ ...e, principal, request, resources }) ?? "null");
}

export function citeEvent(e: EventRecord, fields: FieldPath[]): EvidenceCitation {
  return { ref: e.tid, fields, ahash_at_eval: eventAhash(e) };
}

export function resourceOf(record: EvidenceRecord): FindingResource {
  return { handle: record.resource.handle, type: record.resource.type, asset_class: record.asset_class };
}
