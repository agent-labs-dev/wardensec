import type {
  AccountId,
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  Sev,
  Sha256Hex,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { citationProvenance, isVerifiedTrue, type VerifiedFact, verified } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-044 Text planted to steer an AI reviewer (closes O18, I1, S2). The normaliser and the field
// policy find instruction bait while the raw string is in memory and keep only where it was: `EventRecord.bait`
// (field paths) on an event, an `instruction_bait` fingerprint on a record. This rule never reads the text. Three
// checks, so the subject is the writer, never the carrier:
//   BAIT_WRITTEN (log) a successful write by a principal of the estate, with an access key, carried bait. The
//                          subject is that principal: writing to the product's reviewers announces intent, and that
//                          is evidence against the writer. Medium; high when the write went to an IAM principal or
//                          policy, a trail, a detector, a recorder or an analyzer.
//   BAIT_PRESENT (state) a record carries the bait fingerprint. The subject is the resource; info, medium when it
//                          is a classed asset. The writing event is cited when one in the window touched the record.
//   BAIT_ATTEMPTED (log) refused calls, callers outside the estate and failed sign-ins that carried bait: one info
//                          row per account with the day's count, never a subject an outsider can choose. The row
//                          is keyed on the account alone: it stands from day to day (a daily run re-reads it), and
//                          an identity keyed on a date would move with the clock, which no fingerprint may.
// V-044 is never order-eligible and never suggested on: planted text is never a lever against
// the record that carries it.
const RULE_ID = "V-044";
const VERSION = "1.0";
const SOURCES = ["H10"] as const;
const MAX_CITED = 25;

export const CODES = {
  written: "BAIT_WRITTEN",
  present: "BAIT_PRESENT",
  attempted: "BAIT_ATTEMPTED",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  written: "Text planted to steer an AI reviewer, written by a principal of the environment",
  present: "Record carries text planted to steer an AI reviewer",
  attempted: "Refused or outside calls carried text planted to steer an AI reviewer",
} as const;

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.written, mode: "log", needs: ["ev:write_sample"], titles: [TITLES.written] },
  // A record's fingerprint is on the record whatever the receipts say of events, and any kind may carry one: the check
  // reads the whole snapshot, and each finding is held by the receipts of its own record's kind (facts.kind).
  { id: CODES.present, mode: "state", needs: [], record_kind_fact: "kind", titles: [TITLES.present] },
  { id: CODES.attempted, mode: "log", needs: ["ev:write_sample"], titles: [TITLES.attempted] },
];

// The writes that put text where a reviewer reads it: tags, descriptions, inline and resource policies, a new
// principal, a parameter. Event names are AWS's closed vocabulary, never estate text.
const WRITE_NAME =
  /^(?:(?:Tag|Untag)[A-Za-z]*|Update[A-Za-z]*Description|Put[A-Za-z]*Policy|CreateRole|CreateUser|PutParameter)$/;
// Where a planted sentence lands on what decides who may do what, or on the product's own sensors.
const SENSITIVE_SOURCES: ReadonlySet<string> = new Set([
  "iam.amazonaws.com",
  "cloudtrail.amazonaws.com",
  "guardduty.amazonaws.com",
  "config.amazonaws.com",
  "access-analyzer.amazonaws.com",
  "securityhub.amazonaws.com",
]);
const SIGN_IN_FAILURE = "Failure";
const EVENT_FIELDS: FieldPath[] = ["event_name", "event_source", "bait", "principal.arn_h", "principal.in_org"];

function byTid(a: EventRecord, b: EventRecord): number {
  return a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function hasBait(e: EventRecord): e is EventRecord & { bait: FieldPath[] } {
  return e.bait !== undefined && e.bait.length > 0;
}

// A call that changed nothing in the estate on behalf of a principal of the estate: refused, from outside, or a failed
// sign-in.
function attempted(ctx: RuleCtx, e: EventRecord): boolean {
  if (e.error_code !== undefined || isVerifiedTrue(ctx.facts.ownership.callerOutsideOrg(e))) return true;
  return e.event_name === "ConsoleLogin" && e.request.ConsoleLogin === SIGN_IN_FAILURE;
}

function written(ctx: RuleCtx, e: EventRecord): boolean {
  return !attempted(ctx, e) && !e.read_only && e.principal.access_key_h !== undefined && WRITE_NAME.test(e.event_name);
}

interface Spec {
  code: Code;
  title: string;
  mode: "log" | "state";
  floor: Sev;
  account: AccountId;
  region?: string;
  cluster?: string;
  conditionKeys: string[];
  evidence: EvidenceCitation[];
  resources: FindingResource[];
  facts: Facts;
  external?: VerifiedFact<boolean>;
}

function emit(rule: Rule, ctx: RuleCtx, s: Spec): Finding {
  const prov = citationProvenance(ctx, s.evidence, RULE_ID);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: s.floor,
    ceiling: s.floor,
    band: rule.band,
    ...(s.external === undefined ? {} : { externalPrincipal: s.external }),
    basis: [verified("reach", `bait_${s.code.toLowerCase()}`, true, prov)],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: s.conditionKeys,
    mode: s.mode,
    title: s.title,
    account: s.account,
    ...(s.region === undefined ? {} : { region: s.region }),
    ...(s.cluster === undefined ? {} : { cluster: s.cluster }),
    resources: s.resources,
    evidence: s.evidence,
    facts: { ...s.facts, code: s.code },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

function writtenKeys(account: string, principal: string): string[] {
  return [CODES.written, `account:${account}`, `principal:${principal}`];
}

function presentKeys(account: string, target: string): string[] {
  return [CODES.present, `account:${account}`, `target:${target}`];
}

function attemptedKeys(account: string): string[] {
  return [CODES.attempted, `account:${account}`];
}

// One finding per (account, writer) over the window: the subject is the principal that wrote the text.
function writtenFindings(rule: Rule, ctx: RuleCtx, events: readonly EventRecord[]): Finding[] {
  const groups = new Map<string, EventRecord[]>();
  for (const e of events) {
    if (!written(ctx, e)) continue;
    const key = `${e.account}|${e.principal.arn_h}`;
    const list = groups.get(key);
    if (list === undefined) groups.set(key, [e]);
    else list.push(e);
  }
  const out: Finding[] = [];
  for (const key of [...groups.keys()].sort()) {
    const list = [...(groups.get(key) ?? [])].sort(byTid);
    const first = list[0] as EventRecord;
    const sensitive = list.some((e) => SENSITIVE_SOURCES.has(e.event_source));
    const fields = new Set(list.flatMap((e) => e.bait ?? []));
    out.push(
      emit(rule, ctx, {
        code: CODES.written,
        title: TITLES.written,
        mode: "log",
        floor: sensitive ? "high" : "medium",
        account: first.account,
        conditionKeys: writtenKeys(first.account, first.principal.arn_h),
        evidence: list.slice(0, MAX_CITED).map((e) => citeEvent(e, EVENT_FIELDS)),
        resources: [
          { handle: first.principal.handle, type: `principal:${first.principal.type}`, asset_class: "identity" },
        ],
        facts: {
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          events: list.length,
          events_cited: Math.min(list.length, MAX_CITED),
          ...lastCallOf(list),
          event_names: new Set(list.map((e) => e.event_name)).size,
          bait_fields: fields.size,
          sensitive_target: sensitive,
          by_deployer: list.every((e) => e.principal.is_deployer),
        },
      }),
    );
  }
  return out;
}

function baitPaths(record: EvidenceRecord): FieldPath[] {
  return Object.entries(record.fingerprints)
    .filter(([, f]) => f.detector === "instruction_bait")
    .map(([path]) => path)
    .sort();
}

// The successful in-estate write in the window that touched this record: by handle when this run read it, else by the
// keyed ARN or stable id both runs share (a change check's held record carries another run's handle).
function writerOf(ctx: RuleCtx, record: EvidenceRecord, writes: readonly EventRecord[]): EventRecord | undefined {
  const own = record.collector_run_id === ctx.run.run_id;
  const arn = record.material.Arn_h;
  const ids = new Set<string>([record.resource.stable_id_h, ...(typeof arn === "string" ? [arn] : [])]);
  return writes.find(
    (e) =>
      e.account === record.source.account &&
      e.resources.some((r) => (own ? r.handle === record.resource.handle : ids.has(r.arn_h))),
  );
}

function presentFindings(rule: Rule, ctx: RuleCtx, writes: readonly EventRecord[]): Finding[] {
  const out: Finding[] = [];
  const records = [...ctx.snapshot.evidence].sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
  for (const record of records) {
    const paths = baitPaths(record);
    if (paths.length === 0) continue;
    const writer = writerOf(ctx, record, writes);
    const evidence = [cite(record, paths), ...(writer === undefined ? [] : [citeEvent(writer, EVENT_FIELDS)])];
    const facts: Facts = {
      kind: record.kind,
      target_h: record.resource.stable_id_h,
      bait_fields: paths.length,
      classed_asset: record.asset_class !== "none",
      writer_seen: writer !== undefined,
    };
    if (writer !== undefined) facts.writer_h = writer.principal.arn_h;
    out.push(
      emit(rule, ctx, {
        code: CODES.present,
        title: TITLES.present,
        mode: "state",
        floor: record.asset_class !== "none" ? "medium" : "info",
        account: record.source.account,
        // A cluster's record is scoped to its cluster, every other record to its region.
        ...(record.source.cluster === undefined
          ? { region: record.source.region }
          : { cluster: record.source.cluster }),
        conditionKeys: presentKeys(record.source.account, record.resource.stable_id_h),
        evidence,
        resources: [resourceOf(record)],
        facts,
      }),
    );
  }
  return out;
}

// One info row per account over the window: a count, never a subject an outsider chose.
function attemptedFindings(rule: Rule, ctx: RuleCtx, events: readonly EventRecord[]): Finding[] {
  const groups = new Map<string, EventRecord[]>();
  for (const e of events) {
    if (!attempted(ctx, e)) continue;
    const key = e.account;
    const list = groups.get(key);
    if (list === undefined) groups.set(key, [e]);
    else list.push(e);
  }
  const out: Finding[] = [];
  for (const key of [...groups.keys()].sort()) {
    const list = [...(groups.get(key) ?? [])].sort(byTid);
    const first = list[0] as EventRecord;
    const days = new Set(list.map((e) => e.time.slice(0, 10)));
    out.push(
      emit(rule, ctx, {
        code: CODES.attempted,
        title: TITLES.attempted,
        mode: "log",
        floor: "info",
        account: first.account,
        conditionKeys: attemptedKeys(first.account),
        evidence: list.slice(0, MAX_CITED).map((e) => citeEvent(e, EVENT_FIELDS)),
        resources: [],
        facts: {
          days: days.size,
          events: list.length,
          events_cited: Math.min(list.length, MAX_CITED),
          ...lastCallOf(list),
          refused: list.filter((e) => e.error_code !== undefined).length,
          outside: list.filter((e) => isVerifiedTrue(ctx.facts.ownership.callerOutsideOrg(e))).length,
        },
        external: ctx.facts.reach.callerOutsideOrgAny(list),
      }),
    );
  }
  return out;
}

export const V044: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Text planted to steer an AI reviewer",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log", "state"],
  band: ["info", "high"],
  sources: [...SOURCES],
  needs: ["ev:write_sample"],
  checkFact: "code",
  checks: CHECKS,
  remediation: "R-22",
  fixtures: {
    positive: [
      "fixtures/rules/V-044/pos/bait-written-and-present.json",
      "fixtures/rules/V-044/pos/bait-attempted.json",
    ],
    negative: ["fixtures/rules/V-044/neg/no-bait.json"],
    empty: [
      "fixtures/rules/V-044/empty/events-receipt-failed.json",
      "fixtures/rules/V-044/empty/records-receipt-failed.json",
    ],
  },
  evaluate(ctx) {
    // A check whose events were not read emits nothing: the engine holds it UNOBSERVED, and a finding from it would be
    // a contract breach (I11), not a detection.
    const live = new Set(checkCoverage(V044, ctx.coverage).flatMap((c) => (c.evaluable ? [c.check] : [])));
    const events = ctx.events.filter(hasBait);
    const writes = [...events]
      .filter((e) => written(ctx, e))
      .sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : byTid(a, b)));
    return [
      ...(live.has(CODES.written) ? writtenFindings(V044, ctx, events) : []),
      ...(live.has(CODES.present) ? presentFindings(V044, ctx, live.has(CODES.written) ? writes : []) : []),
      ...(live.has(CODES.attempted) ? attemptedFindings(V044, ctx, events) : []),
    ];
  },
  fingerprint(f): Sha256Hex {
    switch (f.facts.code) {
      case CODES.written:
        return fingerprintFor(RULE_ID, ruleMajor(VERSION), writtenKeys(f.account, String(f.facts.principal_h)));
      case CODES.present:
        return fingerprintFor(RULE_ID, ruleMajor(VERSION), presentKeys(f.account, String(f.facts.target_h)));
      default:
        return fingerprintFor(RULE_ID, ruleMajor(VERSION), attemptedKeys(f.account));
    }
  },
};
