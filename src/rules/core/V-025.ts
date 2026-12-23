import { spokeReadDenial } from "../../model/account-reads.js";
import type {
  AccountId,
  CollectorId,
  CollectorReceipt,
  ControlResult,
  Facts,
  Finding,
  KeyedHash,
  Region,
  Sev,
  Token,
} from "../../model/index.js";
import { EXPECTED_PARTIAL, expectedSkip, fingerprintFor, PHASE1_COLLECTORS, ruleMajor } from "../../model/index.js";
import { OWN_HEALTH_RULE } from "../../model/own-finding.js";
import { tokenOr } from "../../model/primitives.js";
import { makeFinding } from "../build.js";
import { verified } from "../facts/index.js";
import {
  ADVISORIES_STALE_CAUSES,
  BASELINE_UNVERIFIED_REASONS,
  baselineUnverifiedReason,
  CLUSTER_WATCHED_FROM_AWS,
  CRD_GROUPS_AGGREGATE,
  footprintUnexpectedSeverity,
  LOG_BOARDS_GAP,
  SELF_CODES,
  SELF_DRIFT_SUBJECT_TITLES,
  SETUP_CHECK_API,
  type SelfCode,
  SUPPRESSION_ORPHANS_SUBJECT,
  selfCodeSpec,
  selfDriftSubjectTitle,
  setupPlaneSeverity,
  setupUncheckedNote,
  watchedFromAwsOnly,
} from "../selfcodes.js";
import type { Rule, RuleCtx, ScopeRef, SelfSignal } from "../types.js";

// V-025 Coverage & self-integrity (row 1; aws DR-04; H4).
const RULE_ID = OWN_HEALTH_RULE;
const VERSION = "1.0";
const SOURCES = ["aws DR-04", "H4"] as const;

// Receipt granularity per phase-1 collector: which (account × scope) receipts a complete run must carry.
type Granularity = "global" | "estate" | "account" | "region" | "cluster";
const COLLECTOR_SCOPE: Readonly<Partial<Record<CollectorId, Granularity>>> = {
  iam: "global",
  orgs: "estate",
  "cloudtrail-posture": "region",
  "cloudtrail-events": "region",
  kms: "region",
  s3: "account",
  ec2: "region",
  rds: "region",
  eks: "region",
  guardduty: "region",
  k8s: "cluster",
  // Cluster-granular, like `k8s`: one receipt per discovered cluster, never one per region.
  "eks-audit": "cluster",
  // the collectors plan per account and region (every one writes a receipt for every cell it reads, an empty estate
  // included), so a cell that leaves none is a named gap.
  "identity-center": "region",
  "ssm-parameters": "region",
  secretsmanager: "region",
  config: "region",
  lambda: "region",
  sqs: "region",
  sns: "region",
  ecr: "region",
  backup: "region",
  "cicd-identity": "region",
  "ai-surface": "region",
  cognito: "region",
  cloudhsm: "region",
  "account-contacts": "global",
};

// Caps the run expects (bulk streams, policy caps) rank low; anything reducing coverage unexpectedly does not.
export const HIGH_OVERRUN_STREAK = 3;

function receiptSeverity(r: CollectorReceipt): Sev {
  switch (r.status) {
    case "FAILED":
    case "SUSPECT_ZERO":
      return "high";
    case "PARTIAL":
      return r.reason !== undefined && EXPECTED_PARTIAL.has(r.reason) ? "low" : "medium";
    case "SKIPPED":
      // A skip for a reason the install's shape does not guarantee.
      return "low";
    case "OK":
      return "info";
  }
}

function controlSeverity(c: ControlResult): Sev {
  return c.control_id === "C1b" ? "medium" : "high";
}

interface SelfSpec {
  code: SelfCode;
  sev: Sev;
  scope: ScopeRef;
  subject: Token;
  facts?: Facts;
  coverage_note?: string;
  // A cause-specific title over the code's own (BASELINE_UNVERIFIED, a cluster watched from AWS only); the
  // fingerprint never carries it.
  title?: string;
}

function within(code: SelfCode, sev: Sev): Sev {
  const [floor, ceiling] = SELF_CODES[code].band;
  const order = ["info", "low", "medium", "high", "critical"];
  const r = order.indexOf(sev);
  if (r < order.indexOf(floor)) return floor;
  if (r > order.indexOf(ceiling)) return ceiling;
  return sev;
}

function build(rule: Rule, ctx: RuleCtx, spec: SelfSpec): Finding {
  const sev = within(spec.code, spec.sev);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: sev,
    ceiling: sev,
    band: rule.band,
    basis: [
      verified("environment", `self_${spec.code.toLowerCase()}`, true, {
        source: "V-025.self_check",
        kind: "derived",
        observed_at: ctx.clock.now,
      }),
    ],
  });
  const scopeToken = spec.scope.region ?? spec.scope.cluster ?? "-";
  const facts: Facts = { ...spec.facts, code: spec.code, subject: spec.subject };
  const out = makeFinding(rule, ctx.clock, {
    conditionKeys: [spec.code, spec.scope.account, scopeToken, spec.subject],
    mode: "meta",
    title: spec.title ?? SELF_CODES[spec.code].title,
    account: spec.scope.account,
    ...(spec.scope.region !== undefined ? { region: spec.scope.region } : {}),
    ...(spec.scope.cluster !== undefined ? { cluster: spec.scope.cluster } : {}),
    resources: [],
    evidence: [],
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(spec.coverage_note !== undefined ? { coverage_note: spec.coverage_note } : {}),
  });
  return out;
}

function scopeOfReceipt(r: CollectorReceipt): ScopeRef {
  return r.cluster !== undefined
    ? { account: r.account, cluster: r.cluster }
    : { account: r.account, region: r.region ?? "global" };
}

// The event-read signals a scope carries, by receipt scope key: the starve or flood that already names a
// cloudtrail-events receipt's PARTIAL cause, so the generic gap is not filed beside it (one fact, one finding).
function eventReadCauses(ctx: RuleCtx): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const s of ctx.self.signals) {
    if (s.code !== "EVENT_READ_STARVED" && s.code !== "EVENT_READ_FLOODED") continue;
    const key = `${s.account}/${s.region ?? "-"}`;
    const set = out.get(key) ?? new Set<string>();
    set.add(s.code === "EVENT_READ_STARVED" ? "Throttled" : "PaginationIncomplete");
    out.set(key, set);
  }
  return out;
}

function receiptFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const eventCauses = eventReadCauses(ctx);
  const accountGaps = new Set(
    ctx.self.signals
      .filter((s) => s.code === "COVERAGE_GAP" && s.region === undefined && s.cluster === undefined)
      .map((s) => `${s.account}/${s.subject}`),
  );
  for (const r of ctx.coverage.receipts) {
    if (r.status === "OK") continue;
    const denial = spokeReadDenial(r);
    if (denial !== undefined && accountGaps.has(`${r.account}/AssumeRole:${denial}`)) continue;
    // A cloudtrail-events PARTIAL whose reason is exactly the throttle or the page cap a starve or flood finding
    // already names: that finding is the line, attributed and graded; a second, generic one would count it twice.
    if (
      r.collector === "cloudtrail-events" &&
      r.status === "PARTIAL" &&
      r.reason !== undefined &&
      eventCauses.get(`${r.account}/${r.region ?? "-"}`)?.has(r.reason) === true
    )
      continue;
    // One fact, one finding.
    if (r.status === "PARTIAL" && (r.reason === "FootprintUnverified" || r.reason === "WriteStreamQuiet")) continue;
    // A cluster this Warden is not resident in, a region the config excluded, an estate with no organisation: the
    // receipt and the manifest carry the skip, and a board entry for it names nothing an operator can fix.
    if (expectedSkip(r)) continue;
    const scope = scopeOfReceipt(r);
    const base: Facts = {
      collector: r.collector,
      status: r.status,
      pages: r.pages,
      items: r.items,
      next_token_exhausted: r.next_token_exhausted,
      ...(r.reason !== undefined ? { reason: r.reason } : {}),
    };
    if (r.status === "PARTIAL" && r.reason === "DeliveryLag") {
      out.push(build(rule, ctx, { code: "DELIVERY_LAG", sev: "medium", scope, subject: r.collector, facts: base }));
    } else {
      // The setup check's read (selfcheck/console-edge.ts) names what went unchecked: an unread bootstrap secret says
      // nothing about whether setup is still open, and the gap must not read as "closed".
      const note = r.errors.some((e) => e.api === SETUP_CHECK_API)
        ? { coverage_note: setupUncheckedNote(r.reason ?? r.status) }
        : {};
      out.push(
        build(rule, ctx, {
          code: "COVERAGE_GAP",
          sev: receiptSeverity(r),
          scope,
          subject: r.collector,
          facts: base,
          ...note,
          // By design, not a fault: the same code, subject and grade, under a title that says so.
          ...(watchedFromAwsOnly(r) ? { title: CLUSTER_WATCHED_FROM_AWS.title } : {}),
        }),
      );
    }
    // The collector names the actions the allow set should have granted (ReceiptBuilder.deniedAction); a denial it does
    // not name — a key policy hiding one key, a `member` org's delegated-only reads — is a coverage gap already
    // reported above, not a permission the role lacks.
    if (r.expected_actions_denied.length > 0) {
      out.push(
        build(rule, ctx, {
          code: "EXPECTED_PERMISSION_MISSING",
          sev: "high",
          scope,
          subject: r.collector,
          facts: { collector: r.collector, actions_denied: r.expected_actions_denied.length },
        }),
      );
    }
  }
  return out;
}

// Members named on an aggregate's note; its count fact carries the total.
const NOTE_MEMBERS = 6;
// The CoverageNote bound (model/finding.ts), less the room a trailing " (+N more)" needs.
const NOTE_ROOM = 200 - 16;
// A member the note may print: the CoverageNote alphabet without its separators. A Token admits `_` and `*`, which a
// note does not, and one such member must cost its own name rather than the run (the finding would be rejected).
const NOTE_MEMBER = /^[A-Za-z0-9.:/=+-]+$/;

// `<lead>: a, b, c (+N more)`. Members are named in the order given, as many as the cap and the note's length admit;
// the rest, and any the note's alphabet refuses, are counted.
function membersNote(lead: string, members: readonly string[]): string {
  const shown: string[] = [];
  let room = NOTE_ROOM - lead.length;
  for (const m of members) {
    if (shown.length === NOTE_MEMBERS) break;
    if (!NOTE_MEMBER.test(m) || m.length + 2 > room) continue;
    shown.push(m);
    room -= m.length + 2;
  }
  if (shown.length === 0) return lead;
  const more = members.length - shown.length;
  return `${lead}: ${shown.join(", ")}${more > 0 ? ` (+${more} more)` : ""}`;
}

// A region-granular collector's absent cells aggregate per (collector, account): one finding, the regions as facts (one
// `absent_<region>` flag each — Facts admit no lists) and a count, so a wave that never ran yields a bounded board and
// the finding keeps its identity while the absent set moves between runs (DIGEST-01).
function absentRegionsGap(
  rule: Rule,
  ctx: RuleCtx,
  collector: CollectorId,
  account: string,
  absent: readonly string[],
  planned: number,
): Finding {
  const facts: Facts = { collector, status: "ABSENT", regions_absent: absent.length, regions_planned: planned };
  for (const region of absent) facts[`absent_${region.replace(/-/g, "_")}`] = true;
  return build(rule, ctx, {
    code: "COVERAGE_GAP",
    sev: "high",
    scope: { account },
    subject: collector,
    facts,
    coverage_note: membersNote(`no ${collector} receipt in ${absent.length} of ${planned} regions`, absent),
  });
}

// Planned scopes with no receipt at all: a skipped scope is a gap, never a clean one (I9).
function absentReceiptFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const cov = ctx.coverage;
  const has = (collector: CollectorId, scope: ScopeRef): boolean =>
    cov.receipts.some(
      (r) =>
        r.collector === collector &&
        r.account === scope.account &&
        (scope.cluster !== undefined ? r.cluster === scope.cluster : r.region === scope.region),
    );
  const gap = (collector: CollectorId, scope: ScopeRef): void => {
    out.push(
      build(rule, ctx, {
        code: "COVERAGE_GAP",
        sev: "high",
        scope,
        subject: collector,
        facts: { collector, status: "ABSENT" },
      }),
    );
  };
  const accounts = Object.keys(cov.regions_by_account);
  for (const collector of PHASE1_COLLECTORS) {
    const granularity = COLLECTOR_SCOPE[collector];
    if (granularity === undefined) continue;
    if (granularity === "estate") {
      if (cov.receipts.every((r) => r.collector !== collector))
        gap(collector, { account: ctx.run.hub_account, region: "global" });
      continue;
    }
    if (granularity === "cluster") {
      for (const c of cov.clusters) {
        const scope: ScopeRef = { account: c.account, cluster: c.name };
        if (!has(collector, scope)) gap(collector, scope);
      }
      continue;
    }
    for (const account of accounts) {
      if (granularity === "global") {
        const scope: ScopeRef = { account, region: "global" };
        if (!has(collector, scope)) gap(collector, scope);
        continue;
      }
      if (granularity === "account") {
        if (cov.receipts.every((r) => r.collector !== collector || r.account !== account)) gap(collector, { account });
        continue;
      }
      const planned = cov.regions_by_account[account] ?? [];
      const absent = planned.filter((region) => !has(collector, { account, region }));
      if (absent.length > 0) out.push(absentRegionsGap(rule, ctx, collector, account, absent, planned.length));
    }
  }
  return out;
}

function controlFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const c of ctx.coverage.controls) {
    if (c.status !== "FAIL") continue;
    const scope: ScopeRef =
      c.scope.cluster !== undefined
        ? { account: c.scope.account, cluster: c.scope.cluster }
        : { account: c.scope.account, region: c.scope.region ?? "global" };
    const key = `${c.control_id}|${scope.account}|${scope.region ?? scope.cluster ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const facts: Facts = { control: c.control_id };
    if (c.control_id === "C7") {
      out.push(build(rule, ctx, { code: "COVERAGE_PROVISIONAL", sev: "info", scope, subject: c.control_id, facts }));
    } else {
      out.push(
        build(rule, ctx, { code: "CONTROL_FAILED", sev: controlSeverity(c), scope, subject: c.control_id, facts }),
      );
    }
  }
  return out;
}

// A full scan that could not read every change check's board in its window: a duplicate notice, never a missed one, so
// medium.
const LOG_BOARDS_TITLE = LOG_BOARDS_GAP.title;
const logBoards = (s: SelfSignal): boolean => s.code === "COVERAGE_GAP" && s.subject === LOG_BOARDS_GAP.subject;

// ADVISORIES_STALE that is not an age: no release whose signatures were checked, so no knowledge (`reason`), split by
// whether a release is approved yet (`root`); or an install's first day before its first fetch, which the age check
// raises at info and at no other grade (advisories/stale.ts).
function advisoriesCause(s: SelfSignal) {
  if (s.code !== "ADVISORIES_STALE") return null;
  if (s.facts?.reason === "no_root" && s.facts.root === "release_unknown")
    return ADVISORIES_STALE_CAUSES.first_signature;
  // no_source: no hub session or no advisories bucket, where the release's root is stocked, so nothing was checked.
  if (s.facts?.reason === "no_root" || s.facts?.reason === "no_source") return ADVISORIES_STALE_CAUSES.unchecked;
  if (s.facts?.reason === undefined && s.facts?.level === "info") return ADVISORIES_STALE_CAUSES.not_fetched;
  return null;
}

// The reason a BASELINE_UNVERIFIED signal carries, when it carries one the table knows.
function baselineReason(s: SelfSignal) {
  if (s.code !== "BASELINE_UNVERIFIED") return null;
  const reason = baselineUnverifiedReason(s.facts?.reason);
  return reason === null ? null : BASELINE_UNVERIFIED_REASONS[reason];
}

function signalSeverity(s: SelfSignal): Sev {
  if (s.code === "CRD_GROUPS_UNREADABLE") return s.security_relevant === true ? "high" : "info";
  if (s.code === "SETUP_PLANE_OPEN") return setupPlaneSeverity(s.facts?.days_open);
  if (s.code === "FOOTPRINT_UNEXPECTED") return footprintUnexpectedSeverity(s.facts?.iam_identity);
  if (s.code === "EVENT_READ_FLOODED") return FLOOD_HIGH.has(s.subject ?? "") ? "high" : "medium";
  // a lane flood is medium, high when a tamper or ember rule fired in the same cycle.
  if (s.code === "LANE_FLOODED") return s.subject === "flood_with_tamper" ? "high" : "medium";
  // a sweep that overran is medium; high from the third in a row (the streak the cadence keeps).
  if (s.code === "SWEEP_OVERRUN")
    return typeof s.facts?.streak === "number" && s.facts.streak >= HIGH_OVERRUN_STREAK ? "high" : "medium";
  // the knowledge's age ranks by the keeper's fetch mode (src/advisories/stale.ts): the level it computed.
  if (s.code === "ADVISORIES_STALE") {
    const level = s.facts?.level;
    return level === "info" || level === "high" ? level : "medium";
  }
  if (logBoards(s)) return "medium";
  return baselineReason(s)?.sev ?? SELF_CODES[s.code].band[1];
}

function scopeOfSignal(s: SelfSignal): ScopeRef {
  return s.cluster !== undefined
    ? { account: s.account, cluster: s.cluster }
    : s.region !== undefined
      ? { account: s.account, region: s.region }
      : { account: s.account };
}

const plural = (n: number, noun: string): string => `${n} ${noun}${n === 1 ? "" : "s"}`;

// The INFO tier of CRD_GROUPS_UNREADABLE, one finding per scope.
function crdGroupFindings(rule: Rule, ctx: RuleCtx, signals: readonly SelfSignal[]): Finding[] {
  const byScope = new Map<string, { scope: ScopeRef; groups: string[] }>();
  for (const s of signals) {
    const scope = scopeOfSignal(s);
    const key = `${scope.account}|${scope.region ?? scope.cluster ?? "-"}`;
    const entry = byScope.get(key) ?? { scope, groups: [] };
    entry.groups.push(s.subject ?? "-");
    byScope.set(key, entry);
  }
  return [...byScope.values()].map(({ scope, groups }) =>
    build(rule, ctx, {
      code: "CRD_GROUPS_UNREADABLE",
      sev: "info",
      scope,
      subject: CRD_GROUPS_AGGREGATE.subject,
      facts: { groups: groups.length },
      title: CRD_GROUPS_AGGREGATE.title,
      coverage_note: membersNote(`${plural(groups.length, "CRD group")} outside the cluster role`, [...groups].sort()),
    }),
  );
}

// LLM_UNAVAILABLE is low, medium after three consecutive runs.
export const MODEL_STREAK_MEDIUM = 3;

function modelStreakFinding(rule: Rule, ctx: RuleCtx, spec: SelfSpec): Finding {
  const first = build(rule, ctx, { ...spec, sev: "low", facts: { ...spec.facts, streak: 1 } });
  const prior = ctx.history.baseline.find((f) => f.fingerprint === first.fingerprint && f.state !== "RESOLVED");
  if (prior === undefined) return first;
  const was = prior.facts.streak;
  const streak = (typeof was === "number" && Number.isSafeInteger(was) && was > 0 ? was : 1) + 1;
  return build(rule, ctx, {
    ...spec,
    sev: streak >= MODEL_STREAK_MEDIUM ? "medium" : "low",
    facts: { ...spec.facts, streak },
  });
}

// Event-read pressure as the cloudtrail-events collector reports it (collectors/aws/cloudtrail-events.ts
// EventReadPressure), restated here by shape so the rule layer imports no collector.
export interface EventReadPressureView {
  starved?: { names: number; slices: readonly string[]; throttles: number; tamper: boolean };
  flooded: readonly {
    subject: string;
    names: number;
    top_name?: string;
    top_name_rows: number;
    top_principal_h?: KeyedHash;
    top_principal_rows: number;
  }[];
}

// The families whose flood is high, and the org trail control, which reads tamper by ARN.
const FLOOD_HIGH: ReadonlySet<string> = new Set(["tamper", "alert_cut", "ember_probe", "org_trail"]);
// The subject of a starve finding: the scope's LookupEvents read as a whole, one line per account-region.
export const EVENT_READ_STARVED_SUBJECT = "lookup";
// The fix a starve finding names: read that account from the trail stream instead.
export const EVENT_READ_STARVED_FIX = "trail_stream";

// The trail stream's lag as a V-025 signal: one line for the stream's log group, raised when its newest record is older
// than the delivery bound or the window holds none.
export const STREAM_LAGGING_SUBJECT = "trail_stream";
export function streamLagSignals(
  account: AccountId,
  region: Region,
  lag: {
    lagging: boolean;
    records: number;
    p99_s: number | null;
    newest_age_s: number | null;
    delivery_bound_s: number;
  },
): SelfSignal[] {
  if (!lag.lagging) return [];
  return [
    {
      code: "STREAM_LAGGING",
      account,
      region,
      subject: STREAM_LAGGING_SUBJECT,
      facts: {
        records: lag.records,
        delivery_bound_s: lag.delivery_bound_s,
        newest_age_s: lag.newest_age_s === null ? -1 : Math.round(lag.newest_age_s),
        p99_s: lag.p99_s === null ? -1 : Math.round(lag.p99_s),
      },
    },
  ];
}

// One scope's starve and flood as V-025 signals. The run (run/collect.ts) files them beside the scope's receipt.
export function eventReadSignals(account: AccountId, region: Region, p: EventReadPressureView): SelfSignal[] {
  const out: SelfSignal[] = [];
  if (p.starved !== undefined) {
    const facts: Facts = {
      names_starved: p.starved.names,
      slices_starved: p.starved.slices.length,
      throttles: p.starved.throttles,
      tamper_undrained: p.starved.tamper,
      fix: EVENT_READ_STARVED_FIX,
    };
    for (const slice of p.starved.slices) facts[`slice_${tokenOr(slice, "other")}`] = true;
    out.push({ code: "EVENT_READ_STARVED", account, region, subject: EVENT_READ_STARVED_SUBJECT, facts });
  }
  for (const f of p.flooded) {
    out.push({
      code: "EVENT_READ_FLOODED",
      account,
      region,
      subject: tokenOr(f.subject, "family"),
      facts: {
        names_flooded: f.names,
        top_name_rows: f.top_name_rows,
        top_principal_rows: f.top_principal_rows,
        ...(f.top_name === undefined ? {} : { top_name: tokenOr(f.top_name, "unnamed") }),
        ...(f.top_principal_h === undefined ? {} : { top_principal_h: f.top_principal_h }),
      },
    });
  }
  return out;
}

// EVENT_READ_STARVED: critical when tamper did not drain; otherwise medium, high when the same account-region's line
// was open on the previous run (two consecutive runs).
function starveFinding(rule: Rule, ctx: RuleCtx, spec: SelfSpec): Finding {
  if (spec.facts?.tamper_undrained === true) return build(rule, ctx, { ...spec, sev: "critical" });
  const first = build(rule, ctx, { ...spec, sev: "medium", facts: { ...spec.facts, consecutive_runs: 1 } });
  const prior = ctx.history.baseline.find((f) => f.fingerprint === first.fingerprint && f.state !== "RESOLVED");
  if (prior === undefined) return first;
  return build(rule, ctx, { ...spec, sev: "high", facts: { ...spec.facts, consecutive_runs: 2 } });
}

function signalFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const crdGroups: SelfSignal[] = [];
  for (const s of ctx.self.signals) {
    // Boot-fatal codes never reach the engine; the ledger carries them.
    if (selfCodeSpec(s.code).ledger_only === true) continue;
    if (s.code === "CRD_GROUPS_UNREADABLE" && s.security_relevant !== true) {
      crdGroups.push(s);
      continue;
    }
    const scope = scopeOfSignal(s);
    const title =
      baselineReason(s)?.title ??
      advisoriesCause(s)?.title ??
      (s.code === "SELF_DRIFT" ? selfDriftSubjectTitle(s.subject) : logBoards(s) ? LOG_BOARDS_TITLE : undefined);
    const spec: SelfSpec = {
      code: s.code,
      sev: signalSeverity(s),
      scope,
      subject: s.subject ?? "-",
      facts: s.facts,
      ...(title === undefined ? {} : { title }),
    };
    if (s.code === "LLM_UNAVAILABLE") out.push(modelStreakFinding(rule, ctx, spec));
    else if (s.code === "EVENT_READ_STARVED") out.push(starveFinding(rule, ctx, spec));
    else out.push(build(rule, ctx, spec));
  }
  out.push(...crdGroupFindings(rule, ctx, crdGroups));
  return out;
}

function policyFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const hub: ScopeRef = { account: ctx.run.hub_account };
  for (const inv of ctx.policy.invalid_suppressions) {
    out.push(
      build(rule, ctx, {
        code: "CONFIG_INVALID",
        sev: "high",
        scope: hub,
        subject: `suppressions.${inv.index}`,
        facts: { issues: inv.issues.length, file: "suppressions" },
      }),
    );
  }
  // One finding for the file, not one per entry: on a long-lived estate the stale entries outnumbered every other low
  // on the board.
  const orphans = [...ctx.engine.orphan_suppressions].sort();
  if (orphans.length > 0) {
    out.push(
      build(rule, ctx, {
        code: "SUPPRESSION_ORPHAN",
        sev: "low",
        scope: hub,
        subject: SUPPRESSION_ORPHANS_SUBJECT,
        facts: { entries: orphans.length },
        coverage_note: membersNote(`${plural(orphans.length, "suppression")} matching no current finding`, orphans),
      }),
    );
  }
  if (ctx.engine.policy_delta?.demotes_critical === true) {
    out.push(build(rule, ctx, { code: "POLICY_DEMOTES_CRITICAL", sev: "critical", scope: hub, subject: "policy" }));
  }
  return out;
}

function engineFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const hub: ScopeRef = { account: ctx.run.hub_account };
  for (const e of ctx.engine.errors) {
    out.push(
      build(rule, ctx, { code: "RULE_ERROR", sev: "high", scope: hub, subject: e.rule_id, facts: { error: e.error } }),
    );
  }
  const rejectedByRule = new Map<string, { count: number; invariant: Token }>();
  for (const r of ctx.engine.rejected) {
    const entry = rejectedByRule.get(r.rule_id);
    const invariant = r.violations[0]?.invariant ?? "CONTRACT";
    if (entry === undefined) rejectedByRule.set(r.rule_id, { count: 1, invariant });
    else entry.count += 1;
  }
  for (const [ruleId, r] of rejectedByRule) {
    if (ctx.engine.errors.some((e) => e.rule_id === ruleId)) continue;
    out.push(
      build(rule, ctx, {
        code: "RULE_ERROR",
        sev: "high",
        scope: hub,
        subject: ruleId,
        facts: { rejected: r.count, invariant: r.invariant },
      }),
    );
  }
  for (const l of ctx.self.learning_families) {
    out.push(
      build(rule, ctx, {
        code: "WARMUP",
        sev: "info",
        scope: { account: l.account },
        subject: l.family,
        facts: { family: l.family, days_observed: l.days_observed },
      }),
    );
  }
  return out;
}

export const V025: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Coverage and self-integrity",
  titles: [
    ...Object.values(SELF_CODES).map((s) => s.title),
    ...Object.values(BASELINE_UNVERIFIED_REASONS).map((r) => r.title),
    ...Object.values(ADVISORIES_STALE_CAUSES).map((r) => r.title),
    ...Object.values(SELF_DRIFT_SUBJECT_TITLES),
    CRD_GROUPS_AGGREGATE.title,
    CLUSTER_WATCHED_FROM_AWS.title,
    LOG_BOARDS_GAP.title,
  ],
  pack: "core",
  mode: ["meta"],
  band: ["info", "critical"],
  sources: [...SOURCES],
  needs: [],
  remediation: "R-01",
  fixtures: {
    positive: [
      "fixtures/rules/V-025/pos/receipt-failed-and-control.json",
      "fixtures/rules/V-025/pos/self-drift-and-rule-error.json",
      "fixtures/rules/V-025/pos/console-edge-drift.json",
    ],
    negative: ["fixtures/rules/V-025/neg/all-ok.json", "fixtures/rules/V-025/neg/console-edge-clean.json"],
    empty: ["fixtures/rules/V-025/empty/no-receipts.json"],
  },
  evaluate(ctx) {
    return [
      ...receiptFindings(V025, ctx),
      ...absentReceiptFindings(V025, ctx),
      ...controlFindings(V025, ctx),
      ...signalFindings(V025, ctx),
      ...policyFindings(V025, ctx),
      ...engineFindings(V025, ctx),
    ];
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
      String(f.facts.code),
      f.account,
      f.region ?? f.cluster ?? "-",
      String(f.facts.subject ?? "-"),
    ]);
  },
};
