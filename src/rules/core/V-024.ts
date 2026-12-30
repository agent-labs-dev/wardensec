import { z } from "zod";
import type {
  AccountId,
  EventRecord,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Region,
  Sev,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import { EVENT_FAMILIES, familyOf, fingerprintFor, ruleMajor } from "../../model/index.js";
import { canonicalHash } from "../../normalise/canonical.js";
import { type CutDirection, requestDirection } from "../../normalise/direction.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { isVerifiedTrue, verified } from "../facts/index.js";
import { MORE, PerCallKeys } from "../shared/per-call.js";
import { type CheckDecl, type Rule, type RuleCtx, type SelfSignal, stateCoverage, stateSnapshot } from "../types.js";

// V-024 Persistence and alert-cut, the event half (-3.19). Five log checks, each hourly: Never lowered by an allowlist
// (policy/allowlists.ts I7_NEVER_RULES) and never quiet (never-quiet.json).
const RULE_ID = "V-024";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = [
  "aws PS-01",
  "aws LG-09",
  "aws PS-03",
  "aws LG-10",
  "aws LG-11",
  "aws LG-12",
  "aws LG-13",
];
const MAX_CITATIONS = 25;

export const V024_CHECKS = {
  alert_cut: "ALERT_CUT_EVENT",
  suppression: "SUPPRESSION_RULE_ADDED",
  flood: "ALERT_CUT_FLOOD",
  direct: "DEPLOY_ROLE_DIRECT_USE",
  self: "SELF_ALARM_PATH_CUT",
  recorder: "RECORDER_OFF",
  inspector: "INSPECTOR_OFF",
} as const;
export type V024Check = (typeof V024_CHECKS)[keyof typeof V024_CHECKS];

export const TITLES = {
  ALERT_CUT_EVENT: "Another security tool's alarm switched off or told to look away",
  ALERT_CUT_ON: "Security tool switched on or set to report more",
  ALERT_CUT_OPEN: "Security tool changed in a way not read in full",
  ALERT_CUT_SERVICE: "Security tool changed by an AWS service with no person behind it",
  SUPPRESSION_RULE_ADDED: "Suppression rule written into a security tool",
  ALERT_CUT_FLOOD: "Tamper or alert-cut events flooded past the read's page cap",
  DEPLOY_ROLE_DIRECT_USE: "Deployer role used outside CloudFormation",
  SELF_ALARM_PATH_CUT: "Warden's own alarm path cut",
  RECORDER_OFF: "AWS Config recorder is not recording",
  INSPECTOR_OFF: "Amazon Inspector was turned off",
} as const;

// A topic's own policy or key decides who may publish to it: either one, replaced, mutes a pager that still exists.
const TOPIC_WRITE = "SetTopicAttributes";
const MUTING_ATTRIBUTES: ReadonlySet<string> = new Set(["Policy", "KmsMasterKeyId"]);

const CHECKS: readonly CheckDecl[] = [
  {
    id: V024_CHECKS.alert_cut,
    mode: "log",
    needs: ["ev:alert_cut"],
    titles: [TITLES.ALERT_CUT_EVENT, TITLES.ALERT_CUT_ON, TITLES.ALERT_CUT_OPEN, TITLES.ALERT_CUT_SERVICE],
  },
  {
    id: V024_CHECKS.suppression,
    mode: "log",
    // GuardDuty's filter writes are read under tamper, where V-002 owns them; the other tools' under alert_cut.
    needs: ["ev:alert_cut", "ev:tamper/CreateFilter", "ev:tamper/UpdateFilter"],
    titles: [TITLES.SUPPRESSION_RULE_ADDED],
  },
  { id: V024_CHECKS.flood, mode: "log", needs: ["ev:alert_cut"], titles: [TITLES.ALERT_CUT_FLOOD] },
  { id: V024_CHECKS.direct, mode: "log", needs: ["ev:deploy"], titles: [TITLES.DEPLOY_ROLE_DIRECT_USE] },
  {
    id: V024_CHECKS.self,
    mode: "log",
    needs: ["ev:alarm_path"],
    // Topic attributes are read under exposure: without them the rest of the alarm path is still judged.
    optional: [`ev:exposure/${TOPIC_WRITE}`],
    titles: [TITLES.SELF_ALARM_PATH_CUT],
  },
  // The posture half: a state check on the full run's config.recorder records; the hourly run does not read it.
  { id: V024_CHECKS.recorder, mode: "state", needs: ["config.recorder"], titles: [TITLES.RECORDER_OFF] },
  // INSPECTOR_OFF: Inspector turned off where it was on, read across two runs from insp.status.
  { id: V024_CHECKS.inspector, mode: "state", needs: ["insp.status"], titles: [TITLES.INSPECTOR_OFF] },
];

const FIELDS: FieldPath[] = ["event_name", "principal.arn_h", "request"];
// The families whose flood is the attacker's cover.
const FLOOD_FAMILIES: ReadonlySet<string> = new Set(["tamper", "alert_cut"]);
const LOW_SEVERITIES: ReadonlySet<string> = new Set(["INFORMATIONAL", "LOW"]);

const key = (e: EventRecord): string => `${e.event_source}|${e.event_name}`;
const str = (e: EventRecord, k: string): string | undefined => {
  const v = e.request[k];
  return typeof v === "string" ? v : undefined;
};
const num = (e: EventRecord, k: string): number => {
  const v = e.request[k];
  return typeof v === "number" ? v : 0;
};

function byTime(a: EventRecord, b: EventRecord): number {
  return a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

// ---- classification ----

type Verdict = "suppression" | "alert_cut" | null;

// A standing suppressor, an alert-cut write, or neither. Read only from typed request fields.
export function alertCutVerdict(e: EventRecord): Verdict {
  switch (key(e)) {
    case "guardduty.amazonaws.com|CreateFilter":
    case "guardduty.amazonaws.com|UpdateFilter":
      // NOOP filters and the detector's other writes are V-002's.
      return str(e, "action") === "ARCHIVE" ? "suppression" : null;
    case "inspector2.amazonaws.com|CreateFilter":
      return str(e, "action") === "SUPPRESS" ? "suppression" : null;
    case "inspector2.amazonaws.com|UpdateFilter": {
      const action = str(e, "action");
      // An update that leaves the action out may still edit a suppressing filter's criteria.
      return action === "SUPPRESS" ? "suppression" : action === "NONE" ? null : "alert_cut";
    }
    case "access-analyzer.amazonaws.com|CreateArchiveRule":
    case "access-analyzer.amazonaws.com|UpdateArchiveRule":
    case "access-analyzer.amazonaws.com|ApplyArchiveRule":
      return "suppression";
    case "access-analyzer.amazonaws.com|UpdateFindings":
      return str(e, "status") === "ACTIVE" ? null : "alert_cut";
    case "securityhub.amazonaws.com|CreateAutomationRule":
    case "securityhub.amazonaws.com|BatchUpdateAutomationRules":
      return e.request["rule.suppress"] === true || num(e, "rule.severity.count") > 0 ? "suppression" : "alert_cut";
    case "config.amazonaws.com|PutConfigurationRecorder": {
      // Turning the recorder on, or keeping it recording everything, is not a cut; recording less is.
      const useOnly = str(e, "recorder.useOnly");
      const narrows =
        e.request["recorder.allSupported"] === false ||
        num(e, "recorder.excluded.count") > 0 ||
        (useOnly !== undefined && useOnly !== "ALL_SUPPORTED_RESOURCE_TYPES");
      return narrows ? "alert_cut" : null;
    }
    case "securityhub.amazonaws.com|BatchUpdateFindings": {
      const severity = str(e, "severity.label");
      const suppressed = str(e, "workflow.status") === "SUPPRESSED";
      return suppressed || (severity !== undefined && LOW_SEVERITIES.has(severity)) ? "alert_cut" : null;
    }
    default:
      return familyOf(e.event_source, e.event_name) === "alert_cut" ? "alert_cut" : null;
  }
}

// Who an alert-cut write is judged as: itself, the human call a service-linked role acted for, or nobody (an AWS
// service on its own, an info row).
interface Actor {
  event: EventRecord;
  service: boolean;
}

function actorOf(e: EventRecord, byTid: ReadonlyMap<string, EventRecord>): Actor {
  const bySvc = e.principal.slr === true || e.principal.type === "AWSService";
  if (!bySvc) return { event: e, service: false };
  const cause = e.caused_by === undefined ? undefined : byTid.get(e.caused_by);
  return cause === undefined ? { event: e, service: true } : { event: cause, service: false };
}

// ---- findings ----

interface Group {
  check: V024Check;
  service: boolean;
  actor: EventRecord;
  account: AccountId;
  region: Region;
  events: EventRecord[];
  facts: Facts;
  // Past the per-call bound: the rest of one principal's burst on this check and scope.
  more?: boolean;
  // An alert-cut call's direction (normalise/direction.ts): a call that cuts keeps today's title and rating, one that
  // only switched a tool on or widened it is told as that at INFO, one whose fields do not say is told so.
  direction?: CutDirection;
}

function conditionKeys(check: string, subject: string, account: string, region: string, direction?: unknown): string[] {
  // A grouped row (a deployment identity's calls, a service's) that switched a tool on, or whose direction is unread,
  // is its own finding beside a cut by the same identity; a cut keeps the key it always had. A per-call row passes no
  // direction: it is one call already, and its key stays the one it always had.
  const d = direction === "not_cut" || direction === "unresolved" ? [`d:${direction}`] : [];
  return [check, `p:${subject}`, `scope:${account}/${region}`, ...d];
}

function recorderKeys(recorder_h: string, account: string, region: string): string[] {
  return [V024_CHECKS.recorder, `r:${recorder_h}`, `scope:${account}/${region}`];
}

function principalResource(e: EventRecord): FindingResource {
  return { handle: e.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" };
}

function groupFinding(rule: Rule, ctx: RuleCtx, g: Group): Finding {
  const a = g.actor.principal;
  // Every call made before the install first watched: history, shown at INFO and never paged.
  const allEvents = [g.actor, ...g.events];
  const before = allEvents.every((e) => isVerifiedTrue(ctx.facts.environment.beforeWatch(e.time)));
  const on = g.check === V024_CHECKS.alert_cut && g.direction === "not_cut";
  const outsideActor = ctx.facts.ownership.callerOutsideOrg(g.actor);
  const escalatesFact = ctx.facts.reach.callerEscalates(allEvents);
  const prov = { source: "cloudtrail.event", kind: "event" as const, observed_at: g.actor.time, refs: [g.actor.tid] };
  const baseFloor: Sev = before
    ? "info"
    : on
      ? "info"
      : g.check === V024_CHECKS.self
        ? "critical"
        : g.check === V024_CHECKS.direct
          ? "medium"
          : g.service
            ? "info"
            : "high";
  const canEscalate = !before && !on && g.check !== V024_CHECKS.self && g.check !== V024_CHECKS.direct && !g.service;
  const ceiling: Sev =
    baseFloor === "info" || baseFloor === "medium"
      ? before || on
        ? "info"
        : baseFloor === "info"
          ? "medium"
          : "high"
      : "critical";
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: baseFloor,
    ceiling,
    band: rule.band,
    escalate: canEscalate ? [{ when: escalatesFact, to: "critical" }] : [],
    externalPrincipal: outsideActor,
    basis: [verified("environment", "alert_cut_direction_on", on, prov)],
  });
  const title =
    g.check !== V024_CHECKS.alert_cut
      ? TITLES[g.check as keyof typeof TITLES]
      : g.service
        ? TITLES.ALERT_CUT_SERVICE
        : on
          ? TITLES.ALERT_CUT_ON
          : g.direction === "unresolved"
            ? TITLES.ALERT_CUT_OPEN
            : TITLES.ALERT_CUT_EVENT;
  const facts: Facts = {
    check: g.check,
    principal_h: a.arn_h,
    principal_type: a.type,
    calls: g.events.length,
    ...lastCallOf(allEvents),
    services: new Set(g.events.map((e) => e.event_source)).size,
    outside_org: isVerifiedTrue(outsideActor),
    by_root: isVerifiedTrue(ctx.facts.ownership.callerIsRoot(g.actor)),
    with_mfa: a.mfa,
    ...g.facts,
    ...(g.direction === undefined ? {} : { direction: g.direction }),
    ...(perCall(g) && g.more !== true ? { per_call: true } : {}),
    ...(g.more === true ? { per_call_more: true } : {}),
    ...(before ? { before_install: true } : {}),
  };
  // A per-call finding is keyed on the person's call and cites it first, whichever of its calls a window holds.
  const one = perCall(g) && g.more !== true;
  const cited = one ? [g.actor, ...g.events.filter((e) => e !== g.actor)] : g.events;
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [
      ...conditionKeys(g.check, a.arn_h, g.account, g.region, perCall(g) ? undefined : g.direction),
      ...(one ? [`e:${g.actor.tid}`] : g.more === true ? [`e:${MORE}`] : []),
    ],
    mode: "log",
    title,
    account: g.account,
    region: g.region,
    resources: [principalResource(g.actor)],
    evidence: cited.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, FIELDS)),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    // Switching a tool on impairs no defence: no technique is claimed for it.
    attack: {
      attck: on ? [] : g.check === V024_CHECKS.direct ? ["T1078.004"] : ["T1562.001"],
      sources: [...SOURCES],
    },
    exposure: graded.exposure,
  });
}

// The silencing checks: a person's call that is not a deployment identity's is its own finding (with the service calls it
// caused), so a repeat is never folded into a held one.
const PER_CALL: ReadonlySet<V024Check> = new Set([V024_CHECKS.alert_cut, V024_CHECKS.suppression, V024_CHECKS.self]);
const perCall = (g: Pick<Group, "check" | "service" | "actor">): boolean =>
  PER_CALL.has(g.check) && !g.service && !g.actor.principal.is_deployer;

const DIRECTION_RANK: Readonly<Record<CutDirection, number>> = { not_cut: 0, unresolved: 1, cut: 2 };

function addTo(
  groups: Map<string, Group>,
  calls: PerCallKeys,
  g: Omit<Group, "events" | "facts">,
  e: EventRecord,
  facts: Facts = {},
) {
  const base = [g.check, g.service ? "svc" : "p", g.actor.principal.arn_h, g.account, g.region].join("|");
  // A person's call is one finding with the service calls it caused, told by the most cutting of them. Grouped calls (a
  // deployment identity's, a service's alone) never share a row across directions: a cut is never folded into a
  // switch-on.
  const part = perCall(g) ? calls.key(base, g.actor.tid) : (g.direction ?? "-");
  const k = `${base}|${part}`;
  const prior = groups.get(k);
  if (prior === undefined) {
    groups.set(k, { ...g, events: [e], facts: { ...facts }, ...(part === MORE ? { more: true } : {}) });
    return;
  }
  prior.events.push(e);
  if (prior.direction !== undefined && g.direction !== undefined) {
    prior.direction = DIRECTION_RANK[g.direction] > DIRECTION_RANK[prior.direction] ? g.direction : prior.direction;
  }
  for (const [f, v] of Object.entries(facts)) {
    const was = prior.facts[f];
    prior.facts[f] = typeof v === "number" && typeof was === "number" ? was + v : v;
  }
}

// The keyed targets of one alarm-path call that are Warden's own, by the kind the call names.
function ownTargets(e: EventRecord, own: NonNullable<RuleCtx["run"]["self_alarm_path_h"]>): Facts | null {
  const hit = (set: readonly KeyedHash[], ks: readonly string[]): number =>
    ks.filter((k) => {
      const v = e.request[k];
      return typeof v === "string" && set.includes(v as KeyedHash);
    }).length;
  let alarms = 0;
  let topics = 0;
  let rules = 0;
  let logGroups = 0;
  switch (e.event_source) {
    case "monitoring.amazonaws.com": {
      const n = Math.min(num(e, "alarmNames_h.count"), 100);
      alarms = hit(own.alarms, ["alarmName_h", ...Array.from({ length: n }, (_, i) => `alarmNames_h.${i}`)]);
      break;
    }
    case "sns.amazonaws.com":
      topics = hit(own.topics, ["topicArn.topic_h", "subscriptionArn.topic_h"]);
      break;
    case "events.amazonaws.com":
      rules = hit(own.rules, ["rule_h"]);
      break;
    case "logs.amazonaws.com":
      logGroups = hit(own.log_groups, ["logGroupName_h"]);
      break;
    default:
      return null;
  }
  const targets = alarms + topics + rules + logGroups;
  return targets === 0 ? null : { targets, alarms, topics, rules, log_groups: logGroups };
}

function onAlarmPath(e: EventRecord): boolean {
  if (key(e) === `sns.amazonaws.com|${TOPIC_WRITE}`) return MUTING_ATTRIBUTES.has(str(e, "attributeName") ?? "");
  return familyOf(e.event_source, e.event_name) === "alarm_path";
}

function eventFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>): Finding[] {
  const groups = new Map<string, Group>();
  const calls = new PerCallKeys();
  const byTid = new Map(ctx.events.map((e) => [e.tid, e] as const));
  const own = ctx.run.self_alarm_path_h;
  for (const e of [...ctx.events].sort(byTime)) {
    const scope = { account: e.account, region: e.region };
    if (live.has(V024_CHECKS.direct) && e.deployer_via === "direct") {
      addTo(groups, calls, { check: V024_CHECKS.direct, service: false, actor: e, ...scope }, e, {
        failed: e.error_code === undefined ? 0 : 1,
      });
    }
    if (e.error_code !== undefined) continue;
    const ownWrite = e.principal.wd_own === true;
    if (own !== undefined && live.has(V024_CHECKS.self) && !ownWrite) {
      const targets = onAlarmPath(e) ? ownTargets(e, own) : null;
      if (targets !== null)
        addTo(groups, calls, { check: V024_CHECKS.self, service: false, actor: e, ...scope }, e, targets);
    }
    const verdict = alertCutVerdict(e);
    if (verdict === "suppression" && live.has(V024_CHECKS.suppression)) {
      // Any author: the pipeline's own suppressor is still a suppressor.
      const actor = actorOf(e, byTid);
      addTo(groups, calls, { check: V024_CHECKS.suppression, service: false, actor: actor.event, ...scope }, e, {
        by_deployer: e.deployer_via === "iac" ? 1 : 0,
      });
    } else if (verdict === "alert_cut" && live.has(V024_CHECKS.alert_cut)) {
      const actor = actorOf(e, byTid);
      // Exempt only the pipeline acting through CloudFormation.
      if (!actor.service && actor.event.deployer_via === "iac") continue;
      // A recorder narrowed is read here from its own fields: recording less is a cut.
      const direction = requestDirection(e) ?? "cut";
      const g = { check: V024_CHECKS.alert_cut, service: actor.service, actor: actor.event, direction, ...scope };
      addTo(groups, calls, g, e, {
        attributed: actor.event !== e ? 1 : 0,
        tainted: actor.event.deployer_via === "iac_tainted" ? 1 : 0,
      });
    }
  }
  return [...groups.values()].map((g) => groupFinding(rule, ctx, g));
}

// One finding per flooded tamper or alert-cut read, keyed on the flooding principal: the collector's signal names it by
// keyed hash, and the events it did return from that principal on that family are the citations.
function floodFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const s of ctx.self.signals) {
    if (s.code !== "EVENT_READ_FLOODED" || s.subject === undefined || !FLOOD_FAMILIES.has(s.subject)) continue;
    const region = s.region;
    if (region === undefined || region === "global") continue;
    const principal = floodPrincipal(s);
    const fp = `${conditionKeys(V024_CHECKS.flood, principal, s.account, region).join("|")}|${s.subject}`;
    if (seen.has(fp)) continue;
    seen.add(fp);
    const read = ctx.events
      .filter(
        (e) => e.account === s.account && e.region === region && familyOf(e.event_source, e.event_name) === s.subject,
      )
      .sort(byTime);
    const theirs = read.filter((e) => e.principal.arn_h === principal);
    const topName = s.facts?.top_name;
    // The flooder's own calls are the citation; failing those, the flooded name's rows the read did return.
    const cited = theirs.length > 0 ? theirs : read.filter((e) => e.event_name === topName);
    if (cited.length === 0) continue;
    const head = theirs[0];
    const facts: Facts = {
      check: V024_CHECKS.flood,
      principal_h: principal,
      family: s.subject,
      names_flooded: numberFact(s, "names_flooded"),
      top_name_rows: numberFact(s, "top_name_rows"),
      top_principal_rows: numberFact(s, "top_principal_rows"),
      calls_read: theirs.length,
      // The read keeps a flooded family's newest rows: the latest of them is the latest call the read could see.
      ...lastCallOf(cited),
    };
    if (typeof topName === "string") facts.top_name = topName;
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      ...(head === undefined ? {} : { externalPrincipal: ctx.facts.ownership.callerOutsideOrg(head) }),
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [...conditionKeys(V024_CHECKS.flood, principal, s.account, region), `family:${s.subject}`],
        mode: "log",
        title: TITLES.ALERT_CUT_FLOOD,
        account: s.account,
        region,
        resources: head === undefined ? [] : [principalResource(head)],
        evidence: cited.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, FIELDS)),
        facts,
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1562.008"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

function floodPrincipal(s: SelfSignal): string {
  const p = s.facts?.top_principal_h;
  return typeof p === "string" ? p : "-";
}

function numberFact(s: SelfSignal, k: string): number {
  const v = s.facts?.[k];
  return typeof v === "number" ? v : 0;
}

// ---- the posture half ----

const RecorderMaterial = z.looseObject({
  StatusRead: z.string().optional(),
  recording: z.boolean().optional(),
  lastStatus: z.string().optional(),
});

function recorderFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const usable = stateCoverage(ctx)
    .receiptsFor("config")
    .some((r) => r.status === "OK" || r.status === "PARTIAL");
  if (!usable) return [];
  const out: Finding[] = [];
  const records: EvidenceRecord[] = [...stateSnapshot(ctx).byKind("config.recorder")].sort((a, b) =>
    a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0,
  );
  for (const record of records) {
    const parsed = RecorderMaterial.safeParse(record.material);
    if (!parsed.success || parsed.data.StatusRead !== "present") continue;
    const m = parsed.data;
    const reason =
      m.recording === false ? "stopped" : m.recording === true && m.lastStatus === "FAILURE" ? "failing" : null;
    if (reason === null) continue;
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "medium",
      ceiling: rule.band[1],
      band: rule.band,
      basis: [
        verified("environment", "config_recorder_off", true, {
          source: record.kind,
          kind: "evidence",
          observed_at: record.observed_at,
          refs: [record.eid],
        }),
      ],
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: recorderKeys(record.resource.stable_id_h, record.source.account, record.source.region),
        mode: "state",
        title: TITLES.RECORDER_OFF,
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, ["material.recording", "material.lastStatus"])],
        facts: { check: V024_CHECKS.recorder, reason, recorder_h: record.resource.stable_id_h },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1562.008"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

// INSPECTOR_OFF.
const INSPECTOR_SERVICES = [
  ["state", "off_account"],
  ["ec2", "off_ec2"],
  ["ecr", "off_ecr"],
  ["lambda", "off_lambda"],
  ["lambda_code", "off_lambda_code"],
] as const;
const INSPECTOR_OFF_STATES: ReadonlySet<unknown> = new Set(["DISABLED", "DISABLING", "SUSPENDED", "SUSPENDING"]);
const WAS_ENABLED = canonicalHash("ENABLED");

function inspectorKeys(account: string, region: string): string[] {
  return [V024_CHECKS.inspector, `account:${account}`, `region:${region}`];
}

function inspectorFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const records = [...ctx.snapshot.byKind("insp.status")].sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
  for (const record of records) {
    const diff = ctx.diff.byEid(record.eid);
    const change = diff?.kind === "CHANGED" ? diff : undefined;
    // The change is seen on one run only: the open row stands until each service it named reads ENABLED. One on its way
    // on or off, or whose state is not known, is not on.
    const open = ctx.history.baseline.find(
      (b) =>
        b.rule_id === RULE_ID &&
        b.facts.check === V024_CHECKS.inspector &&
        b.state !== "RESOLVED" &&
        b.account === record.source.account &&
        b.region === record.source.region,
    );
    if (change === undefined && open === undefined) continue;
    const facts: Facts = { check: V024_CHECKS.inspector };
    let services = 0;
    const fields: FieldPath[] = [];
    for (const [service, fact] of INSPECTOR_SERVICES) {
      const path = `material.${service}`;
      const now = record.material[service];
      const turnedOff =
        change?.changed_paths.some((p) => p.path === path && p.from_hash === WAS_ENABLED) === true &&
        INSPECTOR_OFF_STATES.has(now);
      const isOff = turnedOff || (open?.facts[fact] === true && now !== "ENABLED");
      facts[fact] = isOff;
      if (isOff) {
        fields.push(path);
        if (service !== "state") services += 1;
      }
    }
    if (fields.length === 0) continue;
    facts.services = services;
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "medium",
      ceiling: rule.band[1],
      band: rule.band,
      basis: [
        verified("environment", "inspector_turned_off", true, {
          source: record.kind,
          kind: "evidence",
          observed_at: record.observed_at,
          refs: [record.eid],
        }),
      ],
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: inspectorKeys(record.source.account, record.source.region),
        mode: "state",
        title: TITLES.INSPECTOR_OFF,
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, fields)],
        facts,
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1562.001"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

export const V024: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Persistence and alert-cut",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log", "state"],
  band: ["info", "critical"],
  sources: [...SOURCES],
  needs: [
    "ev:alert_cut",
    "ev:tamper/CreateFilter",
    "ev:tamper/UpdateFilter",
    "ev:deploy",
    "ev:alarm_path",
    "config.recorder",
    "insp.status",
  ],
  eventWatch: [...new Set([...EVENT_FAMILIES.alert_cut, ...EVENT_FAMILIES.alarm_path, TOPIC_WRITE])],
  checkFact: "check",
  checks: CHECKS,
  // The recorder stopped and Inspector switched off: a detector cut, as the event checks' are.
  acts: [V024_CHECKS.recorder, V024_CHECKS.inspector],
  remediation: "R-03",
  fixtures: {
    positive: [
      "fixtures/rules/V-024/pos/alert-cut-and-suppressors.json",
      "fixtures/rules/V-024/pos/self-alarm-path-flood-and-direct-use.json",
      "fixtures/rules/V-024/pos/recorder-stopped-and-failing.json",
      "fixtures/rules/V-024/pos/inspector-turned-off.json",
    ],
    negative: [
      "fixtures/rules/V-024/neg/pipeline-reads-and-customer-alarms.json",
      "fixtures/rules/V-024/neg/recorder-recording-or-unread.json",
      "fixtures/rules/V-024/neg/inspector-on-or-never-on.json",
    ],
    empty: ["fixtures/rules/V-024/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const live = new Set(checkCoverage(V024, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    return [
      ...eventFindings(V024, ctx, live),
      ...(live.has(V024_CHECKS.flood) ? floodFindings(V024, ctx) : []),
      ...(live.has(V024_CHECKS.recorder) ? recorderFindings(V024, ctx) : []),
      ...(live.has(V024_CHECKS.inspector) ? inspectorFindings(V024, ctx) : []),
    ];
  },
  // The self check matches against the install's alarm path, which only the run wires (run/analyse.ts): without it the
  // check is UNOBSERVED, never observed-clean.
  unwired(ctx) {
    return ctx.run.self_alarm_path_h === undefined ? [{ check: V024_CHECKS.self, need: "ev:alarm_path" }] : [];
  },
  fingerprint(f): Sha256Hex {
    const check = String(f.facts.check);
    if (check === V024_CHECKS.recorder)
      return fingerprintFor(
        RULE_ID,
        ruleMajor(VERSION),
        recorderKeys(String(f.facts.recorder_h), f.account, String(f.region)),
      );
    if (check === V024_CHECKS.inspector)
      return fingerprintFor(RULE_ID, ruleMajor(VERSION), inspectorKeys(f.account, String(f.region)));
    const grouped = f.facts.per_call !== true && f.facts.per_call_more !== true;
    const keys = conditionKeys(
      check,
      String(f.facts.principal_h),
      f.account,
      String(f.region),
      grouped ? f.facts.direction : undefined,
    );
    if (check === V024_CHECKS.flood) keys.push(`family:${String(f.facts.family)}`);
    if (f.facts.per_call === true) keys.push(`e:${f.evidence[0]?.ref ?? ""}`);
    if (f.facts.per_call_more === true) keys.push(`e:${MORE}`);
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
  },
};
