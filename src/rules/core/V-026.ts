import { baselinePrincipal, roleHistory } from "../../diff/aggregates.js";
import type {
  AccountId,
  BehavioralAggregates,
  EventRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  SourceRef,
} from "../../model/index.js";
import { EVENT_FAMILIES, fingerprintFor, ruleMajor } from "../../model/index.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { gateChecks } from "../checks.js";
import { isVerifiedTrue, verified } from "../facts/index.js";
import { historyKey, regionalHistory } from "../facts/scope.js";
import { REFUSED_TITLES } from "../shared/request-titles.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "../types.js";

// V-026 Compute and AI hijack (row V-026; aws CP-02, CP-03, PS-08).
const RULE_ID = "V-026";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CP-02", "aws CP-03", "aws PS-08"];
export const WARM_DAYS = 7;
const MAX_CITATIONS = 25;
const FAMILY = "compute";

export const TITLES = {
  GPU_LAUNCH_NEW: "Accelerated instances launched by a principal that never launched them",
  FLEET_REQUEST_NEW: "Spot or fleet capacity requested by a principal that never requested it",
  ML_COMPUTE_NEW: "ML or batch compute created by a principal that never created it",
  MODEL_ACCESS_NEW: "Foundation-model access opened by a principal with no model history",
  AI_CONTROLS_REMOVED: "Model invocation logging or a guardrail removed",
  MAIL_SENDING_NEW: "Mail sending enabled or a sending identity added by a principal that never did",
} as const;
export type Code = keyof typeof TITLES;
export { REFUSED_TITLES };
export const CODES = Object.keys(TITLES) as Code[];

const NAMES: Readonly<Record<Code, readonly string[]>> = {
  GPU_LAUNCH_NEW: ["RunInstances"],
  FLEET_REQUEST_NEW: ["RequestSpotInstances", "RequestSpotFleet", "CreateFleet"],
  ML_COMPUTE_NEW: ["CreateNotebookInstance", "CreateTrainingJob", "CreateComputeEnvironment"],
  MODEL_ACCESS_NEW: ["PutUseCaseForModelAccess", "CreateFoundationModelAgreement", "PutFoundationModelEntitlement"],
  AI_CONTROLS_REMOVED: ["DeleteModelInvocationLoggingConfiguration", "DeleteGuardrail"],
  MAIL_SENDING_NEW: [
    "PutAccountDetails",
    "UpdateAccountSendingEnabled",
    "VerifyEmailIdentity",
    "VerifyDomainIdentity",
    "CreateEmailIdentity",
  ],
};
// The service each code's names belong to: `CreateFleet` is also GameLift's and AppStream's.
const SOURCE_OF: Readonly<Record<Code, readonly string[]>> = {
  GPU_LAUNCH_NEW: ["ec2.amazonaws.com"],
  FLEET_REQUEST_NEW: ["ec2.amazonaws.com"],
  ML_COMPUTE_NEW: ["sagemaker.amazonaws.com", "batch.amazonaws.com"],
  MODEL_ACCESS_NEW: ["bedrock.amazonaws.com"],
  AI_CONTROLS_REMOVED: ["bedrock.amazonaws.com"],
  MAIL_SENDING_NEW: ["ses.amazonaws.com"],
};
const CHECK_SOURCES: Readonly<Record<Code, readonly SourceRef[]>> = {
  GPU_LAUNCH_NEW: ["aws CP-02"],
  FLEET_REQUEST_NEW: ["aws CP-02"],
  ML_COMPUTE_NEW: ["aws CP-02"],
  MODEL_ACCESS_NEW: ["aws CP-03"],
  AI_CONTROLS_REMOVED: ["aws CP-03"],
  MAIL_SENDING_NEW: ["aws PS-08"],
};
const BEHAVIORAL: ReadonlySet<Code> = new Set(CODES.filter((c) => c !== "AI_CONTROLS_REMOVED"));

const needsOf = (code: Code): RuleNeed[] => NAMES[code].map((n) => `ev:${FAMILY}/${n}` as RuleNeed);

export const CHECKS: readonly CheckDecl[] = CODES.map((code) => ({
  id: code,
  mode: BEHAVIORAL.has(code) ? "behavioral" : "log",
  needs: needsOf(code),
  titles: [TITLES[code], REFUSED_TITLES[code]],
}));

const FIELDS: FieldPath[] = [
  "event_name",
  "error_code",
  "region",
  "principal.arn_h",
  "principal.type",
  "principal.in_org",
  "src.ip_class",
];
const GPU_FAMILY = /^(?:p|g|gr|inf|trn|dl|f|vt)[0-9]/;

function codeOf(e: EventRecord): Code | null {
  for (const code of CODES) {
    if (!NAMES[code].includes(e.event_name)) continue;
    if (!SOURCE_OF[code].includes(e.event_source)) continue;
    if (code === "GPU_LAUNCH_NEW") {
      const t = e.request.instanceType;
      return typeof t === "string" && GPU_FAMILY.test(t) ? code : null;
    }
    // Turning sending off, or withdrawing a production-access request, is no hijack.
    if (e.event_name === "UpdateAccountSendingEnabled" && e.request.enabled === false) return null;
    if (e.event_name === "PutAccountDetails" && e.request.productionAccessEnabled === false) return null;
    return code;
  }
  return null;
}

function judged(e: EventRecord): boolean {
  return e.principal.type !== "AWSService" && e.principal.slr !== true;
}

// ---- the baseline ----

interface Baseline {
  // Retained days before today on which the compute family drained in the account.
  days: number;
  // principal_h|event_name seen on those days, and principal_h|instance_type|region launched.
  calls: ReadonlySet<string>;
  launches: ReadonlySet<string>;
  bedrock: ReadonlySet<KeyedHash>;
}

export function baselineOf(
  aggregates: BehavioralAggregates | null,
  now: string,
  account: AccountId,
  region: string,
): Baseline {
  const today = now.slice(0, 10);
  const calls = new Set<string>();
  const launches = new Set<string>();
  const bedrock = new Set<KeyedHash>();
  let days = 0;
  for (const [day, agg] of Object.entries(aggregates?.daily ?? {})) {
    if (day >= today) continue;
    const read = agg.drained[`${historyKey(RULE_ID, account, region, "maturity")}|${FAMILY}`] === 1;
    if (!read) continue;
    days++;
    for (const k of Object.keys(agg.principal_event)) calls.add(k);
    for (const k of Object.keys(agg.instance_types)) launches.add(k);
    for (const k of Object.keys(agg.bedrock_principals)) bedrock.add(k);
  }
  return { days, calls, launches, bedrock };
}

// Whether the baseline already holds this call: the instance type x region for a launch, any Bedrock call for model
// access, the same event name otherwise.
function known(code: Code, e: EventRecord, base: Baseline): boolean {
  const p = baselinePrincipal(e);
  if (code === "GPU_LAUNCH_NEW") return base.launches.has(`${p}|${String(e.request.instanceType)}|${e.region}`);
  if (code === "MODEL_ACCESS_NEW") return base.bedrock.has(p);
  return base.calls.has(`${p}|${e.event_name}`);
}

// ---- findings ----

interface Group {
  code: Code;
  account: AccountId;
  principal: KeyedHash;
  events: EventRecord[];
}

function conditionKeys(code: string, principal: string, account: string): string[] {
  return [code, `p:${principal}`, `acct:${account}`];
}

function finding(rule: Rule, ctx: RuleCtx, g: Group, baseFor: (e: EventRecord) => Baseline): Finding {
  const head = g.events[0] as EventRecord;
  const regions = new Set(g.events.map((e) => e.region)).size;
  const behavioral = BEHAVIORAL.has(g.code);
  const mature = behavioral ? g.events.filter((e) => baseFor(e).days >= WARM_DAYS) : g.events;
  const learning = behavioral && !mature.length;
  const eligible = learning ? g.events : mature;
  const days = behavioral ? eligible.reduce((minimum, e) => Math.min(minimum, baseFor(e).days), Infinity) : 0;
  const ok = g.events.filter((e) => isVerifiedTrue(ctx.facts.use.eventSucceeded(e)));
  const outsideFact = ctx.facts.reach.callerOutsideOrgAny(g.events);
  const rootFact = ctx.facts.reach.callerRootAny(g.events);
  const hostileFact = ctx.facts.reach.callerHostileIp(g.events);
  const okEscalatesFact = ctx.facts.reach.callerEscalates(ok);
  const okHostileFact = ctx.facts.reach.callerHostileIp(ok);
  const succeededByRegion = new Map(ok.map((e) => [e.region, e]));
  const refused =
    (g.code === "GPU_LAUNCH_NEW" || g.code === "FLEET_REQUEST_NEW") &&
    g.events.find((e) => e.error_code !== undefined && !succeededByRegion.has(e.region));
  const cited = [...new Set([...(refused ? [refused] : []), ...succeededByRegion.values(), ...g.events])];
  const witnesses = [...succeededByRegion.values()].slice(0, 2);
  const multiRegionFact = verified(
    "reach",
    "compute_multi_region_launch",
    (g.code === "GPU_LAUNCH_NEW" || g.code === "FLEET_REQUEST_NEW") && witnesses.length >= 2,
    {
      source: "cloudtrail.event",
      kind: "event",
      observed_at: (witnesses[0] ?? head).time,
      refs: witnesses.length ? witnesses.map((e) => e.tid) : [head.tid],
    },
  );
  const baselineDaysFacts = [...new Set(g.events.map((e) => e.region))].map((region) =>
    ctx.facts.use.behavioralBaselineDays(g.account, region, FAMILY),
  );
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [
      { when: okEscalatesFact, to: "critical" },
      { when: okHostileFact, to: "critical" },
      { when: multiRegionFact, to: "critical" },
    ],
    externalPrincipal: ctx.facts.reach.callerOutsideOrgAny(ok),
    basis: [rootFact, hostileFact, ...baselineDaysFacts],
  });
  const facts: Facts = {
    code: g.code,
    principal_h: g.principal,
    principal_type: head.principal.type,
    calls: g.events.length,
    ...lastCallOf(g.events),
    denied: g.events.filter((e) => e.error_code !== undefined).length,
    regions,
    outside_org: isVerifiedTrue(outsideFact),
    by_root: isVerifiedTrue(rootFact),
    hostile_source: isVerifiedTrue(hostileFact),
    ...(behavioral ? { baseline_days: days, learning } : {}),
  };
  if (g.code === "GPU_LAUNCH_NEW") {
    facts.instance_types = new Set(g.events.map((e) => String(e.request.instanceType))).size;
  }
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeys(g.code, g.principal, g.account),
    mode: behavioral ? "behavioral" : "log",
    title: ok.length ? TITLES[g.code] : REFUSED_TITLES[g.code],
    account: g.account,
    resources: [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    ...(refused ? { coverage_note: `Request refused in ${refused.region}.` } : {}),
    evidence: cited.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, FIELDS)),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1496"], sources: [...CHECK_SOURCES[g.code]] },
    exposure: graded.exposure,
  });
  return learning ? { ...f, state: "LEARNING" } : f;
}

export const V026: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Compute and AI hijack",
  titles: [...Object.values(TITLES), ...Object.values(REFUSED_TITLES)],
  pack: "core",
  mode: ["behavioral", "log"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: CODES.flatMap(needsOf),
  eventWatch: [...EVENT_FAMILIES.compute],
  checkFact: "code",
  checks: CHECKS,
  warmDays: WARM_DAYS,
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-026/pos/gpu-and-fleet-from-a-new-principal.json",
      "fixtures/rules/V-026/pos/model-access-and-logging-cut.json",
      "fixtures/rules/V-026/pos/mail-sending-learning.json",
    ],
    negative: ["fixtures/rules/V-026/neg/known-launches-services-and-plain-types.json"],
    empty: ["fixtures/rules/V-026/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const groups = new Map<string, Group>();
    const events = [...ctx.events].sort((a, b) =>
      a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0,
    );
    const baselines = new Map<AccountId, Baseline>();
    const baseFor = (e: EventRecord): Baseline => {
      const key = historyKey(RULE_ID, e.account, e.region);
      let b = baselines.get(key);
      if (b === undefined) {
        const history = roleHistory(regionalHistory(ctx, RULE_ID, e.account, e.region), events);
        b = baselineOf(history, ctx.clock.now, e.account, e.region);
        baselines.set(key, b);
      }
      return b;
    };
    for (const e of events) {
      const code = codeOf(e);
      if (code === null || !judged(e)) continue;
      if (BEHAVIORAL.has(code) && known(code, e, baseFor(e))) continue;
      const principal = baselinePrincipal(e);
      const k = conditionKeys(code, principal, e.account).join("|");
      const g = groups.get(k);
      if (g === undefined) groups.set(k, { code, account: e.account, principal, events: [e] });
      else g.events.push(e);
    }
    const out = [...groups.values()].map((g) => finding(V026, ctx, g, baseFor));
    return gateChecks(V026, ctx, out);
  },
  fingerprint(f) {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(String(f.facts.code), String(f.facts.principal_h), f.account),
    );
  },
};
