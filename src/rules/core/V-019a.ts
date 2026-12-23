import { z } from "zod";
import type {
  AccountId,
  AttckId,
  EventRecord,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  Sev,
  Sha256Hex,
  SourceRef,
  Token,
} from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { ADMIN_PORTS } from "../../model/ports.js";
import { cite, guardDutyActivityAt, lastCallAt, makeFinding, resourceOf } from "../build.js";
import { guardDutyWindow, type NativeWindow, observationWindow, windowsOverlap } from "../shared/guardduty-time.js";
import type { Rule, RuleCtx } from "../types.js";

// V-019a GuardDuty parity slice, the first of V-019. The flow-log sensor is optional (runbooks/R-flowlogs.md): with no
// flowlogs receipt in the run, a probe family reads `sensor_off` and is counted, never a miss.
const RULE_ID = "V-019a";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws LG-08"];
const MAX_CITED = 25;
const BRUTE_FLOWS = 50;
const SEVERE = 7;

export const CODES = ["PARITY_MISS", "PARITY_SUMMARY"] as const;
export type Code = (typeof CODES)[number];

export interface CheckSpec {
  clause: string;
  title: string;
  floor: Sev;
  ceiling: Sev;
  attck: readonly AttckId[];
}

export const CHECKS: Readonly<Record<Code, CheckSpec>> = {
  PARITY_MISS: {
    clause:
      "a GuardDuty finding of a family one of Warden's own sensors covers, whose subject that sensor did not observe in this window",
    title: "GuardDuty finding Warden's own sensors did not see",
    floor: "low",
    ceiling: "medium",
    attck: [],
  },
  PARITY_SUMMARY: {
    clause: "one row per account: what GuardDuty found in the window and how much of it Warden's own sensors saw",
    title: "GuardDuty parity for the window",
    floor: "info",
    ceiling: "info",
    attck: [],
  },
};

export const TITLES: Readonly<Record<Code, string>> = Object.fromEntries(
  CODES.map((c) => [c, CHECKS[c].title]),
) as Record<Code, string>;

export type Sensor = "flowlogs" | "cloudtrail" | "eksaudit" | "posture" | "none";
export type ParityClass = "covered" | "partial" | "declared_gap" | "unmapped";

export interface Family {
  readonly family: Token;
  readonly counterpart: Token;
  readonly sensor: Sensor;
  readonly class: ParityClass;
}

// First match wins: the DNS and runtime families are named before the broad prefixes.
const FAMILIES: readonly (readonly [RegExp, Family])[] = [
  [/!DNS$|\/DNS$|:Runtime\//, { family: "dns_or_runtime", counterpart: "none", sensor: "none", class: "declared_gap" }],
  [
    /^(Recon:EC2\/Port(Probe|scan)|Recon:EC2\/PortProbeEMR|Impact:EC2\/PortSweep)/,
    { family: "port_probe", counterpart: "V-014b/V-017a:PORT_SCAN", sensor: "flowlogs", class: "covered" },
  ],
  [
    /^UnauthorizedAccess:EC2\/(SSH|RDP)BruteForce/,
    { family: "brute_force", counterpart: "V-017a:BRUTE_FORCE", sensor: "flowlogs", class: "covered" },
  ],
  [
    /^UnauthorizedAccess:IAMUser\/InstanceCredentialExfiltration/,
    {
      family: "instance_credential_exfiltration",
      counterpart: "V-017a:INSTANCE_CREDS_OFF_HOST",
      sensor: "cloudtrail",
      class: "covered",
    },
  ],
  [
    /^UnauthorizedAccess:IAMUser\/(TorIPCaller|MaliciousIPCaller)/,
    { family: "known_bad_caller", counterpart: "V-017a:KNOWN_BAD_CALLER", sensor: "cloudtrail", class: "covered" },
  ],
  [
    /^Policy:IAMUser\/RootCredentialUsage/,
    { family: "root_usage", counterpart: "V-022:ROOT_ACTIVITY", sensor: "cloudtrail", class: "covered" },
  ],
  [
    /^Stealth:IAMUser\/(CloudTrailLoggingDisabled|LoggingConfigurationModified)/,
    { family: "trail_tamper", counterpart: "V-002", sensor: "cloudtrail", class: "covered" },
  ],
  [/^Policy:S3\//, { family: "s3_policy", counterpart: "V-015a", sensor: "posture", class: "covered" }],
  [/Kubernetes\//, { family: "kubernetes", counterpart: "eks-audit", sensor: "eksaudit", class: "partial" }],
];

const OTHER: Family = { family: "other", counterpart: "none", sensor: "none", class: "unmapped" };

export function familyOf(type: string): Family {
  for (const [re, f] of FAMILIES) if (re.test(type)) return f;
  return OTHER;
}

const GdMaterial = z.looseObject({
  Type: z.string().optional(),
  Severity: z.number().optional(),
  Region: z.string().optional(),
  AccountId: z.string().optional(),
  Resource: z
    .looseObject({ InstanceDetails: z.looseObject({ InstanceId_h: KeyedHashSchema.optional() }).optional() })
    .optional(),
  Service: z.looseObject({ Archived: z.boolean().optional() }).optional(),
});
const InstanceVolatile = z.looseObject({
  NetworkInterfaces: z.array(z.looseObject({ NetworkInterfaceId_h: KeyedHashSchema.optional() })).default([]),
});
const FlowMaterial = z.looseObject({ interface_id_h: KeyedHashSchema.optional() });
const FlowSourceVolatile = z.looseObject({ flows: z.number().int().optional(), top_port: z.number().int().optional() });

const GD_FIELDS: readonly FieldPath[] = [
  "material.Type",
  "material.Severity",
  "material.CreatedAt",
  "material.Resource.InstanceDetails.InstanceId_h",
];

const TRAIL_TAMPER_EVENTS: ReadonlySet<string> = new Set([
  "StopLogging",
  "DeleteTrail",
  "UpdateTrail",
  "PutEventSelectors",
  "DeleteEventDataStore",
]);
const OUTSIDE: ReadonlySet<EventRecord["src"]["ip_class"]> = new Set(["unknown", "tor_exit", "known_bad"]);
const HOSTILE: ReadonlySet<EventRecord["src"]["ip_class"]> = new Set(["tor_exit", "known_bad"]);

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// What the run's own sensors observed, indexed once: the interfaces each instance carries, the interfaces the flow logs
// saw at all, the brute-force-shaped sources per interface, and the per-account event facts.
interface Observed {
  // Every instance record the run holds, by its keyed id, whether or not its interfaces parsed.
  readonly instances: ReadonlySet<KeyedHash>;
  readonly interfacesOf: ReadonlyMap<KeyedHash, readonly KeyedHash[]>;
  readonly eventWindows: ReadonlyMap<string, NativeWindow>;
  readonly eventTimes: ReadonlyMap<string, readonly number[]>;
  readonly flowWindows: ReadonlyMap<string, readonly NativeWindow[]>;
  readonly flowSensorOn: boolean;
  readonly flowRecords: ReadonlyMap<KeyedHash, readonly EvidenceRecord[]>;
  readonly s3Accounts: ReadonlySet<AccountId>;
  readonly eksAuditSeen: boolean;
}

function observe(ctx: RuleCtx): Observed {
  const instances = new Set<KeyedHash>();
  const interfacesOf = new Map<KeyedHash, readonly KeyedHash[]>();
  for (const r of ctx.snapshot.byKind("ec2.instance")) {
    instances.add(r.resource.stable_id_h);
    const v = InstanceVolatile.safeParse(r.volatile);
    if (!v.success) continue;
    interfacesOf.set(
      r.resource.stable_id_h,
      v.data.NetworkInterfaces.flatMap((n) => (n.NetworkInterfaceId_h === undefined ? [] : [n.NetworkInterfaceId_h])),
    );
  }
  const flowRecords = new Map<KeyedHash, EvidenceRecord[]>();
  const flowWindows = new Map<string, NativeWindow[]>();
  for (const r of [...ctx.snapshot.byKind("flow.inbound_port"), ...ctx.snapshot.byKind("flow.source")]) {
    const m = FlowMaterial.safeParse(r.material);
    if (m.success && m.data.interface_id_h !== undefined) {
      const id = m.data.interface_id_h;
      const records = flowRecords.get(id) ?? [];
      records.push(r);
      flowRecords.set(id, records);
    }
    const window = observationWindow(r.volatile.from, r.volatile.to);
    const key = `${r.source.account}/${r.source.region}`;
    const windows = flowWindows.get(key) ?? [];
    if (window !== null && !windows.some((w) => w.from === window.from && w.to === window.to)) windows.push(window);
    flowWindows.set(key, windows);
  }
  const eventWindows = new Map<string, NativeWindow>();
  const eventTimes = new Map<string, number[]>();
  for (const scope of ctx.run.event_windows ?? []) {
    const window = observationWindow(scope.from, scope.to);
    if (window !== null) eventWindows.set(`${scope.account}/${scope.region}`, window);
  }
  for (const e of ctx.events) {
    const at = Date.parse(e.time);
    if (!Number.isFinite(at)) continue;
    const scope = `${e.account}/${e.region}`;
    const prior = eventWindows.get(scope);
    if (ctx.run.event_windows === undefined) {
      eventWindows.set(scope, { from: Math.min(prior?.from ?? at, at), to: Math.max(prior?.to ?? at, at) });
    }
    const families = [
      ...(e.principal.ec2_role_delivery && OUTSIDE.has(e.src.ip_class) && e.invoked_by === undefined
        ? ["instance_credential_exfiltration"]
        : []),
      ...(HOSTILE.has(e.src.ip_class) && e.error_code === undefined ? ["known_bad_caller"] : []),
      ...(e.principal.type === "Root" ? ["root_usage"] : []),
      ...(TRAIL_TAMPER_EVENTS.has(e.event_name) ? ["trail_tamper"] : []),
    ];
    for (const family of families) {
      const key = `${scope}/${family}`;
      const times = eventTimes.get(key) ?? [];
      times.push(at);
      eventTimes.set(key, times);
    }
  }
  for (const times of eventTimes.values()) times.sort((a, b) => a - b);
  const s3Accounts = new Set<AccountId>();
  for (const r of ctx.snapshot.byKind("s3.bucket")) s3Accounts.add(r.source.account);
  let eksAuditSeen = false;
  for (const r of ctx.snapshot.byKind("eksaudit.stream")) {
    eksAuditSeen = r !== undefined;
    break;
  }
  return {
    instances,
    interfacesOf,
    eventWindows,
    eventTimes,
    flowWindows,
    flowSensorOn: ctx.coverage.receiptsFor("flowlogs").length > 0,
    flowRecords,
    s3Accounts,
    eksAuditSeen,
  };
}

// The collector windows low-severity probes and archived findings, while severe open findings include the backlog.
// Activity chronology is applied by the engine; no ageing is done here.
type Outcome =
  | "matched"
  | "unmatched"
  | "partial"
  | "declared_gap"
  | "unmapped"
  | "sensor_off"
  | "subject_gone"
  | "unobserved"
  | "undecidable"
  | "backlog"
  | "activity_unknown";

function outcomeOf(ctx: RuleCtx, o: Observed, record: EvidenceRecord, family: Family): Outcome {
  const m = GdMaterial.safeParse(record.material);
  const material = m.success ? m.data : {};
  const account = record.source.account;
  if (family.sensor === "flowlogs") {
    const instance = material.Resource?.InstanceDetails?.InstanceId_h;
    if (instance === undefined) return "undecidable";
    if (!o.instances.has(instance)) {
      const scope = { account, region: record.source.region };
      return ctx.coverage.needStatus("ec2.instance", scope) === "OK" &&
        !ctx.coverage.declaredUnread("ec2.instance", scope)
        ? "subject_gone"
        : "unobserved";
    }
    if (!o.flowSensorOn) return "sensor_off";
  }
  const activity = guardDutyWindow(record);
  if (activity === null) return "activity_unknown";
  const scope = `${account}/${record.source.region}`;
  const eventWindow = ctx.run.event_window;
  let observed =
    ctx.run.event_windows !== undefined
      ? (o.eventWindows.get(scope) ?? null)
      : eventWindow === undefined
        ? (o.eventWindows.get(scope) ?? null)
        : observationWindow(eventWindow.from, eventWindow.to);
  if (family.sensor === "flowlogs") {
    const windows = o.flowWindows.get(scope) ?? [];
    observed = windows.find((w) => windowsOverlap(activity, w)) ?? null;
    if (observed === null && windows.length > 0 && windows.every((w) => activity.to < w.from)) return "backlog";
  }
  if (observed !== null && activity.to < observed.from) return "backlog";
  if (observed === null || !windowsOverlap(activity, observed)) return "unobserved";
  if (family.class === "declared_gap") return "declared_gap";
  if (family.class === "unmapped") return "unmapped";
  const times = o.eventTimes.get(`${scope}/${family.family}`) ?? [];
  const from = Math.max(activity.from, observed.from);
  const to = Math.min(activity.to, observed.to);
  let lo = 0;
  let hi = times.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((times[mid] ?? Number.POSITIVE_INFINITY) < from) lo = mid + 1;
    else hi = mid;
  }
  const eventMatched = lo < times.length && (times[lo] ?? Number.POSITIVE_INFINITY) <= to;
  switch (family.family) {
    case "port_probe":
    case "brute_force": {
      // A probe finding that names no instance cannot be looked for at all: undecidable, counted, never a miss.
      const instance = material.Resource?.InstanceDetails?.InstanceId_h;
      if (instance === undefined) return "undecidable";
      // GuardDuty keeps a finding about an instance for weeks after the instance is gone (a parity run can find probed
      // instances that have since been terminated).
      if (!o.instances.has(instance)) {
        const scope = { account, region: record.source.region };
        const complete =
          ctx.coverage.needStatus("ec2.instance", scope) === "OK" &&
          !ctx.coverage.declaredUnread("ec2.instance", scope);
        return complete ? "subject_gone" : "unobserved";
      }
      // The instance is held but its interfaces did not parse: nothing to look for, nothing to claim.
      const interfaces = o.interfacesOf.get(instance);
      if (interfaces === undefined) return "unobserved";
      if (!o.flowSensorOn) return "sensor_off";
      const seen = interfaces
        .flatMap((i) => o.flowRecords.get(i) ?? [])
        .some((r) => {
          const window = observationWindow(r.volatile.from, r.volatile.to);
          if (window === null || !windowsOverlap(activity, window)) return false;
          if (family.family !== "brute_force") return true;
          const v = FlowSourceVolatile.safeParse(r.volatile);
          return v.success && (v.data.flows ?? 0) >= BRUTE_FLOWS && ADMIN_PORTS.has(v.data.top_port ?? 0);
        });
      return seen ? "matched" : "unmatched";
    }
    case "instance_credential_exfiltration":
    case "known_bad_caller":
    case "root_usage":
    case "trail_tamper":
      return eventMatched ? "matched" : "unmatched";
    case "s3_policy":
      return o.s3Accounts.has(account) ? "matched" : "unmatched";
    case "kubernetes":
      return o.eksAuditSeen ? "partial" : "unmatched";
    default:
      return "unmapped";
  }
}

function findings(rule: Rule, ctx: RuleCtx): Finding[] {
  const o = observe(ctx);
  const out: Finding[] = [];
  const perAccount = new Map<AccountId, { records: EvidenceRecord[]; counts: Record<Outcome, number> }>();
  for (const record of [...ctx.snapshot.byKind("guardduty.finding")].sort(byEid)) {
    const m = GdMaterial.safeParse(record.material);
    if (!m.success || m.data.Type === undefined) continue;
    if (m.data.Service?.Archived === true) continue;
    const family = familyOf(m.data.Type);
    const outcome = outcomeOf(ctx, o, record, family);
    const account = record.source.account;
    const acc = perAccount.get(account) ?? {
      records: [],
      counts: {
        matched: 0,
        unmatched: 0,
        partial: 0,
        declared_gap: 0,
        unmapped: 0,
        sensor_off: 0,
        subject_gone: 0,
        unobserved: 0,
        undecidable: 0,
        backlog: 0,
        activity_unknown: 0,
      },
    };
    acc.records.push(record);
    acc.counts[outcome] += 1;
    perAccount.set(account, acc);
    if (outcome !== "unmatched") continue;
    const severity = m.data.Severity ?? 0;
    const facts: Facts = {
      code: "PARITY_MISS",
      family: family.family,
      counterpart: family.counterpart,
      sensor: family.sensor,
      gd_severity: severity,
      subject: family.sensor === "flowlogs" ? "instance" : "account",
      ...lastCallAt([guardDutyActivityAt(record)]),
    };
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: ["PARITY_MISS", account, record.source.region, record.eid],
        mode: "state",
        title: CHECKS.PARITY_MISS.title,
        account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, [...GD_FIELDS])],
        facts,
        floor: severity >= SEVERE ? "medium" : "low",
        ceiling: "medium",
        attack: { attck: [], sources: [...SOURCES] },
        exposure: { internet: false, external_principal: false },
      }),
    );
  }
  for (const [account, acc] of [...perAccount.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const cited = acc.records.slice(0, MAX_CITED);
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: ["PARITY_SUMMARY", account],
        mode: "state",
        title: CHECKS.PARITY_SUMMARY.title,
        account,
        resources: [],
        evidence: cited.map((r) => cite(r, ["material.Type", "material.Severity"])),
        facts: {
          code: "PARITY_SUMMARY",
          guardduty_findings: acc.records.length,
          matched: acc.counts.matched,
          unmatched: acc.counts.unmatched,
          partial: acc.counts.partial,
          declared_gap: acc.counts.declared_gap,
          unmapped: acc.counts.unmapped,
          sensor_off: acc.counts.sensor_off,
          subject_gone: acc.counts.subject_gone,
          unobserved: acc.counts.unobserved,
          undecidable: acc.counts.undecidable,
          backlog: acc.counts.backlog,
          activity_unknown: acc.counts.activity_unknown,
          findings_cited: cited.length,
          ...lastCallAt(acc.records.map(guardDutyActivityAt)),
        },
        floor: "info",
        ceiling: "info",
        attack: { attck: [], sources: [...SOURCES] },
        exposure: { internet: false, external_principal: false },
      }),
    );
  }
  return out;
}

export const V019A: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "GuardDuty cross-check",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["info", "medium"],
  sources: [...SOURCES],
  needs: ["guardduty.finding"],
  remediation: "R-21",
  fixtures: {
    positive: [
      "fixtures/rules/V-019a/pos/probe-unseen-by-the-flow-logs.json",
      "fixtures/rules/V-019a/pos/credential-findings-seen-by-the-trail.json",
      "fixtures/rules/V-019a/pos/dns-family-declared-and-sensor-off.json",
    ],
    negative: ["fixtures/rules/V-019a/neg/no-guardduty-findings.json"],
    empty: ["fixtures/rules/V-019a/empty/guardduty-receipt-failed.json"],
  },
  evaluate(ctx) {
    return findings(V019A, ctx);
  },
  fingerprint(f) {
    const code = String(f.facts.code);
    const fp = (keys: readonly string[]): Sha256Hex => fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
    if (code === "PARITY_SUMMARY") return fp([code, f.account]);
    return fp([code, f.account, String(f.region ?? ""), String(f.evidence[0]?.ref ?? "")]);
  },
};
