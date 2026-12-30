import { z } from "zod";
import { baselinePrincipal, roleHistory } from "../../diff/aggregates.js";
import type {
  AccountId,
  AttckId,
  BehavioralAggregates,
  EventName,
  EventRecord,
  EvidenceCitation,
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
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor, sevRank } from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { runInventory, trailViewOfRecord } from "../clauses/trail-view.js";
import { HOSTILE_CLASSES, hostileClause, OUTSIDE_CLASSES, offHostClause } from "../clauses/V-017a.js";
import { clampSev, isVerifiedTrue, verified, verifiedValue } from "../facts/index.js";
import { historyKey, regionalHistory } from "../facts/scope.js";
import { completedWrite, eventSucceeded } from "../facts/use.js";
import { distinctWindow } from "../shared/distinct-window.js";
import { ADMIN_PORTS, DATABASE_PORTS } from "../shared/ports.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-017a Probing and credential-use slice, the first of V-017. Where the caller is comes from
// `src.ip_class` and `src.net_h` only (never an ASN or a place).
const RULE_ID = "V-017a";
const VERSION = "1.4";
const SOURCES: readonly SourceRef[] = ["aws ID-19", "aws ID-21", "aws ID-22", "aws SP-04", "aws ID-12"];
export const WARM_DAYS = 7;
const MAX_CITED_EVENTS = 25;
const DAY_MS = 24 * 3600 * 1000;

export const REGIONAL_NETWORK_CHECK = "PRINCIPAL_NEW_NETWORK";
export const CODES = [
  "LOGIN_PROBE",
  REGIONAL_NETWORK_CHECK,
  "DENIED_OUT_OF_ORG",
  "INSTANCE_CREDS_OFF_HOST",
  "SHARED_NETWORK_FLEET",
  "DENIED_IDENTITY_BURST",
  "PORT_SCAN",
  "BRUTE_FORCE",
  "KNOWN_BAD_CALLER",
] as const;
export type Code = (typeof CODES)[number];

export interface CheckSpec {
  clause: string;
  sources: readonly SourceRef[];
  title: string;
  floor: Sev;
  ceiling: Sev;
  attck: readonly AttckId[];
  mode: "log" | "behavioral";
}

export const CHECKS: Readonly<Record<Code, CheckSpec>> = {
  LOGIN_PROBE: {
    clause: "ConsoleLogin failures from a network outside the environment's own",
    sources: ["aws ID-21", "aws SP-04"],
    title: "Console sign-in attempts from an unknown network",
    floor: "low",
    ceiling: "high",
    attck: ["T1110", "T1078.004"],
    mode: "log",
  },
  PRINCIPAL_NEW_NETWORK: {
    clause: "a known principal active from a network absent from its 30-day baseline",
    sources: ["aws ID-19", "aws SP-04"],
    title: "Principal active from a network it has never used",
    floor: "low",
    ceiling: "critical",
    attck: ["T1078.004", "T1550.001"],
    mode: "behavioral",
  },
  DENIED_OUT_OF_ORG: {
    clause: "AccessDenied from out-of-org callers, by principal",
    sources: ["aws ID-21", "aws ID-22"],
    title: "Denied calls from a principal outside the organization",
    floor: "high",
    ceiling: "critical",
    attck: ["T1087.004", "T1580"],
    mode: "log",
  },
  INSTANCE_CREDS_OFF_HOST: {
    clause: "instance-role session (ec2RoleDelivery) with ip_class outside {aws_service, org_egress}",
    sources: ["aws ID-19"],
    title: "Instance-role credentials used away from their instance",
    floor: "high",
    ceiling: "critical",
    attck: ["T1552.005", "T1550.001"],
    mode: "log",
  },
  DENIED_IDENTITY_BURST: {
    clause:
      "a principal of the organization refused on three or more distinct identity-plane writes within fifteen minutes",
    sources: ["aws ID-21"],
    title: "Denied calls spike from a principal of the organization",
    floor: "high",
    ceiling: "critical",
    attck: ["T1078.004", "T1098", "T1136.003"],
    mode: "log",
  },
  SHARED_NETWORK_FLEET: {
    clause:
      "three or more principals active from one network outside the environment's own, each with several calls and an even share of them",
    sources: ["aws SP-04", "aws ID-19"],
    title: "Several principals working as one fleet from one network",
    floor: "low",
    ceiling: "critical",
    attck: ["T1078.004", "T1550.001"],
    mode: "log",
  },
  PORT_SCAN: {
    clause:
      "one network outside the environment's own refused on a thousand or more ports of one interface, from the flow logs",
    sources: ["aws NW-01"],
    title: "Port scan against a public host from one network",
    floor: "low",
    ceiling: "medium",
    attck: ["T1046"],
    mode: "log",
  },
  BRUTE_FORCE: {
    clause: "fifty or more accepted flows to one admin or database port from one outside source, from the flow logs",
    sources: ["aws NW-01"],
    title: "Repeated connections to an admin or database port from one source",
    floor: "medium",
    ceiling: "high",
    attck: ["T1110"],
    mode: "log",
  },
  KNOWN_BAD_CALLER: {
    clause:
      "a call or sign-in the account answered, by any principal, from a Tor exit or an address on the baked threat feeds",
    sources: ["aws ID-12"],
    title: "Calls answered from a Tor exit or a known-bad address",
    floor: "high",
    ceiling: "critical",
    attck: ["T1090.003", "T1078.004"],
    mode: "log",
  },
};

// The classes the threat feeds give an address (data/threat-feeds): a Tor exit, or a host on the Spamhaus DROP, Feodo
// Tracker, Emerging Threats compromised or CINS Army lists the day the feeds were written.
const HOSTILE = HOSTILE_CLASSES;
const OUTSIDE = OUTSIDE_CLASSES;
function hostile(ipClass: EventRecord["src"]["ip_class"]): boolean {
  return HOSTILE.has(ipClass);
}

// The flow-log sensor's source rows (flowlogs row): what one outside address did to one interface over the window,
// already keyed and classified by the collector. The estate's own egress and AWS's services never form a finding.
const FlowSourceMaterial = z.looseObject({
  interface_id_h: KeyedHashSchema.optional(),
  src_h: KeyedHashSchema.optional(),
  net_h: KeyedHashSchema.optional(),
  src_class: z.enum(["org_egress", "aws_service", "tor_exit", "known_bad", "aws_cloud", "unknown"]).optional(),
});
const FlowSourceVolatile = z.looseObject({
  ports: z.number().int().optional(),
  refused_ports: z.number().int().optional(),
  flows: z.number().int().optional(),
  rejected: z.number().int().optional(),
  top_port: z.number().int().optional(),
});
interface FlowSource {
  record: EvidenceRecord;
  interface_h: KeyedHash;
  src_h: KeyedHash;
  net_h: KeyedHash;
  src_class: "tor_exit" | "known_bad" | "aws_cloud" | "unknown";
  ports: number;
  refused_ports: number;
  flows: number;
  rejected: number;
  top_port: number;
}
// A thousand refused ports is a walk of the port space, not the internet's daily twenty-to-fifty-port inventory of
// every public address (which the sensor does not carry below a hundred, and which a finding would only repeat).
const SCAN_PORTS = 1_000;
const SCAN_PORTS_MEDIUM = 3_000;
const BRUTE_FLOWS = 50;
const BRUTE_FLOWS_HIGH = 500;
const FLOW_FIELDS: readonly FieldPath[] = [
  "material.interface_id_h",
  "material.src_h",
  "material.net_h",
  "material.src_class",
  "volatile.ports",
  "volatile.refused_ports",
  "volatile.flows",
  "volatile.rejected",
  "volatile.top_port",
];

function flowSources(ctx: RuleCtx): FlowSource[] {
  const out: FlowSource[] = [];
  for (const record of [...ctx.snapshot.byKind("flow.source")].sort(byEid)) {
    const m = FlowSourceMaterial.safeParse(record.material);
    if (!m.success) continue;
    const { interface_id_h, src_h, net_h, src_class } = m.data;
    if (interface_id_h === undefined || src_h === undefined || net_h === undefined) continue;
    if (src_class === undefined || src_class === "org_egress" || src_class === "aws_service") continue;
    const v = FlowSourceVolatile.safeParse(record.volatile);
    const vol = v.success ? v.data : {};
    out.push({
      record,
      interface_h: interface_id_h,
      src_h,
      net_h,
      src_class,
      ports: vol.ports ?? 0,
      refused_ports: vol.refused_ports ?? 0,
      flows: vol.flows ?? 0,
      rejected: vol.rejected ?? 0,
      top_port: vol.top_port ?? 0,
    });
  }
  return out;
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

interface FlowSpec {
  code: Code;
  account: AccountId;
  region: Region;
  records: readonly EvidenceRecord[];
  conditionKeys: readonly string[];
  facts: Facts;
  floor: Sev;
}

function emitFlow(rule: Rule, ctx: RuleCtx, spec: FlowSpec): Finding {
  const check = CHECKS[spec.code];
  const cited = spec.records.slice(0, MAX_CITED_EVENTS);
  const first = cited[0];
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor,
    ceiling: check.ceiling,
    band: rule.band,
    basis: [
      verified("reach", `flow_${spec.code.toLowerCase()}`, true, {
        source: first?.kind ?? RULE_ID,
        kind: first !== undefined ? "evidence" : "derived",
        observed_at: first?.observed_at ?? ctx.clock.now,
        ...(first === undefined ? {} : { refs: [first.eid] }),
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: check.mode,
    title: check.title,
    account: spec.account,
    region: spec.region,
    resources: cited.map((r) => resourceOf(r)),
    evidence: cited.map((r) => cite(r, [...FLOW_FIELDS])),
    facts: { ...spec.facts, code: spec.code, events: spec.records.length, events_cited: cited.length },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...check.attck], sources: [...check.sources] },
    exposure: graded.exposure,
  });
}

// One network refused on many ports of a host: a scan. Measured by what the network refused, never by what it accepted
// — replies to connections the estate opened and its open services are accepted flows from one peer on many of our
// ports, and a scanner walking closed ports is not.
function portScans(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const scans = flowSources(ctx).filter((s) => s.refused_ports >= SCAN_PORTS);
  const groups = new Map<string, FlowSource[]>();
  for (const s of scans) {
    const k = `${s.record.source.account}|${s.record.source.region}|${s.net_h}`;
    groups.set(k, [...(groups.get(k) ?? []), s]);
  }
  // Keyed by (account, region, network): the scanner walks its addresses, and a region is its own estate.
  for (const [, members] of [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const first = members[0] as FlowSource;
    const sources = new Set(members.map((s) => s.src_h)).size;
    const reached = new Set(members.map((s) => s.interface_h)).size;
    const ports = members.reduce((n, s) => Math.max(n, s.ports), 0);
    const refused = members.reduce((n, s) => Math.max(n, s.refused_ports), 0);
    let rank = sevRank("low");
    if (refused >= SCAN_PORTS_MEDIUM || reached >= 3 || sources >= 3) rank += 1;
    if (hostile(first.src_class)) rank += 1;
    out.push(
      emitFlow(rule, ctx, {
        code: "PORT_SCAN",
        account: first.record.source.account,
        region: first.record.source.region,
        records: members.map((s) => s.record),
        conditionKeys: ["PORT_SCAN", first.record.source.account, first.record.source.region, first.net_h],
        facts: {
          net_h: first.net_h,
          ip_class: first.src_class,
          sources,
          interfaces: reached,
          ports,
          refused_ports: refused,
          flows: members.reduce((n, s) => n + s.flows, 0),
          rejected: members.reduce((n, s) => n + s.rejected, 0),
        },
        floor: clamp(rank, "low", "medium"),
      }),
    );
  }
  return out;
}

// One outside source hammering one admin or database port: the flows the network accepted are the attempts the service
// saw, and only those count — the internet knocks on a closed port 22 at every public host all day, and a refused knock
// reached nothing.
function bruteForce(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const named = new Set([...ADMIN_PORTS, ...DATABASE_PORTS]);
  const hits = flowSources(ctx).filter(
    (s) => s.flows - s.rejected >= BRUTE_FLOWS && s.ports <= 2 && named.has(s.top_port),
  );
  const groups = new Map<string, FlowSource[]>();
  for (const s of hits) {
    const k = `${s.record.source.account}|${s.record.source.region}|${s.src_h}|${s.top_port}`;
    groups.set(k, [...(groups.get(k) ?? []), s]);
  }
  for (const [, members] of [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const first = members[0] as FlowSource;
    const flows = members.reduce((n, s) => n + s.flows, 0);
    const rejected = members.reduce((n, s) => n + s.rejected, 0);
    const reached = new Set(members.map((s) => s.interface_h)).size;
    let rank = sevRank("medium");
    if (flows - rejected >= BRUTE_FLOWS_HIGH || reached >= 2 || hostile(first.src_class)) rank += 1;
    out.push(
      emitFlow(rule, ctx, {
        code: "BRUTE_FORCE",
        account: first.record.source.account,
        region: first.record.source.region,
        records: members.map((s) => s.record),
        conditionKeys: [
          "BRUTE_FORCE",
          first.record.source.account,
          first.record.source.region,
          first.src_h,
          String(first.top_port),
        ],
        facts: {
          source_h: first.src_h,
          net_h: first.net_h,
          ip_class: first.src_class,
          port: first.top_port,
          flows,
          accepted: flows - rejected,
          rejected,
          interfaces: reached,
        },
        floor: clamp(rank, "medium", "high"),
      }),
    );
  }
  return out;
}

export const DENIED_MEMBERSHIP_UNREAD = "Denied calls from a principal whose organization membership is unread";

export const TITLES: Readonly<Record<Code, string>> = Object.fromEntries(
  CODES.map((c) => [c, CHECKS[c].title]),
) as Record<Code, string>;

export const EVENT_WATCH: readonly EventName[] = ["ConsoleLogin"];

const EVENT_FIELDS: Readonly<Record<Code, FieldPath[]>> = {
  LOGIN_PROBE: ["event_name", "request.ConsoleLogin", "request.LoginFailure", "src.ip_class", "src.ip_h"],
  PRINCIPAL_NEW_NETWORK: [
    "principal.arn_h",
    "principal.type",
    "principal.mfa",
    "src.ip_class",
    "src.net_h",
    "read_only",
  ],
  DENIED_OUT_OF_ORG: ["principal.arn_h", "principal.in_org", "principal.type", "error_code", "event_name"],
  INSTANCE_CREDS_OFF_HOST: ["principal.arn_h", "principal.ec2_role_delivery", "src.ip_class", "src.net_h", "read_only"],
  SHARED_NETWORK_FLEET: ["principal.arn_h", "principal.type", "src.ip_class", "src.net_h", "ua_class", "read_only"],
  DENIED_IDENTITY_BURST: [
    "principal.arn_h",
    "principal.type",
    "error_code",
    "event_name",
    "event_source",
    "src.ip_class",
  ],
  // The two flow-log codes cite records, not events (FLOW_FIELDS); nothing here is read for them.
  PORT_SCAN: [],
  BRUTE_FORCE: [],
  KNOWN_BAD_CALLER: [
    "principal.arn_h",
    "principal.type",
    "principal.in_org",
    "principal.mfa",
    "src.ip_class",
    "src.net_h",
    "event_name",
    "event_source",
    "error_code",
    "read_only",
  ],
};

// A denied burst: this many distinct refused writes to the identity plane by one principal inside this window.
const BURST_DISTINCT = 3;
const BURST_WINDOW_MS = 15 * 60_000;

// A fleet: this many distinct principals on one network, each with at least this many calls, the smallest share at
// least this fraction of the largest.
const FLEET_PRINCIPALS = 3;
const FLEET_EVENTS_EACH = 3;
const FLEET_EVENNESS = 0.5;
const OFFICE_NOTE =
  "an office or VPN range is this account's own once network.org_egress_cidrs names it; until then its callers are judged as a fleet";

// Error codes that say "you may not", by service spelling; anything else is a fault, not a refusal.
const DENIAL = /denied|unauthorized|forbidden/i;
// Writes to the identity plane are what an intruder does first from a new network.
const IDENTITY_SOURCES: ReadonlySet<string> = new Set([
  "iam.amazonaws.com",
  "sts.amazonaws.com",
  "organizations.amazonaws.com",
  "sso.amazonaws.com",
]);
// Principals whose network is a fact about a person or a machine somebody holds credentials for.
const NETWORK_PRINCIPALS: ReadonlySet<string> = new Set(["IAMUser", "Root", "AssumedRole", "FederatedUser"]);
// The identity plane plus the key plane: what a foothold reaches for first.
const BURST_SOURCES: ReadonlySet<string> = new Set([...IDENTITY_SOURCES, "kms.amazonaws.com"]);

function byTid(a: EventRecord, b: EventRecord): number {
  return a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function regionOf(events: readonly EventRecord[]): Region | undefined {
  const regions = new Set(events.map((e) => e.region));
  return regions.size === 1 ? events[0]?.region : undefined;
}

function resourcesOf(events: readonly EventRecord[]): FindingResource[] {
  const out = new Map<KeyedHash, FindingResource>();
  for (const e of events) {
    if (!out.has(e.principal.arn_h)) {
      out.set(e.principal.arn_h, { handle: e.principal.handle, type: e.principal.type, asset_class: "identity" });
    }
  }
  return [...out.values()];
}

function groupBy(events: readonly EventRecord[], key: (e: EventRecord) => string): [string, EventRecord[]][] {
  const groups = new Map<string, EventRecord[]>();
  for (const e of events) {
    const k = key(e);
    const list = groups.get(k);
    if (list === undefined) groups.set(k, [e]);
    else list.push(e);
  }
  return [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

function clamp(rank: number, floor: Sev, ceiling: Sev): Sev {
  return clampSev(rank, floor, ceiling);
}

interface LogSpec {
  code: Code;
  title?: string;
  account: AccountId;
  events: EventRecord[];
  conditionKeys: readonly string[];
  facts: Facts;
  floor: Sev;
  learning?: boolean;
  coverage_note?: string;
}

function emit(rule: Rule, ctx: RuleCtx, spec: LogSpec): Finding {
  const check = CHECKS[spec.code];
  const events = [...spec.events].sort(byTid);
  const cited = events.slice(0, MAX_CITED_EVENTS);
  const evidence: EvidenceCitation[] = cited.map((e) => citeEvent(e, EVENT_FIELDS[spec.code]));
  const region = regionOf(events);
  const head = events[0];
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor,
    ceiling: check.ceiling,
    band: rule.band,
    basis: [
      verified("reach", `probe_${spec.code.toLowerCase()}`, true, {
        source: head !== undefined ? "cloudtrail.event" : RULE_ID,
        kind: head !== undefined ? "event" : "derived",
        observed_at: head?.time ?? ctx.clock.now,
        ...(head === undefined ? {} : { refs: [head.tid] }),
      }),
    ],
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: check.mode,
    title: spec.title ?? check.title,
    account: spec.account,
    ...(region !== undefined ? { region } : {}),
    resources: resourcesOf(events),
    evidence,
    facts: {
      ...spec.facts,
      code: spec.code,
      events: events.length,
      events_cited: cited.length,
      ...lastCallOf(events),
    },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...check.attck], sources: [...check.sources] },
    // Graded here, in full, from what the caller did: the exposure and freshness modifiers are for a resource the
    // internet can reach, and would only stack a step on every row.
    exposure: graded.exposure,
    ...(spec.coverage_note !== undefined ? { coverage_note: spec.coverage_note } : {}),
  });
  return spec.learning === true ? { ...f, state: "LEARNING" } : f;
}

// ---- the baseline ----

interface Baseline {
  // Retained days before today, oldest first.
  days: number;
  // principal_h -> the networks it was seen from on those days.
  nets: Map<KeyedHash, Set<KeyedHash>>;
  // `principal_h|net_h` -> on how many of those days it was seen from it.
  netDays: Map<string, number>;
  // net_h -> how many distinct principals were seen from it on those days.
  principalsOnNet: Map<KeyedHash, number>;
  // Principals any prior day counted at all.
  known: Set<KeyedHash>;
}

function baselineOf(aggregates: BehavioralAggregates | null, now: string): Baseline {
  const today = now.slice(0, 10);
  const nets = new Map<KeyedHash, Set<KeyedHash>>();
  const netDays = new Map<string, number>();
  const seenOnNet = new Map<KeyedHash, Set<KeyedHash>>();
  const known = new Set<KeyedHash>();
  let days = 0;
  for (const [day, agg] of Object.entries(aggregates?.daily ?? {})) {
    if (day >= today) continue;
    // A day stored before principal_net existed, or one no read fed, parses with an empty map: it says nothing about
    // where anyone was, so it does not count toward the warm floor.
    if (Object.keys(agg.principal_net).length > 0) days++;
    for (const h of Object.keys(agg.first_seen)) known.add(h);
    for (const k of Object.keys(agg.principal_event)) known.add(k.slice(0, k.indexOf("|")));
    for (const k of Object.keys(agg.principal_net)) {
      const bar = k.indexOf("|");
      const p = k.slice(0, bar);
      const net = k.slice(bar + 1);
      known.add(p);
      netDays.set(k, (netDays.get(k) ?? 0) + 1);
      const set = nets.get(p) ?? new Set<KeyedHash>();
      set.add(net);
      nets.set(p, set);
      const who = seenOnNet.get(net) ?? new Set<KeyedHash>();
      who.add(p);
      seenOnNet.set(net, who);
    }
  }
  const principalsOnNet = new Map<KeyedHash, number>();
  for (const [net, who] of seenOnNet) principalsOnNet.set(net, who.size);
  return { days, nets, netDays, principalsOnNet, known };
}

// ---- checks ----

// A failed sign-in tells the account it was aimed at, the address, and why it failed.
function loginProbes(rule: Rule, ctx: RuleCtx): Finding[] {
  // A knock from AWS-hosted compute is still a knock: only the estate's own egress and a service never knock.
  const failures = ctx.events.filter(
    (e) =>
      e.event_name === "ConsoleLogin" &&
      e.request.ConsoleLogin === "Failure" &&
      e.src.ip_class !== "org_egress" &&
      e.src.ip_class !== "aws_service",
  );
  const successes = ctx.events.filter((e) => e.event_name === "ConsoleLogin" && eventSucceeded(e));
  return groupBy(failures, (e) => `${e.account}|${e.src.ip_h}`).map(([, events]) => {
    const first = events[0] as EventRecord;
    const noSuchUser = events.filter((e) => e.request.LoginFailure === "no_such_user").length;
    const badCredentials = events.filter((e) => e.request.LoginFailure === "bad_credentials").length;
    // A success from the same address after a failure is the knock that got answered: HIGH, and V-022 says who.
    const firstFailure = events.reduce((time, e) => (e.time < time ? e.time : time), first.time);
    const laterSuccess = successes.some(
      (s) => s.account === first.account && s.src.ip_h === first.src.ip_h && s.time >= firstFailure,
    );
    const principals = new Set(events.map((e) => e.principal.arn_h)).size;
    let rank = sevRank("low");
    if (events.length >= 5 || (noSuchUser > 0 && events.length >= 3)) rank = sevRank("medium");
    if (hostile(first.src.ip_class)) rank = Math.max(rank, sevRank("medium"));
    if (laterSuccess) rank = sevRank("high");
    return emit(rule, ctx, {
      code: "LOGIN_PROBE",
      account: first.account,
      events,
      conditionKeys: ["LOGIN_PROBE", first.account, first.src.ip_h],
      facts: {
        source_h: first.src.ip_h,
        ...(first.src.net_h === undefined ? {} : { net_h: first.src.net_h }),
        attempts: events.length,
        no_such_user: noSuchUser,
        bad_credentials: badCredentials,
        principals,
        later_success: laterSuccess,
        ip_class: first.src.ip_class,
      },
      floor: clamp(rank, "low", "high"),
    });
  });
}

// The network history of an event's own account and Region.
function baselinesOf(ctx: RuleCtx): (e: EventRecord) => Baseline {
  const baselines = new Map<string, Baseline>();
  return (e) => {
    const key = historyKey(RULE_ID, e.account, e.region);
    let b = baselines.get(key);
    if (!b) {
      b = baselineOf(roleHistory(regionalHistory(ctx, RULE_ID, e.account, e.region), ctx.events), ctx.clock.now);
      baselines.set(key, b);
    }
    return b;
  };
}

// A principal the baseline knows, active from a /24 or /48 the baseline never saw it on.
function newNetworks(rule: Rule, ctx: RuleCtx): Finding[] {
  const baseFor = baselinesOf(ctx);
  const candidates = ctx.events.filter(
    (e) =>
      OUTSIDE.has(e.src.ip_class) &&
      e.src.net_h !== undefined &&
      e.invoked_by === undefined &&
      !e.principal.ec2_role_delivery &&
      NETWORK_PRINCIPALS.has(e.principal.type) &&
      baseFor(e).known.has(baselinePrincipal(e)) &&
      !(baseFor(e).nets.get(baselinePrincipal(e))?.has(e.src.net_h) ?? false),
  );
  const rolledUp = groupBy(candidates, (e) => `${e.account}|${baselinePrincipal(e)}|${e.src.net_h}`);
  const findings: Finding[] = [];
  const assess = (events: EventRecord[]) => {
    const first = events[0] as EventRecord;
    const principal = baselinePrincipal(first);
    const regional = [...new Map(events.map((e) => [e.region, e])).values()];
    const baselines = regional.map(baseFor);
    const days = baselines.reduce((n, b) => Math.min(n, b.days), Infinity);
    const learning = days < WARM_DAYS;
    const net = first.src.net_h as KeyedHash;
    // sts:GetSessionToken is the MFA step itself, recorded as a write with no factor on it yet: not evidence of anything.
    const written = events.filter(completedWrite);
    const writes = written.length;
    const identityWrites = written.filter((e) => IDENTITY_SOURCES.has(e.event_source)).length;
    // The MFA step itself carries no factor and proves none: a session that made only that call is judged without.
    const judged = events.filter((e) => e.event_name !== "GetSessionToken");
    const mfa = judged.length > 0 && judged.every((e) => e.principal.mfa);
    const others = baselines.reduce((n, b) => Math.min(n, b.principalsOnNet.get(net) ?? 0), Infinity);
    const networksKnown = baselines.reduce((n, b) => Math.min(n, b.nets.get(principal)?.size ?? 0), Infinity);
    let rank = sevRank("low");
    if (writes > 0) rank += 1;
    if (first.principal.type === "Root" || (first.principal.type === "IAMUser" && !mfa)) rank += 1;
    if (identityWrites > 0) rank += 1;
    // A network two or more other principals already use is somewhere people of the estate work from.
    if (others >= 2) rank -= 1;
    return emit(rule, ctx, {
      code: REGIONAL_NETWORK_CHECK,
      account: first.account,
      events,
      conditionKeys: [
        REGIONAL_NETWORK_CHECK,
        first.account,
        principal,
        net,
        ...(regional.length === 1 ? [first.region] : []),
      ],
      facts: {
        principal_h: principal,
        net_h: net,
        principal_type: first.principal.type,
        writes,
        identity_writes: identityWrites,
        mfa,
        net_shared_by: others,
        networks_known: networksKnown,
        baseline_days: days,
        learning,
      },
      floor: clamp(rank, "low", "critical"),
      learning,
      ...(learning ? { coverage_note: `network baseline below ${WARM_DAYS} days; stated, not posted` } : {}),
    });
  };
  for (const [, events] of rolledUp) {
    const local = groupBy(events, (e) => e.region).map(([, calls]) => assess(calls));
    findings.push(...local);
    if (local.length < 2) continue;
    const combined = assess(events);
    if (local.every((f) => sevRank(f.severity.floor) < sevRank(combined.severity.floor))) findings.push(combined);
  }
  return findings;
}

// Refusals to a caller from outside the organisation, or from an account whose membership could not be read: one row
// per (account, principal).
function deniedOutOfOrg(rule: Rule, ctx: RuleCtx): Finding[] {
  const denied = ctx.events.filter(
    (e) =>
      e.error_code !== undefined &&
      DENIAL.test(e.error_code) &&
      !e.principal.in_org &&
      e.principal.type !== "AWSService" &&
      e.invoked_by === undefined,
  );
  return groupBy(denied, (e) => `${e.account}|${e.principal.arn_h}`).map(([, events]) => {
    const first = events[0] as EventRecord;
    const names = new Set(events.map((e) => e.event_name)).size;
    const regions = new Set(events.map((e) => e.region)).size;
    const rank = events.length >= 20 || names >= 5 ? sevRank("critical") : sevRank("high");
    // A vendor the estate has recorded (known_external_accounts, as V-009 reads it) still gets its refusals reported —
    // a misconfigured integration is worth a row — one step lower, stating the floor it would have had so I10 can read
    // a lowering the allowlist bought (policy/delta.ts floorDemotions).
    const known = verifiedValue(ctx.facts.ownership.callerKnownExternal(first), {
      known: false,
      expired: false,
      expires: undefined,
    });
    const floorWithout = clamp(rank, "high", "critical");
    const facts: Facts = {
      principal_h: first.principal.arn_h,
      principal_type: first.principal.type,
      in_org: false,
      denied: events.length,
      event_names: names,
      regions,
      known_external: known.known,
    };
    if (known.expires !== undefined) facts.known_external_expires = known.expires;
    if (known.expired) facts.known_external_expired = true;
    if (known.known) facts.floor_without_allowlist = floorWithout;
    const unread = !isVerifiedTrue(ctx.facts.ownership.callerOutsideOrg(first)) && !known.known;
    return emit(rule, ctx, {
      code: "DENIED_OUT_OF_ORG",
      ...(unread
        ? { title: DENIED_MEMBERSHIP_UNREAD, coverage_note: "organization membership unverified (collector orgs)" }
        : {}),
      account: first.account,
      events,
      conditionKeys: [
        "DENIED_OUT_OF_ORG",
        first.account,
        first.principal.arn_h,
        known.known ? "known:active" : "known:none",
      ],
      facts,
      floor: known.known ? clamp(rank - 1, "medium", "high") : floorWithout,
    });
  });
}

// A principal of the organisation refused on several different identity-plane writes within minutes: a credential in
// hands that are finding out what it can do.
function deniedIdentityBursts(rule: Rule, ctx: RuleCtx): Finding[] {
  const denied = ctx.events.filter(
    (e) =>
      e.error_code !== undefined &&
      DENIAL.test(e.error_code) &&
      e.principal.in_org &&
      e.principal.type !== "AWSService" &&
      e.invoked_by === undefined &&
      !e.read_only &&
      BURST_SOURCES.has(e.event_source),
  );
  const out: Finding[] = [];
  for (const [, events] of groupBy(denied, (e) => `${e.account}|${e.principal.arn_h}`)) {
    const sorted = [...events].sort(byTid);
    // The densest window: the earliest start at which the fifteen minutes that follow hold the most distinct names.
    const best = distinctWindow(sorted, BURST_WINDOW_MS, "event_name", "forward");
    const names = new Set(best.map((e) => e.event_name)).size;
    if (names < BURST_DISTINCT) continue;
    const first = best[0] as EventRecord;
    const last = best.at(-1) as EventRecord;
    const identityWrites = best.filter((e) => IDENTITY_SOURCES.has(e.event_source)).length;
    let rank = sevRank("high");
    if (names >= 5 || OUTSIDE.has(first.src.ip_class)) rank += 1;
    out.push(
      emit(rule, ctx, {
        code: "DENIED_IDENTITY_BURST",
        account: first.account,
        events: best,
        conditionKeys: ["DENIED_IDENTITY_BURST", first.account, first.principal.arn_h],
        facts: {
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          in_org: true,
          denied: best.length,
          event_names: names,
          identity_writes: identityWrites,
          span_minutes: Math.ceil((Date.parse(last.time) - Date.parse(first.time)) / 60_000),
          ip_class: first.src.ip_class,
        },
        floor: clamp(rank, "high", "critical"),
      }),
    );
  }
  return out;
}

// A call the account answered from a Tor exit or an address the threat feeds list (GuardDuty's TorIPCaller and
// MaliciousIPCaller, read from the same trail without the detector). A refused call from such an address is the denied
// checks' business; an answered one means a credential works from there.
function knownBadCallers(rule: Rule, ctx: RuleCtx): Finding[] {
  // A failed console sign-in carries no error code (its outcome is request.ConsoleLogin): it is the login-probe check's
  // business, not an answered call.
  const inv = runInventory(ctx.events);
  const answered = ctx.events.filter((e) => eventSucceeded(e) && hostileClause(trailViewOfRecord(e), inv).holds);
  return groupBy(answered, (e) => `${e.account}|${e.principal.arn_h}|${e.src.ip_class}`).map(([, events]) => {
    const first = events[0] as EventRecord;
    // sts:GetSessionToken is the MFA step itself, recorded as a write with no factor on it yet: not evidence of anything.
    const judged = events.filter((e) => e.event_name !== "GetSessionToken");
    const writes = judged.filter(completedWrite).length;
    const identityWrites = judged.filter((e) => completedWrite(e) && IDENTITY_SOURCES.has(e.event_source)).length;
    const names = new Set(events.map((e) => e.event_name)).size;
    const nets = new Set(events.map((e) => e.src.net_h).filter((n): n is KeyedHash => n !== undefined)).size;
    const signIns = events.filter((e) => e.event_name === "ConsoleLogin").length;
    let rank = sevRank("high");
    if (writes > 0 || signIns > 0) rank += 1;
    return emit(rule, ctx, {
      code: "KNOWN_BAD_CALLER",
      account: first.account,
      events,
      conditionKeys: ["KNOWN_BAD_CALLER", first.account, first.principal.arn_h, first.src.ip_class],
      facts: {
        principal_h: first.principal.arn_h,
        principal_type: first.principal.type,
        in_org: first.principal.in_org,
        ip_class: first.src.ip_class,
        ...(first.src.net_h === undefined ? {} : { net_h: first.src.net_h }),
        networks: nets,
        calls: events.length,
        event_names: names,
        writes,
        identity_writes: identityWrites,
        sign_ins: signIns,
        mfa: judged.length > 0 && judged.every((e) => e.principal.mfa),
      },
      floor: clamp(rank, "high", "critical"),
    });
  });
}

// Several principals working from one network outside the estate's own, each doing about the same amount: one work
// queue split across stolen credentials (a fleet of identities at exactly the same call count each), which no
// single-principal check can see. Colleagues in one office look the same from the trail, so a fleet that only read, from
// an address nobody lists, by callers all known to be in the organization, comes down one step for each thing the record
// proves: every caller signed in through Identity Center or with MFA, and every caller worked from this network on a
// week of earlier days. One earlier day proves nothing: it may be this fleet's own first. Neither step removes the row,
// for stolen sessions carry the first.
function networkFleets(rule: Rule, ctx: RuleCtx): Finding[] {
  const baseFor = baselinesOf(ctx);
  const candidates = ctx.events.filter(
    (e) =>
      OUTSIDE.has(e.src.ip_class) &&
      e.src.net_h !== undefined &&
      e.invoked_by === undefined &&
      !e.principal.ec2_role_delivery &&
      NETWORK_PRINCIPALS.has(e.principal.type),
  );
  const out: Finding[] = [];
  for (const [, events] of groupBy(candidates, (e) => `${e.account}|${e.src.net_h}`)) {
    const perPrincipal = new Map<KeyedHash, number>();
    for (const e of events) perPrincipal.set(e.principal.arn_h, (perPrincipal.get(e.principal.arn_h) ?? 0) + 1);
    const counts = [...perPrincipal.values()].filter((n) => n >= FLEET_EVENTS_EACH);
    if (counts.length < FLEET_PRINCIPALS) continue;
    const min = counts.reduce((a, b) => Math.min(a, b));
    const max = counts.reduce((a, b) => Math.max(a, b));
    if (min / max < FLEET_EVENNESS) continue;
    const first = events[0] as EventRecord;
    const net = first.src.net_h as KeyedHash;
    const writes = events.filter(completedWrite).length;
    const identityWrites = events.filter((e) => completedWrite(e) && IDENTITY_SOURCES.has(e.event_source)).length;
    const uaClasses = new Set(events.map((e) => e.ua_class)).size;
    let rank = sevRank("high");
    if (identityWrites > 0 || counts.length >= 5) rank += 1;
    const onlyRead = events.every(
      (e) => e.principal.in_org && e.read_only && e.request.readOnlyUnknown !== true && !hostile(e.src.ip_class),
    );
    const people = onlyRead && events.every((e) => e.principal.sso === true || e.principal.mfa);
    const settled =
      onlyRead && events.every((e) => (baseFor(e).netDays.get(`${baselinePrincipal(e)}|${net}`) ?? 0) >= WARM_DAYS);
    if (people) rank -= 1;
    if (settled) rank -= 1;
    out.push(
      emit(rule, ctx, {
        code: "SHARED_NETWORK_FLEET",
        account: first.account,
        events,
        conditionKeys: ["SHARED_NETWORK_FLEET", first.account, net],
        facts: {
          net_h: net,
          principals: counts.length,
          min_per_principal: min,
          max_per_principal: max,
          evenness: Math.round((min / max) * 100),
          ua_classes: uaClasses,
          writes,
          identity_writes: identityWrites,
          ip_class: first.src.ip_class,
        },
        floor: clamp(rank, "low", "critical"),
        ...(people || settled ? { coverage_note: OFFICE_NOTE } : {}),
      }),
    );
  }
  return out;
}

// An instance role's temporary credentials carry ec2RoleDelivery; used from an address that is neither the estate's own
// egress nor AWS's, they have left the machine they were issued to.
function instanceCredsOffHost(rule: Rule, ctx: RuleCtx): Finding[] {
  const inv = runInventory(ctx.events);
  const away = ctx.events.filter((e) => offHostClause(trailViewOfRecord(e), inv).holds);
  return groupBy(away, (e) => `${e.account}|${e.principal.arn_h}`).map(([, events]) => {
    const first = events[0] as EventRecord;
    const writes = events.filter(completedWrite).length;
    const nets = new Set(events.map((e) => e.src.net_h).filter((n): n is KeyedHash => n !== undefined)).size;
    return emit(rule, ctx, {
      code: "INSTANCE_CREDS_OFF_HOST",
      account: first.account,
      events,
      conditionKeys: ["INSTANCE_CREDS_OFF_HOST", first.account, first.principal.arn_h],
      facts: {
        principal_h: first.principal.arn_h,
        writes,
        networks: nets,
        regions: new Set(events.map((e) => e.region)).size,
      },
      floor: writes > 0 ? "critical" : "high",
    });
  });
}

// Per-check needs. The two flow-log codes read the flow-log sensor's source rows, which only the daily run reads: they
// are judged on that sensor alone and never handed to the hourly run.
const FLOW_CODES: ReadonlySet<Code> = new Set(["PORT_SCAN", "BRUTE_FORCE"]);
export const CHECK_DECLS: readonly CheckDecl[] = CODES.map(
  (id): CheckDecl => ({
    id,
    mode: CHECKS[id].mode,
    needs: FLOW_CODES.has(id) ? ["flow.source"] : ["ev:identity", "ev:write_sample"],
  }),
);

export const V017A: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Sign-in probing and stolen credential use",
  titles: [...Object.values(TITLES), DENIED_MEMBERSHIP_UNREAD],
  pack: "core",
  mode: ["log", "behavioral"],
  band: ["low", "critical"],
  sources: [...SOURCES],
  needs: ["ev:identity", "ev:write_sample", "flow.source"],
  checkFact: "code",
  checks: CHECK_DECLS,
  eventWatch: [...EVENT_WATCH],
  warmDays: WARM_DAYS,
  controls: ["C2"],
  remediation: "R-18",
  fixtures: {
    positive: [
      "fixtures/rules/V-017a/pos/login-probe-and-answered-knock.json",
      "fixtures/rules/V-017a/pos/principal-new-network.json",
      "fixtures/rules/V-017a/pos/denied-out-of-org-and-instance-creds.json",
      "fixtures/rules/V-017a/pos/cold-baseline-learning.json",
      "fixtures/rules/V-017a/pos/known-vendor-refused.json",
      "fixtures/rules/V-017a/pos/fleet-from-one-network.json",
      "fixtures/rules/V-017a/pos/denied-identity-burst.json",
      "fixtures/rules/V-017a/pos/scan-and-brute-force-from-flow-logs.json",
      "fixtures/rules/V-017a/pos/calls-answered-from-a-tor-exit.json",
      "fixtures/rules/V-017a/pos/poisoned-network-still-new.json",
    ],
    negative: [
      "fixtures/rules/V-017a/neg/own-egress-and-known-networks.json",
      "fixtures/rules/V-017a/neg/flows-from-own-egress-and-quiet-sources.json",
    ],
    empty: ["fixtures/rules/V-017a/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    return gateChecks(V017A, ctx, [
      ...loginProbes(V017A, ctx),
      ...newNetworks(V017A, ctx),
      ...deniedOutOfOrg(V017A, ctx),
      ...instanceCredsOffHost(V017A, ctx),
      ...networkFleets(V017A, ctx),
      ...deniedIdentityBursts(V017A, ctx),
      ...portScans(V017A, ctx),
      ...bruteForce(V017A, ctx),
      ...knownBadCallers(V017A, ctx),
    ]);
  },
  fingerprint(f) {
    const code = String(f.facts.code);
    const principal = String(f.facts.principal_h ?? "");
    const fp = (keys: readonly string[]): Sha256Hex => fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
    switch (code) {
      case "LOGIN_PROBE":
        return fp([code, f.account, String(f.facts.source_h ?? "")]);
      case "PRINCIPAL_NEW_NETWORK":
        return fp([code, f.account, principal, String(f.facts.net_h ?? ""), ...(f.region ? [f.region] : [])]);
      case "DENIED_OUT_OF_ORG":
        return fp([code, f.account, principal, f.facts.known_external === true ? "known:active" : "known:none"]);
      case "SHARED_NETWORK_FLEET":
        return fp([code, f.account, String(f.facts.net_h ?? "")]);
      case "PORT_SCAN":
        return fp([code, f.account, String(f.region ?? ""), String(f.facts.net_h ?? "")]);
      case "KNOWN_BAD_CALLER":
        return fp([code, f.account, principal, String(f.facts.ip_class ?? "")]);
      case "BRUTE_FORCE":
        return fp([
          code,
          f.account,
          String(f.region ?? ""),
          String(f.facts.source_h ?? ""),
          String(f.facts.port ?? ""),
        ]);
      default:
        return fp([code, f.account, principal]);
    }
  },
};

// The day count the fixtures and tests reason about: retained days strictly before `now`.
export function baselineDays(aggregates: BehavioralAggregates | null, now: string): number {
  return baselineOf(aggregates, now).days;
}

export { DAY_MS as V017A_DAY_MS };
