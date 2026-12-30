import { z } from "zod";
import type {
  AttckId,
  EventRecord,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, Region as RegionSchema, ruleMajor } from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { verified } from "../facts/index.js";
import { completedWrite } from "../facts/use.js";
import { distinctWindow } from "../shared/distinct-window.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-017 Probing, unused regions and credential-use anomalies.
const RULE_ID = "V-017";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = [
  "aws ID-19",
  "aws ID-20",
  "aws ID-12",
  "aws ID-21",
  "aws ID-22",
  "aws ID-23",
  "aws SP-04",
];
const MAX_CITED = 25;

export const CODES = {
  EGRESS_LISTED_PEER: "EGRESS_LISTED_PEER",
  REGION_SWEEP: "REGION_SWEEP",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES: Readonly<Record<Code, string>> = {
  EGRESS_LISTED_PEER: "Host connecting out to a Tor exit or a known-bad address",
  REGION_SWEEP: "One principal calling into five or more regions within a minute",
};

const ATTCK: Readonly<Record<Code, readonly AttckId[]>> = {
  EGRESS_LISTED_PEER: ["T1071", "T1090.003", "T1041"],
  REGION_SWEEP: ["T1580", "T1526", "T1535"],
};
const CHECK_SOURCES: Readonly<Record<Code, readonly SourceRef[]>> = {
  EGRESS_LISTED_PEER: ["aws ID-12"],
  REGION_SWEEP: ["aws ID-20", "aws ID-23"],
};

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.EGRESS_LISTED_PEER, mode: "log", needs: ["flow.egress_peer"], titles: [TITLES.EGRESS_LISTED_PEER] },
  { id: CODES.REGION_SWEEP, mode: "log", needs: ["ev:write_sample"], titles: [TITLES.REGION_SWEEP] },
];

const HOSTILE: ReadonlySet<string> = new Set(["tor_exit", "known_bad"]);
// Networks a person or a stolen credential arrives from; the estate's own egress and AWS acting for it never do.
const OUTSIDE: ReadonlySet<string> = new Set(["unknown", "aws_cloud", "tor_exit", "known_bad"]);

// ---- EGRESS_LISTED_PEER ----

// Three listed peers is a pattern, not one stale entry on a feed; 2^26 bytes (64 MiB) is more than a beacon.
const LISTED_PEERS_CRITICAL = 3;
const LISTED_BYTES_BUCKET_CRITICAL = 26;
const EGRESS_FIELDS: readonly FieldPath[] = [
  "material.log_region",
  "material.interface_id_h",
  "material.peer_class",
  "volatile.peers_count",
  "volatile.peers_total",
  "volatile.flows",
  "volatile.bytes_bucket",
];

const EgressMaterial = z.looseObject({
  log_region: RegionSchema.optional(),
  interface_id_h: KeyedHashSchema.optional(),
  peer_class: z.enum(["org_egress", "aws_service", "tor_exit", "known_bad", "aws_cloud", "unknown"]).optional(),
});
const EgressVolatile = z.looseObject({
  peers_count: z.number().int().nonnegative().optional(),
  peers_total: z.number().int().nonnegative().optional(),
  flows: z.number().int().nonnegative().optional(),
  bytes_bucket: z.number().int().nonnegative().optional(),
});

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function egressListedPeers(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("flow.egress_peer")].sort(byEid)) {
    const m = EgressMaterial.safeParse(record.material);
    if (!m.success) continue;
    const { interface_id_h, peer_class } = m.data;
    if (interface_id_h === undefined || peer_class === undefined || !HOSTILE.has(peer_class)) continue;
    const v = EgressVolatile.safeParse(record.volatile);
    const vol = v.success ? v.data : {};
    const peers = vol.peers_count ?? 0;
    const bucket = vol.bytes_bucket ?? 0;
    if (peers === 0) continue;
    const region = m.data.log_region ?? record.source.region;
    const prov = {
      source: record.kind,
      kind: "evidence" as const,
      observed_at: record.observed_at,
      refs: [record.eid],
    };
    const criticalFact = verified(
      "reach",
      "egress_listed_peer_heavy",
      peers >= LISTED_PEERS_CRITICAL || bucket >= LISTED_BYTES_BUCKET_CRITICAL,
      prov,
    );
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      escalate: [{ when: criticalFact, to: "critical" }],
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [CODES.EGRESS_LISTED_PEER, record.source.account, region, interface_id_h, peer_class],
        mode: "log",
        title: TITLES.EGRESS_LISTED_PEER,
        account: record.source.account,
        ...(region === "global" ? {} : { region }),
        resources: [resourceOf(record)],
        evidence: [cite(record, [...EGRESS_FIELDS])],
        facts: {
          code: CODES.EGRESS_LISTED_PEER,
          interface_h: interface_id_h,
          peer_class,
          peers,
          peers_total: vol.peers_total ?? peers,
          flows: vol.flows ?? 0,
          bytes_bucket: bucket,
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: [...ATTCK.EGRESS_LISTED_PEER], sources: [...CHECK_SOURCES.EGRESS_LISTED_PEER] },
        // Graded in full here from what the host did; an exposure step would only stack on every row.
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

// ---- REGION_SWEEP ----

export const SWEEP_REGIONS = 5;
const SWEEP_REGIONS_CRITICAL = 10;
export const SWEEP_WINDOW_MS = 60_000;
const SWEEP_FIELDS: FieldPath[] = [
  "principal.arn_h",
  "principal.type",
  "region",
  "event_name",
  "event_source",
  "read_only",
  "src.ip_class",
  "src.net_h",
];
// Worst first: the class a sweep is graded and named by.
const CLASS_ORDER: readonly string[] = ["known_bad", "tor_exit", "unknown", "aws_cloud"];

function byTime(a: EventRecord, b: EventRecord): number {
  return a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function regionSweeps(rule: Rule, ctx: RuleCtx): Finding[] {
  const groups = new Map<string, EventRecord[]>();
  for (const e of ctx.events) {
    if (!OUTSIDE.has(e.src.ip_class) || e.invoked_by !== undefined) continue;
    const k = `${e.account}|${e.principal.arn_h}`;
    const list = groups.get(k);
    if (list === undefined) groups.set(k, [e]);
    else list.push(e);
  }
  const out: Finding[] = [];
  for (const [, all] of [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const events = distinctWindow([...all].sort(byTime), SWEEP_WINDOW_MS, "region", "trailing");
    const regions = new Set(events.map((e) => e.region)).size;
    if (regions < SWEEP_REGIONS) continue;
    const first = events[0] as EventRecord;
    const written = new Set(events.filter(completedWrite).map((e) => e.region)).size;
    const classes = new Set(events.map((e) => e.src.ip_class));
    const ipClass = CLASS_ORDER.find((c) => classes.has(c as EventRecord["src"]["ip_class"])) ?? "unknown";
    const nets = new Set(events.flatMap((e) => (e.src.net_h === undefined ? [] : [e.src.net_h])));
    const hostileFact = ctx.facts.reach.callerHostileIp(events);
    // Inventory and posture tools read every region within a minute. Width raises the grade unless every call the
    // principal made in that minute, and within a minute on either side of it, was recorded as a read. The window above
    // ends at the last new region, so a write in a region already read comes after it. A refused write is still one.
    const from = Date.parse(first.time) - SWEEP_WINDOW_MS;
    const to = Date.parse((events.at(-1) as EventRecord).time) + SWEEP_WINDOW_MS;
    const other = [...all].sort(byTime).find((e) => {
      const t = Date.parse(e.time);
      return t >= from && t <= to && (!e.read_only || e.request.readOnlyUnknown === true);
    });
    const wideOrWriteFact = verified(
      "reach",
      "region_sweep_wide_or_write",
      (regions >= SWEEP_REGIONS_CRITICAL && other !== undefined) || written >= SWEEP_REGIONS,
      { source: "cloudtrail.event", kind: "event", observed_at: first.time, refs: [first.tid] },
    );
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      escalate: [
        { when: wideOrWriteFact, to: "critical" },
        { when: hostileFact, to: "critical" },
      ],
    });
    // The call that raised the grade is cited even where it lies outside the window.
    const cited =
      other === undefined || events.slice(0, MAX_CITED).includes(other)
        ? events.slice(0, MAX_CITED)
        : [...events.slice(0, MAX_CITED - 1), other];
    const resource: FindingResource = {
      handle: first.principal.handle,
      type: first.principal.type,
      asset_class: "identity",
    };
    const facts: Facts = {
      code: CODES.REGION_SWEEP,
      principal_h: first.principal.arn_h,
      regions,
      regions_written: written,
      ip_class: ipClass,
      networks: nets.size,
      window_seconds: SWEEP_WINDOW_MS / 1000,
      events: events.length,
      ...lastCallOf(events),
      events_cited: cited.length,
    };
    if (nets.size === 1) facts.net_h = [...nets][0] as KeyedHash;
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [CODES.REGION_SWEEP, first.account, first.principal.arn_h],
        mode: "log",
        title: TITLES.REGION_SWEEP,
        account: first.account,
        resources: [resource],
        evidence: cited.map((e) => citeEvent(e, SWEEP_FIELDS)),
        facts,
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: [...ATTCK.REGION_SWEEP], sources: [...CHECK_SOURCES.REGION_SWEEP] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

export const V017: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Probing, unused regions and credential-use anomalies",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log", "behavioral"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["flow.egress_peer", "ev:write_sample"],
  checkFact: "code",
  checks: CHECKS,
  remediation: "R-18",
  fixtures: {
    positive: [
      "fixtures/rules/V-017/pos/egress-to-listed-peers.json",
      "fixtures/rules/V-017/pos/region-sweep-from-outside.json",
    ],
    negative: ["fixtures/rules/V-017/neg/own-egress-and-slow-calls.json"],
    empty: ["fixtures/rules/V-017/empty/sensors-receipts-failed.json"],
  },
  evaluate(ctx) {
    // A check whose sensor was not read emits nothing: the engine holds it UNOBSERVED (I11).
    const live = new Set(checkCoverage(V017, ctx.coverage).flatMap((c) => (c.evaluable ? [c.check] : [])));
    return [
      ...(live.has(CODES.EGRESS_LISTED_PEER) ? egressListedPeers(V017, ctx) : []),
      ...(live.has(CODES.REGION_SWEEP) ? regionSweeps(V017, ctx) : []),
    ];
  },
  fingerprint(f): Sha256Hex {
    const fp = (keys: readonly string[]): Sha256Hex => fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
    const code = String(f.facts.code);
    if (code === CODES.EGRESS_LISTED_PEER)
      return fp([
        code,
        f.account,
        String(f.region ?? ""),
        String(f.facts.interface_h ?? ""),
        String(f.facts.peer_class ?? ""),
      ]);
    return fp([code, f.account, String(f.facts.principal_h ?? "")]);
  },
};
