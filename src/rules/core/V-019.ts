import { z } from "zod";
import { GUARD_DUTY_FINDING_ID, GUARD_DUTY_FINDING_TYPE, guardDutyTypeToken } from "../../model/guardduty.js";
import type {
  AccountId,
  EventRecord,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  Sev,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import {
  AccountId as AccountIdShape,
  fingerprintFor,
  IsoDateTime,
  KeyedHash,
  LISTING_WINDOWS,
  Region,
  ruleMajor,
  Token,
} from "../../model/index.js";
import { cite, citeEvent, guardDutyActivityAt, lastCallAt, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { verified } from "../facts/index.js";
import { PASS_THROUGH, type PassThrough } from "../pass-through.js";
import { guardDutyWindow } from "../shared/guardduty-time.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-019 GuardDuty triage (row V-019). GuardDuty is a witness, never a judge: its typed fields are read (type, severity,
// archive state), its title and description never (the normaliser already made them handles), and nothing it says marks
// anything safe.
const RULE_ID = "V-019";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws LG-08"];
const GUARD_DUTY = PASS_THROUGH.find((p) => p.rule === RULE_ID) as PassThrough;
const SEVERE = GUARD_DUTY.bands[0]?.from ?? 7;
const CRITICAL = GUARD_DUTY.bands[1]?.from ?? 9;
const MAX_CITED = 25;

export const V019_CHECKS = { severe: "GD_SEVERE", archived: "GD_ARCHIVED" } as const;

export const TITLES = {
  GD_SEVERE: GUARD_DUTY.title,
  GD_ARCHIVED: GUARD_DUTY.own[0] as string,
} as const;

const CHECKS: readonly CheckDecl[] = [
  { id: V019_CHECKS.severe, mode: "state", needs: ["guardduty.finding"], titles: [TITLES.GD_SEVERE] },
  {
    id: V019_CHECKS.archived,
    mode: "state",
    needs: ["guardduty.finding", "guardduty.detector"],
    // Archive status comes from the finding. Only a call targeting this finding can identify a caller.
    optional: ["ev:tamper/ArchiveFindings"],
    titles: [TITLES.GD_ARCHIVED],
  },
];

const FIELDS: readonly FieldPath[] = [
  "material.Type",
  "material.Severity",
  "material.Service.Archived",
  "material.Resource.ResourceType",
];
const NATIVE_FIELDS: FieldPath[] = [
  "volatile.Id",
  "material.AccountId",
  "material.Region",
  "material.CreatedAt",
  "volatile.UpdatedAt",
  "volatile.Service.EventFirstSeen",
  "volatile.Service.EventLastSeen",
];
const DETECTOR_FIELDS: readonly FieldPath[] = ["material.Status", "material.Filters"];
const EVENT_FIELDS: FieldPath[] = ["event_name", "principal.arn_h", "request"];

const GdMaterial = z.looseObject({
  Type: z.string().optional(),
  Severity: z.number().optional(),
  AccountId: AccountIdShape.optional(),
  Region: Region.optional(),
  CreatedAt: IsoDateTime.optional(),
  Resource: z
    .looseObject({
      ResourceType: z.string().optional(),
      InstanceDetails: z.looseObject({ InstanceId_h: KeyedHash.optional() }).optional(),
    })
    .optional(),
  Service: z
    .looseObject({
      Archived: z.boolean().optional(),
      ServiceName: z.string().optional(),
      Action: z.looseObject({ ActionType: z.string().optional() }).optional(),
    })
    .optional(),
});
const GdVolatile = z.looseObject({
  Id: z.string().regex(GUARD_DUTY_FINDING_ID).optional(),
  UpdatedAt: IsoDateTime.optional(),
  Resource: z.looseObject({ EksClusterDetails: z.looseObject({ Name_h: KeyedHash.optional() }).optional() }).optional(),
  Service: z
    .looseObject({
      DetectorId_h: KeyedHash.optional(),
      Count: z.number().int().optional(),
      EventFirstSeen: IsoDateTime.optional(),
      EventLastSeen: IsoDateTime.optional(),
    })
    .optional(),
});
const DetectorMaterial = z.looseObject({
  Status: z.enum(["ENABLED", "DISABLED"]),
  Filters: z.array(z.looseObject({ Action: z.string().optional() })).default([]),
  Administrator: z
    .looseObject({ AccountId: z.string().optional(), RelationshipStatus: z.string().optional() })
    .optional(),
});
const ADMINISTRATOR_UNREAD =
  "The GuardDuty administrator account was not read, so its suppression rules could not be checked.";

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

const scope = (account: string, region: string): string => `${account}/${region}`;
const token = (v: string | undefined, fallback: string): string =>
  v !== undefined && Token.safeParse(v).success ? v : fallback;

interface Severe {
  record: EvidenceRecord;
  severity: number;
  archived: boolean;
  detector: string | undefined;
  type: string;
  facts: Facts;
  fields: FieldPath[];
}

// Severe native findings, typed fields only: still-open records include the backlog.
function severeFindings(ctx: RuleCtx): Severe[] {
  const out: Severe[] = [];
  for (const record of [...ctx.snapshot.byKind("guardduty.finding")].sort(byEid)) {
    const m = GdMaterial.safeParse(record.material);
    if (!m.success || m.data.Severity === undefined || m.data.Severity < SEVERE) continue;
    const v = GdVolatile.safeParse(record.volatile);
    const type = token(m.data.Type, "unknown");
    const activity = guardDutyWindow(record);
    const detail = v.success ? v.data : undefined;
    const resourceType = m.data.Resource?.ResourceType;
    const subject =
      resourceType === "Instance"
        ? m.data.Resource?.InstanceDetails?.InstanceId_h
        : resourceType === "EKSCluster"
          ? detail?.Resource?.EksClusterDetails?.Name_h
          : undefined;
    const identityField =
      resourceType === "Instance"
        ? "material.Resource.InstanceDetails.InstanceId_h"
        : "volatile.Resource.EksClusterDetails.Name_h";
    const nativeType =
      m.data.Type !== undefined && GUARD_DUTY_FINDING_TYPE.test(m.data.Type)
        ? guardDutyTypeToken(m.data.Type)
        : undefined;
    const scoped = m.data.AccountId === record.source.account && m.data.Region === record.source.region;
    const group = scoped && nativeType !== undefined ? subject : undefined;
    const old =
      activity !== null &&
      Date.parse(ctx.clock.now) - activity.to >= LISTING_WINDOWS["guardduty.finding"].hours * 3_600_000;
    const provenance = {
      ...(detail?.Id === undefined ? {} : { native_id: detail.Id }),
      ...(nativeType === undefined ? {} : { native_type: nativeType }),
      ...(m.data.AccountId === undefined ? {} : { native_account: m.data.AccountId }),
      ...(m.data.Region === undefined ? {} : { native_region: m.data.Region }),
      ...(m.data.CreatedAt === undefined ? {} : { native_created_at: m.data.CreatedAt }),
      ...(detail?.UpdatedAt === undefined ? {} : { native_updated_at: detail.UpdatedAt }),
      ...(detail?.Service?.EventFirstSeen === undefined
        ? {}
        : { native_first_activity: detail.Service.EventFirstSeen }),
      ...(detail?.Service?.EventLastSeen === undefined ? {} : { native_last_activity: detail.Service.EventLastSeen }),
      ...(group === undefined ? {} : { native_entity_h: group }),
    };
    const archived = m.data.Service?.Archived === true;
    const detector = archived ? detail?.Service?.DetectorId_h : undefined;
    out.push({
      record,
      severity: m.data.Severity,
      archived,
      detector,
      type,
      fields: [
        ...FIELDS,
        ...(detector === undefined ? [] : ["volatile.Service.DetectorId_h"]),
        ...(detail?.Id === undefined ? [] : NATIVE_FIELDS),
        ...(group === undefined ? [] : ([identityField] as const)),
      ],
      facts: {
        gd_severity: Math.round(m.data.Severity * 10) / 10,
        native_provider: "guardduty",
        native_open: m.data.Service?.Archived === false,
        native_priority: floorOf(m.data.Severity),
        native_activity_unknown: activity === null,
        ...(old ? { native_backlog: true } : {}),
        ...provenance,
        gd_type: type,
        gd_family: token(type.split(":")[0], "unknown"),
        resource_type: token(m.data.Resource?.ResourceType, "unknown"),
        action_type: token(m.data.Service?.Action?.ActionType, "none"),
        gd_count: v.success ? (v.data.Service?.Count ?? 1) : 1,
        ...lastCallAt([activity === null ? undefined : new Date(activity.to).toISOString()]),
      },
    });
  }
  return out;
}

function floorOf(severity: number): Sev {
  return severity >= CRITICAL ? "critical" : "high";
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  s: Severe,
  check: string,
  extra: Partial<Parameters<typeof makeFinding>[2]>,
) {
  const account = s.record.source.account as AccountId;
  const region = s.record.source.region;
  const prov = {
    source: s.record.kind,
    kind: "evidence" as const,
    observed_at: s.record.observed_at,
    refs: [s.record.eid],
  };
  const criticalFact = verified("reach", "guardduty_native_critical", s.severity >= CRITICAL, prov);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [{ when: criticalFact, to: "critical" }],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [check, s.record.eid],
    mode: "state",
    title: TITLES[check as keyof typeof TITLES],
    account,
    ...(region === "global" ? {} : { region }),
    resources: [resourceOf(s.record)],
    evidence: [cite(s.record, s.fields)],
    facts: { check, ...s.facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...extra,
  });
}

interface Detector {
  record: EvidenceRecord;
  archive: boolean;
  // The other account whose suppression rules apply to this enabled detector.
  administrator: string | undefined;
}

// Match the detector within its account and region. Only an enabled detector can actively suppress findings.
function archiveFilters(ctx: RuleCtx): Map<string, Detector> {
  const out = new Map<string, Detector>();
  for (const record of ctx.snapshot.byKind("guardduty.detector")) {
    const m = DetectorMaterial.safeParse(record.material);
    if (!m.success) continue;
    const k = `${scope(record.source.account, record.source.region)}/${record.resource.stable_id_h}`;
    const enabled = m.data.Status === "ENABLED";
    const admin = m.data.Administrator;
    const administered =
      enabled && admin?.RelationshipStatus === "Enabled" && admin.AccountId !== record.source.account;
    out.set(k, {
      record,
      archive: enabled && m.data.Filters.some((f) => f.Action === "ARCHIVE"),
      administrator: administered ? admin.AccountId : undefined,
    });
  }
  return out;
}

// Whether the account suppresses findings in the region; undefined when its detector there was not read.
function archivesIn(detectors: Map<string, Detector>, account: string, region: string): boolean | undefined {
  const held = [...detectors.values()].filter(
    ({ record }) => record.source.account === account && record.source.region === region,
  );
  return held.length === 0 ? undefined : held.some((d) => d.archive);
}

// Index each successful call once per distinct keyed target, even if the request repeated an ID.
function archiveCalls(ctx: RuleCtx): Map<string, EventRecord[]> {
  const out = new Map<string, EventRecord[]>();
  for (const e of ctx.events) {
    if (e.event_source !== "guardduty.amazonaws.com" || e.event_name !== "ArchiveFindings") continue;
    if (e.error_code !== undefined || e.principal.type === "AWSService" || e.principal.slr === true) continue;
    const detector = e.request.detectorId_h;
    if (typeof detector !== "string") continue;
    const targets = new Set<string>();
    for (const [key, value] of Object.entries(e.request)) {
      if (/^findingIds_h\.\d+$/.test(key) && typeof value === "string") targets.add(value);
    }
    for (const target of targets) {
      const k = `${scope(e.account, e.region)}/${detector}/${target}`;
      const calls = out.get(k) ?? [];
      calls.push(e);
      out.set(k, calls);
    }
  }
  for (const list of out.values()) list.sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : 0));
  return out;
}

function evaluate(rule: Rule, ctx: RuleCtx): Finding[] {
  const live = new Set(checkCoverage(rule, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
  const out: Finding[] = [];
  const all = severeFindings(ctx);
  if (live.has(V019_CHECKS.severe)) {
    for (const s of all) if (!s.archived) out.push(finding(rule, ctx, s, V019_CHECKS.severe, {}));
  }
  if (live.has(V019_CHECKS.archived)) {
    const filters = archiveFilters(ctx);
    const calls = archiveCalls(ctx);
    for (const s of all) {
      if (!s.archived) continue;
      const k = `${scope(s.record.source.account, s.record.source.region)}/${s.detector}`;
      const detector = s.detector === undefined ? undefined : filters.get(k);
      const byCall = s.detector === undefined ? [] : (calls.get(`${k}/${s.record.resource.stable_id_h}`) ?? []);
      // The criteria are digested. A standing suppression rule can explain an archive but cannot attribute it.
      // A successful manual call naming this finding still warrants review, even with suppression enabled.
      if (detector?.archive && byCall.length === 0) continue;
      // Only the administrator account can create suppression rules, so a member's own detector lists none.
      const administrator = byCall.length === 0 ? detector?.administrator : undefined;
      const suppressed =
        administrator === undefined ? false : archivesIn(filters, administrator, s.record.source.region);
      if (suppressed) continue;
      const principals = new Set(byCall.map((e) => e.principal.arn_h));
      const facts: Facts = {
        check: V019_CHECKS.archived,
        ...s.facts,
        archive_calls: byCall.length,
        ...(detector === undefined ? {} : { archive_filter: detector.archive }),
        ...lastCallAt([guardDutyActivityAt(s.record), ...byCall.map((e) => e.time)]),
      };
      const first = byCall[0];
      if (first !== undefined && principals.size === 1 && first.principal.type !== "Unknown")
        facts.principal_h = first.principal.arn_h;
      out.push(
        finding(rule, ctx, s, V019_CHECKS.archived, {
          facts,
          ...(suppressed === undefined ? { coverage_note: ADMINISTRATOR_UNREAD } : {}),
          evidence: [
            cite(s.record, s.fields),
            ...(detector === undefined ? [] : [cite(detector.record, [...DETECTOR_FIELDS])]),
            ...byCall.slice(0, MAX_CITED).map((e) => citeEvent(e, EVENT_FIELDS)),
          ],
        }),
      );
    }
  }
  return out;
}

export const V019: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "GuardDuty triage",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["guardduty.finding", "guardduty.detector"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-03",
  fixtures: {
    positive: ["fixtures/rules/V-019/pos/severe-and-archived-by-hand.json"],
    negative: ["fixtures/rules/V-019/neg/below-floor-and-filter-archived.json"],
    empty: ["fixtures/rules/V-019/empty/guardduty-receipt-failed.json"],
  },
  evaluate(ctx) {
    return evaluate(V019, ctx);
  },
  fingerprint(f): Sha256Hex {
    const eid = f.evidence[0]?.ref ?? "-";
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), eid]);
  },
};
