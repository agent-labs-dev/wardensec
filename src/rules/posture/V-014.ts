import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding, FindingResource, KeyedHash } from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { isVerifiedTrue } from "../facts/index.js";
import { DATABASE_PORTS, WEB_PORTS } from "../shared/ports.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { ingressFields, worldPermissions } from "./world-ingress.js";

// V-014 Edge bypass and exposure, the full rule. The rule reads keyed ids,
// booleans, ports, the literal any-address ranges the normaliser keeps and the operator's cdn_provider token; never a
// name or an address.
const RULE_ID = "V-014";
const VERSION = "1.0";
const SOURCES = ["aws NW-03", "aws NW-01", "aws NW-06", "aws PS-09"] as const;

export const CHECK = {
  db_world_open: "db_world_open",
  db_groups_unobserved: "db_groups_unobserved",
  cdn_bypass_instance: "cdn_bypass_instance",
  cdn_bypass_service: "cdn_bypass_service",
  cdn_bypass_ingress: "cdn_bypass_ingress",
} as const;
export type Check = (typeof CHECK)[keyof typeof CHECK];

export const TITLES = {
  db_world_open: "Publicly accessible database open to the internet on its port",
  db_groups_unobserved: "Security groups of a publicly accessible database not observed",
  cdn_bypass_instance: "Origin instance reachable from the internet past the declared CDN",
  cdn_bypass_service: "Load balancer reachable from the internet past the declared CDN",
  cdn_bypass_ingress: "Ingress reachable from the internet past the declared CDN",
} as const;

const DB_NEEDS = ["rds.instance", "ec2.security_group"] as const;
export const CHECKS: readonly CheckDecl[] = [
  { id: CHECK.db_world_open, mode: "state", needs: [...DB_NEEDS], titles: [TITLES.db_world_open] },
  { id: CHECK.db_groups_unobserved, mode: "state", needs: [...DB_NEEDS], titles: [TITLES.db_groups_unobserved] },
  {
    id: CHECK.cdn_bypass_instance,
    mode: "state",
    needs: ["ec2.instance", "ec2.security_group"],
    titles: [TITLES.cdn_bypass_instance],
  },
  { id: CHECK.cdn_bypass_service, mode: "state", needs: ["k8s.service"], titles: [TITLES.cdn_bypass_service] },
  { id: CHECK.cdn_bypass_ingress, mode: "state", needs: ["k8s.ingress"], titles: [TITLES.cdn_bypass_ingress] },
];

// The cited paths, as the normaliser keeps them.
export const FIELDS = {
  db: [
    "material.PubliclyAccessible",
    "material.VpcSecurityGroups[].VpcSecurityGroupId_h",
    "material.Endpoint.Port",
    "material.DBInstanceStatus",
    "material.Engine",
  ],
  group: [
    "material.IpPermissions[].IpProtocol",
    "material.IpPermissions[].FromPort",
    "material.IpPermissions[].ToPort",
    "material.IpPermissions[].IpRanges[].CidrIp",
    "material.IpPermissions[].Ipv6Ranges[].CidrIpv6",
  ],
  instance: ["material.PublicIpAddress_h", "material.SecurityGroups[].GroupId_h", "material.State.Name"],
  service: ["material.type", "material.lb_scheme", "material.ports[].port", "material.lb_source_ranges[]"],
  ingress: ["material.alb_scheme", "material.source_ranges[]"],
} as const satisfies Record<string, readonly FieldPath[]>;

const ANY_IPV4 = "0.0.0.0/0";
const ANY_IPV6 = "::/0";

const Range = z.looseObject({ CidrIp: z.string().optional(), CidrIpv6: z.string().optional() });
const Permission = z.looseObject({
  IpProtocol: z.string().optional(),
  FromPort: z.number().int().optional(),
  ToPort: z.number().int().optional(),
  IpRanges: z.array(Range).default([]),
  Ipv6Ranges: z.array(Range).default([]),
});
const GroupMaterial = z.looseObject({
  GroupId_h: KeyedHashSchema.optional(),
  IpPermissions: z.array(Permission).default([]),
});
const DbMaterial = z.looseObject({
  PubliclyAccessible: z.boolean().optional(),
  DBInstanceStatus: z.string().optional(),
  Engine: z.string().optional(),
  Endpoint: z.looseObject({ Port: z.number().int().optional() }).optional(),
  VpcSecurityGroups: z.array(z.looseObject({ VpcSecurityGroupId_h: KeyedHashSchema.optional() })).default([]),
});
const InstanceMaterial = z.looseObject({
  PublicIpAddress_h: KeyedHashSchema.optional(),
  has_public_ipv6: z.boolean().optional(),
  State: z.looseObject({ Name: z.string().optional() }).optional(),
  SecurityGroups: z.array(z.looseObject({ GroupId_h: KeyedHashSchema.optional() })).default([]),
});
const ServiceMaterial = z.looseObject({
  type: z.string().optional(),
  lb_scheme: z.string().optional(),
  ports: z.array(z.looseObject({ port: z.number().int().optional() })).default([]),
  lb_source_ranges: z.array(z.string()).default([]),
  is_self: z.boolean().optional(),
});
const IngressMaterial = z.looseObject({
  alb_scheme: z.string().optional(),
  source_ranges: z.array(z.string()).optional(),
  is_self: z.boolean().optional(),
});

// One world-open ingress rule: the port range it opens and which any-address ranges admit it.
export interface OpenRule {
  fields: string[];
  from: number;
  to: number;
  all: boolean;
  v4: boolean;
  v6: boolean;
}

export function openRules(material: unknown): OpenRule[] {
  const g = GroupMaterial.safeParse(material);
  if (!g.success) return [];
  const out: OpenRule[] = [];
  for (const { permission: p, v4, v6, fields } of worldPermissions(g.data.IpPermissions)) {
    const proto = p.IpProtocol ?? "-1";
    if (proto === "-1") {
      out.push({ from: 0, to: 65535, all: true, v4, v6, fields });
      continue;
    }
    if (proto !== "tcp" && proto !== "6") continue;
    out.push({ from: p.FromPort ?? 0, to: p.ToPort ?? 65535, all: false, v4, v6, fields });
  }
  return out;
}

const covers = (r: OpenRule, port: number): boolean => port >= r.from && port <= r.to;

interface Group {
  record: EvidenceRecord;
  open: OpenRule[];
}

// The run's security groups by keyed id, per account and region: a group id is unique in its region, and the join
// never reaches across scopes.
function groupIndex(ctx: RuleCtx): Map<string, Group> {
  const out = new Map<string, Group>();
  for (const record of ctx.snapshot.byKind("ec2.security_group")) {
    const m = GroupMaterial.safeParse(record.material);
    if (!m.success || m.data.GroupId_h === undefined) continue;
    out.set(scoped(record, m.data.GroupId_h), { record, open: openRules(record.material) });
  }
  return out;
}

function scoped(record: EvidenceRecord, id: KeyedHash): string {
  return `${record.source.account}|${record.source.region}|${id}`;
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// A finding is `diff` when any record it stands on is new or changed this run: the exposure opened since the last
// snapshot.
function modeOf(ctx: RuleCtx, records: readonly EvidenceRecord[]): "state" | "diff" {
  return records.some((r) => {
    const kind = ctx.diff.byEid(r.eid)?.kind;
    return kind === "NEW" || kind === "CHANGED";
  })
    ? "diff"
    : "state";
}

function scopeOf(record: EvidenceRecord): Pick<Parameters<typeof makeFinding>[2], "account" | "region" | "cluster"> {
  return {
    account: record.source.account,
    region: record.source.region,
    ...(record.source.cluster === undefined ? {} : { cluster: record.source.cluster }),
  };
}

function dbFindings(rule: Rule, ctx: RuleCtx, groups: ReadonlyMap<string, Group>): Finding[] {
  const out: Finding[] = [];
  for (const db of [...ctx.snapshot.byKind("rds.instance")].sort(byEid)) {
    const m = DbMaterial.safeParse(db.material);
    if (!m.success || m.data.PubliclyAccessible !== true) continue;
    const ids = [
      ...new Set(m.data.VpcSecurityGroups.flatMap((g) => (g.VpcSecurityGroupId_h ? [g.VpcSecurityGroupId_h] : []))),
    ];
    const found = ids.flatMap((id) => {
      const g = groups.get(scoped(db, id));
      return g === undefined ? [] : [g];
    });
    const missing = ids.length - found.length;
    const port = m.data.Endpoint?.Port;
    // The listener's own port when RDS names it; before it does (a database still creating), any database port.
    const reaches = (r: OpenRule): boolean =>
      port !== undefined ? covers(r, port) : [...DATABASE_PORTS].some((p) => covers(r, p));
    const opening = found.filter((g) => g.open.some(reaches));
    const dbFields: FieldPath[] = FIELDS.db.filter((f) => f !== "material.Endpoint.Port" || port !== undefined);
    const common: Facts = {
      publicly_accessible: true,
      ...(m.data.DBInstanceStatus === undefined ? {} : { db_status: m.data.DBInstanceStatus }),
      ...(m.data.Engine === undefined ? {} : { engine: m.data.Engine }),
      ...(port === undefined ? {} : { endpoint_port: port }),
      groups: ids.length,
      groups_missing: missing,
    };
    if (opening.length > 0) {
      const rules = opening.flatMap((g) => g.open.filter(reaches));
      const cited = [db, ...opening.map((g) => g.record)];
      const pbd = ctx.facts.ownership.publicByDesign(db);
      const graded = ctx.facts.grade({
        ruleId: rule.id,
        base: "high",
        ceiling: rule.band[1],
        band: rule.band,
        internet: ctx.facts.reach.internet(
          true,
          [...new Set(cited.map((r) => r.kind))].join("+"),
          db.observed_at,
          cited.map((r) => r.eid),
        ),
        basis: [pbd],
      });
      out.push(
        makeFinding(rule, ctx.clock, {
          conditionKeys: [CHECK.db_world_open, db.eid],
          mode: modeOf(ctx, cited),
          title: TITLES.db_world_open,
          ...scopeOf(db),
          resources: cited.map((r) => resourceOf(r)),
          evidence: [
            cite(db, dbFields),
            ...opening.map((g) => cite(g.record, ingressFields(g.open.filter(reaches), FIELDS.group))),
          ],
          facts: {
            check: CHECK.db_world_open,
            ...common,
            groups_open: opening.length,
            world_ipv4: rules.some((r) => r.v4),
            world_ipv6: rules.some((r) => r.v6),
            all_ports: rules.some((r) => r.all),
            public_by_design: isVerifiedTrue(pbd),
          },
          attack: { attck: ["T1190", "T1133"], sources: ["aws NW-01", "aws PS-09"] },
          exposure: graded.exposure,
          floor: graded.floor,
          ceiling: graded.ceiling,
        }),
      );
      continue;
    }
    // Proof or silence: groups that were read and admit nothing decide it only when every group was read.
    if (missing === 0) continue;
    const unobservedGraded = ctx.facts.grade({
      ruleId: rule.id,
      base: rule.band[0],
      ceiling: rule.band[1],
      band: rule.band,
      internet: ctx.facts.reach.unknownInternet("db_security_groups_missing", db.kind, db.observed_at, [db.eid]),
    });
    const f = makeFinding(rule, ctx.clock, {
      conditionKeys: [CHECK.db_groups_unobserved, db.eid],
      mode: "state",
      title: TITLES.db_groups_unobserved,
      ...scopeOf(db),
      resources: [resourceOf(db), ...found.map((g) => resourceOf(g.record))],
      evidence: [cite(db, dbFields), ...found.map((g) => cite(g.record, [...FIELDS.group]))],
      facts: { check: CHECK.db_groups_unobserved, ...common, decidable: false, collector: "ec2" },
      attack: { attck: ["T1190"], sources: ["aws NW-01"] },
      exposure: unobservedGraded.exposure,
      floor: unobservedGraded.floor,
      ceiling: unobservedGraded.ceiling,
      coverage_note: "ec2:DescribeSecurityGroups did not carry every group the publicly accessible database names",
    });
    out.push({ ...f, state: "UNOBSERVED" });
  }
  return out;
}

function cdnFinding(
  rule: Rule,
  ctx: RuleCtx,
  check: Exclude<Check, "db_world_open" | "db_groups_unobserved">,
  subject: EvidenceRecord,
  extra: readonly { record: EvidenceRecord; fields: readonly FieldPath[] }[],
  fields: readonly FieldPath[],
  facts: Facts,
): Finding {
  const cited = [subject, ...extra.map((e) => e.record)];
  const resources: FindingResource[] = cited.map((r) => resourceOf(r));
  const pbd = ctx.facts.ownership.publicByDesign(subject);
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: "high",
    ceiling: "high",
    band: rule.band,
    internet: ctx.facts.reach.internet(
      true,
      [...new Set(cited.map((r) => r.kind))].join("+"),
      subject.observed_at,
      cited.map((r) => r.eid),
    ),
    basis: [pbd, ctx.facts.environment.cdnDeclared()],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [check, subject.eid],
    mode: modeOf(ctx, cited),
    title: TITLES[check],
    ...scopeOf(subject),
    resources,
    evidence: [cite(subject, [...fields]), ...extra.map((e) => cite(e.record, [...e.fields]))],
    facts: {
      check,
      cdn_provider: ctx.policy.allowlists.cdn_provider,
      ...facts,
      public_by_design: isVerifiedTrue(pbd),
    },
    attack: { attck: ["T1190", "T1090"], sources: ["aws NW-06"] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
  });
}

const webPortsOf = (rules: readonly OpenRule[]): number[] =>
  [...WEB_PORTS].filter((p) => rules.some((r) => covers(r, p))).sort((a, b) => a - b);

function cdnFindings(rule: Rule, ctx: RuleCtx, groups: ReadonlyMap<string, Group>): Finding[] {
  if (!isVerifiedTrue(ctx.facts.environment.cdnDeclared())) return [];
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("ec2.instance")].sort(byEid)) {
    const m = InstanceMaterial.safeParse(record.material);
    if (!m.success || (m.data.PublicIpAddress_h === undefined && !m.data.has_public_ipv6)) continue;
    if (m.data.State?.Name !== undefined && m.data.State.Name !== "running") continue;
    const found = m.data.SecurityGroups.flatMap((g) => {
      const x = g.GroupId_h === undefined ? undefined : groups.get(scoped(record, g.GroupId_h));
      return x === undefined
        ? []
        : [{ ...x, open: x.open.filter((r) => m.data.PublicIpAddress_h !== undefined || r.v6) }];
    });
    const opening = found.filter((g) => webPortsOf(g.open).length > 0);
    if (opening.length === 0) continue; // a group the read never carried is V-014b's UNOBSERVED, not repeated here
    const rules = opening.flatMap((g) => g.open.filter((r) => webPortsOf([r]).length > 0));
    out.push(
      cdnFinding(
        rule,
        ctx,
        CHECK.cdn_bypass_instance,
        record,
        opening.map((g) => ({
          record: g.record,
          fields: ingressFields(
            g.open.filter((r) => webPortsOf([r]).length > 0),
            FIELDS.group,
          ),
        })),
        m.data.PublicIpAddress_h === undefined
          ? ["material.has_public_ipv6", ...FIELDS.instance.slice(1)]
          : FIELDS.instance,
        {
          web_ports: webPortsOf(rules).length,
          groups_open: opening.length,
          world_ipv4: rules.some((r) => r.v4),
          world_ipv6: rules.some((r) => r.v6),
          public_address: true,
        },
      ),
    );
  }
  for (const record of [...ctx.snapshot.byKind("k8s.service")].sort(byEid)) {
    const m = ServiceMaterial.safeParse(record.material);
    if (!m.success || m.data.is_self === true) continue;
    if (m.data.type !== "LoadBalancer" || m.data.lb_scheme !== "internet-facing") continue;
    const ranges = m.data.lb_source_ranges;
    if (!(ranges.length === 0 || ranges.includes(ANY_IPV4) || ranges.includes(ANY_IPV6))) continue;
    const web = [
      ...new Set(m.data.ports.flatMap((p) => (p.port !== undefined && WEB_PORTS.has(p.port) ? [p.port] : []))),
    ];
    if (web.length === 0) continue; // a non-web port is V-014b's finding
    out.push(
      cdnFinding(rule, ctx, CHECK.cdn_bypass_service, record, [], FIELDS.service, {
        web_ports: web.length,
        source_ranges: ranges.length,
        internet_facing: true,
      }),
    );
  }
  for (const record of [...ctx.snapshot.byKind("k8s.ingress")].sort(byEid)) {
    const m = IngressMaterial.safeParse(record.material);
    if (!m.success || m.data.is_self === true || m.data.alb_scheme !== "internet-facing") continue;
    const ranges = m.data.source_ranges ?? [];
    if (!(ranges.length === 0 || ranges.includes(ANY_IPV4) || ranges.includes(ANY_IPV6))) continue;
    out.push(
      cdnFinding(
        rule,
        ctx,
        CHECK.cdn_bypass_ingress,
        record,
        [],
        m.data.source_ranges === undefined ? ["material.alb_scheme"] : FIELDS.ingress,
        { source_ranges: ranges.length, internet_facing: true },
      ),
    );
  }
  return out;
}

export const V014: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Edge bypass and exposure",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "diff"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["rds.instance", "ec2.security_group", "ec2.instance", "k8s.service", "k8s.ingress"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-014/pos/public-database-open-on-its-port.json",
      "fixtures/rules/V-014/pos/database-groups-unobserved.json",
      "fixtures/rules/V-014/pos/origins-past-the-cdn.json",
    ],
    negative: ["fixtures/rules/V-014/neg/private-databases-and-no-cdn.json"],
    empty: ["fixtures/rules/V-014/empty/rds-receipt-failed.json"],
  },
  evaluate(ctx) {
    const groups = groupIndex(ctx);
    return gateChecks(V014, ctx, [...dbFindings(V014, ctx, groups), ...cdnFindings(V014, ctx, groups)]);
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
