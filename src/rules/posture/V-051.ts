import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding, Sev } from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import {
  type AnyVerifiedFact,
  type GradeStep,
  isVerified,
  isVerifiedTrue,
  unknown,
  type VerifiedFact,
  verified,
  verifiedValue,
} from "../facts/index.js";
import { factKey } from "../facts/scope.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { nodegroupJoinFields, nodegroupJoinNote, nodegroupJoinOf } from "./V-013a.js";
import { classesOf, GroupMaterial, openRules, type PortClass } from "./V-014b.js";

// V-051 Baseline posture checks: the high and critical controls of the two public AWS baselines that no other rule
// holds. Each finding is graded by reach: a resource that reaches the internet takes the internet modifier, and one
// in use sits a step above one nothing uses. A group takes the higher floor when a public instance or database uses
// it, never the modifier: V-014b and V-014 already file that instance or database at the reachable grade, so the
// group would be the same exposure counted twice. Inputs are booleans, enums, counts and keyed hashes; no name is read.
const RULE_ID = "V-051";
const VERSION = "1.0";
const SOURCES = ["CIS 1.14", "CIS 2.2.1", "CIS 2.3.2", "CIS 3.3", "CIS 3.6", "CIS 5.2", "CIS 5.3", "CIS 5.4"] as const;
export const ROTATE_DAYS = 90;

export const CHECK = {
  sg_all_world: "sg_all_world",
  sg_admin_world: "sg_admin_world",
  sg_database_world: "sg_database_world",
  sg_port_world: "sg_port_world",
  default_sg_open: "default_sg_open",
  instance_public_address: "instance_public_address",
  key_unrotated: "key_unrotated",
  kms_pending_deletion: "kms_pending_deletion",
  kms_rotation_off: "kms_rotation_off",
  rds_minor_upgrades_off: "rds_minor_upgrades_off",
  external_analyzer_missing: "external_analyzer_missing",
  config_scope_partial: "config_scope_partial",
  ebs_volume_unencrypted: "ebs_volume_unencrypted",
  ebs_default_unencrypted: "ebs_default_unencrypted",
} as const;
type Check = keyof typeof CHECK;

const NODE_PUBLIC_TITLE = "EKS node has a public address";

export const TITLES: Readonly<Record<Check, string>> = {
  sg_all_world: "Security group opens every port to the internet",
  sg_admin_world: "Security group opens a remote admin port to the internet",
  sg_database_world: "Security group opens a database port to the internet",
  sg_port_world: "Security group opens a non-web port to the internet",
  default_sg_open: "Default security group allows traffic",
  instance_public_address: "EC2 instance has a public address",
  key_unrotated: "Access key not rotated in 90 days",
  kms_pending_deletion: "Customer KMS key is scheduled for deletion",
  kms_rotation_off: "Customer KMS key does not rotate",
  rds_minor_upgrades_off: "Database instance does not take minor version upgrades",
  external_analyzer_missing: "No active external-access analyzer was listed",
  config_scope_partial: "AWS Config does not record every resource type",
  ebs_volume_unencrypted: "EBS volume is not encrypted",
  ebs_default_unencrypted: "EBS default encryption is off in the region",
};

const SG_NEEDS = ["ec2.security_group"] as const;
const SG_USERS = ["ec2.instance", "rds.instance", "ec2.eni"] as const;
const KEY_REACH = ["rds.instance", "ec2.volume"] as const;
const decl = (id: Check, needs: CheckDecl["needs"], optional?: CheckDecl["optional"]): CheckDecl => ({
  id,
  mode: "state",
  needs,
  ...(optional === undefined ? {} : { optional }),
  titles: [TITLES[id]],
});
const CHECKS: readonly CheckDecl[] = [
  decl("sg_all_world", SG_NEEDS, SG_USERS),
  decl("sg_admin_world", SG_NEEDS, SG_USERS),
  decl("sg_database_world", SG_NEEDS, SG_USERS),
  decl("sg_port_world", SG_NEEDS, SG_USERS),
  decl("default_sg_open", SG_NEEDS, SG_USERS),
  {
    ...decl("instance_public_address", ["ec2.instance"], ["eks.nodegroup"]),
    titles: [TITLES.instance_public_address, NODE_PUBLIC_TITLE],
  },
  decl("key_unrotated", ["iam.access_key"]),
  decl("kms_pending_deletion", ["kms.key"], KEY_REACH),
  decl("kms_rotation_off", ["kms.key"], KEY_REACH),
  decl("rds_minor_upgrades_off", ["rds.instance"]),
  decl("external_analyzer_missing", ["accessanalyzer.inventory"]),
  decl("config_scope_partial", ["config.recorder"]),
  decl("ebs_volume_unencrypted", ["ec2.volume"]),
  decl("ebs_default_unencrypted", ["ec2.ebs_defaults"], ["ec2.instance"]),
];

const SG_CHECK: Readonly<Record<PortClass, Check>> = {
  all: "sg_all_world",
  admin: "sg_admin_world",
  database: "sg_database_world",
  control_plane: "sg_port_world",
  other: "sg_port_world",
};
// Each class's floor on a group nothing public uses, and on one a public instance or database uses.
const SG_FLOOR: Readonly<Record<PortClass, readonly [Sev, Sev]>> = {
  all: ["medium", "high"],
  database: ["medium", "high"],
  admin: ["medium", "medium"],
  control_plane: ["medium", "medium"],
  other: ["low", "low"],
};
const SG_CEILING: Readonly<Record<Check, Sev>> = {
  sg_all_world: "critical",
  sg_database_world: "critical",
  sg_admin_world: "high",
  sg_port_world: "high",
  default_sg_open: "high",
  instance_public_address: "high",
  key_unrotated: "high",
  kms_pending_deletion: "critical",
  kms_rotation_off: "medium",
  rds_minor_upgrades_off: "high",
  external_analyzer_missing: "medium",
  config_scope_partial: "critical",
  ebs_volume_unencrypted: "medium",
  ebs_default_unencrypted: "medium",
};
const CLASS_ORDER: readonly PortClass[] = ["all", "database", "admin", "control_plane", "other"];

const Hashes = z.array(z.looseObject({ GroupId_h: KeyedHashSchema.optional() })).default([]);
const InstanceMaterial = z.looseObject({
  PublicIpAddress_h: KeyedHashSchema.optional(),
  has_public_ipv6: z.boolean().optional(),
  State: z.looseObject({ Name: z.string().optional() }).optional(),
  SecurityGroups: Hashes,
});
const DbMaterial = z.looseObject({
  DBInstanceStatus: z.string().optional(),
  Engine: z.string().optional(),
  PubliclyAccessible: z.boolean().optional(),
  AutoMinorVersionUpgrade: z.boolean().optional(),
  KmsKeyId_h: KeyedHashSchema.optional(),
  VpcSecurityGroups: z.array(z.looseObject({ VpcSecurityGroupId_h: KeyedHashSchema.optional() })).default([]),
});
const DefaultGroupMaterial = z.looseObject({
  GroupId_h: KeyedHashSchema.optional(),
  DefaultGroup: z.boolean().optional(),
  IpPermissions: z.array(z.unknown()).default([]),
  IpPermissionsEgress: z.array(z.unknown()).default([]),
});
const KeyMaterial = z.looseObject({ Status: z.string().optional(), CreateDate: z.string().optional() });
const KmsMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  KeyManager: z.string().optional(),
  KeySpec: z.string().optional(),
  KeyState: z.string().optional(),
  Origin: z.string().optional(),
  RotationEnabled: z.boolean().optional(),
  PendingDeletionWindowInDays: z.number().int().optional(),
  MultiRegionConfiguration: z.looseObject({ MultiRegionKeyType: z.string().optional() }).optional(),
});
const RecorderMaterial = z.looseObject({
  StatusRead: z.string().optional(),
  recording: z.boolean().optional(),
  recordingGroup: z
    .looseObject({
      allSupported: z.boolean().optional(),
      strategy: z.string().optional(),
      includeGlobalResourceTypes: z.boolean().optional(),
      exclusionsCount: z.number().int().optional(),
      exclusionsOtherCount: z.number().int().optional(),
    })
    .optional(),
});
const VolumeMaterial = z.looseObject({
  Encrypted: z.boolean().optional(),
  State: z.string().optional(),
});
const DefaultsMaterial = z.looseObject({ EbsEncryptionByDefault: z.boolean().optional() });

const GONE_INSTANCE: ReadonlySet<string> = new Set(["terminated", "shutting-down"]);
const GONE_VOLUME: ReadonlySet<string> = new Set(["deleting", "deleted", "error"]);
const PENDING_DELETION: ReadonlySet<string> = new Set(["PendingDeletion", "PendingReplicaDeletion"]);

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);
const sorted = (ctx: RuleCtx, kind: Parameters<RuleCtx["snapshot"]["byKind"]>[0]): EvidenceRecord[] =>
  [...ctx.snapshot.byKind(kind)].sort(byEid);

const USER_FIELDS: Readonly<Record<string, FieldPath[]>> = {
  "ec2.instance": ["material.PublicIpAddress_h", "material.has_public_ipv6", "material.SecurityGroups[].GroupId_h"],
  "rds.instance": ["material.PubliclyAccessible", "material.VpcSecurityGroups[].VpcSecurityGroupId_h"],
};

interface Spec {
  check: Check;
  record: EvidenceRecord;
  fields: FieldPath[];
  facts: Facts;
  floor: Sev;
  ceiling?: Sev;
  lower?: readonly GradeStep[];
  internet?: boolean;
  internetFact?: VerifiedFact<boolean>;
  basis?: readonly AnyVerifiedFact[];
  also?: readonly EvidenceRecord[];
  nodegroup?: EvidenceRecord;
  note?: string;
}

function finding(rule: Rule, ctx: RuleCtx, s: Spec): Finding {
  const r = s.record;
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: s.floor,
    ceiling: s.ceiling ?? SG_CEILING[s.check],
    band: rule.band,
    ...(s.lower === undefined ? {} : { lower: s.lower }),
    internet: s.internetFact ?? ctx.facts.reach.internet(s.internet === true, r.kind, r.observed_at, [r.eid]),
    ...(s.basis === undefined ? {} : { basis: s.basis }),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[s.check], r.eid],
    mode: "state",
    title: s.nodegroup === undefined ? TITLES[s.check] : NODE_PUBLIC_TITLE,
    account: r.source.account,
    region: r.source.region,
    resources: [resourceOf(r), ...(s.nodegroup === undefined ? [] : [resourceOf(s.nodegroup)])],
    evidence: [
      cite(r, s.fields),
      ...(s.also ?? []).map((a) => cite(a, USER_FIELDS[a.kind] ?? [])),
      ...(s.nodegroup === undefined ? [] : [cite(s.nodegroup, [nodegroupJoinFields(r)[1]])]),
    ],
    facts: { check: CHECK[s.check], ...s.facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(s.note === undefined ? {} : { coverage_note: s.note }),
  });
}

const RULE_FIELDS: FieldPath[] = [
  "material.IpPermissions[].IpProtocol",
  "material.IpPermissions[].FromPort",
  "material.IpPermissions[].ToPort",
  "material.IpPermissions[].IpRanges[].CidrIp",
  "material.IpPermissions[].Ipv6Ranges[].CidrIpv6",
];
const MAX_CITED_USERS = 5;
const SG_USERS_UNREAD_NOTE = "Security group users could not be verified from the available inventory";

function groups(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const interfaces = new Map<string, Set<string> | null>();
  for (const n of sorted(ctx, "ec2.eni")) {
    const scope = `${n.source.account}/${n.source.region}`;
    const groups = z.array(z.looseObject({ GroupId_h: KeyedHashSchema })).safeParse(n.material.Groups);
    if (
      n.source.api !== "ec2:DescribeNetworkInterfaces" ||
      n.source.request.Scope !== "all_interfaces" ||
      !groups.success ||
      !isVerifiedTrue(ctx.facts.environment.evidenceUsable(n))
    ) {
      interfaces.set(scope, null);
      continue;
    }
    const seen = interfaces.get(scope);
    if (seen === null) continue;
    const ids = seen ?? new Set<string>();
    for (const group of groups.data) ids.add(group.GroupId_h);
    interfaces.set(scope, ids);
  }
  for (const g of sorted(ctx, "ec2.security_group")) {
    if (!isVerifiedTrue(ctx.facts.environment.evidenceUsable(g))) continue;
    const m = GroupMaterial.safeParse(g.material);
    const d = DefaultGroupMaterial.safeParse(g.material);
    if (!m.success || !d.success) continue;
    const sgUsersFact = ctx.facts.use.securityGroupUsers(g.source.account, g.source.region, d.data.GroupId_h);
    const sgKnown = isVerified(sgUsersFact);
    const u = verifiedValue(sgUsersFact) ?? sgUsersFact.partial;
    const reach = u?.publicUsers ?? [];
    const instances = u?.instances.length ?? 0;
    const databases = u?.databases ?? 0;
    const links = interfaces.get(`${g.source.account}/${g.source.region}`);
    const unused =
      sgKnown &&
      instances === 0 &&
      databases === 0 &&
      links != null &&
      d.data.GroupId_h !== undefined &&
      !links.has(d.data.GroupId_h) &&
      ctx.coverage.needStatus("ec2.eni", { account: g.source.account, region: g.source.region }) === "OK" &&
      !ctx.coverage.declaredUnread("ec2.eni", { account: g.source.account, region: g.source.region });
    const users: Facts = sgKnown
      ? { instances, databases, public_users: reach.length }
      : {
          instances_at_least: instances,
          databases_at_least: databases,
          public_users_at_least: reach.length,
        };
    const note = sgUsersFact.unread
      ? `${SG_USERS_UNREAD_NOTE}. Unread: ${sgUsersFact.unread.join(", ")}.`
      : "Security group identifier was unread";
    const also = reach.slice(0, MAX_CITED_USERS);
    // A group every public user of which the policy lists as public by design takes the quiet floor: the step the
    // listing takes off the instance (V-014b's modifier) is the step reach put on the group. Calibration's -1 cannot
    // pass the floor, so the fact alone would leave the group where it was.
    const pbdFacts = reach.map((r) => ctx.facts.ownership.publicByDesign(r));
    const byDesign = sgKnown && reach.length > 0 && pbdFacts.every((f) => isVerifiedTrue(f));
    const quietFact = sgKnown
      ? verified("use", "sg_no_public_users", reach.length === 0 || byDesign, sgUsersFact.provenance)
      : unknown("use", "sg_no_public_users", sgUsersFact.reason, sgUsersFact.provenance);
    const rules = openRules(m.data);
    const seen = new Map<Check, PortClass>();
    for (const cls of CLASS_ORDER) {
      if (!rules.some((r) => classesOf(r).has(cls))) continue;
      const check = SG_CHECK[cls];
      if (!seen.has(check)) seen.set(check, cls);
    }
    for (const [check, cls] of seen) {
      const inClass = rules.filter((r) => classesOf(r).has(cls));
      const [quiet, loud] = SG_FLOOR[cls];
      out.push(
        finding(rule, ctx, {
          check,
          record: g,
          fields: [...RULE_FIELDS, "material.GroupId_h"],
          facts: {
            port_class: cls,
            ipv4: inClass.some((r) => r.v4),
            ipv6: inClass.some((r) => r.v6),
            ...users,
            public_by_design: byDesign,
            ...(unused ? { interfaces: 0, lowered_by: "no_interface_users" } : {}),
          },
          floor: loud,
          lower: [
            { when: quietFact, to: quiet },
            ...(unused
              ? [{ when: verified("use", "no_interface_users", true, sgUsersFact.provenance), to: "low" as const }]
              : []),
          ],
          internet: false,
          basis: [sgUsersFact, ...pbdFacts],
          also,
          ...(unused
            ? { note: "Lower grade because no network interface, instance or database uses this group." }
            : sgKnown
              ? {}
              : { note }),
        }),
      );
    }
    if (d.data.DefaultGroup === true) {
      const inbound = d.data.IpPermissions.length;
      const outbound = d.data.IpPermissionsEgress.length;
      if (inbound + outbound > 0) {
        const noUsersFact = sgKnown
          ? verified("use", "sg_no_ec2_or_rds_users", instances + databases === 0, sgUsersFact.provenance)
          : unknown("use", "sg_no_ec2_or_rds_users", sgUsersFact.reason, sgUsersFact.provenance);
        out.push(
          finding(rule, ctx, {
            check: "default_sg_open",
            record: g,
            fields: [
              "material.DefaultGroup",
              "material.IpPermissions[].IpProtocol",
              "material.IpPermissionsEgress[].IpProtocol",
            ],
            facts: { inbound_rules: inbound, outbound_rules: outbound, ...users },
            floor: "medium",
            lower: [{ when: noUsersFact, to: "low" }],
            basis: [sgUsersFact],
            ...(sgKnown ? {} : { note }),
          }),
        );
      }
    }
  }
  return out;
}

function instances(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const joinOf = nodegroupJoinOf(ctx);
  for (const r of sorted(ctx, "ec2.instance")) {
    const m = InstanceMaterial.safeParse(r.material);
    if (
      !m.success ||
      GONE_INSTANCE.has(m.data.State?.Name ?? "") ||
      (m.data.PublicIpAddress_h === undefined && !m.data.has_public_ipv6)
    )
      continue;
    const { nodegroup, join } = joinOf(r);
    const note = nodegroupJoinNote(r, join);
    const pbd = ctx.facts.ownership.publicByDesign(r);
    out.push(
      finding(rule, ctx, {
        check: "instance_public_address",
        record: r,
        fields: [
          m.data.PublicIpAddress_h === undefined ? "material.has_public_ipv6" : "material.PublicIpAddress_h",
          "material.State.Name",
          ...(nodegroup ? [nodegroupJoinFields(r)[0]] : []),
        ],
        ...(nodegroup === undefined ? {} : { nodegroup }),
        ...(note === undefined ? {} : { note }),
        facts: { public_by_design: isVerifiedTrue(pbd), nodegroup_join: join },
        floor: "low",
        internet: true,
        basis: [pbd],
      }),
    );
  }
  return out;
}

function emberEids(ctx: RuleCtx, kind: "access_key" | "kms_key"): Set<string> {
  return new Set((ctx.embers?.state ?? []).filter((e) => e.kind === kind).map((e) => e.eid));
}

function keys(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const embers = emberEids(ctx, "access_key");
  for (const r of sorted(ctx, "iam.access_key")) {
    const m = KeyMaterial.safeParse(r.material);
    if (!m.success || m.data.Status !== "Active" || embers.has(r.eid) || m.data.CreateDate === undefined) continue;
    const ageFact = ctx.facts.use.ageDays(m.data.CreateDate);
    const age = verifiedValue(ageFact);
    if (age === undefined || age < ROTATE_DAYS) continue;
    out.push(
      finding(rule, ctx, {
        check: "key_unrotated",
        record: r,
        fields: ["material.Status", "material.CreateDate"],
        facts: { age_days: age },
        floor: "medium",
        basis: [ageFact],
      }),
    );
  }
  return out;
}

function kms(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const embers = emberEids(ctx, "kms_key");
  for (const r of sorted(ctx, "kms.key")) {
    const m = KmsMaterial.safeParse(r.material);
    if (!m.success || m.data.KeyManager !== "CUSTOMER" || embers.has(r.eid)) continue;
    const inUseFact = ctx.facts.use.kmsKeyInUseByStorage(m.data.Arn_h, r.source.account, r.source.region);
    const inUse = verifiedValue(inUseFact, "unknown" as const);
    if (PENDING_DELETION.has(m.data.KeyState ?? "")) {
      const noReference = isVerifiedTrue(inUseFact.noRegionalReferences);
      out.push(
        finding(rule, ctx, {
          check: "kms_pending_deletion",
          record: r,
          fields: ["material.KeyManager", "material.KeyState", "material.PendingDeletionWindowInDays"],
          facts: {
            in_use: inUse,
            window_days: m.data.PendingDeletionWindowInDays ?? -1,
            ...(noReference ? { regional_storage_references: 0, lowered_by: "no_regional_storage_references" } : {}),
          },
          floor: "high",
          lower: inUseFact.noRegionalReferences ? [{ when: inUseFact.noRegionalReferences, to: "medium" }] : [],
          ...(noReference
            ? {
                note: "Lower grade because no regional volume or database references this key. Other uses remain unknown.",
              }
            : {}),
          ceiling: inUse === true ? SG_CEILING.kms_pending_deletion : "high",
          basis: [inUseFact],
        }),
      );
      continue;
    }
    // A replica takes its rotation from the primary, which carries the finding; the replica's fix cannot be applied.
    const rotatable =
      m.data.KeySpec === "SYMMETRIC_DEFAULT" &&
      m.data.Origin === "AWS_KMS" &&
      m.data.MultiRegionConfiguration?.MultiRegionKeyType !== "REPLICA";
    if (rotatable && m.data.KeyState === "Enabled" && m.data.RotationEnabled === false)
      out.push(
        finding(rule, ctx, {
          check: "kms_rotation_off",
          record: r,
          fields: ["material.KeyManager", "material.KeySpec", "material.Origin", "material.RotationEnabled"],
          facts: { in_use: inUse },
          floor: "medium",
          basis: [inUseFact],
        }),
      );
  }
  return out;
}

function databases(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const r of sorted(ctx, "rds.instance")) {
    const m = DbMaterial.safeParse(r.material);
    if (!m.success || m.data.DBInstanceStatus === "deleting" || m.data.AutoMinorVersionUpgrade !== false) continue;
    // RDS Custom requires minor upgrades off: the owner patches the host.
    if (m.data.Engine?.startsWith("custom-") === true) continue;
    const exposed = m.data.PubliclyAccessible === true;
    out.push(
      finding(rule, ctx, {
        check: "rds_minor_upgrades_off",
        record: r,
        fields: ["material.AutoMinorVersionUpgrade", "material.Engine", "material.PubliclyAccessible"],
        facts: { publicly_accessible: exposed },
        floor: "medium",
        internet: exposed,
      }),
    );
  }
  return out;
}

// AWS advises recording the four global IAM types (user, group, role, policy) in one region and excluding them in
// every other, so excluding them is partial scope only when no recorder of the account records them. A recorder read
// before the collector split its exclusions has no `exclusionsOtherCount`: every exclusion of it counts as other.
type Recorder = z.infer<typeof RecorderMaterial>;
type Group = Recorder["recordingGroup"];
const live = (m: Recorder): boolean => m.StatusRead === "present" && m.recording === true;
const excludes = (g: Group): boolean => g?.strategy === "EXCLUSION_BY_RESOURCE_TYPES";
const otherExcluded = (g: Group): number => (excludes(g) ? (g?.exclusionsOtherCount ?? g?.exclusionsCount ?? 0) : 0);
const iamExcluded = (g: Group): number => (excludes(g) ? (g?.exclusionsCount ?? 0) - otherExcluded(g) : 0);
// Whether a recorder records the global IAM types: every type with the global ones, or an exclusion list that keeps
// them. An inclusion list is a count of types, so it is not taken to record them.
function recordsIam(g: Group): boolean {
  if (g === undefined) return false;
  if (excludes(g)) return g.exclusionsOtherCount !== undefined && iamExcluded(g) === 0;
  return g.allSupported === true && g.includeGlobalResourceTypes !== false;
}

function recorders(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const recs: { r: EvidenceRecord; m: Recorder }[] = [];
  for (const r of sorted(ctx, "config.recorder")) {
    const m = RecorderMaterial.safeParse(r.material);
    if (m.success && live(m.data)) recs.push({ r, m: m.data });
  }
  const iamHome = new Set(recs.filter((x) => recordsIam(x.m.recordingGroup)).map((x) => x.r.source.account));
  for (const { r, m } of recs) {
    const g = m.recordingGroup;
    const other = otherExcluded(g);
    const iam = iamExcluded(g);
    const iamNowhere = iam > 0 && !iamHome.has(r.source.account);
    const partial = excludes(g) ? other > 0 || iamNowhere : g?.allSupported === false;
    if (!partial) continue;
    out.push(
      finding(rule, ctx, {
        check: "config_scope_partial",
        record: r,
        fields: [
          "material.recordingGroup.allSupported",
          "material.recordingGroup.strategy",
          "material.recordingGroup.exclusionsCount",
          "material.recordingGroup.exclusionsOtherCount",
        ],
        facts: {
          all_supported: g?.allSupported === true,
          exclusions: g?.exclusionsCount ?? 0,
          exclusions_other: other,
          iam_recorded_elsewhere: iam > 0 && !iamNowhere,
        },
        floor: "medium",
      }),
    );
  }
  return out;
}

function analyzers(rule: Rule, ctx: RuleCtx): Finding[] {
  const scopes = new Map<string, EvidenceRecord[]>();
  for (const row of sorted(ctx, "accessanalyzer.inventory")) {
    const key = factKey("accessanalyzer.inventory", row.source.account, row.source.region, "");
    const rows = scopes.get(key) ?? [];
    rows.push(row);
    scopes.set(key, rows);
  }
  const out: Finding[] = [];
  for (const rows of scopes.values()) {
    const first = rows.find((row) => row.source.page === 1);
    const terminal = rows.find((row) => row.material.complete === true);
    if (
      !first ||
      !terminal ||
      rows.length !== terminal.source.page ||
      new Set(rows.map((row) => row.source.page)).size !== rows.length ||
      rows.some(
        (row) =>
          row.source.page > terminal.source.page ||
          row.material.classified !== true ||
          row.material.active_external !== 0,
      )
    )
      continue;
    const { account, region } = terminal.source;
    const scope = { account, region };
    const statusFact = ctx.facts.environment.scopeNeedStatus(terminal.kind, scope);
    if (verifiedValue(statusFact) !== "OK" || ctx.coverage.declaredUnread(terminal.kind, scope)) continue;
    out.push(
      finding(rule, ctx, {
        check: "external_analyzer_missing",
        record: first,
        also: rows.filter((row) => row !== first),
        fields: ["material.active_external", "material.complete", "material.classified"],
        facts: { pages_read: rows.length },
        floor: "medium",
        basis: [statusFact],
      }),
    );
  }
  return out;
}

function volumes(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const r of sorted(ctx, "ec2.volume")) {
    const m = VolumeMaterial.safeParse(r.material);
    if (!m.success || m.data.Encrypted !== false || GONE_VOLUME.has(m.data.State ?? "")) continue;
    const attachedFact = ctx.facts.use.volumeAttached(r);
    const attached = isVerifiedTrue(attachedFact);
    out.push(
      finding(rule, ctx, {
        check: "ebs_volume_unencrypted",
        record: r,
        fields: ["material.Encrypted", "material.Attachments[].InstanceId_h"],
        facts: attachedFact.status === "verified" ? { attached } : {},
        floor: "medium",
        lower: [
          {
            when:
              attachedFact.status === "verified"
                ? verified("use", "volume_unattached", !attachedFact.value, attachedFact.provenance)
                : attachedFact,
            to: "low",
          },
        ],
        ...(attachedFact.status === "unknown" ? { note: "Volume attachments were not read" } : {}),
      }),
    );
  }
  for (const r of sorted(ctx, "ec2.ebs_defaults")) {
    const m = DefaultsMaterial.safeParse(r.material);
    if (!m.success || m.data.EbsEncryptionByDefault !== false) continue;
    const countFact = ctx.facts.environment.liveInstanceCount(r.source.account, r.source.region);
    out.push(
      finding(rule, ctx, {
        check: "ebs_default_unencrypted",
        record: r,
        fields: ["material.EbsEncryptionByDefault"],
        facts: countFact.complete ? { instances: countFact.atLeast } : { instances_at_least: countFact.atLeast },
        floor: countFact.complete && countFact.atLeast === 0 ? "low" : "medium",
        ...(countFact.complete
          ? {}
          : { note: "EC2 inventory was not read completely. The instance count is a lower bound." }),
        basis: [countFact],
      }),
    );
  }
  return out;
}

export const V051: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Baseline posture checks",
  titles: [...Object.values(TITLES), NODE_PUBLIC_TITLE],
  pack: "core",
  mode: ["state"],
  band: ["low", "critical"],
  sources: [...SOURCES],
  needs: [
    "ec2.security_group",
    "ec2.instance",
    "iam.access_key",
    "kms.key",
    "rds.instance",
    "config.recorder",
    "accessanalyzer.inventory",
    "ec2.volume",
    "ec2.ebs_defaults",
  ],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-29",
  fixtures: {
    positive: [
      "fixtures/rules/V-051/pos/groups-open-to-the-world.json",
      "fixtures/rules/V-051/pos/keys-databases-and-recorders.json",
      "fixtures/rules/V-051/pos/volumes-and-defaults.json",
    ],
    negative: ["fixtures/rules/V-051/neg/hardened-estate.json"],
    empty: ["fixtures/rules/V-051/empty/receipts-failed.json"],
  },
  evaluate(ctx) {
    return [
      ...groups(V051, ctx),
      ...instances(V051, ctx),
      ...keys(V051, ctx),
      ...kms(V051, ctx),
      ...databases(V051, ctx),
      ...recorders(V051, ctx),
      ...analyzers(V051, ctx),
      ...volumes(V051, ctx),
    ];
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
