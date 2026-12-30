import type { AccountId, EvidenceCitation, EvidenceRecord, Facts, FieldPath, Finding } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { isChangeRecord } from "../change-records.js";
import { isVerified, unknown, verified } from "../facts/index.js";
import { ADMIN_KEY_MFA, ADMIN_KEY_MFA_TITLE, adminKeyPosture } from "../iam/key-posture.js";
import {
  administratorGrants,
  COMBO_KEYS,
  type Doc,
  defaultDocument,
  ESCALATION_REACH,
  escalationGrants,
  type IamIndex,
  KMS_REACH,
  type Principal,
  type Profile,
  profileOf,
  READ_REACH,
  type Reach,
  sameAccountRootTrust,
  unscopedServiceGrants,
  widestReach,
} from "../iam/privilege.js";
import type { Rule, RuleCtx } from "../types.js";
import { deployServiceTrust } from "./V-010.context.js";

export { STALE_DAYS } from "../iam/privilege.js";

// V-010 Standing admin / privesc (aws ID-15, CP-05 partial; CIS 1.15; H6). State rule over the iam and eks kinds.
const RULE_ID = "V-010";
const VERSION = "1.0";
const SOURCES = ["aws ID-15", "aws CP-05", "CIS 1.15", "H6"] as const;

const GROUP_MARKER_CITATIONS = 25;
const GROUPS_NOTE = "group-inherited grants unobserved (an iam.group record was not read this run)";
// A change record (rules/change-records.ts) holds the principal's attached policies and inline policy names only.
export const CHANGE_RECORD_NOTE = "read after the change: inline policy bodies and the credential report not read";
// The finding schema caps a coverage note at 200 characters.
const NOTE_MAX = 200;
export const MORE_GAPS = "more gaps not listed";

export const CODES = [
  "WILDCARD_ADMIN",
  "NOTACTION_ADMIN",
  "ADMIN_MANAGED",
  "ACCOUNT_ROOT_ADMIN",
  "PRIVESC",
  "KMS_STAR",
  "WORKLOAD_READ",
  "GROUP_GRANTS_UNOBSERVED",
] as const;
export type Code = (typeof CODES)[number];

export const TITLES: Readonly<Record<Code, string>> = {
  WILDCARD_ADMIN: "Standing admin: Allow on any action and any resource without a restricting condition",
  NOTACTION_ADMIN: "Standing admin: Allow NotAction on Resource * leaves IAM open",
  ADMIN_MANAGED: "Administrator-equivalent AWS-managed policy on a service principal",
  ACCOUNT_ROOT_ADMIN: "Role with broad permissions trusts its own account root",
  PRIVESC: "IAM privilege-escalation actions allowed on Resource *",
  KMS_STAR: "kms:* allowed on Resource *",
  WORKLOAD_READ: "Workload principal reads secrets, objects or roles on Resource *",
  GROUP_GRANTS_UNOBSERVED: "Group-inherited grants not evaluated: a group record was not read this run",
};

// The same clauses where the grant names its resources, or a Deny or a boundary leaves some: every one of a kind, or the
// principal's own record.
export const NARROWER_TITLES: Readonly<Partial<Record<Code, Partial<Record<Reach, string>>>>> = {
  PRIVESC: {
    kind: "IAM privilege-escalation actions allowed on every resource of a kind",
    self: "IAM privilege-escalation actions allowed on the principal itself",
  },
  KMS_STAR: { kind: "kms:* allowed on every key" },
  WORKLOAD_READ: { kind: "Workload principal reads or assumes every secret or role" },
};

// Deterministic reach score for ordering and the model's within-band ranking; never a severity input.
function blastRadius(p: Principal, pr: Profile): number {
  let score = 0;
  if (pr.wildcard_admin.length + pr.notaction_admin.length + pr.admin_managed.length > 0) score += 100;
  if (pr.iam_all.length > 0) score += 60;
  if (pr.pass_role.length > 0) score += 25;
  for (const k of COMBO_KEYS) if (pr.combos[k].length > 0) score += 5;
  if (pr.pass_role.length > 0 && pr.create_function.length > 0) score += 10;
  if (pr.pass_role.length > 0 && pr.run_instances.length > 0) score += 10;
  if (pr.kms_star.length > 0) score += 30;
  if (pr.secret_read.length > 0) score += 30;
  if (pr.s3_get.length > 0) score += 20;
  if (pr.sts_assume.length > 0) score += 25;
  if (p.boundary !== "resolved") score += 10;
  if (p.shape === "service") score += 10;
  if (p.facts.external_trust === true) score += 10;
  if (typeof p.facts.active_keys === "number" && p.facts.active_keys > 0) score += 5;
  if (p.facts.console === true && p.facts.mfa !== true) score += 5;
  return score;
}

function coverageNote(p: Principal): string | undefined {
  const parts: string[] = [];
  if (isChangeRecord(p.record)) parts.push(CHANGE_RECORD_NOTE);
  if (p.unresolved > 0) parts.push("attached policy document not in snapshot");
  if (p.boundary === "unresolved") parts.push("permissions boundary document not in snapshot");
  if (p.groupsUnobserved > 0) parts.push(GROUPS_NOTE);
  if (p.kind === "role" && p.facts.eks_observed !== true) parts.push("eks joins incomplete");
  // Parts past the cap are left off, in this order of weight, and the note says some were; only a change record's note
  // can push the join past it.
  if (parts.join("; ").length <= NOTE_MAX) return parts.length === 0 ? undefined : parts.join("; ");
  while (parts.length > 1 && [...parts, MORE_GAPS].join("; ").length > NOTE_MAX) parts.pop();
  return [...parts, MORE_GAPS].join("; ");
}

function grantCounts(docs: readonly Doc[]): Facts {
  const distinct = new Set(docs);
  return {
    granting_documents: distinct.size,
    inline_grants: [...distinct].filter((d) => d.origin === "inline").length,
    customer_grants: [...distinct].filter((d) => d.origin === "customer").length,
    aws_managed_grants: [...distinct].filter((d) => d.origin === "aws").length,
    // Held through a group rather than on the principal; each is also counted under its origin above.
    group_grants: [...distinct].filter((d) => d.via !== undefined).length,
  };
}

function citations(p: Principal, docs: readonly Doc[]): { evidence: EvidenceCitation[]; records: EvidenceRecord[] } {
  const own = { record: p.record, fields: new Set<FieldPath>(p.fields) };
  const byEid = new Map<string, { record: EvidenceRecord; fields: Set<FieldPath> }>([[p.record.eid, own]]);
  const add = (record: EvidenceRecord, fields: readonly FieldPath[]): void => {
    const entry = byEid.get(record.eid);
    if (entry === undefined) byEid.set(record.eid, { record, fields: new Set(fields) });
    else for (const f of fields) entry.fields.add(f);
  };
  for (const d of docs) {
    add(d.record, d.fields);
    if (d.via !== undefined) add(d.via.record, d.via.fields);
  }
  for (const j of p.joins) add(j.record, j.fields);
  if (p.boundaryRecord !== undefined) {
    const found = defaultDocument(p.boundaryRecord);
    add(p.boundaryRecord, found === null ? [] : found.fields);
  }
  // The principal comes first (the fingerprint keys on evidence[0]); everything else sorts by eid.
  const rest = [...byEid.values()].filter((e) => e !== own).sort((a, b) => (a.record.eid < b.record.eid ? -1 : 1));
  const ordered = [own, ...rest];
  return {
    evidence: ordered.map((e) => cite(e.record, [...e.fields].sort())),
    records: ordered.map((e) => e.record),
  };
}

// An AWS-managed admin policy is reported on two kinds of principal, and one title must not name both: "on a service
// principal or one without recent use".
export const ADMIN_MANAGED_IDLE = "Administrator-equivalent AWS-managed policy on a principal without recent use";
const ADMIN_MANAGED_KEY = "Active access key inherits an administrator-equivalent group grant";
function titleOf(code: Code, p: Principal, reach: unknown): string {
  if (code === "ADMIN_MANAGED" && p.shape !== "service") {
    if (p.lastUse === "recent" && Number(p.facts.active_keys) > 0) return ADMIN_MANAGED_KEY;
    return ADMIN_MANAGED_IDLE;
  }
  return NARROWER_TITLES[code]?.[reach as Reach] ?? TITLES[code];
}

function build(rule: Rule, ctx: RuleCtx, p: Principal, code: Code, docs: readonly Doc[], extra: Facts): Finding {
  const { evidence, records } = citations(p, docs);
  const facts: Facts = {
    code,
    principal: p.kind,
    shape: p.shape,
    last_use: p.lastUse,
    ...(p.lastUsedDays !== undefined ? { last_used_days: p.lastUsedDays } : {}),
    ...p.facts,
    ...grantCounts(docs),
    unresolved_attachments: p.unresolved,
    boundary: p.boundary !== "none",
    boundary_unresolved: p.boundary === "unresolved",
    conditioned_statements: p.conditioned,
    vacuous_conditions: p.vacuous,
    // The trust beside the grant on every role's row, so an admin grant and who can take it read together.
    ...(p.kind === "role" ? { account_root_trust: sameAccountRootTrust(p) ?? "none" } : {}),
    ...extra,
  };
  const note = coverageNote(p);
  const rootNote = code === "ACCOUNT_ROOT_ADMIN";
  // A deployment tool's default execution role (V-010.context.ts): reported, one grade lower, the input named.
  const deployRole = code === "ADMIN_MANAGED" && p.shape === "service" && deployServiceTrust(p.record);
  if (deployRole) facts.lowered_by = "deploy_service_trust";
  const severity = rootNote ? "low" : deployRole || facts.conditioned_privesc === true ? "medium" : "high";
  const prov = {
    source: p.record.kind,
    kind: "evidence" as const,
    observed_at: p.record.observed_at,
    refs: [p.record.eid],
  };
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: severity,
    ceiling: severity,
    band: rule.band,
    externalPrincipal: ctx.facts.reach.externalPrincipal(
      p.facts.external_trust === true,
      p.record.kind,
      p.record.observed_at,
      [p.record.eid],
    ),
    basis: [
      verified("reach", "standing_privilege_clause", code, prov),
      verified("use", "principal_last_use", p.lastUse, prov),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [p.record.eid, `clause:${code}`],
    mode: "state",
    title: titleOf(code, p, facts.grant_reach),
    account: p.record.source.account,
    region: "global",
    resources: records.map(resourceOf),
    evidence,
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: rootNote ? [] : ["T1078.004", "T1098.003"], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(note !== undefined ? { coverage_note: note } : {}),
  });
}

// Stated only where what is left of the grant is not on every resource.
const reachFact = (reach: Reach): Facts => (reach === "all" ? {} : { grant_reach: reach });

function principalFindings(rule: Rule, ctx: RuleCtx, p: Principal): Finding[] {
  const pr = profileOf(p);
  const admin = pr.admin_managed;
  const radius: Facts = { blast_radius: blastRadius(p, pr) };
  const out: Finding[] = [];
  if (pr.wildcard_admin.length > 0) out.push(build(rule, ctx, p, "WILDCARD_ADMIN", pr.wildcard_admin, radius));
  if (pr.notaction_admin.length > 0) out.push(build(rule, ctx, p, "NOTACTION_ADMIN", pr.notaction_admin, radius));
  if (admin.length > 0) {
    out.push(build(rule, ctx, p, "ADMIN_MANAGED", admin, { ...radius, admin_by_arn: admin.some((d) => d.by_arn) }));
  }
  const docs = escalationGrants(pr);
  if (docs.length > 0) {
    const passRole = pr.pass_role.length > 0;
    const facts: Facts = {
      ...radius,
      pass_role: passRole,
      iam_all: pr.iam_all.length > 0,
      pass_role_create_function: passRole && pr.create_function.length > 0,
      pass_role_run_instances: passRole && pr.run_instances.length > 0,
      combo_actions: COMBO_KEYS.filter((k) => pr.combos[k].length > 0).length,
      ...(pr.guard_removal.length > 0 ? { guard_removal: true } : reachFact(widestReach(pr, ESCALATION_REACH))),
    };
    for (const k of COMBO_KEYS) facts[k] = pr.combos[k].length > 0;
    if (facts.pass_role_create_function === true) docs.push(...pr.create_function);
    if (facts.pass_role_run_instances === true) docs.push(...pr.run_instances);
    out.push(build(rule, ctx, p, "PRIVESC", docs, facts));
  } else if (pr.conditioned_privesc.length > 0) {
    out.push(build(rule, ctx, p, "PRIVESC", pr.conditioned_privesc, { ...radius, conditioned_privesc: true }));
  }
  if (pr.kms_star.length > 0)
    out.push(build(rule, ctx, p, "KMS_STAR", pr.kms_star, { ...radius, ...reachFact(widestReach(pr, KMS_REACH)) }));
  if (p.shape === "service" && pr.secret_read.length + pr.s3_get.length + pr.sts_assume.length > 0) {
    out.push(
      build(rule, ctx, p, "WORKLOAD_READ", [...pr.secret_read, ...pr.s3_get, ...pr.sts_assume], {
        ...radius,
        ...reachFact(widestReach(pr, READ_REACH)),
        secret_read: pr.secret_read.length > 0,
        s3_get_object: pr.s3_get.length > 0,
        sts_assume_role: pr.sts_assume.length > 0,
      }),
    );
  }
  const root = sameAccountRootTrust(p);
  if (out.length === 0 && root !== null && p.boundary !== "unresolved") {
    const full = profileOf(p, "all");
    const broad = [...administratorGrants(full), ...unscopedServiceGrants(p)];
    if (broad.length > 0) out.push(build(rule, ctx, p, "ACCOUNT_ROOT_ADMIN", broad, { account_root_trust: root }));
  }
  return out;
}

function keyPostureFinding(rule: Rule, ctx: RuleCtx, p: Principal, index: IamIndex): Finding[] {
  const posture = adminKeyPosture(ctx, p, index);
  if (posture === null) return [];
  const { facts, refs, high } = posture;
  const byEid = new Map<EvidenceRecord["eid"], { record: EvidenceRecord; fields: Set<FieldPath> }>();
  for (const { record, fields } of [{ record: p.record, fields: p.fields }, ...refs]) {
    const entry = byEid.get(record.eid) ?? { record, fields: new Set<FieldPath>() };
    for (const field of fields) entry.fields.add(field);
    byEid.set(record.eid, entry);
  }
  const cited = [...byEid.values()];
  const grade = ctx.facts.grade({
    ruleId: rule.id,
    base: high ? "high" : "info",
    ceiling: high ? "high" : "info",
    band: rule.band,
    basis: [
      verified("reach", "iam_key_admin_grant_observed", facts.grant_observed === true, {
        source: p.record.kind,
        kind: "evidence",
        observed_at: p.record.observed_at,
        refs: cited.map(({ record }) => record.eid),
      }),
    ],
  });
  const result = makeFinding(rule, ctx.clock, {
    conditionKeys: [p.record.eid, `clause:${ADMIN_KEY_MFA}`],
    mode: "state",
    title: ADMIN_KEY_MFA_TITLE,
    account: p.record.source.account,
    region: "global",
    resources: [resourceOf(p.record)],
    evidence: cited.map(({ record, fields }) => cite(record, [...fields].sort())),
    facts: { code: ADMIN_KEY_MFA, condition: true, collector: "iam", ...facts },
    floor: grade.floor,
    ceiling: grade.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: grade.exposure,
  });
  return [posture.unobserved ? { ...result, state: "UNOBSERVED" } : result];
}

// Users in a group whose iam.group record this run does not hold (GAAD cut short of it, or a scope no usable receipt
// vouches for): what those groups grant is undecidable. One UNOBSERVED marker per account cites them, so the gap is
// counted, never read as clean (I9).
function groupMarkers(rule: Rule, ctx: RuleCtx, principals: readonly Principal[]): Finding[] {
  const byAccount = new Map<AccountId, Principal[]>();
  for (const p of principals) {
    if (p.groupsUnobserved === 0) continue;
    const list = byAccount.get(p.record.source.account);
    if (list === undefined) byAccount.set(p.record.source.account, [p]);
    else list.push(p);
  }
  const out: Finding[] = [];
  for (const [account, users] of [...byAccount.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const cited = users.slice(0, GROUP_MARKER_CITATIONS);
    const code: Code = "GROUP_GRANTS_UNOBSERVED";
    const graded = ctx.facts.grade({
      ruleId: rule.id,
      base: "high",
      ceiling: rule.band[1],
      band: rule.band,
      basis: [
        unknown("reach", "iam_group_grants", "group_record_unread", {
          source: cited[0]?.record.kind ?? "receipt:iam.group",
          kind: cited[0] !== undefined ? "evidence" : "receipt",
          observed_at: cited[0]?.record.observed_at ?? ctx.run.read_end ?? ctx.clock.now,
          ...(cited.length === 0 ? {} : { refs: cited.map((u) => u.record.eid) }),
        }),
      ],
    });
    const f = makeFinding(rule, ctx.clock, {
      conditionKeys: [`acct:${account}`, `clause:${code}`],
      mode: "state",
      title: TITLES[code],
      account,
      region: "global",
      resources: cited.map((u) => resourceOf(u.record)),
      evidence: cited.map((u) => cite(u.record, ["material.GroupList_h"])),
      // The reader is named so the digest weighs this gap by the iam receipt, not by its neighbours'.
      facts: { code, collector: "iam", users_in_groups: users.length, cited_users: cited.length },
      floor: graded.floor,
      ceiling: graded.ceiling,
      attack: { attck: [], sources: [...SOURCES] },
      exposure: graded.exposure,
      coverage_note: GROUPS_NOTE,
    });
    out.push({ ...f, state: "UNOBSERVED" });
  }
  return out;
}

export const V010: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Standing admin and privilege escalation",
  titles: [
    ...Object.values(TITLES),
    ...Object.values(NARROWER_TITLES).flatMap((t) => Object.values(t)),
    ADMIN_MANAGED_IDLE,
    ADMIN_MANAGED_KEY,
    ADMIN_KEY_MFA_TITLE,
  ],
  pack: "core",
  mode: ["state"],
  band: ["info", "high"],
  sources: [...SOURCES],
  needs: [
    "iam.user",
    "iam.role",
    "iam.group",
    "iam.policy",
    "iam.access_key",
    "iam.credential_report",
    "iam.instance_profile",
    "eks.nodegroup",
    "eks.pod_identity_assoc",
  ],
  // a RESOLVED grant needs the credential-report and GAAD user counts to agree (I1).
  controls: ["C3"],
  remediation: "R-08",
  fixtures: {
    positive: [
      "fixtures/rules/V-010/pos/wildcard-admin-and-service-admin.json",
      "fixtures/rules/V-010/pos/vacuous-conditions.json",
      "fixtures/rules/V-010/pos/privesc-kms-and-workload-reads.json",
      "fixtures/rules/V-010/pos/group-record-unread.json",
    ],
    negative: ["fixtures/rules/V-010/neg/conditioned-capped-and-scoped.json"],
    empty: ["fixtures/rules/V-010/empty/iam-receipt-failed.json"],
  },
  evaluate(ctx) {
    const index = ctx.facts.reach.iamIndex();
    // A service-linked role carries the policy AWS wrote for its service, which is neither attachable nor detachable by
    // the account, and a trust only that service can use.
    const principals = [...ctx.snapshot.byKind("iam.role"), ...ctx.snapshot.byKind("iam.user")]
      .filter((r) => (r.material as { RoleClass?: unknown }).RoleClass !== "service_linked")
      .sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0))
      .map((r) => ctx.facts.reach.principal(r))
      .filter(isVerified)
      .map((f) => f.value);
    return [
      ...principals.flatMap((p) => [...principalFindings(V010, ctx, p), ...keyPostureFinding(V010, ctx, p, index)]),
      ...groupMarkers(V010, ctx, principals),
    ];
  },
  fingerprint(f) {
    const code = String(f.facts.code);
    if (code === "GROUP_GRANTS_UNOBSERVED") {
      return fingerprintFor(RULE_ID, ruleMajor(VERSION), [`acct:${f.account}`, `clause:${code}`]);
    }
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [f.evidence[0]?.ref ?? "", `clause:${code}`]);
  },
};
