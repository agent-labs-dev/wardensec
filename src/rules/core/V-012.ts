import { z } from "zod";
import { eventWindow } from "../../collectors/aws/cloudtrail-events.js";
import { K8S_RESERVED_NS_RE } from "../../collectors/k8s/keys.js";
import type {
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingMode,
  FindingResource,
  KeyedHash,
  Sev,
} from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor, tokenOr } from "../../model/index.js";
import { CHART_GATE_TITLE } from "../../model/own-finding.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { isVerifiedTrue, verified, verifiedValue } from "../facts/index.js";
import { signedSessionOf } from "../shared/defend-acts.js";
import { deployIdentityOf, deploymentCalls } from "../shared/deployment.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-012 Cluster-admin surface (aws-01..04,-08, DR-01; H2).
const RULE_ID = "V-012";
const VERSION = "1.0";

export const TITLES = {
  binding_admin: "Binding grants cluster-admin or a wildcard-equivalent role",
  binding_admin_everyone: "Binding grants cluster-admin to every principal or ServiceAccount",
  binding_anonymous: "Binding grants a role to anonymous or unauthenticated requests",
  binding_authenticated: "Binding grants a role to every authenticated principal",
  self_binding_widened: "Scanner ClusterRoleBinding widened beyond its reader role and ServiceAccount",
  role_wildcard: "ClusterRole grants wildcard verbs on wildcard resources",
  role_secrets: "ClusterRole grants cluster-wide secrets read",
  role_escalation: "ClusterRole grants escalate, bind or impersonate",
  role_exec: "ClusterRole grants pods/exec",
  self_role_widened: "Scanner ClusterRole widened beyond read-only",
  self_gate_role: CHART_GATE_TITLE,
  aws_auth_masters: "aws-auth maps an IAM principal to system:masters",
  aws_auth_unparsed: "aws-auth ConfigMap could not be parsed; the system:masters set is undecidable",
  aws_auth_drift: "aws-auth principal set changed since the baseline",
  aws_auth_reserved_name: "aws-auth maps a principal to a reserved eks: or system: name",
  access_entry_cluster_admin: "EKS access entry grants cluster-admin",
  access_entry_admin: "EKS access entry grants AmazonEKSAdminPolicy",
  bootstrap_admin: "Cluster creator retains admin (bootstrapClusterCreatorAdminPermissions)",
  legacy_tokens: "Legacy ServiceAccount tokens authenticated to the API server",
  access_entry_event: "Access entry created or widened",
  access_entry_install: "Warden created its EKS access entry during deployment",
  access_entry_event_deployer: "Access entry created or widened by a deployer identity",
} as const;

// Clauses the collectors cannot decide yet: named on the finding, never passed silently.
const NOTE_ROLE_ABSENT = "role rules unobserved (referenced role absent from the k8s rbac snapshot)";
const NOTE_SA_IDENTITY = "ServiceAccount subject identities unobserved (missing binding join keys)";
const NOTE_AWS_AUTH_UNPARSED = "aws-auth unparseable; the system:masters set is undecidable";
const NOTE_LEGACY_DELTA = "legacy-token delta unknown (no baseline counter)";

const EKS_EVENT_SOURCE = "eks.amazonaws.com";
const EKS_EVENTS: ReadonlySet<string> = new Set(["CreateAccessEntry", "AssociateAccessPolicy", "UpdateAccessEntry"]);
const CLUSTER_ADMIN_POLICY_SUFFIX = "/AmazonEKSClusterAdminPolicy";
const ADMIN_POLICY_SUFFIX = "/AmazonEKSAdminPolicy";
const LEGACY_COUNTER = "serviceaccount_legacy_tokens_total";
const STALE_COUNTER = "serviceaccount_stale_tokens_total";
const AWS_AUTH_SET_RE = /^material\.(map_roles|map_users|map_accounts_h|masters_count|parse_ok)(\[|\.|$)/;
const AWS_AUTH_MASTERS_RE = /^material\.(masters_count$|(map_roles|map_users)\[[0-9]+\]\.masters$)/;
const MAX_BOUND_CITATIONS = 25;

// collectors/k8s/rbac.ts SubjectClass.
const SUBJECT_CLASSES = [
  "self_sa",
  "serviceaccount",
  "all_serviceaccounts",
  "self_namespace_serviceaccounts",
  "namespace_serviceaccounts",
  "authenticated",
  "unauthenticated",
  "anonymous",
  "masters",
  "system_group",
  "group",
  "user",
  "other",
] as const;
type SubjectClass = (typeof SUBJECT_CLASSES)[number];
const ANONYMOUS_CLASSES: ReadonlySet<SubjectClass> = new Set(["anonymous", "unauthenticated"]);

const Subject = z.looseObject({
  kind: z.string().default("Unknown"),
  class: z.enum(SUBJECT_CLASSES).catch("other"),
});
const BindingMaterial = z.looseObject({
  scope: z.enum(["Cluster", "Namespace"]),
  role_ref: z
    .looseObject({
      kind: z.string().default("Unknown"),
      name_h: KeyedHashSchema.optional(),
      is_cluster_admin: z.boolean().default(false),
      is_self_reader: z.boolean().default(false),
    })
    .prefault({}),
  subjects: z.array(Subject).default([]),
  bootstrap_default: z.boolean().default(false),
  system_named: z.boolean().default(false),
  is_self_binding: z.boolean().default(false),
  binds_self: z.boolean().default(false),
  // The well-known operator every subject belongs to (collectors/k8s/rbac.ts WELL_KNOWN_OPERATORS), as a table id.
  operator: z.string().optional(),
});
const RoleRule = z.looseObject({
  api_groups: z.array(z.string()).default([]),
  resources: z.array(z.string()).default([]),
  verbs: z.array(z.string()).default([]),
  resource_names_count: z.number().int().nonnegative().default(0),
});
type RoleRule = z.infer<typeof RoleRule>;
const RoleMaterial = z.looseObject({
  scope: z.enum(["Cluster", "Namespace"]),
  is_cluster_admin: z.boolean().default(false),
  is_system: z.boolean().default(false),
  is_eks_managed: z.boolean().default(false),
  is_k8s_default: z.boolean().default(false),
  is_eks_default: z.boolean().default(false),
  is_self_reader: z.boolean().default(false),
  aggregation_rule: z.boolean().default(false),
  rules: z.array(RoleRule).default([]),
});
const AwsAuthEntry = z.looseObject({ arn_h: z.string().default("invalid"), masters: z.boolean().default(false) });
const Reserved = z.looseObject({
  map_roles: z.array(z.number().int().nonnegative()).default([]),
  map_users: z.array(z.number().int().nonnegative()).default([]),
});
const AwsAuthMaterial = z.looseObject({
  parse_ok: z.boolean().default(true),
  map_roles: z.array(AwsAuthEntry).default([]),
  map_users: z.array(AwsAuthEntry).default([]),
  map_accounts_h: z.array(z.string()).default([]),
});
const Counters = z.looseObject({
  [LEGACY_COUNTER]: z.number().int().nonnegative().optional(),
  [STALE_COUNTER]: z.number().int().nonnegative().optional(),
});
const AccessPolicy = z.looseObject({
  policyArn: z.string().optional(),
  accessScope: z.looseObject({ type: z.enum(["cluster", "namespace"]).optional() }).prefault({}),
});
const AccessEntryMaterial = z.looseObject({
  principalArn_h: KeyedHashSchema.optional(),
  type: z.string().default("STANDARD"),
  kubernetesGroups: z.array(z.string()).default([]),
  kubernetesGroups_h: z.array(z.string()).default([]),
  accessPolicies: z.array(AccessPolicy).default([]),
});
const ClusterMaterial = z.looseObject({
  accessConfig: z
    .looseObject({
      authenticationMode: z.string().optional(),
      bootstrapClusterCreatorAdminPermissions: z.boolean().optional(),
    })
    .optional(),
});

function byEid(records: readonly EvidenceRecord[]): EvidenceRecord[] {
  const seen = new Set<string>();
  const out: EvidenceRecord[] = [];
  for (const r of records) {
    if (seen.has(r.eid)) continue;
    seen.add(r.eid);
    out.push(r);
  }
  return out.sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
}

interface StateSpec {
  record: EvidenceRecord;
  conditionKeys: readonly string[];
  mode: FindingMode;
  title: string;
  floor: Sev;
  ceiling?: Sev;
  facts: Facts;
  fields: FieldPath[];
  attck: string[];
  // Joined records cited beside the subject: the role a binding names, the bindings a role is held by.
  extra?: EvidenceCitation[];
  resources?: EvidenceRecord[];
  coverage_note?: string;
}

// One finding over one record; a k8s record scopes to its cluster, an eks record to its region.
function stateFinding(rule: Rule, ctx: RuleCtx, s: StateSpec): Finding {
  const r = s.record;
  const prov = { source: r.kind, kind: "evidence" as const, observed_at: r.observed_at, refs: [r.eid] };
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: s.floor,
    ceiling: s.ceiling ?? "critical",
    band: s.floor === "info" ? ["info", "critical"] : rule.band,
    basis: [verified("reach", `k8s_${String(s.facts.facet ?? "state")}`, true, prov)],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: s.conditionKeys,
    mode: s.mode,
    title: s.title,
    account: r.source.account,
    ...(r.source.cluster !== undefined ? { cluster: r.source.cluster } : { region: r.source.region }),
    resources: [r, ...(s.resources ?? [])].map(resourceOf),
    evidence: [cite(r, s.fields), ...(s.extra ?? [])],
    facts: s.facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: s.attck, sources: [...rule.sources] },
    exposure: graded.exposure,
    ...(s.coverage_note !== undefined ? { coverage_note: s.coverage_note } : {}),
  });
}

interface Capabilities {
  wildcard: boolean;
  secrets_read: boolean;
  pods_exec: boolean;
  escalate: boolean;
  bind: boolean;
  impersonate: boolean;
}

const READ_VERBS: ReadonlySet<string> = new Set(["get", "list", "watch"]);
const EXEC_RESOURCES: ReadonlySet<string> = new Set(["pods/exec", "pods/attach", "pods/portforward", "pods/*", "*"]);
const ESCALATE_RESOURCES: ReadonlySet<string> = new Set(["roles", "clusterroles", "*"]);
const BIND_RESOURCES: ReadonlySet<string> = new Set(["rolebindings", "clusterrolebindings", "*"]);
const IMPERSONATE_RESOURCES: ReadonlySet<string> = new Set(["users", "groups", "serviceaccounts", "uids", "*"]);

// The collector reduces "" to "core"; a rule without apiGroups is the core group.
function inGroup(r: RoleRule, group: string): boolean {
  return r.api_groups.length === 0 ? group === "core" : r.api_groups.includes(group) || r.api_groups.includes("*");
}

// Per rule, so resourceNames narrow only the rule they sit on: a get/list on named secrets is not cluster-wide.
function capabilitiesOf(rules: readonly RoleRule[]): Capabilities {
  const c: Capabilities = {
    wildcard: false,
    secrets_read: false,
    pods_exec: false,
    escalate: false,
    bind: false,
    impersonate: false,
  };
  for (const r of rules) {
    const verbs = new Set(r.verbs);
    const anyVerb = verbs.has("*");
    const res = new Set(r.resources);
    const anyResource = res.has("*");
    const unrestricted = r.resource_names_count === 0;
    // Every verb on every resource of every group, or of the core group: cluster-admin by another name.
    if (anyVerb && anyResource && inGroup(r, "core")) c.wildcard = true;
    if (inGroup(r, "core") && (res.has("secrets") || anyResource) && unrestricted) {
      if (anyVerb || [...verbs].some((v) => READ_VERBS.has(v))) c.secrets_read = true;
    }
    if (inGroup(r, "core") && [...res].some((x) => EXEC_RESOURCES.has(x)) && (anyVerb || verbs.has("create"))) {
      c.pods_exec = true;
    }
    if (inGroup(r, "rbac.authorization.k8s.io")) {
      if ([...res].some((x) => ESCALATE_RESOURCES.has(x)) && (anyVerb || verbs.has("escalate"))) c.escalate = true;
      if ([...res].some((x) => BIND_RESOURCES.has(x)) && (anyVerb || verbs.has("bind"))) c.bind = true;
    }
    if (
      inGroup(r, "core") &&
      [...res].some((x) => IMPERSONATE_RESOURCES.has(x)) &&
      (anyVerb || verbs.has("impersonate"))
    ) {
      c.impersonate = true;
    }
  }
  return c;
}

function escalationOf(c: Capabilities): boolean {
  return c.escalate || c.bind || c.impersonate;
}

function anyCapability(c: Capabilities): boolean {
  return c.wildcard || c.secrets_read || c.pods_exec || escalationOf(c);
}

// The scanner's reader is read-only by construction: every verb a read verb.
function readOnly(rules: readonly RoleRule[]): boolean {
  return rules.every((r) => r.verbs.every((v) => READ_VERBS.has(v)));
}

interface RoleView {
  record: EvidenceRecord;
  m: z.infer<typeof RoleMaterial>;
  caps: Capabilities;
}

interface RbacIndex {
  // By the role's keyed identity: what a binding's role_ref.name_h names.
  rolesByH: Map<KeyedHash, RoleView>;
  // Bindings by the role identity they name.
  bindingsByRole: Map<KeyedHash, EvidenceRecord[]>;
}

function indexRbac(ctx: RuleCtx): RbacIndex {
  const rolesByH = new Map<KeyedHash, RoleView>();
  for (const record of byEid(ctx.snapshot.byKind("k8s.rbac_role"))) {
    const parsed = RoleMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    rolesByH.set(record.resource.stable_id_h, { record, m: parsed.data, caps: capabilitiesOf(parsed.data.rules) });
  }
  const bindingsByRole = new Map<KeyedHash, EvidenceRecord[]>();
  for (const record of byEid(ctx.snapshot.byKind("k8s.rbac_binding"))) {
    const parsed = BindingMaterial.safeParse(record.material);
    const h = parsed.success ? parsed.data.role_ref.name_h : undefined;
    if (h === undefined) continue;
    bindingsByRole.set(h, [...(bindingsByRole.get(h) ?? []), record]);
  }
  return { rolesByH, bindingsByRole };
}

const BINDING_FIELDS: FieldPath[] = ["material.role_ref", "material.subjects", "material.bootstrap_default"];
const ROLE_FIELDS: FieldPath[] = ["material.rules", "material.scope", "material.aggregation_rule"];

const JoinPart = z.union([KeyedHashSchema, z.string().regex(K8S_RESERVED_NS_RE)]);
const SaJoin = z.strictObject({ ns: JoinPart, name: JoinPart });
const SubjectJoins = z.looseObject({ subjects: z.array(z.unknown()) });

function joinNotes(roleKnown: boolean, missingSa: boolean): string | undefined {
  const notes: string[] = [];
  if (!roleKnown) notes.push(NOTE_ROLE_ABSENT);
  if (missingSa) notes.push(NOTE_SA_IDENTITY);
  return notes.length === 0 ? undefined : notes.join("; ");
}

// -01/-02: bindings to cluster-admin or a wildcard-equivalent role, and bindings that hand any role to everyone.
function bindingFindings(rule: Rule, ctx: RuleCtx, rbac: RbacIndex): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("k8s.rbac_binding"))) {
    const parsed = BindingMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const b = parsed.data;
    if (b.bootstrap_default) continue;
    const classes = b.subjects.map((s) => s.class);
    const clusterAdminRef = b.role_ref.is_cluster_admin && b.role_ref.kind === "ClusterRole";
    if (clusterAdminRef && b.scope === "Cluster" && classes.length > 0 && classes.every((c) => c === "masters"))
      continue;
    const role = b.role_ref.name_h === undefined ? undefined : rbac.rolesByH.get(b.role_ref.name_h);
    const caps = role?.caps;
    const roleWildcard = caps?.wildcard === true;
    const adminEquivalent = clusterAdminRef || roleWildcard;
    const roleKnown = clusterAdminRef || role !== undefined;
    const capability = caps !== undefined && anyCapability(caps);
    const anonymous = classes.some((c) => ANONYMOUS_CLASSES.has(c));
    const authenticated = classes.includes("authenticated");
    const allServiceAccounts = classes.includes("all_serviceaccounts");
    const everyone = anonymous || authenticated || allServiceAccounts;
    const saSubjects = b.subjects.filter((s) => s.kind === "ServiceAccount").length;
    const selfExpected =
      b.is_self_binding && b.role_ref.is_self_reader && classes.length > 0 && classes.every((c) => c === "self_sa");
    if (selfExpected) continue;
    if (!b.is_self_binding && !adminEquivalent && !everyone) continue;
    const title = b.is_self_binding
      ? TITLES.self_binding_widened
      : adminEquivalent
        ? everyone
          ? TITLES.binding_admin_everyone
          : TITLES.binding_admin
        : anonymous
          ? TITLES.binding_anonymous
          : TITLES.binding_authenticated;
    const critical = b.is_self_binding || (everyone && (adminEquivalent || capability)) || anonymous;
    // A well-known operator's own ServiceAccount, and only that: one step lower, the step stated (I7's shape).
    const lowered = b.operator !== undefined && !critical && !b.is_self_binding;
    const facts: Facts = {
      facet: "binding",
      binding_scope: b.scope,
      system_named: b.system_named,
      self_binding: b.is_self_binding,
      role_cluster_admin: clusterAdminRef,
      role_known: roleKnown,
      role_joined: role !== undefined,
      role_wildcard: roleWildcard,
      admin_equivalent: adminEquivalent,
      role_secrets_read: caps?.secrets_read === true,
      role_pods_exec: caps?.pods_exec === true,
      role_escalation: caps !== undefined && escalationOf(caps),
      subject_count: b.subjects.length,
      everyone,
      everyone_admin: adminEquivalent && everyone,
      everyone_capability: everyone && capability,
      anonymous,
      authenticated,
      all_serviceaccounts: allServiceAccounts,
      namespace_serviceaccounts: classes.includes("namespace_serviceaccounts"),
      serviceaccount_subjects: saSubjects,
      user_subjects: b.subjects.filter((s) => s.kind === "User").length,
      group_subjects: b.subjects.filter((s) => s.kind === "Group").length,
      binds_self: b.binds_self,
    };
    if (b.is_self_binding) {
      facts.role_self_reader = b.role_ref.is_self_reader;
      facts.foreign_subjects = classes.filter((c) => c !== "self_sa").length;
    }
    if (saSubjects > 0) {
      const joins = SubjectJoins.safeParse(record.volatile.join).data?.subjects;
      facts.sa_identity_tracked =
        joins?.length === b.subjects.length &&
        b.subjects.every((s, i) => s.kind !== "ServiceAccount" || SaJoin.safeParse(joins[i]).success);
    }
    if (lowered) {
      facts.well_known_operator = tokenOr(b.operator, "invalid");
      facts.floor_without_operator = "high";
    }
    const note = joinNotes(roleKnown, facts.sa_identity_tracked === false);
    out.push(
      stateFinding(rule, ctx, {
        record,
        conditionKeys: [record.eid],
        mode: "state",
        title,
        floor: critical ? "critical" : lowered ? "medium" : "high",
        facts,
        fields: BINDING_FIELDS,
        attck: anonymous ? ["T1078.001"] : ["T1098.003"],
        ...(role === undefined ? {} : { extra: [cite(role.record, ROLE_FIELDS)], resources: [role.record] }),
        ...(note !== undefined ? { coverage_note: note } : {}),
      }),
    );
  }
  return out;
}

// -03/-04: ClusterRoles that grant wildcard verbs on wildcard resources — judged on every role but the cluster-admin
// definition and aggregated roles (their rules are the union of other ClusterRoles, judged on their own) — and the
// platform's exact defaults aside (several controllers legitimately hold them), cluster-wide secrets read, pods/exec or
// escalate/bind/impersonate.
function roleFindings(rule: Rule, ctx: RuleCtx, rbac: RbacIndex): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("k8s.rbac_role"))) {
    const view = rbac.rolesByH.get(record.resource.stable_id_h);
    if (view === undefined) continue;
    const r = view.m;
    if (r.scope !== "Cluster" || r.is_cluster_admin || r.aggregation_rule) continue;
    const c = view.caps;
    const escalation = escalationOf(c);
    // A role EKS ships in an exact shape is the platform's only in that shape and bound only as EKS binds it.
    const boundToRole = rbac.bindingsByRole.get(record.resource.stable_id_h) ?? [];
    const shipped = record.volatile.shipped === true && boundToRole.every((b) => b.volatile.shipped_subjects === true);
    const platform = r.is_k8s_default || r.is_eks_default || shipped;
    const selfWidened = r.is_self_reader && (anyCapability(c) || !readOnly(r.rules));
    if (r.is_self_reader && !selfWidened) continue;
    if (!selfWidened && !c.wildcard && (platform || !(c.secrets_read || c.pods_exec || escalation))) continue;
    const bound = rbac.bindingsByRole.get(record.resource.stable_id_h) ?? [];
    const boundEveryone = bound.some((b) => {
      const parsed = BindingMaterial.safeParse(b.material);
      return (
        parsed.success &&
        parsed.data.subjects.some((s) => ANONYMOUS_CLASSES.has(s.class) || s.class === "authenticated")
      );
    });
    const own = !selfWidened && record.volatile.chart_gate_role === true;
    const title = selfWidened
      ? TITLES.self_role_widened
      : own
        ? TITLES.self_gate_role
        : c.wildcard
          ? TITLES.role_wildcard
          : c.secrets_read
            ? TITLES.role_secrets
            : escalation
              ? TITLES.role_escalation
              : TITLES.role_exec;
    const attck = c.wildcard || escalation ? ["T1098.003"] : c.secrets_read ? ["T1552.007"] : ["T1609"];
    const cited = bound.slice(0, MAX_BOUND_CITATIONS);
    // Bound to one well-known operator's ServiceAccounts and nothing else: the grant is the operator's job.
    const operators = new Set(bound.map((b) => BindingMaterial.safeParse(b.material).data?.operator));
    const operator = bound.length > 0 && operators.size === 1 ? [...operators][0] : undefined;
    const lowered = operator !== undefined && !selfWidened && !boundEveryone;
    out.push(
      stateFinding(rule, ctx, {
        record,
        conditionKeys: [record.eid],
        mode: "state",
        title,
        floor: selfWidened ? "critical" : own ? "info" : lowered ? "medium" : "high",
        ...(own ? { ceiling: "info" as const } : {}),
        facts: {
          facet: "role",
          ...c,
          rules: r.rules.length,
          system_named: r.is_system,
          eks_named: r.is_eks_managed,
          platform_default: platform,
          self_reader: r.is_self_reader,
          read_only: readOnly(r.rules),
          bindings: bound.length,
          bound_everyone: boundEveryone,
          subjects_known: true,
          ...(lowered ? { well_known_operator: tokenOr(operator, "invalid"), floor_without_operator: "high" } : {}),
          ...(own ? { install_own: true } : {}),
        },
        fields: ROLE_FIELDS,
        attck,
        extra: cited.map((b) => cite(b, BINDING_FIELDS)),
        resources: cited,
      }),
    );
  }
  return out;
}

// -01 (aws-auth) + DR-01: every mapRoles/mapUsers entry carrying system:masters is a standing admin; the whole
// principal set is cited so the differ marks the entry findings CHANGED on drift, and a drift of the set is its own
// diff-mode finding keyed on the content it drifted to.
function awsAuthFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("k8s.aws_auth"))) {
    const parsed = AwsAuthMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const a = parsed.data;
    const counts: Facts = {
      map_roles: a.map_roles.length,
      map_users: a.map_users.length,
      map_accounts: a.map_accounts_h.length,
      masters_count: [...a.map_roles, ...a.map_users].filter((e) => e.masters).length,
    };
    if (!a.parse_ok) {
      out.push(
        stateFinding(rule, ctx, {
          record,
          conditionKeys: [record.eid, "unparsed"],
          mode: "state",
          title: TITLES.aws_auth_unparsed,
          floor: "high",
          facts: { facet: "aws_auth_unparsed", parse_ok: false, ...counts },
          fields: ["material.parse_ok"],
          attck: ["T1098.003"],
          coverage_note: NOTE_AWS_AUTH_UNPARSED,
        }),
      );
    }
    const change = ctx.diff.byEid(record.eid);
    if (change !== undefined && change.kind === "CHANGED" && change.reason === undefined) {
      const moved = change.changed_paths.filter((p) => AWS_AUTH_SET_RE.test(p.path));
      if (moved.length > 0) {
        out.push(
          stateFinding(rule, ctx, {
            record,
            conditionKeys: [record.eid, `ahash:${record.ahash}`],
            mode: "diff",
            title: TITLES.aws_auth_drift,
            floor: "high",
            facts: {
              facet: "aws_auth_drift",
              changed_paths: moved.length,
              masters_changed: moved.some((p) => AWS_AUTH_MASTERS_RE.test(p.path)),
              parse_ok: a.parse_ok,
              ...counts,
            },
            fields: ["material.map_roles", "material.map_users", "material.map_accounts_h", "material.masters_count"],
            attck: ["T1098.003"],
          }),
        );
      }
    }
    // A mapping to a name Kubernetes or EKS keep for their own components: whoever holds that principal is read as
    // that component (a node's own template excepted at the collector).
    const reserved = Reserved.safeParse(record.volatile.reserved);
    for (const kind of ["role", "user"] as const) {
      const key = kind === "role" ? "map_roles" : "map_users";
      const list = kind === "role" ? a.map_roles : a.map_users;
      for (const i of reserved.success ? reserved.data[key] : []) {
        const e = list[i];
        if (e === undefined) continue;
        out.push(
          stateFinding(rule, ctx, {
            record,
            conditionKeys: [record.eid, `reserved:${kind}:${e.arn_h}`],
            mode: "state",
            title: TITLES.aws_auth_reserved_name,
            floor: "high",
            facts: { facet: "aws_auth_reserved_name", entry_kind: kind, principal_h: tokenOr(e.arn_h, "invalid") },
            fields: [`material.${key}[${i}]`],
            attck: ["T1098.003"],
          }),
        );
      }
    }
    for (const kind of ["role", "user"] as const) {
      const list = kind === "role" ? a.map_roles : a.map_users;
      const key = kind === "role" ? "map_roles" : "map_users";
      const byArn = new Map<string, number[]>();
      list.forEach((e, i) => {
        if (!e.masters) return;
        const at = byArn.get(e.arn_h);
        if (at === undefined) byArn.set(e.arn_h, [i]);
        else at.push(i);
      });
      for (const [arn_h, indices] of [...byArn.entries()].sort((x, y) => (x[0] < y[0] ? -1 : 1))) {
        const admin = clusterAdminFacts(ctx, arn_h);
        out.push(
          stateFinding(rule, ctx, {
            record,
            conditionKeys: [record.eid, `${kind}:${arn_h}`],
            mode: "state",
            title: TITLES.aws_auth_masters,
            floor: admin.lowered ? "medium" : "high",
            facts: {
              facet: "aws_auth",
              entry_kind: kind,
              principal_h: tokenOr(arn_h, "invalid"),
              masters: true,
              entries: indices.length,
              ...counts,
              ...admin.facts,
            },
            fields: indices.map((i) => `material.${key}[${i}]`),
            attck: ["T1098.003"],
          }),
        );
      }
    }
  }
  return out;
}

// -08: legacy (secret-based) ServiceAccount tokens authenticating to the apiserver, as a delta per run.
function legacyTokenFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("k8s.metrics"))) {
    const parsed = Counters.safeParse(record.material);
    if (!parsed.success) continue;
    const legacy = parsed.data[LEGACY_COUNTER];
    if (legacy === undefined || legacy <= 0) continue;
    const change = ctx.diff.byEid(record.eid);
    const counterMoved =
      change !== undefined &&
      change.kind === "CHANGED" &&
      change.reason === undefined &&
      change.changed_paths.some((p) => p.path === `material.${LEGACY_COUNTER}`);
    const firstSeen = isVerifiedTrue(ctx.facts.environment.isBootstrap()) || change?.kind === "NEW";
    const fingerprint = fingerprintFor(RULE_ID, ruleMajor(VERSION), [record.eid]);
    const previous = ctx.history.baseline.find(
      (b) => b.fingerprint === fingerprint && typeof b.facts.legacy_tokens_total === "number",
    );
    const prior = previous === undefined ? undefined : Number(previous.facts.legacy_tokens_total);
    const delta = prior === undefined ? undefined : legacy - prior;
    // A counter that moved down is a replica restart, not a use.
    if (!firstSeen && !(counterMoved && (delta === undefined || delta > 0))) continue;
    const facts: Facts = {
      facet: "legacy_tokens",
      legacy_tokens_total: legacy,
      stale_tokens_total: parsed.data[STALE_COUNTER] ?? 0,
      counter_moved: counterMoved,
      first_seen: firstSeen,
      delta_known: delta !== undefined,
    };
    if (delta !== undefined) facts.delta = delta;
    out.push(
      stateFinding(rule, ctx, {
        record,
        conditionKeys: [record.eid],
        mode: "state",
        title: TITLES.legacy_tokens,
        floor: "high",
        facts,
        fields: [`material.${LEGACY_COUNTER}`, `material.${STALE_COUNTER}`],
        attck: ["T1550.001"],
        ...(delta === undefined && !firstSeen ? { coverage_note: NOTE_LEGACY_DELTA } : {}),
      }),
    );
  }
  return out;
}

function isClusterAdminPolicy(arn: string | undefined): boolean {
  return arn?.endsWith(CLUSTER_ADMIN_POLICY_SUFFIX) === true;
}

function isAdminPolicy(arn: string | undefined): boolean {
  return arn?.endsWith(ADMIN_POLICY_SUFFIX) === true;
}

// -01: access entries carrying AmazonEKSClusterAdminPolicy, AmazonEKSAdminPolicy or the system:masters group.
function clusterAdminFacts(ctx: RuleCtx, h: string | undefined): { facts: Facts; lowered: boolean } {
  if (h === undefined) return { facts: {}, lowered: false };
  const a = verifiedValue(ctx.facts.ownership.clusterAdmin(h as KeyedHash), {
    listed: false,
    expired: false,
    misdated: false,
    expires: undefined,
  });
  if (!a.listed && !a.expired && !a.misdated) return { facts: {}, lowered: false };
  const facts: Facts = { cluster_admin: a.listed };
  if (a.expires !== undefined) facts.cluster_admin_expires = a.expires;
  if (a.expired) facts.cluster_admin_expired = true;
  if (a.misdated) facts.cluster_admin_misdated = true;
  if (a.listed) facts.floor_without_allowlist = "high";
  return { facts, lowered: a.listed };
}

function accessEntryFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("eks.access_entry"))) {
    const parsed = AccessEntryMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const e = parsed.data;
    const clusterAdminPolicy = e.accessPolicies.some((p) => isClusterAdminPolicy(p.policyArn));
    const adminPolicies = e.accessPolicies.filter((p) => isAdminPolicy(p.policyArn));
    const adminClusterScope = adminPolicies.some((p) => p.accessScope.type === "cluster");
    const systemMasters = e.kubernetesGroups.includes("system:masters");
    if (!clusterAdminPolicy && adminPolicies.length === 0 && !systemMasters) continue;
    const facts: Facts = {
      facet: "access_entry",
      cluster_admin_policy: clusterAdminPolicy,
      admin_policy: adminPolicies.length > 0,
      admin_policy_cluster_scope: adminClusterScope,
      system_masters: systemMasters,
      entry_type: tokenOr(e.type, "invalid"),
      policies: e.accessPolicies.length,
      groups: e.kubernetesGroups.length + e.kubernetesGroups_h.length,
    };
    if (e.principalArn_h !== undefined) facts.principal_h = e.principalArn_h;
    const admin = clusterAdminFacts(ctx, e.principalArn_h);
    Object.assign(facts, admin.facts);
    out.push(
      stateFinding(rule, ctx, {
        record,
        conditionKeys: [record.eid],
        mode: "state",
        title: clusterAdminPolicy || systemMasters ? TITLES.access_entry_cluster_admin : TITLES.access_entry_admin,
        floor: admin.lowered ? "medium" : "high",
        facts,
        fields: ["material.accessPolicies", "material.kubernetesGroups", "material.principalArn_h", "material.type"],
        attck: ["T1098.003"],
      }),
    );
  }
  return out;
}

// -01: bootstrapClusterCreatorAdminPermissions retained.
function creatorAdminFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("eks.cluster"))) {
    const parsed = ClusterMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const cfg = parsed.data.accessConfig;
    if (cfg?.bootstrapClusterCreatorAdminPermissions !== true) continue;
    const mode = tokenOr(cfg.authenticationMode, "unknown");
    out.push(
      stateFinding(rule, ctx, {
        record,
        conditionKeys: [record.eid],
        mode: "state",
        title: TITLES.bootstrap_admin,
        floor: "high",
        facts: {
          facet: "bootstrap_admin",
          bootstrap_admin: true,
          authentication_mode: mode,
          creator_entry_visible: mode !== "CONFIG_MAP",
        },
        fields: ["material.accessConfig"],
        attck: ["T1098.003"],
      }),
    );
  }
  return out;
}

function requestBool(e: EventRecord, key: string): boolean {
  return e.request[key] === true;
}

function requestString(e: EventRecord, key: string): string | undefined {
  const v = e.request[key];
  return typeof v === "string" ? v : undefined;
}

function timeBucket(iso: string): string {
  return iso.slice(0, 13);
}

function accessEntryTarget(ctx: RuleCtx, e: EventRecord): KeyedHash | undefined {
  const resources = e.resources.filter((r) => r.type === "AWS::EKS::AccessEntry");
  if (resources.length > 0) return resources.length === 1 ? resources[0]?.arn_h : undefined;
  // AssociateAccessPolicy can name the entry by cluster and principal alone. Use the entry from a scan that
  // confirms it existed at the event time. A record from before the call cannot rule out replacement.
  const principal = requestString(e, "accessEntry.principal_h");
  const cluster = requestString(e, "accessEntry.cluster_h");
  const keyer = ctx.iamPosture;
  if (principal === undefined || cluster === undefined || keyer === undefined) return undefined;
  const time = Date.parse(e.time);
  const matches = ctx.snapshot.byKind("eks.access_entry").filter((r) => {
    const name = r.cluster_attribution?.basis === "eks_api" ? r.cluster_attribution.cluster : undefined;
    const created = r.material.createdAt;
    return (
      r.source.account === e.account &&
      r.source.region === e.region &&
      name !== undefined &&
      keyer.keyed(name) === cluster &&
      r.material.principalArn_h === principal &&
      typeof created === "string" &&
      Date.parse(created) <= time &&
      time <= Date.parse(r.observed_at)
    );
  });
  return matches.length === 1 ? matches[0]?.resource.stable_id_h : undefined;
}

function signedAccessEntryWrite(ctx: RuleCtx, e: EventRecord): boolean {
  const sessions = ctx.run.self_defend_sessions;
  if (
    e.event_name === "CreateAccessEntry" ||
    e.principal.type !== "AssumedRole" ||
    e.principal.access_key_h === undefined ||
    sessions === undefined ||
    sessions.length === 0
  )
    return false;
  const target = accessEntryTarget(ctx, e);
  return target !== undefined && signedSessionOf(e, sessions, target) !== undefined;
}

// The eks event family: CreateAccessEntry / AssociateAccessPolicy / UpdateAccessEntry that succeeded, one finding per
// (account, region, principal, event, deployer).
function eventFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const proven = deploymentCalls(
    ctx.events,
    deployIdentityOf(ctx.run),
    ctx.run.read_end ?? eventWindow(ctx.clock.now).to,
  );
  const installEntry = (e: EventRecord) =>
    e.event_name === "CreateAccessEntry" &&
    e.account === ctx.run.hub_account &&
    proven.has(e.tid) &&
    e.request["accessEntry.exactPair"] === true &&
    e.request["kubernetesGroups.count"] === 1 &&
    !requestBool(e, "kubernetesGroups.systemMasters") &&
    e.request.policyArn === undefined &&
    e.request.policyArn_h === undefined &&
    e.request["accessScope.type"] === undefined &&
    ctx.run.self_access_clusters?.some(
      (c) => c.region === e.region && c.name_h === e.request["accessEntry.cluster_h"],
    ) === true;
  const groups = new Map<string, EventRecord[]>();
  for (const e of ctx.events) {
    if (e.event_source !== EKS_EVENT_SOURCE || !EKS_EVENTS.has(e.event_name) || e.error_code !== undefined) continue;
    if (signedAccessEntryWrite(ctx, e)) continue;
    const key = `${e.account}|${e.region}|${e.principal.arn_h}|${e.event_name}|${String(e.principal.is_deployer)}|${installEntry(e)}`;
    const list = groups.get(key);
    if (list === undefined) groups.set(key, [e]);
    else list.push(e);
  }
  const out: Finding[] = [];
  for (const [, events] of [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    events.sort((a, b) => (a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0));
    const first = events[0] as EventRecord;
    const deployer = first.principal.is_deployer;
    const own = events.every(installEntry);
    const systemMasters = events.some((e) => requestBool(e, "kubernetesGroups.systemMasters"));
    const policies = events.map((e) => requestString(e, "policyArn"));
    const adminPolicy = policies.some((p) => isClusterAdminPolicy(p) || isAdminPolicy(p));
    const clusterScope =
      policies.some(isClusterAdminPolicy) || events.some((e) => requestString(e, "accessScope.type") === "cluster");
    const times = events.map((e) => e.time).sort();
    const resources: FindingResource[] = [];
    const role = requestString(first, "accessEntry.role");
    if (own && role) resources.push({ handle: role, type: "AWS::IAM::Role", asset_class: "identity" });
    else resources.push({ handle: first.principal.handle, type: first.principal.type, asset_class: "identity" });
    const seen = new Set<string>();
    for (const e of events) {
      for (const r of e.resources) {
        if (seen.has(r.arn_h)) continue;
        seen.add(r.arn_h);
        resources.push({ handle: r.handle, type: r.type, asset_class: "none" });
      }
    }
    const outsideFact = ctx.facts.ownership.callerOutsideOrg(first);
    const adminNonDeployerFact = verified(
      "reach",
      "eks_access_entry_admin_non_deployer",
      !deployer && (systemMasters || adminPolicy),
      {
        source: "cloudtrail.event",
        kind: "event",
        observed_at: first.time,
        refs: [first.tid],
      },
    );
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: own ? "info" : "high",
      ceiling: own ? "info" : "critical",
      band: own ? ["info", "info"] : rule.band,
      escalate: [{ when: adminNonDeployerFact, to: "critical" }],
      externalPrincipal: outsideFact,
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [
          `acct:${first.account}`,
          `region:${first.region}`,
          `principal:${first.principal.arn_h}`,
          `event:${first.event_name}`,
          `deployer:${String(deployer)}`,
          ...(own ? ["install"] : []),
        ],
        mode: "log",
        title: own
          ? TITLES.access_entry_install
          : deployer
            ? TITLES.access_entry_event_deployer
            : TITLES.access_entry_event,
        account: first.account,
        region: first.region,
        resources,
        evidence: events.map((e) => citeEvent(e, ["event_name", "principal.is_deployer", "request"])),
        facts: {
          facet: "event",
          ...(own ? { install_own: true } : {}),
          event_name: first.event_name,
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          deployer,
          in_org: first.principal.in_org,
          events: events.length,
          ...lastCallOf(events),
          system_masters: systemMasters,
          admin_policy: adminPolicy,
          cluster_scope: clusterScope,
          first_bucket: timeBucket(times[0] ?? first.time),
          last_bucket: timeBucket(times[times.length - 1] ?? first.time),
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1098.003"], sources: [...rule.sources] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

// Per-check needs, keyed on `facts.facet`: each names the kinds it reads, so a kind unread in one cluster or account
// holds only the checks that read it there (I11).
export const CHECK_DECLS: readonly CheckDecl[] = [
  { id: "event", mode: "log", needs: ["ev:eks"] },
  { id: "binding", mode: "state", needs: ["k8s.rbac_binding", "k8s.rbac_role"] },
  { id: "role", mode: "state", needs: ["k8s.rbac_role"] },
  { id: "aws_auth", mode: "state", needs: ["k8s.aws_auth"] },
  { id: "aws_auth_unparsed", mode: "state", needs: ["k8s.aws_auth"] },
  { id: "aws_auth_drift", mode: "diff", needs: ["k8s.aws_auth"] },
  { id: "aws_auth_reserved_name", mode: "state", needs: ["k8s.aws_auth"] },
  { id: "legacy_tokens", mode: "state", needs: ["k8s.metrics"] },
  { id: "access_entry", mode: "state", needs: ["eks.access_entry"] },
  { id: "bootstrap_admin", mode: "state", needs: ["eks.cluster"] },
];

export const V012: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Cluster-admin surface",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "diff", "log"],
  // MEDIUM is the one step a well-known operator's own binding takes; everything else starts HIGH.
  band: ["medium", "critical"],
  sources: ["aws K8-01", "aws K8-02", "aws K8-03", "aws K8-04", "aws K8-08", "aws DR-01", "H2"],
  needs: [
    "k8s.rbac_binding",
    "k8s.rbac_role",
    "k8s.aws_auth",
    "k8s.metrics",
    "eks.cluster",
    "eks.access_entry",
    "ev:eks",
  ],
  checkFact: "facet",
  checks: CHECK_DECLS,
  eventWatch: ["CreateAccessEntry", "AssociateAccessPolicy", "UpdateAccessEntry"],
  remediation: "R-09",
  fixtures: {
    positive: [
      "fixtures/rules/V-012/pos/rbac-admin-surface.json",
      "fixtures/rules/V-012/pos/self-rbac-widened.json",
      "fixtures/rules/V-012/pos/eks-access-entries-and-events.json",
      "fixtures/rules/V-012/pos/aws-auth-drift-and-legacy-delta.json",
    ],
    negative: ["fixtures/rules/V-012/neg/bootstrap-set-and-view-only.json"],
    empty: ["fixtures/rules/V-012/empty/k8s-receipt-failed.json", "fixtures/rules/V-012/empty/eks-receipt-failed.json"],
  },
  evaluate(ctx) {
    const rbac = indexRbac(ctx);
    return gateChecks(V012, ctx, [
      ...bindingFindings(V012, ctx, rbac),
      ...roleFindings(V012, ctx, rbac),
      ...awsAuthFindings(V012, ctx),
      ...legacyTokenFindings(V012, ctx),
      ...accessEntryFindings(V012, ctx),
      ...creatorAdminFindings(V012, ctx),
      ...eventFindings(V012, ctx),
    ]);
  },
  fingerprint(f) {
    const major = ruleMajor(VERSION);
    const eid = f.evidence[0]?.ref ?? "";
    switch (f.facts.facet) {
      case "aws_auth":
        return fingerprintFor(RULE_ID, major, [eid, `${String(f.facts.entry_kind)}:${String(f.facts.principal_h)}`]);
      case "aws_auth_unparsed":
        return fingerprintFor(RULE_ID, major, [eid, "unparsed"]);
      case "aws_auth_reserved_name":
        return fingerprintFor(RULE_ID, major, [
          eid,
          `reserved:${String(f.facts.entry_kind)}:${String(f.facts.principal_h)}`,
        ]);
      case "aws_auth_drift":
        return fingerprintFor(RULE_ID, major, [eid, `ahash:${f.evidence[0]?.ahash_at_eval ?? ""}`]);
      case "event":
        return fingerprintFor(RULE_ID, major, [
          `acct:${f.account}`,
          `region:${f.region ?? ""}`,
          `principal:${String(f.facts.principal_h)}`,
          `event:${String(f.facts.event_name)}`,
          `deployer:${String(f.facts.deployer === true)}`,
          ...(f.facts.install_own === true ? ["install"] : []),
        ]);
      default:
        return fingerprintFor(RULE_ID, major, [eid]);
    }
  },
};
