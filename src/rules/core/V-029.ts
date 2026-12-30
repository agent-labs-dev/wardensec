import { z } from "zod";
import type {
  AccountId,
  AttckId,
  ClusterName,
  EvidenceKind,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  RegionOrGlobal,
  Sev,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { AGENT_CLASSES, IDENTITY_CLASSES } from "../../normalise/eks-audit.js";
import { auditRowAt, cite, lastCallAt, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { isVerifiedTrue, type VerifiedFact, verified } from "../facts/index.js";
import type { CheckDecl, KubeWorkKeyed, Rule, RuleCtx, RuleNeed, ScopeRef } from "../types.js";

// V-029 Cluster audit behaviours (aws-11).
const RULE_ID = "V-029";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws K8-11"];
const MAX_CITED = 25;

export const CODES = {
  ANONYMOUS_ALLOWED: "ANONYMOUS_ALLOWED",
  RBAC_WRITE_BY_NON_DEPLOYER: "RBAC_WRITE_BY_NON_DEPLOYER",
  AWSAUTH_WRITE: "AWSAUTH_WRITE",
  ADMISSION_MANAGER_IMPERSONATED: "ADMISSION_MANAGER_IMPERSONATED",
  TOKEN_FOR_SYSTEM_SA: "TOKEN_FOR_SYSTEM_SA",
  SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER: "SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER",
  EXEC_OR_ATTACH: "EXEC_OR_ATTACH",
  SECRET_LIST_BY_NON_CONTROL_PLANE: "SECRET_LIST_BY_NON_CONTROL_PLANE",
  LEGACY_TOKEN_USE: "LEGACY_TOKEN_USE",
  DENIED_BURST: "DENIED_BURST",
  DELETE_BURST: "DELETE_BURST",
  NODE_IDENTITY_OFF_NODE: "NODE_IDENTITY_OFF_NODE",
} as const;
export type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES: Readonly<Record<Code, string>> = {
  ANONYMOUS_ALLOWED: "Unauthenticated request answered by the cluster API",
  RBAC_WRITE_BY_NON_DEPLOYER: "Kubernetes RBAC written",
  AWSAUTH_WRITE: "aws-auth ConfigMap written",
  ADMISSION_MANAGER_IMPERSONATED: "Admission manager or Warden account impersonated",
  TOKEN_FOR_SYSTEM_SA: "Token minted for a kube-system or deployer service account",
  SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER: "Write in the Warden namespace",
  EXEC_OR_ATTACH: "Exec or attach into a pod",
  SECRET_LIST_BY_NON_CONTROL_PLANE: "Secrets listed by a person",
  LEGACY_TOKEN_USE: "Legacy service-account token used",
  DENIED_BURST: "Burst of refused requests from one identity",
  DELETE_BURST: "Burst of deletions from one identity",
  NODE_IDENTITY_OFF_NODE: "Node identity used from off the node",
};

// The same check on the two ways into a pod's network: no command runs, so the row does not say that one did.
export const POD_TUNNEL_TITLE = "Port-forward or proxy into a pod";
const POD_TUNNELS: ReadonlySet<string> = new Set(["portforward", "proxy"]);
const POD_ENTRIES: ReadonlySet<string> = new Set(["exec", "attach", ...POD_TUNNELS]);

const ATTCK: Readonly<Record<Code, readonly AttckId[]>> = {
  ANONYMOUS_ALLOWED: ["T1190", "T1613"],
  RBAC_WRITE_BY_NON_DEPLOYER: ["T1098"],
  AWSAUTH_WRITE: ["T1098.003"],
  ADMISSION_MANAGER_IMPERSONATED: ["T1134", "T1078"],
  TOKEN_FOR_SYSTEM_SA: ["T1528"],
  SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER: ["T1562.001"],
  EXEC_OR_ATTACH: ["T1609"],
  SECRET_LIST_BY_NON_CONTROL_PLANE: ["T1552.007"],
  LEGACY_TOKEN_USE: ["T1528", "T1078"],
  DENIED_BURST: ["T1613", "T1069"],
  DELETE_BURST: ["T1485"],
  NODE_IDENTITY_OFF_NODE: ["T1078", "T1550"],
};

const HOURLY: readonly { id: Code; need: EvidenceKind }[] = [
  { id: CODES.ANONYMOUS_ALLOWED, need: "eksaudit.anonymous" },
  { id: CODES.RBAC_WRITE_BY_NON_DEPLOYER, need: "eksaudit.rbac_write" },
  { id: CODES.AWSAUTH_WRITE, need: "eksaudit.awsauth_write" },
  { id: CODES.ADMISSION_MANAGER_IMPERSONATED, need: "eksaudit.self_admission" },
  { id: CODES.TOKEN_FOR_SYSTEM_SA, need: "eksaudit.self_admission" },
  { id: CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER, need: "eksaudit.self_admission" },
];
const DAILY: readonly { id: Code; needs: readonly EvidenceKind[] }[] = [
  { id: CODES.EXEC_OR_ATTACH, needs: ["eksaudit.sensitive_verb"] },
  { id: CODES.SECRET_LIST_BY_NON_CONTROL_PLANE, needs: ["eksaudit.sensitive_verb"] },
  { id: CODES.LEGACY_TOKEN_USE, needs: ["eksaudit.legacy_token"] },
  { id: CODES.DENIED_BURST, needs: ["eksaudit.denied"] },
  { id: CODES.DELETE_BURST, needs: ["eksaudit.delete"] },
  {
    id: CODES.NODE_IDENTITY_OFF_NODE,
    needs: ["eksaudit.node_identity", "ec2.instance", "iam.instance_profile"],
  },
];

export const CHECKS: readonly CheckDecl[] = [
  ...HOURLY.map((c) => ({ id: c.id, mode: "log" as const, needs: [c.need], titles: [TITLES[c.id]] })),
  ...DAILY.map((c) => ({
    id: c.id,
    mode: "log" as const,
    needs: [...c.needs],
    titles: c.id === CODES.EXEC_OR_ATTACH ? [TITLES[c.id], POD_TUNNEL_TITLE] : [TITLES[c.id]],
  })),
];
const DAILY_IDS: ReadonlySet<string> = new Set(DAILY.map((c) => c.id));

// ---- the rows ----

export const Request = z.looseObject({
  username_h: KeyedHashSchema.optional(),
  identity: z.enum(IDENTITY_CLASSES).optional(),
  iam_mapped: z.boolean().optional(),
  iam_arn_h: KeyedHashSchema.optional(),
  verb: z.string().optional(),
  apiGroup: z.string().optional(),
  resource: z.string().optional(),
  subresource: z.string().optional(),
  namespace: z.string().optional(),
  namespace_h: KeyedHashSchema.optional(),
  self_namespace: z.boolean().optional(),
  decision: z.enum(["allow", "forbid"]).optional(),
  code: z.number().int().optional(),
  impersonated: z.boolean().optional(),
  agent_class: z.enum(AGENT_CLASSES).optional(),
  impersonated_user_h: KeyedHashSchema.optional(),
  impersonates_wardensec: z.boolean().optional(),
  token_subject_h: KeyedHashSchema.optional(),
  fills_token_secret: z.boolean().optional(),
  name_h: KeyedHashSchema.optional(),
});
export type Request = z.infer<typeof Request>;
const Volatile = z.looseObject({ count: z.number().int().nonnegative().optional() });

const NodeClaim = z.looseObject({
  username_h: KeyedHashSchema.optional(),
  identity: z.enum(["node", "other"]).optional(),
  source_h: KeyedHashSchema.optional(),
  iam_arn_h: KeyedHashSchema.optional(),
  name_is_source: z.boolean().optional(),
  instance_h: KeyedHashSchema.optional(),
});

export interface Row {
  record: EvidenceRecord;
  m: Request;
  count: number;
}

const WRITE_VERBS: ReadonlySet<string> = new Set(["create", "update", "patch", "delete", "deletecollection"]);

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// The IAM principals the cluster's own owner mapped, keyed as the audit rows' ARNs: every aws-auth entry and every
// access entry's principal.
function ownerMapped(ctx: RuleCtx): Set<string> {
  const out = new Set<string>();
  for (const r of ctx.snapshot.byKind("k8s.aws_auth")) {
    for (const key of ["map_roles", "map_users"] as const) {
      const list = r.material[key];
      if (!Array.isArray(list)) continue;
      for (const e of list) {
        if (typeof e === "object" && e !== null && !Array.isArray(e) && typeof e.arn_h === "string") out.add(e.arn_h);
      }
    }
  }
  for (const r of ctx.snapshot.byKind("eks.access_entry")) {
    const arn = r.material.principalArn_h;
    if (typeof arn === "string") out.add(arn);
  }
  return out;
}

export function rows(ctx: RuleCtx, kind: EvidenceKind): Row[] {
  const out: Row[] = [];
  const mapped = ownerMapped(ctx);
  for (const record of [...ctx.snapshot.byKind(kind)].sort(byEid)) {
    const m = Request.safeParse(record.material);
    if (!m.success || m.data.username_h === undefined) continue;
    const v = Volatile.safeParse(record.volatile);
    // A principal the cluster's owner mapped is never the control plane, whatever name it was mapped to.
    const owned = m.data.identity === "control_plane" && m.data.iam_arn_h !== undefined && mapped.has(m.data.iam_arn_h);
    out.push({
      record,
      m: owned ? { ...m.data, identity: "iam_mapped" } : m.data,
      count: v.success ? (v.data.count ?? 1) : 1,
    });
  }
  return out;
}

// Answered: the authorizer did not refuse and the response was not an error.
export function answered(m: Request): boolean {
  return m.decision !== "forbid" && (m.code === undefined || m.code < 400);
}

export function isDeployer(m: Request, managers: ReadonlySet<string>): boolean {
  return m.identity === "service_account" && m.username_h !== undefined && managers.has(m.username_h);
}

// The install's own work (run/kube-own.ts): an answered, unimpersonated write in its namespace whose writer is the
// identity proven for a work and whose object is one the release's chart declares for it, by group, resource,
// subresource, verb and name. Anything less is judged.
export function installOwn(m: Request, works: readonly KubeWorkKeyed[]): boolean {
  if (m.self_namespace !== true || m.impersonated !== false || !answered(m)) return false;
  return works.some(
    (w) =>
      m.identity === w.identity &&
      (w.identity === "node" || (w.writer_h !== undefined && m.username_h === w.writer_h)) &&
      (m.apiGroup ?? "") === w.api_group &&
      m.resource === w.resource &&
      (m.subresource ?? "") === w.subresource &&
      w.verbs.includes(m.verb ?? "") &&
      (w.names_h === undefined || (m.name_h !== undefined && w.names_h.includes(m.name_h))),
  );
}

const OWN_WORKS_UNPROVEN =
  "This run held no record of the works of the install, so a write by Warden itself in its namespace could not be told apart: judged like any other.";

function kubeSystem(m: Request): boolean {
  return m.namespace === "kube-system";
}

// ---- findings ----

interface Group {
  code: Code;
  key: string;
  account: AccountId;
  region: RegionOrGlobal;
  cluster: ClusterName | undefined;
  rows: Row[];
}

const REQUEST_FIELDS: readonly FieldPath[] = [
  "material.username_h",
  "material.identity",
  "material.verb",
  "material.resource",
  "material.subresource",
  "material.decision",
  "material.code",
  "volatile.count",
];
const FIELDS: Readonly<Record<Code, readonly FieldPath[]>> = {
  ANONYMOUS_ALLOWED: REQUEST_FIELDS,
  RBAC_WRITE_BY_NON_DEPLOYER: [...REQUEST_FIELDS, "material.name_h"],
  AWSAUTH_WRITE: [...REQUEST_FIELDS, "material.aws_auth"],
  ADMISSION_MANAGER_IMPERSONATED: [
    ...REQUEST_FIELDS,
    "material.impersonated",
    "material.impersonated_user_h",
    "material.impersonates_wardensec",
  ],
  TOKEN_FOR_SYSTEM_SA: [...REQUEST_FIELDS, "material.namespace", "material.token_subject_h", "material.name_h"],
  SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER: [...REQUEST_FIELDS, "material.self_namespace"],
  EXEC_OR_ATTACH: [...REQUEST_FIELDS, "material.namespace", "material.namespace_h"],
  SECRET_LIST_BY_NON_CONTROL_PLANE: [...REQUEST_FIELDS, "material.namespace", "material.namespace_h"],
  LEGACY_TOKEN_USE: [...REQUEST_FIELDS, "material.has_credential", "material.bound", "material.agent_class"],
  DENIED_BURST: REQUEST_FIELDS,
  DELETE_BURST: REQUEST_FIELDS,
  NODE_IDENTITY_OFF_NODE: [
    "material.username_h",
    "material.identity",
    "material.source_h",
    "material.iam_arn_h",
    "volatile.count",
  ],
};

function conditionKeys(
  code: string,
  account: string,
  region: string | undefined,
  cluster: string,
  key: string,
): string[] {
  return [code, `acct:${account}`, ...(region ? [`region:${region}`] : []), `cluster:${cluster}`, `k:${key}`];
}

const PRIOR_AUDIT_REGIONS = new WeakMap<RuleCtx, Map<Sha256Hex, string>>();

// Keep a pre-regional board identity only for the region recorded on that row. A namesake gets its own key.
export function auditIdentity(
  ctx: RuleCtx,
  rule: Rule,
  code: string,
  account: string,
  region: string,
  cluster: string | undefined,
  key: string,
): { keys: string[]; facts: Facts } {
  let prior = PRIOR_AUDIT_REGIONS.get(ctx);
  if (!prior) {
    prior = new Map();
    for (const b of ctx.history.baseline) {
      if (
        (b.rule_id === "V-029" || b.rule_id === "V-030") &&
        b.facts.cluster_region === undefined &&
        b.region &&
        b.state !== "RESOLVED"
      )
        prior.set(b.fingerprint, b.region);
    }
    PRIOR_AUDIT_REGIONS.set(ctx, prior);
  }
  const legacy = conditionKeys(code, account, undefined, cluster ?? "", key);
  const fingerprint = fingerprintFor(rule.id, ruleMajor(rule.version), legacy);
  return prior.get(fingerprint) === region
    ? { keys: legacy, facts: {} }
    : { keys: conditionKeys(code, account, region, cluster ?? "", key), facts: { cluster_region: region } };
}

function add(groups: Map<string, Group>, code: Code, key: string, row: Row): void {
  const r = row.record;
  const cluster = r.source.cluster;
  const k = conditionKeys(code, r.source.account, r.source.region, cluster ?? "", key).join("|");
  const g = groups.get(k);
  if (g === undefined)
    groups.set(k, { code, key, account: r.source.account, region: r.source.region, cluster, rows: [row] });
  else g.rows.push(row);
}

function total(g: Group): number {
  return g.rows.reduce((n, r) => n + r.count, 0);
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  g: Group,
  floor: Sev,
  extra: Facts,
  installOwnFact?: VerifiedFact<boolean>,
  liveObject?: EvidenceRecord,
): Finding {
  const head = g.rows[0] as Row;
  const seen = new Set<string>();
  const cited = g.rows.filter((r) => !seen.has(r.record.ahash) && seen.add(r.record.ahash)).slice(0, MAX_CITED);
  const ownFact =
    installOwnFact ??
    verified("ownership", "install_own_kube_work", false, {
      source: head.record.kind,
      kind: "evidence",
      observed_at: head.record.observed_at,
      refs: [head.record.eid],
    });
  const isOwn = isVerifiedTrue(ownFact);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: floor,
    ceiling: isOwn ? "info" : "critical",
    band: isOwn ? ["info", "info"] : rule.band,
    lower: [{ when: ownFact, to: "info" }],
    basis: [
      verified("reach", `eksaudit_${g.code.toLowerCase()}`, true, {
        source: head.record.kind,
        kind: "evidence",
        observed_at: head.record.observed_at,
        refs: [head.record.eid],
      }),
    ],
  });
  const identity = auditIdentity(ctx, rule, g.code, g.account, g.region, g.cluster, g.key);
  return makeFinding(rule, ctx.clock, {
    conditionKeys: identity.keys,
    mode: "log",
    title:
      g.code === CODES.EXEC_OR_ATTACH && POD_TUNNELS.has((g.rows[0] as Row).m.subresource ?? "")
        ? POD_TUNNEL_TITLE
        : TITLES[g.code],
    account: g.account,
    ...(g.region === "global" ? {} : { region: g.region }),
    ...(g.cluster === undefined ? {} : { cluster: g.cluster }),
    resources: [resourceOf(head.record)],
    evidence: [
      ...cited.map((r) => cite(r.record, [...FIELDS[g.code]])),
      ...(liveObject ? [cite(liveObject, ["volatile.defend_access_h"])] : []),
    ],
    facts: {
      code: g.code,
      ...identity.facts,
      cluster_key: g.cluster ?? "",
      key: g.key,
      requests: total(g),
      rows: g.rows.length,
      rows_cited: cited.length,
      // Every row of the group, not only the cited ones.
      ...lastCallAt(g.rows.map((r) => auditRowAt(r.record))),
      ...extra,
    },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...ATTCK[g.code]], sources: [...SOURCES] },
    // Graded here from what was done; whether the endpoint is public is V-012's to prove, never assumed.
    exposure: graded.exposure,
  });
}

function identityOf(g: Group): string {
  return (g.rows[0] as Row).m.identity ?? "other";
}

function principalKey(m: Request): string {
  return m.username_h ?? "";
}

// ---- the hourly checks ----

function anonymousAllowed(rule: Rule, ctx: RuleCtx): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.anonymous")) {
    const m = row.m;
    if (m.identity !== "anonymous" || !answered(m)) continue;
    add(groups, CODES.ANONYMOUS_ALLOWED, `${m.verb ?? ""}:${m.resource ?? ""}:${m.subresource ?? ""}`, row);
  }
  return [...groups.values()].map((g) => {
    const m = (g.rows[0] as Row).m;
    const critical =
      WRITE_VERBS.has(m.verb ?? "") ||
      m.resource === "secrets" ||
      (m.resource === "pods" && POD_ENTRIES.has(m.subresource ?? ""));
    return finding(rule, ctx, g, critical ? "critical" : "high", {
      verb: m.verb ?? "",
      resource: m.resource ?? "",
    });
  });
}

// Only a fresh read of the exact object from the same cluster can vouch for a create.
// The collector stamps the keyed name only after comparing the unreduced role or binding.
function defendGrant(ctx: RuleCtx, row: Row): EvidenceRecord | undefined {
  const { m, record } = row;
  const time = auditRowAt(record);
  if (
    m.verb !== "create" ||
    m.apiGroup !== "rbac.authorization.k8s.io" ||
    !m.name_h ||
    m.namespace !== undefined ||
    m.namespace_h !== undefined ||
    m.subresource !== undefined ||
    m.impersonated !== false ||
    m.decision !== "allow" ||
    !m.code ||
    m.code < 200 ||
    m.code >= 300 ||
    !record.source.cluster ||
    !time ||
    record.volatile.count !== 1
  )
    return undefined;
  const kind =
    m.resource === "clusterroles"
      ? "k8s.rbac_role"
      : m.resource === "clusterrolebindings"
        ? "k8s.rbac_binding"
        : undefined;
  if (!kind) return undefined;
  return ctx.snapshot
    .byKind(kind)
    .find(
      (r) =>
        r.source.account === record.source.account &&
        r.source.region === record.source.region &&
        r.source.cluster === record.source.cluster &&
        r.collector_run_id === ctx.run.run_id &&
        r.volatile.defend_access_h === m.name_h &&
        Date.parse(r.observed_at) >= Date.parse(time),
    );
}

function rbacWrites(rule: Rule, ctx: RuleCtx, managers: ReadonlySet<string>): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.rbac_write")) {
    const m = row.m;
    if (!answered(m) || m.identity === "control_plane" || isDeployer(m, managers)) continue;
    const key = `${principalKey(m)}:${m.resource ?? ""}`;
    const target = m.name_h ? `:${m.name_h}:${m.verb ?? ""}` : "";
    add(groups, CODES.RBAC_WRITE_BY_NON_DEPLOYER, key + target, row);
  }
  return [...groups.values()].map((g) => {
    const head = g.rows[0] as Row;
    const m = head.m;
    const live = g.rows.length === 1 ? defendGrant(ctx, head) : undefined;
    const own =
      live &&
      verified("ownership", "install_own_kube_work", true, {
        source: "V-029.install_own_kube_work",
        kind: "derived",
        observed_at: live.observed_at,
        refs: [head.record.eid, live.eid],
      });
    return finding(
      rule,
      ctx,
      g,
      m.resource === "clusterrolebindings" ? "critical" : "high",
      {
        principal_h: principalKey(m),
        identity: identityOf(g),
        resource: m.resource ?? "",
        ...(m.name_h ? { object_h: m.name_h, verb: m.verb ?? "" } : {}),
        ...(live ? { install_own: true } : {}),
      },
      own,
      live,
    );
  });
}

function awsAuthWrites(rule: Rule, ctx: RuleCtx, managers: ReadonlySet<string>): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.awsauth_write")) {
    const m = row.m;
    if (!answered(m) || m.identity === "control_plane") continue;
    add(groups, CODES.AWSAUTH_WRITE, principalKey(m), row);
  }
  return [...groups.values()].map((g) => {
    const m = (g.rows[0] as Row).m;
    const deployer = isDeployer(m, managers);
    return finding(rule, ctx, g, deployer ? "high" : "critical", {
      principal_h: principalKey(m),
      identity: identityOf(g),
      deployer,
    });
  });
}

function selfAdmission(
  rule: Rule,
  ctx: RuleCtx,
  managers: ReadonlySet<string>,
  live: ReadonlySet<string>,
  works: readonly KubeWorkKeyed[],
): Finding[] {
  const groups = new Map<string, Group>();
  // The install's own writes group apart, row by row, so a judged write never shares a finding with them.
  const own = new Map<string, Group>();
  const read = rows(ctx, "eksaudit.self_admission");
  // The Secrets of kube-system the token controller filled with a service account's token, by cluster and name.
  const secretAt = (row: Row): string =>
    [row.record.source.account, row.record.source.region, row.record.source.cluster ?? "", row.m.name_h ?? ""].join(
      "|",
    );
  const tokenSecrets = new Set(
    read.filter((r) => r.m.fills_token_secret === true && answered(r.m) && r.m.name_h !== undefined).map(secretAt),
  );
  for (const row of read) {
    const m = row.m;
    // Impersonation succeeded whatever the target was then allowed to do: the row exists because the API server
    // accepted the impersonation, so the answer does not decide this one.
    const target = m.impersonated_user_h;
    if (
      live.has(CODES.ADMISSION_MANAGER_IMPERSONATED) &&
      m.impersonated === true &&
      ((target !== undefined && managers.has(target)) || m.impersonates_wardensec === true)
    )
      add(groups, CODES.ADMISSION_MANAGER_IMPERSONATED, `${principalKey(m)}:${target ?? ""}`, row);
    const token = m.resource === "serviceaccounts" && m.subresource === "token" && m.verb === "create";
    if (
      live.has(CODES.TOKEN_FOR_SYSTEM_SA) &&
      token &&
      answered(m) &&
      m.identity !== "control_plane" &&
      (kubeSystem(m) || (m.token_subject_h !== undefined && managers.has(m.token_subject_h)))
    )
      add(groups, CODES.TOKEN_FOR_SYSTEM_SA, `${principalKey(m)}:${m.token_subject_h ?? ""}`, row);
    // A token kept in a Secret is a token minted for a kube-system account, whoever made the Secret: no component does.
    if (
      live.has(CODES.TOKEN_FOR_SYSTEM_SA) &&
      m.resource === "secrets" &&
      m.verb === "create" &&
      kubeSystem(m) &&
      answered(m) &&
      tokenSecrets.has(secretAt(row))
    )
      add(groups, CODES.TOKEN_FOR_SYSTEM_SA, `${principalKey(m)}:secret:${m.name_h ?? ""}`, row);
    // A node writes its own pods' status and events in every namespace, confined there by the Node authorizer.
    const nodeOwn =
      m.identity === "node" && ((m.resource === "pods" && m.subresource === "status") || m.resource === "events");
    if (
      live.has(CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER) &&
      m.self_namespace === true &&
      WRITE_VERBS.has(m.verb ?? "") &&
      answered(m) &&
      m.identity !== "control_plane" &&
      !isDeployer(m, managers) &&
      !nodeOwn
    ) {
      if (installOwn(m, works))
        add(own, CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER, `own:${principalKey(m)}:${m.resource ?? ""}`, row);
      else add(groups, CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER, `${principalKey(m)}:${m.resource ?? ""}`, row);
    }
  }
  // Shown, never judged: graded INFO via the facts layer, so it pages nothing and seeds or joins no case (intel/cases.ts heldBack).
  const shown = [...own.values()].map((g) => {
    const head = g.rows[0] as Row;
    const m = head.m;
    const ownFact = verified("ownership", "install_own_kube_work", true, {
      source: "V-029.install_own_kube_work",
      kind: "derived",
      observed_at: ctx.clock.now,
      refs: [head.record.eid],
    });
    return finding(
      rule,
      ctx,
      g,
      "high",
      {
        principal_h: principalKey(m),
        identity: identityOf(g),
        resource: m.resource ?? "",
        install_own: true,
      },
      ownFact,
    );
  });
  const judged = [...groups.values()].map((g) => {
    const m = (g.rows[0] as Row).m;
    if (g.code === CODES.ADMISSION_MANAGER_IMPERSONATED)
      return finding(rule, ctx, g, "critical", {
        principal_h: principalKey(m),
        identity: identityOf(g),
        target_h: m.impersonated_user_h ?? "",
        target_is_wardensec: m.impersonates_wardensec === true,
      });
    if (g.code === CODES.TOKEN_FOR_SYSTEM_SA)
      return finding(rule, ctx, g, "high", {
        principal_h: principalKey(m),
        identity: identityOf(g),
        // A token kept in a Secret names no account in the audit log: the row says it was a Secret.
        ...(m.token_subject_h === undefined ? { resource: m.resource ?? "" } : { subject_h: m.token_subject_h }),
        kube_system: kubeSystem(m),
      });
    // Judged either way; when the run held no proof of the install's own works, the finding says it could not tell.
    const f = finding(rule, ctx, g, "high", {
      principal_h: principalKey(m),
      identity: identityOf(g),
      resource: m.resource ?? "",
      ...(works.length === 0 ? { own_works: "unproven" } : {}),
    });
    return works.length === 0 ? { ...f, coverage_note: OWN_WORKS_UNPROVEN } : f;
  });
  return [...judged, ...shown];
}

// ---- the daily checks ----

function sensitive(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.sensitive_verb")) {
    const m = row.m;
    if (!answered(m)) continue;
    const ns = m.namespace ?? m.namespace_h ?? "";
    if (live.has(CODES.EXEC_OR_ATTACH) && m.resource === "pods" && POD_ENTRIES.has(m.subresource ?? ""))
      add(groups, CODES.EXEC_OR_ATTACH, `${principalKey(m)}:${ns}:${m.subresource}`, row);
    const person = m.identity === "iam_mapped" || m.identity === "other" || m.identity === "anonymous";
    if (
      live.has(CODES.SECRET_LIST_BY_NON_CONTROL_PLANE) &&
      m.resource === "secrets" &&
      (m.verb === "list" || m.verb === "watch") &&
      person
    )
      add(groups, CODES.SECRET_LIST_BY_NON_CONTROL_PLANE, `${principalKey(m)}:${ns}`, row);
  }
  return [...groups.values()].map((g) => {
    const m = (g.rows[0] as Row).m;
    if (g.code === CODES.EXEC_OR_ATTACH)
      return finding(rule, ctx, g, kubeSystem(m) || m.self_namespace === true ? "critical" : "high", {
        principal_h: principalKey(m),
        identity: identityOf(g),
        subresource: m.subresource ?? "",
        kube_system: kubeSystem(m),
        self_namespace: m.self_namespace === true,
      });
    return finding(rule, ctx, g, "high", {
      principal_h: principalKey(m),
      identity: identityOf(g),
      cluster_wide: m.namespace === undefined && m.namespace_h === undefined,
    });
  });
}

function legacyTokens(rule: Rule, ctx: RuleCtx): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.legacy_token")) {
    const m = row.m;
    if (!answered(m) || m.identity === "control_plane") continue;
    add(groups, CODES.LEGACY_TOKEN_USE, principalKey(m), row);
  }
  return [...groups.values()].map((g) =>
    finding(rule, ctx, g, "high", {
      principal_h: principalKey((g.rows[0] as Row).m),
      controller_agent: g.rows.some((r) => r.m.agent_class === "controller_manager"),
    }),
  );
}

export const DENIED_BURST_REQUESTS = 50;
export const DENIED_BURST_SHAPES = 5;
export const DELETE_BURST_OBJECTS = 25;
export const DELETE_BURST_CRITICAL = 200;
export const DELETE_BURST_NAMESPACES = 3;

function deniedBursts(rule: Rule, ctx: RuleCtx): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.denied")) {
    const m = row.m;
    // The internet probes every public endpoint anonymously all day; a credential mapping its reach is the signal.
    if (m.identity === "control_plane" || m.identity === "anonymous") continue;
    add(groups, CODES.DENIED_BURST, principalKey(m), row);
  }
  return [...groups.values()].flatMap((g) => {
    const requests = total(g);
    if (requests < DENIED_BURST_REQUESTS || g.rows.length < DENIED_BURST_SHAPES) return [];
    return [
      finding(rule, ctx, g, "high", { principal_h: principalKey((g.rows[0] as Row).m), identity: identityOf(g) }),
    ];
  });
}

// Work objects a controller creates and removes all day, so their volume alone says nothing about it.
const TRANSIENT_OBJECTS: ReadonlySet<string> = new Set(["pods", "jobs", "events", "leases", "nodeclaims"]);

function cleansUp(m: Request): boolean {
  return (
    m.identity === "service_account" &&
    m.impersonated === false &&
    m.resource !== undefined &&
    TRANSIENT_OBJECTS.has(m.resource)
  );
}

function deleteBursts(rule: Rule, ctx: RuleCtx, managers: ReadonlySet<string>): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, "eksaudit.delete")) {
    const m = row.m;
    // GitOps prunes, controllers garbage-collect, a kubelet removes its own terminated pods.
    if (!answered(m) || m.identity === "control_plane" || m.identity === "node" || isDeployer(m, managers)) continue;
    if (cleansUp(m)) continue;
    add(groups, CODES.DELETE_BURST, principalKey(m), row);
  }
  return [...groups.values()].flatMap((g) => {
    const objects = total(g);
    if (objects < DELETE_BURST_OBJECTS) return [];
    const namespaces = g.rows.filter((r) => r.m.resource === "namespaces").reduce((n, r) => n + r.count, 0);
    const critical = objects >= DELETE_BURST_CRITICAL || namespaces >= DELETE_BURST_NAMESPACES;
    return [
      finding(rule, ctx, g, critical ? "critical" : "high", {
        principal_h: principalKey((g.rows[0] as Row).m),
        identity: identityOf(g),
        namespaces_deleted: namespaces,
      }),
    ];
  });
}

// Node roles: the roles of instance profiles attached to instances, the principal of each EC2 or Fargate access
// entry, and the roles aws-auth maps to a node's own name template. A hybrid node's entry is apart: its name is any
// host name, so only the name proof can hold for it.
const NODE_ENTRY_TYPES: ReadonlySet<string> = new Set(["EC2_LINUX", "EC2_WINDOWS", "FARGATE_LINUX"]);
const HYBRID_ENTRY_TYPE = "HYBRID_LINUX";

interface Instance {
  region: string;
  address: string | undefined;
  public: string | undefined;
  vpc: string | undefined;
  roles: Set<string>;
}

// What EC2, EKS and the cluster's aws-auth say nodes are, per account. Instances are keyed by their stable id and by
// region and their own address (the interfaces the ec2 collector reads are the cluster's control-plane and endpoint
// ones, never an instance's); `nat` holds each NAT gateway's public addresses by region and network.
interface NodeEstate {
  roles: Set<string>;
  hybrid: Set<string>;
  byId: Map<string, Instance>;
  byAddress: Map<string, Instance>;
  nat: Set<string>;
}

const at = (...parts: string[]): string => parts.join("|");

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function indices(v: unknown, key: string): number[] {
  const o = typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>)[key] : undefined;
  return Array.isArray(o) ? o.filter((i): i is number => typeof i === "number") : [];
}

function estateNodes(ctx: RuleCtx): Map<AccountId, NodeEstate> {
  const out = new Map<AccountId, NodeEstate>();
  const of = (a: AccountId): NodeEstate => {
    let e = out.get(a);
    if (e === undefined) {
      e = { roles: new Set(), hybrid: new Set(), byId: new Map(), byAddress: new Map(), nat: new Set() };
      out.set(a, e);
    }
    return e;
  };
  const profiles = new Map<string, string[]>();
  for (const r of ctx.snapshot.byKind("iam.instance_profile")) {
    const arn = r.material.Arn_h;
    const roles = r.material.Roles;
    if (typeof arn !== "string" || !Array.isArray(roles)) continue;
    profiles.set(
      arn,
      roles.flatMap((x) =>
        typeof x === "object" && x !== null && !Array.isArray(x) && typeof x.Arn_h === "string" ? [x.Arn_h] : [],
      ),
    );
  }
  for (const r of ctx.snapshot.byKind("ec2.instance")) {
    const e = of(r.source.account);
    const p = r.material.IamInstanceProfile;
    const arn = typeof p === "object" && p !== null && !Array.isArray(p) ? str(p.Arn_h) : undefined;
    const roles = new Set(arn === undefined ? [] : profiles.get(arn));
    for (const role of roles) e.roles.add(role);
    const address = str(r.volatile.PrivateIpAddress_h);
    const inst: Instance = {
      region: r.source.region,
      address,
      public: str(r.material.PublicIpAddress_h),
      vpc: str(r.material.VpcId_h),
      roles,
    };
    e.byId.set(r.resource.stable_id_h, inst);
    if (address !== undefined) e.byAddress.set(at(r.source.region, address), inst);
  }
  for (const r of ctx.snapshot.byKind("eks.access_entry")) {
    const role = str(r.material.principalArn_h);
    const type = str(r.material.type) ?? "";
    if (role === undefined) continue;
    if (NODE_ENTRY_TYPES.has(type)) of(r.source.account).roles.add(role);
    else if (type === HYBRID_ENTRY_TYPE) of(r.source.account).hybrid.add(role);
  }
  for (const r of ctx.snapshot.byKind("k8s.aws_auth")) {
    const list = r.material.map_roles;
    if (!Array.isArray(list)) continue;
    for (const i of indices(r.volatile.node_template, "map_roles")) {
      const e = list[i];
      const arn = typeof e === "object" && e !== null && !Array.isArray(e) ? str(e.arn_h) : undefined;
      if (arn !== undefined) of(r.source.account).roles.add(arn);
    }
  }
  for (const r of ctx.snapshot.byKind("ec2.nat_gateway")) {
    const addrs = r.material.NatGatewayAddresses;
    const vpc = str(r.material.VpcId_h);
    if (!Array.isArray(addrs) || vpc === undefined) continue;
    for (const a of addrs) {
      const ip = typeof a === "object" && a !== null && !Array.isArray(a) ? str(a.PublicIp_h) : undefined;
      if (ip !== undefined) of(r.source.account).nat.add(at(r.source.region, vpc, ip));
    }
  }
  return out;
}

interface ClusterView {
  private: boolean | undefined;
  vpc: string | undefined;
  ipv6: boolean;
}

// The cluster's endpoint and network, from its own record: the one named for the claim's cluster, else the only one
// in the scope.
function clusterOf(
  ctx: RuleCtx,
  account: AccountId,
  region: string,
  name: string | undefined,
): ClusterView | undefined {
  const here = [...ctx.snapshot.byKind("eks.cluster")].filter(
    (r) => r.source.account === account && r.source.region === region,
  );
  const named = here.filter((r) => name !== undefined && r.source.cluster === name);
  const r = named.length === 1 ? named[0] : here.length === 1 ? here[0] : undefined;
  if (r === undefined) return undefined;
  const v = r.material.resourcesVpcConfig;
  const cfg = typeof v === "object" && v !== null && !Array.isArray(v) ? v : {};
  const priv = cfg.endpointPrivateAccess;
  const net = r.material.kubernetesNetworkConfig;
  const family = typeof net === "object" && net !== null && !Array.isArray(net) ? net.ipFamily : undefined;
  return { private: typeof priv === "boolean" ? priv : undefined, vpc: str(cfg.vpcId_h), ipv6: family === "ipv6" };
}

type Claim =
  | "ok"
  | "unproven"
  | "not_through_iam"
  | "role_not_a_node_role"
  | "address_not_a_node"
  | "not_the_named_node";

/**
 * Whether a node claim is a node of the estate acting as itself, by the first proof its name allows:
 * - a name carrying an address: the request came from it; on a cluster whose endpoint is public only, from a NAT
 *   gateway of the cluster's network, or from the public address of an instance in that network carrying the role;
 * - a name that is an instance's id: the request came from that instance's address;
 * - any other name: an instance in the claim's region and the cluster's network holds the address and carries the role.
 * What cannot be proven either way (the named instance gone, the cluster's network or record unknown, its region's
 * addresses unread, a hybrid node's free-form name) is unproven, never an outsider.
 */
function judgeNodeClaim(
  m: z.infer<typeof NodeClaim>,
  record: EvidenceRecord,
  estate: NodeEstate | undefined,
  cluster: ClusterView | undefined,
  publicRead: boolean,
): Claim {
  if (m.identity !== "node") return "not_through_iam";
  const role = m.iam_arn_h;
  if (role === undefined || estate === undefined) return "role_not_a_node_role";
  if (m.name_is_source === true && (estate.roles.has(role) || estate.hybrid.has(role))) return "ok";
  if (!estate.roles.has(role)) return estate.hybrid.has(role) ? "unproven" : "role_not_a_node_role";
  const region = record.source.region;
  const source = m.source_h;
  if (source === undefined) return "address_not_a_node";
  if (cluster?.private === false) {
    if (cluster.vpc === undefined) return "unproven";
    if (estate.nat.has(at(region, cluster.vpc, source))) return "ok";
    for (const inst of estate.byId.values()) {
      if (inst.region === region && inst.vpc === cluster.vpc && inst.public === source && inst.roles.has(role))
        return "ok";
    }
    return publicRead ? "address_not_a_node" : "unproven";
  }
  // On an IPv6 cluster a node calls from its IPv6 address while its name carries its IPv4 one.
  if (m.name_is_source === false) return cluster === undefined || cluster.ipv6 ? "unproven" : "not_the_named_node";
  if (m.instance_h !== undefined) {
    const named = estate.byId.get(m.instance_h);
    if (named?.address === undefined) return "unproven";
    if (named.address !== source) return "not_the_named_node";
    return named.roles.has(role) ? "ok" : "role_not_a_node_role";
  }
  const held = estate.byAddress.get(at(region, source));
  const sameNetwork = held?.vpc === undefined || cluster?.vpc === undefined || held.vpc === cluster.vpc;
  return held?.roles.has(role) === true && sameNetwork ? "ok" : "address_not_a_node";
}

function nodeClaims(rule: Rule, ctx: RuleCtx, unproven: Map<string, ScopeRef>): Finding[] {
  const nodes = estateNodes(ctx);
  const groups = new Map<string, Group>();
  const why = new Map<string, string>();
  for (const record of [...ctx.snapshot.byKind("eksaudit.node_identity")].sort(byEid)) {
    const parsed = NodeClaim.safeParse(record.material);
    if (!parsed.success || parsed.data.username_h === undefined) continue;
    const m = parsed.data;
    const { account, region, cluster } = record.source;
    const publicRead = ctx.coverage.needStatus("ec2.instance", { account, region }) === "OK";
    const verdict = judgeNodeClaim(m, record, nodes.get(account), clusterOf(ctx, account, region, cluster), publicRead);
    if (verdict === "ok") continue;
    if (verdict === "unproven") {
      unproven.set(`${account}|${region}`, { account, region });
      continue;
    }
    const v = Volatile.safeParse(record.volatile);
    const row: Row = {
      record,
      m: { username_h: m.username_h, identity: m.identity === "node" ? "node" : "other" },
      count: v.success ? (v.data.count ?? 1) : 1,
    };
    const key = `${m.username_h}:${m.source_h ?? ""}`;
    add(groups, CODES.NODE_IDENTITY_OFF_NODE, key, row);
    why.set(key, verdict);
  }
  return [...groups.values()].map((g) =>
    finding(rule, ctx, g, "high", {
      principal_h: (g.rows[0] as Row).m.username_h ?? "",
      reason: why.get(g.key) ?? "address_not_a_node",
    }),
  );
}

// The scopes where a node claim could be proven neither way this run, by the run that judged them.
const UNPROVEN = new WeakMap<RuleCtx, Map<string, ScopeRef>>();

function unprovenOf(ctx: RuleCtx): Map<string, ScopeRef> {
  const fresh = new Map<string, ScopeRef>();
  UNPROVEN.set(ctx, fresh);
  return fresh;
}

export const V029: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "EKS audit-log behaviors",
  titles: [...Object.values(TITLES), POD_TUNNEL_TITLE],
  pack: "core",
  mode: ["log"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: [...new Set<RuleNeed>(CHECKS.flatMap((c) => c.needs))],
  checkFact: "code",
  checks: CHECKS,
  remediation: "R-09",
  fixtures: {
    positive: [
      "fixtures/rules/V-029/pos/hourly-writes-impersonation-tokens.json",
      "fixtures/rules/V-029/pos/daily-exec-secrets-bursts-nodes.json",
    ],
    negative: ["fixtures/rules/V-029/neg/deployer-control-plane-and-nodes.json"],
    empty: ["fixtures/rules/V-029/empty/eks-audit-receipt-failed.json"],
  },
  // A node claim neither proof could be made for is a scope this run did not see, never a finding.
  unobserved(ctx) {
    return [...(UNPROVEN.get(ctx)?.values() ?? [])].map((scope) => ({
      rule_id: RULE_ID,
      check: CODES.NODE_IDENTITY_OFF_NODE,
      check_fact: "code" as const,
      need: "ec2.instance" as RuleNeed,
      scope,
      status: "PARTIAL" as const,
    }));
  },
  // The hourly run reads the four narrow slices only (model/profile.ts LOG_PROFILE_KINDS): the daily checks rest on
  // rows it never asks for, so there they are unwired, never observed-clean (Principle 7).
  unwired(ctx) {
    if (ctx.run.profile !== "log") return [];
    return DAILY.map((c) => ({ check: c.id, need: c.needs[0] as RuleNeed }));
  },
  evaluate(ctx) {
    const live = new Set(checkCoverage(V029, ctx.coverage).flatMap((c) => (c.evaluable ? [c.check] : [])));
    if (ctx.run.profile === "log") for (const id of DAILY_IDS) live.delete(id);
    const managers: ReadonlySet<string> = new Set<KeyedHash>(ctx.run.admission_managers_h);
    const works = ctx.run.self_kube_works ?? [];
    return [
      ...(live.has(CODES.ANONYMOUS_ALLOWED) ? anonymousAllowed(V029, ctx) : []),
      ...(live.has(CODES.RBAC_WRITE_BY_NON_DEPLOYER) ? rbacWrites(V029, ctx, managers) : []),
      ...(live.has(CODES.AWSAUTH_WRITE) ? awsAuthWrites(V029, ctx, managers) : []),
      ...selfAdmission(V029, ctx, managers, live, works),
      ...sensitive(V029, ctx, live),
      ...(live.has(CODES.LEGACY_TOKEN_USE) ? legacyTokens(V029, ctx) : []),
      ...(live.has(CODES.DENIED_BURST) ? deniedBursts(V029, ctx) : []),
      ...(live.has(CODES.DELETE_BURST) ? deleteBursts(V029, ctx, managers) : []),
      ...(live.has(CODES.NODE_IDENTITY_OFF_NODE) ? nodeClaims(V029, ctx, unprovenOf(ctx)) : []),
    ];
  },
  fingerprint(f): Sha256Hex {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(
        String(f.facts.code),
        f.account,
        f.facts.cluster_region === undefined ? undefined : (f.region ?? "global"),
        String(f.facts.cluster_key ?? ""),
        String(f.facts.key ?? ""),
      ),
    );
  },
};
