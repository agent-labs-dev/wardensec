import { z } from "zod";
import { SELF_NAMESPACE, SELF_SA_PREFIX, SYSTEM_NAMESPACE, TOKEN_CONTROLLER } from "../../normalise/eks-audit.js";

// The `eks-audit` collector's Logs Insights side, pure: the query texts it sends, the row shapes it accepts back, and
// what a row is evidence of (multi-cluster).

export const AUDIT_STREAM_PREFIX = "kube-apiserver-audit-";
export const AUTHENTICATOR_STREAM_PREFIX = "authenticator-";
// The Insights result cap: a query answering exactly this many rows may have been cut.
export const QUERY_LIMIT = 10_000;

export type StreamKind = "audit" | "authenticator";
export const STREAM_PREFIX: Readonly<Record<StreamKind, string>> = {
  audit: AUDIT_STREAM_PREFIX,
  authenticator: AUTHENTICATOR_STREAM_PREFIX,
};

const DECISION = "`annotations.authorization.k8s.io/decision`";
const REASON = "`annotations.authorization.k8s.io/reason`";
const CREDENTIAL = "`user.extra.authentication.kubernetes.io/credential-id.0`";
const POD = "`user.extra.authentication.kubernetes.io/pod-name.0`";
const NODE = "`user.extra.authentication.kubernetes.io/node-name.0`";

// One probe over the newest hour, every stream: the count and the bytes per stream family are the collector's
// scanned-byte rate (it narrows the window before the main queries go out), and the audit family's count is the silence
// check — a control plane that logged nothing in the last hour is SUSPECT_ZERO, never OK.
export const PROBE_QUERY =
  "stats count(*) as n, sum(strlen(@message)) as bytes, min(@timestamp) as first, max(@timestamp) as last by @logStream";

// The audit events worth a row, grouped by who, what and the answer.
const AUDIT_FILTER = `filter @logStream like /^${AUDIT_STREAM_PREFIX}/ and stage = "ResponseComplete"`;
const POD_UID = "`user.extra.authentication.kubernetes.io/pod-uid.0`";
// What the IAM authenticator attaches: the caller's ARN, its role's canonical ARN, the principal id and the session
// name.
const IAM_MAPPED =
  "(ispresent(user.extra.arn.0) or ispresent(user.extra.canonicalArn.0) or ispresent(user.extra.principalId.0) or ispresent(user.extra.sessionName.0))";
const IAM_ARN = "user.extra.canonicalArn.0";
// The kind of credential, from the id the API server gave it. Insights carries an absent field through a comparison as
// null: made present first, so a request with no credential id reads as neither kind.
const CREDENTIAL_KIND = `coalesce(strcontains(${CREDENTIAL}, "JTI="), 0) as jwt, coalesce(strcontains(${CREDENTIAL}, "X509SHA256="), 0) as client_cert`;
const RBAC_OBJECT = 'if(objectRef.apiGroup = "rbac.authorization.k8s.io", objectRef.name, "")';
const REQUEST_FIELDS = `| fields ispresent(${CREDENTIAL}) as has_credential, (ispresent(${POD}) or ispresent(${NODE})) as bound, ispresent(impersonatedUser.username) as impersonated, (objectRef.resource = "configmaps" and objectRef.namespace = "kube-system" and objectRef.name = "aws-auth") as aws_auth, strcontains(userAgent, "kube-controller-manager/") as controller_manager, ${IAM_MAPPED} as iam_mapped, (ispresent(${POD}) and ispresent(${POD_UID})) as pod_bound, strcontains(userAgent, "kube-scheduler/") as scheduler, strcontains(userAgent, "kube-apiserver/") as apiserver, ${IAM_ARN} as iam_arn, ${CREDENTIAL_KIND}`;
const CLASS_FIELDS = `${REQUEST_FIELDS}, ${RBAC_OBJECT} as rbac_object`;
const CLASS_BY = `user.username, verb, objectRef.apiGroup, objectRef.resource, objectRef.subresource, objectRef.namespace, ${DECISION}, responseStatus.code, has_credential, bound, impersonated, aws_auth, controller_manager, iam_mapped, pod_bound, scheduler, apiserver, iam_arn, jwt, client_cert`;
const CLASS_AGGREGATES =
  "| stats count(*) as n, min(@timestamp) as first, max(@timestamp) as last, count_distinct(sourceIPs.0) as sources";
// Keep RBAC creates distinct from other objects without splitting unrelated audit rows by name.
const CLASS_STATS = `${CLASS_AGGREGATES}, count(objectRef.name) as named_requests, count_distinct(objectRef.name) as workload_names, latest(objectRef.name) as workload_name by ${CLASS_BY}, rbac_object`;
const RBAC_WRITE =
  '(objectRef.resource in ["clusterroles", "clusterrolebindings", "roles", "rolebindings"] and verb in ["create", "update", "patch", "delete", "deletecollection", "escalate", "bind"])';
const AWSAUTH_WRITE = '(aws_auth and verb in ["create", "update", "patch", "delete"])';
// A workload, job or webhook configuration written (V-030): the objects that run code or sit in the API server's
// request path.
const WORKLOAD_WRITE =
  '(objectRef.apiGroup in ["apps", "batch", "admissionregistration.k8s.io"] and objectRef.resource in ["deployments", "daemonsets", "statefulsets", "cronjobs", "jobs", "mutatingwebhookconfigurations", "validatingwebhookconfigurations"] and verb in ["create", "update", "patch"] and not ispresent(objectRef.subresource))';
const ANONYMOUS =
  '(user.username = "system:anonymous" and not (requestURI like /^\\/(healthz|readyz|livez|version)(\\?|$)/))';

export const AUDIT_CLASSES_QUERY = [
  AUDIT_FILTER,
  CLASS_FIELDS,
  `| filter objectRef.resource = "secrets" or (objectRef.resource = "pods" and objectRef.subresource in ["exec", "attach", "portforward", "proxy"]) or verb = "impersonate" or impersonated or ${RBAC_WRITE} or ${AWSAUTH_WRITE} or ${ANONYMOUS} or (objectRef.resource = "nodes" and objectRef.subresource = "proxy") or ` +
    `${DECISION} = "forbid" or (user.username like /^system:serviceaccount:/ and has_credential and not bound) or verb in ["delete", "deletecollection"] or ${WORKLOAD_WRITE}`,
  CLASS_STATS,
].join("\n");

// The hourly queries: three narrow slices of the classes query, each one class, in the same row shape, and the
// self-admission query.
export const RBAC_WRITE_QUERY = [AUDIT_FILTER, CLASS_FIELDS, `| filter ${RBAC_WRITE}`, CLASS_STATS].join("\n");
export const AWSAUTH_WRITE_QUERY = [AUDIT_FILTER, CLASS_FIELDS, `| filter ${AWSAUTH_WRITE}`, CLASS_STATS].join("\n");
export const ANONYMOUS_QUERY = [AUDIT_FILTER, CLASS_FIELDS, `| filter ${ANONYMOUS}`, CLASS_STATS].join("\n");

// Self-admission: the requests that would let someone act as the identity the admission policy trusts.
const SELF_WRITE_VERBS = '["create", "update", "patch", "delete", "deletecollection"]';

// The cluster's own machinery running the install's Jobs, left out of the own-namespace writes: an exact identity, the
// credential its component authenticates with, and its routine verbs on its routine resources, never impersonated
// (ROUTINE). A kubelet is vouched for by IAM. The scheduler holds a client certificate (credential id X509SHA256=), which
// only the cluster's CA issues. A controller-manager account holds a service-account token bound to no pod or node:
// that tells it from a pod's token and an IAM mapping, not from a token someone with cluster-admin mints for the same
// account, so its creates stay in (one group: the pods' names are generated) and the mint itself is read by the token
// clause. The agent must match too; any client can set it.
type Credential = "controller" | "scheduler" | "node";
interface RoutineWork {
  readonly user: string;
  readonly credential: Credential;
  readonly resource: string;
  readonly subresource?: string;
  // "" is the core group.
  readonly groups: readonly string[];
  readonly verbs: readonly string[];
}
const KCM = "system:serviceaccount:kube-system:";
const EVENT_VERBS = ["create", "patch", "update"];
const EVENTS: [string, string | undefined, string[], string[]] = [
  "events",
  undefined,
  ["", "events.k8s.io"],
  EVENT_VERBS,
];
const work = (
  user: string,
  credential: Credential,
  rows: readonly [string, string | undefined, string[], string[]][],
) =>
  rows.map(
    ([resource, subresource, groups, verbs]): RoutineWork => ({
      user,
      credential,
      resource,
      subresource,
      groups,
      verbs,
    }),
  );
export const ROUTINE_WORK: readonly RoutineWork[] = [
  ...work(`${KCM}cronjob-controller`, "controller", [
    ["jobs", undefined, ["batch"], ["delete"]],
    ["cronjobs", "status", ["batch"], ["update", "patch"]],
    EVENTS,
  ]),
  ...work(`${KCM}job-controller`, "controller", [
    ["pods", undefined, [""], ["patch", "delete"]],
    ["jobs", "status", ["batch"], ["update", "patch"]],
    EVENTS,
  ]),
  ...work(`${KCM}generic-garbage-collector`, "controller", [
    ["pods", undefined, [""], ["delete"]],
    ["jobs", undefined, ["batch"], ["delete"]],
  ]),
  ...work("system:kube-scheduler", "scheduler", [["pods", "binding", [""], ["create"]], EVENTS]),
  ...work("system:node:", "node", [["pods", "status", [""], ["patch", "update"]], EVENTS]),
];
// Insights carries an absent field through a comparison as null, and null through `and`, `or` and `not`: every value
// the routine test reads is made present first.
const CRED_FIELDS = `| fields coalesce(controller_manager, 0) as cm_agent, coalesce(scheduler, 0) as sched_agent, coalesce(objectRef.resource, "") as res, coalesce(objectRef.subresource, "") as sub, coalesce(objectRef.apiGroup, "") as grp`;
const CREDENTIAL_TEXT: Readonly<Record<Credential, string>> = {
  controller: "cm_agent and jwt and not bound and not iam_mapped",
  scheduler: "sched_agent and client_cert and not bound and not iam_mapped",
  node: "iam_mapped and not bound",
};
const quoted = (xs: readonly string[]) => `[${xs.map((x) => `"${x}"`).join(", ")}]`;
const groupText = (gs: readonly string[]): string => `grp in ${quoted(gs)}`;
// Insights refuses a filter this large in one expression, so each identity's credential test and its routine work are
// fields of their own, and the filter reads them.
const MACHINE_IDS = [...new Map(ROUTINE_WORK.map((w) => [w.user, w])).values()];
const idField = (w: RoutineWork): string => `id_${MACHINE_IDS.findIndex((m) => m.user === w.user)}`;
const ID_FIELDS = `| fields ${MACHINE_IDS.map(
  (w) =>
    `(${w.credential === "node" ? `user.username like /^${w.user}/` : `user.username = "${w.user}"`} and ${CREDENTIAL_TEXT[w.credential]}) as ${idField(w)}`,
).join(", ")}`;
const workText = (w: RoutineWork): string =>
  `(res = "${w.resource}" and sub = "${w.subresource ?? ""}" and ${groupText(w.groups)} and verb in ${quoted(w.verbs)})`;
const ROUTINE_FIELDS = `| fields ${MACHINE_IDS.map(
  (m) =>
    `(not impersonated and ${idField(m)} and (${ROUTINE_WORK.filter((w) => w.user === m.user)
      .map(workText)
      .join(" or ")})) as routine_${idField(m)}`,
).join(", ")}`;
const ROUTINE = `(${MACHINE_IDS.map((m) => `routine_${idField(m)}`).join(" or ")})`;
const SELF_ADMISSION =
  `(impersonated and impersonatedUser.username like /^system:serviceaccount:/) or ` +
  `(objectRef.namespace = "${SELF_NAMESPACE}" and verb in ${SELF_WRITE_VERBS} and not ${ROUTINE}) or ` +
  '(objectRef.resource = "serviceaccounts" and objectRef.subresource = "token" and verb = "create" and not (user.username like /^system:node:/)) or ' +
  // A Secret made in kube-system, and the token controller's write that says it holds a service account's token.
  `(res = "secrets" and grp = "" and sub = "" and objectRef.namespace = "${SYSTEM_NAMESPACE}" and (verb = "create" or (verb = "update" and user.username = "${TOKEN_CONTROLLER}")))`;
// Past the result cap the rows kept are the first in this order: impersonation, then anyone but the machinery (its
// identities with their credentials, as ROUTINE holds them, and the install's own pods).
const MACHINERY = `(${[...MACHINE_IDS.map(idField), `(pod_bound and strcontains(user.username, "${SELF_SA_PREFIX}"))`].join(" or ")})`;
export const SELF_ADMISSION_QUERY = [
  AUDIT_FILTER,
  REQUEST_FIELDS,
  CRED_FIELDS,
  ID_FIELDS,
  ROUTINE_FIELDS,
  `| filter ${SELF_ADMISSION}`,
  `| fields ${MACHINERY} as machinery`,
  `${CLASS_AGGREGATES} by ${CLASS_BY}, objectRef.name, impersonatedUser.username, machinery`,
  "| sort impersonated desc, machinery asc, n desc",
].join("\n");

// Every node claim and where it came from (daily): a `system:node:` username, the IAM role behind it and the request's
// source address, so V-029 can hold the claim to a node of the estate (NODE_IDENTITY_OFF_NODE).
export const NODE_IDENTITY_QUERY = [
  `${AUDIT_FILTER} and user.username like /^system:node:/`,
  `| fields ${IAM_MAPPED} as iam_mapped, ispresent(impersonatedUser.username) as impersonated, ${IAM_ARN} as iam_arn`,
  "| stats count(*) as n, min(@timestamp) as first, max(@timestamp) as last by user.username, sourceIPs.0, iam_mapped, impersonated, iam_arn",
].join("\n");

// The exercised RBAC graph: the binding and role the authorizer named for each allowed request, per identity.
export const RBAC_USE_QUERY = [
  `filter @logStream like /^${AUDIT_STREAM_PREFIX}/ and stage = "ResponseComplete" and ${REASON} like /^RBAC: allowed by / and (not (user.username like /^system:/) or user.username like /^system:serviceaccount:/ or ${IAM_MAPPED})`,
  `| parse ${REASON} /^RBAC: allowed by (?<binding_kind>ClusterRoleBinding|RoleBinding) "(?<binding>[^"]+)" of (?<role_kind>ClusterRole|Role) "(?<role>[^"]+)" to (?<subject_kind>[^ ]+) "(?<subject>[^"]+)"/`,
  "| stats count(*) as n, min(@timestamp) as first, max(@timestamp) as last by user.username, binding_kind, binding, role_kind, role, subject_kind, subject",
].join("\n");

// The aws-auth mapping as exercised: IAM principal → Kubernetes username and groups, granted or denied. Only the three
// fields are parsed out; the line's other values (the caller's address, the STS session, the access key id of an `STS
// response` line) are never selected.
export const AUTHENTICATOR_QUERY = [
  `filter @logStream like /^${AUTHENTICATOR_STREAM_PREFIX}/ and (@message like /msg="access granted"/ or @message like /msg="access denied"/)`,
  '| parse @message /msg="(?<msg>[^"]*)"/',
  '| parse @message /arn="(?<arn>[^"]*)"/',
  '| parse @message /username="(?<username>[^"]*)"/',
  '| parse @message /groups="\\[(?<groups>[^\\]]*)\\]"/',
  "| stats count(*) as n, min(@timestamp) as first, max(@timestamp) as last by msg, arn, username, groups",
].join("\n");

export type ClassSlice = "rbac_write" | "awsauth_write" | "anonymous";
export type HourlyQuery = ClassSlice | "self_admission";
export type QueryName = "probe" | "audit_classes" | "rbac_use" | "authenticator" | "node_identity" | HourlyQuery;
export const QUERY_TEXT: Readonly<Record<QueryName, string>> = {
  probe: PROBE_QUERY,
  audit_classes: AUDIT_CLASSES_QUERY,
  rbac_use: RBAC_USE_QUERY,
  authenticator: AUTHENTICATOR_QUERY,
  rbac_write: RBAC_WRITE_QUERY,
  awsauth_write: AWSAUTH_WRITE_QUERY,
  anonymous: ANONYMOUS_QUERY,
  self_admission: SELF_ADMISSION_QUERY,
  node_identity: NODE_IDENTITY_QUERY,
};

// The hourly queries in the order the collector sends them, and the one class each class slice is evidence of.
export const HOURLY_QUERIES: readonly HourlyQuery[] = ["rbac_write", "awsauth_write", "anonymous", "self_admission"];
export const HOURLY_CLASS: Readonly<Record<ClassSlice, AuditClass>> = {
  rbac_write: "rbac_write",
  awsauth_write: "awsauth_write",
  anonymous: "anonymous",
};

// ---- rows ----

// Insights renders every value as a string: "43096", "1", "2026-09-16 10:10:44.004".
const count = z.string().regex(/^\d+$/).transform(Number);
const flag = z
  .enum(["0", "1"])
  .transform((v) => v === "1")
  .default(false);
const INSIGHTS_TS = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)$/;
const when = z
  .string()
  .regex(INSIGHTS_TS)
  .transform((v) => v.replace(INSIGHTS_TS, "$1T$2Z"));
const text = z.string().min(1).max(512);
const optionalText = z.string().max(512).optional();

// The statuses CloudWatch Logs bills nothing after.
export const INSIGHTS_ENDED: ReadonlySet<string> = new Set(["Complete", "Failed", "Cancelled", "Timeout"]);

// A result row as GetQueryResults hands it over: [{field, value}] per row, folded to one object first.
export type ResultRow = Record<string, string>;

export function foldRow(fields: readonly { field?: string; value?: string }[]): ResultRow {
  const out: ResultRow = {};
  for (const f of fields)
    if (f.field !== undefined && f.value !== undefined && f.field !== "@ptr") out[f.field] = f.value;
  return out;
}

export const ProbeRow = z.object({
  "@logStream": text,
  n: count,
  bytes: z
    .string()
    .regex(/^\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/)
    .transform(Number)
    .pipe(z.int().nonnegative()),
  first: when.optional(),
  last: when.optional(),
});
export type ProbeRow = z.infer<typeof ProbeRow>;

export const ClassRow = z.object({
  "user.username": text,
  verb: text,
  "objectRef.apiGroup": optionalText,
  "objectRef.resource": optionalText,
  "objectRef.subresource": optionalText,
  "objectRef.namespace": optionalText,
  named_requests: count.optional().catch(undefined),
  workload_names: count.optional().catch(undefined),
  workload_name: optionalText.catch(undefined),
  "annotations.authorization.k8s.io/decision": z.enum(["allow", "forbid"]).optional(),
  "responseStatus.code": count.optional(),
  has_credential: flag,
  bound: flag,
  impersonated: flag,
  aws_auth: flag,
  // The controller manager's own service-account identities (resourcequota-controller, garbage collector, …) hold
  // tokens bound to no pod or node, so they read as legacy on every cluster.
  controller_manager: flag,
  // The authenticator's own fields: IAM vouched for the caller; the token is bound to a pod by name and uid; the agent
  // strings of the two other control-plane components the identity list names; the role behind an IAM caller.
  iam_mapped: flag,
  pod_bound: flag,
  scheduler: flag,
  apiserver: flag,
  iam_arn: optionalText,
  // The kind of credential: a service-account token or a client certificate.
  jwt: flag,
  client_cert: flag,
  n: count,
  first: when,
  last: when,
  sources: count.default(0),
});
export type ClassRow = z.infer<typeof ClassRow>;

export const SelfAdmissionRow = ClassRow.extend({
  "objectRef.name": optionalText,
  "impersonatedUser.username": optionalText,
});
export type SelfAdmissionRow = z.infer<typeof SelfAdmissionRow>;

export const NodeIdentityRow = z.object({
  "user.username": text.refine((u) => u.startsWith("system:node:")),
  "sourceIPs.0": optionalText,
  iam_mapped: flag,
  impersonated: flag,
  iam_arn: optionalText,
  n: count,
  first: when,
  last: when,
});
export type NodeIdentityRow = z.infer<typeof NodeIdentityRow>;

export const RbacRow = z.object({
  "user.username": text,
  binding_kind: z.enum(["ClusterRoleBinding", "RoleBinding"]),
  binding: text,
  role_kind: z.enum(["ClusterRole", "Role"]),
  role: text,
  subject_kind: text,
  subject: text,
  n: count,
  first: when,
  last: when,
});
export type RbacRow = z.infer<typeof RbacRow>;

export const AuthRow = z.object({
  msg: z.enum(["access granted", "access denied"]),
  arn: text,
  username: optionalText,
  groups: z.string().max(2048).optional(),
  n: count,
  first: when,
  last: when,
});
export type AuthRow = z.infer<typeof AuthRow>;

// ---- what a row is evidence of ----

// The audit classes, each an evidence kind (`eksaudit.<class>`).
export type AuditClass =
  | "rbac_write"
  | "awsauth_write"
  | "sensitive_verb"
  | "anonymous"
  | "legacy_token"
  | "denied"
  | "delete"
  | "workload_write";

const WRITE_VERBS: ReadonlySet<string> = new Set(["create", "update", "patch", "delete", "deletecollection"]);
const WORKLOAD_GROUPS: ReadonlySet<string> = new Set(["apps", "batch", "admissionregistration.k8s.io"]);
const WORKLOAD_RESOURCES: ReadonlySet<string> = new Set([
  "deployments",
  "daemonsets",
  "statefulsets",
  "cronjobs",
  "jobs",
  "mutatingwebhookconfigurations",
  "validatingwebhookconfigurations",
]);

const WORKLOAD_VERBS: ReadonlySet<string> = new Set(["create", "update", "patch"]);
const RBAC_RESOURCES: ReadonlySet<string> = new Set(["clusterroles", "clusterrolebindings", "roles", "rolebindings"]);
const EXEC_SUBRESOURCES: ReadonlySet<string> = new Set(["exec", "attach", "portforward", "proxy"]);
const READ_VERBS: ReadonlySet<string> = new Set(["get", "list", "watch"]);

export function classifyRow(r: ClassRow): AuditClass[] {
  const out: AuditClass[] = [];
  const user = r["user.username"];
  const resource = r["objectRef.resource"] ?? "";
  const sub = r["objectRef.subresource"] ?? "";
  const verb = r.verb;
  if (WRITE_VERBS.has(verb) && RBAC_RESOURCES.has(resource)) out.push("rbac_write");
  if (WRITE_VERBS.has(verb) && r.aws_auth) out.push("awsauth_write");
  const sensitive =
    (resource === "pods" && EXEC_SUBRESOURCES.has(sub)) ||
    (resource === "secrets" && (READ_VERBS.has(verb) || WRITE_VERBS.has(verb))) ||
    verb === "impersonate" ||
    r.impersonated ||
    ((verb === "escalate" || verb === "bind") && RBAC_RESOURCES.has(resource)) ||
    (resource === "nodes" && sub === "proxy");
  if (sensitive) out.push("sensitive_verb");
  if (user === "system:anonymous") out.push("anonymous");
  if (user.startsWith("system:serviceaccount:") && r.has_credential && !r.bound) out.push("legacy_token");
  if (r["annotations.authorization.k8s.io/decision"] === "forbid") out.push("denied");
  if ((verb === "delete" || verb === "deletecollection") && r["annotations.authorization.k8s.io/decision"] !== "forbid")
    out.push("delete");
  if (
    WORKLOAD_GROUPS.has(r["objectRef.apiGroup"] ?? "") &&
    WORKLOAD_RESOURCES.has(resource) &&
    WORKLOAD_VERBS.has(verb) &&
    sub === "" &&
    r["annotations.authorization.k8s.io/decision"] !== "forbid"
  )
    out.push("workload_write");
  return out;
}

// The self-admission query's filter, re-read in process: a row Insights returned that the filter does not cover is
// dropped, never trusted to the query text alone.
export function isSelfAdmission(r: SelfAdmissionRow): boolean {
  const target = r["impersonatedUser.username"] ?? "";
  if (r.impersonated && target.startsWith("system:serviceaccount:")) return true;
  if (
    r["objectRef.resource"] === "secrets" &&
    !r["objectRef.apiGroup"] &&
    !r["objectRef.subresource"] &&
    r["objectRef.namespace"] === SYSTEM_NAMESPACE &&
    (r.verb === "create" || (r.verb === "update" && r["user.username"] === TOKEN_CONTROLLER))
  )
    return true;
  if (r["objectRef.namespace"] === SELF_NAMESPACE && WRITE_VERBS.has(r.verb) && !routine(r)) return true;
  return (
    r["objectRef.resource"] === "serviceaccounts" &&
    r["objectRef.subresource"] === "token" &&
    r.verb === "create" &&
    !r["user.username"].startsWith("system:node:")
  );
}

const CREDENTIAL_HELD: Readonly<Record<Credential, (r: SelfAdmissionRow) => boolean>> = {
  controller: (r) => r.controller_manager && r.jwt && !r.bound && !r.iam_mapped,
  scheduler: (r) => r.scheduler && r.client_cert && !r.bound && !r.iam_mapped,
  node: (r) => r.iam_mapped && !r.bound,
};

function routine(r: SelfAdmissionRow): boolean {
  if (r.impersonated) return false;
  const user = r["user.username"];
  return ROUTINE_WORK.some(
    (w) =>
      (w.credential === "node" ? user.startsWith(w.user) : user === w.user) &&
      CREDENTIAL_HELD[w.credential](r) &&
      r["objectRef.resource"] === w.resource &&
      (r["objectRef.subresource"] || undefined) === w.subresource &&
      w.groups.includes(r["objectRef.apiGroup"] ?? "") &&
      w.verbs.includes(r.verb),
  );
}

// The stream family a log stream name belongs to, or null for the three the collector does not read.
export function streamKindOf(logStream: string): StreamKind | null {
  if (logStream.startsWith(AUDIT_STREAM_PREFIX)) return "audit";
  if (logStream.startsWith(AUTHENTICATOR_STREAM_PREFIX)) return "authenticator";
  return null;
}

export interface StreamTotals {
  streams: number;
  events: number;
  bytes: number;
  first?: string;
  last?: string;
}

// Probe rows folded per stream family; every family is present, at zero when nothing named it.
export function streamTotals(rows: readonly ProbeRow[]): Record<StreamKind, StreamTotals> {
  const out: Record<StreamKind, StreamTotals> = {
    audit: { streams: 0, events: 0, bytes: 0 },
    authenticator: { streams: 0, events: 0, bytes: 0 },
  };
  for (const r of rows) {
    const kind = streamKindOf(r["@logStream"]);
    if (kind === null) continue;
    const t = out[kind];
    t.streams += 1;
    t.events += r.n;
    t.bytes += r.bytes;
    if (r.first !== undefined && (t.first === undefined || r.first < t.first)) t.first = r.first;
    if (r.last !== undefined && (t.last === undefined || r.last > t.last)) t.last = r.last;
  }
  return out;
}

// The whole group is scanned by every query whatever the stream filter says (Insights filters after the read), so the
// rate is the group's, and the hours a budget buys are shared by every query the collector will send.
export function affordableHours(budgetBytes: number, bytesPerHour: number, queries: number, want: number): number {
  if (want <= 0 || queries <= 0 || budgetBytes <= 0) return 0;
  if (bytesPerHour <= 0) return want;
  return Math.max(0, Math.min(want, Math.floor(budgetBytes / (bytesPerHour * queries))));
}
