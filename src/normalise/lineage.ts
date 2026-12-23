import {
  type KeyedHash,
  LINEAGE_OUTSIDE_MAX,
  LINEAGE_WORKLOADS_MAX,
  type LineageFacts,
  type WorkloadKind,
} from "../model/index.js";
import type { KeyedHasher } from "./handles.js";
import { parsePolicyJson } from "./policy-json.js";

// The lineage facts of one CloudTrail record, decided here while the raw record is in memory: what the call
// created, minted or handed to a workload, from AWS-written request and response fields only, each leaving as a keyed
// hash.

const ACCOUNT_RE = /^[0-9]{12}$/;
const ASSUMED_ROLE_ARN = /^arn:[a-z-]+:sts::([0-9]{12}):assumed-role\/([^/]+)\/(.+)$/;
const ROLE_ARN = /^arn:[a-z-]+:iam::([0-9]{12}):role\/(?:.*\/)?([^/]+)$/;
const PRINCIPAL_ACCOUNT = /^arn:[a-z-]+:(?:iam|sts)::([0-9]{12}):/;
const LAMBDA_CREATE = /^CreateFunction(?:[0-9]{8})?$/;
const LAMBDA_UPDATE_CONFIG = /^UpdateFunctionConfiguration(?:[0-9]{8}(?:v[0-9])?)?$/;
const STS_ROLE_MINTS: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"]);

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function at(obj: unknown, path: string): unknown {
  let cur = obj;
  for (const seg of path.split(".")) {
    if (!isObject(cur)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

function list(v: unknown): unknown[] {
  return Array.isArray(v) ? v : v === undefined ? [] : [v];
}

/** An IAM user's identity key, as both the principal and a request naming the user key it. */
export function userKey(account: string, name: string): string {
  return `user:${account}:${name}`;
}

/** A role's identity key, as both a role session's issuer and a request naming or assuming the role key it. */
export function roleKey(account: string, name: string): string {
  return `role:${account}:${name}`;
}

/** The principal-side keys (EventPrincipal.name_h, session_name_h) from a record's userIdentity. */
export function principalNames(
  identity: Record<string, unknown>,
  account: string,
  keyed: KeyedHasher,
): { name_h?: KeyedHash; session_name_h?: KeyedHash } {
  const type = str(identity.type);
  if (type === "IAMUser") {
    const name = str(identity.userName);
    return name === undefined ? {} : { name_h: keyed(userKey(account, name)) };
  }
  if (type !== "AssumedRole") return {};
  const m = ASSUMED_ROLE_ARN.exec(str(identity.arn) ?? "");
  if (m === null) return {};
  const issuer = at(identity, "sessionContext.sessionIssuer");
  const issuerName = isObject(issuer) && str(issuer.type) === "Role" ? str(issuer.userName) : undefined;
  const issuerAccount = isObject(issuer) ? str(issuer.accountId) : undefined;
  const roleName = issuerName ?? (m[2] as string);
  const roleAccount = issuerAccount !== undefined && ACCOUNT_RE.test(issuerAccount) ? issuerAccount : (m[1] as string);
  return { name_h: keyed(roleKey(roleAccount, roleName)), session_name_h: keyed(m[3] as string) };
}

function policyDoc(v: unknown): Record<string, unknown> | undefined {
  if (isObject(v)) return v;
  if (typeof v !== "string") return undefined;
  try {
    const doc = parsePolicyJson(v);
    return isObject(doc) ? doc : undefined;
  } catch {
    return undefined;
  }
}

/** A positive, narrow trust statement about the CreateRole request at the time it succeeded. */
export function serviceOnlyRoleTrust(raw: unknown): boolean {
  const doc = policyDoc(raw);
  const statements = list(doc?.Statement);
  const allows = statements.filter((s) => isObject(s) && s.Effect === "Allow");
  return (
    allows.length > 0 &&
    statements.every((s) => {
      if (!isObject(s)) return false;
      if (s.Effect === "Deny") return true;
      if (s.Effect !== "Allow" || !isObject(s.Principal) || s.NotPrincipal !== undefined || s.NotAction !== undefined)
        return false;
      return (
        Object.keys(s.Principal).every((key) => key === "Service") &&
        list(s.Principal.Service).length > 0 &&
        list(s.Principal.Service).every(
          (p) => typeof p === "string" && /^[a-z0-9.-]+\.amazonaws\.com(?:\.cn)?$/.test(p),
        ) &&
        list(s.Action).length === 1 &&
        list(s.Action)[0] === "sts:AssumeRole"
      );
    })
  );
}

// AWS accounts a trust policy's Allow statements name as principals, outside the organisation and the event's own.
function outsideAccounts(doc: unknown, account: string, org: ReadonlySet<string>): string[] {
  const d = policyDoc(doc);
  if (d === undefined) return [];
  const found = new Set<string>();
  for (const st of list(d.Statement)) {
    if (!isObject(st) || str(st.Effect) !== "Allow" || !isObject(st.Principal)) continue;
    for (const p of list(st.Principal.AWS)) {
      const s = str(p);
      if (s === undefined) continue;
      const acct = ACCOUNT_RE.test(s) ? s : PRINCIPAL_ACCOUNT.exec(s)?.[1];
      if (acct !== undefined && acct !== account && !org.has(acct)) found.add(acct);
    }
  }
  return [...found].sort().slice(0, LINEAGE_OUTSIDE_MAX);
}

// The plain function name from a name, a partial ARN or a full ARN (`…:function:<name>[:qualifier]`).
function functionName(v: string): string {
  const i = v.indexOf("function:");
  return i === -1 ? v : (v.slice(i + "function:".length).split(":")[0] ?? v);
}

function lastSegment(arn: string): string {
  return arn.slice(arn.lastIndexOf("/") + 1);
}

interface Workload {
  kind: WorkloadKind;
  passed?: string;
  ids: string[];
}

// The workload a call created and the role (or instance profile, or principal) it handed it (workload edges).
function workloadOf(source: string, name: string, req: unknown, res: unknown): Workload | undefined {
  if (source === "ec2.amazonaws.com" && name === "RunInstances") {
    const ids = list(at(res, "instancesSet.items")).flatMap((i) => str(at(i, "instanceId")) ?? []);
    const passed = str(at(req, "iamInstanceProfile.arn")) ?? str(at(req, "iamInstanceProfile.name"));
    return { kind: "instance", ...(passed === undefined ? {} : { passed }), ids };
  }
  if (source === "lambda.amazonaws.com" && (LAMBDA_CREATE.test(name) || LAMBDA_UPDATE_CONFIG.test(name))) {
    const fn = str(at(res, "functionName")) ?? str(at(req, "functionName"));
    const passed = str(at(req, "role"));
    return {
      kind: "function",
      ...(passed === undefined ? {} : { passed }),
      ids: fn === undefined ? [] : [functionName(fn)],
    };
  }
  if (source === "ecs.amazonaws.com" && (name === "RunTask" || name === "StartTask")) {
    const ids = list(at(res, "tasks")).flatMap((t) => {
      const arn = str(at(t, "taskArn"));
      return arn === undefined ? [] : [lastSegment(arn)];
    });
    const passed = str(at(req, "overrides.taskRoleArn"));
    return { kind: "task", ...(passed === undefined ? {} : { passed }), ids };
  }
  if (source === "ecs.amazonaws.com" && name === "CreateService") {
    const arn = str(at(res, "service.serviceArn"));
    const passed = str(at(req, "role"));
    return { kind: "service", ...(passed === undefined ? {} : { passed }), ids: arn === undefined ? [] : [arn] };
  }
  if (source === "eks.amazonaws.com" && (name === "CreateAccessEntry" || name === "AssociateAccessPolicy")) {
    const cluster = str(at(req, "clusterName"));
    const passed = str(at(req, "principalArn"));
    const ids = cluster === undefined || passed === undefined ? [] : [`eks-access:${cluster}:${passed}`];
    return { kind: "access_entry", ...(passed === undefined ? {} : { passed }), ids };
  }
  if (source === "eks.amazonaws.com" && name === "CreatePodIdentityAssociation") {
    const cluster = str(at(req, "clusterName"));
    const ns = str(at(req, "namespace"));
    const sa = str(at(req, "serviceAccount"));
    const passed = str(at(req, "roleArn"));
    const ids = cluster === undefined || ns === undefined || sa === undefined ? [] : [`eks-pod:${cluster}:${ns}:${sa}`];
    return { kind: "pod_identity", ...(passed === undefined ? {} : { passed }), ids };
  }
  return undefined;
}

/** The lineage facts of one raw CloudTrail record, or undefined when it names nothing the lineage tree reads. */
export function lineageFactsOf(
  raw: Record<string, unknown>,
  account: string,
  org: ReadonlySet<string>,
  keyed: KeyedHasher,
): LineageFacts | undefined {
  const source = str(raw.eventSource) ?? "";
  const name = str(raw.eventName) ?? "";
  const req = raw.requestParameters;
  const res = raw.responseElements;
  const out: {
    user_h?: KeyedHash;
    role_h?: KeyedHash;
    cred_h?: KeyedHash;
    workload?: WorkloadKind;
    passed_h?: KeyedHash;
    workloads_h?: KeyedHash[];
    outside?: string[];
  } = {};
  if (source === "iam.amazonaws.com") {
    const user = str(at(req, "userName"));
    if (user !== undefined) out.user_h = keyed(userKey(account, user));
    const role = str(at(req, "roleName"));
    if (role !== undefined) out.role_h = keyed(roleKey(account, role));
    if (name === "CreateServiceSpecificCredential") {
      const id = str(at(res, "serviceSpecificCredential.serviceSpecificCredentialId"));
      if (id !== undefined) out.cred_h = keyed(id);
    }
    const trust =
      name === "CreateRole"
        ? at(req, "assumeRolePolicyDocument")
        : name === "UpdateAssumeRolePolicy"
          ? at(req, "policyDocument")
          : undefined;
    const outside = trust === undefined ? [] : outsideAccounts(trust, account, org);
    if (outside.length > 0) out.outside = outside;
  }
  if (source === "sts.amazonaws.com" && STS_ROLE_MINTS.has(name)) {
    const m = ROLE_ARN.exec(str(at(req, "roleArn")) ?? "");
    if (m !== null) out.role_h = keyed(roleKey(m[1] as string, m[2] as string));
  }
  const w = workloadOf(source, name, req, res);
  if (w !== undefined && (w.ids.length > 0 || w.passed !== undefined)) {
    out.workload = w.kind;
    if (w.passed !== undefined) out.passed_h = keyed(w.passed);
    const ids = [...new Set(w.ids)].sort().slice(0, LINEAGE_WORKLOADS_MAX);
    if (ids.length > 0) out.workloads_h = ids.map((i) => keyed(i));
  }
  return Object.keys(out).length === 0 ? undefined : (out as LineageFacts);
}
