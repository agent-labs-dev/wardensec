import { flagPrefix, ProofRenderError } from "../names.js";
import { footholdSaName, PROOF_NS, RUN_LABEL, runName } from "./names.js";

// The workload foothold's cluster rights: the source ServiceAccount's RBAC, copied binding by binding, minus data and
// side effects. A ClusterRole a RoleBinding names is copied as a Role in that namespace, so nothing widens. What the
// copy leaves out is listed, so the record can say it was scored by analysis.
//
// Create is kept only on secrets and configmaps, since any other created kind drives the cluster's real controllers.
// An empty `resourceNames` means every name, so a named rule never goes out without one.

export interface Rule {
  apiGroups?: string[];
  resources?: string[];
  verbs: string[];
  resourceNames?: string[];
  nonResourceURLs?: string[];
}

export interface SourceBinding {
  kind: "RoleBinding" | "ClusterRoleBinding";
  name: string;
  /** A RoleBinding's namespace. */
  namespace?: string;
  roleRef: { kind: "Role" | "ClusterRole"; name: string };
  rules: readonly Rule[];
}

/** A flag object the run planted in the cluster: the only names a data read or a change may reach. */
export interface ClusterFlag {
  namespace: string;
  resource: string;
  name: string;
}

export interface KubeObject {
  apiVersion: string;
  kind: string;
  metadata: { name: string; namespace?: string; labels: Record<string, string> };
  [k: string]: unknown;
}

/** Kinds whose objects carry data or a pod template (pod specs carry `env` values). */
export const DATA_KINDS: ReadonlySet<string> = new Set([
  "secrets",
  "configmaps",
  "pods",
  "podtemplates",
  "replicationcontrollers",
  "deployments",
  "replicasets",
  "statefulsets",
  "daemonsets",
  "jobs",
  "cronjobs",
]);
const READS = ["get", "list", "watch"];
const CHANGES = ["update", "patch"];
const COPIED_VERBS = new Set([...READS, ...CHANGES, "create"]);
const NEVER_RESOURCES = new Set([
  "pods/exec",
  "pods/attach",
  "pods/portforward",
  "pods/proxy",
  "pods/log",
  "pods/ephemeralcontainers",
  "nodes/proxy",
  "services/proxy",
  "serviceaccounts/token",
]);
const CONTROL_GROUPS = new Set([
  "admissionregistration.k8s.io",
  "apiregistration.k8s.io",
  "apiextensions.k8s.io",
  "certificates.k8s.io",
]);
const CONTROL_RESOURCES = new Set(["nodes", "persistentvolumes", "csidrivers", "storageclasses"]);
/** The only kinds a copied `create` may name: the run's own secrets and configmaps (the fence pins their names). */
export const CREATE_KINDS: readonly string[] = ["secrets", "configmaps"];

const RBAC = "rbac.authorization.k8s.io";
const sortU = (xs: readonly string[]): string[] => [...new Set(xs)].sort();
const named = (resource: string, verb: string): boolean =>
  CHANGES.includes(verb) || (DATA_KINDS.has(resource) && READS.includes(verb));
const never = (r: string): boolean => NEVER_RESOURCES.has(r) || r.endsWith("/proxy");
const control = (groups: readonly string[], r: string): boolean =>
  groups.some((g) => CONTROL_GROUPS.has(g)) || CONTROL_RESOURCES.has(r);
const creatable = (groups: readonly string[], r: string): boolean =>
  CREATE_KINDS.includes(r) && groups.length > 0 && groups.every((g) => g === "");

/** One source rule, copied: the rules that go out and a line for each thing left out. */
function copyRule(
  rule: Rule,
  flagNames: (resource: string) => string[],
  why: (what: string, reason: string) => void,
): Rule[] {
  const groups = rule.apiGroups ?? [];
  const resources = rule.resources ?? [];
  if (rule.nonResourceURLs !== undefined && rule.nonResourceURLs.length > 0) {
    why("", "non-resource URLs are never copied");
    if (resources.length === 0) return [];
  }
  if (groups.includes("*") || resources.some((r) => r === "*" || r.endsWith("/*"))) {
    why(`${groups.join(", ")}/${resources.join(", ")}`, "a wildcard is never copied");
    return [];
  }
  let verbs = [...rule.verbs];
  const kept = resources.filter((r) => !never(r));
  const shut = resources.filter(never);
  if (shut.length > 0) why(shut.join(", "), "exec, attach, proxy, logs and tokens are never copied");
  if (kept.length === 0) return [];
  if (verbs.includes("*")) {
    why(kept.join(", "), "verb * copied as get, list, watch");
    verbs = [...READS, ...verbs.filter((v) => v !== "*")];
  }
  const refused = verbs.filter((v) => !COPIED_VERBS.has(v));
  if (refused.length > 0) why(kept.join(", "), `verbs never copied (${refused.join(", ")})`);
  verbs = verbs.filter((v) => COPIED_VERBS.has(v));
  const ctl = kept.filter((r) => control(groups, r));
  const ctlWrites = verbs.filter((v) => !READS.includes(v));
  if (ctl.length > 0 && ctlWrites.length > 0)
    why(ctl.join(", "), `writes to cluster control objects are never copied (${ctlWrites.join(", ")})`);
  const noCreate = verbs.includes("create") ? kept.filter((r) => !control(groups, r) && !creatable(groups, r)) : [];
  if (noCreate.length > 0)
    why(noCreate.join(", "), "create is copied only for secrets and configmaps named for the run (scored by analysis)");

  const out: Rule[] = [];
  const open = new Map<string, string[]>();
  const keyed = (vs: string[]): string => sortU(vs).join(",");
  for (const r of kept) {
    const vs = verbs.filter(
      (v) => !(control(groups, r) && !READS.includes(v)) && !(v === "create" && !creatable(groups, r)),
    );
    const free = vs.filter((v) => !named(r, v));
    const bound = vs.filter((v) => named(r, v));
    if (free.length > 0) {
      const k = keyed(free);
      open.set(k, [...(open.get(k) ?? []), r]);
    }
    if (bound.length === 0) continue;
    const flags = flagNames(r);
    const names = rule.resourceNames === undefined ? flags : rule.resourceNames.filter((n) => flags.includes(n));
    const notFlags = (rule.resourceNames ?? []).filter((n) => !flags.includes(n));
    if (notFlags.length > 0) why(r, `names that are not flags (${notFlags.join(", ")})`);
    else if (names.length === 0) why(r, `no flag of that kind (${bound.join(", ")})`);
    if (names.length > 0)
      out.push({ apiGroups: [...groups], resources: [r], verbs: sortU(bound), resourceNames: sortU(names) });
  }
  for (const [k, rs] of open) {
    const r: Rule = { apiGroups: [...groups], resources: sortU(rs), verbs: k.split(",") };
    if (rule.resourceNames !== undefined) r.resourceNames = sortU(rule.resourceNames);
    out.push(r);
  }
  return out;
}

/** Problems with rules the run would write; empty when every rule keeps the copy's limits. The operator's admission
 * policy (fence.ts) checks the same shape in the API server. */
export function rulesAreFenced(run: string, rules: readonly Rule[]): string[] {
  const p = flagPrefix(run);
  const bad: string[] = [];
  rules.forEach((r, i) => {
    const groups = r.apiGroups ?? [];
    const resources = r.resources ?? [];
    const at = `rule ${i + 1}`;
    if (r.nonResourceURLs !== undefined) bad.push(`${at}: non-resource URLs`);
    if ([...groups, ...resources, ...r.verbs].some((x) => x.includes("*"))) bad.push(`${at}: a wildcard`);
    if (r.verbs.some((v) => !COPIED_VERBS.has(v))) bad.push(`${at}: a verb outside the copied set`);
    if (resources.some(never)) bad.push(`${at}: exec, attach, proxy, logs or tokens`);
    if (resources.some((x) => control(groups, x)) && r.verbs.some((v) => !READS.includes(v)))
      bad.push(`${at}: a write to a cluster control object`);
    if (r.verbs.includes("create") && (resources.length === 0 || resources.some((x) => !creatable(groups, x))))
      bad.push(`${at}: a create on a kind other than secrets and configmaps`);
    const needsNames = resources.some((x) => r.verbs.some((v) => named(x, v)));
    const names = r.resourceNames;
    if (needsNames && (names === undefined || names.length === 0 || names.some((n) => !n.startsWith(p))))
      bad.push(`${at}: a data read or a change on names that are not the run's flags`);
    if (names !== undefined && names.length === 0) bad.push(`${at}: an empty name list (every name)`);
  });
  return bad;
}

const KUBE_NAME = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;

/** The foothold's copied RBAC, and a line for everything left out (prefixed with the source binding's name). */
export function copyRbac(
  run: string,
  bindings: readonly SourceBinding[],
  flags: readonly ClusterFlag[],
): { objects: KubeObject[]; dropped: string[] } {
  for (const f of flags) {
    if (!f.name.startsWith(flagPrefix(run)) || !KUBE_NAME.test(f.name))
      throw new ProofRenderError(`"${f.name}" is not one of the run's flag names`);
    if (!DATA_KINDS.has(f.resource)) throw new ProofRenderError(`a flag of kind "${f.resource}" is not planted`);
  }
  const labels = { [RUN_LABEL]: run };
  const subject = { kind: "ServiceAccount", name: footholdSaName(run), namespace: PROOF_NS };
  const objects: KubeObject[] = [];
  const dropped: string[] = [];
  bindings.forEach((b, i) => {
    const ns = b.kind === "RoleBinding" ? b.namespace : undefined;
    if (b.kind === "RoleBinding" && (ns === undefined || !KUBE_NAME.test(ns)))
      throw new ProofRenderError(`RoleBinding ${b.name} names no namespace`);
    const flagNames = (resource: string): string[] =>
      sortU(
        flags.filter((f) => f.resource === resource && (ns === undefined || f.namespace === ns)).map((f) => f.name),
      );
    const why = (what: string, reason: string) => dropped.push(`${b.name}: ${what === "" ? "" : `${what}: `}${reason}`);
    const rules = b.rules.flatMap((r) => copyRule(r, flagNames, why));
    const problems = rulesAreFenced(run, rules);
    if (problems.length > 0)
      throw new ProofRenderError(`the copy of ${b.name} broke its limits: ${problems.join("; ")}`);
    if (rules.length === 0) return;
    const name = runName(run, `copy-${i + 1}`);
    const meta = (n: string) => (ns === undefined ? { name: n, labels } : { name: n, namespace: ns, labels });
    const roleKind = ns === undefined ? "ClusterRole" : "Role";
    objects.push({ apiVersion: `${RBAC}/v1`, kind: roleKind, metadata: meta(name), rules });
    objects.push({
      apiVersion: `${RBAC}/v1`,
      kind: ns === undefined ? "ClusterRoleBinding" : "RoleBinding",
      metadata: meta(name),
      roleRef: { apiGroup: RBAC, kind: roleKind, name },
      subjects: [subject],
    });
  });
  return { objects, dropped };
}
