// Which ServiceAccount runs the AWS Load Balancer Controller on a cluster, decided from IAM and EKS facts alone. It is
// deliberately structural, never a name match on the role: a role called "alb-controller" proves nothing, and a
// controller installed under any role name is still a controller.

const list = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string");

// The controller's own ServiceAccount names, as every published install of it spells them.
export const LBC = /(?:load-balancer-controller|lb-controller|alb-controller|alb-ingress-controller)/;

// A Kubernetes ServiceAccount subject, exactly: `system:serviceaccount:<namespace>:<name>`. A wildcard sub is not one
// of these and never matches, which is the point — a role trusting `system:serviceaccount:*:*` tells us nothing about
// which ServiceAccount runs the controller.
export const SERVICE_ACCOUNT =
  /^system:serviceaccount:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?:[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$/;

export interface RoleTrust {
  arn: string;
  name: string;
  statements: Record<string, unknown>[];
}

export interface PodIdentityAssociation {
  namespace: string;
  serviceAccount: string;
}

// The controller's ServiceAccount from IAM roles trusted through the cluster's OIDC provider with an exact sub.
export function irsaControllers(
  trusts: readonly RoleTrust[],
  issuerHost: string,
  selected?: string,
): { sa: string; roleArn: string }[] {
  const out: { sa: string; roleArn: string }[] = [];
  if (issuerHost === "") return out;
  for (const role of trusts) {
    for (const s of role.statements) {
      if (s.Effect !== "Allow" || !list(s.Action).includes("sts:AssumeRoleWithWebIdentity")) continue;
      const principal = s.Principal as { Federated?: unknown } | undefined;
      if (!list(principal?.Federated).some((f) => f.endsWith(`:oidc-provider/${issuerHost}`))) continue;
      const condition = (s.Condition ?? {}) as Record<string, Record<string, unknown> | undefined>;
      for (const op of ["StringEquals", "StringLike"]) {
        for (const sa of list(condition[op]?.[`${issuerHost}:sub`])) {
          if (
            SERVICE_ACCOUNT.test(sa) &&
            (selected === undefined ? LBC.test(sa.split(":")[3] ?? "") : sa === selected)
          ) {
            out.push({ sa, roleArn: role.arn });
          }
        }
      }
    }
  }
  return out;
}

// The same answer from the other mechanism: an association the cluster records, with no IAM read at all.
export function podIdentityControllers(associations: readonly PodIdentityAssociation[], selected?: string): string[] {
  const out: string[] = [];
  for (const a of associations) {
    const sa = `system:serviceaccount:${a.namespace}:${a.serviceAccount}`;
    if (SERVICE_ACCOUNT.test(sa) && (selected === undefined ? LBC.test(a.serviceAccount) : sa === selected))
      out.push(sa);
  }
  return out;
}

// What a caller does with both lists. `absent` is the only verdict that justifies refusing: exactly one of either kind
// is a controller Launch 1 will find, more than one is an ambiguity it refuses, and none is the estate that has not
// installed it yet.
export type ControllerVerdict =
  | { kind: "found"; how: "irsa" | "pod-identity"; serviceAccount: string }
  | { kind: "ambiguous"; seen: readonly string[] }
  | { kind: "absent" };

export function controllerVerdict(irsa: readonly string[], podIdentity: readonly string[]): ControllerVerdict {
  const irsaAccounts = [...new Set(irsa)];
  if (irsaAccounts.length === 1 && irsaAccounts[0] !== undefined) {
    return { kind: "found", how: "irsa", serviceAccount: irsaAccounts[0] };
  }
  const podAccounts = [...new Set(podIdentity)];
  if (irsaAccounts.length === 0 && podAccounts.length === 1 && podAccounts[0] !== undefined) {
    return { kind: "found", how: "pod-identity", serviceAccount: podAccounts[0] };
  }
  const seen = [...irsaAccounts, ...podAccounts];
  return seen.length === 0 ? { kind: "absent" } : { kind: "ambiguous", seen };
}
