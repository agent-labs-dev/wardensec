import type { CheckCopy } from "./templates.js";

// Copy for findings whose fix depends on the kind of resource found, kept beside check-copy.ts so that file stays below
// its line ceiling; merged into CHECK_COPY. An EKS access entry and an aws-auth mapping each get a fix written for their
// own object, never the ClusterRoleBinding one their runbook carries.
export const RESOURCE_COPY: Readonly<Record<string, CheckCopy>> = {
  "V-012::EKS access entry grants cluster-admin": {
    label: "a cluster access entry grants an AWS identity cluster-admin",
    what: "An EKS access entry gives an AWS identity AmazonEKSClusterAdminPolicy: whoever uses that identity is a full cluster administrator, unseen in the cluster's own bindings.",
    fix: "Where the cluster's access entries are defined, replace this entry's AmazonEKSClusterAdminPolicy with a namespace-scoped access policy, or delete the entry if unused.",
  },
  "V-012::aws-auth maps an IAM principal to system:masters": {
    label: "the cluster's identity map grants an AWS identity cluster-admin",
    what: "The aws-auth ConfigMap puts this AWS identity in the cluster's superuser group: whoever can assume it is a full cluster administrator, unseen in the cluster's own bindings.",
    fix: "Where the aws-auth ConfigMap is defined, drop system:masters from this identity; map it to a group bound to a namespaced Role, or to a scoped EKS access entry.",
  },
  "V-100::Secrets Manager secrets not rotated or changed within the year": {
    label: "secrets in the account not rotated or changed for over a year",
    what: "These secrets have rotation off and were neither rotated nor changed for more than 365 days. Secrets named as tokens are reported by V-040 instead.",
    why: "A secret that never changes keeps a leaked copy useful for as long as it lives.",
    fix: "Turn on rotation for each listed secret, or change it and record why it cannot rotate, in the code that owns it.",
    agent:
      "Do not change anything in the live account. Open a pull request in the infrastructure code that owns these secrets that turns on rotation for each; if one cannot rotate, report which and why, and stop. Deliver the change as a pull request against infrastructure code; do not touch your live accounts.",
  },
  "V-009::Role trust policy updated": {
    label: "a role's trust document was updated",
    what: "A call replaced this role's trust document. No diff ties to this call, so this says nothing about what changed: read the cited call.",
  },
};

/**
 * A trust update's own words: how many principal entries the run's diff of the role's trust document added and
 * removed (rules/core/V-009.trust-diff.ts), as an observation. A count says nothing about effect, actions or
 * conditions, so the words never call a change a narrowing or a widening.
 */
export function trustChangeWhat(f: {
  readonly rule_id: string;
  readonly title: string;
  readonly facts?: Readonly<Record<string, unknown>>;
}): { readonly what: string } | undefined {
  const added = f.facts?.principals_added;
  const removed = f.facts?.principals_removed;
  if (f.rule_id !== "V-009" || f.title !== "Role trust policy updated") return undefined;
  if (typeof added !== "number" || typeof removed !== "number") return undefined;
  const n = (k: number) => `${k} principal ${k === 1 ? "entry" : "entries"}`;
  const effect =
    "Whether that widened or narrowed who may assume the role depends on each statement's effect, actions and conditions: read the cited document.";
  if (added === 0 && removed === 0)
    return {
      what: `Warden's diff of the role's trust document shows changes to it, with no principal entry added or removed. ${effect}`,
    };
  return {
    what: `Warden's diff of the role's trust document shows ${n(added)} added and ${n(removed)} removed. ${effect}`,
  };
}

/**
 * Unrotated secrets in the finding's own numbers: how many, and the oldest's days since its later of rotation and
 * change. A count from a read that missed a Region or a page is what was observed, and the words say "at least".
 */
export function secretRotationWhat(f: {
  readonly rule_id: string;
  readonly title: string;
  readonly facts?: Readonly<Record<string, unknown>>;
}): { readonly what: string } | undefined {
  const n = f.facts?.secrets;
  const days = f.facts?.oldest_days;
  if (f.rule_id !== "V-100" || f.facts?.check !== "secret_rotation") return undefined;
  if (typeof n !== "number" || typeof days !== "number") return undefined;
  const whole = f.facts?.complete === true;
  const count = `${whole ? "" : "At least "}${n} ${n === 1 ? "secret has" : "secrets have"}`;
  const observed = whole
    ? ""
    : " Secrets Manager was not read whole in every Region of the account, so this counts those observed.";
  return {
    what: `${count} rotation off and ${n === 1 ? "was" : "were"} neither rotated nor changed for more than 365 days; the oldest was last touched ${days} days ago.${observed}`,
  };
}
