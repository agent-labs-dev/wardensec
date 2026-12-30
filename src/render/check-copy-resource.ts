import type { CheckCopy } from "./templates.js";

// Said once per reply, because a reply is read alone.
export const PR_ONLY =
  "Deliver the change as a pull request against infrastructure code; do not touch your live accounts.";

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

type CopyFinding = {
  readonly rule_id: string;
  readonly title: string;
  readonly facts?: Readonly<Record<string, unknown>>;
};

export const EVERY_KEY_COUNTS =
  "Each key is a password that never expires and works from anywhere, and each has to be tracked down and retired separately.";

const KEY_AUTHOR: Readonly<Record<string, string>> = {
  self: "The user created the newest key.",
  deployer: "A deploy pipeline created the newest key.",
  other: "Someone other than the user created the newest key.",
  unknown: "Warden could not tell who created the newest key.",
};

/** Two live keys with no rotation to confirm, in what the finding knows of the newest one. */
export function standingKeyWhat(f: CopyFinding): { readonly what: string } | undefined {
  if (f.rule_id !== "V-004" || f.facts?.phase !== "standing") return undefined;
  const author =
    f.facts.newest_key_age_days === -1
      ? "Warden could not read when every key was created, so it cannot tell which is the newest."
      : KEY_AUTHOR[String(f.facts.minted_by)];
  return author === undefined ? undefined : { what: `${author} ${EVERY_KEY_COUNTS}` };
}

/** A virtual MFA device deleted with no deactivation beside it: the delete itself took nothing off anybody. */
export function deletedMfaCopy(f: CopyFinding) {
  const { code, deactivated, deleted } = f.facts ?? {};
  if (f.rule_id !== "V-022" || code !== "MFA_DEVICE_DEACTIVATED") return undefined;
  if (deactivated !== 0 || typeof deleted !== "number" || deleted < 1) return undefined;
  return {
    label: "someone deleted a virtual second-factor device",
    what: "A virtual MFA device was deleted, and the events Warden read hold no matching deactivation. AWS deletes a virtual device only once no user has it, so this call took a second factor from nobody.",
    why: "If a user had the device before, the earlier call that took it off them is the one that matters.",
    fix: "Ask the caller what the device was for. If they do not know, find the last DeactivateMFADevice call for it in CloudTrail and check that its user still has a second factor.",
    agent:
      "Do not change anything. Read the cited event, then search CloudTrail event history for the last DeactivateMFADevice call that named the same device. Report who made each call, which user had the device, and whether that user has a second factor now.",
  };
}

/** A role the management account can assume as well as others: whatever the check advises, that way in stays. */
export function keptManagementAccess(
  f: CopyFinding,
  copy: { readonly fix: string; readonly agent: string },
): { readonly fix: string; readonly agent: string } | undefined {
  if (f.rule_id !== "V-041" || f.facts?.trust_management !== true) return undefined;
  if (f.facts.check === "role_management_access_idle") return undefined;
  if (f.facts.check === "role_idle_consumer_unknown")
    return {
      fix: "Keep the role: your organization's management account can assume it, and it may be your only way back into this account. Limit which management-account identities can assume it, and ask who still needs the rest of its trust. Do not quarantine or delete it first.",
      agent: `Do not delete, quarantine or detach anything from this role: the organization's management account can assume it, and it may be the only way back into the account. Find it in the infrastructure code and list everything its trust names. If the team names the management-account identities that need it, open a pull request that limits the management account's part of the trust to them and leaves the rest as it is, with a backup of the original trust document beside the change. Otherwise change nothing and report what you found. ${PR_ONLY}`,
    };
  return {
    fix: `Keep this role and the trust that names your management account: it may be your only way back into this account. Skip any step below that quarantines or deletes the role. ${copy.fix}`,
    agent: `The organization's management account can assume this role, and it may be the only way back into the account. Never delete or quarantine the role, in this pull request or a later one, and keep the trust that names the management account; this comes before every step that follows. ${copy.agent}`,
  };
}
