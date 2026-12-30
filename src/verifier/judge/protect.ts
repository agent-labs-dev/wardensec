// The protected set and squatting (H6, H13).
//
// Protected, by an id AWS or the API server wrote: every Warden role and user, `Wardensec-Deploy`,
// `Wardensec-Installer`, the customer's protected roles, the break-glass identities, every role whose trust policy lets
// it assume the deploy role (read at A17 and every run), the account's root user, the instances of the Warden node
// groups and the nodes they back, Warden's buckets and Kubernetes objects. An access entry is protected when its
// principal is; a principal the planner could not resolve to an id cannot be shown unprotected, so it is protected.
//
// Signed principal ARNs and ids both protect. A target whose name, tag, label, annotation or namespace looks like
// ours (begins with "wardensec", any case) but whose id is outside the signed set is `squatted_name`
// (`PROTECTION_SQUATTED`): Defend does not act on it, and the plan prints the containment as commands for the
// customer's own tooling. Protection by id is decided first, so a protected id is never reported as a squat.
//
// Offspring are never squats (item 2): an identity a case actor created after the case's T0 is contained like any
// offspring even when its name or tags look like ours, so a thief cannot shelter what it makes by naming it
// `wardensec-cache-*`. `squatted_name` applies only to identities that existed before T0 or that someone outside the
// case made. `protectingSource` names the signed set that protects a target, for the apply-time check.

import { createHash } from "node:crypto";
import { type DefendTarget, NEVER_ACTED_ON } from "../parse.js";
import { subjectIdsOf } from "./evidence.js";

/** A bound IAM key target includes the owner's ARN and id as well as the key id. */
export function identityPins(t: DefendTarget): readonly string[] {
  if (t.cloud === "k8s") return [String(t.uid)];
  if (t.type === "ec2.instance") return [String(t.instance_id), String(t.arn)];
  if (t.type === "s3.bucket") return [String(t.bucket), String(t.arn)];
  if (t.type === "ecs.task") {
    const arn = String(t.arn);
    const cluster = arn.slice(0, arn.lastIndexOf("/")).replace(":task/", ":cluster/");
    return [arn, cluster].flatMap((v) => [v, v.split("/").pop() ?? "", createHash("sha256").update(v).digest("hex")]);
  }
  if (t.type === "elbv2.listener") return [String(t.arn), createHash("sha256").update(String(t.arn)).digest("hex")];
  if (t.type !== "eks.access_entry" && !String(t.type).startsWith("iam.")) return [];
  const arn = String(t.principal_arn ?? t.arn);
  const digest = (value: string) => createHash("sha256").update(value).digest("hex");
  const role = /^arn:[^:]+:iam::([0-9]{12}):role\/(.+)$/.exec(arn);
  return [...subjectIdsOf(t), digest(arn), ...(role ? [`${role[1]}/${digest(role[2] as string)}`] : [])];
}

export function matchesProtectedPin(t: DefendTarget, ids: ReadonlySet<string>): boolean {
  return identityPins(t).some((pin) => ids.has(pin));
}

/**
 * IAM's reserved names also have a write deny in the deployed act role. An access entry names its principal by ARN
 * only, so a caller that read the principal passes its unique id: the signed list may hold that alone.
 */
export function identityProtected(t: DefendTarget, ids: ReadonlySet<string>, principal_unique_id?: string): boolean {
  const arn = String(t.principal_arn ?? t.arn);
  if (principal_unique_id !== undefined && ids.has(principal_unique_id)) return true;
  return ROOT.test(arn) || NEVER_ACTED_ON.test(arn) || matchesProtectedPin(t, ids);
}

export const PROTECTED_SOURCES = Object.freeze([
  "wardensec",
  "deploy",
  "installer",
  "customer",
  "breakglass",
  "deploy_assumers",
  "instances",
  "buckets",
  "k8s_uids",
] as const);
export type ProtectedSource = (typeof PROTECTED_SOURCES)[number];
export type ProtectedSources = Readonly<Record<ProtectedSource, readonly string[]>>;

export interface ProtectedSet {
  /** IAM unique ids (AROA, AIDA). */
  readonly ids: ReadonlySet<string>;
  readonly instances: ReadonlySet<string>;
  readonly buckets: ReadonlySet<string>;
  readonly k8s_uids: ReadonlySet<string>;
}

const PRINCIPALS: readonly ProtectedSource[] = [
  "wardensec",
  "deploy",
  "installer",
  "customer",
  "breakglass",
  "deploy_assumers",
];

export function buildProtectedSet(s: ProtectedSources): ProtectedSet {
  return Object.freeze({
    ids: new Set(PRINCIPALS.flatMap((k) => s[k])),
    instances: new Set(s.instances),
    buckets: new Set(s.buckets),
    k8s_uids: new Set(s.k8s_uids),
  });
}

/** What the planner read about the target, from AWS-written answers. */
export interface ProtectionFacts {
  /** An access entry's principal, resolved to its unique id; absent when it could not be. */
  readonly principal_unique_id?: string;
  /** A node's instance id from its provider id. */
  readonly node_instance_id?: string;
  /** Tag, label and annotation keys observed on the target. */
  readonly marker_keys?: readonly string[];
  /** A case actor (or its lineage) created the target after the case's T0: offspring, never a squat. */
  readonly offspring?: boolean;
}

const ROOT = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:root$/;
const LOOKS_OURS = /^[Ww][Aa][Rr][Dd][Ee][Nn][Ss][Ee][Cc](?![a-z])/;

function protectedById(t: DefendTarget, set: ProtectedSet, f: ProtectionFacts): boolean {
  if (t.cloud === "k8s") {
    if (set.k8s_uids.has(String(t.uid)) || matchesProtectedPin(t, set.ids)) return true;
    return t.kind === "Node" && f.node_instance_id !== undefined && set.instances.has(f.node_instance_id);
  }
  if (typeof t.arn === "string" && ROOT.test(t.arn)) return true;
  switch (t.type) {
    case "iam.role":
    case "iam.user":
    case "iam.access_key":
      return matchesProtectedPin(t, set.ids);
    case "ecs.task":
      return identityProtected(t, set.ids);
    case "ec2.instance":
      return matchesProtectedPin(t, set.instances) || matchesProtectedPin(t, set.ids);
    case "s3.bucket":
      return matchesProtectedPin(t, set.buckets) || matchesProtectedPin(t, set.ids);
    case "eks.access_entry":
      return (
        ROOT.test(String(t.principal_arn)) ||
        f.principal_unique_id === undefined ||
        identityProtected(t, set.ids) ||
        set.ids.has(f.principal_unique_id)
      );
    default:
      return true;
  }
}

function names(t: DefendTarget): readonly string[] {
  if (t.cloud === "k8s") return [String(t.name), String(t.namespace ?? "")];
  const arn = String(t.arn);
  const out = [
    arn
      .slice(arn.lastIndexOf(":") + 1)
      .split("/")
      .pop() ?? "",
    String(t.bucket ?? ""),
  ];
  if (typeof t.principal_arn === "string") out.push(t.principal_arn.split("/").pop() ?? "");
  // Every path segment of an IAM name counts: `role/wardensec/x` and `role/x/wardensec-y` both look like ours.
  out.push(...(arn.split(":").pop() ?? "").split("/").slice(1));
  return out;
}

export function judgeProtection(
  t: DefendTarget,
  set: ProtectedSet,
  f: ProtectionFacts,
): "protected_target" | "squatted_name" | null {
  if (protectedById(t, set, f)) return "protected_target";
  if (f.offspring === true) return null;
  const looks = [...names(t), ...(f.marker_keys ?? [])].some((n) => LOOKS_OURS.test(n));
  return looks ? "squatted_name" : null;
}

const EMPTY: ReadonlySet<string> = new Set();

/**
 * The first signed source, in PROTECTED_SOURCES order, that protects the target by id; null when none does. The root
 * user and an access entry whose principal is unresolved are protected whatever the sets hold (`wardensec` names it).
 */
export function protectingSource(t: DefendTarget, s: ProtectedSources, f: ProtectionFacts): ProtectedSource | null {
  for (const k of PROTECTED_SOURCES) {
    const only: ProtectedSet = {
      ids: PRINCIPALS.includes(k) ? new Set(s[k]) : EMPTY,
      instances: k === "instances" ? new Set(s.instances) : EMPTY,
      buckets: k === "buckets" ? new Set(s.buckets) : EMPTY,
      k8s_uids: k === "k8s_uids" ? new Set(s.k8s_uids) : EMPTY,
    };
    if (protectedById(t, only, f)) return k;
  }
  return null;
}
