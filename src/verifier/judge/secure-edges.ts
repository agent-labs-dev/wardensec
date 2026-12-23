// Secure: close the path they used ("Secure"). It closes only edges an event in the case proves were used; each edge
// maps to one act or to a keeper task with the exact change. A path the attack-path graph shows and nothing used never
// becomes a step here.
//
// An edge names its target by fields AWS wrote in the cited event (the role a session was assumed into, the user a key
// was minted for and the minted key, the bucket, the access entry). An edge into something the attacker created adds
// nothing: the contain stage already holds what an actor created. Defend never writes a trust or permission policy,
// never removes a security group rule, and has no RDS snapshot act at launch: those are keeper tasks. An EBS snapshot or
// an AMI shared outside is unshared, and its box's end never re-shares it.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { ActorId, DefendActor, DefendEventRef, StatementId } from "../../defend/case-input.js";
import type { TaskAsk } from "../../defend/keeper-tasks.js";
import { own } from "../../rules/clauses/event-fields.js";
import { outsideOf, readShares, SHARE_ATTRIBUTE, type ShareEstate, shareKey } from "../actions/unshare.js";
import type { AuthenticEvent } from "../intake/authentic.js";
import { type DefendTarget, readTarget } from "../parse.js";
import type { PlanActionId } from "../plan/records.js";
import { isIdentityCenterRole, userOfKey } from "./actor-acts.js";

export const EDGE_KINDS = Object.freeze([
  /** `AssumeRole` from an actor into a role. */
  "assume_role",
  /** `CreateAccessKey` on a user: the minted key, with its user. */
  "mint_key",
  /** `CreateLoginProfile` or `UpdateLoginProfile` on a user. */
  "login_profile",
  /** `ModifySnapshotAttribute` sharing an EBS snapshot outside. */
  "share_snapshot",
  /** `ModifyImageAttribute` sharing an image outside. */
  "share_image",
  /** `ModifyDBSnapshotAttribute` or `ModifyDBClusterSnapshotAttribute` sharing outside. */
  "share_db_snapshot",
  /** `PutBucketPolicy`, `PutBucketAcl` or `DeletePublicAccessBlock` opening a bucket. */
  "open_bucket",
  "block_source",
  /** `CreateAccessEntry` or `AssociateAccessPolicy` for an actor. */
  "grant_access_entry",
  /** `UpdateAssumeRolePolicy` opening a trust to an outside account. */
  "open_trust",
  /** `AttachRolePolicy` or `PutRolePolicy` granting more. */
  "grant_permission",
  /** `AuthorizeSecurityGroupIngress` from anywhere to an admin port. */
  "open_ingress",
] as const);
export type EdgeKind = (typeof EDGE_KINDS)[number];

export interface SecureEdge {
  readonly kind: EdgeKind;
  /** The actor that used the edge. */
  readonly by: ActorId;
  /** What the edge reached, from fields AWS wrote; null when the event names nothing Defend can target. */
  readonly target: DefendTarget | null;
  /** A minted key (`mint_key`), from the event's response. */
  readonly minted_key?: DefendTarget;
  /** The target was created by an actor of the case. */
  readonly attacker_created: boolean;
  /** A's shared-role test passed for the role: nothing but the lineage called it in the last 24 hours. */
  readonly shared_role_test_passed: boolean;
  readonly because: { readonly statement_ids: readonly StatementId[]; readonly events: readonly DefendEventRef[] };
}

export interface SecureAsk {
  readonly act: PlanActionId;
  readonly target: DefendTarget;
  readonly because: SecureEdge["because"];
}

export const NOT_PLANNED = Object.freeze(["attacker_created", "no_target", "no_act_in_release"] as const);
export type NotPlanned = (typeof NOT_PLANNED)[number];

export interface SecureResult {
  readonly steps: readonly SecureAsk[];
  readonly tasks: readonly TaskAsk[];
  readonly not_planned: readonly { readonly kind: EdgeKind; readonly why: NotPlanned }[];
}

const typeOf = (t: DefendTarget | null): string =>
  t === null ? "" : t.cloud === "k8s" ? String(t.kind) : String(t.type);

/** One edge's secure steps and keeper tasks. */
export function secureEdge(e: SecureEdge, available: ReadonlySet<PlanActionId>): SecureResult {
  const steps: SecureAsk[] = [];
  const tasks: TaskAsk[] = [];
  const not: { kind: EdgeKind; why: NotPlanned }[] = [];
  const out = (): SecureResult => ({ steps, tasks, not_planned: not });
  const step = (act: PlanActionId, target: DefendTarget): boolean => {
    if (!available.has(act)) return false;
    steps.push({ act, target, because: e.because });
    return true;
  };
  if (e.attacker_created) {
    not.push({ kind: e.kind, why: "attacker_created" });
    return out();
  }
  const t = e.target;
  /** The role's fence, or its quarantine when the shared-role test passed; an Identity Center role is the keeper's. */
  const roleStep = (role: DefendTarget): void => {
    if (isIdentityCenterRole(role)) {
      tasks.push({ code: "disable_in_identity_source", target: role });
      return;
    }
    if (e.shared_role_test_passed && step("aws.iam.role.quarantine", role)) return;
    if (!step("aws.iam.role.fence", role)) step("aws.iam.role.quarantine", role);
  };
  switch (e.kind) {
    case "assume_role":
      if (typeOf(t) !== "iam.role") break;
      roleStep(t as DefendTarget);
      return out();
    case "mint_key":
    case "login_profile": {
      if (typeOf(t) !== "iam.user") break;
      if (e.kind === "mint_key" && e.minted_key !== undefined && typeOf(e.minted_key) === "iam.access_key") {
        // The key belongs to the edge's user, or it is not the minted key.
        if (String(userOfKey(e.minted_key).unique_id) === String(t?.unique_id)) {
          step("aws.iam.access_key.deactivate", e.minted_key);
        }
      }
      step("aws.iam.user.fence", t as DefendTarget);
      return out();
    }
    case "open_trust":
    case "grant_permission": {
      const ty = typeOf(t);
      if (ty !== "iam.role" && ty !== "iam.user") break;
      if (ty === "iam.role") roleStep(t as DefendTarget);
      else step("aws.iam.user.fence", t as DefendTarget);
      // The permanent fix is the keeper's: Defend never writes a trust or permission policy.
      tasks.push({
        code: e.kind === "open_trust" ? "fix_trust_policy" : "remove_granted_permission",
        target: t as DefendTarget,
      });
      return out();
    }
    case "block_source":
      if (typeOf(t) !== "wafv2.ipset") break;
      step("aws.wafv2.ipset.block", t as DefendTarget);
      return out();
    case "open_bucket":
      if (typeOf(t) !== "s3.bucket") break;
      if (!step("aws.s3.bucket.block_public", t as DefendTarget)) not.push({ kind: e.kind, why: "no_act_in_release" });
      return out();
    case "grant_access_entry":
      if (typeOf(t) !== "eks.access_entry") break;
      if (!step("aws.eks.access_entry.suspend", t as DefendTarget)) {
        not.push({ kind: e.kind, why: "no_act_in_release" });
      }
      return out();
    case "share_db_snapshot":
      tasks.push({ code: "unshare_db_snapshot" });
      return out();
    case "open_ingress":
      // Isolating the instances behind it is the contain stage's, when they are actors; removing a rule is excluded.
      tasks.push({ code: "remove_ingress_rule" });
      return out();
    case "share_snapshot":
    case "share_image": {
      const kind = e.kind === "share_snapshot" ? "ec2.snapshot" : "ec2.image";
      if (typeOf(t) !== kind) break;
      const act = e.kind === "share_snapshot" ? "aws.ec2.snapshot.unshare" : "aws.ec2.image.unshare";
      if (!step(act, t as DefendTarget)) not.push({ kind: e.kind, why: "no_act_in_release" });
      return out();
    }
  }
  not.push({ kind: e.kind, why: "no_target" });
  return out();
}

/** Every edge's steps and tasks, in the edges' order. */
export function secureEdges(edges: readonly SecureEdge[], available: ReadonlySet<PlanActionId>): SecureResult {
  const rs = edges.map((e) => secureEdge(e, available));
  return {
    steps: rs.flatMap((r) => r.steps),
    tasks: rs.flatMap((r) => r.tasks),
    not_planned: rs.flatMap((r) => r.not_planned),
  };
}

/** A citation alone is not attribution. Match the AWS caller to the independently pinned actor. */
export function madeBy(event: AuthenticEvent, a: DefendActor): boolean {
  const id = event.detail.userIdentity;
  const e = a.exact;
  if (
    !e ||
    a.entry !== "lineage" ||
    event.detail.errorCode ||
    event.detail.errorMessage ||
    own(id, "accountId") !== event.account ||
    (event.detail.awsRegion && event.detail.awsRegion !== event.region)
  )
    return false;
  if (e.kind === "iam.access_key")
    return (
      own(id, "accessKeyId") === e.target.key_id &&
      own(id, "arn") === e.target.arn &&
      own(id, "principalId") === e.target.unique_id
    );
  if (e.kind !== "iam.user" && e.kind !== "iam.role" && e.kind !== "sts.session") return false;
  const t = e.kind === "sts.session" ? e.issuer : e.target;
  const caller = t.type === "iam.role" ? own(own(id, "sessionContext"), "sessionIssuer") : id;
  return typeof t.unique_id === "string" && own(caller, "arn") === t.arn && own(caller, "principalId") === t.unique_id;
}

export function exposureOf(
  e: AuthenticEvent,
  partition: string,
  estate: ShareEstate,
  entries: readonly DefendTarget[] = [],
) {
  const { account, region, event_name: name, event_source: service, detail } = e;
  const req = detail.requestParameters;
  const base = { cloud: "aws", account, region };
  try {
    if (service === "ec2.amazonaws.com" && (name === "ModifySnapshotAttribute" || name === "ModifyImageAttribute")) {
      const kind = name === "ModifyImageAttribute" ? "image" : "snapshot";
      const id = own(req, `${kind}Id`);
      const added = readShares(own(own(own(req, SHARE_ATTRIBUTE[kind]), "add"), "items"), kind);
      if (typeof id !== "string" || !added) return null;
      const outside = outsideOf(added, estate);
      if (!outside.length) return null;
      const target = readTarget({
        ...base,
        type: `ec2.${kind}`,
        arn: ["arn", partition, "ec2", region, "", `${kind}/${id}`].join(":"),
        [`${kind}_id`]: id,
      });
      return {
        kind: kind === "image" ? "share_image" : "share_snapshot",
        target,
        shares: outside.map((x) => ("group" in x ? "all" : "userId" in x ? x.userId : shareKey(x))),
      } as const;
    }
    if (service === "s3.amazonaws.com") {
      const bucket = own(req, "bucketName");
      const block = own(req, "PublicAccessBlockConfiguration") ?? own(req, "publicAccessBlockConfiguration");
      const acl = own(req, "x-amz-acl");
      const policy = own(own(req, "bucketPolicy"), "Statement");
      const open =
        name === "DeleteBucketPublicAccessBlock" ||
        (name === "PutBucketPublicAccessBlock" &&
          ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"].some(
            (k) => own(block, k) === false,
          )) ||
        (name === "PutBucketAcl" &&
          typeof acl === "string" &&
          /^(public-read(-write)?|authenticated-read)$/.test(acl)) ||
        (name === "PutBucketPolicy" &&
          (Array.isArray(policy) ? policy : [policy]).some(
            (s) =>
              own(s, "Effect") === "Allow" &&
              !own(s, "Condition") &&
              (own(s, "Principal") === "*" || own(own(s, "Principal"), "AWS") === "*"),
          ));
      if (!open || typeof bucket !== "string") return null;
      return {
        kind: "open_bucket",
        target: readTarget({
          ...base,
          region: "global",
          type: "s3.bucket",
          arn: `arn:${partition}:s3:::${bucket}`,
          bucket,
        }),
      } as const;
    }
    if (
      service === "eks.amazonaws.com" &&
      ["CreateAccessEntry", "AssociateAccessPolicy", "UpdateAccessEntry"].includes(name)
    ) {
      const entry = own(detail.responseElements, "accessEntry");
      const cluster = own(req, "clusterName");
      const principal_arn = own(req, "principalArn");
      const resources = Array.isArray(detail.resources)
        ? detail.resources.filter((r) => own(r, "type") === "AWS::EKS::AccessEntry")
        : [];
      const matches = entries.filter(
        (t) =>
          t.region === region && t.account === account && t.cluster === cluster && t.principal_arn === principal_arn,
      );
      const arn = own(entry, "accessEntryArn") ?? own(resources[0], "ARN") ?? matches[0]?.arn;
      const groups = own(req, "kubernetesGroups");
      const policy = own(req, "policyArn");
      if (
        typeof cluster !== "string" ||
        typeof principal_arn !== "string" ||
        typeof arn !== "string" ||
        resources.length > 1 ||
        matches.length > 1 ||
        (matches.length === 1 && matches[0]?.arn !== arn) ||
        (name === "AssociateAccessPolicy" && typeof policy !== "string") ||
        (name === "UpdateAccessEntry" &&
          (!Array.isArray(groups) || !groups.length || !groups.every((x) => typeof x === "string"))) ||
        (entry && (own(entry, "principalArn") !== principal_arn || own(entry, "clusterName") !== cluster)) ||
        (resources.length && own(resources[0], "ARN") !== arn)
      )
        return null;
      const target = readTarget({ ...base, type: "eks.access_entry", cluster, principal_arn, arn });
      return { kind: "grant_access_entry", target, policy, groups } as const;
    }
  } catch {
    return null;
  }
  return null;
}

export function stillExposed(
  change: NonNullable<ReturnType<typeof exposureOf>>,
  prior: Readonly<Record<string, Json>>,
) {
  if (change.kind === "grant_access_entry") {
    const policies = own(prior, "policies");
    const groups = own(prior, "groups");
    if (change.policy && (!Array.isArray(policies) || !policies.some((p) => own(p, "policyArn") === change.policy)))
      return false;
    return !Array.isArray(change.groups) || (Array.isArray(groups) && change.groups.every((g) => groups.includes(g)));
  }
  if (change.kind === "open_bucket") return !Object.values(prior).every((v) => v === true);
  const outside = own(prior, "outside_accounts");
  return change.shares.some((s) =>
    s === "all" ? own(prior, "public") === true : Array.isArray(outside) && outside.includes(s),
  );
}
