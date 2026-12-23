import { ECS_TASK_FAMILIES } from "../model/ecs-task-families.js";
// What an uninstall leaves behind, said before anything starts (step 6 and 4.4; 2.7 step 8). Every survivor is derived,
// never assumed: from the install inventory and from what the account's trails were read to be.

import { edgeLogBucketName, STACK_NAMES } from "../install/contract.js";
import { parseArn } from "./live.js";
import type { AwsPlace, FootprintRow, InstallInventory, Place } from "./record.js";

/**
 * Retained inventory handled by the survivor and retained-object paths, including the older address-stack zone.
 * Task revisions have separate administrator cleanup. The edge association ends when its load balancer is deleted.
 */
export const APPLIER_SURVIVORS = [
  "ApplierJournal",
  "ApplierJournalCustody",
  "DeploymentArtifacts",
  "DeploymentArtifactCustody",
] as const;
const applierKeys = APPLIER_SURVIVORS.map((name) => `applier/${name}`);

export const STACK_RETAINS: ReadonlySet<string> = new Set([
  ...applierKeys,
  "base/PublicZone",
  "address/Zone",
  "base/FenceDenyPolicy",
  "member-fence-admin/FenceDenyPolicy",
  "cluster/OidcProvider",
  "cluster/PodIdentityAgent",
  "edge/EdgeLogBucket",
  "base/UserPool",
  "flowlogs/ResultsBucket",
  "hub/AdvisoriesBucket",
  "hub/AuthorityBucket",
  "base/LedgerKey",
  "base/LedgerKeyAlias",
  "hub/LedgerLogGroup",
  "base/SecretsKey",
  "base/SecretsKeyAlias",
  "hub/SignedCodeBucket",
  "hub/SpoolBucket",
  "hub/FirstNoticeBucket",
  "hub/StateBucket",
]);

/**
 * The ECS stack retains these definitions on replacement and deletion. Uninstall removes
 * every retained task definition revision registered by the install, removed by the administrator at uninstall.
 */
export const LEFT_BY_DELETE: ReadonlySet<string> = new Set([
  "ecs/ConsoleTaskDefinition",
  "ecs/EgressTaskDefinition",
  "ecs/LaneTaskDefinition",
  "ecs/PreviewTaskDefinition",
  "ecs/ScannerTaskDefinition",
]);

export function taskRevisionLines(inv: InstallInventory): string[] {
  const families = inv.rows.flatMap((r) =>
    r.origin === "stack:wardensec-ecs" &&
    r.kind === "AWS::ECS::TaskDefinition" &&
    r.state === "present" &&
    ECS_TASK_FAMILIES[r.name]
      ? [ECS_TASK_FAMILIES[r.name] as string]
      : [],
  );
  return families.length
    ? [`Task definition revisions of ${[...new Set(families)].sort().join(", ")}, removed at uninstall.`]
    : [];
}

/**
 * Retained by their stack and left for a person, whatever fate the inventory gives them: the templates retain these
 * because workloads Warden did not make may rely on them (wardensec-cluster.yaml says so beside each).
 */
export const KEEPER_DECIDES: ReadonlySet<string> = new Set([
  "member-fence-admin/FenceDenyPolicy",
  "cluster/OidcProvider",
  "cluster/PodIdentityAgent",
  ...applierKeys,
]);

export const TRAIL_NAME = "wardensec-trail";

export const EDGE_LOGS = "edge/EdgeLogBucket";
export const SIGNING_PROFILE = "hub/CodeSigningProfile";

export type SurvivorReason =
  | "access_logs"
  | "object_lock" // a ledger bucket, under Object Lock COMPLIANCE until its retention ends
  | "ledger_key" // the key or alias for the ledger log group
  | "keeper_decides" // retained because others may rely on it: a person removes it or keeps it
  | "undeclared" // carries the install tag, declared by no template: a person looks at it
  | "only_trail" // wardensec-trail, the account's only trail (or not known not to be), kept by default
  | "trail_kept" // wardensec-trail, kept because the keeper chose to keep it
  // What AWS itself keeps after the delete, on an ECS install: never Warden's to remove.
  | "canceled_signing_profile"
  | "inactive_record" // the deleted ECS cluster's INACTIVE record
  | "service_linked_role"
  | "ecr_service_linked_role"
  | "scheduled_secrets_key";

/** The reasons that are AWS's own keeping, not the install's: they cost nothing and nothing of Warden runs in them. */
export const AWS_KEEPS: ReadonlySet<SurvivorReason> = new Set([
  "canceled_signing_profile",
  "inactive_record",
  "service_linked_role",
  "ecr_service_linked_role",
  "scheduled_secrets_key",
]);

export { KIND_WORDS, SURVIVOR_SENTENCES } from "./uninstall-words.js";

/** The role ECS makes once per account, with the first cluster (EVIDENCE.md of the alpha.3 ECS spike, answer 5). */
export const ECS_SERVICE_LINKED_ROLE = "AWSServiceRoleForECS";
export const ECR_SERVICE_LINKED_ROLE = "AWSServiceRoleForECRPullThroughCache";

export interface Survivor {
  readonly place: Place;
  readonly kind: string;
  /** Warden's own name (a logical id or the trail's name), or estate text when `quarantined`. */
  readonly name: string;
  readonly id: string;
  readonly reason: SurvivorReason;
  readonly usd_month: number | null;
  /** True when `name` and `id` are estate text: render them through the untrusted path only. */
  readonly quarantined: boolean;
  readonly if_present?: true;
}

/**
 * What the trails of the hub account were read to be. `warden_created` is false for a trail of that name the
 * install did not make: it is never Warden's to keep or remove.
 */
export interface TrailFacts {
  readonly place: AwsPlace;
  readonly arn: string;
  readonly warden_created: boolean;
  readonly other_trails: number | null;
}

/** The keeper's choice for the trail. `default` keeps it only when it is the account's only trail. */
export type TrailChoice = "default" | "keep" | "remove";

export type TrailOutcome =
  | { readonly state: "none" } // the install created no trail
  | { readonly state: "not_read" } // the trails were not read: the plan cannot say, and removes nothing
  | { readonly state: "kept"; readonly reason: "only_trail" | "trail_kept" }
  | { readonly state: "removed"; readonly place: AwsPlace; readonly arn: string; readonly leaves_none: boolean };

export interface SurvivorsResult {
  readonly survivors: readonly Survivor[];
  readonly trail: TrailOutcome;
}

const TRAIL_ARN = /^arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:[0-9]{12}:trail\/wardensec-trail$/;

/** `<template>/<logical id>` for a row a template declares; null for the chart, Defend's objects and drift. */
export function templateKey(row: Pick<FootprintRow, "origin" | "part" | "name">): string | null {
  return row.origin.startsWith("stack:") ? `${row.part}/${row.name}` : null;
}

function survivorOfRow(row: FootprintRow): Survivor | null {
  const key = templateKey(row);
  let reason: SurvivorReason | null = null;
  if (key === SIGNING_PROFILE && row.kind === "AWS::Signer::SigningProfile" && row.state === "present")
    reason = "canceled_signing_profile";
  if (
    key &&
    ["base/SecretsKey", "base/SbomKey", "boundaries/ConfirmKey", "base-sign-in/LogsKey"].includes(key) &&
    row.kind === "AWS::KMS::Key" &&
    row.state === "present"
  )
    reason = "scheduled_secrets_key";
  if (key !== null && STACK_RETAINS.has(key)) {
    if (key === EDGE_LOGS) reason = "access_logs";
    else if (KEEPER_DECIDES.has(key)) reason = "keeper_decides";
    else if (row.uninstall === "retained_ledger")
      reason = row.kind.startsWith("AWS::KMS::") ? "ledger_key" : "object_lock";
    else if (row.uninstall === "keeper_task") reason = "keeper_decides";
  }
  if (reason === null) return null;
  return {
    place: row.place,
    kind: row.kind,
    name: row.name,
    id: row.id,
    reason,
    usd_month: reason === "scheduled_secrets_key" || reason === "canceled_signing_profile" ? 0 : row.usd_month,
    quarantined: row.quarantined,
  };
}

/**
 * On an ECS install, what AWS itself keeps once the stacks are deleted: the cluster's INACTIVE record and the
 * account's service-linked roles used by ECS or the image cache.
 */
export function awsKeepsOf(inv: InstallInventory): Survivor[] {
  const ecs = inv.rows.filter((r) => r.state === "present" && r.part === "ecs" && r.origin.startsWith("stack:"));
  const cluster = ecs.find((r) => r.kind === "AWS::ECS::Cluster");

  const keep = (row: FootprintRow, reason: SurvivorReason): Survivor => ({
    place: row.place,
    kind: row.kind,
    name: row.name,
    id: row.id,
    reason,
    usd_month: null,
    quarantined: row.quarantined,
  });
  const out: Survivor[] = [];
  if (cluster !== undefined) out.push(keep(cluster, "inactive_record"));
  // The hub's secrets are not among them: the hub stack's delete removes each with no recovery window, so AWS keeps
  // no record of them afterwards.
  const cache = inv.rows.find((r) => r.state === "present" && templateKey(r) === "gate/ImageCacheRule");
  for (const [role, reason, place] of [
    [ECS_SERVICE_LINKED_ROLE, "service_linked_role", ecs[0]?.place],
    [ECR_SERVICE_LINKED_ROLE, "ecr_service_linked_role", cache?.place],
  ] as const) {
    if (place !== undefined && "account" in place)
      out.push({
        place: { account: place.account, region: "" },
        kind: "AWS::IAM::ServiceLinkedRole",
        name: role,
        id: role,
        reason,
        usd_month: 0,
        quarantined: false,
        ...(reason === "ecr_service_linked_role" ? { if_present: true } : {}),
      });
  }
  return out;
}

function trailOutcome(trail: TrailFacts | null | undefined, choice: TrailChoice): TrailOutcome {
  if (trail === undefined) return { state: "none" };
  if (trail === null) return { state: "not_read" };
  if (!TRAIL_ARN.test(trail.arn) || !trail.arn.includes(`:${trail.place.account}:`)) {
    throw new TypeError("a trail outside wardensec-trail's shape");
  }
  if (!trail.warden_created) return { state: "none" };
  const only = trail.other_trails === null || trail.other_trails === 0;
  if (choice === "keep") return { state: "kept", reason: "trail_kept" };
  if (choice === "default" && only) return { state: "kept", reason: "only_trail" };
  // Removing a trail when the other-trail count was not read would be a guess about whether the account goes dark.
  if (trail.other_trails === null) return { state: "kept", reason: "only_trail" };
  return { state: "removed", place: trail.place, arn: trail.arn, leaves_none: trail.other_trails === 0 };
}

/** The signed removal already bound the hub ARN, even if an earlier removal took the edge stack. */
export function edgeLogsOfHub(hubId: string | null | undefined, install: string) {
  const hub = hubId ? parseArn(hubId) : null;
  if (hub?.service !== "cloudformation" || !hub.resource.startsWith(`stack/${STACK_NAMES.hub}/`)) return null;
  const name = edgeLogBucketName(hub.account, install);
  return { name, arn: `arn:${hub.partition}:s3:::${name}`, place: { account: hub.account, region: hub.region } };
}

/** Without a live trail reading only a complete stack inventory with no trail row rules out an install trail. */
export function inventoryTrail(inv: InstallInventory): null | undefined {
  return inv.unread.some((gap) => gap.source === "stack") ||
    inv.rows.some((row) => row.kind === "AWS::CloudTrail::Trail")
    ? null
    : undefined;
}

/** The survivors of an uninstall of this inventory, in the inventory's order, the trail last. */
export function survivorsOf(
  inv: InstallInventory,
  trail?: TrailFacts | null,
  choice: TrailChoice = "default",
  logs?: ReturnType<typeof edgeLogsOfHub>,
): SurvivorsResult {
  const survivors: Survivor[] = [];
  for (const row of inv.rows) {
    if (row.state === "not_read") continue;
    const s = survivorOfRow(row);
    if (s !== null) survivors.push(s);
  }
  if (logs && !survivors.some((s) => s.reason === "access_logs" && s.id === logs.name)) {
    survivors.push({
      name: "EdgeLogBucket",
      id: logs.name,
      kind: "AWS::S3::Bucket",
      place: logs.place,
      reason: "access_logs",
      quarantined: false,
      usd_month: null,
      if_present: true,
    });
  }
  survivors.push(...awsKeepsOf(inv));
  // Drift the tag search found is not in any stack or the chart's label, so nothing the plan runs removes it.
  for (const row of inv.drift.unexpected) {
    if (row.origin !== "install:tag" || row.id === logs?.arn) continue;
    survivors.push({
      place: row.place,
      kind: row.kind,
      name: row.name,
      id: row.id,
      reason: "undeclared",
      usd_month: row.usd_month,
      quarantined: true,
    });
  }
  const outcome = trailOutcome(trail, choice);
  if (outcome.state === "kept" && trail) {
    survivors.push({
      place: trail.place,
      kind: "AWS::CloudTrail::Trail",
      name: TRAIL_NAME,
      id: trail.arn,
      reason: outcome.reason,
      usd_month: null,
      quarantined: false,
    });
  }
  return { survivors, trail: outcome };
}
