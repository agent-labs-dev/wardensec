import { ORG_POLICIES_STAY } from "../../footprint/organization-words.js";
import type { SurvivorReason } from "../../footprint/survivors.js";
import { staysRendered } from "../../footprint/uninstall-plan.js";
import { BUCKET_CONTENTS } from "../../footprint/uninstall-words.js";
import { KEY_WAIT_DAYS } from "../../install/retained.js";
import type { NameSource } from "./names.js";

// What the stopped uninstall says about the resources its stacks retain: what stays and why, and what it removes after
// the stacks, each by its exact name. Shared by the stack removal, the leftovers and the stopped path itself.

export type KeptReason = Extract<
  SurvivorReason,
  "object_lock" | "ledger_key" | "keeper_decides" | "access_logs" | "canceled_signing_profile"
>;

export interface Kept {
  readonly stack: string;
  readonly source?: NameSource;
  readonly logical?: string;
  readonly name: string;
  readonly kind: string;
  readonly reason: KeptReason;
  readonly scheduled?: number | false | null;
}

export interface Removable {
  readonly stack: string;
  readonly source?: NameSource;
  readonly logical: string;
  readonly kind: string;
  readonly name: string;
  /** The stack it is removed after, when not its own (an ECS task definition waits for the hub and its watcher). */
  readonly after?: string;
}

export interface Protected {
  readonly stack: string;
  readonly logical: string;
  readonly kind: "Alb" | "UserPool";
  readonly name: string;
}

/** The retained resources removed after their stack, in order: the front door's, the zone, the hub's, keys last (alias before key). */
export const REMOVAL_ORDER: readonly string[] = Object.freeze([
  "base/UserPool",
  "base/PublicZone",
  "address/Zone",
  "hub/SpoolBucket",
  "hub/FirstNoticeBucket",
  "hub/AdvisoriesBucket",
  "hub/SignedCodeBucket",
  "hub/LedgerLogGroup",
  "base/SecretsKeyAlias",
  "base/SecretsKey",
  "base/LedgerKeyAlias",
  "base/LedgerKey",
]);

const OWN_NAME = /^[A-Za-z0-9/][A-Za-z0-9._:/@+=-]{0,252}$/;
export const printedName = (s: string): string => (OWN_NAME.test(s) ? s : "‹a name that cannot be shown›");

export function keptEdgeLogLines(name: string, where: { account: string; region: string }): string[] {
  const { account, region } = where;
  if (
    !/^\d{12}$/.test(account) ||
    !/^[a-z]{2}(?:-[a-z]+)+-[0-9]$/.test(region) ||
    !new RegExp(`^wardensec-edge-logs-${account}-[a-z2-7]{8}$`).test(name)
  )
    return [];
  return [
    `${name}: Kept as the record of who reached the console.`,
    `After uninstall, when you no longer need the logs, run \`aws s3 rb s3://${name} --force --region ${region}\`.`,
  ];
}

/**
 * What stays, in the words the signed uninstall uses (staysRendered), at the place the stacks stood. `said` is the
 * ledger key and alias that the locked-storage lines of the same screen explain together, with what the key costs and
 * when the locks end: those two rows are left out here, so one screen says why they stay once.
 */
export function staysLines(
  kept: readonly Kept[],
  unread: readonly string[],
  where: { readonly account: string; readonly region: string },
  said?: { readonly key: string; readonly alias: string },
): string[] {
  const observed: string[] = [];
  const ordinary = kept.flatMap((k) => {
    if (k.reason === "access_logs" && k.kind === "AWS::S3::Bucket") {
      observed.push(...keptEdgeLogLines(k.name, where).map((line) => `  ${line}`));
      return [];
    }
    if (k.scheduled !== undefined || (k.stack === "" && k.kind === "AWS::KMS::Key" && k.reason === "ledger_key")) {
      observed.push(
        typeof k.scheduled === "number"
          ? `  Key ${printedName(k.name)} is scheduled for deletion at ${new Date(k.scheduled).toISOString()}.`
          : k.scheduled === false
            ? `  Key ${printedName(k.name)}: KMS did not report a pending deletion date.`
            : `  Key ${printedName(k.name)} (KMS key): could not check its current deletion schedule.`,
      );
      return [];
    }
    if (said && k.reason === "ledger_key" && (k.name === said.key || k.name === said.alias)) return [];
    return [{ name: k.name, kind: k.kind, reason: k.reason, place: { account: where.account, region: where.region } }];
  });
  const base =
    (observed.length || said) && !ordinary.length && !unread.length
      ? ["What stays, and why:"]
      : staysRendered(ordinary, { unread });
  return [...base, ...observed];
}

/** A bucket the removal could not empty: its stack and policy are gone, so the refusal is not ours, and the bucket stays. */
export const bucketRefusal = (bucket: string, why: string | null, stack: string): string =>
  `${printedName(bucket)} was not emptied (${why ?? "S3 refused its objects"}).${stack === "" ? "" : ` ${stack} is removed, and its bucket policy with it,`} so the refusal is not that policy's: the bucket and its objects stay.`;

const phrase = (r: Pick<Removable, "kind" | "name">): string =>
  r.kind === "AWS::ECS::TaskDefinition"
    ? `the approved revisions of task definition ${printedName(r.name.replace(/^.*:task-definition\/([^:]+):[0-9]+$/, "$1"))}`
    : r.kind === "AWS::Cognito::UserPool"
      ? `the user pool ${printedName(r.name)}`
      : r.kind === "AWS::Route53::HostedZone"
        ? `the DNS zone ${printedName(r.name)}`
        : printedName(r.name);

function namedRemovals(
  rows: readonly Pick<Removable, "kind" | "name">[],
  scheduledKeys: ReadonlyMap<string, number | "absent">,
  planned: boolean,
): string {
  const rest = rows
    .filter((r) => r.kind !== "AWS::KMS::Key")
    .map(phrase)
    .join(", ");
  const keys = rows
    .filter((r) => r.kind === "AWS::KMS::Key")
    .map(({ name }) => {
      const date = scheduledKeys.get(name);
      const key = `key ${printedName(name)}`;
      if (date === "absent") return `${key} (already absent)`;
      if (date !== undefined) return `${key} is scheduled for deletion at ${new Date(date).toISOString()}`;
      return planned ? `request deletion of ${key} with a ${KEY_WAIT_DAYS}-day waiting period` : key;
    });
  return [rest, ...keys].filter(Boolean).join("; ");
}

export const planRemovalsLine = (
  rows: readonly Removable[],
  scheduledKeys: ReadonlyMap<string, number | "absent">,
): string[] =>
  rows.length === 0
    ? []
    : [
        `After their stacks go, this also removes what they kept and nothing locks: ${namedRemovals(rows, scheduledKeys, true)}.`,
        ...(rows.some((row) => row.kind === "AWS::S3::Bucket") ? [BUCKET_CONTENTS] : []),
      ];

export const doneRemovalsLine = (
  rows: readonly Removable[],
  scheduledKeys: ReadonlyMap<string, number | "absent">,
): string[] => (rows.length === 0 ? [] : [`Removed after their stacks: ${namedRemovals(rows, scheduledKeys, false)}.`]);

export const STOPPED_LEAVES = [
  `What this does not reach, and you remove yourself if it exists: Warden stacks in other accounts (wardensec-org in the management account, member StackSets). ${ORG_POLICIES_STAY} This machine keeps its journal and answers until you run warden uninstall --cleanup after removal finishes.`,
  "If setup applied the chart before its first signature, this stopped removal has no approved Kubernetes inventory. Inspect its ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ClusterRole and ClusterRoleBinding objects with your own cluster access.",
  "Inspect namespace wardensec and what it holds the same way before removing anything in it: kubectl get all,roles,rolebindings -n wardensec",
];

/** What the stopped uninstall does not reach. The organization's part is said whatever the cluster still holds. */
export const stoppedLeaves = (kubeWriters: boolean, ecs: boolean): string[] =>
  kubeWriters
    ? [
        "For Warden stacks in other accounts, run warden uninstall in the account where each install was approved.",
        ORG_POLICIES_STAY,
      ]
    : ecs
      ? STOPPED_LEAVES.slice(0, 1)
      : STOPPED_LEAVES;

export {
  ecsAwsKeepsLines,
  installOf,
  namesOf,
  outputs,
  params,
  type Read,
  type StoppedDeps,
  type StoppedResult,
  TEMPLATE_OF,
  waitForHub,
} from "./stopped-plan.js";
