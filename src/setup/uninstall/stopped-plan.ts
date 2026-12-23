import type { FoldState } from "../../authority/kernel/fold.js";
import { ECS_SERVICE_LINKED_ROLE } from "../../footprint/survivors.js";
import { type StayItem, stayText } from "../../footprint/uninstall-plan.js";
import type { AwsActionPair, AwsCaller } from "../../install/aws-call.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import type { WindowPort } from "../../install/deploy-window.js";
import { deployRoleArn } from "../../install/removal-evidence.js";
import type { RemovalScope } from "../../install/removal-target.js";
import type { Credentials, Transport } from "../../install/retained.js";
import { type ClusterRemovalControls, UNINSTALL_ACTIONS } from "../../install/uninstall-ports.js";
import type { VerifiedRelease } from "../../release/verify.js";
import type { Described } from "../a02.js";
import type { GateGenesisStatus } from "../gate-client.js";
import type { Kept, Protected, Removable } from "./kept.js";
import type { NameRow, NamesIo } from "./names.js";

export interface StoppedDeps {
  readonly stoppedBaseline?: { readonly install: string; readonly sha256: string };
  readonly serialSession?: { readonly issued?: number; readonly expires: number };
  readonly recoveringSession?: string;
  readonly partition?: string;
  /** The administrator's own session, held to STOPPED_ACTIONS. */
  readonly aws: AwsCaller;
  /**
   * The same session in the Region the global watchers live in (GLOBAL_REGION), when that is not `region`. Absent and
   * `region` is not the global Region: those stacks are not looked for, and a line says so.
   */
  readonly globalAws?: AwsCaller;
  /** The same session in another Region, for member-audit stacks listed in the hub's RegionalAuditRegions. */
  readonly regionalAws: (region: string) => AwsCaller | null;
  readonly window: WindowPort;
  readonly region: string;
  readonly account: string;
  /** The release setup last ran: its wardensec-release.yaml, for a store whose template does not declare Retiring. */
  readonly release: { readonly verified: VerifiedRelease; read(name: string): Uint8Array | null } | null;
  /** How the launcher chose this release: the install's own (checked against its stacks) or a newer one under --now. */
  readonly releaseChoice?: "own" | "now";
  /**
   * The authority fold (the signed path's own reader): `NO_GENESIS` when the ledger holds none, a state once it does,
   * any other sentence when it could not be read.
   */
  readonly fold: () => Promise<{ readonly state: FoldState } | { readonly unread: string }>;
  readonly spoolLocked?: (install: string) => Promise<boolean>;
  readonly stopUnsigned?: (
    install: string,
    hub: string | null,
    receipts: string | null,
  ) => Promise<"stopped" | "genesis">;
  /** The install service's own status supplies the first-signature check when the ledger fold is unread. */
  readonly verifyFrozenCluster?: (
    cluster: string,
    scope: RemovalScope,
    controls?: ClusterRemovalControls,
  ) => Promise<void>;
  readonly gateStatus?: () => Promise<GateGenesisStatus | null>;
  /** The administrator's credentials and the transport, for the calls the SDK door has no client for (KMS, Logs, the tag search). */
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport;
  /**
   * The journal directory and its files: the names read from the stacks are kept there (`<dir>/<install>/uninstall-names`)
   * so a run after the hub is gone can still name what it kept and finish what it removes. Absent: nothing is kept.
   */
  readonly names?: { readonly dir: string; readonly files: NamesIo };
  readonly now?: () => number;
  readonly ask: (prompt: string) => Promise<string>;
  readonly confirmInstall?: string;
  readonly preview?: boolean;
  readonly print: (lines: readonly string[]) => void;
  readonly sleep: (ms: number) => Promise<void>;
  readonly pollMs?: number;
}

export type StoppedResult =
  // `genesis`: the install reached genesis, so this path is not its uninstall.
  | { readonly state: "genesis" }
  | { readonly state: "nothing" }
  // `unconfirmed`: nothing shows the install has no genesis, so nothing was changed.
  | { readonly state: "unconfirmed"; readonly detail: string }
  | { readonly state: "not_executed" }
  | {
      readonly state: "removed";
      readonly removed: readonly string[];
      readonly left: readonly string[];
      readonly kept: readonly Kept[];
      readonly retained: readonly string[];
    }
  | {
      readonly state: "stopped";
      readonly removed: readonly string[];
      readonly at: string;
      readonly detail: string;
      readonly left: readonly string[];
      readonly kept: readonly Kept[];
      readonly retained: readonly string[];
    };

export const params = (d: Described | null): Record<string, string> =>
  Object.fromEntries((d?.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
export const outputs = (d: Described | null): Record<string, string> =>
  Object.fromEntries((d?.Outputs ?? []).map((o) => [o.OutputKey ?? "", o.OutputValue ?? ""]));
/** The install a stack belongs to: its InstallId parameter, or for the stacks that carry none the gate's install tag. */
export const installOf = (d: Described | null): string | undefined =>
  params(d).InstallId ?? d?.Tags?.find((t) => t.Key === "wardensec:install")?.Value;

/**
 * A gate this release's removal protocol covers: one that reports its protocol, or a review record. A create that
 * rolled back reports no outputs at all; wardensec-gate outputs protocol 3 exactly when its DeployRoleSuffix is V2, so
 * such a gate is this protocol's when it names this install, its own DeployRoleSuffix is the install's and
 * CloudFormation ran it as that deploy role (a protocol-1 gate also needs a base or release store that reports 1).
 */
/**
 * The states of a gate whose create failed: rolled back, or failed outright, or such a gate being deleted (a gate
 * that completed keeps its outputs through its delete). An outputless gate in any other state, CREATE_COMPLETE
 * included, is never read as this protocol's.
 */
const FAILED_CREATE = new Set([
  "ROLLBACK_COMPLETE",
  "ROLLBACK_FAILED",
  "CREATE_FAILED",
  "DELETE_FAILED",
  "DELETE_IN_PROGRESS",
]);

export function currentProtocolGate(
  gate: Described,
  found: ReadonlyMap<string, Described>,
  scope: RemovalScope | null,
): boolean {
  if (gate.StackStatus === "REVIEW_IN_PROGRESS" || ["1", "3"].includes(outputs(gate).DeployWindowProtocol ?? ""))
    return true;
  if (
    !FAILED_CREATE.has(gate.StackStatus ?? "") ||
    (gate.Outputs ?? []).length > 0 ||
    scope === null ||
    installOf(gate) !== scope.install
  )
    return false;
  const suffix = scope.deployRoleSuffix ?? "";
  return (
    (params(gate).DeployRoleSuffix ?? "") === suffix &&
    gate.RoleARN === deployRoleArn(scope) &&
    (suffix === "V2" ||
      [found.get(STACK_NAMES.base), found.get(RELEASE_STACK)].some(
        (s) => s !== undefined && outputs(s).DeployWindowProtocol === "1",
      ))
  );
}

export const TEMPLATE_OF: Readonly<Record<string, string>> = Object.freeze({
  [STACK_NAMES.base]: "base",
  [APPLIER_STACK]: "applier",
  [SIGN_IN_STACK]: "base-sign-in",
  [BOUNDARIES_STACK]: "boundaries",
  [BASE_DEPLOY_STACK]: "base-deploy",
  [STACK_NAMES.hub]: "hub",
  [STACK_NAMES.edge]: "edge",
  [STACK_NAMES.address]: "address",
  [STACK_NAMES.cluster]: "cluster",
  [STACK_NAMES.runtime]: "ecs",
});

export interface Read {
  readonly emptyRollbacks: Set<string>;
  readonly kept: Kept[];
  readonly unread: string[];
  readonly removable: Removable[];
  readonly protect: Protected[];
  readonly strandedCertificates: string[];
}

export function namesOf(read: Read): { resource: Kept | Removable; row: NameRow }[] {
  return [
    ...read.kept.map((resource) => ({
      resource,
      row: { verb: "keep" as const, reason: resource.reason, kind: resource.kind, name: resource.name },
    })),
    ...read.removable.map((resource) => ({
      resource,
      row: { verb: "remove" as const, kind: resource.kind, name: resource.name },
    })),
  ];
}

export function ecsAwsKeepsLines(where: { readonly account: string; readonly region: string }): string[] {
  const place = { account: where.account, region: where.region };
  const items: StayItem[] = [
    { name: "wardensec", kind: "AWS::ECS::Cluster", reason: "inactive_record", place },
    {
      name: ECS_SERVICE_LINKED_ROLE,
      kind: "AWS::IAM::ServiceLinkedRole",
      reason: "service_linked_role",
      place: { account: where.account, region: "" },
    },
  ];
  return ["What AWS itself keeps after the ECS install's stacks are deleted:", ...items.map(stayText)];
}

/**
 * An ECS install's task definitions are deleted by this session's own ECS call, and the hub's watcher
 * (wardensec-watch-ecs) pages on that call from anyone but the deploy role. The stack order already removes the hub
 * before wardensec-ecs (RETIRE_STACK_ORDER), so the rows read now, which wait for wardensec-ecs, follow it. A row left
 * by an earlier run whose stack is gone while the hub still stands waits for the hub, so removing an install never
 * pages its owner.
 */
export const STOPPED_CALLS = [
  ["eks", "DescribeCluster"],
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ContinueUpdateRollback"],
  ["ecr", "ListImages"],
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "ListStackResources"],
  ["cloudformation", "ListChangeSets"],
  ["s3", "GetBucketVersioning"],
  ["s3", "GetObjectLockConfiguration"],
  ["s3", "HeadBucket"],
  ["s3", "GetObjectRetention"],
  ["s3", "GetObjectLegalHold"],
  ["acm", "ListTagsForCertificate"],
  ["acm", "DeleteCertificate"],
] as const satisfies readonly AwsActionPair[];
export const STOPPED_ACTIONS = [...UNINSTALL_ACTIONS, ...STOPPED_CALLS] as const;

export function waitForHub(rows: readonly Removable[], hubStands: boolean): Removable[] {
  return rows.map((r) => (hubStands && r.kind === ECS_TASK_DEFINITION ? { ...r, after: STACK_NAMES.hub } : r));
}
const ECS_TASK_DEFINITION = "AWS::ECS::TaskDefinition";

export function shouldDiscloseNoGenesis(priorApproval: boolean, hasLocked: boolean, hasLiveGate: boolean): boolean {
  return !priorApproval && (hasLocked || hasLiveGate);
}
