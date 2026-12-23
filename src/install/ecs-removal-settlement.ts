import { STACK_NAMES } from "./contract.js";
import { ecsRemovalDetail } from "./ecs-removal-cause.js";
import { MAX_REMOVAL_EVENT_PAGES } from "./removal-target.js";

// Structural read ports keep this shared logic independent of the gate's full CloudFormation client.
interface StackEventSummary {
  readonly timestamp?: Date | null;
  readonly stackId?: string | null;
  readonly clientRequestToken: string | null;
  readonly logicalResourceId?: string | null;
  readonly resourceType?: string | null;
  readonly resourceStatus?: string | null;
  readonly resourceStatusReason?: string | null;
}
interface StackResourceSummary {
  readonly logicalResourceId: string;
  readonly resourceType: string;
  readonly resourceStatus: string;
}
interface RemovalReads {
  describeStackEvents(
    id: string,
    next: string | null,
  ): Promise<{ items: readonly StackEventSummary[]; next: string | null }>;
  listStackResources(
    id: string,
    next: string | null,
  ): Promise<{ items: readonly StackResourceSummary[]; next: string | null }>;
}

export type EcsFailedOperation = {
  readonly start: number;
  readonly end: number;
  readonly inventoryCanSettle: boolean;
  readonly blockers: readonly { logicalId: string; resourceType: string }[];
};
export type EcsSettlement =
  | true
  | {
      readonly failure: "RETIRE_DELETE_FAILED" | "RETIRE_INCOMPLETE";
      readonly cause: "tasks" | "other" | "unproven";
      readonly operation?: EcsFailedOperation;
      readonly detail: string;
    };

/** A deterministic token can span attempts. Only the latest root operation and its bounded interval count. */
export async function ecsRemovalSettlement(
  cfn: Pick<RemovalReads, "describeStackEvents">,
  id: string,
  token: string,
  status: "DELETE_COMPLETE" | "DELETE_FAILED",
  canRead: () => boolean = () => true,
  afterOperation = Number.NEGATIVE_INFINITY,
): Promise<EcsSettlement> {
  const unproven: Exclude<EcsSettlement, true> = {
    failure: "RETIRE_INCOMPLETE",
    cause: "unproven",
    detail: ecsRemovalDetail(id, token, status),
  };
  const all: StackEventSummary[] = [];
  let next: string | null = null;
  const seen = new Set<string>();
  try {
    for (let page = 0; page < MAX_REMOVAL_EVENT_PAGES; page++) {
      if (!canRead()) return unproven;
      const events = await cfn.describeStackEvents(id, next);
      all.push(...events.items);
      if (events.next === null) break;
      if (!events.next || seen.has(events.next)) return unproven;
      seen.add(events.next);
      next = events.next;
      if (page === MAX_REMOVAL_EVENT_PAGES - 1) return unproven;
    }
  } catch {
    return unproven;
  }
  const time = (e: StackEventSummary) => e.timestamp?.getTime() ?? Number.NaN;
  if (all.some((e, i) => !Number.isFinite(time(e)) || (i > 0 && time(e) > time(all[i - 1] as StackEventSummary))))
    return unproven;
  const roots = all.filter(
    (e) =>
      e.stackId === id &&
      e.logicalResourceId === STACK_NAMES.runtime &&
      e.resourceType === "AWS::CloudFormation::Stack",
  );
  const terminal = roots[0];
  if (!terminal || terminal.clientRequestToken !== token || terminal.resourceStatus !== status) return unproven;
  const start = roots[1];
  if (roots[2]?.resourceStatus === "DELETE_IN_PROGRESS") return unproven;
  if (
    !start ||
    start.clientRequestToken !== token ||
    start.resourceStatus !== "DELETE_IN_PROGRESS" ||
    time(start) >= time(terminal) ||
    time(start) <= afterOperation
  )
    return unproven;
  // Events tied with either boundary or newer than the terminal cannot be assigned to this attempt safely.
  const children = all.filter((e) => e !== terminal && e !== start && time(e) >= time(start));
  if (
    children.some(
      (e) => time(e) >= time(terminal) || time(e) === time(start) || e.stackId !== id || e.clientRequestToken !== token,
    )
  )
    return unproven;
  const latest = new Map<string, StackEventSummary>();
  for (const child of children) {
    if (!child.logicalResourceId || !child.resourceType) return unproven;
    const previous = latest.get(child.logicalResourceId);
    if (previous && time(previous) === time(child)) return unproven;
    if (!previous) latest.set(child.logicalResourceId, child);
  }
  const failed = [...latest.values()].filter((e) => e.resourceStatus === "DELETE_FAILED");
  if (failed.some((e) => !e.logicalResourceId || !e.resourceType)) return unproven;
  if (status === "DELETE_COMPLETE") return true;
  const tasks = failed.some(
    (e) =>
      e.resourceType === "AWS::ECS::Cluster" &&
      /\bClusterContainsTasks(?:Exception)?\b/.test(e.resourceStatusReason ?? ""),
  );
  return {
    failure: "RETIRE_DELETE_FAILED",
    cause: tasks ? "tasks" : "other",
    operation: {
      inventoryCanSettle:
        failed.length > 0 &&
        failed.every(
          (e) =>
            (e.resourceType === "AWS::ECS::Cluster" &&
              /\bClusterContainsTasks(?:Exception)?\b/.test(e.resourceStatusReason ?? "")) ||
            (["AWS::EC2::Subnet", "AWS::EC2::SecurityGroup", "AWS::EC2::VPC"].includes(e.resourceType ?? "") &&
              (/DependencyViolation|dependenc(?:y|ies)|in use/i.test(e.resourceStatusReason ?? "") ||
                (tasks &&
                  e.resourceType === "AWS::EC2::SecurityGroup" &&
                  /has a dependent object/i.test(e.resourceStatusReason ?? "")))),
        ),
      start: time(start),
      end: time(terminal),
      blockers: failed.map((e) => ({
        logicalId: e.logicalResourceId as string,
        resourceType: e.resourceType as string,
      })),
    },
    detail: ecsRemovalDetail(id, token, tasks ? "tasks" : "failed"),
  };
}

export function sameEcsOperation(a: EcsSettlement, b: EcsSettlement): boolean {
  return (
    a !== true &&
    b !== true &&
    a.operation !== undefined &&
    b.operation !== undefined &&
    a.operation.start === b.operation.start &&
    a.operation.end === b.operation.end &&
    a.cause === b.cause &&
    a.operation.inventoryCanSettle === b.operation.inventoryCanSettle &&
    JSON.stringify(a.operation.blockers) === JSON.stringify(b.operation.blockers)
  );
}

/** CloudFormation can prove deletion of captured blockers, but cannot prove a live task left its cluster. */
export async function ecsBlockersDeleted(
  cfn: Pick<RemovalReads, "listStackResources">,
  id: string,
  result: EcsSettlement,
  canRead: () => boolean = () => true,
): Promise<boolean> {
  if (result === true || result.cause === "unproven" || !result.operation?.blockers.length) return false;
  const rows: StackResourceSummary[] = [];
  let next: string | null = null;
  const seen = new Set<string>();
  try {
    for (let page = 0; page < 20; page++) {
      if (!canRead()) return false;
      const part = await cfn.listStackResources(id, next);
      rows.push(...part.items);
      if (part.next === null)
        return (
          result.operation.blockers.every((blocker) => {
            const found = rows.filter((row) => row.logicalResourceId === blocker.logicalId);
            return (
              found.length === 1 &&
              found[0]?.resourceType === blocker.resourceType &&
              found[0].resourceStatus === "DELETE_COMPLETE"
            );
          }) && rows.every((row) => row.resourceStatus !== "DELETE_FAILED")
        );
      if (!part.next || seen.has(part.next)) return false;
      seen.add(part.next);
      next = part.next;
    }
  } catch {
    return false;
  }
  return false;
}
