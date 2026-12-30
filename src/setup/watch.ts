import { z } from "zod";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";
import type { OperationRef } from "../install/deploy-window.js";

// The watch: while a stack builds, print every event as it lands — time, logical id, resource type, status and the
// reason where there is one.

export const WATCH_INTERVAL_MS = 5000;
const MAX_EVENT_PAGES = 5;
const STACK_RESOURCE = "AWS::CloudFormation::Stack";

export interface StackEvent {
  eventId: string;
  timestamp: string;
  logicalId: string;
  resourceType: string;
  status: string;
  reason: string;
  /** The physical id CloudFormation recorded, when it has one. */
  physicalId?: string;
}

export const DescribeStacksOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackId: z.string().optional(),
        StackName: z.string().optional(),
        StackStatus: z.string().optional(),
        StackStatusReason: z.string().optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
      }),
    )
    .optional(),
});

const DescribeStackEventsOut = z.object({
  StackEvents: z
    .array(
      z.object({
        EventId: z.string().optional(),
        Timestamp: z.union([z.date(), z.string()]).optional(),
        LogicalResourceId: z.string().optional(),
        PhysicalResourceId: z.string().optional(),
        ResourceType: z.string().optional(),
        ResourceStatus: z.string().optional(),
        ResourceStatusReason: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const ExecutionEvents = z.object({
  StackEvents: z.array(
    z.object({
      StackId: z.string(),
      LogicalResourceId: z.string(),
      PhysicalResourceId: z.string().optional(),
      ResourceType: z.string(),
      ResourceStatus: z.string(),
      ClientRequestToken: z.string().optional(),
    }),
  ),
  NextToken: z.string().min(1).optional(),
});

/** A failed watch can release its grant only on this execution's own terminal root event. */
export async function failedExecution(aws: AwsCaller, ref: OperationRef, status: string) {
  const stackId = ref.exact?.stackId;
  if (!stackId || !/^(CREATE_FAILED|UPDATE_FAILED|(?:UPDATE_)?ROLLBACK_(?:FAILED|COMPLETE))$/.test(status))
    return false;
  const { StackEvents } = await callAllListed(
    aws,
    "cloudformation",
    "DescribeStackEvents",
    { StackName: stackId },
    ExecutionEvents,
    "StackEvents",
    { region: ref.region, maxPages: 10 },
  );
  if (StackEvents.some((e) => e.StackId !== stackId)) return false;
  const root = StackEvents.find((e) => e.ResourceType === STACK_RESOURCE && e.LogicalResourceId === ref.stack);
  return (
    root?.PhysicalResourceId === stackId && root.ResourceStatus === status && root.ClientRequestToken === ref.token
  );
}

/**
 * The request token of the update AWS put back on this exact stack, or null when its events do not show one. Only
 * rollback work may follow that update, so an administrator who finished a stuck rollback does not change whose it was.
 */
export async function rolledBackUpdateToken(aws: AwsCaller, stackId: string, region: string): Promise<string | null> {
  const { StackEvents } = await callAllListed(
    aws,
    "cloudformation",
    "DescribeStackEvents",
    { StackName: stackId },
    ExecutionEvents,
    "StackEvents",
    { region, maxPages: 10 },
  );
  if (StackEvents.some((e) => e.StackId !== stackId)) return null;
  const roots = StackEvents.filter((e) => e.ResourceType === STACK_RESOURCE && e.PhysicalResourceId === stackId);
  const start = roots.findIndex((e) => !e.ResourceStatus.startsWith("UPDATE_ROLLBACK_"));
  return start > 0 && roots[start]?.ResourceStatus === "UPDATE_IN_PROGRESS"
    ? (roots[start].ClientRequestToken ?? null)
    : null;
}

/** What a person runs when CloudFormation could not finish putting a stack back. Such a stack is never deleted. */
export function stuckRollbackLines(stackId: string, region: string): string[] {
  return [
    "Do not delete this stack. Fix the cause its events name, then let CloudFormation finish the rollback:",
    `  aws cloudformation continue-update-rollback --stack-name ${stackId} --region ${region}`,
    "When the stack is UPDATE_ROLLBACK_COMPLETE, run the same setup command again.",
  ];
}

// A CloudFormation status is terminal when it is not in progress.
export function inProgress(status: string): boolean {
  return status.endsWith("_IN_PROGRESS");
}

export function eventLine(e: StackEvent): string {
  const time = e.timestamp.slice(11, 19);
  const head = `${time}  ${e.status.padEnd(28)} ${e.logicalId} (${e.resourceType})`;
  return e.reason === "" ? head : `${head}\n           ${e.reason}`;
}

function isoOf(value: Date | string | undefined): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string" && value !== "") return new Date(value).toISOString();
  return "";
}

// Newest-first from AWS, oldest-first out. Pages back only as far as the first event already seen or older than the
// watch's own start, so a poll costs one call in the ordinary case and a burst of resources cannot outrun it.
export async function newStackEvents(
  aws: AwsCaller,
  stack: string,
  seen: Set<string>,
  since: Date,
): Promise<StackEvent[]> {
  const found: StackEvent[] = [];
  let token: string | undefined;
  for (let page = 0; page < MAX_EVENT_PAGES; page++) {
    const input: Record<string, unknown> = { StackName: stack };
    if (token !== undefined) input.NextToken = token;
    const answer = await aws.call("cloudformation", "DescribeStackEvents", input, DescribeStackEventsOut);
    let exhausted = false;
    for (const raw of answer.StackEvents ?? []) {
      const eventId = raw.EventId ?? "";
      if (eventId === "" || seen.has(eventId)) {
        exhausted = true;
        break;
      }
      const timestamp = isoOf(raw.Timestamp);
      if (timestamp !== "" && new Date(timestamp).getTime() < since.getTime()) {
        exhausted = true;
        break;
      }
      seen.add(eventId);
      found.push({
        eventId,
        timestamp,
        logicalId: raw.LogicalResourceId ?? "",
        resourceType: raw.ResourceType ?? "",
        status: raw.ResourceStatus ?? "",
        reason: raw.ResourceStatusReason ?? "",
        ...(raw.PhysicalResourceId ? { physicalId: raw.PhysicalResourceId } : {}),
      });
    }
    token = answer.NextToken;
    if (exhausted || token === undefined) break;
  }
  return found.reverse();
}

export type WatchEnd =
  | { end: "terminal"; status: string; reason: string; events: readonly StackEvent[] }
  | { end: "timeout"; lastStatus: string | null; events: readonly StackEvent[] }
  | { end: "error"; error: unknown; lastStatus: string | null; events: readonly StackEvent[] };

export interface WatchDeps {
  aws: AwsCaller;
  now: () => Date;
  sleep: (ms: number) => Promise<void>;
  out: (line: string) => void;
}

export interface WatchInput {
  // The stack id, so the watch keeps working after a rollback removes the name.
  stack: string;
  since: Date;
  budgetMs: number;
  intervalMs?: number;
}

export async function watchStack(deps: WatchDeps, input: WatchInput): Promise<WatchEnd> {
  const started = deps.now().getTime();
  const interval = input.intervalMs ?? WATCH_INTERVAL_MS;
  const seen = new Set<string>();
  const events: StackEvent[] = [];
  let lastStatus: string | null = null;
  for (;;) {
    let status: string;
    let reason: string;
    try {
      const described = await deps.aws.call(
        "cloudformation",
        "DescribeStacks",
        { StackName: input.stack },
        DescribeStacksOut,
      );
      const first = (described.Stacks ?? [])[0];
      status = first?.StackStatus ?? "";
      reason = first?.StackStatusReason ?? "";
      for (const event of await newStackEvents(deps.aws, input.stack, seen, input.since)) {
        events.push(event);
        deps.out(eventLine(event));
      }
    } catch (error) {
      return { end: "error", error, lastStatus, events };
    }
    lastStatus = status === "" ? lastStatus : status;
    if (status !== "" && !inProgress(status)) return { end: "terminal", status, reason, events };
    if (deps.now().getTime() - started >= input.budgetMs) return { end: "timeout", lastStatus, events };
    await deps.sleep(interval);
  }
}

// The cause, not the consequences.
export function firstFailure(events: readonly StackEvent[]): StackEvent | null {
  const failed = events
    .filter((e) => e.status.endsWith("_FAILED") && e.resourceType !== STACK_RESOURCE)
    .sort((a, b) => (a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : 0));
  return failed[0] ?? events.find((e) => e.status.endsWith("_FAILED")) ?? null;
}

// What a CREATE_FAILED left behind: resources AWS reports as complete and did not remove.
export function survivingResources(events: readonly StackEvent[]): string[] {
  const created = new Set<string>();
  for (const e of events) {
    if (e.resourceType === STACK_RESOURCE) continue;
    if (e.status === "CREATE_COMPLETE" || e.status === "UPDATE_COMPLETE") created.add(e.logicalId);
    if (e.status === "DELETE_COMPLETE") created.delete(e.logicalId);
  }
  return [...created].sort();
}
