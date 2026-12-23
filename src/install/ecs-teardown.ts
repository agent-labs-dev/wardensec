import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import { type jsonClient, readJsonBody } from "../awslite/json.js";
import { list, num, opt, req, str, struct } from "../awslite/shape.js";
import { ECS_TASK_FAMILIES } from "../model/ecs-task-families.js";
import { redactString } from "../redact/log-text.js";
import { type AwsCaller, callAllPages } from "./aws-call.js";
import { type RemovalScope, removalOwned } from "./removal-target.js";
import { StackResourceId } from "./stack-resource-id.js";
import type { BatchRecorder } from "./version-delete.js";

// What an ECS install leaves once its stack is deleted, and how the uninstall reads what is really gone:
//
// - Task definitions are retained on replacement and stack deletion. The administrator retires the approved
//   revisions by ARN, verifies their ownership tags again and checks that deletion has finished.
// - Fargate's network interfaces can outlive their task for minutes, and the VPC cannot go while one stands: a stack
//   delete that fails on the network is tried again once the VPC holds no interface, up to ECS_INTERFACE_WAIT_MS.
// - The tagging API keeps listing ARNs after their resource is gone (endpoints, tasks, task definitions, the cluster).
//   The after-uninstall read asks each such resource's own service what it is (src/install/tag-states.ts).
// - What AWS itself keeps is named, never removed: the deleted cluster's INACTIVE record, the secrets in their
//   recovery window, and the account-wide service-linked role the first cluster made (src/footprint/survivors.ts).

export { ECS_TASK_FAMILIES } from "../model/ecs-task-families.js";

const FAMILIES: readonly string[] = Object.values(ECS_TASK_FAMILIES);
const PLAIN_FAMILY = /^wardensec-[a-z]{1,20}$/;
const TASK_DEFINITION_ARN =
  /^arn:aws(?:-[a-z]+)*:ecs:([a-z0-9-]{1,32}):([0-9]{12}):task-definition\/(wardensec-[a-z]{1,20}):[1-9][0-9]{0,9}$/;

/** How long a stack delete that failed on its network waits for Fargate's interfaces to go before the failure counts. */
export const ECS_INTERFACE_WAIT_MS = 20 * 60_000;
const INTERFACE_POLL_MS = 5_000;

/**
 * The family a row names, held to this account and Region: a family name, or a revision's ARN (what CloudFormation
 * gives as the task definition's physical id). Null for anything else, including another family.
 */
export function taskFamilyOf(id: string, account: string, region: string): string | null {
  if (PLAIN_FAMILY.test(id)) return FAMILIES.includes(id) ? id : null;
  const m = TASK_DEFINITION_ARN.exec(id);
  if (m === null || m[1] !== region || m[2] !== account) return null;
  const family = m[3] as string;
  return FAMILIES.includes(family) ? family : null;
}

type JsonCaller = Pick<ReturnType<typeof jsonClient>, "call">;
export type RetainedWait = boolean | "verifyEcs";
export type TeardownRun =
  | "removed"
  | "absent"
  | { readonly failed: string; readonly ecsPending?: true; readonly detail?: string };

const Listed = struct({
  taskDefinitionArns: req(list(str({ maxLength: 2048 }), { maxItems: 100 })),
  nextToken: opt(str({ maxLength: 4096 })),
});
const Deleted = struct({
  taskDefinitions: opt(list(struct({ taskDefinitionArn: req(str({ maxLength: 2048 })) }), { maxItems: 10 })),
  failures: opt(
    list(struct({ arn: opt(str({ maxLength: 2048 })), reason: opt(str({ maxLength: 256 })) }), { maxItems: 10 }),
  ),
});
const Deregistered = struct({
  taskDefinition: req(
    struct({ taskDefinitionArn: req(str({ maxLength: 2048 })), status: req(str({ maxLength: 32 })) }),
  ),
});
const MAX_PAGES = 50;
const TAG_BATCH = 100;
const RevisionTags = struct({
  PaginationToken: opt(str({ maxLength: 2048 })),
  ResourceTagMappingList: opt(
    list(
      struct({
        ResourceARN: req(str({ maxLength: 2048 })),
        Tags: opt(
          list(struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) }), { maxItems: 50 }),
        ),
      }),
      { maxItems: TAG_BATCH },
    ),
  ),
});

function revisionListing(ecs: JsonCaller, family: string, scope: RemovalScope) {
  const prefix = `arn:${scope.partition}:ecs:${scope.region}:${scope.account}:task-definition/`;
  const exact = (arn: string): boolean =>
    arn.startsWith(prefix) && taskFamilyOf(arn, scope.account, scope.region) === family;
  return async (status: "ACTIVE" | "INACTIVE" | "DELETE_IN_PROGRESS"): Promise<string[]> => {
    const out: string[] = [];
    const tokens = new Set<string>();
    let token: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const r = await ecs.call(
        "ListTaskDefinitions",
        { status, maxResults: 100, ...(token === undefined ? {} : { nextToken: token }) },
        Listed,
      );
      out.push(...r.value.taskDefinitionArns.filter(exact));
      token = r.value.nextToken ?? undefined;
      if (token === undefined || token === "") return [...new Set(out)];
      if (tokens.has(token)) throw new Error("the task definition listing repeated a page");
      tokens.add(token);
    }
    throw new Error("the task definition listing is longer than the uninstall reads");
  };
}
async function revisionMappings(tagging: JsonCaller, batch: readonly string[]) {
  const tags = await tagging.call("GetResources", { ResourceARNList: batch }, RevisionTags);
  if (tags.value.PaginationToken) throw new Error("the revision tag page was incomplete");
  return tags.value.ResourceTagMappingList ?? [];
}

const missingMessage = "Unable to describe task definition";
const TaskError = struct({ message: opt(str({ maxLength: 256 })), Message: opt(str({ maxLength: 256 })) });

function missingRevisionMessage(body: Buffer) {
  try {
    const error = readJsonBody(body, TaskError);
    const message = error.message ?? error.Message;
    return message === missingMessage || message === `${missingMessage}.` ? missingMessage : null;
  } catch {
    return null;
  }
}

// An unreferenced INACTIVE revision can disappear from listings. Only the service's exact
// not-found answer settles an unreceipted ARN for which the tag service has no mapping.
async function hiddenRevision(ecs: JsonCaller, tagging: JsonCaller, scope: RemovalScope, arn: string) {
  const rows = await revisionMappings(tagging, [arn]);
  if (rows.length === 1 && rows[0]?.ResourceARN === arn)
    return removalOwned(
      scope,
      [],
      (rows[0].Tags ?? []).filter((t) => t.Key === "wardensec:install").map((t) => t.Value),
    )
      ? "owned"
      : "unverified";
  if (rows.length !== 0) return "unverified";
  try {
    await ecs.call("DescribeTaskDefinition", { taskDefinition: arn }, Deregistered, {
      errorMessage: missingRevisionMessage,
    });
  } catch (error) {
    if (
      error instanceof AwsError &&
      error.status === 400 &&
      error.code === "ClientException" &&
      error.providerMessage === missingMessage
    )
      return "absent";
    throw error;
  }
  return "unverified";
}

async function taggedRevisions(tagging: JsonCaller, scope: RemovalScope, batch: readonly string[]) {
  const mappings = await revisionMappings(tagging, batch);
  const owned = new Set<string>();
  for (const arn of batch) {
    const rows = mappings.filter((m) => m.ResourceARN === arn);
    if (rows.length !== 1) throw new Error("the revision tag mapping was incomplete");
    if (
      removalOwned(
        scope,
        [],
        (rows[0]?.Tags ?? []).filter((t) => t.Key === "wardensec:install").map((t) => t.Value),
      )
    )
      owned.add(arn);
  }
  return owned;
}
// ECS can hide an unreferenced INACTIVE revision. The tag inventory also lists previously
// tagged ARNs, so recheck each candidate by exact ARN before treating it as owned.
async function taggedFamilyArns(tagging: JsonCaller, family: string, scope: RemovalScope) {
  const result = new Set<string>();
  const tokens = new Set<string>();
  let token: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const response = await tagging.call(
      "GetResources",
      {
        TagFilters: [{ Key: "wardensec:install", Values: [scope.install] }],
        ResourceTypeFilters: ["ecs:task-definition"],
        ResourcesPerPage: 100,
        ...(token === undefined ? {} : { PaginationToken: token }),
      },
      RevisionTags,
    );
    for (const row of response.value.ResourceTagMappingList ?? []) {
      if (
        row.ResourceARN.startsWith(`arn:${scope.partition}:ecs:`) &&
        taskFamilyOf(row.ResourceARN, scope.account, scope.region) === family &&
        removalOwned(
          scope,
          [],
          (row.Tags ?? []).filter((tag) => tag.Key === "wardensec:install").map((tag) => tag.Value),
        )
      )
        result.add(row.ResourceARN);
    }
    token = response.value.PaginationToken ?? undefined;
    if (!token) return [...result];
    if (tokens.has(token)) throw new Error("the revision tag inventory repeated a page");
    tokens.add(token);
  }
  throw new Error("the revision tag inventory exceeded its page limit");
}
export async function approvalRevisions(ecs: JsonCaller, tagging: JsonCaller, family: string, scope: RemovalScope) {
  if (!FAMILIES.includes(family)) throw new Error("unknown task family");
  const list = revisionListing(ecs, family, scope);
  const all = [
    ...new Set([
      ...(await list("INACTIVE")),
      ...(await list("ACTIVE")),
      ...(await list("DELETE_IN_PROGRESS")),
      ...(await taggedFamilyArns(tagging, family, scope)),
    ]),
  ];
  const approved: string[] = [];
  for (let i = 0; i < all.length; i += TAG_BATCH)
    approved.push(...(await taggedRevisions(tagging, scope, all.slice(i, i + TAG_BATCH))));
  return approved.sort();
}
/** Read-only completion check for a resumed signed removal. A delete acknowledgement is not physical absence. */
export async function taskRevisionsGone(
  ecs: JsonCaller,
  tagging: JsonCaller,
  family: string,
  scope: RemovalScope,
  approved: ReadonlyMap<string, string | null>,
  log?: BatchRecorder,
): Promise<boolean> {
  if (!FAMILIES.includes(family)) return false;
  const list = revisionListing(ecs, family, scope);
  const actual = [
    ...new Set([...(await list("ACTIVE")), ...(await list("INACTIVE")), ...(await list("DELETE_IN_PROGRESS"))]),
  ];
  for (let i = 0; i < actual.length; i += TAG_BATCH) {
    if ((await taggedRevisions(tagging, scope, actual.slice(i, i + TAG_BATCH))).size > 0) return false;
  }
  const known = new Set(await taggedFamilyArns(tagging, family, scope));
  for (const [arn, value] of approved) {
    if (
      value === "approved" &&
      arn.startsWith(`arn:${scope.partition}:ecs:`) &&
      taskFamilyOf(arn, scope.account, scope.region) === family
    )
      known.add(arn);
  }
  for (const arn of known) {
    if (actual.includes(arn) || approved.get(arn) !== "approved") return false;
    if (!log?.revisionAccepted?.(scope.install, arn) && (await hiddenRevision(ecs, tagging, scope, arn)) !== "absent")
      return false;
  }
  return true;
}

/** Remove only revisions attributed to this install. A family name can be reused by another install. */
export async function removeTaskDefinitions(
  ecs: JsonCaller,
  tagging: JsonCaller,
  family: string,
  scope: RemovalScope,
  said?: (what: string) => void,
  notice = said,
  log?: BatchRecorder,
  approved?: ReadonlyMap<string, string | null>,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  deferWait: RetainedWait = false,
  resume = "warden uninstall --wait",
): Promise<TeardownRun> {
  if (!FAMILIES.includes(family)) return { failed: "NotWardenFamily" };
  const prefix = `arn:${scope.partition}:ecs:${scope.region}:${scope.account}:task-definition/`;
  const listed = revisionListing(ecs, family, scope);
  let resource = `${prefix}${family}:*`;
  const deleting = (arns: readonly string[]) => ({
    failed: "TaskDefinitionDeleting",
    ecsPending: true as const,
    detail: `ECS is deleting ${arns.join(", ")}.`,
  });
  try {
    const inactive = await listed("INACTIVE");
    const active = await listed("ACTIVE");
    const pending = await listed("DELETE_IN_PROGRESS");
    const visible = new Set([...inactive, ...active, ...pending]);
    const all = [...new Set([...visible, ...(await taggedFamilyArns(tagging, family, scope))])].filter(
      (arn) => visible.has(arn) || (approved?.get(arn) !== "approved" && !log?.revisionAccepted?.(scope.install, arn)),
    );
    const owned = new Set<string>();
    for (let i = 0; i < all.length; i += TAG_BATCH) {
      const batch = all.slice(i, i + TAG_BATCH);
      resource = batch.join(", ");
      for (const arn of await taggedRevisions(tagging, scope, batch)) owned.add(arn);
    }
    // Recover exact approved ARNs even if the tag inventory is stale or a local receipt was lost.
    const gone = new Set<string>();
    for (const [arn, decision] of approved ?? []) {
      if (
        decision !== "approved" ||
        !arn.startsWith(prefix) ||
        taskFamilyOf(arn, scope.account, scope.region) !== family ||
        visible.has(arn) ||
        log?.revisionAccepted?.(scope.install, arn)
      )
        continue;
      resource = arn;
      const state = await hiddenRevision(ecs, tagging, scope, arn);
      if (state === "absent") {
        gone.add(arn);
        continue;
      }
      if (state !== "owned") {
        said?.(
          `ECS still reports ${arn} but its ownership could not be verified. Run warden uninstall to review the remaining revisions.`,
        );
        return { failed: "TaskDefinitionOwnershipChanged" };
      }
      owned.add(arn);
    }
    for (const arn of all.filter((candidate) => !owned.has(candidate))) {
      if (approved?.get(arn) === "approved") {
        said?.(`Ownership of ${arn} changed after approval. Run warden uninstall to review the remaining revisions.`);
        return { failed: "TaskDefinitionOwnershipChanged" };
      }
      notice?.(`Kept ${arn}: its tags did not prove it belongs to install ${scope.install}.`);
    }
    for (const arn of owned) {
      if (approved && approved.get(arn) !== "approved") {
        said?.(`${arn} was not in the approved removal. It was kept.`);
        return { failed: "TaskDefinitionNotApproved" };
      }
    }
    // A deferred round is read-only. A revision that reappears cannot trigger another write.
    if (deferWait === "verifyEcs") return owned.size ? deleting([...owned]) : "removed";
    for (const arn of pending.filter((candidate) => owned.has(candidate))) {
      if (log && !log.revisionAccepted?.(scope.install, arn)) log(scope.install, family, [arn])(["removal accepted"]);
    }
    for (const arn of active.filter((candidate) => owned.has(candidate))) {
      resource = arn;
      if (
        taskFamilyOf(arn, scope.account, scope.region) !== family ||
        !(await taggedRevisions(tagging, scope, [arn])).has(arn)
      ) {
        said?.(`Ownership of ${arn} changed. Run warden uninstall to review its exact identity.`);
        return { failed: "TaskDefinitionOwnershipChanged" };
      }
      const result = await ecs.call("DeregisterTaskDefinition", { taskDefinition: arn }, Deregistered);
      if (result.value.taskDefinition.taskDefinitionArn !== arn || result.value.taskDefinition.status !== "INACTIVE") {
        said?.(`Could not confirm deregistration of ${arn}. Run ${resume} to resume the approved removal.`);
        return { failed: "TaskDefinitionStillActive" };
      }
    }
    const remove = [...owned].filter((arn) => !pending.includes(arn));
    for (let i = 0; i < remove.length; i += 10) {
      const batch = remove.slice(i, i + 10);
      resource = batch.join(", ");
      if (approved && batch.some((arn) => approved.get(arn) !== "approved")) {
        said?.(`${resource} includes a revision outside the approval. Run warden uninstall to review the inventory.`);
        return { failed: "TaskDefinitionNotApproved" };
      }
      if (
        batch.some((arn) => taskFamilyOf(arn, scope.account, scope.region) !== family) ||
        (await taggedRevisions(tagging, scope, batch)).size !== batch.length
      ) {
        said?.(
          `Ownership could not be verified for ${resource}. Run warden uninstall to review the remaining revisions.`,
        );
        return { failed: "TaskDefinitionOwnershipChanged" };
      }
      const record = log?.(scope.install, family, batch);
      const outcomes: string[] = [];
      const r = await ecs.call("DeleteTaskDefinitions", { taskDefinitions: batch }, Deleted);
      const failures = r.value.failures ?? [];
      const accepted = r.value.taskDefinitions ?? [];
      const incomplete: string[] = [];
      for (const arn of batch) {
        const reasons = failures.filter((failure) => failure.arn === arn);
        const rejected = reasons.length;
        const absent = !visible.has(arn) && reasons.length === 1 && reasons[0]?.reason === "MISSING";
        const removed = accepted.filter((result) => result.taskDefinitionArn === arn).length;
        const status =
          (removed === 1 && rejected === 0) || (removed === 0 && absent)
            ? "removal accepted"
            : removed === 0 && rejected === 1
              ? "failed"
              : "unknown";
        outcomes.push(status);
        if (i + outcomes.length <= 5) notice?.(`ECS revision ${arn}: ${status}.`);
        if (status !== "removal accepted") incomplete.push(arn);
      }
      record?.(outcomes);
      if (incomplete.length > 0) {
        said?.(
          `Deletion was not confirmed for ${incomplete.join(", ")}. Run ${resume} to resume the approved removal.`,
        );
        return { failed: "TaskDefinitionNotDeleted" };
      }
    }
    // ECS accepts deletion before releasing a revision. A pending revision is still a survivor.
    // Check the next listing as well for a newly registered, unapproved revision of this install.
    const maxReads = 1 + Math.ceil(ECS_INTERFACE_WAIT_MS / INTERFACE_POLL_MS);
    for (let attempt = 0; attempt < maxReads; attempt++) {
      const live = [
        ...new Set([
          ...(await listed("ACTIVE")),
          ...(await listed("INACTIVE")),
          ...(await listed("DELETE_IN_PROGRESS")),
        ]),
      ];
      const remaining: string[] = [];
      for (let i = 0; i < live.length; i += TAG_BATCH) {
        const batch = live.slice(i, i + TAG_BATCH);
        const tagged = await taggedRevisions(tagging, scope, batch);
        const changed = batch.find((arn) => (owned.has(arn) || approved?.get(arn) === "approved") && !tagged.has(arn));
        if (changed) {
          said?.(
            `Ownership of ${changed} changed after approval. Run warden uninstall to review the remaining revisions.`,
          );
          return { failed: "TaskDefinitionOwnershipChanged" };
        }
        remaining.push(...tagged);
      }
      for (const arn of await taggedFamilyArns(tagging, family, scope)) {
        if (
          !gone.has(arn) &&
          !owned.has(arn) &&
          !log?.revisionAccepted?.(scope.install, arn) &&
          !remaining.includes(arn)
        )
          remaining.push(arn);
      }
      if (remaining.length === 0) return owned.size === 0 ? "absent" : "removed";
      resource = remaining.join(", ");
      if (remaining.some((arn) => !owned.has(arn))) {
        said?.(`Revisions changed after approval: ${resource}. Run warden uninstall to review the current inventory.`);
        return { failed: "TaskDefinitionNotApproved" };
      }
      if (deferWait) return deleting(remaining);
      if (attempt + 1 < maxReads) await sleep(INTERFACE_POLL_MS);
    }
    said?.(`ECS still reports ${resource}. Run ${resume} to resume the approved removal.`);
    return { failed: "TaskDefinitionNotDeleted" };
  } catch (e) {
    if (e instanceof Error && e.name === "LocalBatchReportUnwritten") return { failed: e.name };
    if (e instanceof AwsError) {
      const action = e.operation === "GetResources" ? "tag:GetResources" : `ecs:${e.operation}`;
      said?.(
        `${action} on ${resource}: ${redactString(e.code).slice(0, 64)}. Run ${resume} to resume the approved removal.`,
      );
      return { failed: /^[A-Za-z][A-Za-z0-9.]{1,63}$/.test(e.code) ? e.code : "Unknown" };
    }
    said?.(`Could not verify task definitions for ${resource}. Run ${resume} to resume the approved removal.`);
    return { failed: "TaskDefinitionsNotRead" };
  }
}

const StackResource = z.object({
  StackResourceDetail: z
    .object({
      StackId: z.string(),
      LogicalResourceId: z.string(),
      PhysicalResourceId: StackResourceId.optional(),
    })
    .optional(),
});
const NetworkStack = z.object({
  Stacks: z
    .array(
      z.object({
        StackId: z.string(),
        Parameters: z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() })).optional(),
        Outputs: z.array(z.object({ OutputKey: z.string(), OutputValue: z.string() })).optional(),
      }),
    )
    .length(1),
});
const Interfaces = z.object({ NetworkInterfaces: z.array(z.unknown()).optional() });
const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;

export interface InterfaceWait {
  readonly admin: AwsCaller;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
  readonly limitMs?: number;
  readonly pollMs?: number;
}

/**
 * After a delete of the ECS stack failed: waits until the stack's VPC holds no network interface (Fargate's are the
 * ones that linger), up to ECS_INTERFACE_WAIT_MS. `gone` when none is left, or the stack holds no VPC any more;
 * `remain` when one still stands at the limit; `unread` when the VPC or its interfaces could not be read.
 */
export async function interfacesGone(
  x: InterfaceWait,
  stackId: string,
  region: string,
): Promise<"gone" | "remain" | "unread"> {
  let vpc: string | null = null;
  try {
    const r = await x.admin.call(
      "cloudformation",
      "DescribeStackResource",
      { StackName: stackId, LogicalResourceId: "Vpc" },
      StackResource,
      { region },
    );
    const d = r.StackResourceDetail;
    if (d?.StackId !== stackId || d.LogicalResourceId !== "Vpc") return "unread";
    vpc = d.PhysicalResourceId ?? null;
  } catch {
    // The current workload takes its VPC from the base. On an earlier install the
    // physical resource above remains the source for removing that install.
    try {
      const pages = await callAllPages(
        x.admin,
        "cloudformation",
        "DescribeStacks",
        { StackName: stackId },
        NetworkStack,
        { region, maxPages: 1 },
      );
      const stack = pages[0]?.Stacks[0];
      if (stack?.StackId !== stackId) return "unread";
      const held = stack.Parameters?.find((p) => p.ParameterKey === "Vpc")?.ParameterValue;
      const output = stack.Outputs?.find((o) => o.OutputKey === "VpcId")?.OutputValue;
      if (held === undefined || held !== output) return "unread";
      vpc = held;
    } catch {
      return "unread";
    }
  }
  if (vpc === null || !VPC_ID.test(vpc)) return "unread";
  const deadline = x.now() + (x.limitMs ?? ECS_INTERFACE_WAIT_MS);
  for (;;) {
    let left: number;
    try {
      const pages = await callAllPages(
        x.admin,
        "ec2",
        "DescribeNetworkInterfaces",
        { Filters: [{ Name: "vpc-id", Values: [vpc] }] },
        Interfaces,
        { region },
      );
      left = pages.reduce((n, p) => n + (p.NetworkInterfaces ?? []).length, 0);
    } catch {
      return "unread";
    }
    if (left === 0) return "gone";
    if (x.now() >= deadline) return "remain";
    await x.sleep(Math.min(x.pollMs ?? INTERFACE_POLL_MS, Math.max(0, deadline - x.now())));
  }
}

// ---- the cluster's emptiness, read through its stack ----

export interface DirectReaders {
  readonly admin: AwsCaller;
  /** A signed awslite JSON client for a service the SDK door has no client for (src/install/retained.ts). */
  readonly signed: (prefix: string, target: string, region: string) => Promise<JsonCaller>;
}

const ecsTarget = "AmazonEC2ContainerServiceV20141113";

/** Existing DescribeClusters authority, scoped through the original runtime stack. Counts must be explicit. */
export async function ecsClusterEmpty(
  x: DirectReaders,
  stackId: string,
  region: string,
): Promise<"empty" | "tasks" | "unread"> {
  try {
    const row = await x.admin.call(
      "cloudformation",
      "DescribeStackResource",
      { StackName: stackId, LogicalResourceId: "Cluster" },
      StackResource,
      { region },
    );
    const physical = row.StackResourceDetail;
    if (physical?.StackId !== stackId || physical.LogicalResourceId !== "Cluster") return "unread";
    const parts = stackId.split(":");
    const arn = `arn:${parts[1]}:ecs:${region}:${parts[4]}:cluster/wardensec`;
    if (physical.PhysicalResourceId !== "wardensec" && physical.PhysicalResourceId !== arn) return "unread";
    const ecs = await x.signed("ecs", ecsTarget, region);
    const result = await ecs.call(
      "DescribeClusters",
      { clusters: [arn] },
      struct({
        clusters: req(
          list(
            struct({
              clusterArn: req(str()),
              status: req(str()),
              runningTasksCount: req(num()),
              pendingTasksCount: req(num()),
              activeServicesCount: req(num()),
            }),
            { maxItems: 1 },
          ),
        ),
        failures: opt(list(struct({ reason: opt(str()) }), { maxItems: 100 })),
      }),
    );
    const cluster = result.value.clusters[0];
    if (
      result.value.failures?.length ||
      result.value.clusters.length !== 1 ||
      cluster?.clusterArn !== arn ||
      !["ACTIVE", "INACTIVE"].includes(cluster.status)
    )
      return "unread";
    const counts = [cluster.runningTasksCount, cluster.pendingTasksCount, cluster.activeServicesCount];
    if (counts.some((n) => !Number.isSafeInteger(n) || n < 0)) return "unread";
    return counts.every((n) => n === 0) ? "empty" : "tasks";
  } catch {
    return "unread";
  }
}
