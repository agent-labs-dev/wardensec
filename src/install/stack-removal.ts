import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import { opt, req, str, struct } from "../awslite/shape.js";
import { redactString } from "../redact/log-text.js";
import { AwsCallError, type AwsCaller, type AwsCallOptions, callAllListed } from "./aws-call.js";
import { administratorBaseStack, RELEASE_STACK, STACK_NAMES } from "./contract.js";
import { DEPLOY_ROLE_NAME } from "./deploy-window.js";
import { type EcsSettlement, ecsBlockersDeleted, ecsRemovalSettlement } from "./ecs-removal-settlement.js";
import { checkDeployRole, deployRoleArn, RESOURCE_PAGES, stackEvidence } from "./removal-evidence.js";
import {
  MAX_REMOVAL_EVENT_PAGES,
  type RemovalScope,
  type RemovalTargets,
  removalArn,
  removalOwned,
  removalRegion,
} from "./removal-target.js";
import type { SignedClient } from "./retained.js";
import { StackResourceId } from "./stack-resource-id.js";

const Stacks = z.object({
  Stacks: z
    .array(
      z.object({
        StackId: z.string(),
        StackName: z.string(),
        StackStatus: z.string(),
        ChangeSetId: z
          .string()
          .nullable()
          .optional()
          .transform((value) => value ?? undefined)
          .optional(),
        RoleARN: z.string().optional(),
        EnableTerminationProtection: z.boolean().optional(),
        Parameters: z
          .array(
            z.object({
              ParameterKey: z.string(),
              ParameterValue: z.string().optional(),
              ResolvedValue: z.string().optional(),
            }),
          )
          .nullish()
          .transform((value) => value ?? undefined)
          .optional(),
        NotificationARNs: z.array(z.string()).optional(),
        Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const Events = z.object({
  StackEvents: z
    .array(
      z.object({
        StackId: z.string(),
        LogicalResourceId: z.string(),
        ResourceType: z.string().optional(),
        ResourceStatus: z.string(),
        ResourceStatusReason: z.string().optional(),
        Timestamp: z.union([z.string(), z.date()]).optional(),
        ClientRequestToken: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

export class EdgeProtectionRoleError extends Error {
  constructor(role?: string) {
    super(
      `EdgeProtectionChangeSetRole (found ${role === undefined ? "no service role" : redactString(role).replace(/[^ -~]/g, "?")})`,
    );
  }
}

export async function readRemovalStack(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  id?: string,
  emptyShell = false,
) {
  const region = removalRegion(name, scope.region, id);
  let answer: z.infer<typeof Stacks>;
  try {
    answer = await aws.call("cloudformation", "DescribeStacks", { StackName: id ?? name }, Stacks, {
      region,
    });
  } catch (e) {
    // An exact read is always required once the operation has selected an incarnation.
    if (
      id === undefined &&
      e instanceof AwsCallError &&
      e.code === "ValidationError" &&
      e.detail === "Stack does not exist"
    )
      return null;
    throw e;
  }
  if (answer.NextToken !== undefined || answer.Stacks?.length !== 1) throw new Error("stack identity is ambiguous");
  const s = answer.Stacks[0];
  if (
    name === STACK_NAMES.edge &&
    s?.StackName === name &&
    s.RoleARN !== undefined &&
    s.RoleARN !== deployRoleArn(scope)
  )
    throw new EdgeProtectionRoleError(s.RoleARN);
  if (
    s === undefined ||
    s.StackName !== name ||
    (administratorBaseStack(name) && s.RoleARN !== undefined) ||
    !removalArn(s.StackId, name, { ...scope, region }) ||
    (id !== undefined && s.StackId !== id) ||
    (!removalOwned(
      scope,
      (s.Parameters ?? []).filter((p) => p.ParameterKey === "InstallId").map((p) => p.ParameterValue ?? ""),
      (s.Tags ?? []).filter((t) => t.Key === "wardensec:install").map((t) => t.Value),
      s.RoleARN,
    ) &&
      !(
        emptyShell &&
        id !== undefined &&
        ["REVIEW_IN_PROGRESS", "DELETE_IN_PROGRESS", "DELETE_FAILED", "DELETE_COMPLETE"].includes(s.StackStatus) &&
        !(s.Parameters ?? []).some(({ ParameterKey }) => ParameterKey === "InstallId") &&
        !(s.Tags ?? []).some(({ Key }) => Key === "wardensec:install") &&
        (s.RoleARN === undefined || s.RoleARN === deployRoleArn(scope))
      ))
  )
    throw new Error("stack identity or ownership does not match this installation");
  return s;
}

export async function captureRemovalTargets(
  aws: AwsCaller,
  scope: RemovalScope,
  names: readonly string[],
): Promise<RemovalTargets> {
  const targets: Record<string, string | null> = {};
  for (const name of names) targets[name] = (await readRemovalStack(aws, scope, name))?.StackId ?? null;
  return targets;
}

/** The exact retirement immediately preceding this deletion, newest first over the complete history. */
export async function releaseRemovalEvents(
  aws: AwsCaller,
  scope: RemovalScope,
  id: string,
  retiring: string,
  deletion: string,
) {
  const history = await callAllListed(
    aws,
    "cloudformation",
    "DescribeStackEvents",
    { StackName: id },
    Events,
    "StackEvents",
    {
      region: scope.region,
      maxPages: MAX_REMOVAL_EVENT_PAGES,
    },
  );
  const events = history.StackEvents ?? [];
  const latest = events[0];
  if (
    latest?.StackId !== id ||
    latest.LogicalResourceId !== RELEASE_STACK ||
    latest.ResourceType !== "AWS::CloudFormation::Stack" ||
    latest.ClientRequestToken !== deletion ||
    latest.ResourceStatus !== "DELETE_COMPLETE"
  )
    return null;
  for (const event of events.slice(1)) {
    if (event.StackId !== id) return null;
    if (event.ClientRequestToken === deletion) continue;
    if (
      event.LogicalResourceId !== RELEASE_STACK ||
      event.ResourceType !== "AWS::CloudFormation::Stack" ||
      event.ResourceStatus !== "UPDATE_COMPLETE" ||
      event.ClientRequestToken !== retiring
    )
      return null;
    return event.ClientRequestToken;
  }
  return null;
}

export function removalCompleted(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  id: string,
  token: string,
  from?: number,
  until?: number,
) {
  return stackEventAttributed(aws, scope, name, id, token, "DELETE_COMPLETE", from, until);
}

export async function stackEventAttributed(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  id: string,
  token: string,
  status: string,
  from?: number,
  until?: number,
  options: { latest?: boolean } = {},
) {
  let next: string | undefined;
  for (let page = 0; page < MAX_REMOVAL_EVENT_PAGES; page++) {
    const response: z.infer<typeof Events> = await aws.call(
      "cloudformation",
      "DescribeStackEvents",
      {
        StackName: id,
        ...(next === undefined ? {} : { NextToken: next }),
      },
      Events,
      { region: removalRegion(name, scope.region, id) },
    );
    const events = (response.StackEvents ?? []).filter(
      (e) => e.StackId === id && e.LogicalResourceId === name && e.ResourceType === "AWS::CloudFormation::Stack",
    );
    const latest = events[0];
    const matches = (e: (typeof events)[number]) =>
      e.ResourceStatus === status &&
      e.ClientRequestToken === token &&
      (from === undefined || (e.Timestamp !== undefined && new Date(e.Timestamp).getTime() >= from)) &&
      (until === undefined || (e.Timestamp !== undefined && new Date(e.Timestamp).getTime() < until));
    if (options.latest && latest !== undefined) return matches(latest);
    if (events.some(matches)) return true;
    if (!response.NextToken || response.NextToken === next) return false;
    next = response.NextToken;
  }
  return false;
}

const StackResources = z.object({
  StackResourceSummaries: z
    .array(
      z.object({
        LogicalResourceId: z.string(),
        ResourceType: z.string(),
        PhysicalResourceId: StackResourceId.optional(),
        ResourceStatus: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

export function removalResources(
  aws: AwsCaller,
  scope: RemovalScope,
  id: string,
  options?: Pick<AwsCallOptions, "singleAttempt">,
) {
  return callAllListed(
    aws,
    "cloudformation",
    "ListStackResources",
    { StackName: id },
    StackResources,
    "StackResourceSummaries",
    { ...options, region: id.split(":")[3] ?? scope.region, maxPages: RESOURCE_PAGES },
  );
}

export function readStackEvidence(aws: AwsCaller, scope: RemovalScope, name: string, id: string) {
  if (!removalArn(id, name, { ...scope, region: removalRegion(name, scope.region, id) }))
    throw new Error("stack identity does not match the removal scope");
  return stackEvidence(async () => {
    const page = await removalResources(aws, scope, id);
    return {
      items: (page.StackResourceSummaries ?? []).map((row) => ({
        logicalId: row.LogicalResourceId,
        resourceType: row.ResourceType,
        physicalId: row.PhysicalResourceId ?? null,
      })),
      next: null,
    };
  });
}

const Role = z.object({ Role: z.object({ RoleId: z.string(), Arn: z.string() }) });

export async function readDeployRole(aws: AwsCaller, scope: RemovalScope, expected?: string) {
  const { Role: role } = await aws.call(
    "iam",
    "GetRole",
    { RoleName: `${DEPLOY_ROLE_NAME}${scope.deployRoleSuffix ?? ""}` },
    Role,
  );
  return checkDeployRole({ id: role.RoleId, arn: role.Arn }, deployRoleArn(scope), expected);
}

export function ecsFailedSettlement(
  aws: AwsCaller,
  scope: RemovalScope,
  id: string,
  token: string,
  status: "DELETE_FAILED" | "DELETE_COMPLETE" = "DELETE_FAILED",
  afterOperation = Number.NEGATIVE_INFINITY,
) {
  return ecsRemovalSettlement(
    {
      describeStackEvents: async (stack, next) => {
        if (next !== null) throw new Error("events were already read completely");
        const page = await callAllListed(
          aws,
          "cloudformation",
          "DescribeStackEvents",
          { StackName: stack },
          Events,
          "StackEvents",
          { region: scope.region, maxPages: MAX_REMOVAL_EVENT_PAGES },
        );
        return {
          items: (page.StackEvents ?? []).map((e) => ({
            timestamp: e.Timestamp === undefined ? undefined : new Date(e.Timestamp),
            stackId: e.StackId,
            logicalResourceId: e.LogicalResourceId,
            resourceType: e.ResourceType,
            resourceStatus: e.ResourceStatus,
            clientRequestToken: e.ClientRequestToken ?? null,
            resourceStatusReason: e.ResourceStatusReason ?? null,
          })),
          next: null,
        };
      },
    },
    id,
    token,
    status,
    () => true,
    afterOperation,
  );
}

export function ecsBlockersSettled(aws: AwsCaller, scope: RemovalScope, id: string, result: EcsSettlement) {
  return ecsBlockersDeleted(
    {
      listStackResources: async (stack, token) => {
        if (token !== null) throw new Error("resources were already read completely");
        const page = await removalResources(aws, scope, stack);
        return {
          items: (page.StackResourceSummaries ?? []).map((r) => ({
            logicalResourceId: r.LogicalResourceId,
            resourceType: r.ResourceType,
            resourceStatus: r.ResourceStatus ?? "",
            physicalResourceId: r.PhysicalResourceId ?? null,
          })),
          next: null,
        };
      },
    },
    id,
    result,
  );
}

const Bus = struct({
  Arn: req(str({ maxLength: 1600 })),
  Policy: opt(str({ maxLength: 10240 })),
});

/** Refuse deletion of the dedicated bus if another party added a statement. */
export async function checkFoundationPolicies(
  aws: AwsCaller,
  signed: SignedClient,
  scope: RemovalScope,
  stack: string,
) {
  const members = (await removalResources(aws, scope, stack)).StackResourceSummaries ?? [];
  const busArn = `arn:${scope.partition}:events:${scope.region}:${scope.account}:event-bus/wardensec-trail`;
  for (const member of members) {
    if (member.ResourceStatus === "DELETE_COMPLETE") continue;
    if (
      member.ResourceType === "AWS::Logs::ResourcePolicy" &&
      (member.LogicalResourceId !== "DeliveryPolicy" || member.PhysicalResourceId !== "wardensec-log-delivery")
    )
      throw new Error("The administrator stack contains an unverified log policy.");
    if (member.ResourceType !== "AWS::Events::EventBus") continue;
    if (
      member.LogicalResourceId !== "TrailBus" ||
      !["wardensec-trail", busArn].includes(member.PhysicalResourceId ?? "")
    )
      throw new Error("The administrator stack contains an unverified event bus.");
    const client = await signed("events", "AWSEvents", scope.region);
    const result = await client.call("DescribeEventBus", { Name: "wardensec-trail" }, Bus);
    if (result.value.Arn !== busArn) throw new Error("The trail bus ARN changed.");
    if (!result.value.Policy) continue;
    const { Statement } = JSON.parse(result.value.Policy);
    const rows = Array.isArray(Statement) ? Statement : [Statement];
    const owned = [`WardensecTrailForward${scope.install}`, `WardensecTrailDeny${scope.install}`];
    if (rows.some((row) => !owned.includes(row?.Sid)))
      throw new Error(
        "The trail bus has a policy statement outside this installation and needs administrator review before removal.",
      );
  }
}

export async function absentFailedNamespaces(aws: AwsCaller, scope: RemovalScope, id: string, signed: SignedClient) {
  const { StackResourceSummaries: rows = [] } = await removalResources(aws, scope, id);
  const retained: string[] = [];
  for (const row of rows) {
    if (row.ResourceStatus !== "DELETE_FAILED" || row.ResourceType !== "AWS::ServiceDiscovery::PrivateDnsNamespace")
      continue;
    const physical = row.PhysicalResourceId ?? "";
    if (!/^ns-[a-z0-9]{1,64}$/.test(physical))
      throw new Error(`The failed namespace ${row.LogicalResourceId} has no verified physical ID.`);
    const discovery = await signed("servicediscovery", "Route53AutoNaming_v20170314", scope.region);
    try {
      const { value } = await discovery.call(
        "GetNamespace",
        { Id: physical },
        struct({ Namespace: req(struct({ Id: req(str()), Arn: req(str()) })) }),
      );
      if (
        value.Namespace.Id !== physical ||
        value.Namespace.Arn !==
          `arn:${scope.partition}:servicediscovery:${scope.region}:${scope.account}:namespace/${physical}`
      )
        throw new Error("the namespace read named another resource");
    } catch (error) {
      if (
        error instanceof AwsError &&
        error.operation === "GetNamespace" &&
        error.code === "NamespaceNotFound" &&
        error.status === 400
      )
        retained.push(row.LogicalResourceId);
      else
        throw new Error(
          `servicediscovery:GetNamespace could not verify ${row.LogicalResourceId} (${physical})${error instanceof AwsError ? ` (${error.code})` : ""}.`,
        );
    }
  }
  return retained;
}
