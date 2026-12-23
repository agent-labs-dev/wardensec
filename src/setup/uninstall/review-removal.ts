import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllPages, pageContinuation } from "../../install/aws-call.js";
import { MAX_REMOVAL_EVENT_PAGES, type RemovalScope, removalRegion } from "../../install/removal-target.js";
import { codeOf } from "../../install/retained.js";
import { readRemovalStack, removalResources } from "../../install/stack-removal.js";
import type { StoppedDeps } from "./kept.js";
import { retryRemovalIo } from "./names.js";
import { transientReviewRead } from "./stopped-exceptions.js";

export class ReviewLeft extends Error {}
export class ReviewPopulated extends Error {}

export function reviewDeletionChecks(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  id: string,
  role: string | undefined,
  sleep: StoppedDeps["sleep"],
  list: () => Promise<readonly { ChangeSetId: string; ExecutionStatus: string }[]>,
) {
  const region = removalRegion(name, scope.region);
  const provedUnexecuted = (proposals: readonly { ExecutionStatus: string }[]) => {
    if (proposals.some(({ ExecutionStatus }) => ExecutionStatus !== "AVAILABLE" && ExecutionStatus !== "UNAVAILABLE"))
      throw new ReviewPopulated(`${name}: a proposal is no longer confirmed unexecuted.`);
  };
  const proposals = async () => {
    const proposals = await list();
    provedUnexecuted(proposals);
    const prefix = `arn:${scope.partition}:cloudformation:${region}:${scope.account}:changeSet/`;
    const ids = [...new Set(proposals.map((proposal) => proposal.ChangeSetId))];
    if (
      ids.some(
        (proposal) =>
          !proposal.startsWith(prefix) || !/^[A-Za-z][A-Za-z0-9-]*\/[A-Za-z0-9-]+$/.test(proposal.slice(prefix.length)),
      )
    )
      throw new ReviewLeft(`${name}: a proposal's ARN is unconfirmed.`);
    return ids;
  };
  const assertEmpty = async () => {
    const remaining = await proposals();
    if (remaining.length) throw new ReviewLeft(`${name}: CloudFormation still reports an unexecuted proposal.`);
    let count: number;
    try {
      const resources = await retryRemovalIo(
        sleep,
        () => removalResources(aws, scope, id, { singleAttempt: true }),
        transientReviewRead,
      );
      count = resources.StackResourceSummaries?.length ?? 0;
    } catch (cause) {
      throw new ReviewLeft(`${name} in ${region}: ListStackResources could not be read (${codeOf(cause)}).`);
    }
    if (count) throw new ReviewPopulated(`${name}: the review record contains resources.`);
    let current: Awaited<ReturnType<typeof readRemovalStack>>;
    try {
      current = await retryRemovalIo(sleep, () => readRemovalStack(aws, scope, name, id, true), transientReviewRead);
    } catch (cause) {
      throw new ReviewLeft(`${name} in ${region}: DescribeStacks could not be read (${codeOf(cause)}).`);
    }
    if (current === null || current.RoleARN !== role)
      throw new ReviewLeft(`${name}: the approved empty stack identity is unconfirmed.`);
    if (current.StackStatus !== "REVIEW_IN_PROGRESS")
      throw new ReviewPopulated(`${name}: the approved stack is no longer in review.`);
  };
  return { proposals, assertEmpty };
}

const ReviewEvents = z.object({
  NextToken: z.string().nullable().optional(),
  StackEvents: z
    .array(
      z.object({
        StackId: z.string(),
        LogicalResourceId: z.string(),
        ResourceType: z.string(),
        ResourceStatus: z.string(),
        PhysicalResourceId: z.string().optional(),
        ClientRequestToken: z.string().optional(),
      }),
    )
    .optional(),
});

export interface ReviewDeletionAudit {
  readonly detail: string;
  readonly touched: boolean;
}

function incompleteEvents(cause: unknown, id: string, region: string, principal: string | undefined): string {
  const code =
    cause instanceof z.ZodError || (cause instanceof AwsCallError && cause.code === "InvalidResponse")
      ? "MalformedPage"
      : codeOf(cause);
  const denied =
    cause instanceof AwsCallError && (cause.httpStatus === 403 || /AccessDenied|Unauthorized/.test(cause.code));
  const caller =
    principal && /^arn:aws[a-z-]*:(?:iam|sts)::[0-9]{12}:[A-Za-z0-9+=,.@_/-]+$/.test(principal)
      ? principal
      : "the removal administrator session";
  const permission = denied ? ` Permission cloudformation:DescribeStackEvents was denied for ${caller}.` : "";
  return `The audit is incomplete because the events list could not be read to its end (${code}).${permission} More resources may have been touched than are listed. Run \`aws cloudformation describe-stack-events --stack-name ${id} --region ${region}\`.`;
}

export async function auditReviewDeletion(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  id: string,
  token: string,
  sleep: StoppedDeps["sleep"],
  principal?: string,
): Promise<ReviewDeletionAudit | null> {
  const region = removalRegion(name, scope.region);
  const events: NonNullable<z.infer<typeof ReviewEvents>["StackEvents"]> = [];
  let next: Record<string, string> = {};
  const seen = new Set<string>();
  let pages = 0;
  let incomplete: string | undefined;
  try {
    await retryRemovalIo(
      sleep,
      () =>
        callAllPages(aws, "cloudformation", "DescribeStackEvents", { StackName: id, ...next }, ReviewEvents, {
          region,
          singleAttempt: true,
          maxPages: MAX_REMOVAL_EVENT_PAGES - pages,
          onPage(page) {
            pages++;
            events.push(...(page.StackEvents ?? []));
            const continuation = pageContinuation("cloudformation", "DescribeStackEvents", page);
            if (continuation === null) return;
            const key = JSON.stringify(continuation);
            if (seen.has(key)) throw new AwsCallError("cloudformation", "DescribeStackEvents", "PageLoop", null);
            seen.add(key);
            next = continuation;
          },
        }),
      transientReviewRead,
    );
  } catch (cause) {
    incomplete = incompleteEvents(cause, id, region, principal);
  }
  const root = (e: (typeof events)[number]) =>
    e.StackId === id &&
    e.ResourceType === "AWS::CloudFormation::Stack" &&
    e.LogicalResourceId === name &&
    (e.PhysicalResourceId === undefined || e.PhysicalResourceId === id);
  const rootOutcome = events.find(
    (e) => root(e) && e.ClientRequestToken === token && ["DELETE_COMPLETE", "DELETE_FAILED"].includes(e.ResourceStatus),
  );
  const end = rootOutcome ? events.indexOf(rootOutcome) : -1;
  const start = events.findIndex(
    (e, index) => index > end && root(e) && e.ClientRequestToken === token && e.ResourceStatus === "DELETE_IN_PROGRESS",
  );
  const outcomes: Readonly<Record<string, string>> = {
    DELETE_COMPLETE: "removed",
    DELETE_FAILED: "failed",
    DELETE_SKIPPED: "kept",
    DELETE_IN_PROGRESS: "in progress",
  };
  const resources = new Map<string, string>();
  for (const [index, e] of events.entries()) {
    const outcome = Object.hasOwn(outcomes, e.ResourceStatus) ? outcomes[e.ResourceStatus] : undefined;
    if (
      e.StackId !== id ||
      root(e) ||
      !outcome ||
      (e.ClientRequestToken !== token &&
        (incomplete !== undefined || e.ClientRequestToken !== undefined || index <= end || index >= start))
    )
      continue;
    const key = JSON.stringify([e.StackId, e.LogicalResourceId, e.ResourceType, e.PhysicalResourceId]);
    if (resources.has(key)) continue;
    const logical = /^[A-Za-z][A-Za-z0-9]{0,254}$/.test(e.LogicalResourceId)
      ? e.LogicalResourceId
      : "(logical ID withheld)";
    const kind = /^(?:[A-Za-z0-9]{1,80}::){2}[A-Za-z0-9]{1,80}$/.test(e.ResourceType)
      ? e.ResourceType
      : "type withheld";
    const physical =
      e.PhysicalResourceId && /^[A-Za-z0-9/][A-Za-z0-9._:/@+=|_-]{0,252}$/.test(e.PhysicalResourceId)
        ? ` ${e.PhysicalResourceId}`
        : "";
    resources.set(key, `${logical} (${kind})${physical}: ${outcome}`);
  }
  if (resources.size) {
    const detail =
      rootOutcome?.ResourceStatus === "DELETE_COMPLETE"
        ? "was not empty when it was deleted"
        : "was not empty when deletion was attempted";
    return {
      detail: `${name} ${detail}. Resources touched: ${[...resources.values()].join(", ")}.${incomplete ? ` ${incomplete}` : ""}`,
      touched: true,
    };
  }
  if (incomplete)
    return { detail: `${name}: the empty-record deletion events could not be verified. ${incomplete}`, touched: false };
  if (rootOutcome?.ResourceStatus === "DELETE_COMPLETE") return null;
  if (rootOutcome?.ResourceStatus === "DELETE_FAILED")
    return { detail: `${name}: empty-record deletion failed.`, touched: false };
  return {
    detail: `${name}: the empty-record deletion events could not verify a completed deletion.`,
    touched: false,
  };
}
