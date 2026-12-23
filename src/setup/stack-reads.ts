import { type ZodType, z } from "zod";
import { isNotFound, isStackAbsent } from "../install/aws.js";
import type { StackReader } from "../install/context.js";

export const StackResourceSummary = z.object({
  LogicalResourceId: z.string().min(1),
  ResourceType: z.string().min(1),
  ResourceStatus: z.string().min(1),
});
export type ResourceReader = (
  region: string,
  stackId: string,
) => Promise<ReadonlyMap<string, z.infer<typeof StackResourceSummary>> | null>;

// DescribeStackResources has no continuation beyond the first hundred. Ask for one logical id per call and
// space the starts so CloudFormation does not see the whole stack as one burst.
export const STACK_READS_IN_FLIGHT = 4;
export const STACK_READ_GAP_MS = 50;

export interface PaceOptions {
  /** Calls at once. */
  inFlight?: number;
  /** The least time between the starts of two calls. */
  gapMs?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

/**
 * `run` over every item, at most `inFlight` at a time and no two starts closer than `gapMs`, the results in the order of
 * the items. The first failure stops any call not yet started and is thrown once the ones in flight have settled.
 */
export async function pacedAll<T, R>(
  items: readonly T[],
  run: (item: T, index: number) => Promise<R>,
  opts: PaceOptions = {},
): Promise<R[]> {
  const inFlight = Math.max(1, opts.inFlight ?? STACK_READS_IN_FLIGHT);
  const gapMs = opts.gapMs ?? STACK_READ_GAP_MS;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const now = opts.now ?? Date.now;
  const results: R[] = new Array<R>(items.length);
  let next = 0;
  let lastStart = Number.NEGATIVE_INFINITY;
  let failed: { error: unknown } | null = null;

  const worker = async (): Promise<void> => {
    while (failed === null && next < items.length) {
      const index = next;
      next += 1;
      // Reserve this start's slot before waiting, so workers that arrive together are spaced, not released together.
      const at = Math.max(now(), lastStart + gapMs);
      const wait = at - now();
      lastStart = at;
      if (wait > 0) await sleep(wait);
      if (failed !== null) return;
      try {
        results[index] = await run(items[index] as T, index);
      } catch (error) {
        failed ??= { error };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(inFlight, items.length) }, worker));
  if (failed !== null) throw (failed as { error: unknown }).error;
  return results;
}

export interface StackResourceRead {
  readonly stack: string;
  readonly logicalId: string;
}

/** The one question these reads ask of a door; the SDK door and the setup door both answer it. */
export interface DescribesStackResources {
  call<T>(
    service: "cloudformation",
    action: "DescribeStackResources",
    input: Readonly<Record<string, unknown>>,
    output: ZodType<T>,
  ): Promise<T>;
}

/**
 * Each read's DescribeStackResources answer (the one resource of that logical id), in the order of `reads`, null for a
 * stack that does not exist or one without the resource (CloudFormation's ValidationError). Any other failure is a
 * failure of the whole read, never a missing resource.
 */
export function describeEachResource<T>(
  aws: DescribesStackResources,
  reads: readonly StackResourceRead[],
  output: ZodType<T>,
  pace: PaceOptions = {},
  conclusive?: { readonly absent: T },
): Promise<(T | null)[]> {
  return pacedAll(
    reads,
    async ({ stack, logicalId }) => {
      try {
        return await aws.call(
          "cloudformation",
          "DescribeStackResources",
          { StackName: stack, LogicalResourceId: logicalId },
          output,
        );
      } catch (e) {
        if (conclusive === undefined && isStackAbsent(e, stack)) return null;
        if (
          isNotFound(e, "ValidationError") &&
          e.service === "cloudformation" &&
          e.action === "DescribeStackResources" &&
          e.httpStatus === 400 &&
          e.detail === "Stack resource does not exist"
        )
          return conclusive === undefined ? null : conclusive.absent;
        throw e;
      }
    },
    pace,
  );
}

const StackOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackId: z.string().optional(),
        StackName: z.string().optional(),
        StackStatus: z.string().optional(),
        ChangeSetId: z
          .string()
          .nullable()
          .optional()
          .transform((value) => value ?? undefined)
          .optional(),
        RoleARN: z.string().optional(),
        StackStatusReason: z.string().optional(),
        // When CloudFormation created the stack: only AWS sets it (the gate's bootstrap window runs from it).
        CreationTime: z.coerce.date().optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .nullable()
          .optional()
          .transform((value) => value ?? undefined)
          .optional(),
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
        Tags: z.array(z.object({ Key: z.string().optional(), Value: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
const ExactStackOut = StackOut.refine(
  (out) => out.Stacks?.length === 1 && out.NextToken === undefined,
  "the CloudFormation stack description is ambiguous",
);
export type Described = NonNullable<z.infer<typeof StackOut>["Stacks"]>[number];

export async function describeOneStack(
  aws: StackReader,
  stack: string,
  exact = false,
  // Retain the existing call shape. All reads now require conclusive absence.
  _conclusive = false,
): Promise<Described | null> {
  try {
    const out = await aws.call(
      "cloudformation",
      "DescribeStacks",
      { StackName: stack },
      exact ? ExactStackOut : StackOut,
    );
    if (exact && (out.Stacks?.length !== 1 || out.NextToken !== undefined))
      throw new Error("the CloudFormation stack description is ambiguous");
    return (out.Stacks ?? [])[0] ?? null;
  } catch (e) {
    if (isStackAbsent(e, stack) && !(exact && stack.startsWith("arn:"))) return null;
    throw e;
  }
}
