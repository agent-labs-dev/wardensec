import { STACK_TEMPLATES } from "../../authority/kernel/kinds/install-params.js";
import { AwsError, safeErrorCode } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import { StackDoesNotExist } from "../../awslite/query.js";
import { type CloudFormationClient, stackParameterMap } from "../../awslite/svc/cloudformation.js";
import { STACK_NAMES } from "../../install/contract.js";
import { type ReadCause, readCauseOf } from "../model/read-model.js";
import { readFailures } from "../words/read-failures.js";
// The install inventory's reader: every resource by place, why, a month's price, totals, drift and the AWS application
// link (pages/footprint.ts), drawn in Install › Footprint; GET /footprint redirects there (pages/install.ts).

import { parseInventory } from "../../footprint/record.js";
import { errorInfo } from "../../obs/errors.js";
import type { FootprintRead } from "../pages/footprint.js";
import type { ConsoleDeps, RequestContext } from "../types.js";
import { dateTimeWords } from "../words/when.js";

/** Only live resources confirm their stack for a parameter change. */
export function parameterStacks(read: FootprintRead): ReadonlySet<string> | null {
  if (read.kind !== "inventory") return null;
  return new Set(
    read.inventory.rows
      .filter((r) => r.state === "present" && r.origin.startsWith("stack:") && !r.quarantined)
      .map((r) => r.part),
  );
}

export async function readFootprint(ctx: { deps: Pick<ConsoleDeps, "footprint" | "log"> }): Promise<FootprintRead> {
  if (ctx.deps.footprint === undefined) return { kind: "none" };
  try {
    const raw = await ctx.deps.footprint();
    if (raw === null) return { kind: "none" };
    const inventory = parseInventory(raw);
    return inventory === null ? { kind: "unread" } : { kind: "inventory", inventory };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "footprint", error: errorInfo(e) });
    return { kind: "unread" };
  }
}

/** One stack's direct read: verified, absent (no failure), or the failed read in words. */
export interface StackCheck {
  readonly verified: boolean;
  readonly status?: string;
  readonly failure?: string;
  readonly cause?: ReadCause;
  /** A verified stack's parameter values as CloudFormation returned them (a value that is not public reads masked). */
  readonly params?: Readonly<Record<string, string>>;
  readonly createdMs?: number;
}

/** The parameter stacks the console role may describe, each read directly, and when a reload reads them again. */
export interface ParameterStackRead {
  readonly checks: Readonly<Record<string, StackCheck>>;
  readonly retryAt: number;
  readonly readAt?: number;
}

const PARAMETER_STACK_CACHE_MS = 30_000;
// The console role's ParameterStackRead grant (wardensec-hub.yaml): every other stack is confirmed by the inventory.
const READABLE = ["hub", "edge", "gate", "cluster"] as const;
const SETTLED = ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"];

async function checkStack(
  client: Pick<CloudFormationClient, "describeStacks">,
  name: string,
  install: string,
): Promise<StackCheck> {
  try {
    const items = await collectPages((token) => client.describeStacks(name, token), { maxPages: 1, maxItems: 1 });
    const row = items[0];
    if (items.length !== 1 || row?.stackName !== name || !/^[A-Z][A-Z_]{1,50}$/.test(row.stackStatus))
      return {
        verified: false,
        failure: "CloudFormation returned an incomplete stack record. Check the stack name and retry.",
      };
    if (!row.parameters.some((p) => p.key === "InstallId" && p.value === install))
      return {
        verified: false,
        status: "mismatch",
        failure: "The stack InstallId does not match. Check the account and Region before changing parameters.",
      };
    const verified = SETTLED.includes(row.stackStatus);
    if (!verified)
      return {
        verified,
        status: row.stackStatus,
        failure: row.stackStatus.endsWith("_IN_PROGRESS")
          ? `The stack is ${row.stackStatus}. Wait for a completed status before changing parameters.`
          : `The stack is ${row.stackStatus}. Review the stack events and resolve the failure before changing parameters.`,
      };
    return {
      verified,
      status: row.stackStatus,
      params: stackParameterMap(row.parameters),
      createdMs: row.creationTime.getTime(),
    };
  } catch (error) {
    // CloudFormation answers a stack that does not exist with StackDoesNotExist: absent, not a failed read.
    if (error instanceof StackDoesNotExist) return { verified: false };
    return {
      verified: false,
      cause: readCauseOf(error),
      failure: readFailures.describeStacks(
        readCauseOf(error),
        error instanceof AwsError ? safeErrorCode(error.code) + "." : "The CloudFormation read failed.",
      ),
    };
  }
}

/** Confirm each readable parameter stack and its install ID before making its parameter forms available. */
export function hubParameterReader(
  client: Pick<CloudFormationClient, "describeStacks">,
  install: string,
  now = Date.now,
): (fresh?: boolean) => Promise<ParameterStackRead> {
  let cache: { readonly until: number; readonly result: Promise<ParameterStackRead> } | undefined;
  return (fresh = false) => {
    const at = now();
    if (!fresh && cache !== undefined && cache.until > at) return cache.result;
    const retryAt = at + PARAMETER_STACK_CACHE_MS;
    const result = Promise.all(READABLE.map((part) => checkStack(client, STACK_NAMES[part], install))).then(
      (checks) => ({
        retryAt,
        readAt: at,
        checks: Object.fromEntries(READABLE.map((part, i) => [part, checks[i] as StackCheck])),
      }),
    );
    cache = { until: retryAt, result };
    return result;
  };
}

export async function verifiedParameterStacks(
  ctx: RequestContext,
  footprint: FootprintRead,
): Promise<{
  readonly stacks: ReadonlySet<string> | null;
  readonly warning?: string;
  /** Each verified stack's parameter values, by `stack.name`. */
  readonly live?: ReadonlyMap<string, string>;
}> {
  const fallback = parameterStacks(footprint);
  let cause: ReadCause | undefined;
  const read = await ctx.deps.hubParameterStack?.().catch((error: unknown) => {
    cause = readCauseOf(error);
    ctx.deps.log.debug("console.read.failed", { read: "parameter_stacks", error: errorInfo(error) });
    return null;
  });
  if (read === undefined) return { stacks: fallback };
  if (read === null) {
    return {
      stacks: null,
      warning: readFailures.parameters(cause ?? "incomplete"),
    };
  }
  const stacks = new Set(fallback);
  const failed: string[] = [];
  const live = new Map<string, string>();
  for (const [part, check] of Object.entries(read.checks)) {
    for (const [name, value] of Object.entries(check.params ?? {})) live.set(`${part}.${name}`, value);
    if (check.verified) stacks.add(part);
    else stacks.delete(part);
    if (check.failure !== undefined) failed.push(`DescribeStacks for wardensec-${part}: ${check.failure}`);
  }
  // The stacks no direct read confirms rest on the inventory; when it was not read, they are named, not implied.
  const unconfirmed = Object.values(STACK_TEMPLATES)
    .map((t) => t.slice(0, -".yaml".length))
    .filter((name) => !Object.hasOwn(read.checks, name.slice("wardensec-".length)));
  if (footprint.kind === "unread")
    failed.push(
      readFailures.unconfirmedStacks(
        "incomplete",
        unconfirmed.join(", "),
        unconfirmed.length === 1 ? "is" : "are",
        unconfirmed.length === 1 ? "its parameters stay" : "their parameters stay",
      ),
    );
  return {
    stacks,
    live,
    ...(failed.length > 0
      ? { warning: `${failed.join(" ")} Reload to retry after ${dateTimeWords(read.retryAt)}.` }
      : {}),
  };
}
