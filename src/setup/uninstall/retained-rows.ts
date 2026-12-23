import type { RetainedOps } from "../../install/retained.js";
import { dnsWaitLine } from "../uninstall-words.js";
import { ecsWaitLine, waitForTaskDefinitions } from "./ecs-wait.js";
import { bucketRefusal, type Removable } from "./kept.js";
import { namesWriteFault, pruneNamesWithRetry } from "./names.js";
import type { StoppedDeps } from "./stopped.js";

const rank = (kind: string): number => (kind === "AWS::KMS::Alias" ? 0 : kind === "AWS::KMS::Key" ? 2 : 1);

/** Why a row stayed. A call AWS refused is said as that, with AWS's code and the call it answered. */
export function notRemovedBecause(why: string | null, code: string): string {
  const answered = /^([a-z0-9-]+:[A-Za-z0-9]+) answered ([A-Za-z0-9.]+)$/.exec(why ?? "");
  return answered ? `: AWS refused the deletion (${answered[2]} on ${answered[1]})` : ` (${why ?? code})`;
}

export const orderedRetainedRows = (rows: readonly Removable[]) =>
  [...rows].sort((a, b) => rank(a.kind) - rank(b.kind));

export async function removeRows(
  d: StoppedDeps,
  ops: RetainedOps,
  last: () => string | null,
  rows: readonly Removable[],
  done: Removable[],
  absent: Set<Removable>,
  install: string,
  deferred?: Removable[],
  stack?: string,
): Promise<string | null> {
  const ecs = deferred ? [] : rows.filter((row) => row.kind === "AWS::ECS::TaskDefinition");
  if (ecs.length > 0) {
    const results = await waitForTaskDefinitions(
      ecs,
      (row) => ops.removeRetained(row.kind, row.name, d.region, install, "verifyEcs"),
      {
        now: d.now ?? Date.now,
        sleep: d.sleep,
        sessionEndsAt: d.serialSession?.expires,
        print: d.print,
        signed: false,
      },
    );
    for (const [row, out] of results) {
      if (typeof out === "object") return `${row.name} was not removed. ${out.detail ?? out.failed}`;
      done.push(row);
      d.print([`${row.name}: removed.`]);
    }
  }
  for (const row of rows) {
    if (ecs.includes(row)) continue;
    const out = await ops.removeRetained(row.kind, row.name, d.region, install, deferred !== undefined);
    if (deferred && typeof out === "object" && out.ecsPending && row.kind === "AWS::ECS::TaskDefinition") {
      deferred.push(row);
      d.print([ecsWaitLine(row.name)]);
      continue;
    }
    if (deferred && typeof out === "object" && out.dnsPending && row.kind === "AWS::Route53::HostedZone") {
      deferred.push(row);
      d.print([dnsWaitLine(row.name, out.detail)]);
      continue;
    }
    if (typeof out === "object") {
      const why = last();
      return row.kind === "AWS::S3::Bucket" && out.failed === "ObjectsNotDeleted"
        ? bucketRefusal(row.name, why, stack ?? row.stack)
        : `${row.name} was not removed${notRemovedBecause(why, out.failed)}${stack === undefined ? "." : `; ${stack} is removed.`}`;
    }
    if (out === "absent") {
      absent.add(row);
      d.print([`${row.name}: already absent.`]);
    } else done.push(row);
  }
  return null;
}

export async function finishDeferredRows(
  d: StoppedDeps,
  ops: RetainedOps,
  last: () => string | null,
  rows: readonly Removable[],
  done: Removable[],
  absent: Set<Removable>,
  install: string,
  checkpoint: () => Promise<void>,
): Promise<string | null> {
  await checkpoint();
  if (rows.length === 0) return null;
  const failure = await removeRows(d, ops, last, rows, done, absent, install);
  await checkpoint();
  return failure;
}

export async function checkpointRetainedRows(
  d: StoppedDeps,
  scope: Parameters<typeof pruneNamesWithRetry>[2],
  done: readonly Removable[],
  absent: ReadonlySet<Removable>,
): Promise<void> {
  if (!d.names || done.length + absent.size === 0) return;
  const result = await pruneNamesWithRetry(
    d.names.files,
    d.names.dir,
    scope,
    [...done, ...absent],
    d.now?.() ?? Date.now(),
    d.sleep,
    true,
  );
  if (result.state !== "written") throw new Error(namesWriteFault(result));
}
