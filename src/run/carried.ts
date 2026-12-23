import type { Finding, FindingResource } from "../model/finding.js";
import { stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { type FindingContainEntry, RUN_CONTAIN_MAX_BYTES, RunContain } from "../model/run-contain.js";
import { isStateError } from "../state/errors.js";
import type { StateStore } from "../state/s3.js";
import { scanRead, scanReadPass } from "./scan-read.js";

// A carried row keeps its baseline's handles: it is shown with what that board named and offered.

export interface BaselineShown {
  readonly names: ReadonlyMap<string, ReadonlyMap<string, string>>;
  readonly contain: ReadonlyMap<string, FindingContainEntry>;
  /** By finding id, the keys of the finding's own resources on that board, not the names its writes added. */
  readonly own?: ReadonlyMap<string, ReadonlySet<string>>;
  /** Its Contain file was there and did not parse: nothing of it is carried. */
  readonly contain_unread?: true;
}

export const shownKey = (r: Pick<FindingResource, "handle" | "type">): string => `${r.handle}|${r.type}`;

/**
 * The baseline run's board names and Contain facts; null when it wrote no board. Any other failure of either read is
 * thrown: a board drawn without them would show its carried rows as never named.
 */
export async function readBaselineShown(
  store: Pick<StateStore, "getDashboardRunInput" | "getJson" | "scope">,
  runId: RunId,
  findings: readonly Pick<Finding, "finding_id" | "resources">[] = [],
  signal?: AbortSignal,
): Promise<BaselineShown | null> {
  const board = await scanReadPass("baseline_shown", () => store.getDashboardRunInput(runId, signal));
  if (board === null) return null;
  const names = new Map<string, Map<string, string>>();
  for (const f of board.findings) {
    const named = new Map<string, string>();
    for (const r of f.resources) if (r.name !== undefined) named.set(shownKey(r), r.name);
    if (named.size > 0) names.set(f.fid, named);
  }
  const own = new Map(findings.map((f) => [f.finding_id as string, new Set(f.resources.map(shownKey))]));
  const contain = new Map<string, FindingContainEntry>();
  const containRead = await scanRead("baseline_shown", () =>
    store.getJson(RunContain, stateKeys.runContain(store.scope, runId), RUN_CONTAIN_MAX_BYTES, signal),
  );
  if (containRead.kind === "gap") {
    // A file that will not parse loses its offers alone: the names above are still carried.
    if (!isStateError(containRead.gap.error, "STATE_OBJECT_INVALID")) throw containRead.gap.error;
    return { names, contain, own, contain_unread: true };
  }
  const read = containRead.kind === "ok" ? containRead.value : null;
  if (read !== null && read.run_id === runId) for (const x of read.findings) contain.set(x.finding_id, x);
  return { names, contain, own };
}
