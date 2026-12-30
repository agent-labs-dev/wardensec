import { CaseIndex, type CaseIndexEntry, CasesCurrent } from "../model/case-index.js";
import { type Sha256Hex, sha256Hex, stateKeys } from "../model/index.js";
import { errorInfo } from "../obs/errors.js";
import { logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import type { LedgerHeads } from "../state/ledger.js";
import { beforeDeadline, DETAIL_DEADLINE_MS } from "../state/optional-details.js";
import { verifyRc } from "../state/rc.js";
import type { StateStore } from "../state/s3.js";
import type { StepContext } from "./lifecycle.js";
import { scanReadPass } from "./scan-read.js";

// A run publishes its case pointer (cases/current.json) only once its own ledger record reads back (persist_post). A
// run whose record did not read back in time holds it, and the record lands a moment later. The next run of the same
// profile publishes what that run held: its ledger head is the held run's record, so the run is proved committed, and
// the case index its sealed objects list names is pointed at before this run's cases step reads the prior cases.
//
// A run that could not read the earlier cases never publishes what it decided: its list would drop the cases it could
// not see. Its findings are on the board all the same, and none of them is fresh to the next run. So its cases are
// handed to the next cases step, which decides them again beside the published ones (steps/cases.ts unpublishedVerdicts).

const MAX_INDEX_BYTES = 4 * 1024 * 1024;

export type HeldPublication =
  // nothing held: no committed head, the head decided no cases, or the pointer already names it.
  | { readonly kind: "none" }
  // the pointer now names the head's case index.
  | { readonly kind: "recovered"; readonly run_id: string }
  // the head's index could not be proved against its seal, so the pointer was left where it was.
  | { readonly kind: "unproved"; readonly run_id: string }
  // the head published no cases and never will: it could not read the earlier ones (`cases`: what it decided), or it
  // sealed no case index at all (null).
  | { readonly kind: "unpublished"; readonly run_id: string; readonly cases: readonly CaseIndexEntry[] | null };

type Store = Pick<StateStore, "scope" | "getBytes" | "getObjectsList" | "putCasesCurrent">;

function pointerOf(bytes: Uint8Array | null): CasesCurrent | null {
  if (bytes === null) return null;
  const read = CasesCurrent.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")) as unknown);
  return read.success ? read.data : null;
}

function agreedHead(heads: LedgerHeads) {
  return heads.status === "OK" || (heads.status === "PARTIAL_WRITE" && heads.repaired) ? heads.cwl : null;
}

type HeldIndex =
  | { readonly kind: "published" }
  | { readonly kind: "absent" }
  | { readonly kind: "held"; readonly sha256: Sha256Hex }
  | { readonly kind: "prior_unread"; readonly cases: readonly CaseIndexEntry[] };

type ScopeBudget = Pick<StepContext, "signal" | "deadline">;

// Recovery is optional. Bound the pointer, seal and index together, leaving scope time to
// finish its baseline. Only the result of a timely read may authorize a pointer write.
async function heldIndex(store: Store, head: NonNullable<LedgerHeads["cwl"]>, scope?: ScopeBudget): Promise<HeldIndex> {
  const ms = Math.min(DETAIL_DEADLINE_MS, (scope?.deadline.remaining() ?? Infinity) - 4_000);
  const stop = new AbortController();
  const signal = scope ? AbortSignal.any([scope.signal, stop.signal]) : stop.signal;
  try {
    return await beforeDeadline(
      async (): Promise<HeldIndex> => {
        if (await publishedThrough(store, head.run_id, signal)) return { kind: "published" };
        signal.throwIfAborted();
        return sealedIndex(store, head, signal);
      },
      performance.now() + ms,
      signal,
    );
  } finally {
    stop.abort();
  }
}

async function sealedIndex(
  store: Store,
  head: NonNullable<LedgerHeads["cwl"]>,
  signal: AbortSignal,
): Promise<HeldIndex> {
  const sealed = await scanReadPass("cases_and_render_state", () => store.getObjectsList(head.run_id, signal));
  signal.throwIfAborted();
  const key = stateKeys.runCases(store.scope, head.run_id);
  if (sealed === null) return { kind: "absent" };
  const entry = sealed.list.find((o) => o.key === key && o.bucket !== "spool");
  if (entry === undefined) return { kind: "absent" };
  if (!verifyRc([head], { objects: new Map([[head.run_id, sealed.bytes]]) }).ok)
    throw new Error("Case index seal differs");
  const bytes = await scanReadPass("cases_and_render_state", () => store.getBytes(key, MAX_INDEX_BYTES, signal));
  signal.throwIfAborted();
  if (bytes === null || sha256Hex(bytes) !== entry.sha256 || bytes.length !== entry.bytes)
    throw new Error("Case index differs from its seal");
  const index = CaseIndex.parse(JSON.parse(Buffer.from(bytes).toString("utf8")) as unknown);
  if (index.run_id !== head.run_id) throw new Error("Case index names another run");
  // Only a delayed commit may be recovered. A missing prior read cannot be repaired by publication.
  return index.prior_unread ? { kind: "prior_unread", cases: index.cases } : { kind: "held", sha256: entry.sha256 };
}

async function publishedThrough(store: Store, runId: string, signal: AbortSignal): Promise<boolean> {
  const bytes = await scanReadPass("cases_and_render_state", () =>
    store.getBytes(stateKeys.casesCurrent(store.scope), 4 * 1024, signal),
  );
  const pointer = pointerOf(bytes);
  if (bytes !== null && pointer === null) throw new Error("Case pointer is unreadable");
  return pointer !== null && pointer.run_id >= runId;
}

/** A successful run sealed a case index and stopped before recording its publication. */
export async function hasHeldCasePublication(
  store: Store,
  heads: LedgerHeads,
  log: Pick<ObsLog, "warn">,
  scope?: ScopeBudget,
): Promise<boolean> {
  const head = agreedHead(heads);
  if (head === null || head.rc === undefined || head.state === "FAILED") return false;
  try {
    return (await heldIndex(store, head, scope)).kind === "held";
  } catch (e) {
    log.warn("cases.publication_recovered", {
      recovered: false,
      reason: "unread",
      error: errorInfo(e),
      run_id: logId("run_id", head.run_id),
    });
    return false;
  }
}

/** Publishes the case pointer the ledger head's run held, when it is proved by the head's seal. */
export async function publishHeldCases(
  store: Store,
  heads: LedgerHeads,
  log: Pick<ObsLog, "warn">,
  scope?: ScopeBudget,
): Promise<HeldPublication> {
  if (heads.status === "MISMATCH" || (heads.status === "PARTIAL_WRITE" && !heads.repaired)) {
    log.warn("cases.publication_held", { code: "LEDGER_HEADS_DISAGREE", reason: heads.reason ?? "s3_not_repaired" });
    return { kind: "none" };
  }
  const head = agreedHead(heads);
  if (head === null || head.rc === undefined || head.state === "FAILED") return { kind: "none" };
  const run_id = head.run_id;
  try {
    const held = await heldIndex(store, head, scope);
    if (held.kind === "published") return { kind: "none" };
    if (held.kind !== "held")
      return { kind: "unpublished", run_id, cases: held.kind === "prior_unread" ? held.cases : null };
    await store.putCasesCurrent({ v: 1, run_id: head.run_id, sha256: held.sha256 });
    log.warn("cases.publication_recovered", { recovered: true, run_id: logId("run_id", run_id) });
    return { kind: "recovered", run_id };
  } catch (e) {
    log.warn("cases.publication_recovered", {
      recovered: false,
      reason: "unread",
      run_id: logId("run_id", run_id),
      error: errorInfo(e),
    });
    return { kind: "unproved", run_id };
  }
}
