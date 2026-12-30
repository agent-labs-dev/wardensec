import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { type SnapshotManifest, scopeProfile, stateKeys } from "../model/manifest.js";
import { type RunId, sha256Hex } from "../model/primitives.js";
import { verifyRc } from "./rc.js";
import type { StateStore } from "./s3.js";

// Whether a DEGRADED run lost its report and nothing else, so that its findings still stand as a partial baseline. The
// board is the one object that says what degraded a run, and its key can be written over. So the run that knows the
// refusal was its one fault lists the board's SHA-256 with its run objects, which its ledger record seals
// (persist.ts seal_input), and only the board with those bytes is believed here. No seal, no baseline.

// Marks a COMPLETE or PARTIAL run can carry (cut-short reads or late rules); any other mark is a fault.
const SOUND_MARKS: ReadonlySet<string> = new Set([
  "COLLECT_PARTIAL",
  "K8S_PARTIAL",
  "BASELINE_UNREAD",
  "SCOPE_STATE_UNREAD",
  "STEP_COLLECT_AWS_BREACHED",
  "STEP_COLLECT_AWS_OVERRAN",
  "STEP_COLLECT_K8S_BREACHED",
  "STEP_COLLECT_K8S_OVERRAN",
  "STEP_RULES_OVERRAN",
]);
// The most marks a board keeps: a full list may have dropped one.
const BOARD_MARKS_MAX = 32;

// What is judged of a board here. Its seal holds the rest of it.
const JudgedBoard = z.looseObject({
  run: z.looseObject({
    run_id: z.string(),
    instance_id: z.string(),
    state: z.string(),
    layout: z.string(),
    degraded_by: z.array(z.string()),
  }),
});

export function soundMarks(marks: readonly string[]): boolean {
  return marks.length < BOARD_MARKS_MAX && marks.every((mark) => SOUND_MARKS.has(mark));
}

export type RecordFor = (runId: RunId) => Promise<RunLedgerRecord | null>;

/** A read that fails, or a link of the chain that does not hold, is an answer of no. */
export async function onlyReportRefused(
  store: StateStore,
  manifest: SnapshotManifest,
  recordFor: RecordFor | undefined,
): Promise<boolean> {
  if (manifest.state !== "DEGRADED" || recordFor === undefined) return false;
  try {
    const record = await recordFor(manifest.run_id);
    if (record?.rc === undefined || !recordsManifest(record, manifest, store)) return false;
    const sealed = await store.getObjectsList(manifest.run_id);
    if (sealed === null || sha256Hex(sealed.bytes) !== record.rc.objects_sha256) return false;
    const listed = (key: string) => sealed.list.find((e) => e.bucket === "state" && e.key === key)?.sha256;

    const { scope } = store;
    for (const keyOf of [stateKeys.manifest, stateKeys.snapshot, stateKeys.findings]) {
      const key = keyOf(scope, manifest.run_id);
      const sha256 = listed(key);
      if (sha256 === undefined || (await store.headChecksum(key))?.sha256 !== sha256) return false;
    }

    const boardKey = stateKeys.dashboardRunInput(scope, manifest.run_id);
    const boardSha256 = listed(boardKey);
    if (boardSha256 === undefined) return false;
    const bytes = await store.getBytes(boardKey);
    if (bytes === null || sha256Hex(bytes) !== boardSha256) return false;
    const { run } = JudgedBoard.parse(parseUnknown(Buffer.from(bytes).toString("utf8")));
    return (
      run.run_id === manifest.run_id &&
      run.instance_id === manifest.instance_id &&
      run.state === "DEGRADED" &&
      run.layout === "failed" &&
      soundMarks(run.degraded_by)
    );
  } catch {
    return false;
  }
}

// The record is this manifest's, whole under its own seal.
function recordsManifest(record: RunLedgerRecord, manifest: SnapshotManifest, store: StateStore): boolean {
  return (
    record.run_id === manifest.run_id &&
    record.instance_id === manifest.instance_id &&
    record.profile === manifest.profile &&
    record.profile === scopeProfile(store.scope) &&
    record.state === manifest.state &&
    record.report_hash === manifest.report_hash &&
    record.chain_hash === manifest.chain_hash &&
    verifyRc([record]).ok
  );
}
