import {
  type CloudWatchLogsClient,
  CreateLogStreamCommand,
  PutLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { emfLine } from "../obs/emf.js";
import { EMF_NAMESPACE } from "../obs/names.js";
import { awsErrorName } from "../state/errors.js";
import { descendingLedgerRuns, FUTURE_TOLERANCE_MS, LEDGER_HEAD_PAGES, type Ledger } from "../state/ledger.js";
import type { StateStore } from "../state/s3.js";
import { readVerdictRecord } from "../state/verdict-read.js";
import { scanReadPass } from "./scan-read.js";

export const VERDICT_READ_METRIC = "FullVerdictReadOK";

interface ProbeInput {
  readonly state: Pick<StateStore, "scope" | "instance_id" | "getBytes">;
  readonly ledger: Pick<Ledger, "readStream" | "log_group">;
  readonly logs: Pick<CloudWatchLogsClient, "send">;
  readonly now: () => number;
  readonly signal: AbortSignal;
}

/** An empty stream can precede the commit, and FAILED runs don't count toward the full-run heartbeat. */
async function latestVerdict(input: ProbeInput): Promise<boolean | null> {
  const { state, ledger, logs, signal } = input;
  const runs = descendingLedgerRuns({
    instanceId: state.instance_id,
    profile: "full",
    logGroup: ledger.log_group,
    maxPages: LEDGER_HEAD_PAGES,
    throughMs: input.now() + FUTURE_TOLERANCE_MS,
    signal,
    list: (command) => scanReadPass("defend_checks", () => logs.send(command, { abortSignal: signal })),
  });
  for await (const { runId } of runs) {
    if (signal.aborted) return null;
    const { record, rewritten, refused, events } = await scanReadPass("defend_checks", () => ledger.readStream(runId));
    if (rewritten || refused !== null || (record === null && events > 0)) return false;
    if (record === null) continue;
    if (record.profile !== "full" || record.instance_id !== state.instance_id) return false;
    if (record.state === "FAILED") continue;
    const read = await readVerdictRecord(state, runId, { sha256: record.obs?.telemetry_sha256, profile: "full" });
    return read.kind === "read";
  }
  return null;
}

export async function probeVerdict(input: ProbeInput): Promise<void> {
  const { state, logs, ledger, now, signal } = input;
  const group = ledger.log_group;
  const verified = await latestVerdict(input);
  if (signal.aborted || verified === null) return;
  const timestamp = now();
  let message = "";
  emfLine({ namespace: EMF_NAMESPACE, now: () => timestamp, write: (line) => (message = line) })(
    `${VERDICT_READ_METRIC}${state.instance_id}`,
    verified ? 1 : 0,
  );
  // A fixed stream outside the run-ID grammar keeps probes out of the chained run records and heartbeat filters.
  const stream = { logGroupName: group, logStreamName: `${state.instance_id}/verdict-read` };
  const send = async (): Promise<void> => {
    const result = await logs.send(new PutLogEventsCommand({ ...stream, logEvents: [{ timestamp, message }] }), {
      abortSignal: signal,
    });
    if (result.rejectedLogEventsInfo !== undefined) throw new Error("The verdict read metric was rejected");
  };
  try {
    await send();
  } catch (e) {
    if (awsErrorName(e) !== "ResourceNotFoundException") throw e;
    try {
      await logs.send(new CreateLogStreamCommand(stream), { abortSignal: signal });
    } catch (create) {
      if (awsErrorName(create) !== "ResourceAlreadyExistsException") throw create;
    }
    await send();
  }
}
