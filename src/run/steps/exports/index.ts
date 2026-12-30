import { PutObjectCommand } from "@aws-sdk/client-s3";
import { isClean } from "../../../authority/lkg.js";
import { AwsError, httpsTransport, TransportError } from "../../../awslite/http.js";
import { ProtocolInputError } from "../../../awslite/protocol.js";
import { eventsClient } from "../../../awslite/svc/events.js";
import { securityHubClient } from "../../../awslite/svc/securityhub.js";
import { ExportPolicy, type ExportTarget } from "../../../model/config.js";
import type { Finding } from "../../../model/finding.js";
import { sevRank } from "../../../model/primitives.js";
import type { FindingExportReceipt } from "../../../model/run-delivery.js";
import { logId } from "../../../obs/fields.js";
import { beforeDeadline } from "../../../state/optional-details.js";
import type { AuthorityRun } from "../../authority.js";
import type { StepContext } from "../../lifecycle.js";
import { asff, type ExportScope, exportFile, exportRow, ocsf } from "./formats.js";

const KEY = "export.targets";
const RECEIPT_RESERVE_MS = 2_000;
const BATCH_TIMEOUT_MS = 5_000;
const BATCH_ITEMS = { files: 1000, securityhub: 100, eventbridge: 10 } as const;
// The events client refuses a PutEvents request past 256 KiB, counted over each entry's source, detail type and detail.
const EVENT_BATCH_BYTES = 262_144;
const EVENT = { source: "wardensec.watch", detailType: "Warden Finding" } as const;
const EVENT_FIXED_BYTES = Buffer.byteLength(EVENT.source + EVENT.detailType);
// How many times one export may halve a refused batch to find the records at fault, and how many refused records it
// may meet with none accepted before the destination, not a record, is the likely cause.
const SPLITS_MAX = 32;
const ALL_REFUSED_AFTER = 3;
// After this many batches in a row without a clean answer, the other exports go first.
const PARK_AFTER = 3;
const NAMED_MAX = 10;

export function signedExportTargets(run: AuthorityRun | null): readonly ExportTarget[] {
  if (run?.policy.source !== "ledger" || run.watch || run.skewed || !isClean(run.state)) return [];
  const parsed = ExportPolicy.safeParse({ targets: run.policy.values[KEY] });
  return parsed.success ? parsed.data.targets : [];
}

// A record refused with one of these was not at fault, so it is counted and never named.
const SERVICE_FAULT = /Throttl|Internal|Unavailable|LimitExceeded/i;

/**
 * What a destination answered for one batch: how many records it refused, and the places in the batch of those refused
 * for their own content.
 */
export interface BatchAnswer {
  readonly refused: number;
  readonly at: readonly number[];
}

let directTransport: ReturnType<typeof httpsTransport> | undefined;

export function liveExportPorts(ctx: StepContext, scope: ExportScope) {
  const hub = { account: scope.hub, region: scope.region };
  const binding = ctx.clients.lite(hub);
  const timeout = () =>
    Math.max(1, Math.floor(Math.min(BATCH_TIMEOUT_MS, ctx.deadline.remaining() - RECEIPT_RESERVE_MS)));
  async function ready() {
    await beforeDeadline(binding.ready, performance.now() + timeout(), ctx.signal);
    return { ...binding.options(scope.region), deadlineMs: timeout() };
  }
  return {
    async files(key: string, file: ReturnType<typeof exportFile>) {
      await ctx.clients.client("s3", hub).send(
        new PutObjectCommand({
          Bucket: `wardensec-spool-${scope.hub}-${scope.instance}`,
          Key: key,
          IfNoneMatch: "*",
          ExpectedBucketOwner: scope.hub,
          ContentType: file.contentType,
          Body: Buffer.from(file.body),
        }),
        { abortSignal: AbortSignal.any([ctx.signal, AbortSignal.timeout(timeout())]) },
      );
    },
    async securityhub(batch: ReturnType<typeof asff>[]): Promise<BatchAnswer> {
      const options = await ready();
      directTransport ??= httpsTransport();
      const send = options.transport ?? directTransport;
      let body: Buffer | undefined;
      const accepted = await securityHubClient({
        ...options,
        transport: async (request) => {
          const answer = await send(request);
          body = answer.body;
          return answer;
        },
      }).batchImportFindings(batch);
      // The client has checked that the refused ids are distinct and from this batch. It answers only their count.
      const failed = new Set(accepted === batch.length || body === undefined ? [] : faultyIds(body));
      return { refused: batch.length - accepted, at: batch.flatMap(({ Id }, i) => (failed.has(Id) ? [i] : [])) };
    },
    async eventbridge(batch: ReturnType<typeof ocsf>[]): Promise<BatchAnswer> {
      const answers = await eventsClient(await ready()).putEvents(
        batch.map((item) => ({ eventBusName: "default", ...EVENT, detail: JSON.stringify(item) })),
      );
      return {
        refused: answers.filter((answer) => !answer.ok).length,
        at: answers.flatMap((answer, i) => (answer.ok || SERVICE_FAULT.test(answer.errorCode) ? [] : [i])),
      };
    },
  };
}

function faultyIds(body: Buffer): string[] {
  const { FailedFindings } = JSON.parse(body.toString("utf8")) as {
    FailedFindings?: { Id: string; ErrorCode: string }[];
  };
  return (FailedFindings ?? []).filter((f) => !SERVICE_FAULT.test(f.ErrorCode)).map((f) => f.Id);
}

export interface FindingExportInput {
  readonly scope: ExportScope;
  readonly committed: boolean;
  readonly findings: readonly Finding[];
  readonly targets: readonly ExportTarget[];
  readonly stop: () => "deadline" | "policy" | null;
  readonly ports: () => ReturnType<typeof liveExportPorts>;
  /** The wait before a batch's one retry. */
  readonly wait?: () => Promise<void>;
  /** Called once for each record a destination refused while it accepted others, up to a fixed number per export. */
  readonly onRefused?: (receipt: FindingExportReceipt, finding_id: string) => void;
}

const retryWait = () => new Promise<void>((resolve) => setTimeout(resolve, 300 + Math.random() * 600));

// denied: no batch can succeed. throttled, rejected: AWS or its client says this batch did not run. unknown: it may have.
type BatchFailure = "denied" | "throttled" | "rejected" | "unknown";

function failureOf(error: unknown): BatchFailure {
  if (error instanceof Error && error.name === "AccessDenied") return "denied";
  if (error instanceof ProtocolInputError) return "rejected";
  if (error instanceof TransportError && error.failure === "bad_request") return "rejected";
  if (!(error instanceof AwsError)) return "unknown";
  if (error.kind === "denied" || error.kind === "throttled") return error.kind;
  return error.kind === "server" || error.kind === "malformed" ? "unknown" : "rejected";
}

const alreadyWritten = (error: unknown) => error instanceof Error && error.name === "PreconditionFailed";

interface Work {
  readonly part: number;
  readonly findings: readonly Finding[];
}

function batchesOf(scope: ExportScope, target: ExportTarget, eligible: readonly Finding[]): Work[] {
  const out: Finding[][] = [];
  let bytes = 0;
  for (const f of eligible) {
    const size =
      target.sink === "eventbridge"
        ? EVENT_FIXED_BYTES + Buffer.byteLength(JSON.stringify(ocsf(scope, exportRow(scope, target, f))))
        : 0;
    const last = out.at(-1);
    if (last === undefined || last.length >= BATCH_ITEMS[target.sink] || bytes + size > EVENT_BATCH_BYTES) {
      out.push([f]);
      bytes = size;
    } else {
      last.push(f);
      bytes += size;
    }
  }
  return out.map((findings, i) => ({ part: i + 1, findings }));
}

export async function deliverFindingExports(input: FindingExportInput): Promise<FindingExportReceipt[]> {
  const { scope } = input;
  const receipts: FindingExportReceipt[] = [];
  const sorted = input.findings
    .filter((f) => f.state !== "SHADOW" && f.state !== "SUPPRESSED")
    .sort((a, b) => (a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0));
  const jobs: ExportJob[] = [];
  let ports: ReturnType<typeof liveExportPorts> | undefined;
  const openPorts = () => {
    ports ??= input.ports();
    return ports;
  };
  for (const target of input.targets) {
    const eligible = sorted.filter((f) => sevRank(f.severity.assigned) >= sevRank(target.min_severity));
    const { sink } = target;
    for (const format of target.formats) {
      const receipt: FindingExportReceipt = {
        target_id: target.id,
        sink,
        format,
        outcome: "skipped",
        sent: 0,
        refused: 0,
        unconfirmed: 0,
        skipped: eligible.length,
      };
      receipts.push(receipt);
      if (!input.committed) receipt.reason = "commit";
      else if (!target.content.includes("findings")) receipt.reason = "content";
      else if ((sink === "securityhub" && format !== "asff") || (sink === "eventbridge" && format !== "ocsf"))
        receipt.reason = "format";
      else if (eligible.length === 0) receipt.reason = "empty";
      if (receipt.reason) continue;
      const work = batchesOf(scope, target, eligible);
      jobs.push({ target, receipt, work, total: eligible.length, named: [], splits: 0 });
    }
  }
  const parked: ExportJob[] = [];
  for (const job of jobs) if ((await deliverJob(input, openPorts, job, PARK_AFTER)) === "parked") parked.push(job);
  for (const job of parked) await deliverJob(input, openPorts, job, Number.POSITIVE_INFINITY);
  for (const { receipt, total, named } of jobs) {
    receipt.outcome = receipt.sent === total ? "sent" : receipt.sent ? "partial" : "failed";
    if (receipt.outcome !== "sent") receipt.reason ??= "delivery";
    // With nothing accepted, the destination is at fault and no single record is.
    if (receipt.sent > 0) for (const id of named.slice(0, NAMED_MAX)) input.onRefused?.(receipt, id);
  }
  return receipts;
}

interface ExportJob {
  readonly target: ExportTarget;
  readonly receipt: FindingExportReceipt;
  // Batches still to send, next first.
  readonly work: Work[];
  readonly total: number;
  readonly named: string[];
  splits: number;
}

// Sends one export's batches. A failed batch never ends the export: only a denied destination, the deadline, or an
// expired policy does. Batches never tried stay counted as skipped, and the next run exports its findings afresh.
async function deliverJob(
  input: FindingExportInput,
  openPorts: () => ReturnType<typeof liveExportPorts>,
  job: ExportJob,
  parkAfter: number,
): Promise<"done" | "parked"> {
  const { scope } = input;
  const { target, receipt, work, named } = job;
  const { sink, format } = receipt;
  const send = async ({ part, findings }: Work): Promise<BatchAnswer> => {
    const rows = findings.map((f) => exportRow(scope, target, f));
    if (sink === "files") {
      const key = `exports/${scope.instance}/${scope.run}/${target.id}/${String(part).padStart(6, "0")}.${format}`;
      await openPorts().files(key, exportFile(scope, format, rows));
      return { refused: 0, at: [] };
    }
    return sink === "securityhub"
      ? await openPorts().securityhub(rows.map((r) => asff(scope, r)))
      : await openPorts().eventbridge(rows.map((r) => ocsf(scope, r)));
  };
  let unanswered = 0;
  while (work.length > 0) {
    const stop = input.stop();
    if (stop) {
      receipt.reason = stop;
      return "done";
    }
    if (unanswered >= parkAfter) return "parked";
    const batch = work.shift() as Work;
    const size = batch.findings.length;
    let result: BatchAnswer | BatchFailure = await send(batch).catch(failureOf);
    // A file is written once under its own key and Security Hub ignores a repeat of a finding it holds, so both may be
    // sent again when the outcome is unknown. EventBridge would deliver the event twice.
    const mayHaveRun = result === "unknown";
    if ((result === "throttled" || (mayHaveRun && sink !== "eventbridge")) && input.stop() === null) {
      await (input.wait ?? retryWait)();
      if (input.stop() === null)
        result = await send(batch).catch((error) => {
          if (mayHaveRun && alreadyWritten(error)) return { refused: 0, at: [] };
          const failure = failureOf(error);
          // A throttled second try says nothing about whether the first one landed.
          return mayHaveRun && failure === "throttled" ? "unknown" : failure;
        });
    }
    if (typeof result !== "string") {
      unanswered = 0;
      const at = new Set(result.at);
      receipt.sent += size - result.refused;
      receipt.refused += result.refused;
      receipt.skipped -= size;
      named.push(...batch.findings.filter((_, i) => at.has(i)).map((f) => f.finding_id));
      continue;
    }
    if (result === "rejected") {
      unanswered = 0;
      const allRefused = receipt.sent === 0 && named.length >= ALL_REFUSED_AFTER;
      if (sink !== "files" && size > 1 && job.splits < SPLITS_MAX && !allRefused) {
        job.splits += 1;
        const half = Math.ceil(size / 2);
        work.unshift(
          { part: batch.part, findings: batch.findings.slice(0, half) },
          { part: batch.part, findings: batch.findings.slice(half) },
        );
        continue;
      }
      if (size === 1) named.push(...batch.findings.map((f) => f.finding_id));
    } else unanswered += 1;
    receipt.skipped -= size;
    // An interrupted write can have landed. Only an explicit rejection proves it did not.
    if (result === "unknown") receipt.unconfirmed += size;
    else receipt.refused += size;
    if (result === "denied") return "done";
  }
  return "done";
}

export async function exportCommittedFindings(
  ctx: StepContext,
  authority: AuthorityRun | null,
  input: Pick<FindingExportInput, "scope" | "findings" | "committed" | "targets">,
  ports = liveExportPorts,
) {
  if (!authority || !input.targets.length) return [];
  const expires = (authority.state.policy_changes[KEY] ?? []).reduce(
    (end, change) =>
      change.expires_ms !== undefined && change.expires_ms > authority.now.late
        ? Math.min(end, change.expires_ms)
        : end,
    Number.POSITIVE_INFINITY,
  );
  return await deliverFindingExports({
    ...input,
    ports: () => ports(ctx, input.scope),
    onRefused: ({ target_id, sink, format }, finding_id) =>
      ctx.log.warn("export.refused", {
        slot: Number(target_id.slice(2)),
        sink,
        format,
        finding_id: logId("finding_id", finding_id),
      }),
    stop: () => {
      if (ctx.signal.aborted || ctx.deadline.remaining() <= RECEIPT_RESERVE_MS) return "deadline";
      const time = ctx.run.time?.trusted.reading();
      if (!time || time.skewed || time.aws_ms === null || time.now.late >= expires) return "policy";
      return null;
    },
  });
}
