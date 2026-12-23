import { PutObjectCommand } from "@aws-sdk/client-s3";
import { isClean } from "../../../authority/lkg.js";
import { AwsError } from "../../../awslite/http.js";
import { eventsClient } from "../../../awslite/svc/events.js";
import { securityHubClient } from "../../../awslite/svc/securityhub.js";
import { ExportPolicy, type ExportTarget } from "../../../model/config.js";
import type { Finding } from "../../../model/finding.js";
import { sevRank } from "../../../model/primitives.js";
import type { FindingExportReceipt } from "../../../model/run-delivery.js";
import { beforeDeadline } from "../../../state/optional-details.js";
import type { AuthorityRun } from "../../authority.js";
import type { StepContext } from "../../lifecycle.js";
import { asff, type ExportScope, exportFile, exportRow, ocsf } from "./formats.js";

const KEY = "export.targets";
const RECEIPT_RESERVE_MS = 2_000;
const BATCH_TIMEOUT_MS = 5_000;

export function signedExportTargets(run: AuthorityRun | null): readonly ExportTarget[] {
  if (run?.policy.source !== "ledger" || run.watch || run.skewed || !isClean(run.state)) return [];
  const parsed = ExportPolicy.safeParse({ targets: run.policy.values[KEY] });
  return parsed.success ? parsed.data.targets : [];
}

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
    async securityhub(batch: ReturnType<typeof asff>[]) {
      return securityHubClient(await ready()).batchImportFindings(batch);
    },
    async eventbridge(batch: ReturnType<typeof ocsf>[]) {
      const answers = await eventsClient(await ready()).putEvents(
        batch.map((item) => ({
          eventBusName: "default",
          source: "wardensec.watch",
          detailType: "Warden Finding",
          detail: JSON.stringify(item),
        })),
      );
      return answers.filter((answer) => answer.ok).length;
    },
  };
}

export interface FindingExportInput {
  readonly scope: ExportScope;
  readonly committed: boolean;
  readonly findings: readonly Finding[];
  readonly targets: readonly ExportTarget[];
  readonly stop: () => "deadline" | "policy" | null;
  readonly ports: () => ReturnType<typeof liveExportPorts>;
}

export async function deliverFindingExports(input: FindingExportInput): Promise<FindingExportReceipt[]> {
  const { scope } = input;
  const receipts: FindingExportReceipt[] = [];
  const sorted = input.findings
    .filter((f) => f.state !== "SHADOW" && f.state !== "SUPPRESSED")
    .sort((a, b) => (a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0));
  let ports: ReturnType<typeof liveExportPorts> | undefined;
  for (const target of input.targets) {
    const eligible = sorted.filter((f) => sevRank(f.severity.assigned) >= sevRank(target.min_severity));
    const { sink } = target;
    const size = sink === "files" ? 1000 : sink === "securityhub" ? 100 : 10;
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
      for (let i = 0; i < eligible.length; i += size) {
        const stop = input.stop();
        if (stop) {
          receipt.reason = stop;
          break;
        }
        const batch = eligible.slice(i, i + size);
        receipt.skipped -= batch.length;
        try {
          ports ??= input.ports();
          const rows = batch.map((f) => exportRow(scope, target, f));
          let sent: number;
          if (sink === "files") {
            const part = String(i / size + 1).padStart(6, "0");
            const key = `exports/${scope.instance}/${scope.run}/${target.id}/${part}.${format}`;
            await ports.files(key, exportFile(scope, format, rows));
            sent = batch.length;
          } else if (sink === "securityhub") {
            sent = await ports.securityhub(rows.map((r) => asff(scope, r)));
          } else {
            sent = await ports.eventbridge(rows.map((r) => ocsf(scope, r)));
          }
          if (!Number.isInteger(sent) || sent < 0 || sent > batch.length) throw new Error("Invalid delivery count");
          receipt.sent += sent;
          receipt.refused += batch.length - sent;
        } catch (error) {
          // An interrupted write can have landed. Only an explicit rejection proves it did not.
          if (
            (error instanceof AwsError && error.kind === "denied") ||
            (error instanceof Error && error.name === "AccessDenied")
          )
            receipt.refused += batch.length;
          else receipt.unconfirmed += batch.length;
          break;
        }
      }
      receipt.outcome = receipt.sent === eligible.length ? "sent" : receipt.sent ? "partial" : "failed";
      if (receipt.outcome !== "sent") receipt.reason ??= "delivery";
    }
  }
  return receipts;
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
    stop: () => {
      if (ctx.signal.aborted || ctx.deadline.remaining() <= RECEIPT_RESERVE_MS) return "deadline";
      const time = ctx.run.time?.trusted.reading();
      if (!time || time.skewed || time.aws_ms === null || time.now.late >= expires) return "policy";
      return null;
    },
  });
}
