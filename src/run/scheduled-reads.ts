import { oamClient } from "../awslite/svc/oam.js";
import { DEFAULT_RETRY } from "../collectors/aws/ratelimit.js";
import { scanLimits } from "../collectors/budget.js";
import type { AccountId, Region } from "../model/index.js";
import { logId } from "../obs/fields.js";
import { untrusted } from "../obs/untrusted.js";
import { evaluateObserve, OBSERVE_APIS, observeReads, readObserve } from "../selfcheck/observe.js";
import { MirroredApiBudget } from "./collect.js";
import { compositionOf, degrade } from "./composition.js";
import { worstState } from "./exit.js";
import type { Stage, StepContext } from "./lifecycle.js";
import { saveScheduledCloudFront } from "./pq-readiness-record.js";
import { scheduledCloudFront } from "./pq-scheduled.js";
import { failedReadReceipt, scanRead, withReadDenials } from "./scan-read.js";
import { intervalCeilingSeconds } from "./schedule.js";
import type { StageDeps } from "./steps/common.js";
import { signedExportTargets } from "./steps/exports/index.js";

export function liveObserveReads(ctx: StepContext, account: AccountId, region: Region) {
  const scope = ctx.broker.scope(account, region);
  if (!scope) throw new Error("No hub session");
  const binding = ctx.clients.lite(scope);
  return observeReads({
    cloudwatch: ctx.clients.client("cloudwatch", scope),
    events: ctx.clients.client("events", scope),
    logs: ctx.clients.client("logs", scope),
    sns: ctx.clients.client("sns", scope),
    oam: oamClient(binding.options(region), binding.ready),
  });
}

export function scheduledReadsAfter(inner: Stage, deps: StageDeps): Stage {
  return async (ctx, a) => {
    const outcome = await inner(ctx, a);
    const config = ctx.run.config.config;
    const plan = a.plan;
    if (!plan || !config.aws.enabled || config.scan.profile !== "full") return outcome;
    const c = compositionOf(a);
    const { hub_account: account, home_region: region } = plan;
    const observe = deps.observeReads;
    let partial = false;
    if (observe) {
      const result = await scanRead("observe_plane", () =>
        readObserve({
          ctx: {
            run_id: ctx.run.run_id,
            account,
            region,
            clock: ctx.run.clock,
            limiters: c.limiters,
            retry: DEFAULT_RETRY,
            budget: {
              api_calls: new MirroredApiBudget(ctx.limits.budget(account)),
              bytes_per_collector: scanLimits(ctx.run.config).bytes_per_collector,
              deadline_ms: ctx.run.clock.now() + ctx.deadline.remaining(),
            },
            log: ctx.log,
          },
          reads: observe(ctx, account, region),
          partition: config.partition,
          log_group: config.ledger.log_group,
          buckets: null,
          securityhub_sink: signedExportTargets(c.authority).some(
            (t) => t.sink === "securityhub" && t.content.includes("findings"),
          ),
        }),
      );
      const reads = result.kind === "ok" ? result.value : null;
      const checks = evaluateObserve({
        hub_account: account,
        home_region: region,
        interval_max_seconds: intervalCeilingSeconds(config.scan.profile),
        reads,
      });
      c.signals.push(...checks.signals);
      c.observeReceipts = checks.receipts;
      const role = a.hub?.role_arn ?? null;
      if (reads) {
        a.receipts.push(...reads.receipts.map((r) => withReadDenials(r, role)));
        partial = reads.receipts.some((r) => r.status !== "OK") || checks.receipts.some((r) => r.status !== "complete");
      } else {
        const error = result.kind === "gap" ? result.gap.error : new Error("Observability plane unread");
        a.receipts.push(failedReadReceipt("selfcheck", { account, region }, OBSERVE_APIS.links, error, { role }));
        partial = true;
      }
    }
    const cloudFront = deps.cloudFrontReads;
    if (cloudFront) {
      const { receipts, ...report } = await scheduledCloudFront(
        plan.accounts,
        ctx.run.started,
        c.keyed,
        (id) => cloudFront(ctx, id, region),
        (id) => {
          const spoke = ctx.broker.results().get(id);
          return spoke?.status === "OK" ? spoke.role_arn : (a.hub?.role_arn ?? null);
        },
      );
      saveScheduledCloudFront(a, report);
      for (const receipt of receipts) {
        a.receipts.push(receipt);
        partial = true;
        for (const issue of receipt.errors)
          ctx.log.warn("collect.api.failed", {
            collector: "cloudfront",
            region: "global",
            account: logId("account_id", receipt.account),
            api: untrusted(issue.api),
            code: untrusted(issue.code),
            count: issue.count,
          });
      }
    }
    if (!partial) return outcome;
    degrade(c, "PARTIAL", "COLLECT_PARTIAL");
    return { state: worstState(outcome.state ?? "COMPLETE", "PARTIAL"), note: outcome.note ?? "COLLECT_PARTIAL" };
  };
}
