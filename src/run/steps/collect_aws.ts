import { DEFAULT_RETRY } from "../../collectors/aws/ratelimit.js";
import { scanLimits } from "../../collectors/budget.js";
import { albCognito, readConsoleEdge, secretsManagerReads } from "../../selfcheck/console-edge.js";
import { DEADMAN_APIS, deadmanReads, readDeadman } from "../../selfcheck/deadman.js";
import { parentDelegationLookup } from "../../selfcheck/delegation.js";
import { collectAwsStage, MirroredApiBudget } from "../collect.js";
import { assertCollecting, compositionOf, degrade } from "../composition.js";
import { defendChecksAfter } from "../defend-checks.js";
import { worstState } from "../exit.js";
import { footprintAfter } from "../footprint-step.js";
import { laneChecksAfter } from "../lane-checks.js";
import type { Stage } from "../lifecycle.js";
import { failedReadReceipt, scanRead, scanReadPass, scanReadSync, withReadDenials } from "../scan-read.js";
import { scheduledReadsAfter } from "../scheduled-reads.js";
import type { StageDeps } from "./common.js";

// The console's front door (selfcheck/console-edge.ts, item 5): the delegation and setup-plane reads, run after every
// AWS collector and inside the collection step's wall.
export function consoleEdgeReadsAfter(inner: Stage, deps: StageDeps): Stage {
  return async (ctx, a) => {
    const outcome = await inner(ctx, a);
    const plan = a.plan;
    const edgeConfig = ctx.run.config.config.console;
    if (plan === undefined || !albCognito(edgeConfig)) return outcome;
    const c = compositionOf(a);
    assertCollecting(c);
    const deadlineMs = ctx.run.clock.now() + ctx.deadline.remaining();
    const edgeRead = await scanRead("console_edge_reads", () =>
      readConsoleEdge({
        console: edgeConfig,
        hub_account: plan.hub_account,
        home_region: plan.home_region,
        lookupDelegation: deps.lookupDelegation ?? parentDelegationLookup(ctx.signal),
        setupReads: (account, region) => {
          const scopeResult = scanReadSync("console_edge_reads", () => ctx.broker.scope(account, region));
          if (scopeResult.kind === "gap") throw scopeResult.gap.error;
          const scope = scopeResult.kind === "ok" ? scopeResult.value : null;
          if (scope === null) throw new Error(`no session for account ${account}`);
          return {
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
                deadline_ms: deadlineMs,
              },
              log: ctx.log,
            },
            reads:
              deps.setupSecretReads?.(ctx, account, region) ??
              secretsManagerReads(ctx.clients.client("secretsmanager", scope)),
          };
        },
      }),
    );
    assertCollecting(c);
    if (edgeRead.kind !== "ok") {
      a.receipts.push(
        failedReadReceipt(
          "selfcheck",
          { account: plan.hub_account, region: plan.home_region },
          "secretsmanager:DescribeSecret",
          edgeRead.kind === "gap" ? edgeRead.gap.error : new Error("console edge unread"),
          { subject: "console_edge", role: a.hub?.role_arn ?? null },
        ),
      );
      degrade(c, "PARTIAL", "COLLECT_PARTIAL");
      return { state: worstState(outcome.state ?? "COMPLETE", "PARTIAL"), note: outcome.note ?? "COLLECT_PARTIAL" };
    }
    const reads = edgeRead.value;
    c.edge = reads;
    a.receipts.push(...reads.receipts);
    ctx.log.info("console.edge.read", {
      delegation: reads.delegation?.status ?? "inactive",
      setup: reads.setup?.status ?? "inactive",
    });
    if (reads.receipts.every((r) => r.status === "OK")) return outcome;
    degrade(c, "PARTIAL", "COLLECT_PARTIAL");
    return { state: worstState(outcome.state ?? "COMPLETE", "PARTIAL"), note: outcome.note ?? "COLLECT_PARTIAL" };
  };
}

// The dead-man plane (selfcheck/deadman.ts): the metric filter on the ledger group, the wardensec-deadman alarm and
// the subscriptions on whatever it pages, read in the hub account's home region after every AWS collector and inside
// the collection step's wall.
export function deadmanReadsAfter(inner: Stage, deps: StageDeps): Stage {
  return async (ctx, a) => {
    const outcome = await inner(ctx, a);
    const plan = a.plan;
    if (plan === undefined || !ctx.run.config.config.aws.enabled) return outcome;
    const c = compositionOf(a);
    assertCollecting(c);
    const { hub_account: account, home_region: region } = plan;
    const incomplete = (error: unknown) => {
      a.receipts.push(
        failedReadReceipt("selfcheck", { account, region }, DEADMAN_APIS.filters, error, {
          role: a.hub?.role_arn ?? null,
          permission: DEADMAN_APIS.filters,
        }),
      );
      degrade(c, "PARTIAL", "COLLECT_PARTIAL");
      return { state: worstState(outcome.state ?? "COMPLETE", "PARTIAL"), note: outcome.note ?? "COLLECT_PARTIAL" };
    };
    const scopeResult = scanReadSync("deadman_hub_scope", () => ctx.broker.scope(account, region));
    if (scopeResult.kind === "gap") return incomplete(scopeResult.gap.error);
    const scope = scopeResult.kind === "ok" ? scopeResult.value : null;
    if (scope === null) return incomplete({ name: "SessionUnavailable" });
    const deadmanResult = await scanRead("deadman_filters", async () => {
      const rawReads =
        deps.deadmanReads?.(ctx, account, region) ??
        deadmanReads({
          logs: ctx.clients.client("logs", scope),
          cloudwatch: ctx.clients.client("cloudwatch", scope),
          sns: ctx.clients.client("sns", scope),
        });
      const reads: typeof rawReads = {
        describeMetricFilters: (input) => scanReadPass("deadman_filters", () => rawReads.describeMetricFilters(input)),
        describeAlarms: (input) => scanReadPass("deadman_alarms", () => rawReads.describeAlarms(input)),
        listSubscriptionsByTopic: (input) =>
          scanReadPass("deadman_subscriptions", () => rawReads.listSubscriptionsByTopic(input)),
      };
      return await readDeadman({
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
        reads,
        log_group: ctx.run.config.config.ledger.log_group,
        profile: ctx.run.config.config.scan.profile,
        pagerTopic: `arn:${ctx.run.config.config.partition}:sns:${region}:${account}:wardensec-pager`,
      });
    });
    assertCollecting(c);
    if (deadmanResult.kind !== "ok") {
      return incomplete(deadmanResult.kind === "gap" ? deadmanResult.gap.error : new Error("deadman unread"));
    }
    const result = deadmanResult.value;
    c.deadman = result;
    a.receipts.push(...result.receipts.map((receipt) => withReadDenials(receipt, a.hub?.role_arn ?? null)));
    ctx.log.info("deadman.read", {
      filters: result.filters.status,
      alarm: result.alarm.status,
      subscriptions: result.subscriptions?.status ?? null,
    });
    if (result.receipts.every((r) => r.status === "OK")) return outcome;
    degrade(c, "PARTIAL", "COLLECT_PARTIAL");
    return { state: worstState(outcome.state ?? "COMPLETE", "PARTIAL"), note: outcome.note ?? "COLLECT_PARTIAL" };
  };
}

// Step 3: the AWS collectors, then the console edge reads, the dead-man reads, Defend's proof and the lane's gap, stall
// and tamper checks and the install inventory inside the same wall.
export function stage(deps: StageDeps): Stage {
  return scheduledReadsAfter(
    footprintAfter(
      laneChecksAfter(
        defendChecksAfter(deadmanReadsAfter(consoleEdgeReadsAfter(collectAwsStage(deps), deps), deps), deps),
        deps,
      ),
      deps,
    ),
    deps,
  );
}
