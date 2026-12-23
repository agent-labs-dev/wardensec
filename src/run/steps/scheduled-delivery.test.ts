import { expect, it, vi } from "vitest";
import { FoldClock } from "../../authority/time.js";
import { stateKeys } from "../../model/index.js";
import { RunDeliveryRecord } from "../../model/run-delivery.js";
import { DAY, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../../testing/authority-run.js";
import { signPolicy } from "../../testing/policy-change.js";
import { TrustedClock } from "../../time/trusted.js";
import { HUB, HUB_ROLE_ARN, makeOfflineEstate } from "../__fixtures__/estate.js";
import { liveRun } from "../__fixtures__/live-runs.js";
import { compositionOf } from "../composition.js";
import { deployedStageSeams } from "../lifecycle.js";
import { recordedPqReadiness } from "../pq-readiness-record.js";

vi.mock("../../authority/kernel/licstate.js", async (load) => {
  const real = await load<typeof import("../../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../../authority/kernel/trust.js", async (load) => {
  const real = await load<typeof import("../../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: () => ({ ...real.ownTrust(), license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })) }),
  };
});

const instance = "aaaaaaab";
const empty = async () => ({ items: [], complete: true, outcome: { status: "covered" as const } });
const unexpected = (): Promise<never> => Promise.reject(new Error("unexpected call"));

it.each([true, false])(
  "carries the signed target through a full run with ledger readback %s",
  async (confirmed) => {
    const live = deployedStageSeams();
    expect(live.observeReads).toBeTypeOf("function");
    expect(live.cloudFrontReads).toBeTypeOf("function");
    const estate = makeOfflineEstate();
    if (!confirmed) estate.group.lateGets = 1000;
    const key = newKey(keeperId(1));
    const ledger = new Ledger(HUB, instance);
    ledger.t = estate.clock.now() - 4 * DAY;
    ledger.genesis([key], undefined, {
      license: testLicense({ hub: HUB, issued: ledger.t - DAY, expires: ledger.t + 300 * DAY, features: ["watch"] }),
    });
    signPolicy(ledger, key, {
      key: "export.targets",
      op: "add",
      value: {
        id: "x-01",
        sink: "files",
        formats: ["jsonl"],
        content: ["findings"],
        min_severity: "info",
        text_mode: "ids_only",
      },
    });
    const files = vi.fn((_key: string, _file: { body: string }) => Promise.resolve());
    const listDistributions = vi.fn(empty);
    const getLink = vi.fn(async () => ({ LinkConfiguration: {} }));
    const run = await liveRun(estate, 1, {
      instance,
      deps: {
        authority: () => ledgerSources(ledger),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        readbackBudgetMs: 1000,
        exportPorts: () => ({ files, eventbridge: unexpected, securityhub: unexpected }),
        cloudFrontReads: () => ({
          partition: "commercial",
          listDistributions,
          listDistributionTenants: empty,
          listConnectionGroups: empty,
          getDistribution: unexpected,
          getVpcOrigin: unexpected,
          getOriginAccessControl: unexpected,
        }),
        observeReads: () => ({
          describeAlarms: async () => ({ MetricAlarms: [] }),
          describeMetricFilters: async () => ({ metricFilters: [] }),
          listSubscriptionsByTopic: async () => ({ Subscriptions: [] }),
          listMetricStreams: async () => ({ Entries: [] }),
          getMetricStream: unexpected,
          listLinks: async () => ({ Items: [{ Arn: "link", ResourceTypes: ["AWS::CloudWatch::Metric"] }] }),
          getLink,
          listRules: unexpected,
          listTargetsByRule: unexpected,
          getMetricData: unexpected,
        }),
      },
      around: (stages) => ({
        ...stages,
        persist_post: (ctx, a) => {
          const trusted = new TrustedClock({ mono: () => 0, wall: () => estate.clock.now() });
          trusted.observe("sts", new Date(estate.clock.now()).toUTCString(), 0);
          return stages.persist_post(
            { ...ctx, run: { ...ctx.run, time: { trusted, clock: estate.clock, source: "aws" } } },
            a,
          );
        },
      }),
    });
    expect(run.artifacts.committed).toBe(true);
    expect(getLink).toHaveBeenCalledWith({ arn: "link" });
    expect(compositionOf(run.artifacts).signals.some((s) => s.code === "OBS_METRICS_FORWARDED")).toBe(true);
    expect(listDistributions).toHaveBeenCalledTimes(
      run.artifacts.plan?.accounts.filter((a) => a.status === "OK").length ?? 0,
    );
    expect(recordedPqReadiness(run.artifacts)?.unread.map((u) => u.surface)).not.toContain("CloudFront");
    const scope = { instance_id: instance, profile: "full" as const };
    const receipt = RunDeliveryRecord.parse(estate.bucket.getJson(stateKeys.runDelivery(scope, run.run_id)));
    expect(receipt.exports).toMatchObject([{ target_id: "x-01", outcome: confirmed ? "sent" : "skipped" }]);
    if (!confirmed) {
      expect(files).not.toHaveBeenCalled();
      expect(receipt.exports?.[0]?.reason).toBe("commit");
    } else {
      expect(files.mock.calls[0]?.[0]).toContain(`exports/${instance}/${run.run_id}/x-01/`);
      expect(receipt.exports?.[0]?.sent).toBe(
        run.artifacts.findings.filter((f) => f.state !== "SHADOW" && f.state !== "SUPPRESSED").length,
      );
    }
  },
  120_000,
);

it.each(["access-denied", "unavailable"] as const)(
  "marks the full run partial when CloudFront listing is %s",
  async (status) => {
    const run = await liveRun(makeOfflineEstate(), 1, {
      deps: {
        cloudFrontReads: (_ctx, id) => ({
          partition: "commercial",
          listDistributions: id === HUB ? async () => ({ items: [], complete: false, outcome: { status } }) : empty,
          listDistributionTenants: empty,
          listConnectionGroups: empty,
          getDistribution: unexpected,
          getVpcOrigin: unexpected,
          getOriginAccessControl: unexpected,
        }),
      },
    });
    expect(run.state).toBe("PARTIAL");
    expect(run.artifacts.ledger?.state).toBe("PARTIAL");
    const receipts = run.artifacts.receipts.filter((r) => r.collector === "cloudfront");
    const api = "cloudfront:ListDistributions";
    const denied = status === "access-denied";
    expect(receipts).toMatchObject([
      {
        account: HUB,
        region: "global",
        status: "FAILED",
        reason: denied ? "AccessDenied" : "ReadFailed",
        expected_actions_denied: denied ? [api] : [],
        errors: [{ api, count: 1 }],
        read_observations: [
          { subject: api, status: "unread", ...(denied ? { denial: { permission: api, role: HUB_ROLE_ARN } } : {}) },
        ],
      },
    ]);
    expect(recordedPqReadiness(run.artifacts)?.unread.map((u) => u.surface)).toContain("CloudFront");
  },
  120_000,
);
