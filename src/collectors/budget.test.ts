import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { policyView } from "../authority/project.js";
import { RateLimits } from "../aws/ratelimit.js";
import { ledgerPolicy, withLedgerPolicy } from "../config/ledger-policy.js";
import { flowLogSources, type LoadedConfig, PolicyFile, WardenConfig } from "../model/config.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { selfCodeSpec } from "../rules/selfcodes.js";
import type { Ledger } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/authority-run.js";
import { licensedLedger, signPolicy } from "../testing/policy-change.js";
import { budgetTruncations, SCAN_BUDGET_TRUNCATED, scanLimits } from "./budget.js";

// The scan's per-run read budgets come from the signed `budget.*`, the EKS audit budget and the CRD groups of the fold,
// never from config.yaml, and every run a budget truncates says so.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const HUB = "111122223333";
const MIB = 2 ** 20;

// A config.yaml cannot carry a budget block or crd_groups (refused at boot, config-wiring-only.test.ts), so the
// limits can come from the fold alone.
function loaded(): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-111122223333-abcdefgh" },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
  });
  return { config, policy: PolicyFile.parse({}), hashes: {} } as unknown as LoadedConfig;
}

function folded(L: Ledger): LoadedConfig {
  const state = fold(L.input(), L.now());
  return withLedgerPolicy(loaded(), ledgerPolicy(policyView(state), state));
}

function receipt(over: Partial<CollectorReceipt>): CollectorReceipt {
  return {
    collector: "iam",
    account: HUB,
    region: "global",
    status: "PARTIAL",
    pages: 3,
    next_token_exhausted: false,
    items: 10,
    bytes: 100,
    api_calls: 3,
    duration_ms: 10,
    errors: [],
    controls: [],
    expected_actions_denied: [],
    ...over,
  } as CollectorReceipt;
}

describe("the scan's limits read from the fold", () => {
  it("are the release's defaults while nothing is signed, whatever config.yaml says", () => {
    const { L } = licensedLedger();
    expect(scanLimits(folded(L))).toEqual({
      api_calls_per_account: 25_000,
      region_concurrency: 4,
      bytes_per_collector: 200 * MIB,
      insights_gb_per_run: 20,
      eks_audit_gb_per_run: 32,
      flowlogs_gb_per_run: 20,
      crd_groups: [],
    });
  });

  it("take every signed budget at the next fold", () => {
    const { L, k } = licensedLedger();
    signPolicy(L, k, { key: "budget.api_calls_per_account", op: "set", value: 30_000 });
    signPolicy(L, k, { key: "budget.region_concurrency", op: "set", value: 6 });
    signPolicy(L, k, { key: "budget.bytes_per_collector", op: "set", value: 300 });
    signPolicy(L, k, { key: "budget.insights_gb_per_run", op: "set", value: 30 });
    signPolicy(L, k, { key: "sensors.eks_audit_gb_per_run", op: "set", value: 40 });
    signPolicy(L, k, {
      key: "sensors.flowlogs",
      op: "set",
      value: { on: true, regions: ["eu-west-1"], max_gb_per_run: 25 },
    });
    signPolicy(L, k, { key: "kubernetes.crd_groups", op: "add", value: "cert-manager.io" });
    L.wait(25 * 3600_000);
    expect(scanLimits(folded(L))).toEqual({
      api_calls_per_account: 30_000,
      region_concurrency: 6,
      bytes_per_collector: 300 * MIB,
      insights_gb_per_run: 30,
      eks_audit_gb_per_run: 40,
      flowlogs_gb_per_run: 25,
      crd_groups: ["cert-manager.io"],
    });
  });

  it("keeps each source paired with its bucket when the signed sensor narrows the region list", () => {
    const config = WardenConfig.parse({
      ...loaded().config,
      flowlogs: { regions: ["us-east-1", "eu-west-1"], buckets: ["example-east", "example-west"] },
    });
    const sensor = { on: true, regions: ["eu-west-1" as const], max_gb_per_run: 1 };
    expect(flowLogSources(config, sensor)).toEqual([{ region: "eu-west-1", bucket: "example-west" }]);
    expect(flowLogSources(config, { ...sensor, regions: [] })).toHaveLength(2);
    expect(flowLogSources(config, { ...sensor, on: false })).toEqual([]);
  });

  it("retune the run's rate limits, including an account whose budget the gate already opened", () => {
    const limits = new RateLimits({ api_calls_per_account: 25_000, region_concurrency: 4 });
    const hub = limits.budget(HUB);
    hub.take(10);
    limits.retune({ api_calls_per_account: 5000, region_concurrency: 2 });
    expect(limits.budget(HUB).max).toBe(5000);
    expect(limits.budget(HUB).used).toBe(10);
    expect(limits.budget("444455556666").max).toBe(5000);
    expect(limits.regionConcurrency).toBe(2);
  });
});

describe("SCAN_BUDGET_TRUNCATED", () => {
  it("is a declared self code the digest carries", () => {
    expect(selfCodeSpec(SCAN_BUDGET_TRUNCATED).band).toEqual(["medium", "medium"]);
  });

  it("names the budget and what was not read, for every receipt a budget cut", () => {
    const signals = budgetTruncations([
      receipt({ collector: "ec2", region: "eu-west-1", reason: "BudgetExhausted", pages_skipped: 4 }),
      receipt({ collector: "s3", reason: "ByteBudget" }),
      receipt({ collector: "k8s", region: undefined, cluster: "prod", reason: "ByteBudget" }),
      receipt({
        collector: "eks-audit",
        region: undefined,
        cluster: "prod",
        reason: "HighVolumeSkipped",
        reached_from: "2026-10-05T01:00:00Z",
      }),
      // Not a budget: a denial, an ordinary bulk-stream cap, and a clean read.
      receipt({ collector: "iam", reason: "AccessDenied" }),
      receipt({ collector: "cloudtrail-events", region: "us-east-1", reason: "HighVolumeSkipped" }),
      receipt({ status: "OK", reason: undefined }),
    ]);
    expect(signals).toEqual([
      {
        code: SCAN_BUDGET_TRUNCATED,
        account: HUB,
        region: "eu-west-1",
        subject: "budget.api_calls_per_account",
        facts: { collector: "ec2", pages_skipped: 4 },
      },
      {
        code: SCAN_BUDGET_TRUNCATED,
        account: HUB,
        region: "global",
        subject: "budget.bytes_per_collector",
        facts: { collector: "s3" },
      },
      {
        code: SCAN_BUDGET_TRUNCATED,
        account: HUB,
        cluster: "prod",
        subject: "budget.bytes_per_collector",
        facts: { collector: "k8s" },
      },
      {
        code: SCAN_BUDGET_TRUNCATED,
        account: HUB,
        cluster: "prod",
        subject: "sensors.eks_audit_gb_per_run",
        facts: { collector: "eks-audit" },
      },
    ]);
  });

  it("finds a budget cut behind a more actionable reason in the receipt's errors", () => {
    const signals = budgetTruncations([
      receipt({
        collector: "lambda",
        region: "us-east-1",
        reason: "Throttled",
        errors: [{ api: "ListFunctions", code: "BudgetExhausted", count: 1 }] as CollectorReceipt["errors"],
      }),
    ]);
    expect(signals.map((s) => s.subject)).toEqual(["budget.api_calls_per_account"]);
  });

  it("names a software read that stopped at its own limit apart from the signed budgets, per Region", () => {
    const cut = (region: string, code: string) =>
      receipt({
        collector: "inspector2",
        region: region as never,
        reason: "BudgetExhausted",
        errors: [{ api: "ecr:DescribeImages", code, count: 1 }] as CollectorReceipt["errors"],
      });
    const signals = budgetTruncations([cut("eu-west-1", "SoftwareReadLimit"), cut("us-east-1", "BudgetExhausted")]);
    expect(signals.map((s) => [s.region, s.subject])).toEqual([
      ["eu-west-1", "scan.software_read"],
      ["us-east-1", "budget.api_calls_per_account"],
    ]);
  });
});
