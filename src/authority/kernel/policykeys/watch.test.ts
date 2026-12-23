import { describe, expect, it } from "vitest";
import { fromLastModified } from "../clock.js";
import { checkPolicyExpiry, evaluateChange, POLICY_DEFAULTS, type PolicyContext } from "../policykeys.js";
import type { Json } from "../strictjson.js";
import { BASELINE_MONTHLY_MICROS, DOLLAR_LINE_MICROS, projectedMonthlyCost } from "./cost.js";

// The watch rows' classes both ways, the cost and load rule, the scope refusals and their fail-closed facts.

const HUB = "111111111111";
const OTHER = "222222222222";
const THIRD = "333333333333";
const HOME = "arn:aws:eks:us-east-1:111111111111:cluster/home";
const AWAY = "arn:aws:eks:us-east-1:222222222222:cluster/away";
const AT = fromLastModified(Date.UTC(2026, 9, 20));
const DAY_S = 86_400;

const FULL: PolicyContext = {
  at_ms: AT,
  scope: { hub_account_id: HUB, own_cluster_arn: HOME, held_accounts: [], held_clusters: [] },
};

function classOf(change: Record<string, unknown>, before?: Json, ctx: PolicyContext = FULL): string {
  const b = before ?? (POLICY_DEFAULTS[change.key as string] as Json);
  const v = evaluateChange(change, b, ctx);
  if (!v.ok) return `refused:${v.reason}`;
  return v.long ? `${v.class}+long` : v.class;
}

const accounts = (mode: string, list: string[]) => ({ mode, accounts: list });
const clusters = (mode: string, list: string[]) => ({ mode, clusters: list });
const setAccounts = (mode: string, list: string[]) => ({
  key: "scope.accounts",
  op: "set",
  value: accounts(mode, list),
});
const setClusters = (mode: string, list: string[]) => ({
  key: "scope.clusters",
  op: "set",
  value: clusters(mode, list),
});

describe("scope: narrowing is quiet, widening access (accounts, clusters) or loud (regions)", () => {
  it("requires evidence of the home region before accepting a restricted region list", () => {
    const scope = { hub_account_id: HUB, own_cluster_arn: null, on_ecs: true, held_accounts: [], held_clusters: [] };
    const only = { key: "scope.regions", op: "set", value: { mode: "only", regions: ["us-east-1"] } };
    expect(classOf(only, undefined, { scope })).toBe("refused:scope_self_excluded");
    expect(classOf(only, undefined, { scope: { ...scope, on_ecs: false } })).toBe("refused:scope_self_excluded");
    expect(classOf(only)).toBe("quiet");
    expect(classOf(only, undefined, { scope: { ...scope, home_region: "us-east-1" } })).toBe("quiet");
  });

  it("can reopen all regions without home facts but cannot narrow to an unanchored list", () => {
    const restricted = { mode: "only", regions: ["eu-west-1", "us-east-1"] };
    const set = (value: Json) => ({ key: "scope.regions", op: "set", value });
    expect(classOf(set({ mode: "all", regions: [] }), restricted, {})).toBe("loud");
    expect(classOf(set({ mode: "only", regions: ["eu-west-1"] }), restricted, {})).toBe("refused:scope_self_excluded");
    expect(classOf(set(restricted))).toBe("quiet");
  });

  it("pins the home region on both runtimes and distinguishes a signed ECS install from unknown hosting", () => {
    const ecs = {
      scope: {
        hub_account_id: HUB,
        own_cluster_arn: null,
        on_ecs: true,
        home_region: "us-east-1",
        held_accounts: [],
        held_clusters: [],
      },
    };
    for (const facts of [FULL, ecs]) {
      expect(
        classOf({ key: "scope.regions", op: "set", value: { mode: "only", regions: ["eu-west-1"] } }, undefined, facts),
      ).toBe("refused:scope_self_excluded");
    }
    expect(classOf(setClusters("only", [AWAY]), undefined, ecs)).toBe("quiet");
    expect(classOf(setClusters("only", [AWAY]), undefined, { scope: { ...ecs.scope, on_ecs: false } })).toBe(
      "refused:scope_self_excluded",
    );
  });
  const cases: [Record<string, unknown>, string, Json?][] = [
    [setAccounts("except", [OTHER]), "quiet"],
    [setAccounts("only", [HUB, OTHER]), "quiet"],
    [setAccounts("all", []), "access", accounts("only", [HUB])],
    [setAccounts("only", [HUB, OTHER]), "access", accounts("only", [HUB])],
    [setAccounts("except", []), "access", accounts("except", [OTHER])],
    [setAccounts("only", [HUB, THIRD]), "refused:split_change", accounts("only", [HUB, OTHER])],
    [setAccounts("except", [THIRD]), "refused:split_change", accounts("except", [OTHER])],
    [setClusters("except", [AWAY]), "quiet"],
    [setClusters("all", []), "access", clusters("only", [HOME])],
    [{ key: "scope.regions", op: "set", value: { mode: "only", regions: ["us-east-1"] } }, "quiet"],
    [
      { key: "scope.regions", op: "set", value: { mode: "all", regions: [] } },
      "loud",
      { mode: "only", regions: ["us-east-1"] },
    ],
  ];
  for (const [change, want, before] of cases) {
    it(`${JSON.stringify(change.value)} from ${JSON.stringify(before ?? "default")} is ${want}`, () => {
      expect(classOf(change, before)).toBe(want);
    });
  }

  it("bounds a narrowing's expiry to 90 days", () => {
    const v = evaluateChange(setAccounts("except", [OTHER]), POLICY_DEFAULTS["scope.accounts"] as Json, FULL);
    expect(v.ok && v.expires).toEqual({ required: true, max_s: 90 * DAY_S });
    if (!v.ok) return;
    expect(checkPolicyExpiry(v.class, true, v.expires, 90 * DAY_S)).toBeNull();
    expect(checkPolicyExpiry(v.class, true, v.expires, 91 * DAY_S)).toBe("expires_too_long");
    expect(checkPolicyExpiry(v.class, false, v.expires, null)).toBe("expires_required");
  });
});

describe("scope refusals (2.4)", () => {
  it("refuses leaving out the hub account or Warden's own cluster", () => {
    expect(classOf(setAccounts("except", [HUB]))).toBe("refused:scope_self_excluded");
    expect(classOf(setAccounts("only", [OTHER]))).toBe("refused:scope_self_excluded");
    expect(classOf(setClusters("except", [HOME]))).toBe("refused:scope_self_excluded");
    expect(classOf(setClusters("only", [AWAY]))).toBe("refused:scope_self_excluded");
  });

  it("refuses only with an empty list, in every scope row", () => {
    expect(classOf(setAccounts("only", []))).toBe("refused:scope_empty");
    expect(classOf(setClusters("only", []))).toBe("refused:scope_empty");
    expect(classOf({ key: "scope.regions", op: "set", value: { mode: "only", regions: [] } })).toBe(
      "refused:scope_empty",
    );
  });

  it("refuses narrowing away an account or cluster with a live hold, and allows narrowing elsewhere", () => {
    const held: PolicyContext = {
      ...FULL,
      scope: { hub_account_id: HUB, own_cluster_arn: HOME, held_accounts: [OTHER], held_clusters: [AWAY] },
    };
    expect(classOf(setAccounts("except", [OTHER]), undefined, held)).toBe("refused:scope_holds_live");
    expect(classOf(setAccounts("only", [HUB]), undefined, held)).toBe("refused:scope_holds_live");
    expect(classOf(setAccounts("except", [THIRD]), undefined, held)).toBe("quiet");
    expect(classOf(setClusters("except", [AWAY]), undefined, held)).toBe("refused:scope_holds_live");
  });

  it("fails closed: without the facts a narrowing or a named scope is refused, a widening to all is not", () => {
    expect(classOf(setAccounts("except", [OTHER]), undefined, {})).toBe("refused:scope_self_excluded");
    const noHolds: PolicyContext = {
      scope: { hub_account_id: HUB, own_cluster_arn: null, held_accounts: null, held_clusters: null },
    };
    expect(classOf(setAccounts("except", [OTHER]), undefined, noHolds)).toBe("refused:scope_holds_live");
    expect(classOf(setAccounts("only", [HUB, OTHER]), accounts("only", [HUB]), noHolds)).toBe("access");
    expect(classOf(setClusters("except", [AWAY]), undefined, noHolds)).toBe("refused:scope_self_excluded");
    expect(classOf(setAccounts("all", []), accounts("except", [OTHER]), {})).toBe("access");
    expect(classOf(setClusters("all", []), clusters("only", [HOME]), {})).toBe("access");
  });
});

describe("sensors and the CRD groups", () => {
  const flow = (on: boolean, regions: string[], gb: number) => ({
    key: "sensors.flowlogs",
    op: "set",
    value: { on, regions, max_gb_per_run: gb },
  });
  it("classes the flow-log sensor: on loud, on past the dollar line access, off quiet, both ways split", () => {
    expect(classOf(flow(true, ["us-east-1"], 20))).toBe("loud");
    expect(classOf(flow(true, ["us-east-1"], 20), flow(true, [], 20).value)).toBe("quiet");
    expect(classOf(flow(true, [], 20), flow(true, ["us-east-1"], 20).value)).toBe("loud");
    expect(classOf(flow(true, ["us-east-1"], 500))).toBe("access");
    expect(classOf(flow(false, ["us-east-1"], 20), { on: true, regions: ["us-east-1"], max_gb_per_run: 20 })).toBe(
      "quiet",
    );
    expect(classOf(flow(true, ["eu-west-1"], 20), { on: true, regions: ["us-east-1"], max_gb_per_run: 20 })).toBe(
      "refused:split_change",
    );
    expect(classOf(flow(true, ["us-east-1"], 40), { on: true, regions: ["us-east-1"], max_gb_per_run: 20 })).toBe(
      "loud",
    );
  });

  it("classes the EKS audit budget: lower quiet, raise loud, raise past the dollar line access", () => {
    expect(classOf({ key: "sensors.eks_audit_gb_per_run", op: "set", value: 16 })).toBe("quiet");
    expect(classOf({ key: "sensors.eks_audit_gb_per_run", op: "set", value: 48 })).toBe("loud");
    expect(classOf({ key: "sensors.eks_audit_gb_per_run", op: "set", value: 200 })).toBe("access");
  });

  it("makes adding a CRD group access (it can carry secrets to the agents) and removing one quiet", () => {
    expect(classOf({ key: "kubernetes.crd_groups", op: "add", value: "cert-manager.io" })).toBe("access");
    expect(classOf({ key: "kubernetes.crd_groups", op: "remove", value: "cert-manager.io" }, ["cert-manager.io"])).toBe(
      "quiet",
    );
  });
});

describe("cadence: shorter loud within the cost rule, longer quiet; when, not whether, is loud", () => {
  const cases: [Record<string, unknown>, string, Json?][] = [
    [{ key: "scan.interval_seconds", op: "set", value: 21_600 }, "loud"],
    [{ key: "scan.interval_seconds", op: "set", value: 3600 }, "access"],
    [{ key: "scan.interval_seconds", op: "set", value: 86_400 }, "quiet", 21_600],
    [{ key: "scan.anchor_utc", op: "set", value: "02:00" }, "loud"],
    [{ key: "scan.anchor_utc", op: "set", value: "06:00" }, "loud", "02:00"],
    [{ key: "scan.manual_min_gap_seconds", op: "set", value: 600 }, "loud"],
    [{ key: "scan.manual_min_gap_seconds", op: "set", value: 3600 }, "quiet"],
    [{ key: "scan.manual_max_per_day", op: "set", value: 12 }, "loud"],
    [{ key: "scan.manual_max_per_day", op: "set", value: 24 }, "loud"],
    [{ key: "scan.manual_max_per_day", op: "set", value: 2 }, "quiet"],
  ];
  for (const [change, want, before] of cases) {
    it(`${change.key} ${JSON.stringify(change.value)} from ${JSON.stringify(before ?? "default")} is ${want}`, () => {
      expect(classOf(change, before)).toBe(want);
    });
  }
});

describe("pause", () => {
  const until = (s: number) => ({ until: new Date(AT + s * 1000).toISOString().replace(".000Z", "Z") });
  it("is quiet, bounded to 7 days ahead and an expiry of at most 7 days", () => {
    const v = evaluateChange({ key: "scan.paused", op: "set", value: until(3600) }, null, FULL);
    expect(v.ok && v.class).toBe("quiet");
    expect(v.ok && v.expires).toEqual({ required: true, max_s: 7 * DAY_S });
    expect(classOf({ key: "scan.paused", op: "set", value: until(7 * DAY_S) }, null)).toBe("quiet");
    expect(classOf({ key: "scan.paused", op: "set", value: until(7 * DAY_S + 1) }, null)).toBe(
      "refused:row_out_of_bounds",
    );
    expect(classOf({ key: "scan.paused", op: "set", value: until(-60) }, null)).toBe("refused:row_out_of_bounds");
    expect(classOf({ key: "scan.paused", op: "set", value: until(3600) }, null, {})).toBe("refused:row_out_of_bounds");
  });

  it("resuming, or ending sooner, is loud; pausing longer is quiet", () => {
    expect(classOf({ key: "scan.paused", op: "set", value: null }, until(3600))).toBe("loud");
    expect(classOf({ key: "scan.paused", op: "set", value: until(1800) }, until(3600))).toBe("loud");
    expect(classOf({ key: "scan.paused", op: "set", value: until(7200) }, until(3600))).toBe("quiet");
  });
});

describe("read budgets: lower quiet, raise loud, the cost and load rule (4.5)", () => {
  const cases: [string, number, string][] = [
    ["budget.api_calls_per_account", 6000, "quiet"],
    ["budget.api_calls_per_account", 50_000, "loud"],
    ["budget.api_calls_per_account", 50_001, "root"],
    ["budget.region_concurrency", 2, "quiet"],
    ["budget.region_concurrency", 8, "loud"],
    ["budget.region_concurrency", 9, "root"],
    ["budget.bytes_per_collector", 1024, "loud"],
    ["budget.bytes_per_collector", 16, "quiet"],
    ["budget.insights_gb_per_run", 40, "loud"],
    ["budget.insights_gb_per_run", 200, "access"],
    ["budget.insights_gb_per_run", 10, "quiet"],
  ];
  for (const [key, value, want] of cases) {
    it(`${key} to ${value} is ${want}`, () => {
      expect(classOf({ key, op: "set", value })).toBe(want);
    });
  }

  it("refuses an API call budget below its floor of 5000", () => {
    expect(classOf({ key: "budget.api_calls_per_account", op: "set", value: 4999 })).toBe("refused:bad_value");
  });

  it("lowers a load limit already above twice its default without the root lock", () => {
    expect(classOf({ key: "budget.region_concurrency", op: "set", value: 12 }, 16)).toBe("quiet");
  });
});

describe("projectedMonthlyCost", () => {
  it("prices the overlapping audit limits only once", () => {
    expect(projectedMonthlyCost({ key: "budget.insights_gb_per_run", value: 32 })).toBe(BASELINE_MONTHLY_MICROS);
  });
  it("prices the release's defaults, and a key it does not price at the baseline", () => {
    expect(BASELINE_MONTHLY_MICROS).toBe(1_474_350_000);
    expect(projectedMonthlyCost({ key: "digest.max_items", value: 20 })).toBe(BASELINE_MONTHLY_MICROS);
    expect(DOLLAR_LINE_MICROS).toBe(100_000_000);
  });

  it("prices an hourly scan at the run's whole read budget", () => {
    // 32 GB a run (one audit read with overlapping limits), 720 runs, USD 0.005 a GB.
    expect(projectedMonthlyCost({ key: "scan.interval_seconds", value: 3600 }) - BASELINE_MONTHLY_MICROS).toBe(
      115_200_000 - 4_800_000,
    );
  });
});
