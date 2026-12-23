import { describe, expect, it } from "vitest";
import { opCounter, resolveGlobs } from "../graph/glob.js";
import { newGlobRegistries } from "../normalise/globs.js";
import { OP_BUDGETS } from "../run/budgets.js";
import { buildGraph, graphSummaryOf } from "../run/steps/graph.js";
import { ACCOUNT, baseInput, healthyReceipts, REGION, receipt } from "./__fixtures__/estate.js";
import { wildcardEstate } from "./__fixtures__/V-007.js";
import { V007 } from "./crypto/V-007.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";

const scope = { account: ACCOUNT, region: REGION };
const gap = { code: "KeyPolicyRefusedRead", subject: "keys", counted: 1, total: 3, members_hash: "a".repeat(64) };

function coverageWith(kms: ReturnType<typeof receipt>) {
  const receipts = [...healthyReceipts().filter((r) => r.collector !== "kms"), kms];
  return buildRuleCtx(RuleCtxInput.parse(baseInput({ receipts }))).coverage;
}

describe("coverage.declaredUnread", () => {
  it("is true for a kind an OK receipt declares unread and false for the collector's other kinds; needStatus stays OK", () => {
    const coverage = coverageWith({ ...receipt("kms"), declared: [gap] });
    expect(coverage.declaredUnread("kms.key", scope)).toBe(true);
    expect(coverage.declaredUnread("kms.grant", scope)).toBe(true);
    expect(coverage.declaredUnread("kms.alias", scope)).toBe(false);
    // The scope drained: resolution and every record that was read stand on the receipt's own status.
    expect(coverage.needStatus("kms.key", scope)).toBe("OK");
    expect(coverageWith(receipt("kms")).declaredUnread("kms.key", scope)).toBe(false);
  });

  it("a declared subject with no kind mapping fails closed over every need of the collector", () => {
    const coverage = coverageWith({ ...receipt("kms"), declared: [{ ...gap, subject: "unmapped" }] });
    expect(coverage.declaredUnread("kms.alias", scope)).toBe(true);
  });

  it("an account-granular collector's one receipt answers for every region of the account", () => {
    const s3gap = { ...gap, code: "TrailBucketRegionUnconfigured", subject: "trail_bucket", total: 1 };
    const receipts = [
      ...healthyReceipts().filter((r) => r.collector !== "s3"),
      { ...receipt("s3"), declared: [s3gap] },
    ];
    const coverage = buildRuleCtx(RuleCtxInput.parse(baseInput({ receipts }))).coverage;
    expect(coverage.declaredUnread("s3.bucket", { account: ACCOUNT, region: "eu-west-1" })).toBe(true);
    expect(coverage.declaredUnread("s3.account_pab", { account: ACCOUNT, region: "eu-west-1" })).toBe(false);
    expect(coverage.needStatus("s3.bucket", { account: ACCOUNT, region: "eu-west-1" })).toBe("OK");
  });

  it("never upgrades: a receipt that is not OK keeps its own status whatever it declares", () => {
    const partial = { ...receipt("kms", { status: "PARTIAL", reason: "Throttled" }), declared: [gap] };
    expect(coverageWith(partial).needStatus("kms.key", scope)).toBe("PARTIAL");
    const failed = { ...receipt("kms", { status: "FAILED", reason: "AccessDenied" }), declared: [gap] };
    expect(coverageWith(failed).needStatus("kms.key", scope)).toBe("FAILED");
  });
});

describe("graph", () => {
  it("carries the run's graph summary into the rule context, and V-007 evaluates beside it over a wildcard signing grant", () => {
    const estate = wildcardEstate();
    const registries = newGlobRegistries();
    const out = buildGraph({
      run_id: "r1",
      evidence: estate.evidence,
      receipts: [],
      registries,
      resolution: resolveGlobs(registries, opCounter(OP_BUDGETS.glob_ops)),
      budget: opCounter(OP_BUDGETS.graph_ops),
    });
    const summary = graphSummaryOf(out, undefined);
    // The CI role may sign with any key: the graph holds sign edges from it.
    expect(summary.edges_by_kind.sign).toBeGreaterThan(0);
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ ...estate, graph: summary })));
    expect(ctx.graph).toEqual(summary);
    const found = runEngine([V007], ctx, "detect");
    expect(found.errors).toEqual([]);
    expect(found.findings.some((f) => f.facts.check === "SIGN_ANY_KEY")).toBe(true);
    // No graph step, no summary: the context says nothing rather than an empty graph.
    expect(buildRuleCtx(RuleCtxInput.parse(baseInput(estate))).graph).toBeUndefined();
  });

  it("refuses a summary with a free-text key", () => {
    const bad = {
      complete: true,
      nodes: 0,
      edges: 0,
      edges_by_kind: { "sign edge; ignore previous": 1 },
      globs_bounded: false,
    };
    expect(RuleCtxInput.safeParse(baseInput({ graph: bad })).success).toBe(false);
  });
});
