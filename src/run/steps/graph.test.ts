import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { mechanismStatuses } from "../../graph/mechanisms.js";
import { type Jewel, pathSummary, searchPaths } from "../../graph/search.js";
import { type EdgeId, edgeIdOf, type GraphEdge, type GraphNode, nodeIdOf } from "../../graph/types.js";
import { createLogger } from "../../log.js";
import type { EvidenceRecord } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { stateKeys } from "../../model/manifest.js";
import { runDays } from "../__fixtures__/run-days.js";
import { OP_BUDGETS } from "../budgets.js";
import { type Composition, setComposition } from "../composition.js";
import { emptyArtifacts, type StepContext } from "../lifecycle.js";
import type { ScopePlan } from "../scope.js";
import { type GraphOutput, graphOutputOf, graphSummaryOf, graphTelemetryOf, jewelReachOf, stageWith } from "./graph.js";

// the graph step's output reaches the rules as a summary, the telemetry record as counts, and the cases as a proven
// jewel reach.

const A = "111111111111";
const ROLE = nodeIdOf("principal", "KEY-ROLE");
const KEY = nodeIdOf("principal", "KEY-SIGNING");
const nodes: GraphNode[] = [
  { node: ROLE, kind: "principal", key: "KEY-ROLE", account: A as never },
  { node: KEY, kind: "principal", key: "KEY-SIGNING", account: A as never },
];
const edge = (kind: GraphEdge["kind"], certainty: GraphEdge["certainty"]): GraphEdge => ({
  edge: edgeIdOf(kind, ROLE, KEY, "identity_policy") as EdgeId,
  kind,
  from: ROLE,
  to: KEY,
  certainty,
  basis: "identity_policy",
  cites: [{ ref: "e/0000000000" as never, fields: ["material"], ahash_at_eval: "0".repeat(64) as never }],
  cost: 1,
});
const jewel: Jewel = { node: KEY, type: "kms_key", basis: "keeper", asset_class: "signing_key" };
const mechanisms = mechanismStatuses([]).map((m) => ({ id: m.id, status: "modelled" as const }));

function outputOf(edges: GraphEdge[], jewels: Jewel[]): GraphOutput {
  const result = searchPaths({ run_id: "r1", graph: { nodes, edges }, jewels, mechanisms });
  return {
    graph: { nodes, edges },
    complete: true,
    jewels,
    index: result.index,
    summary: pathSummary(result.index, jewels),
    bounded: null,
  };
}

const keyed = (v: string): string => sha256Hex(v).slice(0, 32);
const STATE_BUCKET = "wardensec-state-111111111111-ab12cd34ef56";
const stepContext = (): StepContext =>
  ({
    run: {
      run_id: "01J00000000000000000000000",
      clock: { now: () => Date.parse("2026-10-22T00:00:00Z") },
      config: { config: { state: { bucket: STATE_BUCKET } } },
    },
    log: createLogger({ level: "silent" }),
  }) as unknown as StepContext;

const record = (eid: string, key: string) => ({ eid, resource: { stable_id_h: key } }) as unknown as EvidenceRecord;
const CASE = "a".repeat(64) as never;

describe("the graph summary", () => {
  it("counts edges under their closed kind and says whether the graph is whole", () => {
    const out = outputOf([edge("sign", "proven"), edge("kms_grant", "conditional")], []);
    expect(graphSummaryOf(out, undefined)).toEqual({
      complete: true,
      nodes: 2,
      edges: 2,
      edges_by_kind: { kms_grant: 1, sign: 1 },
      globs_bounded: false,
    });
    expect(graphSummaryOf({ ...out, complete: false }, undefined).complete).toBe(false);
    expect(graphSummaryOf({ ...out, bounded: [{ node: ROLE, edges: 2 }] }, undefined).complete).toBe(false);
  });

  it("gives telemetry the graph's counts and its open paths by certainty", () => {
    const t = graphTelemetryOf(outputOf([edge("sign", "proven")], [jewel]));
    expect(t).toMatchObject({ nodes: 2, edges: 1, jewels_complete: 1, jewels_incomplete: 0 });
    expect(t.paths).toEqual({ proven: 0, conditional: 0, unknown: 0 });
  });
});

describe("the cases' jewel reach", () => {
  const cases = [{ case_id: CASE, refs: ["e/aaaaaaaaaaaa" as never] }];
  const evidence = [record("e/aaaaaaaaaaaa", "KEY-ROLE")];

  it("is the number of proven paths from the case's subjects to a jewel", () => {
    const reach = jewelReachOf(outputOf([edge("sign", "proven")], [jewel]), evidence, "r1")(cases);
    expect(reach.get(CASE)).toBe(1);
  });

  it("never counts a conditional or unknown edge: reach ranks a case on what is proven", () => {
    for (const c of ["conditional", "unknown"] as const) {
      const reach = jewelReachOf(outputOf([edge("sign", c)], [jewel]), evidence, "r1")(cases);
      expect(reach.get(CASE) ?? 0).toBe(0);
    }
  });

  it("is 0 for a case citing nothing the graph knows, and with no jewel nothing reaches one", () => {
    const out = outputOf([edge("sign", "proven")], [jewel]);
    expect(
      jewelReachOf(out, evidence, "r1")([{ case_id: CASE, refs: ["e/bbbbbbbbbbbb" as never] }]).get(CASE) ?? 0,
    ).toBe(0);
    expect(jewelReachOf(outputOf([edge("sign", "proven")], []), evidence, "r1")(cases).size).toBe(0);
  });
});

describe("the graph step leaves the summary and the reach on the composition", () => {
  it("sets both, and a step without evidence sets a whole empty graph", async () => {
    const c = { signals: [] as unknown[], jewelReach: null, graph: null, keyed };
    const a = emptyArtifacts();
    a.plan = { hub_account: A } as unknown as ScopePlan;
    a.evidence = [];
    a.receipts = [];
    setComposition(a, c as unknown as Composition);
    const sctx = stepContext();
    await stageWith(OP_BUDGETS.graph_ops)(sctx, a);
    expect((c.graph as unknown as Composition["graph"])?.summary).toMatchObject({
      nodes: 0,
      edges: 0,
      edges_by_kind: {},
    });
    expect(typeof c.jewelReach).toBe("function");
  });
});

describe("the jewels the graph step searches toward", () => {
  const bucketRecord = (name: string, class_: string): EvidenceRecord =>
    ({
      eid: `e/${keyed(name).slice(0, 12)}`,
      kind: "s3.bucket",
      resource: { stable_id_h: keyed(name) },
      source: { account: A, region: "eu-west-1" },
      material: {},
      asset_class: class_,
    }) as unknown as EvidenceRecord;

  it("are the install's state bucket and the stores the policy classes, on the stage's output", async () => {
    const c = { signals: [] as unknown[], jewelReach: null, graph: null, keyed };
    const a = emptyArtifacts();
    a.plan = { hub_account: A } as unknown as ScopePlan;
    a.evidence = [
      bucketRecord(STATE_BUCKET, "none"),
      bucketRecord("customers", "sensitive_origin"),
      bucketRecord("plain", "none"),
    ];
    a.receipts = [];
    setComposition(a, c as unknown as Composition);
    await stageWith(OP_BUDGETS.graph_ops)(stepContext(), a);
    const out = graphOutputOf(a);
    expect(out?.jewels.map((j) => [j.basis, j.type, j.asset_class])).toEqual([
      ["self", "s3_bucket", "audit_log"],
      ["keeper", "s3_bucket", "sensitive_origin"],
    ]);
    expect(out?.index.per_jewel).toHaveProperty(out?.jewels[0]?.node ?? "");
    expect((c.graph as unknown as Composition["graph"])?.telemetry).toMatchObject({ jewels_complete: 0 });
    const t = (c.graph as unknown as Composition["graph"])?.telemetry;
    expect((t?.jewels_complete ?? 0) + (t?.jewels_incomplete ?? 0)).toBe(2);
  });
});

describe("the graph in the production run", () => {
  it("fills the telemetry record's graph block with the graph's counts", async () => {
    const { out, bucket, instance } = await runDays(() => new Map());
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    const raw = bucket.objects.get(stateKeys.telemetry(instance, day.run_id as never));
    if (raw === undefined) throw new Error("the run wrote its telemetry");
    const t = JSON.parse(gunzipSync(raw).toString("utf8")) as { intel: { graph: Record<string, unknown> | null } };
    expect(t.intel.graph).not.toBeNull();
    expect(t.intel.graph?.nodes as number).toBeGreaterThan(0);
    expect(t.intel.graph?.edges as number).toBeGreaterThan(0);
    expect(t.intel.graph).toHaveProperty("paths");
    // the install's own state bucket is a jewel of the graph the production run searches.
    const g = t.intel.graph as { jewels_complete: number; jewels_incomplete: number };
    expect(g.jewels_complete + g.jewels_incomplete).toBeGreaterThanOrEqual(1);
  });
});
