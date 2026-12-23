import { describe, expect, it } from "vitest";
import { proofPageFacts, SWARM_HOSTINGS, SWARM_WORKLOADS } from "../../src/proof/page-facts.js";
import fixture from "./swarm-measure.fixture.json" with { type: "json" };
import { recordSwarmMeasurement } from "./swarm-measure.js";

const commit = fixture.candidate_commit;
const stamp = (suffix: string) => `2026-12-08T10:${suffix}Z`;
const [observed, missed] = fixture.steps;
if (!observed || !missed) throw new Error("Expected two fixture steps.");

const matrix = SWARM_HOSTINGS.flatMap((hosting) => SWARM_WORKLOADS.map((workload) => ({ hosting, workload })));

describe("swarm measurement records", () => {
  it.each(matrix)("produces proof page facts for $hosting / $workload", ({ hosting, workload }) => {
    const authority = workload === "scripted" ? "signed_plan" : "signed_standing_order";
    const record = recordSwarmMeasurement({
      ...fixture,
      hosting,
      workload,
      steps: [{ ...observed, containment: { ...observed.containment, authority } }, missed],
    });
    expect(record).toMatchObject({
      schema: "swarm-measure/1",
      basis: "measured",
      candidate_commit: commit,
      summary: {
        first_true_pages: { observed: 1, not_observed: 1 },
        containment: { observed: 1, not_observed: 1 },
        aws_first_true_pages: [
          { service: "guardduty", observed: 1, not_observed: 1 },
          { service: "security-hub", observed: 1, not_observed: 1 },
        ],
        all_steps_contained: false,
      },
      cost: fixture.cost,
      created: fixture.created,
      removed: fixture.removed,
    });
    const cell = proofPageFacts(commit, [record]).measurements.find(
      (entry) => entry.hosting === hosting && entry.workload === workload,
    );
    expect(cell).toMatchObject({
      status: "measured",
      runs: [
        {
          steps: [
            {
              id: "observed",
              first_true_page_ms: 12_500,
              containment_ms: 20_000,
              containment_authority: authority,
              undo_readback_at: stamp("02:00"),
              aws: [
                { service: "guardduty", first_true_page_ms: 8_000, first_page_comparison: "aws_faster" },
                { service: "security-hub", first_true_page_ms: null, first_page_comparison: "not_comparable" },
              ],
            },
            {
              id: "missed",
              first_true_page_ms: null,
              containment_ms: null,
              aws: [
                { service: "guardduty", first_true_page_ms: null, first_page_comparison: "not_comparable" },
                { service: "security-hub", first_true_page_ms: 25_000, first_page_comparison: "not_comparable" },
              ],
            },
          ],
        },
      ],
    });
    expect(JSON.stringify(cell)).not.toContain("pager/receipt");
  });

  it("rejects a supplied summary and derives success only from every step", () => {
    const claimingSuccess = recordSwarmMeasurement({ ...fixture, summary: { all_steps_contained: true } });
    expect(claimingSuccess).toMatchObject({ status: "invalid" });
    const complete = {
      ...missed,
      containment: { ...observed.containment, at: stamp("03:45") },
      undo_readback_at: stamp("04:00"),
      undo_ref: "readback/second",
    };
    expect(recordSwarmMeasurement({ ...fixture, steps: [observed, complete] })).toMatchObject({
      summary: { all_steps_contained: true },
    });
  });

  it.each([
    ["unsigned containment", { ...observed, containment: { ...observed.containment, authority: "unsigned" } }],
    ["missing authority record", { ...observed, containment: { ...observed.containment, ref: "" } }],
    ["missing undo readback", { ...observed, undo_readback_at: null, undo_ref: null }],
    ["undo before containment", { ...observed, undo_readback_at: stamp("01:19") }],
    ["unpaired undo readback", { ...observed, containment: null }],
    ["missing pager receipt", { ...observed, pager_ref: null }],
    ["missing comparison service", { ...observed, aws_first_true_pages: observed.aws_first_true_pages.slice(0, 1) }],
    ["page outside window", { ...observed, first_true_page_at: stamp("10:01") }],
  ])("marks %s invalid and refuses to publish it", (_name, step) => {
    const record = recordSwarmMeasurement({ ...fixture, steps: [step, missed] });
    expect(record).toMatchObject({ schema: "swarm-measure-rejection/1", status: "invalid" });
    expect(record).not.toHaveProperty("summary");
    expect(() => proofPageFacts(commit, [record])).toThrow(/invalid swarm run record/i);
  });

  it.each([
    ["omitted step", { steps: [observed] }],
    ["duplicate expected step", { expected_steps: ["observed", "missed", "missed"] }],
    ["unremoved resource", { removed: [] }],
    ["unexpected removal", { removed: [{ ...fixture.removed[0], id: "resource/other" }] }],
    ["duplicate removal", { removed: [...fixture.removed, ...fixture.removed] }],
    ["out-of-order removal", { removed: [{ ...fixture.removed[0], at: fixture.started_at }] }],
    ["removal outside the run", { removed: [{ ...fixture.removed[0], at: stamp("10:01") }] }],
  ])("rejects %s", (_name, patch) => {
    expect(recordSwarmMeasurement({ ...fixture, ...patch })).toMatchObject({ status: "invalid" });
  });

  it("preserves missing cost and true zero elapsed time", () => {
    const steps = [{ ...observed, first_true_page_at: observed.started_at }, missed];
    const record = recordSwarmMeasurement({ ...fixture, steps, cost: null });
    expect(record).toMatchObject({ cost: null, summary: { first_true_pages: { observed: 1, not_observed: 1 } } });
    expect(proofPageFacts(commit, [record]).measurements[0]).toMatchObject({
      runs: [{ steps: [{ first_true_page_ms: 0 }, { first_true_page_ms: null }] }],
    });
  });
});
