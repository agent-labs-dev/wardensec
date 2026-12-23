import { describe, expect, it } from "vitest";
import { proofPageFacts, SWARM_HOSTINGS, SWARM_WORKLOADS, type SwarmRunRecord } from "./page-facts.js";

const candidate = "a".repeat(40);
const run: SwarmRunRecord = {
  schema: "swarm-measure/1",
  basis: "measured",
  candidate_commit: candidate,
  hosting: "ecs",
  workload: "scripted",
  run: "https://example.com/runs/one.json",
  method: "https://example.com/method",
  started_at: "2026-12-08T10:00:00Z",
  ended_at: "2026-12-08T10:10:00Z",
  steps: [
    {
      id: "first",
      started_at: "2026-12-08T10:01:00Z",
      first_true_page_at: "2026-12-08T10:01:12.500Z",
      aws_first_true_pages: [
        { service: "guardduty", at: "2026-12-08T10:01:08Z" },
        { service: "security-hub", at: null },
      ],
      containment: { at: "2026-12-08T10:01:20Z", authority: "signed_plan" },
      undo_readback_at: "2026-12-08T10:02:00Z",
    },
    {
      id: "second",
      started_at: "2026-12-08T10:05:00Z",
      first_true_page_at: null,
      aws_first_true_pages: [{ service: "guardduty", at: "2026-12-08T10:05:05Z" }],
      containment: null,
      undo_readback_at: null,
    },
  ],
};

describe("proof page facts", () => {
  it("generates figures for every hosting and workload only from the named candidate's run records", () => {
    const records = SWARM_HOSTINGS.flatMap((hosting) =>
      SWARM_WORKLOADS.map((workload) => ({ ...run, hosting, workload, run: `${run.run}/${hosting}/${workload}` })),
    );
    const stale = { ...run, run: "https://example.com/runs/old.json", candidate_commit: "b".repeat(40) };
    for (const removed of records) {
      const facts = proofPageFacts(candidate, [stale, ...records.filter((r) => r !== removed)]);
      expect(facts.candidate_commit).toBe(candidate);
      expect(facts.measurements).toHaveLength(records.length);
      for (const supplied of records) {
        const cell = facts.measurements.find((f) => f.hosting === supplied.hosting && f.workload === supplied.workload);
        if (supplied === removed) {
          expect(cell).toEqual({
            hosting: supplied.hosting,
            workload: supplied.workload,
            status: "not_measured",
            label: "Not measured on this candidate",
          });
        } else {
          expect(cell).toMatchObject({
            status: "measured",
            runs: [{ run: supplied.run, method: supplied.method, started_at: supplied.started_at }],
          });
        }
      }
    }
  });

  it("preserves the measured loss and miss, and derives elapsed times from the step stamps", () => {
    expect(proofPageFacts(candidate, [run]).measurements[0]).toMatchObject({
      runs: [
        {
          steps: [
            {
              id: "first",
              first_true_page_ms: 12_500,
              aws: [
                { service: "guardduty", first_true_page_ms: 8_000, first_page_comparison: "aws_faster" },
                { service: "security-hub", first_true_page_ms: null, first_page_comparison: "not_comparable" },
              ],
              containment_ms: 20_000,
              undo_readback_at: "2026-12-08T10:02:00Z",
            },
            {
              id: "second",
              first_true_page_ms: null,
              aws: [{ service: "guardduty", first_true_page_ms: 5_000, first_page_comparison: "not_comparable" }],
              containment_ms: null,
              undo_readback_at: null,
            },
          ],
        },
      ],
    });
  });

  it("keeps a measured zero, a tie and a faster Warden result distinct", () => {
    const [step] = run.steps;
    if (!step) throw new Error("Missing fixture step.");
    const steps = [
      {
        ...step,
        id: "tie",
        first_true_page_at: step.started_at,
        aws_first_true_pages: [{ service: "guardduty", at: step.started_at }],
      },
      { ...step, id: "faster", first_true_page_at: step.started_at },
    ];
    expect(proofPageFacts(candidate, [{ ...run, steps }]).measurements[0]).toMatchObject({
      runs: [
        {
          steps: [
            { first_true_page_ms: 0, aws: [{ first_true_page_ms: 0, first_page_comparison: "tie" }] },
            {
              first_true_page_ms: 0,
              aws: [
                { first_true_page_ms: 8_000, first_page_comparison: "warden_faster" },
                { first_true_page_ms: null, first_page_comparison: "not_comparable" },
              ],
            },
          ],
        },
      ],
    });
  });

  it("refuses invalid run evidence, duplicated sources and contradictory step times", () => {
    const [step] = run.steps;
    if (!step) throw new Error("Missing fixture step.");
    const invalid = [
      { ...run, basis: "simulated" },
      { ...run, method: "javascript:alert(1)" },
      { ...run, run: "https://user:pass@example.com/run" },
      { ...run, steps: [] },
      { ...run, steps: [step, step] },
      { ...run, started_at: "2026-02-30T00:00:00Z" },
      { ...run, steps: [{ ...step, first_true_page_at: "2026-12-08T10:00:00Z" }] },
      {
        ...run,
        steps: [{ ...step, aws_first_true_pages: [{ service: "guardduty", at: "2026-12-08T10:11:00Z" }] }],
      },
      {
        ...run,
        steps: [{ ...step, aws_first_true_pages: [...step.aws_first_true_pages, { service: "guardduty", at: null }] }],
      },
      { ...run, steps: [{ ...step, undo_readback_at: undefined }] },
      { ...run, steps: [{ ...step, containment: { at: step.started_at, authority: "unsigned" } }] },
    ];
    for (const record of invalid) expect(() => proofPageFacts(candidate, [record])).toThrow(/run record/i);
    expect(() => proofPageFacts(candidate, [run, run])).toThrow(/duplicate/i);
  });

  it("emits deterministic run order regardless of input file order", () => {
    const two = { ...run, run: "https://example.com/runs/two.json" };
    expect(proofPageFacts(candidate, [two, run])).toEqual(proofPageFacts(candidate, [run, two]));
  });
});
