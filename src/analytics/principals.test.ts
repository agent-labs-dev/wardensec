import { describe, expect, it } from "vitest";
import { LIST_SIZE, type PrincipalInput, principalFacts, SCORE_V, scorePrincipal } from "./principals.js";

// Riskiest principals (.2): a fixed score with every part shown and capped, and three lists.

const h = (i: number) => i.toString(16).padStart(32, "0");
const p = (i: number, o: Partial<PrincipalInput> = {}): PrincipalInput => ({
  principal_h: h(i),
  open_findings: [],
  proven_paths: 0,
  first_privileged_7d: 0,
  anomalies_7d: 0,
  score_7d_ago: null,
  present: true,
  ...o,
});

describe("scorePrincipal", () => {
  it("weighs open findings 40/15/5/1, paths 25, first privileged uses 5, anomalies 3, each part capped at 100", () => {
    expect(
      scorePrincipal(p(1, { open_findings: ["critical", "high", "medium", "low", "info"], proven_paths: 1 })),
    ).toEqual({
      principal_h: h(1),
      score: 61 + 25,
      parts: { findings: 61, paths: 25, first_privileged: 0, anomalies: 0 },
      rise: null,
      present: true,
    });
    const big = scorePrincipal(
      p(2, { open_findings: Array(9).fill("critical"), proven_paths: 9, first_privileged_7d: 99, anomalies_7d: 99 }),
    );
    expect(big.parts).toEqual({ findings: 100, paths: 100, first_privileged: 100, anomalies: 100 });
    expect(big.score).toBe(400);
    expect(scorePrincipal(p(3, { anomalies_7d: 2, score_7d_ago: 10 })).rise).toBe(-4);
    expect(SCORE_V).toBe(1);
  });
});

describe("principalFacts", () => {
  it("three lists, never one: top 20 by score, top 20 by rise, and every first privileged use whatever its score", () => {
    const inputs = [
      ...Array.from({ length: 30 }, (_, i) => p(i + 1, { proven_paths: (i % 4) + 1, score_7d_ago: 0 })),
      ...Array.from({ length: 25 }, (_, i) => p(100 + i, { first_privileged_7d: 1 })),
    ];
    const out = principalFacts(inputs);
    expect(out.by_score).toHaveLength(LIST_SIZE);
    expect(out.by_score[0]?.score).toBe(100);
    expect(out.by_rise).toHaveLength(LIST_SIZE);
    expect(out.by_rise.every((r) => (r.rise ?? 0) > 0)).toBe(true);
    expect(out.first_privileged).toHaveLength(25);
    for (let i = 1; i < out.by_score.length; i++) {
      expect(out.by_score[i - 1]?.score ?? 0).toBeGreaterThanOrEqual(out.by_score[i]?.score ?? 0);
    }
  });

  it("counts every principal over 150, and the new ones since the previous run", () => {
    const hot = (i: number) => p(i, { proven_paths: 4, open_findings: ["critical", "critical"] });
    const out = principalFacts([hot(1), hot(2), hot(3), p(4)], new Set([h(1)]));
    expect(out.over_150).toBe(3);
    expect(out.new_over_150).toBe(2);
  });

  it("is the same whatever the input order", () => {
    const inputs = Array.from({ length: 40 }, (_, i) => p(i, { proven_paths: i % 3, score_7d_ago: i % 5 }));
    expect(principalFacts([...inputs].reverse())).toEqual(principalFacts(inputs));
  });
});
