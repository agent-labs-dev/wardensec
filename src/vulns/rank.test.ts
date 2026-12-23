import { describe, expect, it } from "vitest";
import { adv, facts, input, LOCAL, match } from "./__fixtures__/rank.js";
import { factsOf } from "./facts.js";
import { type Band, ROWS, rank, tableRow } from "./rank.js";

// One case per decision-table row and per confidence rule.

const C = { confidence: "confirmed" as const, basis: "ecosystem_advisory" as const };

describe("the decision table", () => {
  const cases: [string, Parameters<typeof tableRow>[0], Parameters<typeof tableRow>[1], Band][] = [
    ["F1_here", facts({ exploited: "here", running: "stopped" }), {}, "fix_now"],
    ["F2_wild_reach", facts({ exploited: "wild", exposure: "internet" }), {}, "fix_now"],
    [
      "F3_public_takeover_internet_admin",
      facts({ exploited: "public", impact: "takeover", exposure: "internet", power: "admin_or_jewel" }),
      {},
      "fix_now",
    ],
    ["F4_malicious_artefact", facts({ malicious: "artefact" }), {}, "fix_now"],
    ["W1_wild", facts({ exploited: "wild" }), {}, "this_week"],
    [
      "W2_public_takeover_reach",
      facts({ exploited: "public", impact: "takeover", power: "admin_or_jewel" }),
      {},
      "this_week",
    ],
    ["W3_eos_internet", facts({ exposure: "internet" }), { eos_no_fixes: true }, "this_week"],
    ["W4_malicious_name_only", facts({ malicious: "name_only", running: "stopped" }), {}, "this_week"],
    ["P1_public_or_takeover_internet", facts({ exploited: "public" }), {}, "plan"],
    ["P2_eos", facts({}), { eos_soon_or_past: true }, "plan"],
    ["P3_aws_update", facts({}), { aws_update_waiting: true }, "plan"],
    [
      "P4_not_running_wild_or_malicious",
      facts({ exploited: "wild", running: "stopped", exposure: "not_running" }),
      {},
      "plan",
    ],
    ["L_rest", facts({}), {}, "long_tail"],
  ];
  it("holds a case for every row, first row wins", () => {
    expect(cases.map((c) => c[0])).toEqual([...ROWS]);
    for (const [row, f, life, band] of cases) expect(tableRow(f, life)).toEqual({ band, row });
  });

  it("severity words follow the band and power", () => {
    expect(rank(facts({ exploited: "here", power: "admin_or_jewel" }), C).severity).toBe("critical");
    expect(rank(facts({ exploited: "here" }), C).severity).toBe("high");
    expect(rank(facts({ malicious: "artefact" }), C).severity).toBe("critical");
    expect(rank(facts({ exploited: "public" }), C).severity).toBe("medium");
    expect(rank(facts({}), C).severity).toBe("low");
    expect(rank(facts({ running: "stopped", exposure: "not_running" }), C).severity).toBe("info");
  });

  it("unknown exposure on a KEV item ranks as internet and is shown", () => {
    const r = rank(facts({ exploited: "wild", exposure: "unknown", exposure_reason: "graph_incomplete" }), C);
    expect(r).toMatchObject({ band: "fix_now", row: "F2_wild_reach", exposure_unknown: "graph_incomplete" });
    // Not wild: unknown is inside.
    expect(rank(facts({ exploited: "public", impact: "takeover", exposure: "unknown" }), C).band).toBe("plan");
  });

  it("a local-vector kernel flaw ranks on power, not exposure", () => {
    const kev = adv({
      cvss: { v3: LOCAL },
      exploitation: { kev: { added: "2026-01-01", ransomware: false }, refs: [] },
    });
    const lb = { complete: true as const, internet: ["load_balancer" as const] };
    const m = match({ target: "kernel", basis: "distro_kernel_advisory" });
    const exposed = factsOf(input({ match: m, advisory: kev, graph: lb }));
    expect(exposed.exposure).toBe("inside");
    expect(rank(exposed, m).band).toBe("this_week");
    const powerful = factsOf(
      input({
        match: m,
        advisory: kev,
        graph: lb,
        power: { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: true },
      }),
    );
    expect(rank(powerful, m).band).toBe("fix_now");
  });
});

describe("the confidence rule, applied once", () => {
  it("likely is one band lower unless wild or here", () => {
    const L = { confidence: "likely" as const, basis: "declared_image" as const };
    expect(rank(facts({ exploited: "public" }), L)).toMatchObject({ table_band: "plan", band: "long_tail" });
    expect(rank(facts({ exploited: "wild" }), L).band).toBe("this_week");
    expect(rank(facts({ exploited: "here" }), L).band).toBe("fix_now");
  });

  it("unconfirmed is at most Plan, or one band lower when wild and internet-exposed", () => {
    const U = { confidence: "unconfirmed" as const, basis: "owned_upstream_only" as const };
    expect(rank(facts({ exploited: "wild", power: "admin_or_jewel" }), U).band).toBe("plan");
    expect(rank(facts({ exploited: "wild", exposure: "internet" }), U).band).toBe("this_week");
    expect(rank(facts({}), U).band).toBe("long_tail");
  });

  it("an upstream-only distro kernel CVE stays at most Plan even with KEV and internet exposure", () => {
    const K = { confidence: "unconfirmed" as const, basis: "kernel_upstream_only" as const };
    expect(rank(facts({ exploited: "wild", exposure: "internet" }), K).band).toBe("plan");
    expect(rank(facts({ exploited: "here" }), K).band).toBe("plan");
  });

  it("name_only is This week", () => {
    const N = { confidence: "name_only" as const, basis: "malicious_name_only" as const };
    expect(rank(facts({ malicious: "name_only" }), N).band).toBe("this_week");
  });

  it("an exploited running item is never below This week apart from those caps", () => {
    for (const exposure of ["internet", "inside", "unknown"] as const) {
      for (const power of ["admin_or_jewel", "data", "little"] as const) {
        for (const exploited of ["wild", "here"] as const) {
          for (const confidence of ["confirmed", "likely"] as const) {
            const b = rank(facts({ exploited, exposure, power }), { confidence, basis: "ecosystem_advisory" }).band;
            expect(["fix_now", "this_week"]).toContain(b);
          }
        }
      }
    }
  });

  it("a confirmed agent hypothesis leaves the band unchanged", () => {
    const kev = adv({ exploitation: { kev: { added: "2026-01-01", ransomware: false }, refs: [] } });
    const without = rank(factsOf(input({ advisory: kev })), C);
    const withAgent = rank(
      factsOf(input({ advisory: kev, context: { agent: [{ confirmed: true, case: "k/9" }] } })),
      C,
    );
    expect(withAgent).toEqual(without);
  });
});
