import { describe, expect, it } from "vitest";
import { adv, input, LOCAL, match } from "./__fixtures__/rank.js";
import { cvss3Score, factsOf } from "./facts.js";

// facts per match, from named sources only.

describe("facts", () => {
  it("exploited: wild from KEV, public from refs, Inspector or EPSS >= 0.10", () => {
    const kev = adv({ exploitation: { kev: { added: "2026-01-01", ransomware: false }, refs: [] } });
    expect(factsOf(input({ advisory: kev }))).toMatchObject({ exploited: "wild", strength: "kev" });
    const ref = adv({ exploitation: { refs: [{ source: "metasploit", date: "2026-01-01" }] } });
    expect(factsOf(input({ advisory: ref }))).toMatchObject({ exploited: "public", strength: "public" });
    expect(factsOf(input({ inspector: { exploit_available: "YES", network_reachable: false } })).exploited).toBe(
      "public",
    );
    const epss = (score: number) => adv({ epss: { score, percentile: 900, date: "2026-01-01" } });
    expect(factsOf(input({ advisory: epss(100) }))).toMatchObject({ exploited: "public", strength: "epss" });
    expect(factsOf(input({ advisory: epss(99) })).exploited).toBe("none");
  });

  it("here needs a closed-list finding on the resource after the version ran", () => {
    const f = factsOf(
      input({ evidence: [{ source: "guardduty", type: "Backdoor:EC2/C&CActivity.B", at: "2026-03-05T00:00:00Z" }] }),
    );
    expect(f).toMatchObject({ exploited: "here", strength: "here" });
  });

  it("a Recon port probe, a baseline developer exec and a confirmed agent hypothesis are not exploitation", () => {
    const f = factsOf(
      input({
        evidence: [
          { source: "guardduty", type: "Recon:EC2/PortProbeUnprotectedPort", at: "2026-03-05T00:00:00Z" },
          { source: "exec", principal_in_baseline: true, at: "2026-03-05T00:00:00Z" },
        ],
        context: { agent: [{ confirmed: true, case: "k/1" }] },
      }),
    );
    expect(f.exploited).toBe("none");
    expect(f.here).toEqual([]);
  });

  it("exposure counts only for network-vector flaws, and unknown keeps its reason", () => {
    const lb = { complete: true as const, internet: ["load_balancer" as const] };
    expect(factsOf(input({ graph: lb })).exposure).toBe("internet");
    expect(factsOf(input({ graph: lb, advisory: adv({ cvss: { v3: LOCAL } }) })).exposure).toBe("inside");
    // No vector with impact takeover counts as network.
    expect(factsOf(input({ graph: lb, advisory: adv({ cvss: undefined, cwe: [78] }) })).exposure).toBe("internet");
    expect(factsOf(input({ graph: { complete: false, reason: "graph_incomplete" } }))).toMatchObject({
      exposure: "unknown",
      exposure_reason: "graph_incomplete",
    });
    expect(factsOf(input({ inspector: { exploit_available: "NO", network_reachable: true } })).exposure).toBe(
      "internet",
    );
    expect(factsOf(input({ running: "stopped", graph: lb })).exposure).toBe("not_running");
  });

  it("a function whose running version was not read is on the internet, with the reason beside it", () => {
    const graph = { complete: true as const, internet: ["public_api_stage" as const], version_unread: true as const };
    expect(factsOf(input({ graph }))).toMatchObject({ exposure: "internet", exposure_reason: "targets_unread" });
    // The note is about the path: nothing to say where the flaw is not reached over a network, or nothing runs.
    for (const f of [input({ graph, advisory: adv({ cvss: { v3: LOCAL } }) }), input({ graph, running: "stopped" })])
      expect(factsOf(f).exposure_reason).toBeUndefined();
  });

  it("power: admin or jewel paths, privileged workloads, data stores, little", () => {
    const p = (x: Partial<ReturnType<typeof input>["power"]>) =>
      factsOf(input({ power: { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false, ...x } })).power;
    expect(p({ admin_paths: 1 })).toBe("admin_or_jewel");
    expect(p({ jewels: 2 })).toBe("admin_or_jewel");
    expect(p({ privileged_workload: true })).toBe("admin_or_jewel");
    expect(p({ data_stores: 1 })).toBe("data");
    expect(p({})).toBe("little");
  });

  it("malicious evidence follows the match's basis", () => {
    expect(factsOf(input({ match: match({ basis: "malicious_artefact_hash" }) })).malicious).toBe("artefact");
    expect(factsOf(input({ match: match({ basis: "malicious_name_only", confidence: "name_only" }) })).malicious).toBe(
      "name_only",
    );
  });

  it("scores CVSS v3.1 base vectors by the specification", () => {
    expect(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")).toBe(10);
    expect(cvss3Score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")).toBe(7.8);
    expect(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")).toBe(6.1);
    expect(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toBe(0);
    expect(cvss3Score(undefined)).toBe(0);
  });
});
