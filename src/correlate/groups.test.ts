import { describe, expect, it } from "vitest";
import { searchPaths as graphSearch } from "../graph/search.js";
import { finding } from "../model/__fixtures__/samples.js";
import { CandidateGroup, type Finding, findingIdFor, fingerprintFor } from "../model/index.js";
import { event, KEY_H, KEY_H2, PRINCIPAL_H, PRINCIPAL_H2 } from "../rules/__fixtures__/estate.js";
import { searchPaths } from "./graph.js";
import { assignGroups, buildGroups, type CorrelateInput } from "./groups.js";

const WINDOW: [string, string] = ["2026-09-07T05:45:00Z", "2026-09-08T05:45:00Z"];

function f(ruleId: string, key: string, tids: string[]): Finding {
  const fingerprint = fingerprintFor(ruleId, 1, [key]);
  return {
    ...finding(),
    rule_id: ruleId,
    fingerprint,
    finding_id: findingIdFor(fingerprint),
    evidence: tids.map((tid) => ({ ref: tid, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts: {},
  };
}

function chainInput(): CorrelateInput {
  const mint = event({
    name: "CreateAccessKey",
    time: "2026-09-08T03:12:00Z",
    principal_h: PRINCIPAL_H,
    response_key_h: KEY_H,
  });
  const recon = event({
    name: "ListSecrets",
    time: "2026-09-08T03:20:00Z",
    principal_h: PRINCIPAL_H2,
    access_key_h: KEY_H,
    source: "secretsmanager.amazonaws.com",
  });
  const pull = event({
    name: "GetDownloadUrlForLayer",
    time: "2026-09-08T04:01:00Z",
    principal_h: PRINCIPAL_H2,
    access_key_h: KEY_H,
    source: "ecr.amazonaws.com",
  });
  const unrelated = event({
    name: "ConsoleLogin",
    time: "2026-09-08T01:00:00Z",
    principal_h: "77777777777777777777777777777777",
    access_key_h: KEY_H2,
  });
  return {
    findings: [f("V-004", "burst", [mint.tid]), f("V-018", "recon", [recon.tid]), f("V-023", "pull", [pull.tid])],
    events: [pull, unrelated, mint, recon],
    evidence: [],
    revocations: [],
    window: WINDOW,
  };
}

describe("candidate groups", () => {
  it("links a mint to every later event by the minted key, time-ordered", () => {
    const input = chainInput();
    const out = buildGroups(input);
    const lineage = out.groups.find((g) => g.key.kind === "credential_lineage");
    expect(lineage).toBeDefined();
    expect(lineage?.gid).toBe("g-01");
    expect(lineage?.fids).toEqual([...input.findings.map((x) => x.finding_id)].sort());
    expect(lineage?.chain.map((c) => c.order)).toEqual([0, 1, 2]);
    const times = lineage?.tids.map((t) => input.events.find((e) => e.tid === t)?.time);
    expect(times).toEqual(["2026-09-08T03:12:00Z", "2026-09-08T03:20:00Z", "2026-09-08T04:01:00Z"]);
    expect(lineage?.window).toEqual(["2026-09-08T03:12:00Z", "2026-09-08T04:01:00Z"]);
    expect(out.groups.every((g) => CandidateGroup.safeParse(g).success)).toBe(true);
    expect(out.degraded).toBeNull();
  });

  it("is deterministic under input reordering", () => {
    const input = chainInput();
    const a = buildGroups(input);
    const shuffled: CorrelateInput = {
      ...input,
      findings: [...input.findings].reverse(),
      events: [...input.events].sort((x, y) => (x.tid < y.tid ? 1 : -1)),
    };
    const b = buildGroups(shuffled);
    expect(b.groups).toEqual(a.groups);
    expect([...b.assignments.entries()]).toEqual([...a.assignments.entries()]);
  });

  it("emits no group for a lone finding with a lone event", () => {
    const e = event({ name: "CreateUser" });
    const out = buildGroups({
      findings: [f("V-003", "u", [e.tid])],
      events: [e],
      evidence: [],
      revocations: [],
      window: WINDOW,
    });
    expect(out.groups).toEqual([]);
  });

  it("keys a re-mint after a revocation as post_revocation", () => {
    const revokedAt = "2026-09-01T00:00:00Z";
    const mint = event({
      name: "CreateAccessKey",
      time: "2026-09-08T02:00:00Z",
      principal_h: PRINCIPAL_H,
      response_key_h: KEY_H,
    });
    const use = event({
      name: "GetCallerIdentity",
      time: "2026-09-08T02:05:00Z",
      principal_h: PRINCIPAL_H,
      source: "sts.amazonaws.com",
    });
    const out = buildGroups({
      findings: [f("V-016", "remint", [mint.tid])],
      events: [mint, use],
      evidence: [],
      revocations: [{ h: PRINCIPAL_H, revoked_at: revokedAt }],
      window: WINDOW,
    });
    expect(out.groups.map((g) => g.key.kind)).toContain("post_revocation");
  });

  it("degrades, never fails, over budget and assigns each finding to its first group", () => {
    const input = chainInput();
    const out = buildGroups({ ...input, budget: { max_groups: 1 } });
    expect(out.degraded).toBe("GRAPH_BUDGET");
    expect(out.groups).toHaveLength(1);
    const assigned = assignGroups(input.findings, out.assignments);
    expect(assigned.every((x) => x.group_id === "g-01")).toBe(true);
  });
});

describe("graph (P2)", () => {
  // This address is a re-export of src/graph.
  it("is the attack-path graph's old address, re-exporting src/graph", () => {
    expect(searchPaths).toBe(graphSearch);
  });
});
