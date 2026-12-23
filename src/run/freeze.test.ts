import { describe, expect, it } from "vitest";
import {
  aggregates,
  EID2,
  event,
  evidence,
  finding,
  H32B,
  PREV_RUN_ID,
  RUN_ID,
  SHA_A,
  SHA_B,
  T0,
  TID2,
} from "../model/__fixtures__/samples.js";
import { RunCheckpoint, SEAL_FIELDS } from "../model/checkpoint.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { chainHash, GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { isLateMetaFinding } from "../rules/index.js";
import { reportHash } from "../state/chain.js";
import { checkpointOf, computeSeal, type SealSubject, sealBreaches } from "./freeze.js";

// the freeze seal. Every input that decided the run's findings, and the findings, are hashed once after the rules step;
// any later difference other than late meta's own findings is a breach.

const HASHES = { config_hash: SHA_A, suppressions_hash: SHA_A, allowlists_hash: SHA_B };

function other(): Finding {
  const fp = fingerprintFor("V-008", 1, [EID2]);
  return {
    ...finding(),
    fingerprint: fp,
    finding_id: findingIdFor(fp),
    rule_id: "V-008",
    evidence: [{ ref: EID2, fields: ["material.x"], ahash_at_eval: SHA_B }],
  };
}

function lateMeta(): Finding {
  const fp = fingerprintFor("V-025", 1, ["LLM_UNAVAILABLE"]);
  return {
    ...finding(),
    fingerprint: fp,
    finding_id: findingIdFor(fp),
    rule_id: "V-025",
    facts: { code: "LLM_UNAVAILABLE" },
  };
}

function subject(): SealSubject {
  const ev2 = { ...evidence(), eid: EID2, ahash: SHA_B, resource: { ...evidence().resource, stable_id_h: H32B } };
  return {
    findings: [finding(), other()],
    evidence: [evidence(), ev2],
    events: [event(), { ...event(), tid: TID2 }],
    policy: { hashes: HASHES },
    baselines: { run_id: PREV_RUN_ID, aggregates: aggregates(), board: null, resolved: [] },
    graph: null,
  };
}

describe("the freeze seal", () => {
  it("is sealed after rules and does not depend on record order", () => {
    const s = subject();
    const seal = computeSeal(s);
    expect(seal.sealed_after).toBe("rules");
    expect(seal.findings_sha256).toBe(reportHash(s.findings));
    const shuffled = {
      ...s,
      findings: [...s.findings].reverse(),
      evidence: [...s.evidence].reverse(),
      events: [...s.events].reverse(),
    };
    expect(computeSeal(shuffled)).toEqual(seal);
    expect(sealBreaches(seal, shuffled, new Set())).toEqual([]);
  });

  // One edit per sealed input; each moves its own field and no other.
  const edits: [string, (s: SealSubject) => SealSubject, string][] = [
    ["a finding edited", (s) => ({ ...s, findings: [{ ...finding(), title: "other" }, other()] }), "findings_sha256"],
    ["a finding removed", (s) => ({ ...s, findings: [finding()] }), "findings_sha256"],
    [
      "a suppression applied",
      (s) => ({ ...s, policy: { ...s.policy, hashes: { ...HASHES, suppressions_hash: SHA_B } } }),
      "policy_sha256",
    ],
    [
      "the git policy",
      (s) => ({ ...s, policy: { ...s.policy, hashes: { ...HASHES, config_hash: SHA_B } } }),
      "policy_sha256",
    ],
    [
      "the aggregates read",
      (s) => ({ ...s, baselines: { ...s.baselines, aggregates: { ...aggregates(), warm_days: 13 } } }),
      "baselines_read_sha256",
    ],
    [
      "the revocation history read",
      (s) => ({ ...s, baselines: { ...s.baselines, revocations: [{ kind: "access_key", h: H32B, revoked_at: T0 }] } }),
      "baselines_read_sha256",
    ],
    [
      "the resolved index read",
      (s) => ({ ...s, baselines: { ...s.baselines, resolved: [{ fingerprint: SHA_A, resolved_at: T0 }] } }),
      "baselines_read_sha256",
    ],
    [
      "an event's content",
      (s) => ({ ...s, events: [{ ...event(), read_only: true }, s.events[1] ?? event()] }),
      "snapshot_sha256",
    ],
    [
      "an evidence vhash",
      (s) => ({ ...s, evidence: [{ ...evidence(), vhash: SHA_A }, s.evidence[1] ?? evidence()] }),
      "snapshot_sha256",
    ],
  ];
  for (const [what, edit, field] of edits) {
    it(`moves ${field} alone on ${what}`, () => {
      const s = subject();
      expect(sealBreaches(computeSeal(s), edit(s), new Set())).toEqual([field]);
    });
  }

  it("moves the event ids and the evidence ids on an added or re-hashed record", () => {
    const s = subject();
    const seal = computeSeal(s);
    expect(sealBreaches(seal, { ...s, events: [event()] }, new Set())).toEqual(["snapshot_sha256", "event_ids_sha256"]);
    expect(
      sealBreaches(seal, { ...s, evidence: [{ ...evidence(), ahash: SHA_B }, s.evidence[1] ?? evidence()] }, new Set()),
    ).toEqual(["snapshot_sha256", "evidence_sha256"]);
  });

  it("allows late meta's findings after the seal and nothing else", () => {
    const s = subject();
    const seal = computeSeal(s);
    expect(isLateMetaFinding(lateMeta())).toBe(true);
    expect(sealBreaches(seal, { ...s, findings: [...s.findings, lateMeta()] }, new Set())).toEqual([]);
    // A finding of any other rule is a breach, whatever its code.
    const disguised = { ...lateMeta(), rule_id: "V-004" };
    expect(sealBreaches(seal, { ...s, findings: [...s.findings, disguised] }, new Set())).toEqual(["findings_sha256"]);
    // Late meta cannot stand in for a sealed finding.
    const replaced = { ...lateMeta(), finding_id: finding().finding_id };
    expect(sealBreaches(seal, { ...s, findings: [replaced, other()] }, new Set())).toEqual(["findings_sha256"]);
  });

  it("holds a late-meta finding on the board at the seal to the seal", () => {
    const s = { ...subject(), findings: [finding(), lateMeta()] };
    const seal = computeSeal(s);
    const late = new Set([lateMeta().finding_id]);
    expect(sealBreaches(seal, s, late)).toEqual([]);
    expect(sealBreaches(seal, { ...s, findings: [finding()] }, late)).toEqual(["findings_sha256"]);
  });

  it("names every seal field in a fixed order", () => {
    expect(SEAL_FIELDS).toEqual([
      "findings_sha256",
      "policy_sha256",
      "graph_sha256",
      "baselines_read_sha256",
      "snapshot_sha256",
      "event_ids_sha256",
      "evidence_sha256",
    ]);
  });
});

describe("the rules-only checkpoint body", () => {
  it("holds the findings, fingerprints, subjects, inventory and the chain link over the sealed findings", () => {
    const s = subject();
    const seal = computeSeal(s);
    const prev = "d".repeat(64);
    const cp = RunCheckpoint.parse(
      checkpointOf({
        run_id: RUN_ID,
        instance_id: "wardensec",
        sealed_at: T0,
        prev_chain_hash: prev,
        seal,
        findings: [...s.findings].reverse(),
        evidence: s.evidence,
      }),
    );
    expect(cp.findings.map((f) => f.finding_id)).toEqual([...s.findings.map((f) => f.finding_id)].sort());
    expect(cp.report_hash).toBe(seal.findings_sha256);
    expect(cp.prev_chain_hash).toBe(prev);
    expect(cp.chain_hash).toBe(chainHash(prev, seal.findings_sha256, RUN_ID));
    const v008 = cp.fingerprints.find((f) => f.rule_id === "V-008");
    expect(v008).toEqual({
      finding_id: other().finding_id,
      rule_id: "V-008",
      fingerprint: other().fingerprint,
      subjects: [H32B],
      citations: [{ ref: EID2, ahash: SHA_B }],
    });
    // An event citation names no resource of its own.
    expect(cp.fingerprints.find((f) => f.rule_id === "V-004")?.subjects).toEqual([]);
    expect(Object.keys(cp.inventory).sort()).toEqual(s.evidence.map((r) => r.eid).sort());
    expect(cp.inventory[EID2]).toEqual({ kind: "iam.user", stable_id_h: H32B, ahash: SHA_B, vhash: SHA_B });
  });

  it("chains from genesis on a bootstrap run", () => {
    const s = subject();
    const seal = computeSeal(s);
    const cp = checkpointOf({
      run_id: RUN_ID,
      instance_id: "wardensec",
      sealed_at: T0,
      prev_chain_hash: null,
      seal,
      findings: s.findings,
      evidence: s.evidence,
    });
    expect(cp.prev_chain_hash).toBe(GENESIS_CHAIN_HASH);
  });
});
