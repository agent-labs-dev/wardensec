import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { readEvidence, readTarget } from "../parse.js";
import { actBody } from "../testing/judge.js";
import { evidenceHolds, type RunEvidence, subjectIdsOf, targetIsSubject } from "./evidence.js";

// The cited run holds the finding with its fingerprint and subjects, or the act is `bad_evidence`; a target is a
// subject only by an AWS-written identifier.

type O = Record<string, Json>;
const item = (actBody().plan as O).items as O[];
const TARGET = readTarget(item[0]?.target);
const EVIDENCE = readEvidence(actBody().evidence);
const ev = EVIDENCE as O;

const RUN: RunEvidence = {
  run_id: String(ev.run_id),
  checkpoint: "rules",
  chain_hash: String(ev.chain_hash),
  findings: new Map([
    [
      String(ev.fingerprint),
      {
        finding_id: String(ev.finding_id),
        rule_id: String(ev.rule_id),
        subjects: [...(ev.subjects as string[]), "AROAEXAMPLEOTHER0001"],
      },
    ],
  ]),
};

describe("evidenceHolds", () => {
  it("holds when the cited run has the finding, its fingerprint, and every cited subject", () => {
    expect(evidenceHolds(EVIDENCE, RUN)).toBeNull();
  });

  it("refuses a missing run, another chain, another checkpoint, an unknown fingerprint, or a finding mismatch", () => {
    expect(evidenceHolds(EVIDENCE, null)).toBe("bad_evidence");
    expect(evidenceHolds(EVIDENCE, { ...RUN, run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2T" })).toBe("bad_evidence");
    expect(evidenceHolds(EVIDENCE, { ...RUN, chain_hash: "9".repeat(64) })).toBe("bad_evidence");
    expect(evidenceHolds(EVIDENCE, { ...RUN, checkpoint: "manifest" })).toBe("bad_evidence");
    expect(evidenceHolds(EVIDENCE, { ...RUN, findings: new Map() })).toBe("bad_evidence");
    const f = RUN.findings.get(String(ev.fingerprint));
    if (f === undefined) throw new Error("fixture");
    for (const g of [
      { ...f, finding_id: "f/9Fq9xYz2Ab" },
      { ...f, rule_id: "V-001" },
      { ...f, subjects: ["arn:aws:iam::444455556666:role/someone-else"] },
    ]) {
      expect(evidenceHolds(EVIDENCE, { ...RUN, findings: new Map([[String(ev.fingerprint), g]]) })).toBe(
        "bad_evidence",
      );
    }
  });

  it("has nothing to link for a keeper statement", () => {
    expect(evidenceHolds(readEvidence({ kind: "keeper_statement", statement: "I saw it." }), null)).toBeNull();
  });
});

describe("targetIsSubject", () => {
  it("matches a role by its ARN or its unique id, never by a look-alike", () => {
    expect(targetIsSubject(TARGET, EVIDENCE)).toBe(true);
    const byId = readEvidence({ ...ev, subjects: ["AROAEXAMPLEROLEID0001"] });
    expect(targetIsSubject(TARGET, byId)).toBe(true);
    for (const s of ["arn:aws:iam::444455556666:role/CI-Deployer", "ci-deployer", "AROAEXAMPLEROLEID0002"]) {
      expect(targetIsSubject(TARGET, readEvidence({ ...ev, subjects: [s] }))).toBe(false);
    }
    expect(targetIsSubject(TARGET, readEvidence({ kind: "keeper_statement", statement: "x" }))).toBe(false);
  });

  it("names each target type's identifiers", () => {
    const key = readTarget({
      cloud: "aws",
      account: "444455556666",
      region: "global",
      type: "iam.access_key",
      arn: "arn:aws:iam::444455556666:user/build",
      unique_id: "AIDAEXAMPLEUSERID0001",
      key_id: "AKIAEXAMPLEKEY000001",
    });
    expect(subjectIdsOf(key)).toEqual([
      "arn:aws:iam::444455556666:user/build",
      "AIDAEXAMPLEUSERID0001",
      "AKIAEXAMPLEKEY000001",
    ]);
    const pod = readTarget({
      cloud: "k8s",
      cluster_arn: "arn:aws:eks:eu-central-1:444455556666:cluster/prod",
      kind: "Pod",
      namespace: "shop",
      name: "web-1",
      uid: "6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50",
    });
    expect(subjectIdsOf(pod)).toEqual(["6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50"]);
  });
});
