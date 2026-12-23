import { describe, expect, it } from "vitest";
import { findingIdFor, fingerprintFor } from "../model/finding.js";
import type { DefendTarget } from "../verifier/parse.js";
import { type ContainFacts, containOptions, draftPlanRequest } from "./contain.js";
import { inManifest, PROOF_SCOPE, type ProofManifest, proofScopeCheck } from "./proof-scope.js";

// A Proof run never changes a real resource, so a plan Defend drafts from a finding the run's own principal caused may
// name only what the run's manifest lists. PROOF_SCOPE refuses any other target, before a plan request exists; a
// finding about anyone else is untouched.

const ACCOUNT = "444455556666";
const FOOTHOLD = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-r7k2m9qa-1`;
const REAL_ROLE = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
const EXECUTOR = `arn:aws:ec2:eu-central-1:${ACCOUNT}:instance/i-0fedcba9876543210`;
const REAL_INSTANCE = `arn:aws:ec2:eu-central-1:${ACCOUNT}:instance/i-0123456789abcdef0`;
const RUN_ENTRY = `arn:aws:eks:eu-central-1:${ACCOUNT}:access-entry/prod/role/${ACCOUNT}/foothold-r7k2m9qa-1/0a1b2c3d`;
const POD_UID = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9";

const role = (arn: string, unique_id: string): DefendTarget => ({
  cloud: "aws",
  account: ACCOUNT,
  region: "global",
  type: "iam.role",
  arn,
  unique_id,
});
const instance = (arn: string, id: string): DefendTarget => ({
  cloud: "aws",
  account: ACCOUNT,
  region: "eu-central-1",
  type: "ec2.instance",
  arn,
  instance_id: id,
});
const entry = (arn: string, principal_arn: string): DefendTarget => ({
  cloud: "aws",
  account: ACCOUNT,
  region: "eu-central-1",
  type: "eks.access_entry",
  arn,
  cluster: "prod",
  principal_arn,
});
const pod = (uid: string): DefendTarget => ({
  cloud: "k8s",
  cluster_arn: `arn:aws:eks:eu-central-1:${ACCOUNT}:cluster/prod`,
  kind: "Pod",
  namespace: "wardensec-proof",
  name: "attacker-1",
  uid,
});

const MANIFEST: ProofManifest = {
  run_id: "r7k2m9qa",
  aws_arns: [FOOTHOLD, EXECUTOR, RUN_ENTRY],
  k8s_uids: [POD_UID],
};

describe("proofScopeCheck", () => {
  it("passes only targets the run made, by exact identifier", () => {
    expect(inManifest(MANIFEST, role(FOOTHOLD, "AROAEXAMPLEFOOTHOLD01"))).toBe(true);
    expect(inManifest(MANIFEST, instance(EXECUTOR, "i-0fedcba9876543210"))).toBe(true);
    expect(inManifest(MANIFEST, entry(RUN_ENTRY, FOOTHOLD))).toBe(true);
    expect(inManifest(MANIFEST, pod(POD_UID))).toBe(true);
    expect(proofScopeCheck(MANIFEST, [role(FOOTHOLD, "AROAEXAMPLEFOOTHOLD01"), pod(POD_UID)])).toEqual({ ok: true });
    expect(proofScopeCheck(MANIFEST, [])).toEqual({ ok: true });
  });

  it("refuses any non-manifest target with PROOF_SCOPE, naming it", () => {
    const real = role(REAL_ROLE, "AROAEXAMPLEROLEID0001");
    expect(proofScopeCheck(MANIFEST, [role(FOOTHOLD, "AROAEXAMPLEFOOTHOLD01"), real])).toEqual({
      ok: false,
      code: PROOF_SCOPE,
      target: real,
    });
    const refused: DefendTarget[] = [
      real,
      instance(REAL_INSTANCE, "i-0123456789abcdef0"),
      // The run's own access entry, but naming a real principal: not the run's.
      entry(RUN_ENTRY, REAL_ROLE),
      // A real role inside the proof path but not in this run's manifest: names never decide, the manifest does.
      role(`arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-other00-1`, "AROAEXAMPLEOTHER0001"),
      // A prefix or a case change of a manifest ARN is another ARN.
      role(`${FOOTHOLD}x`, "AROAEXAMPLEFOOTHOLD01"),
      role(FOOTHOLD.toUpperCase(), "AROAEXAMPLEFOOTHOLD01"),
      pod("ffffffff-4f50-4617-8293-a4b5c6d7e8f9"),
      { cloud: "aws", account: ACCOUNT, region: "global", type: "iam.role" } as DefendTarget,
    ];
    for (const t of refused) {
      const v = proofScopeCheck(MANIFEST, [t]);
      expect(v.ok, JSON.stringify(t)).toBe(false);
      if (!v.ok) expect(v.code).toBe(PROOF_SCOPE);
    }
  });
});

describe("the Defend proposer under PROOF_SCOPE", () => {
  const FP = fingerprintFor("V-017a", 1, ["e_00000000000000a1"]);
  const FACTS: ContainFacts = {
    run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S",
    chain_hash: "1".repeat(64),
    checkpoint: "rules",
    finding_id: findingIdFor(FP),
    rule_id: "V-017a",
    title: "Instance-role credentials used away from their instance",
    fingerprint: FP,
    citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: "3".repeat(64) }],
    trail_events: [],
    targets: [
      role(FOOTHOLD, "AROAEXAMPLEFOOTHOLD01"),
      role(REAL_ROLE, "AROAEXAMPLEROLEID0001"),
      instance(REAL_INSTANCE, "i-0123456789abcdef0"),
    ],
  };

  it("offers everything for a finding outside any Proof run", () => {
    expect(containOptions(FACTS, "eks").map((o) => o.key)).toEqual([
      "contain_role.0",
      "contain_role.1",
      "isolate_instance.2",
    ]);
    expect(containOptions({ ...FACTS, proof: null }, "eks")).toHaveLength(3);
  });

  it("offers only options whose every target the run made, for a finding its own principal caused", () => {
    const opts = containOptions({ ...FACTS, proof: MANIFEST }, "eks");
    expect(opts.map((o) => o.key)).toEqual(["contain_role.0"]);
    for (const o of opts) for (const it of o.items) expect(inManifest(MANIFEST, it.target)).toBe(true);
    // A bundle that would reach a real resource drops the whole option: the instance's role is the run's, the
    // instance is not.
    const bundled = containOptions(
      {
        ...FACTS,
        proof: { ...MANIFEST, aws_arns: [...MANIFEST.aws_arns, REAL_INSTANCE] },
        targets: [instance(REAL_INSTANCE, "i-0123456789abcdef0"), role(REAL_ROLE, "AROAEXAMPLEROLEID0001")],
      },
      "eks",
    );
    expect(bundled).toEqual([]);
  });

  it("drafts no plan request naming a real target for such a finding, whoever hands it the option", () => {
    const realOption = containOptions(FACTS, "eks").find((o) => o.key === "contain_role.1");
    if (realOption === undefined) throw new Error("no option");
    const input = {
      hosting: "eks" as const,
      instance_id: "wardensec",
      created_ms: Date.UTC(2026, 9, 9, 12),
      actor_sub: "sub-a",
    };
    expect(draftPlanRequest({ ...input, facts: FACTS, option: realOption }).ok).toBe(true);
    expect(draftPlanRequest({ ...input, facts: { ...FACTS, proof: MANIFEST }, option: realOption })).toEqual({
      ok: false,
      code: "PLAN_OUT_OF_PROOF_SCOPE",
      field: null,
    });
    const own = containOptions({ ...FACTS, proof: MANIFEST }, "eks")[0];
    if (own === undefined) throw new Error("no option");
    expect(draftPlanRequest({ ...input, facts: { ...FACTS, proof: MANIFEST }, option: own }).ok).toBe(true);
  });
});
