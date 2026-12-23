import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { baseInput, healthyReceipts, OTHER_ACCOUNT, receipt } from "../__fixtures__/estate.js";
import {
  EIP_IP,
  eipRecord,
  groupRecord,
  inAccount,
  ingressRecord,
  lbRecord,
  NAT_IP,
  natRecord,
  ORG_POLICY,
  ownEgressEstate,
  quietEstate,
  VENDOR_IPS,
  v021Fixtures,
  vendorEstate,
} from "../__fixtures__/V-021.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V021 } from "./V-021.js";

function run(evidence: EvidenceRecord[], over: Partial<Input> = {}): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, ...over })));
  const out = runEngine([V021], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const host = (ip: string): string => `${ip}/32`;

describe("V-021 own egress trusted", () => {
  it("a security group admitting the NAT gateway's address is HIGH, citing the group and the gateway", () => {
    const [nat, , group] = ownEgressEstate() as [EvidenceRecord, EvidenceRecord, EvidenceRecord, EvidenceRecord];
    const fs = run([nat, group]);
    expect(fs).toHaveLength(1);
    const f = fs[0] as Finding;
    expect(f.title).toBe(TITLES.OWN_EGRESS_TRUSTED);
    expect(f.facts).toMatchObject({
      code: "OWN_EGRESS_TRUSTED",
      allowlist: "security_group",
      own_egress_ranges: 1,
      ranges: 2,
    });
    expect(f.severity.floor).toBe("high");
    expect(f.evidence.map((c) => c.ref)).toEqual([group.eid, nat.eid]);
    expect(f.region).toBe("us-east-1");
    expect(f.mode).toBe("state");
  });

  it("an ingress or a load balancer admitting an Elastic IP of the environment is the same check, on the cluster", () => {
    const fs = run([eipRecord(EIP_IP), ingressRecord("signer", [host(EIP_IP)]), lbRecord("api", [host(EIP_IP)])]);
    expect(fs.map((f) => f.facts.allowlist).sort()).toEqual(["ingress", "load_balancer"]);
    for (const f of fs) expect(f.cluster).toBeDefined();
    // An estate's own address is never also a third party.
    expect(fs.every((f) => f.facts.code === "OWN_EGRESS_TRUSTED")).toBe(true);
  });

  it("joins across the environment's accounts: a workload allowlist admitting the central network account's NAT", () => {
    const nat = inAccount(natRecord([NAT_IP]), OTHER_ACCOUNT);
    const eip = inAccount(eipRecord(EIP_IP), OTHER_ACCOUNT);
    const group = groupRecord("g", [host(NAT_IP)]);
    const ingress = ingressRecord("signer", [host(EIP_IP)]);
    const fs = run([nat, eip, group, ingress], {
      receipts: [...healthyReceipts(), receipt("ec2", { account: OTHER_ACCOUNT })],
    });
    // The estate's own NAT is never called a third party, whichever account holds it.
    expect(fs.map((f) => [f.facts.code, f.facts.allowlist]).sort()).toEqual([
      ["OWN_EGRESS_TRUSTED", "ingress"],
      ["OWN_EGRESS_TRUSTED", "security_group"],
    ]);
    const sg = fs.find((f) => f.facts.allowlist === "security_group");
    expect(sg?.account).toBe(group.source.account);
    expect(sg?.evidence.map((c) => c.ref)).toEqual([group.eid, nat.eid]);
    expect(fs.find((f) => f.facts.allowlist === "ingress")?.evidence.map((c) => c.ref)).toEqual([ingress.eid, eip.eid]);
  });

  it("joins only to live gateways and only on a host range", () => {
    expect(run([natRecord([NAT_IP], "deleted"), groupRecord("g", [host(NAT_IP)])])).toEqual([]);
    expect(run([groupRecord("g", [host(NAT_IP)])])).toEqual([]);
    // A wider range that happens to contain the address is not a pin on it: only a host range joins.
    expect(run([natRecord([NAT_IP]), groupRecord("g", ["198.51.100.0/24"])])).toEqual([]);
  });

  it("an allowlist new since the baseline is reported in diff mode, under the same fingerprint", () => {
    const nat = natRecord([NAT_IP]);
    const group = groupRecord("g", [host(NAT_IP)]);
    const state = run([nat, group])[0] as Finding;
    const diff = run([nat, group], { changes: [{ eid: group.eid, kind: "NEW", changed_paths: [] }] })[0] as Finding;
    expect(diff.mode).toBe("diff");
    expect(diff.fingerprint).toBe(state.fingerprint);
    expect(V021.fingerprint(diff)).toBe(diff.fingerprint);
  });
});

describe("V-021 third parties pinned by address", () => {
  it("a load balancer and an ingress that pin vendor addresses are HIGH and counted", () => {
    const fs = run(vendorEstate());
    expect(fs.map((f) => f.facts.code)).toEqual(["PINNED_THIRD_PARTY", "PINNED_THIRD_PARTY"]);
    expect(fs.find((f) => f.facts.allowlist === "load_balancer")?.facts).toMatchObject({ pinned_hosts: 2, ranges: 2 });
    expect(fs.find((f) => f.facts.allowlist === "ingress")?.title).toBe(TITLES.PINNED_THIRD_PARTY);
    expect(fs.every((f) => f.exposure.external_principal)).toBe(true);
  });

  it("the organization's declared egress, private addresses, wide ranges and non-LB services are not third parties", () => {
    expect(run(quietEstate(), { policy: { policy: ORG_POLICY } } as Partial<Input>)).toEqual([]);
    // Without the declared range the office address is somebody's pinned address like any other.
    const fs = run(quietEstate());
    expect(fs).toHaveLength(1);
    expect(fs[0]?.facts).toMatchObject({ code: "PINNED_THIRD_PARTY", pinned_hosts: 1, ranges: 3 });
  });

  it("an allowlist with both an own address and a vendor's yields both checks", () => {
    const fs = run([natRecord([NAT_IP]), lbRecord("mixed", [host(NAT_IP), host(VENDOR_IPS[0] ?? "")])]);
    expect(fs.map((f) => f.facts.code).sort()).toEqual(["OWN_EGRESS_TRUSTED", "PINNED_THIRD_PARTY"]);
    expect(new Set(fs.map((f) => f.fingerprint)).size).toBe(2);
  });
});

describe("V-021 contract", () => {
  it("is registered and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-021");
    expect(ruleContractViolations(V021)).toEqual([]);
    expect(catalogMismatches(V021, catalogEntry(loadCatalog(), "V-021"))).toEqual([]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V021.fixtures.positive, ...V021.fixtures.negative, ...V021.fixtures.empty].sort();
    const scenarios = v021Fixtures();
    expect(scenarios.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of scenarios) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V021, loaded).failures).toEqual([]);
    }
  });
});
