import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import { EIP_IP, eipRecord, groupRecord, ingressRecord, NAT_IP, natRecord } from "../__fixtures__/V-021.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V021 } from "./V-021.js";

function run(evidence: EvidenceRecord[], over: Partial<Input> = {}): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, ...over })));
  const out = runEngine([V021], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const estate = () => [natRecord([NAT_IP]), eipRecord(EIP_IP), ingressRecord("signer", [`${EIP_IP}/32`])];
const declared = (cidrs: string[]) =>
  ({ policy: { policy: { network: { org_egress_cidrs: cidrs } } } }) as Partial<Input>;

describe("V-021 own egress the owner declared in Known good", () => {
  it("is graded Medium and names the declared ranges as the input that lowered it", () => {
    const [f, ...rest] = run(estate(), declared(["198.51.100.0/24"]));
    expect(rest).toEqual([]);
    expect(f?.facts).toMatchObject({ code: "OWN_EGRESS_TRUSTED", lowered_by: "declared_egress" });
    expect(f?.severity.assigned).toBe("medium");
  });

  it("stays High when the address is not inside a range the owner declared", () => {
    for (const over of [{}, declared(["192.0.2.0/24"])]) {
      const [f] = run(estate(), over);
      expect(f?.severity.assigned).toBe("high");
      expect(f?.facts.lowered_by).toBeUndefined();
    }
  });
});

describe("V-021 lowers only what the declaration covers", () => {
  const withRanges = (ranges: string[]) => [natRecord([NAT_IP]), eipRecord(EIP_IP), ingressRecord("signer", ranges)];
  const own = run(withRanges([`${EIP_IP}/32`]), declared(["198.51.100.0/24"]))[0];

  it("stays High when a wider range rides beside the declared host", () => {
    // The /16 holds the declared /24 and much more: not inside the declaration, so the allowlist is not proven own.
    const [f] = run(withRanges([`${EIP_IP}/32`, "198.51.0.0/16"]), declared(["198.51.100.0/24"]));
    expect(f?.facts).toMatchObject({ code: "OWN_EGRESS_TRUSTED", ranges: 2 });
    expect(f?.severity.assigned).toBe("high");
    expect(f?.facts.lowered_by).toBeUndefined();
  });

  it("stays High when an undeclared address rides beside the declared host, and lowers when a narrower range is inside", () => {
    const mixed = run(withRanges([`${EIP_IP}/32`, "10.20.0.0/16"]), declared(["198.51.100.0/24"]));
    expect(mixed.map((f) => [f.facts.code, f.severity.assigned])).toEqual([["OWN_EGRESS_TRUSTED", "high"]]);
    const inside = run(withRanges([`${EIP_IP}/32`, "198.51.100.128/25"]), declared(["198.51.100.0/24"]));
    expect(inside.map((f) => [f.facts.code, f.severity.assigned, f.facts.lowered_by])).toEqual([
      ["OWN_EGRESS_TRUSTED", "medium", "declared_egress"],
    ]);
    expect(own?.severity.assigned).toBe("medium");
  });

  it("keeps a security group's own-egress trust High: its source hosts travel hashed, so no declaration is tested", () => {
    const [f, ...rest] = run(
      [natRecord([NAT_IP]), groupRecord("signer", [`${NAT_IP}/32`])],
      declared(["198.51.100.0/24"]),
    );
    expect(rest).toEqual([]);
    expect(f?.facts).toMatchObject({ code: "OWN_EGRESS_TRUSTED", allowlist: "security_group" });
    expect(f?.severity.assigned).toBe("high");
    expect(f?.facts.lowered_by).toBeUndefined();
  });
});
