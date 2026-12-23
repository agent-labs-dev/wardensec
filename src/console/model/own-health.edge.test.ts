import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/finding.js";
import { edgeInterfacesOf } from "./own-health.js";

// What a run's record says sits beside the console's load balancer: its open interfaces only, the worst kind named first.

type Row = Pick<Finding, "rule_id" | "state" | "facts">;

const row = (subject: string, kind: string, state: Finding["state"] = "NEW", more: Finding["facts"] = {}): Row => ({
  rule_id: "V-025",
  state,
  facts: { code: "CONSOLE_EDGE_SUBNET", subject, eni_kind: kind, requester_managed: false, ...more },
});

describe("the interfaces a record names beside the load balancer", () => {
  it("counts only the open ones, and none when none is open", () => {
    expect(edgeInterfacesOf([row("eni-01", "instance", "RESOLVED"), row("eni-02", "lambda")])).toEqual({
      kind: "lambda",
      type: null,
      instance: null,
      count: 1,
    });
    expect(edgeInterfacesOf([row("eni-01", "instance", "RESOLVED")])).toBeNull();
  });

  it("names an instance's or an unknown interface before one a service runs, whatever their ids", () => {
    const named = edgeInterfacesOf([
      row("eni-01", "vpc_endpoint", "NEW", { interface_type: "interface" }),
      row("eni-02", "lambda", "PERSISTING", { interface_type: "lambda" }),
      row("eni-03", "described_lambda", "NEW", { interface_type: "interface" }),
      row("eni-04", "instance", "NEW", { interface_type: "interface", instance: "i-0e0e0e0e0e0e0e0e1" }),
    ]);
    expect(named).toEqual({ kind: "instance", type: "interface", instance: "i-0e0e0e0e0e0e0e0e1", count: 4 });
    const described = edgeInterfacesOf([row("eni-01", "lambda"), row("eni-02", "described_lambda")]);
    expect(described?.kind).toBe("described_lambda");
    const unknown = edgeInterfacesOf([row("eni-01", "described_vpc_endpoint"), row("eni-02", "other")]);
    expect(unknown?.kind).toBe("other");
  });
});
