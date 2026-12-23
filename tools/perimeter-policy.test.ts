import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { perimeterCheck, perimeterDocument } from "../src/verifier/actions/perimeter.js";
import { extractPolicyDocuments, findPolicyDoc, normalise, parseTemplate } from "./cfn.js";
import { evaluate, type Policy } from "./defend-iam.js";
import { ROOT } from "./policy-docs.js";

// WardensecPerimeter as the member-defend template renders it is exactly perimeterDocument(egress), the document the
// act checks before it attaches; and through the offline evaluator it refuses a role's credentials used outside where
// they belong while the workload keeps working: an instance credential from its own VPC and address, a call from the
// estate's egress and a call an AWS service makes are allowed; the same credential from another VPC, another address or
// the internet is refused. V-B12 checks the condition keys on real instance-profile, IRSA and Pod Identity sessions
// (cloud run).

const T = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-member-defend.yaml"), "utf8"));
const EGRESS = ["198.51.100.7/32", "203.0.113.10/32"];
const rendered = (egress: string[]): Policy =>
  normalise(findPolicyDoc(extractPolicyDocuments(T), "Perimeter"), {
    refs: { EstateEgressCidrs: egress },
    getAtts: {},
    conditions: { HasEgress: egress.length > 0 },
  }) as unknown as Policy;

const ROLE = "arn:aws:iam::444455556666:role/orders-api";
const ADMIN: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
const call = (context: Record<string, string>, egress = EGRESS) =>
  evaluate({ identity: [ADMIN, rendered(egress)] }, { principal: ROLE, action: "s3:GetObject", resource: "*", context })
    .verdict;

describe("WardensecPerimeter (member-defend)", () => {
  it("is exactly the document the act checks, for any egress set", () => {
    for (const egress of [EGRESS, [], ["192.0.2.1/32"]]) {
      expect(rendered(egress)).toEqual(perimeterDocument(egress));
      expect(perimeterCheck(JSON.stringify(rendered(egress)) as never, egress)).toBeNull();
    }
    expect(perimeterCheck(JSON.stringify(rendered(EGRESS)) as never, ["192.0.2.1/32"])).toBe("perimeter_stale");
  });

  it("lets the workload keep working: its own VPC and address, the estate's egress, an AWS service", () => {
    const instance = {
      "aws:ec2InstanceSourceVPC": "vpc-0a1b2c3d4e5f60718",
      "aws:ec2InstanceSourcePrivateIPv4": "10.0.1.15",
      "aws:SourceVpc": "vpc-0a1b2c3d4e5f60718",
      "aws:VpcSourceIp": "10.0.1.15",
      "aws:ViaAWSService": "false",
    };
    expect(call(instance)).toBe("allow");
    // A pod (IRSA or Pod Identity) carries no instance keys; through the NAT its address is the estate's.
    expect(call({ "aws:SourceIp": "198.51.100.7", "aws:ViaAWSService": "false" })).toBe("allow");
    // Through a VPC endpoint there is a source VPC and no public address.
    expect(
      call({ "aws:SourceVpc": "vpc-0a1b2c3d4e5f60718", "aws:VpcSourceIp": "10.0.2.9", "aws:ViaAWSService": "false" }),
    ).toBe("allow");
    expect(call({ "aws:SourceIp": "192.0.2.50", "aws:ViaAWSService": "true" })).toBe("allow");
  });

  it("refuses a stolen copy of the credentials: another VPC, another address, the internet", () => {
    const own = {
      "aws:ec2InstanceSourceVPC": "vpc-0a1b2c3d4e5f60718",
      "aws:ec2InstanceSourcePrivateIPv4": "10.0.1.15",
    };
    expect(
      call({
        ...own,
        "aws:SourceVpc": "vpc-0ffffffffffffffff",
        "aws:VpcSourceIp": "10.9.9.9",
        "aws:ViaAWSService": "false",
      }),
    ).toBe("explicit deny");
    expect(
      call({
        ...own,
        "aws:SourceVpc": "vpc-0a1b2c3d4e5f60718",
        "aws:VpcSourceIp": "10.0.1.99",
        "aws:ViaAWSService": "false",
      }),
    ).toBe("explicit deny");
    expect(call(own)).toBe("explicit deny");
    expect(call({ ...own, "aws:SourceVpc": own["aws:ec2InstanceSourceVPC"] })).toBe("explicit deny");
    expect(call({ ...own, "aws:VpcSourceIp": own["aws:ec2InstanceSourcePrivateIPv4"] })).toBe("explicit deny");
    expect(call({ ...own, "aws:SourceIp": "192.0.2.50", "aws:ViaAWSService": "false" })).toBe("explicit deny");
    expect(call({ "aws:SourceIp": "192.0.2.50", "aws:ViaAWSService": "false" })).toBe("explicit deny");
    // With no egress set the address statement is left out: only instance credentials are confined.
    expect(call({ "aws:SourceIp": "192.0.2.50", "aws:ViaAWSService": "false" }, [])).toBe("allow");
  });

  it("can only deny", () => {
    for (const egress of [EGRESS, []]) {
      for (const s of rendered(egress).Statement as unknown as { Effect: string; Action: string; Resource: string }[]) {
        expect([s.Effect, s.Action, s.Resource]).toEqual(["Deny", "*", "*"]);
      }
    }
  });
});
