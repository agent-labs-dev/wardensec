import { describe, expect, it, vi } from "vitest";
import type { SecurityGroupRule } from "../awslite/svc/ec2.js";
import { customerGroupReferences, type PrivateApiPath, readPrivateApiRules } from "./eks-network-approval.js";

const API = "sg-00000000000000001";
const NODE = "sg-00000000000000002";
const HANDS = "sg-00000000000000003";
const VERIFIER = "sg-00000000000000004";
const OWNER = "123456789012";
const rule = (source: string, id = 1): SecurityGroupRule => ({
  ruleId: `sgr-${String(id).padStart(17, "0")}`,
  groupId: API,
  isEgress: false,
  ipProtocol: "tcp",
  fromPort: 443,
  toPort: 443,
  cidrIpv4: null,
  cidrIpv6: null,
  prefixListId: null,
  referencedGroupId: source,
});
const paths: PrivateApiPath[] = [
  { caller: "node", source: NODE, destination: API, owner: OWNER },
  { caller: "hands", source: HANDS, destination: API, owner: OWNER },
  { caller: "verifier", source: VERIFIER, destination: API, owner: OWNER },
];
const reader = (items: SecurityGroupRule[]) => ({
  describeSecurityGroupRules: vi.fn((_groupId: string, token: string | null) =>
    Promise.resolve(token === null ? { items: [], next: "more" } : { items, next: null }),
  ),
});

describe("administrator's embedded EKS network check", () => {
  it("captures a separate physical rule for each caller and reads each endpoint group once", async () => {
    const admin = reader(paths.map((path, index) => rule(path.source, index + 1)));
    const proof = await readPrivateApiRules(admin, paths);
    expect(proof.missing).toEqual([]);
    expect(proof.rules).toEqual(
      paths.map((path, index) => ({
        ...path,
        ruleId: rule(path.source, index + 1).ruleId,
        direction: "ingress",
        protocol: "tcp",
        port: 443,
      })),
    );
    expect(admin.describeSecurityGroupRules.mock.calls).toEqual([
      [API, null],
      [API, "more"],
    ]);
  });

  it.each(paths)("holds $caller when its own rule is missing", async (missing) => {
    const admin = reader(paths.filter((path) => path !== missing).map((path, i) => rule(path.source, i + 1)));
    expect((await readPrivateApiRules(admin, paths)).missing).toEqual([missing]);
  });

  it.each([
    { referencedGroupId: HANDS },
    { referencedGroupId: null, cidrIpv4: "10.0.0.0/16" },
    { fromPort: 1 },
    { ipProtocol: "-1" },
    { isEgress: true },
  ])("refuses an inexact node rule: %j", async (change) => {
    const admin = reader([{ ...rule(NODE), ...change }]);
    expect(await readPrivateApiRules(admin, paths.slice(0, 1))).toEqual({ rules: [], missing: [paths[0]] });
  });

  it("refuses a partial listing", async () => {
    const admin = reader([rule(NODE)]);
    admin.describeSecurityGroupRules.mockRejectedValueOnce(new Error("AccessDenied"));
    await expect(readPrivateApiRules(admin, paths)).rejects.toThrow("AccessDenied");
  });

  it("names the customer's surviving references by rule ID", () => {
    const own = new Set([NODE, HANDS]);
    const ingress = rule(NODE);
    const egress = { ...rule(HANDS, 2), isEgress: true };
    expect(customerGroupReferences([ingress, egress, { ...rule(NODE, 3), groupId: HANDS }], own)).toEqual([
      ingress,
      egress,
    ]);
  });
});
