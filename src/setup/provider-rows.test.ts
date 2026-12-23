import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import {
  BASE_PUBLIC_ZONE,
  capturedCreateRows,
  PROVIDER_CREATIONS,
  providerRows,
} from "./__fixtures__/provider-rows.js";
import {
  NETWORK_CREATION_EVIDENCE,
  NETWORK_CREATIONS,
  WORKLOAD_CREATION_EVIDENCE,
} from "./__fixtures__/runtime-rows.js";
import { ChangeSetOut, changeRows, unrepresentedChange } from "./changeset.js";
import { creationDifferences, templateResources } from "./template-intent.js";

it.each(Object.entries(PROVIDER_CREATIONS))("pairs every literal %s row with the shipped template", (stack, table) => {
  const file = stack === "wardensec-base-deploy" ? `${stack}-ecs` : stack;
  const template = parseTemplate(readFileSync(`infra/cloudformation/${file}.yaml`, "utf8"));
  const resources = template.Resources as Record<string, { Type: string }>;
  const rows = stack === "wardensec-base" ? [...table.rows, ...BASE_PUBLIC_ZONE.rows] : table.rows;
  expect(new Set(rows.map(([id]) => id)).size).toBe(rows.length);
  for (const [id, type] of rows) expect(resources[id]?.Type, id).toBe(type);
  expect(table.checkedAgainstAws).toBe(false);
});

it.each(["ecs", "eks"] as const)("includes a second signer sign-out route only for three ranges on %s", (hosting) => {
  const ranges = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
  for (const n of [0, 1, 2, 3]) {
    const rows = providerRows("wardensec-edge", { SignerIngressCidrs: ranges.slice(0, n).join(",") }, hosting);
    const names = rows.map((r) => r.logicalId);
    expect(names).toContain("SignerSignOutRule");
    expect(names.includes("SignerSignOutThirdRangeRule")).toBe(n === 3);
  }
});

it.each(["ecs", "eks"] as const)("matches the full A02 base approval in the %s provider fixture", (Hosting) => {
  const params = { Hosting, InstallerTrust: "role", OperatorRoles: "create" };
  const approved = templateResources(readFileSync("infra/cloudformation/wardensec-base.yaml"), params, {
    account: "111122223333",
    partition: "aws",
    region: "us-east-1",
  });
  const rows = providerRows("wardensec-base", params, Hosting);
  const page = ChangeSetOut.parse({ Changes: capturedCreateRows("wardensec-base", rows) });
  expect(unrepresentedChange(page)).toBeNull();
  expect(creationDifferences(approved, changeRows(page))).toEqual([]);
});

it("labels the compared A05e capture and the still-predicted workload inventory", () => {
  expect(NETWORK_CREATIONS).toHaveLength(49);
  expect(NETWORK_CREATION_EVIDENCE).toMatchObject({ checkedAgainstAws: false, captured: 46, predicted: 3 });
  expect(WORKLOAD_CREATION_EVIDENCE.checkedAgainstAws).toBe(false);
});

it("substitutes the unused-access analyzer only for an opted-in hub create", () => {
  const off = providerRows("wardensec-hub", {});
  const on = providerRows("wardensec-hub", { CreateUnusedAccessAnalyzer: "true" });
  const template = parseTemplate(readFileSync("infra/cloudformation/wardensec-hub.yaml", "utf8"));
  const resources = template.Resources as Record<string, { Type: string }>;
  expect(off.some(({ logicalId }) => logicalId === "UnusedAccessAnalyzer")).toBe(false);
  expect(on.filter(({ logicalId }) => logicalId === "UnusedAccessAnalyzer")).toEqual([
    { logicalId: "UnusedAccessAnalyzer", type: resources.UnusedAccessAnalyzer?.Type },
  ]);
});

it("compares EKS A05 additions with the same AWS row shape used on the ECS path", () => {
  const approved = [
    { logicalId: "NodeGroup", type: "AWS::EKS::Nodegroup" },
    { logicalId: "PodIdentityAgent", type: "AWS::EKS::Addon" },
    { logicalId: "DefendAccessEntry", type: "AWS::EKS::AccessEntry" },
  ];
  const template = parseTemplate(readFileSync("infra/cloudformation/wardensec-cluster.yaml", "utf8"));
  const resources = template.Resources as Record<string, { Type: string }>;
  for (const { logicalId, type } of approved) expect(resources[logicalId]?.Type).toBe(type);
  const page = ChangeSetOut.parse({
    Changes: approved.map(({ logicalId, type }) => ({
      Type: "Resource",
      ResourceChange: { Action: "Add", LogicalResourceId: logicalId, ResourceType: type, Scope: [], Details: [] },
    })),
  });
  expect(unrepresentedChange(page)).toBeNull();
  expect(creationDifferences(approved, changeRows(page))).toEqual([]);
});
