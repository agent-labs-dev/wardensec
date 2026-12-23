import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { recordingAws } from "./__fixtures__/verified.js";
import {
  costWordsIssues,
  ENABLE_OPTION_IDS,
  enablePrice,
  HUB_ENDPOINT_SERVICES,
  PRICES,
  readAnalyzerPrincipals,
} from "./cost.js";

const ROOT = join(import.meta.dirname, "..", "..");
const template = (name: string) =>
  parseTemplate(readFileSync(join(ROOT, "infra/cloudformation", `wardensec-${name}.yaml`), "utf8"));
const resources = (name: string) =>
  Object.values(
    template(name).Resources as Record<
      string,
      { Type: string; Condition?: string; Properties?: Record<string, unknown> }
    >,
  );

describe("setup's pricing inputs", () => {
  it("knows every interface endpoint the hub creates for setup's private DNS check", () => {
    const services = resources("hub")
      .filter((r) => r.Type === "AWS::EC2::VPCEndpoint" && r.Properties?.VpcEndpointType === "Interface")
      .map((r) => {
        const name = r.Properties?.ServiceName as string | { "Fn::Sub": string };
        return (typeof name === "string" ? name : name["Fn::Sub"]).split(".").at(-1);
      });
    // The legacy endpoint and the signed endpoint use the same service. Neither is part of setup's base DNS check.
    expect(services.filter((service) => service === "bedrock-runtime")).toHaveLength(2);
    expect(services.filter((service) => service !== "bedrock-runtime").sort()).toEqual(
      [...HUB_ENDPOINT_SERVICES].sort(),
    );
  });

  it("names the price source, region and date", () => {
    expect(PRICES.source).toMatch(/list prices, us-east-1, schedule generated \d{4}-\d{2}-\d{2}/);
  });

  it("counts distinct roles and users from complete paged listings", async () => {
    const aws = recordingAws({
      "iam:ListRoles": ({ Marker }) =>
        Marker === undefined
          ? { Roles: [{ RoleId: "role-one" }], IsTruncated: true, Marker: "roles-page" }
          : { Roles: [{ RoleId: "role-one" }, { RoleId: "role-two" }] },
      "iam:ListUsers": ({ Marker }) =>
        Marker === undefined ? { Users: [], IsTruncated: true, Marker: "users-page" } : { Users: [{ UserId: "user" }] },
    });
    expect(await readAnalyzerPrincipals(aws)).toEqual({ roles: 2, users: 1 });
  });

  it("never prices a truncated or denied principal listing as a complete count", async () => {
    const aws = recordingAws({
      "iam:ListRoles": () => ({ Roles: [{ RoleId: "role" }], IsTruncated: true }),
      "iam:ListUsers": () => ({ Users: [] }),
    });
    expect(await readAnalyzerPrincipals(aws)).toBeUndefined();
    expect(await readAnalyzerPrincipals(recordingAws({}))).toBeUndefined();
  });

  it("rejects claims that running Warden is costless", () => {
    expect(costWordsIssues("Running it is free.")).toEqual(['"free"']);
    expect(costWordsIssues("There is no cost and nothing to pay.")).toEqual(['"no cost"', '"nothing to pay"']);
    expect(costWordsIssues("No-cost to run.")).toEqual(['"no cost"']);
  });
});

// 6.4: the vulnerability scanner's option prices are in the one table, the cost card reaches them, and what to enable
// is priced from them.
describe("what to enable in AWS", () => {
  it("holds Inspector, extended support and the pull-through storage prices in the one table", () => {
    expect([
      PRICES.inspectorEc2InstanceMonth,
      PRICES.inspectorEcrImageFirstScan,
      PRICES.inspectorEcrImageRescan,
      PRICES.inspectorLambdaFunctionMonth,
      PRICES.inspectorLambdaCodeFunctionMonth,
      PRICES.eksStandardSupportHour,
      PRICES.eksExtendedSupportHour,
      PRICES.ecrStorageGbMonth,
    ]).toEqual([1.26, 0.09, 0.01, 0.3, 0.9, 0.1, 0.6, 0.1]);
  });

  it("prices an option from them, and a cost line never calls running Warden free", () => {
    expect(enablePrice("inspector_ecr", 214).first).toBeCloseTo(19.26);
    expect(enablePrice("inspector_ec2", 1).monthly).toBe(1.26);
    expect(ENABLE_OPTION_IDS).toContain("pull_through");
    for (const o of ENABLE_OPTION_IDS) {
      const p = enablePrice(o, 7);
      expect(p.first === null || p.first >= 0, o).toBe(true);
      expect(p.monthly === null || p.monthly >= 0, o).toBe(true);
    }
  });
});
