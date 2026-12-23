import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../src/release/canon.js";
import { type CfnObject, evaluateConditions, normalise } from "../src/release/cfn-values.js";
import { renderStack } from "./stack-render.js";

const template = parseTemplateStrict(
  readFileSync(new URL("../infra/cloudformation/wardensec-defend.yaml", import.meta.url)),
) as CfnObject;

describe("the prepared Defend stack", () => {
  it.each(["eks", "ecs"])("prepares the private path without compute, STS or S3 access on %s", (Hosting) => {
    const references = {
      refs: {
        DeploymentStage: "prepare",
        Hosting,
        OrgId: "",
        ReserveConcurrency: "no",
        ClusterSubnetCidr2: "",
        ClusterSubnetCidr3: "",
        ClusterSubnetCidr4: "",
        ClusterRouteTable2: "",
        ClusterRouteTable3: "",
        ClusterRouteTable4: "",
      },
      getAtts: {},
      pseudo: {},
    };
    const conditions = evaluateConditions(template, references);
    const resources = Object.entries(template.Resources as CfnObject).filter(([, raw]) => {
      const resource = raw as CfnObject;
      return typeof resource.Condition !== "string" || conditions[resource.Condition] === true;
    });
    expect(resources.map(([name]) => name).sort()).toEqual([
      ...(Hosting === "eks" ? ["ClusterRoute1"] : []),
      "DefendVpc",
      ...(Hosting === "eks" ? ["HubPeering"] : []),
      "NatAddress",
      "PrivateRouteTable",
      "PrivateSubnetA",
      ...(Hosting === "eks" ? ["PrivateSubnetARoutes", "PrivateSubnetB", "PrivateSubnetBRoutes", "ReturnRoute1"] : []),
      "S3Endpoint",
      "StsEndpoint",
      "StsEndpointSecurityGroup",
      "VerifierSecurityGroup",
    ]);
    for (const [key, name] of [
      ["HubPeeringId", "HubPeering"],
      ["VerifierSubnetIds", "PrivateSubnetB"],
    ] as const) {
      const output = (template.Outputs as CfnObject)[key] as CfnObject;
      expect(conditions[String(output.Condition)]).toBe(Hosting === "eks");
      expect(JSON.stringify(output.Value)).toContain(name);
    }
    for (const [id, action] of [
      ["StsEndpoint", "sts:*"],
      ["S3Endpoint", "s3:*"],
    ] as const) {
      const endpoint = resources.find(([name]) => name === id)?.[1] as CfnObject;
      const policy = (endpoint.Properties as CfnObject).PolicyDocument ?? null;
      expect(normalise(policy, { ...references, conditions })).toEqual({
        Version: "2012-10-17",
        Statement: [{ Effect: "Deny", Principal: "*", Action: action, Resource: "*" }],
      });
    }
    expect((template.Outputs as CfnObject).DefendS3Vpce).toEqual({
      Description: expect.any(String),
      Value: { Ref: "S3Endpoint" },
    });
  });
});

describe.each(["prepare", "active"])("%s dependency graph", (DeploymentStage) => {
  it.each(["ecs", "eks"])("resolves every live resource and output on %s", (Hosting) => {
    const optional = [
      "ClusterSubnetCidr2",
      "ClusterSubnetCidr3",
      "ClusterSubnetCidr4",
      "ClusterRouteTable2",
      "ClusterRouteTable3",
      "ClusterRouteTable4",
      "OrgId",
      "ReserveConcurrency",
    ];
    const missing = new Set<string>();
    const graph = template.Resources as CfnObject;
    expect((graph.NatGateway as CfnObject).DependsOn).toBe("InternetGatewayAttachment");
    for (let mask = 0; mask < 2 ** optional.length; mask++) {
      const params = Object.fromEntries(optional.map((name, i) => [name, mask & (1 << i) ? "yes" : ""]));
      const { resources, outputs } = renderStack(template, { Hosting, DeploymentStage, ...params }, {});
      const visit = (owner: string, v: unknown) => {
        if (!v || typeof v !== "object") return;
        const need = (id: unknown, ref = false) => {
          if (
            typeof id !== "string" ||
            !(
              Object.hasOwn(resources, id) ||
              (ref && (id.startsWith("AWS::") || Object.hasOwn(template.Parameters as CfnObject, id)))
            )
          )
            missing.add(owner + " -> " + String(id));
        };
        for (const [k, value] of Object.entries(v)) {
          if (k === "DependsOn") for (const id of [value].flat()) need(id);
          else if (k === "Ref") need(value, true);
          else if (k === "Fn::GetAtt") need(Array.isArray(value) ? value[0] : String(value).split(".")[0]);
          else visit(owner, value);
        }
      };
      for (const [id, obj] of [...Object.entries(resources), ...Object.entries(outputs)]) visit(id, obj);
    }
    expect([...missing]).toEqual([]);
  });
});
