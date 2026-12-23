import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { LISTING_PRICE_FACTS } from "../src/footprint/configured-prices.generated.js";
import { EMBEDDED_NODE_RATE_TYPE } from "../src/footprint/list-prices.js";
import { priceOf } from "../src/footprint/prices.js";
import node from "../src/model/embedded-node.json" with { type: "json" };
import { nodeForecastLines } from "../src/setup/node-forecast.js";
import { templateResources } from "../src/setup/template-intent.js";
import { parseTemplate } from "./cfn.js";

import { productFacts } from "./site-facts.js";

it("uses the same embedded node for the template, forecast, footprint and regional price schedule", () => {
  const bytes = readFileSync("infra/cloudformation/wardensec-cluster.yaml");
  const template = parseTemplate(bytes.toString("utf8"));
  expect(node).toMatchObject({ instanceType: "m5.large", nodeCount: 2 });
  expect(template).toMatchObject({
    Parameters: {
      InstanceTypes: { Default: node.instanceType },
      NodeCount: { Default: node.nodeCount, MinValue: 1 },
    },
    Resources: {
      NodeGroup: {
        Properties: {
          InstanceTypes: { Ref: "InstanceTypes" },
          ScalingConfig: {
            MinSize: { Ref: "NodeCount" },
            MaxSize: { Ref: "NodeCount" },
            DesiredSize: { Ref: "NodeCount" },
          },
        },
      },
    },
  });
  const footprint = LISTING_PRICE_FACTS["cluster/NodeGroup"];
  expect(footprint?.nodeInstanceTypes).toBe(node.instanceType);
  const inventory = templateResources(bytes, {}, { partition: "aws", region: "us-east-1", account: "123456789012" });
  expect(inventory.find(({ logicalId }) => logicalId === "NodeGroup")?.targets.InstanceTypes).toContain(
    node.instanceType,
  );

  expect(productFacts().embedded_node_default).toEqual({ instance_type: node.instanceType, count: node.nodeCount });
  expect(EMBEDDED_NODE_RATE_TYPE).toBe(node.instanceType);
  expect(nodeForecastLines({}, null)[0]).toContain(node.instanceType);
  expect(priceOf("AWS::EKS::Nodegroup", footprint)?.usd_basis).toContain(node.instanceType);
  expect(priceOf("AWS::EKS::Nodegroup", { nodes: 2, nodeInstanceTypes: "t3.medium" })?.usd_month).toBeNull();
  expect(node.peakPods + node.systemPods + node.sparePods).toBeLessThanOrEqual(node.regularPodIpsWithTrunk);
  expect(node.branchInterfaces).toBeGreaterThanOrEqual(4);
});
