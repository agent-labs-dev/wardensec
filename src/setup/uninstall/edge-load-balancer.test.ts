import { expect, it } from "vitest";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { edgeTemplate, recordedProtectionChange } from "../../install/__fixtures__/edge-protection.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { SIGN_IN_STACK, STACK_NAMES } from "../../install/contract.js";
import { deployRoleArn } from "../../install/removal-evidence.js";
import { readStackEvidence } from "../../install/stack-removal.js";
import { sdkLoader } from "../__fixtures__/sdk.js";
import { unprotectEdgeForRemoval } from "./edge-load-balancer.js";
import { STOPPED_ACTIONS } from "./stopped.js";

const install = "bua3vqse";
const tags = [
  { Key: "wardensec:install", Value: install },
  { Key: "product", Value: "wardensec" },
];

it.each([
  { readback: "omitted", response: {}, drift: false },
  { readback: "matching", response: { Tags: tags }, drift: false },
  { readback: "empty", response: { Tags: [] }, drift: true },
  { readback: "missing a tag", response: { Tags: tags.slice(0, 1) }, drift: true },
  { readback: "altered", response: { Tags: tags.map((tag) => ({ ...tag, Value: "changed" })) }, drift: true },
])(
  "omits Tags on the edge protection update and checks $readback tags returned by DescribeChangeSet",
  async ({ response, drift }) => {
    const world = new WindowWorld();
    const scope = { account: world.account, region: "us-east-1", partition: "aws", install };
    const { account, region } = scope;
    const uuid = "00000000-0000-4000-8000-000000000001";
    const cfn = `arn:aws:cloudformation:${region}:${account}`;
    const stackId = `${cfn}:stack/${STACK_NAMES.edge}/${uuid}`;
    const base = `${cfn}:stack/${SIGN_IN_STACK}/${uuid}`;
    const alb = `arn:aws:elasticloadbalancing:${region}:${account}:loadbalancer/app/wardensec-${install}-e1/0123456789abcdef`;
    const acl = `arn:aws:wafv2:${region}:${account}:regional/webacl/wardensec-edge/${uuid}`;
    const parameters = (value: string) => [
      { ParameterKey: "InstallId", ParameterValue: install },
      { ParameterKey: "EdgeWebAclArn", ParameterValue: acl },
      { ParameterKey: "EdgeDeletionProtection", ParameterValue: value },
    ];
    let protection = true;
    let change = "";
    const { loader, calls } = sdkLoader({
      "elasticloadbalancing:DescribeLoadBalancerAttributes": () => ({
        Attributes: [{ Key: "deletion_protection.enabled", Value: String(protection) }],
      }),
      "wafv2:GetWebACLForResource": () => ({ WebACL: { ARN: acl } }),
      "cloudformation:ListStackResources": ({ StackName }) => ({
        StackResourceSummaries:
          StackName === base
            ? [
                {
                  LogicalResourceId: "WebAcl",
                  ResourceType: "AWS::WAFv2::WebACL",
                  PhysicalResourceId: `wardensec-edge|${uuid}|REGIONAL`,
                },
              ]
            : [
                {
                  LogicalResourceId: "Alb",
                  ResourceType: "AWS::ElasticLoadBalancingV2::LoadBalancer",
                  PhysicalResourceId: alb,
                },
              ],
      }),
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackId: stackId,
            StackName: STACK_NAMES.edge,
            StackStatus: "UPDATE_COMPLETE",
            RoleARN: deployRoleArn(scope),
            Tags: tags,
            Parameters: parameters(protection ? "on" : "off"),
          },
        ],
      }),
      "cloudformation:CreateChangeSet": ({ ChangeSetName }) => {
        change = `${cfn}:changeSet/${ChangeSetName}/${uuid}`;
        return { Id: change, StackId: stackId };
      },
      "cloudformation:DescribeChangeSet": () => ({
        ...recordedProtectionChange(install),
        StackId: stackId,
        ChangeSetId: change,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        Parameters: parameters("off"),
        ...response,
        Capabilities: ["CAPABILITY_NAMED_IAM"],
      }),
      "cloudformation:GetTemplate": () => ({ TemplateBody: edgeTemplate.toString() }),
      "cloudformation:ExecuteChangeSet": () => {
        protection = false;
        return {};
      },
    });
    const window = world.port();
    const aws = runtimeAwsCaller({ loader, region, allow: STOPPED_ACTIONS, now: window.now, sleep: window.sleep });
    const result = await unprotectEdgeForRemoval({
      aws,
      scope,
      stackId,
      alb,
      window,
      sleep: window.sleep,
      verify: async () => undefined,
      base: { id: base, evidence: await readStackEvidence(aws, scope, SIGN_IN_STACK, base) },
    });
    const creates = calls.filter(({ action }) => action === "CreateChangeSet");
    expect(creates, JSON.stringify(result)).toHaveLength(1);
    expect(creates[0]?.input).toMatchObject({ StackName: stackId, ChangeSetType: "UPDATE" });
    expect(creates[0]?.input).not.toHaveProperty("Tags");
    expect(result).toEqual(drift ? { failed: "EdgeProtectionChangeSetTags" } : "removed");
    expect(calls.filter(({ action }) => action === "ExecuteChangeSet")).toHaveLength(drift ? 0 : 1);
    expect(protection).toBe(drift);
  },
);
