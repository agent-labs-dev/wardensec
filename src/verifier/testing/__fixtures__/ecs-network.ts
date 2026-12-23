import { ecsIsolationClient } from "../../../awslite/svc/ec2.js";
import { Fake, jsonAnswer, REQUEST_ID, serviceOptions, xmlAnswer } from "../../../testing/__fixtures__/awslite-fake.js";
import { taskHand } from "../../hands/ecs.js";
import { readTarget } from "../../parse.js";

const ACCOUNT = "444455556666";
export const region = "eu-west-1";
export const prefix = `arn:aws:ecs:${region}:${ACCOUNT}`;
export const id = "a".repeat(32);
export const arn = prefix + ":task/web/" + id;
export const target = readTarget({ type: "ecs.task", cloud: "aws", account: ACCOUNT, region, arn });
export const net = {
  Address: "10.0.0.7",
  GroupId: "sg-0123456789abcdef0",
  InterfaceId: "eni-0123456789abcdef0",
  IngressId: "sgr-0123456789abcdef0",
  FromPort: 443,
  ToPort: 443,
  EgressId: "sgr-0123456789abcdef1",
};
export const draft = {
  item: 0,
  step: 0,
  op: "isolate_task_rules",
  resource_arn: arn,
  account: ACCOUNT,
  region,
  params: net,
};
export const forward = { ...draft, recorded_prior: net };
const marker = `<tagSet><item><key>wardensec:ecs-task</key><value>${id}</value></item></tagSet>`;
const owner = `<ownerId>${ACCOUNT}</ownerId><vpcId>vpc-0123456789abcdef0</vpcId>`;
const group = `<groupId>${net.GroupId}</groupId>`;
export function fixture() {
  const state = {
    cidr: "0.0.0.0/0",
    egressCidr: null as string | null,
    fail: 0,
    prevent: false,
    shared: false,
    next: false,
    fenced: false,
    group: "family:web",
    groupName: "web",
    lastStatus: "RUNNING",
    desiredStatus: "RUNNING",
    restrictedEgress: false,
    description: "",
    ruleMarker: marker,
    port: 443,
    protected: "",
  };
  const writes: URLSearchParams[] = [];
  const fake = new Fake((req, i) => {
    if (i + 1 === state.fail) return jsonAnswer({}, 403);
    if (req.headers["x-amz-target"])
      return jsonAnswer({
        failures: [],
        tasks: [
          {
            taskArn: arn,
            clusterArn: prefix + ":cluster/web",
            taskDefinitionArn: prefix + ":task-definition/web:1",
            tags: [],
            lastStatus: state.lastStatus,
            desiredStatus: state.desiredStatus,
            group: state.group,
            attachments: [
              {
                type: "ElasticNetworkInterface",
                status: "ATTACHED",
                details: [{ name: "networkInterfaceId", value: net.InterfaceId }],
              },
            ],
          },
        ],
      });
    const form = new URLSearchParams(req.body.toString());
    const op = form.get("Action");
    const xml = (s: string) =>
      xmlAnswer(
        `<${op}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>${REQUEST_ID}</requestId>${s}</${op}Response>`,
      );
    const eni = `<item><networkInterfaceId>${net.InterfaceId}</networkInterfaceId>${owner}<privateIpAddress>${net.Address}</privateIpAddress><status>in-use</status><groupSet><item>${group}</item></groupSet></item>`;
    const egressProtocol = state.restrictedEgress ? "tcp" : "-1";
    const egressPort = state.restrictedEgress ? 443 : -1;
    switch (op) {
      case "DescribeNetworkInterfaces": {
        const filtered = form.get("Filter.1.Name") === "group-id";
        return xml(
          `<networkInterfaceSet>${eni}${filtered && state.shared ? eni : ""}</networkInterfaceSet>${filtered && state.next ? "<nextToken>more</nextToken>" : ""}`,
        );
      }
      case "DescribeSecurityGroups":
        return xml(`<securityGroupInfo><item>${group}${owner}<groupName>${state.groupName}</groupName>
        ${state.fenced ? marker.replace("</tagSet>", "<item><key>wardensec:install</key><value>app</value></item></tagSet>") : marker}
        <ipPermissions><item><ipProtocol>tcp</ipProtocol></item></ipPermissions><ipPermissionsEgress><item><ipProtocol>${egressProtocol}</ipProtocol></item></ipPermissionsEgress></item></securityGroupInfo>`);
      case "DescribeSecurityGroupRules":
        return xml(
          `<securityGroupRuleSet>${[net.IngressId, net.EgressId]
            .map(
              (rule, i) => `<item>${group}<securityGroupRuleId>${rule}</securityGroupRuleId>
        <isEgress>${!!i}</isEgress><ipProtocol>${i ? egressProtocol : "tcp"}</ipProtocol>
        <fromPort>${i ? egressPort : state.port}</fromPort><toPort>${i ? egressPort : state.port}</toPort>
        ${!i && state.description ? `<description>${state.description}</description>` : ""}<cidrIpv4>${i ? (state.egressCidr ?? state.cidr) : state.cidr}</cidrIpv4>${state.ruleMarker}</item>`,
            )
            .join("")}</securityGroupRuleSet>`,
        );
      case "ModifySecurityGroupRules":
        writes.push(form);
        if (!state.prevent) {
          state.cidr = form.get("SecurityGroupRule.1.SecurityGroupRule.CidrIpv4") ?? "";
          state.egressCidr = form.get("SecurityGroupRule.2.SecurityGroupRule.CidrIpv4");
        }
        return xml("<return>true</return>");
      default:
        throw new Error("unexpected call");
    }
  });
  const api = ecsIsolationClient(serviceOptions(fake.transport));
  let ms = 0;
  return {
    state,
    writes,
    api,
    fake,
    hand: taskHand({
      target,
      reader: api,
      writer: () => api,
      now: () => ms,
      sleep: (n) => {
        ms += n;
        return Promise.resolve();
      },
      protectedResource: (pin) => state.protected === pin,
    }),
  };
}
