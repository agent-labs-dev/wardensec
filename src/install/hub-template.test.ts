import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CfnValue, evaluateConditions, findResource, normalise, parseTemplate } from "../../tools/cfn.js";
import { CLASSES } from "../../tools/param-class.js";
import { renderStack } from "../../tools/stack-render.js";
import { foldWith } from "../gate/__fixtures__/fold.js";
import { DERIVERS } from "../gate/derived/index.js";
import { effectiveState } from "../gate/effective.js";
import { parseTemplateStrict } from "../release/canon.js";
import { ENDPOINT_INGRESS_CIDRS, VPC_IPV4_CIDRS_MAX } from "./cidr-patterns.js";
import { supportsParameterValue } from "./parameter-changes.js";

// the hub stack carries the parameters the install gate derives for the egress proxy, and its patterns take every value
// the gate derives and nothing else. The chart renderer reads them back from the stack's outputs; nobody types them.

type Param = { Type: string; Default?: string; AllowedPattern?: string; Description?: string };
const tpl = parseTemplateStrict(
  readFileSync(new URL("../../infra/cloudformation/wardensec-hub.yaml", import.meta.url)),
) as {
  Parameters: Record<string, Param>;
  Outputs: Record<string, { Value: unknown }>;
};
const DERIVED = ["ProxiedRegions", "WorkloadEgressHosts", "WebhookHosts"] as const;
const pattern = (name: string) => new RegExp(tpl.Parameters[name]?.AllowedPattern as string);

it("allows a signed DNS paging override to quiet the alarms", () => {
  expect(supportsParameterValue("hub", "DnsAlarmsPage", "false")).toBe(true);
  expect(supportsParameterValue("hub", "DnsAlarmsPage", "true")).toBe(false);
});

describe("the hub's derived egress parameters", () => {
  it("are strings that default to empty, so a stack launched before the gate derives them still creates", () => {
    for (const name of DERIVED) {
      expect(tpl.Parameters[name], name).toMatchObject({ Type: "String", Default: "" });
      expect(pattern(name).test(""), name).toBe(true);
    }
  });

  it("take every value the gate derives", () => {
    const fold = foldWith([{ key: "scope.regions", value: { mode: "all", regions: [] }, by: "c".repeat(64) }], {
      genesis: {
        egress: ["hooks.slack.com", "api.model.example"],
        model: { planner_endpoint: { kind: "host", host: "api.model.example", model_slug: "m" }, llm_enabled: true },
      },
      witness_records: { channels: [{ channel_id: "C-00000000", role: "alarm", kind: "webhook" }] },
    } as never);
    const regions = ["ap-south-1", "eu-west-1", "us-east-1", "us-gov-west-1", "ap-southeast-4"];
    const eff = effectiveState(fold, 0, { home_region: "eu-west-1", enabled_regions: regions }, DERIVERS);
    const hub = eff.params.filter((p) => p.stack === "hub");
    // The sensor and the subscriptions stand beside these three; every value fits its parameter.
    expect(hub.map((p) => p.name)).toEqual(expect.arrayContaining([...DERIVED]));
    for (const p of hub) {
      const spec = tpl.Parameters[p.name] as Param & { AllowedValues?: string[] };
      if (spec.AllowedValues !== undefined) expect(spec.AllowedValues, p.name).toContain(p.value);
      else expect(pattern(p.name).test(p.value), `${p.name}=${p.value}`).toBe(true);
    }
  });

  it("refuse anything else: a URL, a path, a port, upper case, a space or a line break", () => {
    for (const bad of ["EU-WEST-1", "eu-west-1,", ",eu-west-1", "eu-west-1 us-east-1", "eu-west-1\nx", "mars"]) {
      expect(pattern("ProxiedRegions").test(bad), bad).toBe(false);
    }
    for (const name of ["WorkloadEgressHosts", "WebhookHosts"]) {
      for (const bad of [
        "https://hooks.slack.com",
        "hooks.slack.com/services",
        "hooks.slack.com:443",
        "Hooks.Slack.com",
        "a.example,",
        "a.example b.example",
        "localhost",
        "a.example\nb.example",
      ]) {
        expect(pattern(name).test(bad), `${name}: ${bad}`).toBe(false);
      }
      expect(pattern(name).test("a.example,b-c.example.org"), name).toBe(true);
    }
  });

  it("are read back from the outputs and classed as keeper parameters that widen", () => {
    for (const name of DERIVED) {
      expect(tpl.Outputs[name], name).toMatchObject({ Value: { Ref: name } });
      expect(CLASSES[name], name).toMatchObject({ class: "keeper", effect: "widens" });
      expect(tpl.Parameters[name]?.Description, name).toMatch(/install gate/);
    }
    expect(tpl.Parameters.WebhookHosts?.Description).toMatch(/push step/);
  });
});

// the flow-log sensor, the keepers' e-mail subscriptions and the owner address.
describe("the hub's derived sensor and subscriptions, and the fixed owner address", () => {
  type Res = { Type: string; Condition?: string; Properties: Record<string, unknown> };
  const full = tpl as unknown as {
    Conditions: Record<string, unknown>;
    Resources: Record<string, Res>;
    Parameters: Record<string, Param & { AllowedValues?: string[] }>;
  };

  it("gates every flow-log grant on the sensor as well as the bucket, and deletes nothing when it is off", () => {
    expect(full.Parameters.FlowLogsSensor).toMatchObject({ Default: "on", AllowedValues: ["on", "off"] });
    expect(full.Conditions.HasFlowLogBucket).toEqual({
      "Fn::And": [
        { "Fn::Not": [{ "Fn::Equals": [{ Ref: "FlowLogBucket" }, ""] }] },
        { "Fn::Equals": [{ Ref: "FlowLogsSensor" }, "on"] },
      ],
    });
  });

  it("subscribes each derived address in its own slot, alarm channels to the pager and notice channels to notices", () => {
    const subs = Object.entries(full.Resources).filter(([, r]) => r.Type === "AWS::SNS::Subscription");
    const slots = (prefix: string) => subs.filter(([id]) => id.startsWith(prefix));
    expect(slots("AlertChannelSubscription")).toHaveLength(4);
    expect(slots("NoticeChannelSubscription")).toHaveLength(8);
    for (const [, r] of slots("AlertChannelSubscription"))
      expect(r.Properties.TopicArn).toEqual({
        "Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:wardensec-pager",
      });
    for (const [, r] of slots("NoticeChannelSubscription"))
      expect(r.Properties.TopicArn).toEqual({ Ref: "NoticeTopic" });
    for (const [, r] of [...slots("AlertChannelSubscription"), ...slots("NoticeChannelSubscription")]) {
      expect(r.Properties.Protocol).toBe("email");
      expect(r.Condition).toMatch(/^Has(Alert|Notice)Subscription[1-8]$/);
    }
    for (const bad of ["a@example.com,", "a@example.com b@example.com", "x", "a@b,c@d,e@f,g@h,i@j"]) {
      expect(pattern("AlertTopicSubscriptions").test(bad), bad).toBe(false);
    }
    expect(pattern("NoticeTopicSubscriptions").test("a@example.com,b@example.com")).toBe(true);
    // A removed address leaves its slot empty so the addresses after it keep their subscriptions.
    for (const kept of [",b@example.com", "a@example.com,,c@example.com", ",,,d@example.com"])
      expect(pattern("AlertTopicSubscriptions").test(kept), kept).toBe(true);
    expect(pattern("AlertTopicSubscriptions").test(",,,,e@example.com")).toBe(false);
    expect(pattern("NoticeTopicSubscriptions").test(",,,,,,,h@example.com")).toBe(true);
    expect(pattern("NoticeTopicSubscriptions").test(",,,,,,,,i@example.com")).toBe(false);
  });

  it("keeps the owner address in its own subscription, set at install and never derived", () => {
    expect(full.Resources.OwnerSubscription).toEqual({
      Type: "AWS::SNS::Subscription",
      Condition: "CreateOwnerSubscription",
      Properties: { TopicArn: { Ref: "NoticeTopic" }, Protocol: "email", Endpoint: { Ref: "OwnerEmail" } },
    });
    const derived = effectiveState(
      foldWith(),
      0,
      { home_region: "eu-west-1", enabled_regions: ["eu-west-1"] },
      DERIVERS,
    );
    expect(derived.params.map((p) => p.name)).not.toContain("OwnerEmail");
    expect(CLASSES.OwnerEmail).toMatchObject({ class: "keeper", effect: "widens" });
  });
});

describe("the hub's endpoint group", () => {
  const raw = parseTemplate(
    readFileSync(new URL("../../infra/cloudformation/wardensec-hub.yaml", import.meta.url), "utf8"),
  );
  const group = findResource(raw, "EndpointSecurityGroup") as CfnValue & {
    Properties: { SecurityGroupIngress: CfnValue };
  };
  const slots = Object.fromEntries(
    Object.entries(raw.Conditions as Record<string, CfnValue>).filter(([name]) =>
      /^EndpointIngressCidr\d+$/.test(name),
    ),
  );
  const rules = (value: string) => {
    const map = { refs: { EndpointIngressCidr: value }, getAtts: {} };
    const conditions = evaluateConditions({ Conditions: slots }, map);
    return normalise(group.Properties.SecurityGroupIngress, { ...map, conditions }) as Record<string, CfnValue>[];
  };
  const cidrs = (n: number) => Array.from({ length: n }, (_, i) => `10.${i}.0.0/16`);

  it("admits each CIDR of the VPC on 443 in a rule of its own, and nothing else", () => {
    expect(rules("10.0.0.0/16,100.64.0.0/16").map((r) => [r.IpProtocol, r.FromPort, r.ToPort, r.CidrIp])).toEqual([
      ["tcp", 443, 443, "10.0.0.0/16"],
      ["tcp", 443, 443, "100.64.0.0/16"],
    ]);
    expect(rules("10.0.0.0/16").map((r) => r.CidrIp)).toEqual(["10.0.0.0/16"]);
    expect(rules(cidrs(VPC_IPV4_CIDRS_MAX).join(",")).map((r) => r.CidrIp)).toEqual(cidrs(VPC_IPV4_CIDRS_MAX));
  });

  it("keeps an existing install's single-CIDR group when enabling a model endpoint", () => {
    const map = { refs: { EndpointIngressCidr: "10.0.0.0/16", VpcId: "vpc-0123456789abcdef0", InstallId: "i1" } };
    const renderedGroup = (hosting: "eks" | "ecs", reuse: boolean, signed: boolean) =>
      renderStack(
        raw,
        {
          ...map.refs,
          Hosting: hosting,
          ManagementAccount: "false",
          ClusterAuditLogGroup: "",
          RouteTableIds: [],
          ReuseEndpointIds: reuse ? ["vpce-0123456789abcdef0"] : [],
          ModelLaneLeadRevision: signed ? "a".repeat(64) : "",
        },
        { "AWS::Region": "eu-central-1" },
      ).resources.EndpointSecurityGroup;
    const existing = renderedGroup("eks", false, false);
    expect(existing).toBeDefined();
    expect(renderedGroup("eks", false, true)).toEqual(existing);
    // With reused endpoints only EKS needs a hub group for signed invocations. ECS has its own group.
    expect(renderedGroup("eks", true, false)).toBeUndefined();
    expect(renderedGroup("eks", true, true)).toEqual(existing);
    expect(renderedGroup("ecs", true, true)).toBeUndefined();
    const conditions = evaluateConditions({ Conditions: slots }, { ...map, getAtts: {} });
    expect(normalise(group, { ...map, getAtts: {}, conditions })).toEqual({
      Type: "AWS::EC2::SecurityGroup",
      Condition: "EndpointGroupNeeded",
      Properties: {
        GroupName: "wardensec-endpoints",
        GroupDescription:
          "Warden interface endpoints; 443 from every subnet whose workloads resolve these hosts (private DNS)",
        VpcId: "vpc-0123456789abcdef0",
        SecurityGroupIngress: [
          {
            IpProtocol: "tcp",
            FromPort: 443,
            ToPort: 443,
            CidrIp: "10.0.0.0/16",
            Description: "every caller the private DNS zone points here",
          },
        ],
        Tags: [
          { Key: "Name", Value: "wardensec-endpoints" },
          { Key: "product", Value: "wardensec" },
          { Key: "wardensec:install", Value: "i1" },
        ],
      },
    });
  });

  it("takes as many CIDRs as AWS lets one VPC hold, and the producers' list is the same list", () => {
    const takes = pattern("EndpointIngressCidr");
    expect(takes.source).toBe(ENDPOINT_INGRESS_CIDRS.source);
    for (const ok of ["10.0.0.0/16", "10.0.0.0/16,100.64.0.0/16,10.1.2.0/28", cidrs(VPC_IPV4_CIDRS_MAX).join(",")]) {
      expect(takes.test(ok), ok).toBe(true);
      expect(ENDPOINT_INGRESS_CIDRS.test(ok), ok).toBe(true);
    }
    const wide = ["0.0.0.0/0", "100.64.0.0/10", "10.0.0.0/15", "10.0.0.0/29", "256.0.0.0/16", "10.0.0.0/16,0.0.0.0/0"];
    for (const bad of [
      "",
      "10.0.0.0/16,",
      ",10.0.0.0/16",
      "10.0.0.0/16, 100.64.0.0/16",
      cidrs(51).join(","),
      ...wide,
    ]) {
      expect(takes.test(bad), bad).toBe(false);
      expect(ENDPOINT_INGRESS_CIDRS.test(bad), bad).toBe(false);
    }
  });

  it("says private DNS sends every caller here, every VPC CIDR is admitted, and the policies refuse outsiders", () => {
    const said = [raw.Description, tpl.Parameters.EndpointIngressCidr?.Description].map((d) =>
      String(d).replace(/\s+/g, " "),
    );
    for (const text of said) {
      expect(text).toMatch(/private DNS is on/i);
      expect(text).toMatch(/every caller on any of the VPC's CIDRs/);
    }
    expect(said[0]).toContain(
      "When OrgId is set, the endpoint policies admit callers in that organization (aws:PrincipalOrgID) and STS web-identity calls reach only its roles (aws:ResourceOrgID).",
    );
    expect(said[0]).toContain(
      "When OrgId is empty, both paths are pinned to this account and any Witness account (aws:PrincipalAccount and aws:ResourceAccount).",
    );
    expect(said[1]).toMatch(/outside the organization/);
    expect(said[1]).toMatch(/except web-identity calls to STS, which reach only the organization's roles/);
  });
});
