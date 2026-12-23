import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ECS_RENDERED } from "../../tools/acts/defaulted.js";
import { type CfnObject, parseTemplate } from "../../tools/cfn.js";
import { conditionStates } from "../../tools/plan.js";
import { walkRuntimePlanner } from "../gate/__fixtures__/ecs-walk-release.js";
import { ecsValuesForRender, fullEnv } from "../install/__fixtures__/value-env.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { STACK_NAMES } from "../install/contract.js";
import { DEFEND_CLUSTER_NETWORK } from "../install/defend-network.js";
import { parseTemplateStrict } from "../release/canon.js";
import { releaseCommand } from "../release/command.js";
import { ecsReleaseCatalogue } from "./__fixtures__/ecs-catalogue.js";
import { a06cValues, readGateHubRow } from "./a06c.js";
import { closeChangeLines, closeDueLines } from "./a11.js";
import type { Act, ActState } from "./act.js";
import { ACT } from "./act-record.js";
import { ecsNetwork, type ReadFacts } from "./address.js";
import { type BoundCatalogue, bindCatalogue, CatalogueFile } from "./catalogue.js";
import { globalWatcherZones } from "./global-watcher-zones.js";
import { catalogueFor, ecsWalkAnswers, offeredOn } from "./hosting-view.js";
import { ECS_CLUSTER_NAME, resolveSources } from "./resolve.js";
import { keptSource } from "./sources.js";
import { parametersFor, type StackState, sourcesFor, walkOf } from "./walk.js";

// The ECS walk, end to end over this release's own catalogue: every act from A00 to A16 in the order the walk reaches
// it, each stack act's values read by setup's own sources from a fake account, then planned and applied by a fake
// install service that holds them to the template they are for (its parameters, their patterns and its Rules) and makes
// the stack, with the outputs the template declares, for the next act to read. No EKS call is answered: one would fail.

const ACCOUNT = "123456789012";
const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const ZONE = "wardensec.example.com";
const VPC = "vpc-0e0e0e0e0e0e0e0e0";
const APP = "subnet-0a0a0a0a0a0a0a0a1,subnet-0b0b0b0b0b0b0b0b2";
const CONSOLE_SG = "sg-0c0c0c0c0c0c0c0c0";
const IGW = "igw-0d0d0d0d0d0d0d0d0";
const S3_VPCE = "vpce-0f0f0f0f0f0f0f0f1";
const INTERFACE_VPCES = "vpce-01010101010101011,vpce-01010101010101012,vpce-01010101010101013,vpce-01010101010101014";
const ROLE = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;

const ANSWERS = ecsWalkAnswers({
  v: 3,
  hosting: "ecs",
  region: REGION,
  zone: ZONE,
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});
if (!ANSWERS.ok) throw new Error("the ECS answers fixture does not parse");

const TEMPLATES: Record<string, string> = {
  [STACK_NAMES.runtime]: "wardensec-ecs.yaml",
  [STACK_NAMES.hub]: "wardensec-hub.yaml",
  [STACK_NAMES.hubGlobal]: "wardensec-hub-global.yaml",
  [STACK_NAMES.address]: "wardensec-address.yaml",
  [STACK_NAMES.edge]: "wardensec-edge.yaml",
};
const templates = new Map<string, CfnObject>();
function template(file: string): CfnObject {
  const held = templates.get(file);
  if (held !== undefined) return held;
  const parsed = parseTemplate(readFileSync(new URL(`../../infra/cloudformation/${file}`, import.meta.url), "utf8"));
  templates.set(file, parsed);
  return parsed;
}

// What each stack reports once made: the outputs a later act reads.
const OUTPUTS: Record<string, Record<string, string>> = {
  [STACK_NAMES.base]: {
    InstallId: INSTALL,
    OwnVpcId: VPC,
    CreatedPublicZoneId: "Z0123456789ABCDEFGHIJ",
    SecretsKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000004`,
    EdgeUserPoolId: `${REGION}_Example123`,
    EdgeUserPoolArn: `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_Example123`,
    EdgeClientId: "1example23456789abcdefghij",
    EdgeDomain: `wardensec-edge-${INSTALL}`,
    LedgerKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
  },
  "wardensec-boundaries": {
    EdgeWebAclArn: `arn:aws:wafv2:${REGION}:${ACCOUNT}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000002`,
  },
  [STACK_NAMES.runtime]: {
    VpcId: VPC,
    ConsoleSecurityGroupId: CONSOLE_SG,
    AppSubnetIds: APP,
    ProxySubnetId: "subnet-0123456789abcdef2",
    EndpointSecurityGroupId: "sg-0123456789abcdef3",
    InternetGatewayId: IGW,
    EdgeSubnetCidrs: "10.96.3.0/26,10.96.3.64/26",
    EdgeAvailabilityZones: "euc1-az1,euc1-az2",
    NatEgressCidrs: "203.0.113.7/32",
    S3EndpointId: S3_VPCE,
    InterfaceEndpointIds: INTERFACE_VPCES,
    ClusterName: ECS_CLUSTER_NAME,
  },
  [STACK_NAMES.hub]: { AuthorityBucketName: `wardensec-authority-${ACCOUNT}-${INSTALL}-g01` },
  [STACK_NAMES.address]: { ZoneId: "Z0123456789ABCDEFGHIJ" },
};

interface Stack {
  status: string;
  parameters: Record<string, string>;
  outputs: Record<string, string>;
}

/** The account: stacks made by the acts, the reads setup's sources make, and every call it was asked. */
function account() {
  const stacks = new Map<string, Stack>();
  const calls: string[] = [];
  const answers: Record<string, (input: Record<string, unknown>) => unknown> = {
    "ec2:DescribeRegions": () => ({ Regions: [{ RegionName: REGION }] }),
    "cloudformation:DescribeStacks": (input) => {
      if (!input.StackName) throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
      const name = String(input.StackName);
      const s = stacks.get(name);
      if (s === undefined)
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/fixture`,
            StackName: name,
            StackStatus: s.status,
            CreationTime: new Date(0),
            Parameters: Object.entries(s.parameters).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
            Outputs: Object.entries(s.outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
          },
        ],
      };
    },
    // Zones are read from the subnets an account already has: the default VPC's, here.
    "ec2:DescribeSubnets": () => ({
      Subnets: [
        { SubnetId: "subnet-1", AvailabilityZoneId: "euc1-az3" },
        { SubnetId: "subnet-2", AvailabilityZoneId: "euc1-az1" },
        { SubnetId: "subnet-3", AvailabilityZoneId: "euc1-az2" },
      ],
    }),
    "ec2:DescribeVpcs": (input) => {
      expect(input).toEqual({ VpcIds: [VPC] });
      return {
        Vpcs: [
          {
            VpcId: VPC,
            CidrBlockAssociationSet: [{ CidrBlock: "10.96.0.0/20", CidrBlockState: { State: "associated" } }],
          },
        ],
      };
    },
    "organizations:DescribeOrganization": () => {
      throw new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400);
    },
    "iam:GetRole": (input) => {
      const name = String(input.RoleName);
      if (name === "Wardensec-Deploy" || name === "Wardensec-Installer")
        return { Role: { RoleName: name, Arn: ROLE(name) } };
      throw new AwsCallError("iam", "GetRole", "NoSuchEntity", 404);
    },
  };
  const aws: ReadOnlyAws = {
    call: (service, action, input, output) =>
      Promise.resolve().then(() => {
        calls.push(`${service}:${action}`);
        const answer = answers[`${service}:${action}`];
        if (answer === undefined) throw new AwsCallError(service, action, "AccessDenied", 403);
        return output.parse(answer(input as Record<string, unknown>));
      }),
  };
  return { stacks, calls, aws };
}

// CloudFormation's own checks on one plan, as the install service would meet them: every parameter is the template's,
// none it requires is missing, each value matches its pattern or allowed values, and every Rule's assertions hold.
function refusals(file: string, values: Readonly<Record<string, string>>): string[] {
  const t = template(file);
  const declared = (t.Parameters ?? {}) as Record<string, Record<string, unknown>>;
  const out: string[] = [];
  for (const name of Object.keys(values)) if (declared[name] === undefined) out.push(`${name} is not a parameter`);
  for (const [name, p] of Object.entries(declared)) {
    const value = values[name] ?? (p.Default === undefined ? undefined : String(p.Default));
    if (value === undefined) {
      out.push(`${name} is required`);
      continue;
    }
    const list = String(p.Type ?? "String");
    const items = list === "CommaDelimitedList" || list.startsWith("List<") ? value.split(",") : [value];
    if (typeof p.AllowedPattern === "string" && !items.every((v) => new RegExp(String(p.AllowedPattern)).test(v)))
      out.push(`${name}=${value} does not match its pattern`);
    if (Array.isArray(p.AllowedValues) && !p.AllowedValues.includes(value)) out.push(`${name}=${value} is not allowed`);
  }
  const rules = (t.Rules ?? {}) as Record<string, { RuleCondition?: unknown; Assertions?: { Assert: unknown }[] }>;
  const conditions: Record<string, unknown> = { ...((t.Conditions ?? {}) as object) };
  for (const [name, rule] of Object.entries(rules)) {
    conditions[`Rule${name}`] = contains(rule.RuleCondition ?? { "Fn::Equals": ["a", "a"] });
    (rule.Assertions ?? []).forEach((a, i) => {
      conditions[`Rule${name}Assert${i}`] = contains(a.Assert);
    });
  }
  const states = conditionStates({ ...t, Conditions: conditions } as CfnObject, values);
  for (const [name, rule] of Object.entries(rules)) {
    if (states[`Rule${name}`] !== true) continue;
    (rule.Assertions ?? []).forEach((_a, i) => {
      if (states[`Rule${name}Assert${i}`] !== true) out.push(`Rule ${name} refuses the values`);
    });
  }
  return out;
}

it("requires the three EKS network inputs and rejects each of the nine inputs on ECS", () => {
  const file = "wardensec-defend.yaml";
  const first = {
    HubVpcId: "vpc-0123456789abcdef0",
    ClusterSubnetCidr1: "10.0.1.0/24",
    ClusterRouteTable1: "rtb-0123456789abcdef0",
  };
  expect(refusals(file, { Hosting: "eks", ...first })).not.toContain("Rule ClusterNetworkOnEks refuses the values");
  for (const name of Object.keys(first)) {
    expect(refusals(file, { Hosting: "eks", ...first, [name]: "" })).toContain(
      "Rule ClusterNetworkOnEks refuses the values",
    );
  }
  expect(refusals(file, { Hosting: "ecs" })).not.toContain("Rule NoClusterNetworkOnEcs refuses the values");
  for (const name of DEFEND_CLUSTER_NETWORK) {
    const value =
      name === "HubVpcId"
        ? first.HubVpcId
        : name.startsWith("ClusterSubnet")
          ? first.ClusterSubnetCidr1
          : first.ClusterRouteTable1;
    expect(refusals(file, { Hosting: "ecs", [name]: value })).toContain(
      "Rule NoClusterNetworkOnEcs refuses the values",
    );
  }
});

// A Rule's Fn::Contains, which conditions do not have, as the Fn::Or of an Fn::Equals per listed value.
function contains(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(contains);
  if (v === null || typeof v !== "object") return v;
  const o = v as Record<string, unknown>;
  const arg = o["Fn::Contains"];
  if (Object.keys(o).length === 1 && Array.isArray(arg) && Array.isArray(arg[0]))
    return {
      "Fn::Or": [...(arg[0] as unknown[]).map((x) => ({ "Fn::Equals": [x, arg[1]] })), { "Fn::Equals": ["x", "y"] }],
    };
  return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, contains(x)]));
}

// Values the stack acts take that are read the same way on EKS and ECS, typed here so this walk is about hosting.
const TYPED: Record<string, Record<string, string>> = {
  [ACT.hub]: { TrailLogGroupName: "/aws/cloudtrail/org", GenesisCommitment: "ab".repeat(32) },
  [ACT.frontDoor]: {
    ReleaseBucket: `wardensec-release-${ACCOUNT}-${INSTALL}`,
    Release: "v1.4.2",
    SignerCodeVersion: "v1",
    CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`,
    SignedCodeBucket: `wardensec-release-${ACCOUNT}-${INSTALL}`,
    SignerSignedKey: `signed/wardensec-signer/${"c".repeat(64)}/job-1`,
    SignerCodeSha256: `${"C".repeat(43)}=`,
  },
};

/** Address facts on ECS: the zone and pager as on EKS, the network from the ECS stack through setup's own reader. */
function addressOn(aws: ReadOnlyAws) {
  return {
    facts: async (q: { hosting?: "ecs" }) => {
      expect(q.hosting).toBe("ecs");
      const net = await ecsNetwork(aws);
      const facts: ReadFacts = {
        ...net,
        ControllerRoleArn: "",
        ControllerServiceAccount: "",
        PagerTopicArn: "",
        ExistingZoneId: "",
        dnsUnread: null,
      };
      return { ok: true as const, value: facts };
    },
    delegation: async () => ({ ok: true as const, value: { nameServers: ["a.ns", "b.ns", "c.ns", "d.ns"] } }),
  };
}

function ecsCatalogue(): BoundCatalogue {
  const bound = bindCatalogue(CatalogueFile.parse(ecsReleaseCatalogue), { account: ACCOUNT, region: REGION });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  return catalogueFor(bound.catalogue, "ecs");
}

describe("the ECS walk, A00 to A16, over this release's catalogue", () => {
  it("plans A17 without any control-plane input or cluster network change", () => {
    const catalogue = ecsCatalogue();
    const act = catalogue.acts.find((a) => a.id === ACT.defend);
    if (act === undefined) throw new Error("ECS is missing A17");
    const parameters = catalogue.parameters.get(act.id) ?? [];
    expect(parameters.some((p) => DEFEND_CLUSTER_NETWORK.has(p.name))).toBe(false);
    expect(parameters.map((p) => p.name)).toContain("VerifierSignedKey");
    expect(parameters).toContainEqual(expect.objectContaining({ name: "Hosting", from: "hosting" }));
    expect(
      act.disclosure.changes
        .filter((c) => c.type === "AWS::EC2::Route")
        .map((c) => c.logicalId)
        .sort(),
    ).toEqual(["PrivateDefaultRoute", "PublicDefaultRoute"]);
    expect(act.disclosure.changes.some((c) => c.type === "AWS::EC2::VPCPeeringConnection")).toBe(false);
  });

  it("walks the ECS order, plans each stack act with values its template accepts, and makes no EKS read", async () => {
    const catalogue = ecsCatalogue();
    const { stacks, calls, aws } = account();
    const answers = ANSWERS.answers;
    // The optional steps a first install leaves (A13 is optional only for how its row settles, and is a hand-off).
    const skipped = new Set(catalogue.acts.filter((a) => a.optional && a.id !== ACT.genesis).map((a) => a.id));
    const verified = new Set<string>();
    const visited: string[] = [];
    const planned = new Map<string, Record<string, string>>();
    const make = (name: string, parameters: Record<string, string>) =>
      stacks.set(name, { status: "CREATE_COMPLETE", parameters, outputs: OUTPUTS[name] ?? {} });

    const runtimePlan = walkRuntimePlanner(() => {
      const env = fullEnv(ACCOUNT);
      const edge = stacks.get(STACK_NAMES.edge);
      env.outputs.edge = edge?.outputs ?? {};
      env.outputs.runtime = stacks.get(STACK_NAMES.runtime)?.outputs ?? {};
      env.outputs.base = OUTPUTS[STACK_NAMES.base] ?? {};
      env.outputs.hub = {
        ...env.outputs.hub,
        PushStagedSecretArn: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/push-staged-aBcD12`,
      };
      return { ...env, context: { ...env.context, hosting: "ecs" } };
    });

    for (let turn = 0; turn < 40; turn++) {
      const states = new Map<string, ActState>([...verified].map((id) => [id, "verified" as const]));
      const stackStates = new Map<string, StackState>(
        catalogue.acts.flatMap((a): [string, StackState][] =>
          a.stack === undefined
            ? []
            : [
                [
                  a.id,
                  stacks.has(a.stack.name)
                    ? {
                        known: true,
                        status: "CREATE_COMPLETE",
                        id: a.stack.name,
                        parameters: stacks.get(a.stack.name)?.parameters ?? {},
                      }
                    : { known: false },
                ],
              ],
        ),
      );
      const walk = walkOf({
        catalogue,
        survey: { states, verdicts: new Map(), cursor: { next: null, blocked: [] } as never },
        stacks: stackStates,
        skipped,
      });
      if (walk.cursor === null) break;
      const act = catalogue.acts.find((a) => a.id === walk.cursor) as Act;
      visited.push(act.id);
      if (act.stack === undefined) {
        // A local act: the install service and the bootstrap tree are proven elsewhere; here A02 makes what they make.
        if (act.id === ACT.bootstrap) {
          make(STACK_NAMES.base, { InstallId: INSTALL });
          make("wardensec-boundaries", { InstallId: INSTALL });
          make(STACK_NAMES.gate, {
            InstallId: INSTALL,
            Hosting: "ecs",
            ClusterName: "",
            S3PrefixListId: "pl-6ea54007",
            NodeRoleArn: "",
          });
        }
        if (act.id === ACT.gateLearnsHub) {
          for (const name of [STACK_NAMES.gate, STACK_NAMES.base]) {
            const held = stacks.get(name) as Stack;
            held.parameters = {
              ...held.parameters,
              ...(name === STACK_NAMES.gate
                ? { AuthorityBucket: OUTPUTS[STACK_NAMES.hub]?.AuthorityBucketName as string }
                : {}),
              NodeRoleArn: "",
            };
          }
          expect(await readGateHubRow(aws as never, new Date(0))).toMatchObject({
            status: "done",
            summary: "wardensec-gate names the hub's ledger bucket. On ECS there is no node role to name.",
          });
          const values = await a06cValues(aws as never);
          expect(values).toEqual({
            ok: true,
            values: {
              "wardensec-gate": { AuthorityBucket: OUTPUTS[STACK_NAMES.hub]?.AuthorityBucketName, NodeRoleArn: "" },
              "wardensec-base": { NodeRoleArn: "" },
            },
          });
        }
        verified.add(act.id);
        continue;
      }
      const inputs = TYPED[act.id === "A10b" ? ACT.frontDoor : act.id] ?? {};
      const resolution = await resolveSources(
        {
          aws,
          answers,
          hosting: "ecs",
          account: ACCOUNT,
          region: REGION,
          partition: "aws",
          typed: inputs,
          address: addressOn(aws) as never,
          globalWatcherZones: async () => (await globalWatcherZones(aws, REGION)).value,
        },
        sourcesFor(catalogue, act),
      );
      const values = parametersFor({
        catalogue,
        act,
        answers,
        capabilitiesSha256: "e".repeat(64),
        resolution,
        extra: inputs,
      });
      const file = TEMPLATES[act.stack.name] as string;
      planned.set(act.id, values);
      // The fake install service: on an ECS plan with the tasks on it renders what only it may (U5's contract), then
      // plans what the template accepts and applies it.
      const plan =
        act.stack.name === STACK_NAMES.runtime
          ? {
              ...values,
              ...(await runtimePlan(
                parseTemplateStrict(readFileSync(new URL(`../../infra/cloudformation/${file}`, import.meta.url))),
                values,
              )),
            }
          : values;
      expect(refusals(file, plan), `${act.id} ${JSON.stringify(resolution.unread)}`).toEqual([]);
      make(act.stack.name, plan);
      if (act.stack.name === STACK_NAMES.edge) {
        const line = {
          ...ecsValuesForRender,
          account: ACCOUNT,
          lb_controller_service_account: plan.ControllerServiceAccount,
          edge_subnet_cidrs: plan.EdgeSubnetCidrs?.split(","),
          setup_secret_name: `wardensec/${INSTALL}/bootstrap-operator`,
        };
        const output = JSON.stringify(line)
          .replaceAll(ecsValuesForRender.account, ACCOUNT)
          .replaceAll("abcdefgh", INSTALL);
        const stack = stacks.get(STACK_NAMES.edge) as Stack;
        stack.outputs = { ValuesForRender: output };
      }
    }

    expect(visited).toEqual([
      "A00",
      "A01",
      "A02",
      "A03",
      "A05e",
      "A06",
      "A06c",
      "A07",
      "A08",
      "A10",
      // A04 and A16 read their rows through the console endpoint, so they wait for it.
      "A04",
      "A10b",
      "A11e",
      "A16",
    ]);
    // The hand-offs the walk passes, in their places: A09 between A08 and A10, A13 after A11e.
    const order = catalogue.acts.map((a) => a.id);
    expect(order.filter((id) => !skipped.has(id))).toEqual([
      "A00",
      "A01",
      "A02",
      "A03",
      "A04",
      "A05e",
      "A06",
      "A06c",
      "A07",
      "A08",
      "A09",
      "A10",
      "A10b",
      "A11e",
      "A13",
      "A16",
    ]);
    expect(calls.filter((c) => c.startsWith("eks:"))).toEqual([]);

    // A05e and A11e plan the one stack, network first and tasks second, in the zones read once and kept.
    expect(planned.get("A05e")).toMatchObject({
      InstallId: INSTALL,
      Workload: "off",
      ZoneA: "euc1-az1",
      ZoneB: "euc1-az2",
      S3PrefixListId: "pl-6ea54007",
      OrgId: "",
    });
    expect(planned.get("A11e")).toMatchObject({ Workload: "on", ZoneA: "euc1-az1", ZoneB: "euc1-az2" });
    // A11e sends nothing the install service renders: the image digest and the tasks' config pins are its own.
    for (const name of Object.keys(ECS_RENDERED)) expect(planned.get("A11e"), name).not.toHaveProperty(name);
    for (const name of Object.keys(ECS_RENDERED))
      expect(stacks.get(STACK_NAMES.runtime)?.parameters).toHaveProperty(name);
    // The hub on ECS: no cluster, Warden's own network, and Warden's own endpoints reused, the S3 gateway among them.
    expect(planned.get("A07")).toMatchObject({ EdgeZoneIds: "Z0123456789ABCDEFGHIJ" });
    expect(planned.get("A06")).toMatchObject({
      Hosting: "ecs",
      ClusterName: "",
      ClusterAuditLogGroup: "",
      OidcProviderArn: "",
      OidcIssuerHost: "",
      VpcId: VPC,
      EndpointSubnetIds: APP,
      EcsChecksSubnetId: "subnet-0123456789abcdef2",
      EcsEndpointSecurityGroupId: "sg-0123456789abcdef3",
      EndpointIngressCidr: "10.96.0.0/20",
      NatEgressCidrs: "203.0.113.7/32",
      ReuseS3EndpointId: S3_VPCE,
      ReuseEndpointIds: INTERFACE_VPCES,
      RouteTableIds: "",
      WardensecSourceAddressPrefix: "10.96.",
    });
    // The console endpoint on ECS: the ECS stack's network and cluster name, and no load balancer controller.
    expect(planned.get("A10")).toMatchObject({
      ClusterName: ECS_CLUSTER_NAME,
      VpcId: VPC,
      ClusterSecurityGroupId: CONSOLE_SG,
      InternetGatewayId: IGW,
      EdgeSubnetCidrs: "10.96.3.0/26,10.96.3.64/26",
      EdgeAvailabilityZones: "euc1-az1,euc1-az2",
      ControllerRoleArn: "",
      ControllerServiceAccount: "",
    });
  });

  it("refuses the hub's EKS default on an ECS install: the Rules hold the empty cluster name to Hosting=ecs", () => {
    expect(refusals("wardensec-hub.yaml", { Hosting: "eks", ClusterName: "" }).join(" ")).toContain(
      "Rule EksNamesItsCluster",
    );
  });

  it("refuses the EKS hub template without existing endpoints", () => {
    const file = "wardensec-hub.yaml";
    const params = { Hosting: "eks", ClusterName: "workloads" };
    expect(refusals(file, params)).toContain("Rule EksNamesItsCluster refuses the values");
    expect(refusals(file, { ...params, ReuseEndpointIds: INTERFACE_VPCES })).not.toContain(
      "Rule EksNamesItsCluster refuses the values",
    );
  });

  it("keeps the zones a stack holds, and asks for them typed when the region has fewer than two", async () => {
    const { stacks, aws } = account();
    const answers = ANSWERS.answers;
    stacks.set(STACK_NAMES.runtime, {
      status: "UPDATE_COMPLETE",
      parameters: { ZoneA: "euc1-az3", ZoneB: "euc1-az2" },
      outputs: {},
    });
    const held = await resolveSources(
      { aws, answers, hosting: "ecs", account: ACCOUNT, region: REGION, partition: "aws" },
      new Set(["ecsZoneA", "ecsZoneB"] as const),
    );
    expect([held.values.get("ecsZoneA"), held.values.get("ecsZoneB")]).toEqual(["euc1-az3", "euc1-az2"]);

    const lone: ReadOnlyAws = {
      call: (service, action, _input, output) =>
        Promise.resolve().then(() => {
          if (`${service}:${action}` === "ec2:DescribeSubnets")
            return output.parse({ Subnets: [{ AvailabilityZoneId: "euc1-az1" }] });
          throw new AwsCallError(service, action, "ValidationError", 400);
        }),
    };
    const none = await resolveSources(
      { aws: lone, answers, hosting: "ecs", account: ACCOUNT, region: REGION, partition: "aws" },
      new Set(["ecsZoneA"] as const),
    );
    expect(none.values.has("ecsZoneA")).toBe(false);
    expect(none.unread[0]?.why).toContain("--parameter ZoneA=");
  });

  it("reads no ECS stack and no new value on EKS: the hub says eks and the edge names the answered cluster", async () => {
    const { aws, calls } = account();
    const eks = { ...ANSWERS.answers, cluster: "demo-cluster" };
    const r = await resolveSources(
      { aws, answers: eks, account: ACCOUNT, region: REGION, partition: "aws" },
      new Set(["hosting", "consoleClusterName", "ecsChecksSubnetId", "ecsEndpointSecurityGroupId"] as const),
    );
    expect(r.values.get("hosting")).toBe("eks");
    expect(r.values.get("ecsChecksSubnetId")).toBe("");
    expect(r.values.get("ecsEndpointSecurityGroupId")).toBe("");
    expect(r.values.get("consoleClusterName")).toBe("demo-cluster");
    expect(calls).toEqual([]);
  });

  it.each([
    ["EcsChecksSubnetId", APP.split(",")[0] as string],
    ["EcsEndpointSecurityGroupId", CONSOLE_SG],
  ] as const)("refuses a %s override that differs from the ECS stack", async (name, value) => {
    const typed = { [name]: value };
    const { stacks, aws } = account();
    stacks.set(STACK_NAMES.runtime, {
      status: "UPDATE_COMPLETE",
      parameters: {},
      outputs: OUTPUTS[STACK_NAMES.runtime] ?? {},
    });
    const result = await resolveSources(
      { aws, answers: ANSWERS.answers, hosting: "ecs", account: ACCOUNT, region: REGION, partition: "aws", typed },
      new Set([keptSource("hub", "ReuseEndpointIds"), "ecsChecksSubnetId", "ecsEndpointSecurityGroupId"] as const),
    );
    expect(result.unread[0]).toMatchObject({ refuseDefault: true, refuseTyped: true });
    expect(result.values.size).toBe(0);
  });

  it("holds the ECS stack to the install id the base drew, as every other Warden stack", async () => {
    const { stacks, aws } = account();
    stacks.set(STACK_NAMES.base, { status: "CREATE_COMPLETE", parameters: { InstallId: INSTALL }, outputs: {} });
    stacks.set(STACK_NAMES.runtime, { status: "CREATE_COMPLETE", parameters: { InstallId: "zzzz2222" }, outputs: {} });
    const r = await resolveSources(
      { aws, answers: ANSWERS.answers, hosting: "ecs", account: ACCOUNT, region: REGION, partition: "aws" },
      new Set(["installId"] as const),
    );
    expect(r.values.has("installId")).toBe(false);
    expect(r.unread[0]?.why).toContain(STACK_NAMES.runtime);
  });

  it("closes the bootstrap window after A11e in the ECS walk's own words, never pointing at A11", () => {
    const due = closeDueLines("ecs").join(" ");
    expect(due).toContain("A11e");
    expect(due).not.toMatch(/--step A11\b|cluster-admin/);
    expect(closeChangeLines([], "ecs").join(" ")).toContain("R11 reads A11e done");
    expect(closeChangeLines([], "ecs").join(" ")).not.toContain("cluster-admin");
    expect(closeDueLines("eks", "v0.4.1")).toEqual([
      "The stack reads GateBootstrap=yes. Setup could not verify the install window's UTC deadline.",
      "Close the stack marker through the approved setup session.",
      `  read it:     ${releaseCommand("setup", "show", ["--step", "A11"], "v0.4.1")}`,
      `  approve it:  ${releaseCommand("setup", "do", ["--step", "A11", "--plan-sha", "<hash>", "--yes"], "v0.4.1")}`,
      "",
    ]);
  });

  it("reads the console endpoint's network from the ECS stack only once A05e has built it", async () => {
    const { stacks, aws } = account();
    await expect(ecsNetwork(aws as never)).rejects.toThrow(/does not exist yet: run A05e/);
    stacks.set(STACK_NAMES.runtime, { status: "CREATE_IN_PROGRESS", parameters: {}, outputs: {} });
    await expect(ecsNetwork(aws as never)).rejects.toThrow(/A05e has not finished/);
    stacks.set(STACK_NAMES.runtime, {
      status: "UPDATE_COMPLETE",
      parameters: {},
      outputs: OUTPUTS[STACK_NAMES.runtime] ?? {},
    });
    expect(await ecsNetwork(aws as never)).toEqual({
      VpcId: VPC,
      ClusterSecurityGroupId: CONSOLE_SG,
      InternetGatewayId: IGW,
      EdgeSubnetCidrs: "10.96.3.0/26,10.96.3.64/26",
      EdgeAvailabilityZones: "euc1-az1,euc1-az2",
    });
  });

  it("offers A05e and A11e on ECS only, and neither A05, A11 nor A17c there", () => {
    for (const id of ["A05e", "A11e"]) {
      expect(offeredOn("ecs", id)).toBe(true);
      expect(offeredOn("eks", id)).toBe(false);
    }
    for (const id of ["A05", "A11", "A17c"]) expect(offeredOn("ecs", id)).toBe(false);
    const ecs = ecsCatalogue();
    // Each act needs the act standing in for what it needs on EKS.
    expect(ecs.acts.find((a) => a.id === ACT.hub)?.needs).toContain("A05e");
    expect(ecs.acts.find((a) => a.id === ACT.firstRun)?.needs).toEqual(["A11e"]);
    for (const a of ecs.acts) for (const n of a.needs) expect(offeredOn("ecs", n), `${a.id} needs ${n}`).toBe(true);
  });

  it("prices the network on A05e and the tasks on A11e, each line once, and lists the resources each act makes", () => {
    const acts = ecsCatalogue().acts;
    const a05e = acts.find((a) => a.id === "A05e");
    const a11e = acts.find((a) => a.id === "A11e");
    const t = template("wardensec-ecs.yaml");
    const resources = Object.entries(t.Resources as Record<string, { Condition?: string }>);
    expect(a05e?.disclosure.creates.map((c) => c.logicalId).sort()).toEqual(
      resources
        .filter(([, r]) => r.Condition !== "WorkloadOn")
        .map(([id]) => id)
        .sort(),
    );
    expect(a11e?.disclosure.creates.map((c) => c.logicalId).sort()).toEqual(resources.map(([id]) => id).sort());
    const network = a05e?.disclosure.cost.map((c) => c.what) ?? [];
    const workload = a11e?.disclosure.cost.map((c) => c.what) ?? [];
    expect(network).toContain("NAT gateway");
    for (const [id, resource] of resources) {
      if ((resource as { Type?: string }).Type !== "AWS::ECS::Service") continue;
      const label = id.replace(/Service$/, " tasks");
      expect(network).not.toContain(label);
      expect(workload).toContain(label);
      expect(a11e?.disclosure.cost.find((c) => c.what === label)?.usdPerMonth).toBeGreaterThan(0);
    }
    expect(workload.filter((line) => network.includes(line))).toEqual([]);
  });
});
