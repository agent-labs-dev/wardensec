import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { ACT_SPECS, buildCatalogue } from "../../tools/acts/index.js";
import { parseTemplate } from "../../tools/cfn.js";
import { carriedOnUpdate } from "../../tools/param-class.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  ACCOUNT,
  awsFails,
  dnsEnvFor,
  estateAws,
  type FakeAws,
  IGW,
  NAT,
  PARENT_ZONE_ID,
  PRODUCT_ZONE,
  PRODUCT_ZONE_ID,
  REGION,
  VPC,
} from "../launch/__fixtures__/aws.js";
import { type FakeDnsServer, startFakeDns } from "../launch/__fixtures__/dns-server.js";
import { addressReader } from "./address.js";
import { ANSWER_KEYS, Answers } from "./answers.js";
import { bindCatalogue, type CatalogueFile } from "./catalogue.js";
import { type Resolution, type ResolveDeps, resolveSources } from "./resolve.js";
import { isParameterSource, type ParameterSource } from "./sources.js";
import { parameterProvenance, parametersFor } from "./walk.js";

// THE CLASS: a stack step that has already run meets, the next time it is planned, everything it made: the stack
// and its outputs, and the records, zones, subnets, endpoints and add-ons in the account. Planning it again is an
// UPDATE, and none of those may be mistaken for a stranger's: `warden setup show` must derive what it derived the first
// time.
//
// The test is a table over the step catalogue. For each step whose stack can already exist it reads the step's
// parameters twice from a fake account: once before the step has run (the baseline), and once with the step's own earlier
// work in place (its stack, seeded with every output its template declares, and the artefacts that stack made).
// Whatever the step could read the first time it must still read. The baseline is also held to reading the step's
// load-bearing parameters, so a world that cannot answer at all cannot pass for the right reason.

const ANSWER_SET = new Set<string>(ANSWER_KEYS);

type Where = "route53-here" | "elsewhere";

const answers = (whereDnsLives: Where) =>
  Answers.parse({
    v: 2,
    region: REGION,
    zone: "wardensec.example.com",
    cluster: "example-cluster",
    whereDnsLives,
    firstOperatorEmail: "you@example.com",
    stateRetentionDays: "30",
    watchScope: "this-account",
    trailLogGroupName: "/aws/cloudtrail/org",
    wardensecSourceAddressPrefix: "10.0.",
  });

const INSTALL = "zdwjx3gv";
const ALB_ARN = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-edge/0123456789abcdef0`;
const ALB_DNS = `wardensec-edge-1234567890.${REGION}.elb.amazonaws.com`;
const ALB_ZONE = "Z215JYRZR1TBD5";
const ISSUER = "oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE0123456789ABCDEF";
const HUB_VPCE = "vpce-0aaaaaaaaaaaaaaa1";
const HUB_S3_VPCE = "vpce-0aaaaaaaaaaaaaaa2";
const PRIVATE_A = "subnet-0aaaaaaaaaaaaaaa1";
const PRIVATE_B = "subnet-0aaaaaaaaaaaaaaa2";
const PUBLIC_A = "subnet-0bbbbbbbbbbbbbbb1";
const CONSOLE = "console.wardensec.example.com.";
const SIGNER = "sign.wardensec.example.com.";

type Step = "A05" | "A06" | "A07" | "A08" | "A10" | "A17";
const STACK_OF: Record<Step, string> = {
  A05: STACK_NAMES.cluster,
  A06: STACK_NAMES.hub,
  A07: STACK_NAMES.hubGlobal,
  A08: STACK_NAMES.address,
  A10: STACK_NAMES.edge,
  A17: STACK_NAMES.defend,
};

interface Act {
  id: string;
  stack?: { templateFile: string; parameters: { name: string; from: string }[] };
}
const NEW_RELEASE = "v0.0.0-beta.33";
const CATALOGUE_FILE = buildCatalogue({ release: NEW_RELEASE });
const ACTS = new Map((CATALOGUE_FILE.acts as unknown as Act[]).map((a) => [a.id, a]));
const BOUND_CATALOGUE = (() => {
  const loaded = bindCatalogue(CATALOGUE_FILE as unknown as CatalogueFile, { account: ACCOUNT, region: REGION });
  if (!loaded.ok) throw new Error(loaded.lines.join("\n"));
  return loaded.catalogue;
})();

// Every output the step's template declares, so a stack the test seeds is not thinner than the one AWS keeps.
function declaredOutputs(file: string): string[] {
  const text = readFileSync(
    new URL(`../../infra/cloudformation/${file.replace(/^.*\//, "")}`, import.meta.url),
    "utf8",
  );
  const outputs = (parseTemplate(text) as { Outputs?: Record<string, unknown> }).Outputs;
  return outputs === undefined ? [] : Object.keys(outputs);
}

// What an earlier run left in the account: each finished step's stack, in the order the steps run.
type Left = Partial<Record<Step, { parameters: Record<string, string>; outputs: Record<string, string> }>>;
const ORDER: readonly Step[] = ["A05", "A06", "A07", "A08", "A10", "A17"];

const subnet = (SubnetId: string, CidrBlock: string, AvailabilityZoneId: string, extra: object = {}) => ({
  SubnetId,
  CidrBlock,
  AvailabilityZoneId,
  AvailabilityZone: AvailabilityZoneId === "euc1-az1" ? "eu-central-1a" : "eu-central-1b",
  VpcId: VPC,
  MapPublicIpOnLaunch: false,
  Tags: [] as { Key: string; Value: string }[],
  ...extra,
});

// The account: example-cluster in a VPC with two private subnets behind a NAT (the launch fixtures' estate), plus the
// reads the resolver makes beyond the address acts', plus whatever the step being planned has already made.
function account(where: Where, left: Left, deniedStack?: string): FakeAws {
  const stacks = new Map<string, { parameters: Record<string, string>; outputs: Record<string, string> }>([
    [
      STACK_NAMES.base,
      { parameters: { InstallId: INSTALL }, outputs: { ReleaseBucketName: `wardensec-release-${ACCOUNT}-${INSTALL}` } },
    ],
  ]);
  for (const [step, stack] of Object.entries(left) as [Step, NonNullable<Left[Step]>][]) {
    stacks.set(STACK_OF[step], stack);
  }
  const madeBy = (step: Step) => left[step] !== undefined;
  const zones = [
    { Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: PRODUCT_ZONE.nameServers },
    // The address stack made this zone for a domain served elsewhere.
    ...(madeBy("A08") && where === "elsewhere" ? [PRODUCT_ZONE] : []),
  ];
  const aws = estateAws({ zones, topics: [`arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`] });
  aws.set("cloudformation:DescribeStacks", (input) => {
    if (input.StackName === deniedStack) awsFails("AccessDenied", 403);
    const s = stacks.get(String(input.StackName));
    if (s === undefined) awsFails("ValidationError", 400);
    return {
      Stacks: [
        {
          StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${String(input.StackName)}/0b1c2d3e-1111-4222-8333-444455556666`,
          StackName: String(input.StackName),
          StackStatus: "CREATE_COMPLETE",
          CreationTime: new Date("2026-10-31T17:00:00Z"),
          Parameters: Object.entries(s.parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
          Outputs: Object.entries(s.outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
        },
      ],
    };
  });
  aws.set("eks:DescribeCluster", (input) => ({
    cluster: {
      name: input.name,
      version: "1.33",
      resourcesVpcConfig: {
        vpcId: VPC,
        subnetIds: [PRIVATE_A, PRIVATE_B],
        clusterSecurityGroupId: "sg-0123456789abcdef0",
      },
      identity: { oidc: { issuer: `https://${ISSUER}` } },
    },
  }));
  aws.set("eks:DescribeAddon", (input) => {
    if (input.addonName === "vpc-cni") {
      return { addon: { addonName: "vpc-cni", configurationValues: '{"enableNetworkPolicy":"true"}' } };
    }
    // The agent is there only when the cluster stack put it there.
    if (madeBy("A05")) return { addon: { addonName: "eks-pod-identity-agent" } };
    return awsFails("ResourceNotFoundException", 404);
  });
  aws.set("iam:GetOpenIDConnectProvider", () => (madeBy("A05") ? {} : awsFails("NoSuchEntity", 404)));
  aws.set("eks:DescribeNodegroup", () => ({ nodegroup: { subnets: [PRIVATE_A] } }));
  aws.set("organizations:DescribeOrganization", () => {
    throw new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400);
  });
  aws.set("ec2:DescribeSubnets", () => ({
    Subnets: [
      subnet(PRIVATE_A, "10.0.0.0/19", "euc1-az1"),
      subnet(PRIVATE_B, "10.0.32.0/19", "euc1-az2"),
      subnet(PUBLIC_A, "10.0.64.0/20", "euc1-az1", { MapPublicIpOnLaunch: true }),
      // The edge stack's two subnets.
      ...(madeBy("A10")
        ? [
            subnet("subnet-0eeeeeeeeeeeeeee1", "10.0.96.0/26", "euc1-az1", {
              Tags: [{ Key: "wardensec:edge", Value: "wardensec-edge" }],
            }),
            subnet("subnet-0eeeeeeeeeeeeeee2", "10.0.96.64/26", "euc1-az2", {
              Tags: [{ Key: "wardensec:edge", Value: "wardensec-edge" }],
            }),
          ]
        : []),
    ],
  }));
  aws.set("ec2:DescribeVpcs", () => ({
    Vpcs: [
      {
        VpcId: VPC,
        CidrBlock: "10.0.0.0/16",
        CidrBlockAssociationSet: [{ CidrBlock: "10.0.0.0/16", CidrBlockState: { State: "associated" } }],
      },
    ],
  }));
  aws.set("ec2:DescribeRouteTables", () => ({
    RouteTables: [
      {
        RouteTableId: "rtb-0abcdef012345678b",
        Associations: [{ Main: true }, { Main: false, SubnetId: PUBLIC_A }],
        Routes: [{ DestinationCidrBlock: "0.0.0.0/0", GatewayId: IGW, State: "active" }],
      },
      {
        RouteTableId: "rtb-0abcdef012345678a",
        Associations: [
          { Main: false, SubnetId: PRIVATE_A },
          { Main: false, SubnetId: PRIVATE_B },
        ],
        Routes: [
          { DestinationCidrBlock: "10.0.0.0/16", GatewayId: "local", State: "active" },
          { DestinationCidrBlock: "0.0.0.0/0", NatGatewayId: NAT, State: "active" },
        ],
      },
    ],
  }));
  aws.set("ec2:DescribeNatGateways", () => ({
    NatGateways: [{ NatGatewayId: NAT, State: "available", NatGatewayAddresses: [{ PublicIp: "203.0.113.10" }] }],
  }));
  aws.set("iam:GetRole", (input) => ({
    Role: {
      RoleName: String(input.RoleName),
      Arn: `arn:aws:iam::${ACCOUNT}:role/${String(input.RoleName)}`,
      AssumeRolePolicyDocument: "%7B%7D",
    },
  }));
  aws.set("ec2:DescribeVpcEndpoints", () => ({
    VpcEndpoints: madeBy("A06")
      ? [
          {
            VpcEndpointId: HUB_VPCE,
            ServiceName: `com.amazonaws.${REGION}.sts`,
            VpcEndpointType: "Interface",
            PrivateDnsEnabled: true,
            State: "available",
            NetworkInterfaceIds: ["eni-0aaaaaaaaaaaaaaa1"],
          },
          {
            VpcEndpointId: HUB_S3_VPCE,
            ServiceName: `com.amazonaws.${REGION}.s3`,
            VpcEndpointType: "Gateway",
            State: "available",
            RouteTableIds: ["rtb-0abcdef012345678a"],
          },
        ]
      : [],
  }));
  if (madeBy("A10")) {
    // The two alias records the edge stack wrote in the zone.
    const alias = (Name: string) => ({
      Name,
      Type: "A",
      AliasTarget: { HostedZoneId: ALB_ZONE, DNSName: `${ALB_DNS}.`, EvaluateTargetHealth: false },
    });
    aws.set("elasticloadbalancing:DescribeLoadBalancers", ({ LoadBalancerArns }) => ({
      LoadBalancers:
        Array.isArray(LoadBalancerArns) && LoadBalancerArns.includes(ALB_ARN)
          ? [{ LoadBalancerArn: ALB_ARN, DNSName: ALB_DNS, CanonicalHostedZoneId: ALB_ZONE }]
          : [],
    }));
    aws.set("route53:ListResourceRecordSets", (input) => ({
      ResourceRecordSets:
        input.StartRecordName === undefined
          ? [alias(CONSOLE), alias(SIGNER)]
          : [alias(CONSOLE), alias(SIGNER)].filter((r) => r.Name === `${String(input.StartRecordName)}.`),
      IsTruncated: false,
    }));
    aws.set("cloudformation:DescribeStackResources", (input) => ({
      StackResources: [
        {
          ResourceType: "AWS::Route53::RecordSet",
          ResourceStatus: "CREATE_COMPLETE",
          PhysicalResourceId: input.LogicalResourceId === "ConsoleAddress" ? CONSOLE.slice(0, -1) : SIGNER.slice(0, -1),
        },
      ],
    }));
  }
  return aws;
}

const servers: FakeDnsServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

async function blind() {
  const server = await startFakeDns({}, () => ({ drop: true }));
  servers.push(server);
  return dnsEnvFor(server);
}

async function plan(step: Step, where: Where, left: Left, deniedStack?: string) {
  const aws = account(where, left, deniedStack);
  const reader = addressReader({
    aws: aws.aws,
    region: REGION,
    account: ACCOUNT,
    installId: INSTALL,
    dns: await blind(),
  });
  const deps: ResolveDeps = {
    aws: aws.aws as unknown as ReadOnlyAws,
    answers: answers(where),
    account: ACCOUNT,
    region: REGION,
    partition: "aws",
    release: { bucket: `wardensec-release-${ACCOUNT}-${INSTALL}`, release: NEW_RELEASE },
    // The delegation is A09's, not under test; the facts are the real reads.
    address: {
      facts: reader.facts,
      delegation: () => Promise.resolve({ ok: true, value: { nameServers: PRODUCT_ZONE.nameServers } }),
    },
  };
  const wanted = new Set<ParameterSource>(
    (ACTS.get(step)?.stack?.parameters ?? [])
      .map((p) => p.from)
      .filter((f): f is ParameterSource => isParameterSource(f) && !ANSWER_SET.has(f)),
  );
  const resolution: Resolution = await resolveSources(deps, wanted);
  return { wanted, resolution };
}

const unreadOf = (r: Resolution) => new Map(r.unread.map((u) => [u.source, u.why]));

// What each step must be able to read before it has run, or the table proves nothing about it.
const LOAD_BEARING: Partial<Record<Step, readonly ParameterSource[]>> = {
  A05: ["clusterPrivateSubnetIds", "clusterPodIdentityAddon", "clusterExistingOidcProviderArn"],
  A06: ["clusterVpcId", "vpcRouteTableIds", "vpcS3EndpointId"],
  A08: ["addressExistingZoneId"],
  A10: [
    "addressVpcId",
    "addressClusterSecurityGroupId",
    "addressEdgeSubnetCidrs",
    "addressEdgeAvailabilityZones",
    "addressInternetGatewayId",
    "addressControllerRoleArn",
    "addressControllerServiceAccount",
    "addressPagerTopicArn",
  ],
};

// The stack the step left: every declared output, and the parameters it was last given (what it resolved the first time).
function leftBy(step: Step, first: Resolution, where: Where): Left[Step] {
  const act = ACTS.get(step);
  const outputs: Record<string, string> = {};
  for (const o of declaredOutputs(act?.stack?.templateFile ?? "")) outputs[o] = "x";
  const given = answers(where) as unknown as Record<string, unknown>;
  const parameters: Record<string, string> = { InstallId: INSTALL, Release: "v0.0.0-beta.28" };
  for (const p of act?.stack?.parameters ?? []) {
    const v = first.values.get(p.from as ParameterSource) ?? given[p.from];
    if (typeof v === "string") parameters[p.name] = v;
  }
  // What the approvers chose and the template does not default to: a value no first run of the step submitted.
  for (const name of approverChosen(step)) parameters[name] = chosen(name);
  const specific: Partial<Record<Step, Record<string, string>>> = {
    A06: { VpceIds: HUB_VPCE },
    A08: { ZoneId: where === "elsewhere" ? PRODUCT_ZONE_ID : PARENT_ZONE_ID },
    A10: { AlbArn: ALB_ARN },
  };
  return { parameters, outputs: { ...outputs, ...specific[step] } };
}

// THE RULE: an update never silently changes what an approver chose. The approver-chosen parameters of a step are
// the ones the step leaves to the template's default on a first install (its `defaulted` table) that the class model
// says an update carries (tools/param-class.ts carriedOnUpdate); none of them is listed by hand here.
const SPEC_OF = (step: Step) => ACT_SPECS.find((a) => a.id === step);
function approverChosen(step: Step): string[] {
  return Object.keys(SPEC_OF(step)?.stack?.defaulted ?? {})
    .filter(carriedOnUpdate)
    .sort();
}
const chosen = (name: string) => `chosen-${name}`;
const keptSource = (step: Step, name: string): string => `kept.${SPEC_OF(step)?.stack?.nameKey}.${name}`;

function bound(step: Step) {
  const act = BOUND_CATALOGUE.acts.find((a) => a.id === step);
  if (act === undefined) throw new Error(`no ${step}`);
  return { catalogue: BOUND_CATALOGUE, act };
}

const VERSIONS = { helperCodeVersion: "h-ver", responderCodeVersion: "r-ver", signerCodeVersion: "s-ver" };
function parametersOf(step: Step, where: Where, r: Resolution, extra: Record<string, string> = {}) {
  const { catalogue, act } = bound(step);
  return {
    parameters: parametersFor({
      catalogue,
      act,
      answers: answers(where),
      capabilitiesSha256: "c".repeat(64),
      versions: VERSIONS,
      resolution: r,
      extra,
    }),
    lines: parameterProvenance(catalogue, act, { extra, resolution: r }),
  };
}

const TABLE: { step: Step; where: Where }[] = [
  { step: "A05", where: "route53-here" },
  { step: "A06", where: "route53-here" },
  { step: "A07", where: "route53-here" },
  { step: "A08", where: "route53-here" },
  { step: "A08", where: "elsewhere" },
  { step: "A10", where: "route53-here" },
  { step: "A10", where: "elsewhere" },
  { step: "A17", where: "route53-here" },
];

describe("a step whose stack already exists plans an update, and refuses nothing its own earlier work made", () => {
  for (const { step, where } of TABLE) {
    it(`${step} (${where}): reads in the update everything it read the first time`, async () => {
      // The install as it stood when the step first ran: every step before it done, none of its own.
      const priors: Left = {};
      for (const earlier of ORDER.slice(0, ORDER.indexOf(step))) {
        const r = await plan(earlier, where, priors);
        priors[earlier] = leftBy(earlier, r.resolution, where);
      }
      const first = await plan(step, where, priors);
      for (const source of LOAD_BEARING[step] ?? []) {
        if (!first.wanted.has(source)) continue;
        expect(first.resolution.values.has(source), `${step} baseline: ${source} was not read`).toBe(true);
      }
      const again = await plan(step, where, { ...priors, [step]: leftBy(step, first.resolution, where) });
      const before = unreadOf(first.resolution);
      const newlyUnread = [...unreadOf(again.resolution)].filter(([source]) => !before.has(source));
      expect(newlyUnread, `${step} (${where}) could not read these in the update`).toEqual([]);
      for (const source of first.resolution.values.keys()) {
        expect(
          again.resolution.values.has(source),
          `${step} (${where}): ${source} was read the first time and not in the update`,
        ).toBe(true);
      }
    });
  }
});

describe("re-planning a step keeps the values its stack already has", () => {
  const WITH_CHOICES = TABLE.filter(({ step }) => approverChosen(step).length > 0);

  it("the table covers a step with approver-chosen parameters at all (A05, A06, A07, A10)", () => {
    expect([...new Set(WITH_CHOICES.map((t) => t.step))].sort()).toEqual(["A05", "A06", "A07", "A10"]);
  });

  for (const { step, where } of WITH_CHOICES) {
    it(`${step} (${where}): the update reads every approver-chosen value off the stack; the release-bound ones move`, async () => {
      const priors: Left = {};
      for (const earlier of ORDER.slice(0, ORDER.indexOf(step))) {
        const r = await plan(earlier, where, priors);
        priors[earlier] = leftBy(earlier, r.resolution, where);
      }
      const { catalogue, act } = bound(step);
      const named = new Set((catalogue.parameters.get(act.id) ?? []).map((p) => p.name));
      for (const name of approverChosen(step)) {
        expect(
          named.has(name),
          `${step}: ${name} is approver-chosen and the step does not read it from its stack`,
        ).toBe(true);
      }

      // First install: no stack, so the template's default applies and the card says so.
      const first = await plan(step, where, priors);
      const fresh = parametersOf(step, where, first.resolution).parameters;
      // The template's default applies: left out, or stated by the catalogue where the step states it.
      const stated = bound(step).catalogue.defaults.get(act.id) ?? {};
      for (const name of approverChosen(step)) expect(fresh[name], `${step} first run: ${name}`).toBe(stated[name]);

      // Update: the stack holds what the approvers chose, from an older release.
      const again = await plan(step, where, { ...priors, [step]: leftBy(step, first.resolution, where) });
      const { parameters, lines } = parametersOf(step, where, again.resolution);
      const stack = STACK_OF[step];
      for (const name of approverChosen(step)) {
        expect(parameters[name], `${step} (${where}): ${name} was reset on the update`).toBe(chosen(name));
        expect(lines.join("\n")).toContain(
          `${name.padEnd(26)} ← read from stack ${stack}: this step keeps the ${name} it already has`,
        );
      }
      // The release-bound ones are the new release's, never the stack's.
      for (const p of act ? (catalogue.parameters.get(act.id) ?? []) : []) {
        if (p.from === "release") expect(parameters[p.name]).toBe(NEW_RELEASE);
        if (p.from === "signerCodeVersion") expect(parameters[p.name]).toBe("s-ver");
        if (p.from === "capabilitiesSha256") expect(parameters[p.name]).toBe("c".repeat(64));
      }
    });

    it(`${step} (${where}): a value typed on this run wins, and the card says it was typed`, async () => {
      const priors: Left = {};
      for (const earlier of ORDER.slice(0, ORDER.indexOf(step))) {
        const r = await plan(earlier, where, priors);
        priors[earlier] = leftBy(earlier, r.resolution, where);
      }
      const first = await plan(step, where, priors);
      const again = await plan(step, where, { ...priors, [step]: leftBy(step, first.resolution, where) });
      const [name] = approverChosen(step);
      if (name === undefined) throw new Error("unreachable");
      const { parameters, lines } = parametersOf(step, where, again.resolution, { [name]: "typed-now" });
      expect(parameters[name]).toBe("typed-now");
      const mine = lines.filter((l) => l.trim().startsWith(name));
      expect(mine).toEqual([`  ${name.padEnd(26)} ← you typed it for this step only`]);
      // The others are still the stack's.
      for (const other of approverChosen(step).filter((n) => n !== name)) expect(parameters[other]).toBe(chosen(other));
    });
  }

  it("A10: a stack that cannot be read is not reset to the default; the step is refused until it can", async () => {
    const priors: Left = {};
    for (const earlier of ORDER.slice(0, ORDER.indexOf("A10"))) {
      const r = await plan(earlier, "route53-here", priors);
      priors[earlier] = leftBy(earlier, r.resolution, "route53-here");
    }
    const denied = await plan("A10", "route53-here", priors, STACK_NAMES.edge);
    const source = keptSource("A10", "SessionHours") as ParameterSource;
    const u = denied.resolution.unread.find((x) => x.source === source);
    expect(u?.refuseDefault, "SessionHours must be refused, not defaulted").toBe(true);
    expect(u?.refuseTyped).not.toBe(true);
  });

  it("every approver-chosen parameter in a step's defaulted table is read from the stack (none is hand-listed)", () => {
    for (const spec of ACT_SPECS) {
      if (spec.stack === undefined) continue;
      const act = ACTS.get(spec.id);
      const named = new Set((act?.stack?.parameters ?? []).map((p) => p.name));
      for (const name of Object.keys(spec.stack.defaulted ?? {})) {
        const owns = carriedOnUpdate(name);
        expect(named.has(name), `${spec.id}: ${name}`).toBe(owns);
      }
    }
  });
});
