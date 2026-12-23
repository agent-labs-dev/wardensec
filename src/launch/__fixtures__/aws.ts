import type { ZodType } from "zod";
import { onTheWire } from "../../install/__fixtures__/aws-wire.js";
import { AwsCallError, type AwsCaller, type AwsCallOptions, type AwsService } from "../../install/aws-call.js";
import type { CheckContext } from "../address.js";
import { type DnsEnv, udpDnsClient } from "../dns.js";
import { launchLog } from "../log.js";
import { type FakeDnsServer, type FakeTable, rr } from "./dns-server.js";

// A fake AwsCaller for the launch tests, and one generic estate to run it against. Handlers are keyed
// "<service>:<Action>"; a call without one is AccessDenied, the way a missing IAM statement shows up. Every output still
// passes the caller's zod schema, so a fixture shaped unlike the real API fails the test instead of passing it.

export type FakeHandler = (input: Readonly<Record<string, unknown>>) => unknown;

export interface FakeCall {
  service: string;
  action: string;
  input: Readonly<Record<string, unknown>>;
}

export class FakeAwsFailure extends Error {
  constructor(
    readonly code: string,
    readonly httpStatus = 400,
  ) {
    super(code);
  }
}

export function awsFails(code: string, httpStatus = 400): never {
  throw new FakeAwsFailure(code, httpStatus);
}

export interface FakeAws {
  aws: AwsCaller;
  calls: FakeCall[];
  set(key: string, handler: FakeHandler): void;
}

export function fakeAws(handlers: Record<string, FakeHandler> = {}): FakeAws {
  const table = new Map(Object.entries(handlers));
  const calls: FakeCall[] = [];
  const aws: AwsCaller = {
    async call<T>(
      service: AwsService,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      _opts?: AwsCallOptions,
    ): Promise<T> {
      calls.push({ service, action, input });
      const handler = table.get(`${service}:${action}`);
      if (handler === undefined) throw new AwsCallError(service, action, "AccessDeniedException", 403);
      let raw: unknown;
      try {
        raw = onTheWire(service, action, await handler(input));
      } catch (e) {
        if (e instanceof FakeAwsFailure) throw new AwsCallError(service, action, e.code, e.httpStatus);
        throw e;
      }
      const parsed = output.safeParse(raw);
      if (!parsed.success) {
        throw new AwsCallError(service, action, "InvalidResponse", null, parsed.error.issues[0]?.message);
      }
      return parsed.data;
    },
  };
  return { aws, calls, set: (key, handler) => table.set(key, handler) };
}

// ---- the estate --------------------------------------------------------------------------------------------------------
// Account 111111111111 in eu-central-1; cluster example-cluster in a 10.0.0.0/16 VPC with two private subnets behind
// one NAT gateway; a load balancer controller trusted through IRSA; example.com at a Cloudflare-style provider; the
// product zone wardensec.example.com. Every name is fictional.

export const REGION = "eu-central-1";
export const ACCOUNT = "111111111111";
export const ADDRESS_STACK = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-address/0b1c2d3e-1111-4222-8333-444455556666`;
export const EDGE_STACK = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-edge/3f9a1c2e-1111-4222-8333-444455556666`;
export const VPC = "vpc-0123456789abcdef0";
export const CLUSTER_SG = "sg-0123456789abcdef0";
export const PRIVATE_A = "subnet-0aaaaaaaaaaaaaaa1";
export const PRIVATE_B = "subnet-0aaaaaaaaaaaaaaa2";
export const PUBLIC_A = "subnet-0bbbbbbbbbbbbbbb1";
export const NAT = "nat-0123456789abcdef0";
export const IGW = "igw-0123456789abcdef0";
export const ISSUER = "oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE0123456789ABCDEF";
export const CONTROLLER_ROLE = `arn:aws:iam::${ACCOUNT}:role/example-aws-lb-controller`;
export const CONTROLLER_SA = "system:serviceaccount:kube-system:aws-load-balancer-controller";
export const PRODUCT_ZONE_ID = "Z0PRODUCTZONE0000001";
export const PARENT_ZONE_ID = "Z0EXAMPLECOM00000001";
export const DELEGATION = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"];
export const PARENT_NS = ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"];

function trustDoc(statement: Record<string, unknown>): string {
  return encodeURIComponent(JSON.stringify({ Version: "2012-10-17", Statement: [statement] }));
}

export function irsaTrust(serviceAccount: string): string {
  return trustDoc({
    Effect: "Allow",
    Principal: { Federated: `arn:aws:iam::${ACCOUNT}:oidc-provider/${ISSUER}` },
    Action: "sts:AssumeRoleWithWebIdentity",
    Condition: { StringEquals: { [`${ISSUER}:sub`]: serviceAccount, [`${ISSUER}:aud`]: "sts.amazonaws.com" } },
  });
}

export const POD_IDENTITY_TRUST = trustDoc({
  Effect: "Allow",
  Principal: { Service: "pods.eks.amazonaws.com" },
  Action: ["sts:AssumeRole", "sts:TagSession"],
});

export interface EstateZone {
  Id: string;
  Name: string;
  nameServers: string[];
}

export interface EstateOptions {
  zones?: EstateZone[];
  roles?: { RoleName: string; Arn: string; AssumeRolePolicyDocument: string }[];
  podIdentity?: { namespace: string; serviceAccount: string }[];
  topics?: string[];
}

export const PRODUCT_ZONE: EstateZone = {
  Id: `/hostedzone/${PRODUCT_ZONE_ID}`,
  Name: "wardensec.example.com.",
  nameServers: DELEGATION,
};

export function estateAws(opts: EstateOptions = {}): FakeAws {
  const zones = opts.zones ?? [PRODUCT_ZONE];
  const roles = opts.roles ?? [
    { RoleName: "example-aws-lb-controller", Arn: CONTROLLER_ROLE, AssumeRolePolicyDocument: irsaTrust(CONTROLLER_SA) },
    {
      RoleName: "unrelated",
      Arn: `arn:aws:iam::${ACCOUNT}:role/unrelated`,
      AssumeRolePolicyDocument: POD_IDENTITY_TRUST,
    },
  ];
  const subnet = (id: string, cidr: string, az: string) => ({
    SubnetId: id,
    CidrBlock: cidr,
    AvailabilityZoneId: az,
    Tags: [],
  });
  return fakeAws({
    "route53:ListHostedZones": () => ({
      HostedZones: zones.map((z) => ({ Id: z.Id, Name: z.Name, Config: { PrivateZone: false } })),
      IsTruncated: false,
    }),
    // Route 53 lists by the reversed labels of the name, from the name asked for: a zone named exactly DNSName comes
    // first when it exists, and otherwise whatever sorts after it.
    "route53:ListHostedZonesByName": (input) => {
      const key = (name: string) => name.replace(/\.$/, "").split(".").reverse().join(".");
      const from = key(String(input.DNSName));
      const max = Number(input.MaxItems ?? "100");
      const after = [...zones]
        .filter((z) => key(z.Name) >= from)
        .sort((a, b) => key(a.Name).localeCompare(key(b.Name)));
      return {
        HostedZones: after.slice(0, max).map((z) => ({ Id: z.Id, Name: z.Name, Config: { PrivateZone: false } })),
        IsTruncated: after.length > max,
      };
    },
    "route53:GetHostedZone": (input) => {
      const z = zones.find((x) => x.Id.endsWith(`/${String(input.Id)}`));
      if (z === undefined) awsFails("NoSuchHostedZone", 404);
      return { HostedZone: { Id: z.Id, Name: z.Name }, DelegationSet: { NameServers: z.nameServers } };
    },
    "route53:ListResourceRecordSets": ({ HostedZoneId }) => ({
      ResourceRecordSets: zones
        .filter((zone) => zone.Id.endsWith(`/${HostedZoneId}`))
        .map((zone) => ({
          Name: `${zone.Name.replace(/\.$/, "")}.`,
          Type: "NS",
          TTL: 300,
        })),
      IsTruncated: false,
    }),
    "eks:DescribeCluster": (input) => ({
      cluster: {
        name: input.name,
        resourcesVpcConfig: { vpcId: VPC, subnetIds: [PRIVATE_A, PRIVATE_B], clusterSecurityGroupId: CLUSTER_SG },
        identity: { oidc: { issuer: `https://${ISSUER}` } },
      },
    }),
    "eks:ListPodIdentityAssociations": () => ({ associations: opts.podIdentity ?? [] }),
    "ec2:DescribeVpcs": () => ({
      Vpcs: [
        {
          VpcId: VPC,
          CidrBlockAssociationSet: [{ CidrBlock: "10.0.0.0/16", CidrBlockState: { State: "associated" } }],
        },
      ],
    }),
    "ec2:DescribeSubnets": () => ({
      Subnets: [
        subnet(PRIVATE_A, "10.0.0.0/19", "euc1-az1"),
        subnet(PRIVATE_B, "10.0.32.0/19", "euc1-az2"),
        subnet(PUBLIC_A, "10.0.64.0/20", "euc1-az1"),
      ],
    }),
    "ec2:DescribeRouteTables": () => ({
      RouteTables: [
        {
          RouteTableId: "rtb-0main000000000000",
          Associations: [{ Main: true }, { Main: false, SubnetId: PUBLIC_A }],
          Routes: [{ DestinationCidrBlock: "0.0.0.0/0", GatewayId: IGW }],
        },
        {
          RouteTableId: "rtb-0private000000000",
          Associations: [
            { Main: false, SubnetId: PRIVATE_A },
            { Main: false, SubnetId: PRIVATE_B },
          ],
          Routes: [
            { DestinationCidrBlock: "10.0.0.0/16", GatewayId: "local" },
            { DestinationCidrBlock: "0.0.0.0/0", NatGatewayId: NAT },
          ],
        },
      ],
    }),
    "ec2:DescribeNatGateways": () => ({
      NatGateways: [{ NatGatewayId: NAT, NatGatewayAddresses: [{ PublicIp: "203.0.113.10" }] }],
    }),
    "ec2:DescribeInternetGateways": () => ({ InternetGateways: [{ InternetGatewayId: IGW }] }),
    "ec2:DescribeInstances": () => ({
      Reservations: [{ Instances: [{ NetworkInterfaces: [{ Groups: [{ GroupId: CLUSTER_SG }] }] }] }],
    }),
    "ec2:DescribeNetworkInterfaces": () => ({ NetworkInterfaces: [] }),
    "iam:ListRoles": () => ({ Roles: roles, IsTruncated: false }),
    "sns:ListTopics": () => ({ Topics: (opts.topics ?? []).map((TopicArn) => ({ TopicArn })) }),
    "cloudtrail:DescribeTrails": () => ({
      trailList: [
        {
          TrailARN: `arn:aws:cloudtrail:us-east-1:${ACCOUNT}:trail/organization`,
          HomeRegion: "us-east-1",
          IsMultiRegionTrail: true,
        },
      ],
    }),
    "cloudtrail:GetTrailStatus": () => ({ IsLogging: true }),
  });
}

// Public DNS as the resolvers see it (recursive) and the parent's authoritative servers as the helper asks them. With
// `delegation` null the parent has no NS records for the product zone yet.
export function parentWorld(opts: { delegation?: string[] | null; aa?: boolean } = {}): {
  recursive: FakeTable;
  authoritative: FakeTable;
} {
  const recursive: FakeTable = {
    "example.com NS": { answers: PARENT_NS.map((ns) => rr("example.com", "NS", ns)) },
  };
  for (const ns of [...PARENT_NS, ...DELEGATION]) recursive[`${ns} A`] = { answers: [rr(ns, "A", "127.0.0.1")] };
  const authoritative: FakeTable = {};
  const delegation = opts.delegation === undefined ? DELEGATION : opts.delegation;
  if (delegation !== null) {
    authoritative["wardensec.example.com NS"] = {
      aa: opts.aa ?? false,
      authority: delegation.map((ns) => rr("wardensec.example.com", "NS", ns)),
    };
    recursive["wardensec.example.com NS"] = {
      answers: delegation.map((ns) => rr("wardensec.example.com", "NS", ns)),
    };
  }
  return { recursive, authoritative };
}

export interface FakeClock {
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  sleeps: number[];
}

export function fakeClock(start = Date.UTC(2026, 8, 12, 10, 0, 0), onSleep?: (count: number) => void): FakeClock {
  let t = start;
  const sleeps: number[] = [];
  return {
    now: () => t,
    sleep: (ms) => {
      sleeps.push(ms);
      t += ms;
      onSleep?.(sleeps.length);
      return Promise.resolve();
    },
    sleeps,
  };
}

export function dnsEnvFor(server: FakeDnsServer): DnsEnv {
  return {
    client: udpDnsClient(),
    resolvers: [{ host: "127.0.0.1", port: server.port }],
    authoritativePort: server.port,
    timeoutMs: 400,
  };
}

export function checkContext(
  aws: FakeAws,
  dns: DnsEnv,
  opts: { stackId?: string; functionName?: string; clock?: FakeClock; lines?: string[] } = {},
): CheckContext {
  const clock = opts.clock ?? fakeClock();
  return {
    aws: aws.aws,
    dns,
    region: REGION,
    account: ACCOUNT,
    stackId: opts.stackId ?? ADDRESS_STACK,
    functionName: opts.functionName ?? "wardensec-address",
    now: clock.now,
    sleep: clock.sleep,
    deadlineMs: clock.now() + 14 * 60_000,
    log: launchLog((line) => opts.lines?.push(line)),
  };
}
