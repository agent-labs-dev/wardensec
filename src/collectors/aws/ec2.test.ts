import {
  DescribeAddressesCommand,
  DescribeIamInstanceProfileAssociationsCommand,
  DescribeImageAttributeCommand,
  type DescribeImageAttributeCommandInput,
  DescribeImagesCommand,
  DescribeInstanceAttributeCommand,
  DescribeInstancesCommand,
  type DescribeInstancesCommandInput,
  DescribeKeyPairsCommand,
  DescribeLaunchTemplateVersionsCommand,
  DescribeManagedPrefixListsCommand,
  DescribeNatGatewaysCommand,
  DescribeNetworkInterfacesCommand,
  type DescribeNetworkInterfacesCommandInput,
  DescribeSecurityGroupsCommand,
  DescribeSnapshotAttributeCommand,
  type DescribeSnapshotAttributeCommandInput,
  DescribeSnapshotsCommand,
  DescribeSubnetsCommand,
  DescribeVolumesCommand,
  DescribeVpcEndpointsCommand,
  EC2Client,
  GetEbsEncryptionByDefaultCommand,
  GetInstanceMetadataDefaultsCommand,
  GetSnapshotBlockPublicAccessStateCommand,
  type NetworkInterface,
  type NetworkInterfaceType,
} from "@aws-sdk/client-ec2";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { FakeClock } from "./__fixtures__/clock.js";
import {
  ACCOUNT,
  accessDenied,
  HOME_REGION,
  makeCtx,
  notFound,
  serverError,
  throttled,
} from "./__fixtures__/context.js";
import {
  ALB_ARN,
  ALB_ENI_DESCRIPTION,
  address,
  CP_ENI_ID,
  CP_ENI_IP,
  EDGE_CIDRS,
  EDGE_SUBNET_A,
  EDGE_SUBNET_B,
  EIP,
  edgeEni,
  edgeSubnet,
  eni,
  guardDutyEndpointEni,
  IMAGE_ID,
  INSTANCE_ID,
  image,
  imdsDefaults,
  instance,
  instanceWithoutMetadataOptions,
  NAT_IP,
  natGateway,
  OTHER_VPC_ID,
  offlineEc2Clients,
  PRIVATE_PERMISSIONS,
  PUBLIC_PERMISSIONS,
  profileAssociation,
  regionOf,
  SECOND_REGION,
  SHARED_PERMISSIONS,
  SNAPSHOT_ID,
  securityGroup,
  snapshot,
  VPCE_ENI_ID,
  VPCE_ENI_IP,
  VPCE_ID,
  vpcEndpoint,
} from "./__fixtures__/ec2.js";
import { albEniDescription, collectEc2, EC2_PAGE_SIZE, edgeEniKind, eniPinRole, eniRoleOf } from "./ec2.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const ec2 = mockClient(EC2Client);
const INSTANCE_2 = "i-0123456789abcdef1";
// The second instance's own addresses: org_egress beside the EIP and the NAT, each once.
const INSTANCE_PUBLIC_IP = "198.51.100.30";
const INSTANCE_IPV6 = "2001:db8:1::5";
const SNAPSHOT_2 = "snap-0123456789abcdef1";
const IMAGE_2 = "ami-0123456789abcdef1";
const deps = { clients: offlineEc2Clients() };

const ALL_APIS = [
  "ec2:DescribeKeyPairs",
  "ec2:DescribeInstances",
  "ec2:DescribeSecurityGroups",
  "ec2:GetInstanceMetadataDefaults",
  "ec2:DescribeIamInstanceProfileAssociations",
  "ec2:DescribeAddresses",
  "ec2:DescribeNatGateways",
  "ec2:DescribeVpcEndpoints",
  "ec2:DescribeNetworkInterfaces",
  "ec2:GetSnapshotBlockPublicAccessState",
  "ec2:GetEbsEncryptionByDefault",
  "ec2:DescribeVolumes",
  "ec2:DescribeSnapshots",
  "ec2:DescribeSnapshotAttribute",
  "ec2:DescribeImages",
  "ec2:DescribeImageAttribute",
];

function volumeMocks() {
  ec2.on(GetEbsEncryptionByDefaultCommand).resolves({ EbsEncryptionByDefault: true });
  ec2.on(DescribeVolumesCommand).resolves({ Volumes: [{ VolumeId: "vol-0123456789abcdef0", Encrypted: false }] });
}

// Two instance pages, two snapshots (one public), two images (one shared), one of each network object.
function happyMocks() {
  ec2
    .on(DescribeKeyPairsCommand)
    .resolves({ KeyPairs: [{ KeyName: "example-key", KeyType: "rsa", CreateTime: new Date("2026-07-01T00:00:00Z") }] });
  ec2.on(DescribeInstancesCommand).callsFake((input: DescribeInstancesCommandInput) =>
    input.NextToken === undefined
      ? { Reservations: [{ Instances: [instance()] }], NextToken: "p2" }
      : {
          Reservations: [
            {
              Instances: [
                instance({
                  InstanceId: INSTANCE_2,
                  PublicIpAddress: INSTANCE_PUBLIC_IP,
                  NetworkInterfaces: [
                    {
                      Association: { PublicIp: INSTANCE_PUBLIC_IP },
                      // A ULA beside the global address: private space is never an egress.
                      Ipv6Addresses: [{ Ipv6Address: INSTANCE_IPV6 }, { Ipv6Address: "fd12:3456::7" }],
                    },
                  ],
                }),
              ],
            },
            { Instances: [] },
          ],
        },
  );
  ec2.on(DescribeSecurityGroupsCommand).resolves({ SecurityGroups: [securityGroup()] });
  ec2.on(GetInstanceMetadataDefaultsCommand).resolves(imdsDefaults());
  ec2
    .on(DescribeIamInstanceProfileAssociationsCommand)
    .resolves({ IamInstanceProfileAssociations: [profileAssociation()] });
  ec2.on(DescribeAddressesCommand).resolves({ Addresses: [address()] });
  ec2.on(DescribeNatGatewaysCommand).resolves({ NatGateways: [natGateway()] });
  ec2.on(DescribeVpcEndpointsCommand).resolves({ VpcEndpoints: [vpcEndpoint()] });
  ec2.on(DescribeNetworkInterfacesCommand).resolves({ NetworkInterfaces: [eni("control_plane"), eni("endpoint")] });
  ec2.on(GetSnapshotBlockPublicAccessStateCommand).resolves({ State: "block-new-sharing", ManagedBy: "account" });
  volumeMocks();
  ec2.on(DescribeSnapshotsCommand).resolves({ Snapshots: [snapshot(), snapshot(SNAPSHOT_2)] });
  ec2.on(DescribeSnapshotAttributeCommand).callsFake((input: DescribeSnapshotAttributeCommandInput) => ({
    SnapshotId: input.SnapshotId,
    CreateVolumePermissions: input.SnapshotId === SNAPSHOT_2 ? PUBLIC_PERMISSIONS : PRIVATE_PERMISSIONS,
  }));
  ec2.on(DescribeImagesCommand).resolves({ Images: [image(), image(IMAGE_2)] });
  ec2.on(DescribeImageAttributeCommand).callsFake((input: DescribeImageAttributeCommandInput) => ({
    ImageId: input.ImageId,
    LaunchPermissions: input.ImageId === IMAGE_2 ? SHARED_PERMISSIONS : PRIVATE_PERMISSIONS,
  }));
}

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function bodies(pages: RawPage[], api: string): Record<string, unknown>[] {
  return pages.filter((p) => p.source.api === api).map((p) => p.body as Record<string, unknown>);
}

describe("ec2 collector", () => {
  beforeEach(() => {
    ec2.reset();
    ec2.on(DescribeKeyPairsCommand).resolves({ KeyPairs: [] });
  });
  afterEach(() => ec2.reset());

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectEc2(ctx, deps, sink)).rejects.toThrow(/per region/);
  });

  it("stamps each launch key pair type onto its instances and survives a denied pair listing", async () => {
    happyMocks();
    const ok = makeCtx({ region: HOME_REGION });
    await collectEc2(ok.ctx, deps, ok.sink);
    const bodies = ok.pages
      .filter((p) => p.source.api === "ec2:DescribeInstances")
      .flatMap((p) => (p.body as { Reservations: { Instances: Record<string, unknown>[] }[] }).Reservations)
      .flatMap((r) => r.Instances);
    expect(bodies[0]).toMatchObject({
      KeyName: "example-key",
      KeyPairType: "rsa",
      KeyPairsRead: true,
      KeyPairsState: "read",
      KeyPairMatch: "matched",
    });

    ec2.reset();
    happyMocks();
    ec2.on(DescribeKeyPairsCommand).rejects(accessDenied("UnauthorizedOperation"));
    const denied = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(denied.ctx, deps, denied.sink);
    expect(r.receipt.status).not.toBe("FAILED");
    expect(r.counts.instances).toBe(2);
    const deniedBodies = denied.pages
      .filter((p) => p.source.api === "ec2:DescribeInstances")
      .flatMap((p) => (p.body as { Reservations: { Instances: Record<string, unknown>[] }[] }).Reservations)
      .flatMap((x) => x.Instances);
    expect(deniedBodies[0]).toMatchObject({ KeyPairsRead: false, KeyPairsState: "denied" });
    expect(deniedBodies[0]).not.toHaveProperty("KeyPairType");
  });

  const instanceBodies = (pages: RawPage[]): Record<string, unknown>[] =>
    pages
      .filter((p) => p.source.api === "ec2:DescribeInstances")
      .flatMap((p) => (p.body as { Reservations: { Instances: Record<string, unknown>[] }[] }).Reservations)
      .flatMap((x) => x.Instances);

  it("never stamps a reused key name created after launch as the launch key", async () => {
    happyMocks();
    ec2.on(DescribeKeyPairsCommand).resolves({
      KeyPairs: [{ KeyName: "example-key", KeyType: "ed25519", CreateTime: new Date("2026-09-01T00:00:00Z") }],
    });
    const t = makeCtx({ region: HOME_REGION });
    await collectEc2(t.ctx, deps, t.sink);
    const [first] = instanceBodies(t.pages);
    expect(first).toMatchObject({
      KeyPairsState: "read",
      KeyPairMatch: "replaced",
      CurrentKeyPairType: "ed25519",
      KeyPairCreateTime: "2026-09-01T00:00:00.000Z",
    });
    expect(first).not.toHaveProperty("KeyPairType");
  });

  it("keeps the launch key ambiguous when the pair time is missing or entries conflict, and absent when unlisted", async () => {
    happyMocks();
    ec2.on(DescribeKeyPairsCommand).resolves({ KeyPairs: [{ KeyName: "example-key", KeyType: "rsa" }] });
    const noTime = makeCtx({ region: HOME_REGION });
    await collectEc2(noTime.ctx, deps, noTime.sink);
    expect(instanceBodies(noTime.pages)[0]).toMatchObject({ KeyPairMatch: "ambiguous", CurrentKeyPairType: "rsa" });
    expect(instanceBodies(noTime.pages)[0]).not.toHaveProperty("KeyPairType");

    ec2.reset();
    happyMocks();
    ec2.on(DescribeKeyPairsCommand).resolves({
      KeyPairs: [
        { KeyName: "example-key", KeyType: "rsa", CreateTime: new Date("2026-07-01T00:00:00Z") },
        { KeyName: "example-key", KeyType: "ed25519", CreateTime: new Date("2026-07-01T00:00:00Z") },
      ],
    });
    const clash = makeCtx({ region: HOME_REGION });
    await collectEc2(clash.ctx, deps, clash.sink);
    expect(instanceBodies(clash.pages)[0]).toMatchObject({ KeyPairMatch: "conflicting" });
    expect(instanceBodies(clash.pages)[0]).not.toHaveProperty("KeyPairType");
    expect(instanceBodies(clash.pages)[0]).not.toHaveProperty("CurrentKeyPairType");
    expect(instanceBodies(clash.pages)[0]).not.toHaveProperty("KeyPairCreateTime");

    ec2.reset();
    happyMocks();
    ec2.on(DescribeKeyPairsCommand).resolves({ KeyPairs: [] });
    const absent = makeCtx({ region: HOME_REGION });
    await collectEc2(absent.ctx, deps, absent.sink);
    expect(instanceBodies(absent.pages)[0]).toMatchObject({ KeyPairsState: "read", KeyPairMatch: "absent" });
  });

  it("spends a one-call budget on instances, never on the optional key inventory", async () => {
    happyMocks();
    const t = makeCtx({ region: HOME_REGION, budget: { api_calls: new ApiCallBudget(1) } });
    const r = await collectEc2(t.ctx, deps, t.sink);
    expect(ec2.commandCalls(DescribeInstancesCommand).length).toBeGreaterThan(0);
    expect(ec2.commandCalls(DescribeKeyPairsCommand)).toHaveLength(0);
    expect(r.counts.instances).toBe(1);
    expect(instanceBodies(t.pages)[0]).toMatchObject({ KeyPairsState: "skipped", KeyPairsRead: false });
  });

  it("keeps instances when the key inventory is throttled past its retries", async () => {
    happyMocks();
    ec2.on(DescribeKeyPairsCommand).rejects(throttled("RequestLimitExceeded"));
    const t = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(t.ctx, deps, t.sink);
    expect(r.counts.instances).toBe(2);
    expect(instanceBodies(t.pages)[0]).toMatchObject({ KeyPairsState: "failed", KeyPairsRead: false });
    expect(instanceBodies(t.pages)[0]).not.toHaveProperty("KeyPairType");
  });

  it("reads every catalog API, never a B3-denied one, and streams one page per call", async () => {
    happyMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "ec2",
      account: ACCOUNT,
      region: HOME_REGION,
      status: "OK",
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.receipt.api_calls).toBe(pages.length);
    expect(r.counts).toEqual({
      instances: 2,
      instances_without_metadata_options: 0,
      security_groups: 1,
      instance_profile_assocs: 1,
      addresses: 1,
      nat_gateways: 1,
      vpc_endpoints: 1,
      enis: 2,
      snapshots: 2,
      snapshot_attributes: 2,
      volumes: 1,
      images: 2,
      image_attributes: 2,
      amis_in_use: 1,
      amis_described: 1,
    });
    expect(r.imds_defaults).toEqual({
      http_tokens: "required",
      http_put_response_hop_limit: 1,
      http_endpoint: "enabled",
      instance_metadata_tags: "disabled",
      managed_by: "account",
    });
    expect(r.snapshot_block_public_access).toBe("block-new-sharing");
    expect(r.egress).toEqual({ addresses: [INSTANCE_PUBLIC_IP, INSTANCE_IPV6, EIP], nat_gateway_ips: [NAT_IP] });
    expect(r.pins).toEqual({
      vpc_endpoint_ids: [VPCE_ID],
      enis: [
        { id: CP_ENI_ID, role: "control_plane", private_ip: CP_ENI_IP },
        { id: VPCE_ENI_ID, role: "endpoint", private_ip: VPCE_ENI_IP },
      ],
      suspect_enis: [],
    });

    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("ec2");
      expect(p.source.region).toBe(HOME_REGION);
    }
    const apis = apisOf(pages);
    for (const api of ALL_APIS) expect(apis).toContain(api);
    expect(apis.filter((a) => a === "ec2:DescribeInstances")).toHaveLength(2);
    expect(pages.filter((p) => p.source.api === "ec2:DescribeSnapshotAttribute").map((p) => p.source.page)).toEqual([
      1, 2,
    ]);
    expect(ec2.commandCalls(DescribeInstanceAttributeCommand)).toHaveLength(0);
    expect(ec2.commandCalls(DescribeLaunchTemplateVersionsCommand)).toHaveLength(0);

    // Allowlisted request parameters on the page, the real ones on the wire.
    expect(pages.find((p) => p.source.api === "ec2:DescribeSnapshots")?.source.request).toEqual({
      OwnerIds: "self",
      MaxResults: EC2_PAGE_SIZE,
    });
    expect(pages.find((p) => p.source.api === "ec2:DescribeNetworkInterfaces")?.source.request).toEqual({
      Scope: "all_interfaces",
      MaxResults: EC2_PAGE_SIZE,
    });
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)[0]?.args[0].input).toEqual({
      MaxResults: EC2_PAGE_SIZE,
      NextToken: undefined,
    });
    expect(ec2.commandCalls(DescribeSnapshotsCommand)[0]?.args[0].input).toEqual({
      OwnerIds: ["self"],
      MaxResults: EC2_PAGE_SIZE,
      NextToken: undefined,
    });
    expect(ec2.commandCalls(DescribeImagesCommand)[0]?.args[0].input).toEqual({
      Owners: ["self"],
      MaxResults: EC2_PAGE_SIZE,
      NextToken: undefined,
    });
    expect(ec2.commandCalls(DescribeSnapshotAttributeCommand).map((c) => c.args[0].input)).toEqual([
      { SnapshotId: SNAPSHOT_ID, Attribute: "createVolumePermission" },
      { SnapshotId: SNAPSHOT_2, Attribute: "createVolumePermission" },
    ]);
    expect(ec2.commandCalls(DescribeImageAttributeCommand).map((c) => c.args[0].input)).toEqual([
      { ImageId: IMAGE_ID, Attribute: "launchPermission" },
      { ImageId: IMAGE_2, Attribute: "launchPermission" },
    ]);

    // Page bodies: JSON-ready, keyed for the join.
    const instances = bodies(pages, "ec2:DescribeInstances");
    expect(instances[0]).toMatchObject({
      Reservations: [{ Instances: [{ InstanceId: INSTANCE_ID, LaunchTime: "2026-08-01T00:00:00.000Z" }] }],
    });
    expect(bodies(pages, "ec2:GetInstanceMetadataDefaults")[0]).toEqual(imdsDefaults());
    expect(bodies(pages, "ec2:GetSnapshotBlockPublicAccessState")[0]).toEqual({
      State: "block-new-sharing",
      ManagedBy: "account",
    });
    expect(bodies(pages, "ec2:DescribeVpcEndpoints")[0]).toMatchObject({
      VpcEndpoints: [{ VpcEndpointId: VPCE_ID, PolicyDocument: expect.stringContaining("aws:PrincipalOrgID") }],
    });
  });

  it("records a public snapshot and a shared image attribute as the page carries them", async () => {
    happyMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    await collectEc2(ctx, deps, sink);
    expect(bodies(pages, "ec2:DescribeSnapshotAttribute")).toEqual([
      { SnapshotId: SNAPSHOT_ID, CreateVolumePermissions: [] },
      { SnapshotId: SNAPSHOT_2, CreateVolumePermissions: [{ Group: "all" }] },
    ]);
    expect(bodies(pages, "ec2:DescribeImageAttribute")[1]).toEqual({
      ImageId: IMAGE_2,
      LaunchPermissions: [{ UserId: "210987654321" }],
    });
  });

  it("collects each region on its own client, receipt and pages", async () => {
    happyMocks();
    ec2.on(DescribeInstancesCommand).callsFake(async (_input: DescribeInstancesCommandInput, getClient) => {
      const region = await regionOf(getClient());
      return {
        Reservations: [{ Instances: [instance({ InstanceId: region === HOME_REGION ? INSTANCE_ID : INSTANCE_2 })] }],
      };
    });
    const home = makeCtx({ region: HOME_REGION });
    const second = makeCtx({ region: SECOND_REGION });
    const [a, b] = await Promise.all([
      collectEc2(home.ctx, deps, home.sink),
      collectEc2(second.ctx, deps, second.sink),
    ]);
    expect(a.receipt).toMatchObject({ region: HOME_REGION, status: "OK" });
    expect(b.receipt).toMatchObject({ region: SECOND_REGION, status: "OK" });
    expect(home.pages.every((p) => p.source.region === HOME_REGION)).toBe(true);
    expect(second.pages.every((p) => p.source.region === SECOND_REGION)).toBe(true);
    expect(bodies(home.pages, "ec2:DescribeInstances")[0]).toMatchObject({
      Reservations: [{ Instances: [{ InstanceId: INSTANCE_ID }] }],
    });
    expect(bodies(second.pages, "ec2:DescribeInstances")[0]).toMatchObject({
      Reservations: [{ Instances: [{ InstanceId: INSTANCE_2 }] }],
    });
    expect(home.ctx.limiters.bucket(`ec2/${ACCOUNT}/${HOME_REGION}`).currentRate).toBe(5);
  });

  it("an instance without MetadataOptions is counted and still streamed", async () => {
    happyMocks();
    ec2.on(DescribeInstancesCommand).resolves({
      Reservations: [{ Instances: [instance(), instanceWithoutMetadataOptions({ InstanceId: INSTANCE_2 })] }],
    });
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt.status).toBe("OK");
    expect(r.counts).toMatchObject({ instances: 2, instances_without_metadata_options: 1 });
    const page = bodies(pages, "ec2:DescribeInstances")[0] as { Reservations: { Instances: object[] }[] } | undefined;
    expect(page?.Reservations[0]?.Instances[1]).toMatchObject({ InstanceId: INSTANCE_2 });
    expect(page?.Reservations[0]?.Instances[1]).not.toHaveProperty("MetadataOptions");
  });

  it("stops at the page budget with PARTIAL(PaginationIncomplete) and still reads the other APIs", async () => {
    happyMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { page_budget: 1 });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete", next_token_exhausted: false });
    expect(r.counts.instances).toBe(1);
    expect(apisOf(pages).filter((a) => a === "ec2:DescribeInstances")).toHaveLength(1);
    for (const api of ALL_APIS) expect(apisOf(pages)).toContain(api);
  });

  it("stops with BudgetExhausted when the account's call budget runs out; unread attributes are pages_skipped", async () => {
    happyMocks();
    // The key pair listing, two instance pages + eleven single/list reads, then the first snapshot attribute is
    // the fifteenth call.
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION, budget: { api_calls: new ApiCallBudget(15) } });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "BudgetExhausted",
      next_token_exhausted: false,
      api_calls: 15,
      pages_skipped: 1,
    });
    expect(r.counts).toMatchObject({ snapshots: 2, snapshot_attributes: 1, images: 0, image_attributes: 0 });
    expect(apisOf(pages)).not.toContain("ec2:DescribeImages");
    expect(ec2.commandCalls(DescribeImagesCommand)).toHaveLength(0);
  });

  it("a deadline already past FAILS the primary read with BudgetExhausted and makes no call", async () => {
    happyMocks();
    const clock = new FakeClock();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION, clock, budget: { deadline_ms: clock.now() - 1 } });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted", api_calls: 0, pages: 0 });
    expect(pages).toHaveLength(0);
    expect(ec2.commandCalls(DescribeInstancesCommand)).toHaveLength(0);
  });

  it("FAILS with AccessDenied when DescribeInstances is denied and calls nothing after it", async () => {
    happyMocks();
    ec2.on(DescribeInstancesCommand).rejects(accessDenied("UnauthorizedOperation"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      expected_actions_denied: ["ec2:DescribeInstances"],
      errors: [{ api: "ec2:DescribeInstances", code: "UnauthorizedOperation", count: 1 }],
    });
    expect(apisOf(pages)).toEqual([]);
    expect(ec2.commandCalls(DescribeKeyPairsCommand)).toHaveLength(0);
    expect(r.imds_defaults).toBeNull();
    expect(ec2.commandCalls(GetInstanceMetadataDefaultsCommand)).toHaveLength(0);
  });

  it("a denied secondary read is PARTIAL(AccessDenied) with the action named; everything else still collected", async () => {
    happyMocks();
    ec2.on(GetInstanceMetadataDefaultsCommand).rejects(accessDenied("UnauthorizedOperation"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["ec2:GetInstanceMetadataDefaults"],
    });
    expect(r.imds_defaults).toBeNull();
    expect(apisOf(pages)).not.toContain("ec2:GetInstanceMetadataDefaults");
    for (const api of ALL_APIS.filter((a) => a !== "ec2:GetInstanceMetadataDefaults")) {
      expect(apisOf(pages)).toContain(api);
    }
    expect(r.counts.image_attributes).toBe(2);
  });

  it("a denied attribute read stops that tail: PARTIAL(AccessDenied), the rest counted as pages_skipped", async () => {
    happyMocks();
    ec2.on(DescribeSnapshotAttributeCommand).rejects(accessDenied("UnauthorizedOperation"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["ec2:DescribeSnapshotAttribute"],
      pages_skipped: 2,
    });
    expect(ec2.commandCalls(DescribeSnapshotAttributeCommand)).toHaveLength(1);
    expect(apisOf(pages)).not.toContain("ec2:DescribeSnapshotAttribute");
    expect(r.counts).toMatchObject({ snapshots: 2, snapshot_attributes: 0, images: 2, image_attributes: 2 });
  });

  it("a snapshot deleted between the listing and its attribute read is an error entry on an OK receipt", async () => {
    happyMocks();
    ec2.on(DescribeSnapshotAttributeCommand, { SnapshotId: SNAPSHOT_ID }).rejects(notFound("InvalidSnapshot.NotFound"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      errors: [{ api: "ec2:DescribeSnapshotAttribute", code: "InvalidSnapshot.NotFound", count: 1 }],
      expected_actions_denied: [],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.counts).toMatchObject({ snapshots: 2, snapshot_attributes: 1, images: 2, image_attributes: 2 });
    expect(bodies(pages, "ec2:DescribeSnapshotAttribute").map((b) => b.SnapshotId)).toEqual([SNAPSHOT_2]);
  });

  it("a persistent throttle in an attribute tail halts every later tail: PARTIAL(Throttled), the rest pages_skipped", async () => {
    happyMocks();
    ec2.on(DescribeSnapshotAttributeCommand, { SnapshotId: SNAPSHOT_ID }).rejects(throttled("RequestLimitExceeded"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      // Neither snapshot attribute landed and both images were never asked.
      pages_skipped: 4,
      expected_actions_denied: [],
    });
    expect(ec2.commandCalls(DescribeSnapshotAttributeCommand)).toHaveLength(3);
    expect(ec2.commandCalls(DescribeImageAttributeCommand)).toHaveLength(0);
    // The region-wide image listing still ran: only the per-resource tails halt on a throttle.
    expect(apisOf(pages)).toContain("ec2:DescribeImages");
    expect(r.counts).toMatchObject({ snapshots: 2, snapshot_attributes: 0, images: 2, image_attributes: 0 });
  });

  it("an ENI with a pin-shaped description but no service-managed facts is suspect, never a pin", async () => {
    happyMocks();
    const spoofedControlPlane = eni("control_plane", {
      NetworkInterfaceId: "eni-0badbadbadbadbad0",
      Description: "Amazon EKS example-cluster",
      RequesterManaged: false,
      RequesterId: "AIDAEXAMPLE0000000009",
      PrivateIpAddress: "10.0.9.99",
    });
    // Managed and endpoint-shaped, but neither the vpc_endpoint type nor a listed endpoint's ENI.
    const strayEndpoint = eni("endpoint", {
      NetworkInterfaceId: "eni-0badbadbadbadbad1",
      InterfaceType: "interface",
      PrivateIpAddress: "10.0.9.98",
    });
    ec2.on(DescribeNetworkInterfacesCommand).resolves({
      NetworkInterfaces: [eni("control_plane"), eni("endpoint"), spoofedControlPlane, strayEndpoint],
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt.status).toBe("OK");
    expect(r.counts.enis).toBe(4);
    expect(r.pins.enis).toEqual([
      { id: CP_ENI_ID, role: "control_plane", private_ip: CP_ENI_IP },
      { id: VPCE_ENI_ID, role: "endpoint", private_ip: VPCE_ENI_IP },
    ]);
    expect(r.pins.suspect_enis).toEqual([
      { id: "eni-0badbadbadbadbad0", role: "control_plane", private_ip: "10.0.9.99" },
      { id: "eni-0badbadbadbadbad1", role: "endpoint", private_ip: "10.0.9.98" },
    ]);
  });

  it("an attribute read that fails on one resource continues with the next", async () => {
    happyMocks();
    ec2.on(DescribeSnapshotAttributeCommand, { SnapshotId: SNAPSHOT_ID }).rejects(serverError());
    const { ctx, sink, clock } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed" });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.receipt.errors).toContainEqual({
      api: "ec2:DescribeSnapshotAttribute",
      code: "InternalFailure",
      count: 3,
    });
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(r.counts).toMatchObject({ snapshots: 2, snapshot_attributes: 1, image_attributes: 2 });
  });

  it("persistent throttling on one API is PARTIAL(Throttled), slows the bucket, and the rest is still read", async () => {
    happyMocks();
    ec2.on(DescribeNetworkInterfacesCommand).rejects(throttled("RequestLimitExceeded"));
    const { ctx, sink, pages, clock } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toContainEqual({
      api: "ec2:DescribeNetworkInterfaces",
      code: "RequestLimitExceeded",
      count: 3,
    });
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(ctx.limiters.bucket(`ec2/${ACCOUNT}/${HOME_REGION}`).currentRate).toBeLessThan(5);
    expect(r.pins.enis).toEqual([]);
    expect(apisOf(pages)).toContain("ec2:DescribeImageAttribute");
  });

  it("the byte budget ends the scope: PARTIAL(ByteBudget) and the later APIs are unfetched", async () => {
    happyMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION, budget: { bytes_per_collector: 10 } });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget", next_token_exhausted: false, pages: 1 });
    expect(apisOf(pages)).toEqual(["ec2:DescribeInstances"]);
    expect(ec2.commandCalls(GetInstanceMetadataDefaultsCommand)).toHaveLength(0);
    expect(r.counts.snapshots).toBe(0);
  });
});

describe("eniRoleOf", () => {
  it("classifies by the documented description prefixes only", () => {
    expect(eniRoleOf("Amazon EKS example-cluster")).toBe("control_plane");
    expect(eniRoleOf(`VPC Endpoint Interface ${VPCE_ID}`)).toBe("endpoint");
    expect(eniRoleOf("Interface for NAT Gateway nat-0123456789abcdef0")).toBeNull();
    expect(eniRoleOf("amazon eks example-cluster")).toBeNull();
    expect(eniRoleOf(undefined)).toBeNull();
  });
});

describe("eniPinRole", () => {
  const listed = new Set([VPCE_ENI_ID]);
  it("pins only what the description says AND what an attacker cannot set", () => {
    const cp = { Description: "Amazon EKS example-cluster", RequesterManaged: true, InterfaceType: "interface" };
    expect(eniPinRole(cp, listed, CP_ENI_ID)).toBe("control_plane");
    expect(eniPinRole({ ...cp, RequesterManaged: false }, listed, CP_ENI_ID)).toBeNull();
    expect(eniPinRole({ ...cp, RequesterManaged: undefined }, listed, CP_ENI_ID)).toBeNull();
    const ep = { Description: `VPC Endpoint Interface ${VPCE_ID}`, RequesterManaged: true, InterfaceType: "interface" };
    expect(eniPinRole({ ...ep, InterfaceType: "vpc_endpoint" }, new Set(), "eni-0123456789abcdef7")).toBe("endpoint");
    expect(eniPinRole(ep, listed, VPCE_ENI_ID)).toBe("endpoint");
    expect(eniPinRole(ep, listed, "eni-0123456789abcdef7")).toBeNull();
    expect(eniPinRole(ep, listed, undefined)).toBeNull();
    expect(
      eniPinRole({ Description: "Interface for NAT Gateway", RequesterManaged: true }, listed, CP_ENI_ID),
    ).toBeNull();
  });
});

describe("ec2 collector: the prefix lists a security group names", () => {
  const LISTS = "ec2:DescribeManagedPrefixLists";
  const V4 = "com.amazonaws.global.cloudfront.origin-facing";
  const V6 = "com.amazonaws.global.ipv6.cloudfront.origin-facing";
  const naming = (GroupId: string, ...ids: string[]) =>
    securityGroup({
      GroupId,
      IpPermissions: [
        { IpProtocol: "tcp", FromPort: 443, ToPort: 443, PrefixListIds: ids.map((id) => ({ PrefixListId: id })) },
      ],
    });
  const groupsOf = (pages: readonly RawPage[]) =>
    pages
      .filter((p) => p.source.api === "ec2:DescribeSecurityGroups")
      .flatMap((p) => (p.body as { SecurityGroups: Record<string, unknown>[] }).SecurityGroups);
  const collect = async () => {
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const { receipt } = await collectEc2(ctx, deps, sink);
    return { receipt, pages, groups: groupsOf(pages) };
  };

  it("asks which are CloudFront's only when a group names one", async () => {
    happyMocks();
    const { receipt } = await collect();
    expect(receipt.status).toBe("OK");
    expect(ec2.commandCalls(DescribeManagedPrefixListsCommand)).toHaveLength(0);
  });

  it("marks AWS's own CloudFront lists by name and owner, each with its family, and no other list", async () => {
    happyMocks();
    ec2.on(DescribeSecurityGroupsCommand).resolves({
      SecurityGroups: [
        naming("sg-0aaaaaaaaaaaaaaa1", "pl-v6", "pl-v4", "pl-office"),
        naming("sg-0aaaaaaaaaaaaaaa2", "pl-fake", "pl-s3"),
      ],
    });
    ec2.on(DescribeManagedPrefixListsCommand).resolves({
      PrefixLists: [
        { PrefixListId: "pl-v4", PrefixListName: V4, OwnerId: "AWS" },
        { PrefixListId: "pl-v6", PrefixListName: V6, OwnerId: "AWS" },
        // The name without the owner, and an AWS list of another service.
        { PrefixListId: "pl-fake", PrefixListName: V4, OwnerId: "123456789012" },
        { PrefixListId: "pl-s3", PrefixListName: "com.amazonaws.us-east-1.s3", OwnerId: "AWS" },
      ],
    });
    const { receipt, groups } = await collect();
    expect(receipt.status).toBe("OK");
    expect(ec2.commandCalls(DescribeManagedPrefixListsCommand)).toHaveLength(1);
    expect(groups.map((g) => g.CloudFrontPrefixLists)).toEqual([
      [
        { PrefixListId: "pl-v4", AddressFamily: "IPv4" },
        { PrefixListId: "pl-v6", AddressFamily: "IPv6" },
      ],
      undefined,
    ]);
  });

  it("keeps the groups and says the lists were not read when AWS refuses", async () => {
    happyMocks();
    ec2.on(DescribeSecurityGroupsCommand).resolves({ SecurityGroups: [naming("sg-0aaaaaaaaaaaaaaa1", "pl-v4")] });
    ec2.on(DescribeManagedPrefixListsCommand).rejects(accessDenied("UnauthorizedOperation"));
    const { receipt, groups } = await collect();
    expect(receipt.status).toBe("OK");
    expect(receipt.errors.map((e) => e.api)).toContain(LISTS);
    expect(groups).toHaveLength(1);
    expect(groups[0]).not.toHaveProperty("CloudFrontPrefixLists");
  });
});

describe("ec2 collector: the console's edge subnets (CONSOLE_EDGE_SUBNET input)", () => {
  beforeEach(() => {
    ec2.reset();
    ec2.on(DescribeKeyPairsCommand).resolves({ KeyPairs: [] });
  });
  afterEach(() => ec2.reset());
  const edge = { subnet_cidrs: [...EDGE_CIDRS], alb_eni_description: ALB_ENI_DESCRIPTION };
  const ALB_A = "eni-0a00000000000000a";
  const ALB_B = "eni-0a00000000000000b";
  const GD_ENI = "eni-0d000000000000001";

  // The pin read (description filter) keeps its answer; the edge read (subnet filter) gets these interfaces.
  function edgeMocks(interfaces: NetworkInterface[]) {
    happyMocks();
    ec2
      .on(DescribeSubnetsCommand)
      .resolves({ Subnets: [edgeSubnet(EDGE_SUBNET_A, EDGE_CIDRS[0]), edgeSubnet(EDGE_SUBNET_B, EDGE_CIDRS[1])] });
    ec2
      .on(DescribeNetworkInterfacesCommand)
      .callsFake((input: DescribeNetworkInterfacesCommandInput) =>
        input.Filters?.[0]?.Name === "subnet-id"
          ? { NetworkInterfaces: interfaces }
          : { NetworkInterfaces: [eni("control_plane"), eni("endpoint")] },
      );
  }

  it("reads nothing more without the edge option", async () => {
    happyMocks();
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(ec2.commandCalls(DescribeSubnetsCommand)).toHaveLength(0);
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(1);
    expect(r.pins.edge).toBeUndefined();
  });

  it("the load balancer's and an endpoint's own interfaces are clean; instance, aws-K8S and Lambda ones are not", async () => {
    edgeMocks([
      edgeEni("alb", ALB_A),
      edgeEni("alb", ALB_B, { SubnetId: EDGE_SUBNET_B }),
      edgeEni("instance", "eni-0b000000000000001"),
      edgeEni("k8s_node", "eni-0b000000000000002"),
      edgeEni("lambda", "eni-0b000000000000003"),
      edgeEni("vpc_endpoint", "eni-0b000000000000004"),
      // The load balancer's description on an interface someone created is not the load balancer's.
      edgeEni("alb", "eni-0b000000000000005", { RequesterManaged: false, RequesterId: "AIDAEXAMPLE0000000009" }),
    ]);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { edge });
    expect(r.receipt).toMatchObject({ status: "OK", errors: [], expected_actions_denied: [] });
    expect(r.pins.edge).toEqual({
      status: "complete",
      subnets: 2,
      enis: 7,
      foreign: [
        {
          id: "eni-0b000000000000001",
          kind: "instance",
          requester_managed: false,
          type: "interface",
          instance: INSTANCE_ID,
        },
        {
          id: "eni-0b000000000000002",
          kind: "k8s_node",
          requester_managed: false,
          type: "interface",
          instance: INSTANCE_ID,
        },
        { id: "eni-0b000000000000003", kind: "lambda", requester_managed: true, type: "lambda" },
        { id: "eni-0b000000000000005", kind: "described_load_balancer", requester_managed: false, type: "interface" },
      ],
    });
    // Counted on the receipt, never streamed as evidence: the evidence is the same with or without the edge.
    expect(apisOf(pages)).not.toContain("ec2:DescribeSubnets");
    expect(apisOf(pages).filter((a) => a === "ec2:DescribeNetworkInterfaces")).toHaveLength(1);
    expect(r.receipt.api_calls).toBe(pages.length + 2);
    expect(r.pins.enis).toHaveLength(2);
    expect(ec2.commandCalls(DescribeSubnetsCommand)[0]?.args[0].input).toEqual({
      Filters: [{ Name: "cidr-block", Values: [...EDGE_CIDRS] }],
      MaxResults: EC2_PAGE_SIZE,
      NextToken: undefined,
    });
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)[1]?.args[0].input).toEqual({
      Filters: [{ Name: "subnet-id", Values: [EDGE_SUBNET_A, EDGE_SUBNET_B] }],
      MaxResults: EC2_PAGE_SIZE,
      NextToken: undefined,
    });
  });

  it("an interface endpoint's own interface opens no connection, so it is not beside the load balancer", async () => {
    edgeMocks([
      edgeEni("alb", ALB_A),
      edgeEni("alb", ALB_B, { SubnetId: EDGE_SUBNET_B }),
      guardDutyEndpointEni(GD_ENI),
    ]);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    expect((await collectEc2(ctx, deps, sink, { edge })).pins.edge).toEqual({
      status: "complete",
      subnets: 2,
      enis: 3,
      foreign: [],
    });
  });

  it("a tag, a description or the endpoint type alone proves nothing; the type and the instance are named", async () => {
    const attached = { InstanceId: INSTANCE_ID, DeviceIndex: 1, Status: "attached" as const };
    edgeMocks([
      edgeEni("alb", ALB_A),
      // GuardDuty's tag and an endpoint's description on an instance's interface anyone can create.
      guardDutyEndpointEni("eni-0d000000000000002", {
        InterfaceType: "interface",
        RequesterManaged: false,
        RequesterId: "AIDAEXAMPLE0000000009",
        Attachment: attached,
      }),
      // The endpoint type on an interface AWS does not manage.
      guardDutyEndpointEni("eni-0d000000000000003", { RequesterManaged: false }),
      // A type this code does not know, attached to nothing.
      edgeEni("instance", "eni-0d000000000000004", {
        InterfaceType: "example_new_type" as NetworkInterfaceType,
        Attachment: undefined,
      }),
    ]);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    expect((await collectEc2(ctx, deps, sink, { edge })).pins.edge?.foreign).toEqual([
      {
        id: "eni-0d000000000000002",
        kind: "instance",
        requester_managed: false,
        type: "interface",
        instance: INSTANCE_ID,
      },
      { id: "eni-0d000000000000003", kind: "vpc_endpoint", requester_managed: false, type: "vpc_endpoint" },
      { id: "eni-0d000000000000004", kind: "other", requester_managed: false, type: "example_new_type" },
    ]);
  });

  it("leaves out only the endpoint type, managed by AWS, under an endpoint's own description", async () => {
    edgeMocks([
      edgeEni("alb", ALB_A),
      // The endpoint type and AWS's management, under another description (a resource gateway's, say).
      guardDutyEndpointEni("eni-0d000000000000005", {
        Description: "Resource Gateway Interface rgw-0d0d0d0d0d0d0d0d0",
      }),
      // An endpoint's description, managed by AWS, on the plain interface type.
      guardDutyEndpointEni("eni-0d000000000000006", { InterfaceType: "interface" }),
      // The other way AWS writes an endpoint's description.
      guardDutyEndpointEni("eni-0d000000000000007", { Description: "VPC Endpoint Interface: vpce-0d0d0d0d0d0d0d0d1" }),
    ]);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    expect((await collectEc2(ctx, deps, sink, { edge })).pins.edge?.foreign).toEqual([
      { id: "eni-0d000000000000005", kind: "vpc_endpoint", requester_managed: true, type: "vpc_endpoint" },
      { id: "eni-0d000000000000006", kind: "vpc_endpoint", requester_managed: true, type: "interface" },
    ]);
  });

  it("states a kind from a description only when AWS manages the interface; otherwise it is what it calls itself", async () => {
    const plain = { InterfaceType: "interface" as const, Attachment: undefined };
    edgeMocks([
      edgeEni("alb", ALB_A),
      edgeEni("lambda", "eni-0d000000000000008", { ...plain, RequesterManaged: true }),
      edgeEni("lambda", "eni-0d000000000000009", { ...plain, RequesterManaged: false }),
      edgeEni("instance", "eni-0d00000000000000a", {
        ...plain,
        Description: "Interface for NAT Gateway nat-0d0d0d0d0d0d0d0d0",
        RequesterManaged: true,
      }),
      edgeEni("instance", "eni-0d00000000000000b", {
        ...plain,
        Description: "Interface for NAT Gateway nat-0d0d0d0d0d0d0d0d0",
        RequesterManaged: false,
      }),
      edgeEni("k8s_node", "eni-0d00000000000000c", { ...plain, RequesterManaged: false }),
    ]);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    expect((await collectEc2(ctx, deps, sink, { edge })).pins.edge?.foreign.map((f) => [f.id, f.kind])).toEqual([
      ["eni-0d000000000000008", "lambda"],
      ["eni-0d000000000000009", "described_lambda"],
      ["eni-0d00000000000000a", "nat_gateway"],
      ["eni-0d00000000000000b", "described_nat_gateway"],
      ["eni-0d00000000000000c", "described_k8s_node"],
    ]);
  });

  it("leaves out a same-CIDR subnet of another VPC once the load balancer names its VPC, and counts it when it cannot", async () => {
    const stranger = edgeEni("instance", "eni-0c000000000000001", { VpcId: OTHER_VPC_ID });
    edgeMocks([edgeEni("alb", ALB_A), stranger]);
    const withAlb = makeCtx({ region: HOME_REGION });
    expect((await collectEc2(withAlb.ctx, deps, withAlb.sink, { edge })).pins.edge?.foreign).toEqual([]);
    ec2.reset();
    edgeMocks([stranger]);
    const withoutAlb = makeCtx({ region: HOME_REGION });
    expect((await collectEc2(withoutAlb.ctx, deps, withoutAlb.sink, { edge })).pins.edge?.foreign).toEqual([
      {
        id: "eni-0c000000000000001",
        kind: "instance",
        requester_managed: false,
        type: "interface",
        instance: INSTANCE_ID,
      },
    ]);
  });

  it("no subnet with those blocks is a complete read with nothing beside the load balancer", async () => {
    edgeMocks([]);
    ec2.on(DescribeSubnetsCommand).resolves({ Subnets: [] });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { edge });
    expect(r.pins.edge).toEqual({ status: "complete", subnets: 0, enis: 0, foreign: [] });
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(1);
  });

  it("a denied DescribeSubnets is a coverage gap on the receipt and an unobserved edge, never a clean one", async () => {
    edgeMocks([edgeEni("instance", "eni-0b000000000000001")]);
    ec2.on(DescribeSubnetsCommand).rejects(accessDenied("UnauthorizedOperation"));
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { edge });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["ec2:DescribeSubnets"],
    });
    expect(r.pins.edge).toEqual({ status: "unobserved", reason: "AccessDenied", subnets: 0, enis: 0, foreign: [] });
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(1);
  });

  it("a denied interface read after the subnets is unobserved too; a primary failure never reaches the edge", async () => {
    edgeMocks([]);
    ec2
      .on(DescribeNetworkInterfacesCommand, {
        Filters: [{ Name: "subnet-id", Values: [EDGE_SUBNET_A, EDGE_SUBNET_B] }],
      })
      .rejects(accessDenied("UnauthorizedOperation"));
    const denied = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(denied.ctx, deps, denied.sink, { edge });
    expect(r.pins.edge).toEqual({ status: "unobserved", reason: "AccessDenied", subnets: 2, enis: 0, foreign: [] });
    expect(r.receipt.expected_actions_denied).toContain("ec2:DescribeNetworkInterfaces");
    ec2.reset();
    happyMocks();
    ec2.on(DescribeInstancesCommand).rejects(accessDenied("UnauthorizedOperation"));
    const failed = makeCtx({ region: HOME_REGION });
    const f = await collectEc2(failed.ctx, deps, failed.sink, { edge });
    expect(f.receipt.status).toBe("FAILED");
    expect(f.pins.edge).toBeUndefined();
    expect(ec2.commandCalls(DescribeSubnetsCommand)).toHaveLength(0);
  });
});

describe("albEniDescription and edgeEniKind", () => {
  it("names the load balancer's interfaces from its ARN, and nothing else", () => {
    expect(albEniDescription(ALB_ARN)).toBe(ALB_ENI_DESCRIPTION);
    expect(albEniDescription(ALB_ARN.replace("loadbalancer/app/", "loadbalancer/net/"))).toBeNull();
    expect(albEniDescription("not an arn")).toBeNull();
  });

  it("classifies by the type AWS sets before the description anyone can write", () => {
    expect(edgeEniKind({ InterfaceType: "vpc_endpoint", Description: "anything" })).toBe("vpc_endpoint");
    expect(edgeEniKind({ InterfaceType: "lambda" })).toBe("lambda");
    expect(edgeEniKind({ InterfaceType: "nat_gateway" })).toBe("nat_gateway");
    expect(edgeEniKind({ Description: "aws-K8S-i-0123456789abcdef0", Attachment: { InstanceId: INSTANCE_ID } })).toBe(
      "k8s_node",
    );
    expect(edgeEniKind({ InterfaceType: "network_load_balancer" })).toBe("load_balancer");
    expect(edgeEniKind({ Attachment: { InstanceId: INSTANCE_ID } })).toBe("instance");
    expect(edgeEniKind({})).toBe("other");
  });
});

describe("ec2 collector: the S3 gateway path's interfaces and endpoint policy (s3_path input)", () => {
  beforeEach(() => {
    ec2.reset();
    ec2.on(DescribeKeyPairsCommand).resolves({ KeyPairs: [] });
  });
  afterEach(() => ec2.reset());
  // The subnets the created S3 endpoint's tables route, one subnet beside them it does not, and the endpoints.
  const PATH_A = "subnet-05a0000000000000a";
  const PATH_B = "subnet-05a0000000000000b";
  const ELSEWHERE = "subnet-05a0000000000000c";
  const CREATED_S3 = "vpce-05300000000000001";
  const REUSED_S3 = "vpce-05300000000000002";
  const GONE_S3 = "vpce-05300000000000003";
  const NODE_SG = "sg-05000000000000001";
  const FN_SG = "sg-05000000000000002";
  const s3Path = { subnet_ids: [PATH_B, PATH_A], endpoint_ids: [CREATED_S3, REUSED_S3, GONE_S3] };
  const CREATED_POLICY = JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::example/*" }],
  });

  // A gateway endpoint as DescribeVpcEndpoints answers for one: route tables, no subnets or interfaces.
  function s3Gateway(id: string, over: Parameters<typeof vpcEndpoint>[0] = {}) {
    return vpcEndpoint({
      VpcEndpointId: id,
      VpcEndpointType: "Gateway",
      ServiceName: `com.amazonaws.${HOME_REGION}.s3`,
      PrivateDnsEnabled: false,
      RouteTableIds: ["rtb-05000000000000001"],
      SubnetIds: [],
      Groups: [],
      NetworkInterfaceIds: [],
      DnsEntries: [],
      ...over,
    });
  }

  // Interfaces as DescribeNetworkInterfaces answers for the path subnets: a node, a Lambda, an interface endpoint, a
  // trunk, and one in a subnet nobody named that the server returned anyway.
  const pathInterfaces: NetworkInterface[] = [
    edgeEni("instance", "eni-05e00000000000001", {
      SubnetId: PATH_A,
      Groups: [{ GroupId: NODE_SG, GroupName: "node" }],
    }),
    edgeEni("lambda", "eni-05e00000000000002", {
      SubnetId: PATH_B,
      Groups: [{ GroupId: FN_SG, GroupName: "fn" }],
    }),
    edgeEni("vpc_endpoint", "eni-05e00000000000003", { SubnetId: PATH_A, Groups: [] }),
    {
      ...edgeEni("instance", "eni-05e00000000000004", { SubnetId: PATH_B }),
      InterfaceType: "trunk",
      Description: "aws-k8s-trunk-eni",
      Groups: [
        { GroupId: NODE_SG, GroupName: "node" },
        { GroupId: FN_SG, GroupName: "fn" },
      ],
    },
    edgeEni("instance", "eni-05e00000000000005", {
      SubnetId: ELSEWHERE,
      Groups: [{ GroupId: NODE_SG, GroupName: "node" }],
    }),
  ];

  function pathMocks(interfaces: NetworkInterface[] = pathInterfaces) {
    happyMocks();
    ec2.on(DescribeVpcEndpointsCommand).resolves({
      VpcEndpoints: [
        vpcEndpoint(),
        s3Gateway(CREATED_S3, { PolicyDocument: CREATED_POLICY }),
        // A reused endpoint that carries no policy document: the default full-access policy, read as such.
        s3Gateway(REUSED_S3, { PolicyDocument: undefined }),
      ],
    });
    ec2
      .on(DescribeNetworkInterfacesCommand)
      .callsFake((input: DescribeNetworkInterfacesCommandInput) =>
        input.Filters?.[0]?.Name === "subnet-id"
          ? { NetworkInterfaces: interfaces }
          : { NetworkInterfaces: [eni("control_plane"), eni("endpoint")] },
      );
  }

  const KEPT_INTERFACES = [
    {
      id: "eni-05e00000000000001",
      subnet_id: PATH_A,
      interface_type: "interface",
      instance_id: INSTANCE_ID,
      group_ids: [NODE_SG],
    },
    {
      id: "eni-05e00000000000002",
      subnet_id: PATH_B,
      interface_type: "lambda",
      instance_id: null,
      group_ids: [FN_SG],
    },
    {
      id: "eni-05e00000000000003",
      subnet_id: PATH_A,
      interface_type: "vpc_endpoint",
      instance_id: null,
      group_ids: [],
    },
    {
      id: "eni-05e00000000000004",
      subnet_id: PATH_B,
      interface_type: "trunk",
      instance_id: INSTANCE_ID,
      group_ids: [NODE_SG, FN_SG],
    },
  ];

  it("reads and keeps nothing more without the input; no endpoint policy reaches the result", async () => {
    pathMocks();
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink);
    expect(r.s3_path).toBeUndefined();
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(1);
    expect(JSON.stringify({ ...r, receipt: null })).not.toMatch(/PolicyDocument|aws:PrincipalOrgID|s3:GetObject/);
  });

  it("keeps attachment, type and groups for interfaces in the named subnets only, with one filtered read", async () => {
    pathMocks();
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { s3_path: s3Path });
    expect(r.receipt).toMatchObject({ status: "OK", errors: [], expected_actions_denied: [] });
    expect(r.s3_path?.interfaces).toEqual({ status: "complete", subnet_ids: [PATH_A, PATH_B], enis: KEPT_INTERFACES });
    // Exactly those five fields: no description, address or tag of an interface leaves the collector this way.
    for (const e of r.s3_path?.interfaces.enis ?? []) {
      expect(Object.keys(e).sort()).toEqual(["group_ids", "id", "instance_id", "interface_type", "subnet_id"]);
    }
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)[1]?.args[0].input).toEqual({
      Filters: [{ Name: "subnet-id", Values: [PATH_A, PATH_B] }],
      MaxResults: EC2_PAGE_SIZE,
      NextToken: undefined,
    });
    // Counted on the receipt, never streamed: the evidence is the same with or without the input.
    expect(apisOf(pages).filter((a) => a === "ec2:DescribeNetworkInterfaces")).toHaveLength(1);
    expect(r.receipt.api_calls).toBe(pages.length + 1);
    // The pins are untouched by the path read.
    expect(r.pins.enis).toHaveLength(2);
    expect(r.counts.enis).toBe(2);
  });

  it("keeps the policy document for the named endpoint ids only, from the endpoint read the pins already make", async () => {
    pathMocks();
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { s3_path: s3Path });
    expect(r.s3_path?.endpoints).toEqual([
      {
        id: CREATED_S3,
        status: "read",
        endpoint_type: "Gateway",
        service_name: `com.amazonaws.${HOME_REGION}.s3`,
        policy_document: CREATED_POLICY,
      },
      {
        id: REUSED_S3,
        status: "read",
        endpoint_type: "Gateway",
        service_name: `com.amazonaws.${HOME_REGION}.s3`,
        policy_document: null,
      },
      // A drained listing that does not hold an id: the endpoint is gone, a fact, not a gap.
      { id: GONE_S3, status: "absent" },
    ]);
    // The interface endpoint nobody named keeps its policy out of the result.
    expect(JSON.stringify(r.s3_path)).not.toContain("aws:PrincipalOrgID");
    expect(ec2.commandCalls(DescribeVpcEndpointsCommand)).toHaveLength(1);
    expect(r.pins.vpc_endpoint_ids).toEqual([VPCE_ID, CREATED_S3, REUSED_S3]);
  });

  it("a refused interface read is a gap on the receipt and an unobserved view, never an empty list", async () => {
    pathMocks();
    ec2
      .on(DescribeNetworkInterfacesCommand, { Filters: [{ Name: "subnet-id", Values: [PATH_A, PATH_B] }] })
      .rejects(accessDenied("UnauthorizedOperation"));
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { s3_path: s3Path });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["ec2:DescribeNetworkInterfaces"],
    });
    expect(r.s3_path?.interfaces).toEqual({
      status: "unobserved",
      reason: "AccessDenied",
      subnet_ids: [PATH_A, PATH_B],
      enis: null,
    });
    // The endpoint read was not refused: its policies stand.
    expect(r.s3_path?.endpoints[0]).toMatchObject({ id: CREATED_S3, status: "read" });
  });

  it("a refused endpoint read leaves every named policy unobserved, never absent", async () => {
    pathMocks();
    ec2.on(DescribeVpcEndpointsCommand).rejects(accessDenied("UnauthorizedOperation"));
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { s3_path: s3Path });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect(r.receipt.expected_actions_denied).toContain("ec2:DescribeVpcEndpoints");
    expect(r.s3_path?.endpoints).toEqual([
      { id: CREATED_S3, status: "unobserved", reason: "AccessDenied" },
      { id: REUSED_S3, status: "unobserved", reason: "AccessDenied" },
      { id: GONE_S3, status: "unobserved", reason: "AccessDenied" },
    ]);
    expect(r.s3_path?.interfaces.status).toBe("complete");
  });

  it("a listing cut short keeps what it read and leaves the rest unobserved; an interface read cut short keeps none", async () => {
    pathMocks();
    ec2
      .on(DescribeVpcEndpointsCommand)
      .callsFake((input: { NextToken?: string }) =>
        input.NextToken === undefined
          ? { VpcEndpoints: [s3Gateway(CREATED_S3, { PolicyDocument: CREATED_POLICY })], NextToken: "e2" }
          : { VpcEndpoints: [s3Gateway(REUSED_S3)] },
      );
    ec2
      .on(DescribeNetworkInterfacesCommand)
      .callsFake((input: DescribeNetworkInterfacesCommandInput) =>
        input.Filters?.[0]?.Name !== "subnet-id"
          ? { NetworkInterfaces: [eni("control_plane"), eni("endpoint")] }
          : input.NextToken === undefined
            ? { NetworkInterfaces: pathInterfaces.slice(0, 2), NextToken: "n2" }
            : { NetworkInterfaces: pathInterfaces.slice(2) },
      );
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { page_budget: 1, s3_path: s3Path });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete", next_token_exhausted: false });
    expect(r.s3_path?.endpoints).toEqual([
      expect.objectContaining({ id: CREATED_S3, status: "read", policy_document: CREATED_POLICY }),
      { id: REUSED_S3, status: "unobserved", reason: "PaginationIncomplete" },
      { id: GONE_S3, status: "unobserved", reason: "PaginationIncomplete" },
    ]);
    expect(r.s3_path?.interfaces).toEqual({
      status: "partial",
      reason: "PaginationIncomplete",
      subnet_ids: [PATH_A, PATH_B],
      enis: null,
    });
  });

  it("an interface whose ids read back outside their grammar makes the read incomplete, never a smaller list", async () => {
    pathMocks([
      ...pathInterfaces,
      edgeEni("lambda", "eni-05e00000000000006", { SubnetId: PATH_A, Groups: [{ GroupId: "not-a-group" }] }),
    ]);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, { s3_path: s3Path });
    expect(r.s3_path?.interfaces).toEqual({
      status: "partial",
      reason: "SchemaRejected",
      subnet_ids: [PATH_A, PATH_B],
      enis: null,
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "SchemaRejected" });
    expect(r.receipt.errors).toContainEqual({
      api: "ec2:DescribeNetworkInterfaces",
      code: "InterfaceRejected",
      count: 1,
    });
  });

  it("a named id outside its grammar is never sent to AWS and is a gap, not an absence", async () => {
    pathMocks();
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(ctx, deps, sink, {
      s3_path: { subnet_ids: [PATH_A, "subnet-x,subnet-y"], endpoint_ids: [CREATED_S3, "vpce-*"] },
    });
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(1);
    expect(r.s3_path?.interfaces).toEqual({
      status: "unobserved",
      reason: "SchemaRejected",
      subnet_ids: [PATH_A],
      enis: null,
    });
    expect(r.s3_path?.endpoints).toEqual([
      expect.objectContaining({ id: CREATED_S3, status: "read" }),
      { id: "vpce-*", status: "unobserved", reason: "SchemaRejected" },
    ]);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "SchemaRejected" });
    expect(r.receipt.errors).toEqual(
      expect.arrayContaining([
        { api: "ec2:DescribeNetworkInterfaces", code: "SubnetIdRejected", count: 1 },
        { api: "ec2:DescribeVpcEndpoints", code: "EndpointIdRejected", count: 1 },
      ]),
    );
  });

  it("no named subnet is a complete read of nothing; a primary failure leaves the whole path unobserved", async () => {
    pathMocks();
    const none = makeCtx({ region: HOME_REGION });
    const r = await collectEc2(none.ctx, deps, none.sink, { s3_path: { subnet_ids: [], endpoint_ids: [REUSED_S3] } });
    expect(r.s3_path?.interfaces).toEqual({ status: "complete", subnet_ids: [], enis: [] });
    expect(r.s3_path?.endpoints).toEqual([expect.objectContaining({ id: REUSED_S3, status: "read" })]);
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(1);
    ec2.reset();
    pathMocks();
    ec2.on(DescribeInstancesCommand).rejects(accessDenied("UnauthorizedOperation"));
    const failed = makeCtx({ region: HOME_REGION });
    const f = await collectEc2(failed.ctx, deps, failed.sink, { s3_path: s3Path });
    expect(f.receipt.status).toBe("FAILED");
    expect(f.s3_path).toEqual({
      interfaces: { status: "unobserved", reason: "AccessDenied", subnet_ids: [PATH_A, PATH_B], enis: null },
      endpoints: [
        { id: CREATED_S3, status: "unobserved", reason: "AccessDenied" },
        { id: REUSED_S3, status: "unobserved", reason: "AccessDenied" },
        { id: GONE_S3, status: "unobserved", reason: "AccessDenied" },
      ],
    });
    expect(ec2.commandCalls(DescribeVpcEndpointsCommand)).toHaveLength(0);
    expect(ec2.commandCalls(DescribeNetworkInterfacesCommand)).toHaveLength(0);
  });
});
