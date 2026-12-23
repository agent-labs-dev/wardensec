import { describe, expect, it } from "vitest";
import { ACCOUNT, HOME_REGION } from "../../collectors/aws/__fixtures__/context.js";
import {
  address,
  CP_ENI_ID,
  eni,
  IMAGE_ID,
  INSTANCE_ID,
  image,
  imdsDefaults,
  instance,
  instanceWithoutMetadataOptions,
  NAT_ID,
  natGateway,
  PUBLIC_PERMISSIONS,
  profileAssociation,
  SHARED_PERMISSIONS,
  SNAPSHOT_ID,
  snapshot,
  VPCE_ENI_ID,
  VPCE_ID,
  vpcEndpoint,
} from "../../collectors/aws/__fixtures__/ec2.js";
import { jsonReady } from "../../collectors/aws/json.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { Ec2Join, isEc2Page } from "./ec2.js";

const SHA = "a".repeat(64);
const AT = "2026-09-08T06:00:00.000Z";
const INSTANCE_2 = "i-0123456789abcdef1";
const SNAPSHOT_2 = "snap-0123456789abcdef1";
const IMAGE_2 = "ami-0123456789abcdef1";

// A page as the ec2 collector streams it: the JSON-ready SDK response under its provenance.
function page(api: string, body: unknown, collector: RawPage["collector"] = "ec2"): RawPage {
  return {
    collector,
    source: { api, account: ACCOUNT, region: HOME_REGION, page: 1, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body: jsonReady(body),
  };
}

describe("Ec2Join: immediate kinds", () => {
  it("emits instances across reservations, the lifted IMDS defaults, and every network object on its page", () => {
    const join = new Ec2Join();
    const instances = join.absorb(
      page("ec2:DescribeInstances", {
        Reservations: [
          { Instances: [instance(), instanceWithoutMetadataOptions({ InstanceId: INSTANCE_2 })] },
          { Instances: [] },
        ],
      }),
    );
    expect(instances.map((i) => [i.kind, i.raw.InstanceId])).toEqual([
      ["ec2.instance", INSTANCE_ID],
      ["ec2.instance", INSTANCE_2],
    ]);
    expect(instances[0]?.raw).toMatchObject({
      MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 1 },
      LaunchTime: "2026-08-01T00:00:00.000Z",
      SecurityGroups: [{ GroupId: "sg-0123456789abcdef0" }],
    });
    expect(instances[1]?.raw).not.toHaveProperty("MetadataOptions");
    expect(instances[0]?.source.api).toBe("ec2:DescribeInstances");
    expect(instances[0]?.observed_at).toBe(AT);

    expect(join.absorb(page("ec2:GetInstanceMetadataDefaults", imdsDefaults()))).toEqual([
      expect.objectContaining({
        kind: "ec2.imds_defaults",
        raw: {
          HttpTokens: "required",
          HttpPutResponseHopLimit: 1,
          HttpEndpoint: "enabled",
          InstanceMetadataTags: "disabled",
          ManagedBy: "account",
        },
      }),
    ]);
    expect(
      join.absorb(
        page("ec2:DescribeIamInstanceProfileAssociations", {
          IamInstanceProfileAssociations: [profileAssociation()],
        }),
      ),
    ).toEqual([
      expect.objectContaining({
        kind: "ec2.instance_profile_assoc",
        raw: expect.objectContaining({ AssociationId: "iip-assoc-0123456789abcdef0", InstanceId: INSTANCE_ID }),
      }),
    ]);
    expect(join.absorb(page("ec2:DescribeAddresses", { Addresses: [address()] }))).toEqual([
      expect.objectContaining({ kind: "ec2.address", raw: expect.objectContaining({ PublicIp: "198.51.100.10" }) }),
    ]);
    expect(join.absorb(page("ec2:DescribeNatGateways", { NatGateways: [natGateway()] }))).toEqual([
      expect.objectContaining({ kind: "ec2.nat_gateway", raw: expect.objectContaining({ NatGatewayId: NAT_ID }) }),
    ]);
    expect(join.absorb(page("ec2:DescribeVpcEndpoints", { VpcEndpoints: [vpcEndpoint()] }))).toEqual([
      expect.objectContaining({
        kind: "ec2.vpc_endpoint",
        raw: expect.objectContaining({ VpcEndpointId: VPCE_ID, PolicyDocument: expect.stringContaining("Statement") }),
      }),
    ]);
    expect(
      join
        .absorb(page("ec2:DescribeNetworkInterfaces", { NetworkInterfaces: [eni("control_plane"), eni("endpoint")] }))
        .map((i) => [i.kind, i.raw.NetworkInterfaceId]),
    ).toEqual([
      ["ec2.eni", CP_ENI_ID],
      ["ec2.eni", VPCE_ENI_ID],
    ]);
    expect(join.unmapped).toEqual({});
    expect(join.finish()).toEqual([]);
  });

  it("emits an empty defaults record for an answer without AccountLevel (never set), counts unknown and bodiless pages", () => {
    const join = new Ec2Join();
    expect(join.absorb(page("ec2:GetInstanceMetadataDefaults", {}))).toEqual([
      expect.objectContaining({ kind: "ec2.imds_defaults", raw: {} }),
    ]);
    expect(join.absorb(page("ec2:DescribeVpcs", { Vpcs: [] }))).toEqual([]);
    expect(join.absorb(page("ec2:DescribeInstances", null))).toEqual([]);
    expect(join.unmapped).toEqual({ "ec2:DescribeVpcs": 1 });
  });

  it("emits one record per volume and one for the region's default volume encryption", () => {
    const join = new Ec2Join();
    const volumes = join.absorb(
      page("ec2:DescribeVolumes", { Volumes: [{ VolumeId: "vol-1" }, { VolumeId: "vol-2" }] }),
    );
    expect(volumes.map((i) => i.kind)).toEqual(["ec2.volume", "ec2.volume"]);
    expect(join.absorb(page("ec2:GetEbsEncryptionByDefault", { EbsEncryptionByDefault: false }))).toEqual([
      expect.objectContaining({ kind: "ec2.ebs_defaults", raw: { EbsEncryptionByDefault: false } }),
    ]);
  });

  it("lifts the launch template from the reserved aws:ec2launchtemplate tags when the SDK object is absent", () => {
    const join = new Ec2Join();
    const tagged = {
      InstanceId: "i-0abc0000000000001",
      Tags: [
        { Key: "aws:ec2launchtemplate:id", Value: "lt-0123456789abcdef0" },
        { Key: "aws:ec2launchtemplate:version", Value: "3" },
      ],
    };
    const explicit = {
      InstanceId: "i-0abc0000000000002",
      LaunchTemplate: { LaunchTemplateId: "lt-0fedcba9876543210", Version: "1" },
      Tags: [{ Key: "aws:ec2launchtemplate:id", Value: "lt-0123456789abcdef0" }],
    };
    const bare = { InstanceId: "i-0abc0000000000003", Tags: [{ Key: "Name", Value: "x" }] };
    const items = join.absorb(
      page("ec2:DescribeInstances", { Reservations: [{ Instances: [tagged, explicit, bare] }] }),
    );
    expect(items.map((i) => i.raw.LaunchTemplate)).toEqual([
      { LaunchTemplateId: "lt-0123456789abcdef0", Version: "3" },
      { LaunchTemplateId: "lt-0fedcba9876543210", Version: "1" },
      undefined,
    ]);
  });
});

describe("Ec2Join: snapshots and images", () => {
  it("joins a snapshot or image with its sharing attribute and leaves out one whose attribute never arrived", () => {
    const join = new Ec2Join();
    expect(join.absorb(page("ec2:DescribeSnapshots", { Snapshots: [snapshot(), snapshot(SNAPSHOT_2)] }))).toEqual([]);
    expect(
      join.absorb(
        page("ec2:DescribeSnapshotAttribute", { SnapshotId: SNAPSHOT_2, CreateVolumePermissions: PUBLIC_PERMISSIONS }),
      ),
    ).toEqual([]);
    expect(join.absorb(page("ec2:DescribeImages", { Images: [image(), image(IMAGE_2)] }))).toEqual([]);
    // A read that succeeded with no list at all is an empty list, not an unread attribute.
    join.absorb(page("ec2:DescribeImageAttribute", { ImageId: IMAGE_ID }));
    join.absorb(page("ec2:DescribeImageAttribute", { ImageId: IMAGE_2, LaunchPermissions: SHARED_PERMISSIONS }));
    const joined = join.finish();
    expect(joined.map((i) => [i.kind, i.raw.SnapshotId ?? i.raw.ImageId])).toEqual([
      ["ec2.snapshot", SNAPSHOT_2],
      ["ec2.image", IMAGE_ID],
      ["ec2.image", IMAGE_2],
    ]);
    expect(joined[0]?.raw).toMatchObject({
      SnapshotId: SNAPSHOT_2,
      Encrypted: true,
      StartTime: "2026-08-01T00:00:00.000Z",
      CreateVolumePermissions: [{ Group: "all" }],
    });
    expect(joined[1]?.raw).toMatchObject({ ImageId: IMAGE_ID, LaunchPermissions: [] });
    expect(joined[2]?.raw).toMatchObject({ ImageId: IMAGE_2, LaunchPermissions: [{ UserId: "210987654321" }] });
    expect(join.unjoined).toEqual({ "ec2.snapshot": 1 });
    // The joined items left exactly once.
    expect(join.finish()).toEqual([]);
    expect(
      join.absorb(page("ec2:DescribeSnapshotAttribute", { SnapshotId: SNAPSHOT_ID, CreateVolumePermissions: [] })),
    ).toEqual([]);
    expect(join.finish()).toEqual([]);
  });

  it("emits the region-level block-public-access answer as its own kind, State as it arrived", () => {
    const join = new Ec2Join();
    const items = join.absorb(
      page("ec2:GetSnapshotBlockPublicAccessState", { State: "block-new-sharing", ManagedBy: "account" }),
    );
    expect(items).toEqual([
      expect.objectContaining({
        kind: "ec2.snapshot_block_public_access",
        raw: { State: "block-new-sharing", ManagedBy: "account" },
      }),
    ]);
    expect(items[0]?.source.api).toBe("ec2:GetSnapshotBlockPublicAccessState");
    expect(items[0]?.observed_at).toBe(AT);
    // An answer without a State still leaves as a record: V-008 reads it as a region not read, never as blocked.
    expect(join.absorb(page("ec2:GetSnapshotBlockPublicAccessState", {}))).toEqual([
      expect.objectContaining({ kind: "ec2.snapshot_block_public_access", raw: {} }),
    ]);
    expect(join.unmapped).toEqual({});
    expect(join.finish()).toEqual([]);
  });
});

describe("isEc2Page", () => {
  it("is the collector, not the API", () => {
    expect(isEc2Page(page("ec2:DescribeInstances", {}))).toBe(true);
    expect(isEc2Page(page("iam:ListUsers", {}, "iam"))).toBe(false);
  });
});
