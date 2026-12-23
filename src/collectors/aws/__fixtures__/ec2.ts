import {
  type Address,
  EC2Client,
  type GetInstanceMetadataDefaultsResult,
  type IamInstanceProfileAssociation,
  type Image,
  type Instance,
  type InstanceMetadataDefaultsResponse,
  type NatGateway,
  type NetworkInterface,
  type SecurityGroup,
  type Snapshot,
  type Subnet,
  type VpcEndpoint,
} from "@aws-sdk/client-ec2";
import type { Region } from "../../../model/primitives.js";
import type { Ec2ClientFactory, EniRole } from "../ec2.js";
import { ACCOUNT, HUB_ACCOUNT } from "./context.js";

// Example-shaped EC2 responses for the collector and join tests: RFC 5737 addresses, 123456789012-style ids.

export const SECOND_REGION: Region = "us-west-2";
export const CLUSTER_NAME = "example-cluster";
export const ORG_ID = "o-exampleorgid";
export const VPC_ID = "vpc-0123456789abcdef0";
export const SUBNET_ID = "subnet-0123456789abcdef0";
export const SG_ID = "sg-0123456789abcdef0";
export const INSTANCE_ID = "i-0123456789abcdef0";
export const IMAGE_ID = "ami-0123456789abcdef0";
export const SNAPSHOT_ID = "snap-0123456789abcdef0";
export const VPCE_ID = "vpce-0123456789abcdef0";
export const NAT_ID = "nat-0123456789abcdef0";
export const CP_ENI_ID = "eni-0123456789abcdef0";
export const VPCE_ENI_ID = "eni-0123456789abcdef1";
export const CP_ENI_IP = "10.0.1.5";
export const VPCE_ENI_IP = "10.0.1.6";
export const EIP = "198.51.100.10";
export const NAT_IP = "198.51.100.20";
export const INSTANCE_PROFILE_ARN = `arn:aws:iam::${ACCOUNT}:instance-profile/example-profile`;

const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

// Offline clients: aws-sdk-client-mock stubs send() on the class; a test tells regions apart through getClient().
export function offlineEc2Clients(): Ec2ClientFactory {
  return { ec2: (_account, region) => new EC2Client({ region, credentials: DUMMY_CREDENTIALS }) };
}

export function regionOf(client: { config: { region: () => Promise<string> } }): Promise<string> {
  return client.config.region();
}

export function instance(over: Partial<Instance> = {}): Instance {
  return {
    InstanceId: INSTANCE_ID,
    InstanceType: "t3.micro",
    State: { Code: 16, Name: "running" },
    ImageId: IMAGE_ID,
    IamInstanceProfile: { Arn: INSTANCE_PROFILE_ARN, Id: "AIPAEXAMPLE0000000001" },
    MetadataOptions: {
      State: "applied",
      HttpTokens: "required",
      HttpPutResponseHopLimit: 1,
      HttpEndpoint: "enabled",
      InstanceMetadataTags: "disabled",
    },
    SubnetId: SUBNET_ID,
    VpcId: VPC_ID,
    SecurityGroups: [{ GroupName: "example-sg", GroupId: SG_ID }],
    LaunchTime: new Date("2026-08-01T00:00:00Z"),
    Architecture: "x86_64",
    RootDeviceType: "ebs",
    SourceDestCheck: true,
    EnaSupport: true,
    KeyName: "example-key",
    Tags: [{ Key: "Name", Value: "example-node" }],
    ...over,
  };
}

// An instance the API returned without MetadataOptions at all.
export function instanceWithoutMetadataOptions(over: Partial<Instance> = {}): Instance {
  const { MetadataOptions: _dropped, ...bare } = instance(over);
  return bare;
}

export function imdsDefaults(over: Partial<InstanceMetadataDefaultsResponse> = {}): GetInstanceMetadataDefaultsResult {
  return {
    AccountLevel: {
      HttpTokens: "required",
      HttpPutResponseHopLimit: 1,
      HttpEndpoint: "enabled",
      InstanceMetadataTags: "disabled",
      ManagedBy: "account",
      ...over,
    },
  };
}

export function profileAssociation(over: Partial<IamInstanceProfileAssociation> = {}): IamInstanceProfileAssociation {
  return {
    AssociationId: "iip-assoc-0123456789abcdef0",
    InstanceId: INSTANCE_ID,
    IamInstanceProfile: { Arn: INSTANCE_PROFILE_ARN, Id: "AIPAEXAMPLE0000000001" },
    State: "associated",
    Timestamp: new Date("2026-08-01T00:00:00Z"),
    ...over,
  };
}

// One group on the instance's VPC: SSH from the office, everything from its own members.
export function securityGroup(over: Partial<SecurityGroup> = {}): SecurityGroup {
  return {
    GroupId: SG_ID,
    GroupName: "example-sg",
    Description: "example",
    VpcId: VPC_ID,
    OwnerId: ACCOUNT,
    IpPermissions: [
      { IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "198.51.100.0/24" }] },
      { IpProtocol: "-1", UserIdGroupPairs: [{ GroupId: SG_ID, UserId: ACCOUNT }] },
    ],
    IpPermissionsEgress: [{ IpProtocol: "-1", IpRanges: [{ CidrIp: "0.0.0.0/0" }] }],
    ...over,
  };
}

export function address(over: Partial<Address> = {}): Address {
  return {
    AllocationId: "eipalloc-0123456789abcdef0",
    PublicIp: EIP,
    Domain: "vpc",
    AssociationId: "eipassoc-0123456789abcdef0",
    NetworkInterfaceId: "eni-0123456789abcdef9",
    NetworkBorderGroup: "eu-west-1",
    Tags: [{ Key: "Name", Value: "example-eip" }],
    ...over,
  };
}

export function natGateway(over: Partial<NatGateway> = {}): NatGateway {
  return {
    NatGatewayId: NAT_ID,
    State: "available",
    ConnectivityType: "public",
    VpcId: VPC_ID,
    SubnetId: SUBNET_ID,
    NatGatewayAddresses: [
      {
        AllocationId: "eipalloc-0123456789abcdef1",
        PublicIp: NAT_IP,
        PrivateIp: "10.0.1.20",
        NetworkInterfaceId: "eni-0123456789abcdef8",
        IsPrimary: true,
      },
    ],
    CreateTime: new Date("2026-08-01T00:00:00Z"),
    Tags: [{ Key: "Name", Value: "example-nat" }],
    ...over,
  };
}

// The endpoint policy: any principal, pinned to the organisation.
export function endpointPolicy(orgId = ORG_ID): string {
  return JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: "*",
        Action: "*",
        Resource: "*",
        Condition: { StringEquals: { "aws:PrincipalOrgID": orgId } },
      },
    ],
  });
}

export function vpcEndpoint(over: Partial<VpcEndpoint> = {}): VpcEndpoint {
  return {
    VpcEndpointId: VPCE_ID,
    VpcEndpointType: "Interface",
    ServiceName: "com.amazonaws.eu-west-1.sts",
    VpcId: VPC_ID,
    State: "Available",
    PolicyDocument: endpointPolicy(),
    PrivateDnsEnabled: true,
    SubnetIds: [SUBNET_ID],
    Groups: [{ GroupId: SG_ID, GroupName: "example-sg" }],
    NetworkInterfaceIds: [VPCE_ENI_ID],
    OwnerId: ACCOUNT,
    CreationTimestamp: new Date("2026-08-01T00:00:00Z"),
    Tags: [{ Key: "Name", Value: "example-endpoint" }],
    ...over,
  };
}

export function eni(role: EniRole, over: Partial<NetworkInterface> = {}): NetworkInterface {
  const control = role === "control_plane";
  return {
    NetworkInterfaceId: control ? CP_ENI_ID : VPCE_ENI_ID,
    Description: control ? `Amazon EKS ${CLUSTER_NAME}` : `VPC Endpoint Interface ${VPCE_ID}`,
    InterfaceType: control ? "interface" : "vpc_endpoint",
    Status: "in-use",
    VpcId: VPC_ID,
    SubnetId: SUBNET_ID,
    OwnerId: ACCOUNT,
    PrivateIpAddress: control ? CP_ENI_IP : VPCE_ENI_IP,
    Groups: [{ GroupId: SG_ID, GroupName: "example-sg" }],
    RequesterManaged: true,
    RequesterId: control ? "amazon-eks" : "amazon-vpce",
    SourceDestCheck: true,
    TagSet: [],
    ...over,
  };
}

export function snapshot(id = SNAPSHOT_ID, over: Partial<Snapshot> = {}): Snapshot {
  return {
    SnapshotId: id,
    Encrypted: true,
    KmsKeyId: `arn:aws:kms:eu-west-1:${ACCOUNT}:key/00000000-0000-4000-8000-000000000000`,
    VolumeId: "vol-0123456789abcdef0",
    VolumeSize: 8,
    OwnerId: ACCOUNT,
    StartTime: new Date("2026-08-01T00:00:00Z"),
    State: "completed",
    Description: "example snapshot",
    Tags: [{ Key: "Name", Value: "example-snapshot" }],
    ...over,
  };
}

export function image(id = IMAGE_ID, over: Partial<Image> = {}): Image {
  return {
    ImageId: id,
    Public: false,
    State: "available",
    OwnerId: ACCOUNT,
    CreationDate: "2026-08-01T00:00:00.000Z",
    Architecture: "x86_64",
    Name: "example-ami",
    Description: "example image",
    Tags: [{ Key: "Name", Value: "example-ami" }],
    ...over,
  };
}

// The console's edge: two private /26s in the cluster VPC, the Warden load balancer's interfaces in them, and the
// interfaces that must never sit beside it.
export const EDGE_CIDRS = ["10.0.192.0/26", "10.0.192.64/26"] as const;
export const EDGE_SUBNET_A = "subnet-0e0e0e0e0e0e0e0e0";
export const EDGE_SUBNET_B = "subnet-0e0e0e0e0e0e0e0e1";
export const OTHER_VPC_ID = "vpc-0fedcba9876543210";
export const ALB_ARN = `arn:aws:elasticloadbalancing:eu-west-1:${ACCOUNT}:loadbalancer/app/wardensec-example-dev/0123456789abcdef`;
export const ALB_ENI_DESCRIPTION = "ELB app/wardensec-example-dev/0123456789abcdef";

export function edgeSubnet(id: string, cidr: string, over: Partial<Subnet> = {}): Subnet {
  return {
    SubnetId: id,
    CidrBlock: cidr,
    VpcId: VPC_ID,
    AvailabilityZone: "eu-west-1a",
    State: "available",
    OwnerId: ACCOUNT,
    ...over,
  };
}

// The interface of the endpoint GuardDuty makes by itself when its runtime monitoring is switched on, in the shape a live
// account's DescribeNetworkInterfaces returns it, with fixture ids: AWS manages it, and its requester is the account
// itself. The tag is GuardDuty's, and anyone who can tag an interface can write it.
export const GUARDDUTY_VPCE_ID = "vpce-0d0d0d0d0d0d0d0d0";

export function guardDutyEndpointEni(id: string, over: Partial<NetworkInterface> = {}): NetworkInterface {
  return {
    NetworkInterfaceId: id,
    SubnetId: EDGE_SUBNET_B,
    VpcId: VPC_ID,
    AvailabilityZone: "eu-west-1b",
    AvailabilityZoneId: "euw1-az2",
    Description: `VPC Endpoint Interface ${GUARDDUTY_VPCE_ID}`,
    OwnerId: ACCOUNT,
    RequesterId: ACCOUNT,
    RequesterManaged: true,
    InterfaceType: "vpc_endpoint",
    Operator: { Managed: false, HiddenByDefault: false },
    Status: "in-use",
    MacAddress: "0a:00:00:00:00:01",
    PrivateIpAddress: "10.0.192.70",
    PrivateDnsName: "ip-10-0-192-70.eu-west-1.compute.internal",
    PrivateIpAddresses: [{ Primary: true, PrivateIpAddress: "10.0.192.70" }],
    Ipv6Addresses: [],
    Ipv4Prefixes: [],
    Ipv6Prefixes: [],
    SourceDestCheck: true,
    Groups: [{ GroupId: SG_ID, GroupName: "GuardDutyManagedSecurityGroup-vpc-0123456789abcdef0" }],
    Attachment: {
      AttachmentId: "ela-attach-0d0d0d0d0d0d0d0d0",
      DeleteOnTermination: false,
      DeviceIndex: 1,
      InstanceOwnerId: "amazon-aws",
      Status: "attached",
    },
    TagSet: [{ Key: "GuardDutyManaged", Value: "true" }],
    DenyAllIgwTraffic: false,
    ...over,
  };
}

export type EdgeEniShape = "alb" | "instance" | "k8s_node" | "lambda" | "vpc_endpoint";

export function edgeEni(shape: EdgeEniShape, id: string, over: Partial<NetworkInterface> = {}): NetworkInterface {
  const base: NetworkInterface = {
    NetworkInterfaceId: id,
    VpcId: VPC_ID,
    SubnetId: EDGE_SUBNET_A,
    OwnerId: ACCOUNT,
    Status: "in-use",
    PrivateIpAddress: "10.0.192.10",
    TagSet: [],
  };
  const attached = { InstanceId: INSTANCE_ID, DeviceIndex: 1, Status: "attached" as const };
  switch (shape) {
    case "alb":
      return {
        ...base,
        Description: ALB_ENI_DESCRIPTION,
        InterfaceType: "interface",
        RequesterManaged: true,
        RequesterId: "amazon-elb",
        ...over,
      };
    case "instance":
      return {
        ...base,
        Description: "",
        InterfaceType: "interface",
        RequesterManaged: false,
        Attachment: attached,
        ...over,
      };
    case "k8s_node":
      return {
        ...base,
        Description: `aws-K8S-${INSTANCE_ID}`,
        InterfaceType: "interface",
        RequesterManaged: false,
        Attachment: attached,
        ...over,
      };
    case "lambda":
      return {
        ...base,
        Description: "AWS Lambda VPC ENI-example-function-0123",
        InterfaceType: "lambda",
        RequesterManaged: true,
        ...over,
      };
    case "vpc_endpoint":
      return {
        ...base,
        Description: `VPC Endpoint Interface ${VPCE_ID}`,
        InterfaceType: "vpc_endpoint",
        RequesterManaged: true,
        RequesterId: "amazon-vpce",
        ...over,
      };
  }
}

// Sharing attributes (createVolumePermission / launchPermission): private, one account, public.
export interface SharingPermission {
  Group?: "all";
  UserId?: string;
}
export const PRIVATE_PERMISSIONS: SharingPermission[] = [];
export const SHARED_PERMISSIONS: SharingPermission[] = [{ UserId: HUB_ACCOUNT }];
export const PUBLIC_PERMISSIONS: SharingPermission[] = [{ Group: "all" }];
