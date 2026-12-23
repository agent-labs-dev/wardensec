import type { SdkHandler } from "./sdk.js";

export function defendNetworkFixture(scope: { account: string; region: string; install: string; cluster: string }) {
  const { account: OwnerId, region: Region, install, cluster } = scope;
  const hub = "vpc-0123456789abcdef0";
  const enclave = "vpc-00000000000000001";
  const source = "sg-00000000000000001";
  const api = "sg-00000000000000002";
  const peer = "pcx-00000000000000001";
  const clients = ["subnet-00000000000000001", "subnet-00000000000000002"];
  const servers = ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"];
  const cidrs = ["10.0.1.0/24", "10.0.2.0/24"];
  const clientRanges = ["10.255.0.0/26", "10.255.0.64/26"];
  const tables = ["rtb-0aaaaaaaaaaaaaaa1", "rtb-0aaaaaaaaaaaaaaa9"];
  const allocations = {
    VerifierSecurityGroupId: source,
    DefendVpcId: enclave,
    DefendEip: "203.0.113.1",
    DefendStsVpce: "vpce-00000000000000001",
    DefendS3Vpce: "vpce-00000000000000003",
    DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
  };
  const parameters = {
    InstallId: install,
    Hosting: "eks",
    DeploymentStage: "prepare",
    HubVpcId: hub,
    EnclaveCidr: "10.255.0.0/24",
    ClusterSubnetCidr1: cidrs[0],
    ClusterSubnetCidr2: cidrs[1],
    ClusterRouteTable1: tables[0],
    ClusterRouteTable2: tables[1],
  };
  const resident = {
    InstallId: install,
    ClusterName: cluster,
    NodeGroupName: "wardensec",
    ClusterSecurityGroupId: api,
    DefendEnabled: "no",
    VerifierSecurityGroupId: "",
  };
  const outputs = { ...allocations, HubPeeringId: peer, VerifierSubnetIds: clients.join(",") };
  const stack = (name: string) => ({
    StackName: name,
    StackId: `arn:aws:cloudformation:${Region}:${OwnerId}:stack/${name}/00000000-0000-4000-8000-000000000001`,
    StackStatus: "CREATE_COMPLETE",
    CreationTime: new Date(0),
    Parameters: Object.entries(name === "wardensec-defend" ? parameters : resident).map(
      ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
    ),
    Outputs: Object.entries(name === "wardensec-defend" ? outputs : {}).map(([OutputKey, OutputValue]) => ({
      OutputKey,
      OutputValue,
    })),
  });
  const endpoint = {
    arn: `arn:aws:eks:${Region}:${OwnerId}:cluster/${cluster}`,
    status: "ACTIVE",
    version: "1.35",
    certificateAuthority: { data: "Y2E=" },
    endpoint: `https://abcd.gr7.${Region}.eks.amazonaws.com`,
    resourcesVpcConfig: { endpointPrivateAccess: true, vpcId: hub, clusterSecurityGroupId: api, subnetIds: servers },
  };
  const groupPair = {
    GroupId: source,
    UserId: OwnerId,
    VpcId: enclave,
    VpcPeeringConnectionId: peer,
    PeeringStatus: "active",
  };
  const ingress = { IpProtocol: "tcp", FromPort: 443, ToPort: 443, UserIdGroupPairs: [groupPair] };
  const egress = { ...ingress, UserIdGroupPairs: [], IpRanges: [{ CidrIp: "0.0.0.0/0" }] };
  const verifier = {
    GroupId: source,
    OwnerId,
    VpcId: enclave,
    Tags: [{ Key: "wardensec:install", Value: install }],
    IpPermissions: [],
    IpPermissionsEgress: [egress],
  };
  const clusterGroup = { GroupId: api, OwnerId, VpcId: hub, IpPermissions: [ingress], IpPermissionsEgress: [] };
  const connection = {
    VpcPeeringConnectionId: peer,
    Status: { Code: "active" },
    RequesterVpcInfo: { OwnerId, Region, VpcId: enclave },
    AccepterVpcInfo: { OwnerId, Region, VpcId: hub },
  };
  const subnets = (VpcId: string, ids: string[], ranges: string[]) =>
    ids.map((SubnetId, i) => ({ SubnetId, OwnerId, VpcId, State: "available", CidrBlock: ranges[i] }));
  const routes = (destinations: string[]) =>
    destinations.map((DestinationCidrBlock) => ({
      DestinationCidrBlock,
      State: "active",
      VpcPeeringConnectionId: peer,
    }));
  const forward = {
    VpcId: enclave,
    RouteTableId: "rtb-0123456789abcdef0",
    Associations: clients.map((SubnetId) => ({ SubnetId })),
    Routes: routes(cidrs),
  };
  const back = tables.map((RouteTableId, i) => ({
    VpcId: hub,
    RouteTableId,
    Associations: i === 0 ? [{ SubnetId: servers[i] }] : [{ Main: true }],
    Routes: routes(["10.255.0.0/25"]),
  }));
  const acl = (VpcId: string, ids: string[]) => ({
    VpcId,
    NetworkAclId: "acl-00000001",
    Associations: ids.map((SubnetId) => ({ SubnetId })),
    Entries: [false, true].map((Egress) => ({
      Egress,
      RuleNumber: 100,
      RuleAction: "allow",
      CidrBlock: "0.0.0.0/0",
      Protocol: "-1",
    })),
  });
  const from = acl(enclave, clients);
  const to = acl(hub, servers);
  const eni = {
    NetworkInterfaceId: "eni-0123456789abcdef0",
    PrivateIpAddress: "10.0.1.11",
    SubnetId: servers[0],
    OwnerId,
    VpcId: hub,
    Status: "in-use",
    Description: "Amazon EKS " + cluster,
    Groups: [{ GroupId: api }],
    RequesterManaged: true,
    Attachment: { InstanceOwnerId: "999999999999" },
  };
  const isHub = (i: Record<string, unknown>) => JSON.stringify(i.Filters).includes(hub);
  const handlers: Record<string, SdkHandler> = {
    "cloudformation:DescribeStacks": (i) => ({
      Stacks: [stack(String(i.StackName).split("/")[1] ?? String(i.StackName))],
    }),
    "cloudformation:ListStackResources": (i) => ({
      StackResourceSummaries: String(i.StackName).includes("/wardensec-cluster/")
        ? [
            {
              LogicalResourceId: "DefendAccessEntry",
              ResourceType: "AWS::EKS::AccessEntry",
              ResourceStatus: "CREATE_COMPLETE",
              PhysicalResourceId: `arn:aws:eks:${Region}:${OwnerId}:access-entry/${cluster}/role/${OwnerId}/Wardensec-Defend-K8s/entry`,
            },
          ]
        : [
            {
              LogicalResourceId: "VerifierSecurityGroup",
              ResourceType: "AWS::EC2::SecurityGroup",
              PhysicalResourceId: source,
              ResourceStatus: "CREATE_COMPLETE",
            },
          ],
    }),
    "eks:DescribeCluster": () => ({ cluster: endpoint }),
    "ec2:DescribeSecurityGroups": (i) => ({
      SecurityGroups: i.GroupIds ? [verifier, clusterGroup] : clusterGroup.IpPermissions.length ? [clusterGroup] : [],
    }),
    "ec2:DescribeNetworkInterfaces": () => ({ NetworkInterfaces: [eni] }),
    "ec2:DescribeVpcPeeringConnections": () => ({ VpcPeeringConnections: [connection] }),
    "ec2:DescribeSubnets": (i) => ({
      Subnets: JSON.stringify(i.SubnetIds).includes(clients[0] ?? "")
        ? subnets(enclave, clients, clientRanges)
        : subnets(hub, servers, cidrs),
    }),
    "ec2:DescribeRouteTables": (i) => ({ RouteTables: isHub(i) ? back : [forward] }),
    "ec2:DescribeNetworkAcls": (i) => ({ NetworkAcls: isHub(i) ? [to] : [from] }),
  };
  return {
    handlers,
    stack,
    source,
    api,
    groupPair,
    ingress,
    egress,
    verifier,
    clusterGroup,
    endpoint,
    connection,
    eni,
    from,
    to,
    forward,
    back,
    parameters,
    resident,
    allocations,
    outputs,
    clientRanges,
  };
}
