import { readFileSync } from "node:fs";

export const LIVE_NETWORK_CREATE = JSON.parse(
  readFileSync(new URL("./change-rows/a05e-create.live-captured.json.txt", import.meta.url), "utf8"),
) as { Changes: readonly unknown[] };

// CloudFormation's expected work when the signed template switches Workload on.
export const WORKLOAD_CREATION_EVIDENCE = { checkedAgainstAws: false } as const;
export const WORKLOAD_ADDITIONS = [
  { logicalId: "ConsoleService", type: "AWS::ECS::Service" },
  { logicalId: "ConsoleTaskDefinition", type: "AWS::ECS::TaskDefinition" },
  { logicalId: "EgressService", type: "AWS::ECS::Service" },
  { logicalId: "EgressTaskDefinition", type: "AWS::ECS::TaskDefinition" },
  { logicalId: "LaneService", type: "AWS::ECS::Service" },
  { logicalId: "LaneTaskDefinition", type: "AWS::ECS::TaskDefinition" },
  { logicalId: "PreviewService", type: "AWS::ECS::Service" },
  { logicalId: "PreviewTaskDefinition", type: "AWS::ECS::TaskDefinition" },
  { logicalId: "ScannerSchedule", type: "AWS::Scheduler::Schedule" },
  { logicalId: "ScannerTaskDefinition", type: "AWS::ECS::TaskDefinition" },
  { logicalId: "ScheduleGroup", type: "AWS::Scheduler::ScheduleGroup" },
];

// Preserve the historical capture. Only the three new resources below use predicted rows.
const ADDITIONS = [
  { logicalId: "ExecWorkerRole", type: "AWS::IAM::Role" },
  { logicalId: "PreviewLogGroup", type: "AWS::Logs::LogGroup" },
  { logicalId: "PreviewTaskRole", type: "AWS::IAM::Role" },
];
export const NETWORK_CREATE = {
  ...LIVE_NETWORK_CREATE,
  Changes: [
    ...LIVE_NETWORK_CREATE.Changes,
    ...ADDITIONS.map(({ logicalId, type }) => ({
      Type: "Resource",
      ResourceChange: { Action: "Add", LogicalResourceId: logicalId, ResourceType: type, Scope: [], Details: [] },
    })),
  ],
};
export const NETWORK_CREATION_EVIDENCE = {
  checkedAgainstAws: false,
  captured: LIVE_NETWORK_CREATE.Changes.length,
  predicted: ADDITIONS.length,
  captures: "a05e-create.live-captured.json.txt",
} as const;
export const NETWORK_CREATIONS = [
  ...ADDITIONS,
  { logicalId: "AppRoutes", type: "AWS::EC2::RouteTable" },
  { logicalId: "AppSubnetA", type: "AWS::EC2::Subnet" },
  { logicalId: "AppSubnetARoutes", type: "AWS::EC2::SubnetRouteTableAssociation" },
  { logicalId: "AppSubnetB", type: "AWS::EC2::Subnet" },
  { logicalId: "AppSubnetBRoutes", type: "AWS::EC2::SubnetRouteTableAssociation" },
  { logicalId: "Cluster", type: "AWS::ECS::Cluster" },
  { logicalId: "ConsoleGroup", type: "AWS::EC2::SecurityGroup" },
  { logicalId: "ConsoleLogGroup", type: "AWS::Logs::LogGroup" },
  { logicalId: "ConsoleToEndpoints", type: "AWS::EC2::SecurityGroupEgress" },
  { logicalId: "ConsoleToProxy", type: "AWS::EC2::SecurityGroupEgress" },
  { logicalId: "EcrApiEndpoint", type: "AWS::EC2::VPCEndpoint" },
  { logicalId: "EcrDkrEndpoint", type: "AWS::EC2::VPCEndpoint" },
  { logicalId: "EgressLogGroup", type: "AWS::Logs::LogGroup" },
  { logicalId: "EgressTaskRole", type: "AWS::IAM::Role" },
  { logicalId: "EndpointsFromConsole", type: "AWS::EC2::SecurityGroupIngress" },
  { logicalId: "EndpointsFromProxy", type: "AWS::EC2::SecurityGroupIngress" },
  { logicalId: "EndpointsFromWorkers", type: "AWS::EC2::SecurityGroupIngress" },
  { logicalId: "EndpointsGroup", type: "AWS::EC2::SecurityGroup" },
  { logicalId: "ExecRole", type: "AWS::IAM::Role" },
  { logicalId: "ExecScannerRole", type: "AWS::IAM::Role" },
  { logicalId: "GatewayAttachment", type: "AWS::EC2::VPCGatewayAttachment" },
  { logicalId: "InternetGateway", type: "AWS::EC2::InternetGateway" },
  { logicalId: "LaneLogGroup", type: "AWS::Logs::LogGroup" },
  { logicalId: "LogsEndpoint", type: "AWS::EC2::VPCEndpoint" },
  { logicalId: "NatAddress", type: "AWS::EC2::EIP" },
  { logicalId: "NatGateway", type: "AWS::EC2::NatGateway" },
  { logicalId: "ProxyDefaultRoute", type: "AWS::EC2::Route" },
  { logicalId: "ProxyDiscovery", type: "AWS::ServiceDiscovery::Service" },
  { logicalId: "ProxyFromConsole", type: "AWS::EC2::SecurityGroupIngress" },
  { logicalId: "ProxyFromWorkers", type: "AWS::EC2::SecurityGroupIngress" },
  { logicalId: "ProxyGroup", type: "AWS::EC2::SecurityGroup" },
  { logicalId: "ProxyNamespace", type: "AWS::ServiceDiscovery::PrivateDnsNamespace" },
  { logicalId: "ProxyRoutes", type: "AWS::EC2::RouteTable" },
  { logicalId: "ProxySubnet", type: "AWS::EC2::Subnet" },
  { logicalId: "ProxySubnetRoutes", type: "AWS::EC2::SubnetRouteTableAssociation" },
  { logicalId: "PublicDefaultRoute", type: "AWS::EC2::Route" },
  { logicalId: "PublicRoutes", type: "AWS::EC2::RouteTable" },
  { logicalId: "PublicSubnet", type: "AWS::EC2::Subnet" },
  { logicalId: "PublicSubnetRoutes", type: "AWS::EC2::SubnetRouteTableAssociation" },
  { logicalId: "S3Endpoint", type: "AWS::EC2::VPCEndpoint" },
  { logicalId: "ScannerLogGroup", type: "AWS::Logs::LogGroup" },
  { logicalId: "ScheduleRole", type: "AWS::IAM::Role" },
  { logicalId: "SecretsmanagerEndpoint", type: "AWS::EC2::VPCEndpoint" },
  { logicalId: "WorkersGroup", type: "AWS::EC2::SecurityGroup" },
  { logicalId: "WorkersToEndpoints", type: "AWS::EC2::SecurityGroupEgress" },
  { logicalId: "WorkersToProxy", type: "AWS::EC2::SecurityGroupEgress" },
];
