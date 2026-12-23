import { parseTemplateStrict } from "../release/canon.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
} from "../release/cfn-values.js";

export interface TemplateResource {
  readonly logicalId: string;
  readonly type: string;
  readonly retains: boolean;
  readonly targets: Readonly<Record<string, string>>;
  readonly customerLogGroup?: true;
}

export function usesDefaultEventBus(row: TemplateResource): boolean {
  return row.type === "AWS::Events::Rule" && [undefined, "", "default"].includes(row.targets.EventBusName);
}

const QUOTA_UNITS: Readonly<Record<string, string>> = {
  "AWS::AccessAnalyzer::Analyzer": "IAM Access Analyzer",
  "AWS::CloudWatch::Alarm": "CloudWatch alarm",
  "AWS::EC2::EIP": "Elastic IP address",
  "AWS::EC2::NatGateway": "NAT gateway",
  "AWS::EC2::VPC": "VPC",
  "AWS::EC2::VPCEndpoint": "VPC endpoint",
  "AWS::IAM::Role": "IAM role",
  "AWS::KMS::Key": "KMS key",
  "AWS::Lambda::Function": "Lambda function",
  "AWS::Route53::HostedZone": "Route 53 hosted zone",
};

/** Selected shared quotas affected by the new resources. Provisioning reads decide whether capacity is available. */
export function quotaUse(resources: readonly Pick<TemplateResource, "type">[]): string[] {
  const counts = new Map<string, number>();
  for (const resource of resources) {
    const unit = QUOTA_UNITS[resource.type];
    if (unit !== undefined) counts.set(unit, (counts.get(unit) ?? 0) + 1);
  }
  return [...counts].sort(([a], [b]) => a.localeCompare(b)).map(([unit, count]) => `${unit} × ${count}`);
}

const dictionary = (v: CfnValue | undefined): CfnObject =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? v : {};

export function templateRetains(resource: CfnObject): boolean {
  return (
    resource.DeletionPolicy === "Retain" ||
    resource.DeletionPolicy === "RetainExceptOnCreate" ||
    dictionary(resource.Properties).ObjectLockEnabled === true
  );
}

const TARGET_PROPERTIES: Readonly<Record<string, readonly string[]>> = {
  "AWS::EC2::SecurityGroup": ["VpcId", "SecurityGroupIngress", "SecurityGroupEgress"],
  "AWS::EC2::SecurityGroupIngress": [
    "GroupId",
    "IpProtocol",
    "FromPort",
    "ToPort",
    "SourceSecurityGroupId",
    "SourceSecurityGroupName",
    "SourceSecurityGroupOwnerId",
    "SourcePrefixListId",
    "CidrIp",
    "CidrIpv6",
  ],
  "AWS::EC2::SecurityGroupEgress": [
    "GroupId",
    "IpProtocol",
    "FromPort",
    "ToPort",
    "DestinationSecurityGroupId",
    "DestinationPrefixListId",
    "CidrIp",
    "CidrIpv6",
  ],
  "AWS::EC2::Subnet": ["VpcId", "CidrBlock", "AvailabilityZone"],
  "AWS::EC2::Route": [
    "RouteTableId",
    "DestinationCidrBlock",
    "DestinationIpv6CidrBlock",
    "DestinationPrefixListId",
    "CarrierGatewayId",
    "CoreNetworkArn",
    "EgressOnlyInternetGatewayId",
    "GatewayId",
    "InstanceId",
    "LocalGatewayId",
    "NatGatewayId",
    "NetworkInterfaceId",
    "TransitGatewayId",
    "VpcEndpointId",
    "VpcPeeringConnectionId",
  ],
  "AWS::EC2::VPCEndpoint": ["VpcId", "ServiceName", "PrivateDnsEnabled", "RouteTableIds"],
  "AWS::EKS::AccessEntry": ["ClusterName", "PrincipalArn", "AccessPolicies", "KubernetesGroups", "Type", "Username"],
  "AWS::EKS::Addon": [
    "ClusterName",
    "AddonName",
    "AddonVersion",
    "ConfigurationValues",
    "PodIdentityAssociations",
    "PreserveOnDelete",
    "ResolveConflicts",
    "ServiceAccountRoleArn",
  ],
  "AWS::EKS::Nodegroup": ["ClusterName", "NodegroupName", "NodeRole", "Subnets", "LaunchTemplate", "InstanceTypes"],
  "AWS::EKS::PodIdentityAssociation": ["ClusterName", "Namespace", "ServiceAccount", "RoleArn", "TargetRoleArn"],
  "AWS::Route53::RecordSet": [
    "HostedZoneId",
    "HostedZoneName",
    "Name",
    "Type",
    "AliasTarget",
    "CidrRoutingConfig",
    "Failover",
    "GeoLocation",
    "GeoProximityLocation",
    "HealthCheckId",
    "MultiValueAnswer",
    "Region",
    "ResourceRecords",
    "SetIdentifier",
    "TTL",
    "Weight",
  ],
  "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation": ["ResourceId"],
  "AWS::Scheduler::Schedule": ["ScheduleExpression", "State"],
  "AWS::Events::Rule": ["Name", "EventBusName", "ScheduleExpression", "State", "Targets"],
  "AWS::Logs::MetricFilter": ["FilterName", "LogGroupName"],
};

/** Hosting is explicit in new applier stacks and absent in older signed templates. */
export function applierHostingParameters(bytes: Uint8Array, hosting: string): { Hosting?: string } {
  const template = dictionary(parseTemplateStrict(bytes));
  return Object.hasOwn(dictionary(template.Parameters), "Hosting") ? { Hosting: hosting } : {};
}

/** The value CloudFormation uses for each parameter a change set leaves out: the template's Default. */
export function templateParameterDefaults(bytes: Uint8Array): Record<string, string> {
  const template = dictionary(parseTemplateStrict(bytes));
  const out: Record<string, string> = {};
  for (const [name, raw] of Object.entries(dictionary(template.Parameters))) {
    const fallback = dictionary(raw).Default;
    if (typeof fallback === "string" || typeof fallback === "number" || typeof fallback === "boolean")
      out[name] = String(fallback);
  }
  return out;
}

/** The resources CloudFormation will enumerate for a CREATE from these bytes and effective parameters. */
export function templateResources(
  bytes: Uint8Array,
  parameters: Readonly<Record<string, string>>,
  scope: { region: string; account: string; partition: string },
): TemplateResource[] {
  const template = dictionary(parseTemplateStrict(bytes));
  const resources = dictionary(template.Resources);
  if (template.Transform !== undefined || template.Resources === undefined)
    throw new Error("Unread template resources");
  const refs: Record<string, string | string[]> = Object.create(null);
  for (const [name, raw] of Object.entries(dictionary(template.Parameters))) {
    const declared = dictionary(raw);
    const fallback = declared.Default;
    const given = parameters[name];
    if (given === undefined && typeof fallback !== "string" && typeof fallback !== "number") continue;
    const value = given ?? String(fallback);
    const type = String(declared.Type);
    refs[name] =
      type === "CommaDelimitedList" || type.startsWith("List<") ? value.split(",").map((v) => v.trim()) : value;
  }
  const pseudo = {
    "AWS::Region": scope.region,
    "AWS::AccountId": scope.account,
    "AWS::Partition": scope.partition,
  };
  const getAtts: Record<string, string> = Object.create(null);
  for (const [id, raw] of Object.entries(resources)) {
    const resource = dictionary(raw);
    const properties = dictionary(resource.Properties);
    if (resource.Type === "AWS::IAM::Role" && typeof properties.RoleName === "string") {
      const path = typeof properties.Path === "string" ? properties.Path : "/";
      getAtts[`${id}.Arn`] = `arn:${scope.partition}:iam::${scope.account}:role${path}${properties.RoleName}`;
    }
  }
  const map = {
    refs,
    pseudo,
    getAtts,
    mappings: dictionary(template.Mappings) as NormaliseMap["mappings"] & object,
  };
  const conditions = evaluateConditions(template, map);
  const scoped = { ...map, conditions };
  return Object.entries(resources)
    .sort(([a], [b]) => a.localeCompare(b))
    .flatMap(([logicalId, raw]) => {
      const r = dictionary(raw);
      // A nested stack or a custom resource writes what no change set row names: such a template is not planned.
      if (
        typeof r.Type !== "string" ||
        r.Type === "AWS::CloudFormation::Stack" ||
        r.Type === "AWS::CloudFormation::CustomResource" ||
        r.Type.startsWith("Custom::")
      )
        throw new Error("Unread resource type");
      if (r.Condition !== undefined) {
        if (typeof r.Condition !== "string" || !Object.hasOwn(conditions, r.Condition))
          throw new Error("Unread resource condition");
        if (!conditions[r.Condition]) return [];
      }
      const properties = dictionary(r.Properties);
      const targets: Record<string, string> = {};
      for (const name of TARGET_PROPERTIES[r.Type] ?? []) {
        const property = properties[name];
        if (property === undefined) continue;
        // A reference to something this stack creates has no physical ID until it runs. Keep the expression.
        const describe = () => {
          try {
            return normalise(property, scoped);
          } catch {
            return property;
          }
        };
        const value = describe();
        targets[name] = typeof value === "string" ? value : JSON.stringify(value);
      }
      // A filter targets a shared log group when the template takes its name from a parameter.
      // Literal names and references to resources belong to the shipped deployment, including across stacks.
      const group = dictionary(properties.LogGroupName);
      const customerLogGroup =
        r.Type === "AWS::Logs::MetricFilter" &&
        typeof group.Ref === "string" &&
        Object.hasOwn(dictionary(template.Parameters), group.Ref);
      return [
        {
          logicalId,
          type: r.Type,
          retains: templateRetains(r),
          targets,
          ...(customerLogGroup ? { customerLogGroup: true as const } : {}),
        },
      ];
    });
}
