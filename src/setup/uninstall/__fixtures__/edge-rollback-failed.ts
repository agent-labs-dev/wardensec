// The console endpoint stack as a live install left it after its certificate's tag call was refused: CREATE failed,
// then ROLLBACK_FAILED on the untagged certificate the deploy role may not delete. Every resource row and stack event
// matches the recorded CloudFormation output in order, with the account, install id, hostnames and generated ids
// replaced. The certificate's status, AccessDenied messages and ACM description (pending validation, unused, untagged)
// are as recorded.

export const EDGE_CERTIFICATE_UUID = "a7806fbf-03ea-4898-b889-b68bf859f7b9";

export interface EdgeRow {
  LogicalResourceId: string;
  ResourceType: string;
  PhysicalResourceId: string;
  ResourceStatus: string;
  ResourceStatusReason?: string;
}

export interface EdgeEvent {
  StackId: string;
  LogicalResourceId: string;
  ResourceType: string;
  PhysicalResourceId: string;
  ResourceStatus: string;
  ResourceStatusReason?: string;
  Timestamp: string;
  ClientRequestToken?: string;
}

const deleteDeniedReason = (account: string, cert: string): string =>
  `Resource handler returned message: "User: arn:aws:sts::${account}:assumed-role/Wardensec-Deploy/AWSCloudFormation is not authorized to perform: acm:DeleteCertificate on resource: ${cert} because no identity-based policy allows the acm:DeleteCertificate action" (HandlerErrorCode: AccessDenied)`;

const tagDeniedReason = (account: string, cert: string): string =>
  `Resource handler returned message: "User: arn:aws:sts::${account}:assumed-role/Wardensec-Deploy/AWSCloudFormation is not authorized to perform: acm:AddTagsToCertificate on resource: ${cert} because no identity-based policy allows the acm:AddTagsToCertificate action" (HandlerErrorCode: AccessDenied)`;

export function edgeRollbackFailed(account: string, install: string, region: string, zone: string): EdgeRow[] {
  const arn = (service: string, rest: string) => `arn:aws:${service}:${region}:${account}:${rest}`;
  const cert = arn("acm", `certificate/${EDGE_CERTIFICATE_UUID}`);
  const row = (
    LogicalResourceId: string,
    ResourceType: string,
    PhysicalResourceId: string,
    ResourceStatus: string,
  ) => ({
    LogicalResourceId,
    ResourceType: `AWS::${ResourceType}`,
    PhysicalResourceId,
    ResourceStatus,
  });
  const gone = "DELETE_COMPLETE";
  return [
    row(
      "Alb",
      "ElasticLoadBalancingV2::LoadBalancer",
      arn("elasticloadbalancing", `loadbalancer/app/wardensec-${install}-e1/0123456789abcdef`),
      gone,
    ),
    row("AlbSecurityGroup", "EC2::SecurityGroup", "sg-00000000000000001", gone),
    row("CaaRecords", "Route53::RecordSet", `console.${zone}`, "CREATE_COMPLETE"),
    {
      ...row("Certificate", "CertificateManager::Certificate", cert, "DELETE_FAILED"),
      ResourceStatusReason: deleteDeniedReason(account, cert),
    },
    row("ClusterSgIngress", "EC2::SecurityGroupIngress", "sgr-00000000000000001", gone),
    row(
      "ConsoleTargetGroup",
      "ElasticLoadBalancingV2::TargetGroup",
      arn("elasticloadbalancing", "targetgroup/wardensec-edge-con/0123456789abcdef"),
      gone,
    ),
    row("EdgeDefaultRoute", "EC2::Route", "rtb-00000000000000001|0.0.0.0/0", gone),
    row("EdgeLoadBalancerWatcherRule", "Events::Rule", "wardensec-edge-w1-load-balancer", gone),
    row("EdgeLogBucket", "S3::Bucket", `wardensec-edge-logs-${account}-${install}`, "DELETE_SKIPPED"),
    row("EdgeLogBucketPolicy", "S3::BucketPolicy", `wardensec-edge-logs-${account}-${install}`, gone),
    row("EdgePoolWatcherRule", "Events::Rule", "wardensec-edge-w3-user-pool", gone),
    row("EdgeRegistrationNoSessionWatcherRule", "Events::Rule", "wardensec-edge-w2-registrations-no-session", gone),
    row("EdgeRegistrationWatcherRule", "Events::Rule", "wardensec-edge-w2-registrations", gone),
    row("EdgeRouteTable", "EC2::RouteTable", "rtb-00000000000000001", gone),
    row("EdgeRouteWatcherRule", "Events::Rule", "wardensec-edge-w5-routes", gone),
    row("EdgeSecurityGroupWatcherRule", "Events::Rule", "wardensec-edge-w5-security-groups", gone),
    row("EdgeSignerWatcherRule", "Events::Rule", "wardensec-edge-w7-signer", gone),
    row("EdgeSubnetA", "EC2::Subnet", "subnet-00000000000000001", gone),
    row("EdgeSubnetARouteTableAssociation", "EC2::SubnetRouteTableAssociation", "rtbassoc-00000000000000001", gone),
    row("EdgeSubnetB", "EC2::Subnet", "subnet-00000000000000002", gone),
    row("EdgeSubnetBRouteTableAssociation", "EC2::SubnetRouteTableAssociation", "rtbassoc-00000000000000002", gone),
    row("SignerAlias", "Lambda::Alias", arn("lambda", "function:wardensec-signer:live"), gone),
    row("SignerCaaRecords", "Route53::RecordSet", `sign.${zone}`, "CREATE_COMPLETE"),
    row("SignerFunction", "Lambda::Function", "wardensec-signer", gone),
    row("SignerLogGroup", "Logs::LogGroup", "/aws/lambda/wardensec-signer", gone),
    row("SignerRole", "IAM::Role", "wardensec-signer", gone),
    row("SignerVersion", "Lambda::Version", arn("lambda", "function:wardensec-signer:1"), gone),
  ];
}

/** Newest-first stack events from the recorded certificate tag refusal and failed rollback. */
export function edgeRollbackFailedEvents(stackId: string, account: string, cert: string): EdgeEvent[] {
  const certType = "AWS::CertificateManager::Certificate";
  const stackType = "AWS::CloudFormation::Stack";
  return [
    {
      StackId: stackId,
      LogicalResourceId: "wardensec-edge",
      ResourceType: stackType,
      PhysicalResourceId: stackId,
      ResourceStatus: "ROLLBACK_FAILED",
      ResourceStatusReason: "The following resource(s) failed to delete: [Certificate]. ",
      Timestamp: "2026-11-04T08:29:00.000Z",
    },
    {
      StackId: stackId,
      LogicalResourceId: "Certificate",
      ResourceType: certType,
      PhysicalResourceId: cert,
      ResourceStatus: "DELETE_FAILED",
      ResourceStatusReason: deleteDeniedReason(account, cert),
      Timestamp: "2026-11-04T08:28:42.348Z",
    },
    {
      StackId: stackId,
      LogicalResourceId: "Certificate",
      ResourceType: certType,
      PhysicalResourceId: cert,
      ResourceStatus: "DELETE_IN_PROGRESS",
      Timestamp: "2026-11-04T08:28:41.452Z",
    },
    {
      StackId: stackId,
      LogicalResourceId: "wardensec-edge",
      ResourceType: stackType,
      PhysicalResourceId: stackId,
      ResourceStatus: "ROLLBACK_IN_PROGRESS",
      ResourceStatusReason:
        "The following resource(s) failed to create: [Alb, Certificate]. Rollback requested by user.",
      Timestamp: "2026-11-04T08:28:39.000Z",
    },
    {
      StackId: stackId,
      LogicalResourceId: "Certificate",
      ResourceType: certType,
      PhysicalResourceId: cert,
      ResourceStatus: "CREATE_FAILED",
      ResourceStatusReason: tagDeniedReason(account, cert),
      Timestamp: "2026-11-04T08:28:38.760Z",
    },
    {
      StackId: stackId,
      LogicalResourceId: "Certificate",
      ResourceType: certType,
      PhysicalResourceId: cert,
      ResourceStatus: "CREATE_IN_PROGRESS",
      ResourceStatusReason: "Resource creation Initiated",
      Timestamp: "2026-11-04T08:28:38.518Z",
    },
  ];
}

/** The Certificate DELETE_FAILED event CloudFormation appends when a DeleteStack without RetainResources fails on it. */
export function edgeDeleteFailedEvent(
  stackId: string,
  account: string,
  cert: string,
  token: string,
  logicalId = "Certificate",
): EdgeEvent {
  return {
    StackId: stackId,
    LogicalResourceId: logicalId,
    ResourceType: "AWS::CertificateManager::Certificate",
    PhysicalResourceId: cert,
    ResourceStatus: "DELETE_FAILED",
    ResourceStatusReason: deleteDeniedReason(account, cert),
    Timestamp: "2026-11-04T09:00:05.000Z",
    ClientRequestToken: token,
  };
}

/** ACM's description of that certificate, as read after the rollback stopped. */
export const edgeCertificate = (arn: string, zone: string) => ({
  CertificateArn: arn,
  DomainName: `console.${zone}`,
  DomainValidationOptions: ["console", "sign"].map((label) => ({
    ResourceRecord: { Name: `_proof.${label}.${zone}.`, Type: "CNAME", Value: `_${label}.acm-validations.aws.` },
  })),
  SubjectAlternativeNames: [`console.${zone}`, `sign.${zone}`],
  InUseBy: [] as string[],
  Status: "PENDING_VALIDATION",
  Type: "AMAZON_ISSUED",
  Tags: [] as { Key: string; Value: string }[],
});
