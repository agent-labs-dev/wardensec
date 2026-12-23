import { createHash } from "node:crypto";
import { z } from "zod";

const groupId = z.string().regex(/^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/);
const prefixId = z.string().regex(/^pl-(?:[a-f0-9]{8}|[a-f0-9]{17})$/);
export const InstallNetwork = z.object({
  clusterArn: z.string().regex(/^arn:aws:eks:[a-z0-9-]+:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/),
  installId: z.string().regex(/^[a-z2-7]{8}$/),
  release: z.string().regex(/^[a-f0-9]{64}$/),
  vpcId: z.string().regex(/^vpc-(?:[a-f0-9]{8}|[a-f0-9]{17})$/),
  apiGroup: groupId,
  s3PrefixList: prefixId,
  verifier: z.boolean(),
});
export type InstallNetwork = z.infer<typeof InstallNetwork>;

const NODE = "NodeGroup";
const HANDS = "HandsGroup";
const CONSOLE = "ConsoleGroup";
const ALB = "AlbGroup";
const VERIFIER = "VerifierGroup";
const CHECKS = "ChecksGroup";

const tcp = (port: number) => ({ IpProtocol: "tcp", FromPort: port, ToPort: port });
const internet443 = { ...tcp(443), CidrIp: "0.0.0.0/0" };
const output = (id: string) => ({ Value: { Ref: id } });

/**
 * The internet-wide ranges (0.0.0.0/0, ::/0) the reviewed stack lets reach the console's load balancer group. On EKS that
 * group, not a Warden parameter, decides who reaches the console and the signing page, and the stack makes it open.
 */
export function albInternetRanges(input: InstallNetwork): readonly string[] {
  const { Resources } = JSON.parse(embeddedNetworkStack(input).template) as {
    Resources: Record<string, { Properties?: { SecurityGroupIngress?: { CidrIp?: string; CidrIpv6?: string }[] } }>;
  };
  const rules = Resources[ALB]?.Properties?.SecurityGroupIngress ?? [];
  return [...new Set(rules.flatMap(({ CidrIp, CidrIpv6 }) => [CidrIp, CidrIpv6]))].filter(
    (range): range is string => range === "0.0.0.0/0" || range === "::/0",
  );
}

/** Render the reviewed administrator stack before any caller is attached. */
export function embeddedNetworkStack(input: InstallNetwork) {
  const scope = InstallNetwork.parse(input);
  const dns = ["tcp", "udp"].map((protocol) => ({
    IpProtocol: protocol,
    FromPort: 53,
    ToPort: 53,
    DestinationSecurityGroupId: scope.apiGroup,
  }));
  const api443 = { ...tcp(443), DestinationSecurityGroupId: scope.apiGroup };
  const s3443 = { ...tcp(443), DestinationPrefixListId: scope.s3PrefixList };
  const createGroup = (description: string, ingress: object[], egress: object[]) => ({
    Type: "AWS::EC2::SecurityGroup",
    Properties: {
      GroupDescription: description,
      VpcId: scope.vpcId,
      Tags: [
        { Key: "product", Value: "wardensec" },
        { Key: "wardensec:install", Value: scope.installId },
        { Key: "wardensec:network-owner", Value: "administrator" },
      ],
      SecurityGroupIngress: ingress,
      SecurityGroupEgress: egress,
    },
  });

  const resources = {
    [NODE]: createGroup(
      "Warden dedicated nodes",
      [{ ...tcp(10250), SourceSecurityGroupId: scope.apiGroup }],
      [api443, s3443, internet443, ...dns],
    ),
    [HANDS]: createGroup("Warden installation and removal functions", [], [api443, s3443]),
    [CONSOLE]: createGroup("Warden console pod interfaces", [], [s3443, internet443, ...dns]),
    [ALB]: createGroup(
      "Warden console load balancer",
      [80, 443].map((port) => ({ ...tcp(port), CidrIp: "0.0.0.0/0" })),
      [{ ...tcp(8080), DestinationSecurityGroupId: { Ref: CONSOLE } }, internet443],
    ),
    [CHECKS]: createGroup(
      "Warden setup checks",
      [],
      [
        internet443,
        { IpProtocol: "udp", FromPort: 53, ToPort: 53, CidrIp: "1.1.1.1/32" },
        { IpProtocol: "udp", FromPort: 53, ToPort: 53, CidrIp: "8.8.8.8/32" },
      ],
    ),
    ...(scope.verifier ? { [VERIFIER]: createGroup("Warden private cluster verifier", [], [api443, s3443]) } : {}),
    ConsoleProbeIngress: {
      Type: "AWS::EC2::SecurityGroupIngress",
      Properties: { ...tcp(8080), GroupId: { Ref: CONSOLE }, SourceSecurityGroupId: { Ref: NODE } },
    },
    ConsoleProbeEgress: {
      Type: "AWS::EC2::SecurityGroupEgress",
      Properties: { ...tcp(8080), GroupId: { Ref: NODE }, DestinationSecurityGroupId: { Ref: CONSOLE } },
    },
    ConsoleIngress: {
      Type: "AWS::EC2::SecurityGroupIngress",
      Properties: { ...tcp(8080), GroupId: { Ref: CONSOLE }, SourceSecurityGroupId: { Ref: ALB } },
    },
    // Every Warden pod sends its outbound HTTPS through the egress proxy on TCP 3128. The proxy pods sit on node
    // interfaces, so a connection to a proxy on another node crosses the VPC, where these groups apply.
    NodeProxyIngress: {
      Type: "AWS::EC2::SecurityGroupIngress",
      Properties: { ...tcp(3128), GroupId: { Ref: NODE }, SourceSecurityGroupId: { Ref: NODE } },
    },
    NodeProxyEgress: {
      Type: "AWS::EC2::SecurityGroupEgress",
      Properties: { ...tcp(3128), GroupId: { Ref: NODE }, DestinationSecurityGroupId: { Ref: NODE } },
    },
    NodeProxyIngressFromConsole: {
      Type: "AWS::EC2::SecurityGroupIngress",
      Properties: { ...tcp(3128), GroupId: { Ref: NODE }, SourceSecurityGroupId: { Ref: CONSOLE } },
    },
    ConsoleProxyEgress: {
      Type: "AWS::EC2::SecurityGroupEgress",
      Properties: { ...tcp(3128), GroupId: { Ref: CONSOLE }, DestinationSecurityGroupId: { Ref: NODE } },
    },
  };
  const exported = (id: string, role: string) => ({
    ...output(id),
    Export: { Name: `wardensec-${role}-group-${scope.installId}` },
  });
  const template = JSON.stringify({
    AWSTemplateFormatVersion: "2010-09-09",
    Metadata: scope,
    Resources: resources,
    Outputs: {
      NodeSecurityGroupId: exported(NODE, "node"),
      HandsSecurityGroupId: exported(HANDS, "hands"),
      ConsoleSecurityGroupId: {
        ...output(CONSOLE),
        Export: { Name: `wardensec-console-group-${scope.installId}` },
      },
      AlbSecurityGroupId: exported(ALB, "alb"),
      ChecksSecurityGroupId: exported(CHECKS, "checks"),
      ...(scope.verifier ? { VerifierSecurityGroupId: exported(VERIFIER, "verifier") } : {}),
    },
  });
  return {
    name: `wardensec-eks-network-${scope.installId}`,
    template,
    sha256: createHash("sha256").update(template).digest("hex"),
  };
}
