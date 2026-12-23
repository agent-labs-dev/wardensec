import { describe, expect, it } from "vitest";
import { embeddedNetworkStack } from "./eks-network-stack.js";
import { sameNetworkScope } from "./network/administrator.js";

const scope = {
  clusterArn: "arn:aws:eks:eu-west-1:123456789012:cluster/estate",
  installId: "abcdefgh",
  release: "a".repeat(64),
  vpcId: "vpc-00000000000000001",
  apiGroup: "sg-00000000000000001",
  s3PrefixList: "pl-00000000000000001",
  verifier: false,
};

describe("embedded administrator network manifest", () => {
  it("binds the review digest to the cluster, VPC, release and install", () => {
    const plan = embeddedNetworkStack(scope);
    expect(plan.name).toBe("wardensec-eks-network-abcdefgh");
    expect(embeddedNetworkStack({ ...scope }).sha256).toBe(plan.sha256);
    for (const change of [
      { clusterArn: `${scope.clusterArn}-other` },
      { vpcId: "vpc-00000000000000002" },
      { release: "b".repeat(64) },
      { installId: "bcdefghi" },
    ]) {
      expect(embeddedNetworkStack({ ...scope, ...change }).sha256).not.toBe(plan.sha256);
      expect(sameNetworkScope(scope, { ...scope, ...change })).toBe("release" in change);
    }
  });

  it("owns every resource it writes and limits ALB port 8080 to the console group", () => {
    const doc = JSON.parse(embeddedNetworkStack(scope).template);
    const resources = doc.Resources;
    for (const [id, entry] of Object.entries(resources)) {
      expect(entry, id).toMatchObject(
        id === "ConsoleIngress" || id === "ConsoleProbeIngress"
          ? { Type: "AWS::EC2::SecurityGroupIngress", Properties: { GroupId: { Ref: "ConsoleGroup" } } }
          : id === "ConsoleProbeEgress" || id === "NodeProxyEgress"
            ? { Type: "AWS::EC2::SecurityGroupEgress", Properties: { GroupId: { Ref: "NodeGroup" } } }
            : id === "ConsoleProxyEgress"
              ? { Type: "AWS::EC2::SecurityGroupEgress", Properties: { GroupId: { Ref: "ConsoleGroup" } } }
              : id === "NodeProxyIngress" || id === "NodeProxyIngressFromConsole"
                ? { Type: "AWS::EC2::SecurityGroupIngress", Properties: { GroupId: { Ref: "NodeGroup" } } }
                : { Type: "AWS::EC2::SecurityGroup", Properties: { VpcId: scope.vpcId } },
      );
    }
    expect(resources.AlbGroup.Properties.SecurityGroupEgress).toContainEqual({
      IpProtocol: "tcp",
      FromPort: 8080,
      ToPort: 8080,
      DestinationSecurityGroupId: { Ref: "ConsoleGroup" },
    });
    // Every Warden pod reaches the egress proxy on TCP 3128. Pods on another node cross the VPC, where the node and
    // console groups apply, so both groups must admit that path.
    const proxy = { IpProtocol: "tcp", FromPort: 3128, ToPort: 3128 };
    const rules = Object.entries(resources)
      .filter(([, entry]) => (entry as { Type: string }).Type !== "AWS::EC2::SecurityGroup")
      .map(([id, entry]) => [id, (entry as { Type: string; Properties: object }).Properties]);
    expect(rules.filter(([, rule]) => (rule as { FromPort: number }).FromPort === 3128)).toEqual([
      ["NodeProxyIngress", { ...proxy, GroupId: { Ref: "NodeGroup" }, SourceSecurityGroupId: { Ref: "NodeGroup" } }],
      [
        "NodeProxyEgress",
        { ...proxy, GroupId: { Ref: "NodeGroup" }, DestinationSecurityGroupId: { Ref: "NodeGroup" } },
      ],
      [
        "NodeProxyIngressFromConsole",
        { ...proxy, GroupId: { Ref: "NodeGroup" }, SourceSecurityGroupId: { Ref: "ConsoleGroup" } },
      ],
      [
        "ConsoleProxyEgress",
        { ...proxy, GroupId: { Ref: "ConsoleGroup" }, DestinationSecurityGroupId: { Ref: "NodeGroup" } },
      ],
    ]);
    expect(doc.Outputs.ConsoleSecurityGroupId.Export.Name).toBe("wardensec-console-group-abcdefgh");
    expect(resources.VerifierGroup).toBeUndefined();
    expect(
      JSON.parse(embeddedNetworkStack({ ...scope, verifier: true }).template).Resources.VerifierGroup,
    ).toBeDefined();
  });
});
