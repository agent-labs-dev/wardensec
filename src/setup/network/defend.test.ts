import { describe, expect, it } from "vitest";
import { fakeAws } from "../../install/__fixtures__/estate.js";
import type { DeploymentIntent } from "../../install/deployment-intent.js";
import { defendNetworkFixture } from "../__fixtures__/defend-network.js";
import { defendReferences } from "../uninstall/defend.js";
import { DEFEND_NETWORK_READS, defendNetworkProblem } from "./defend.js";

const scope = {
  account: "111122223333",
  region: "eu-west-1",
  install: "abcd2345",
  cluster: "prod-eks",
  partition: "aws",
};
function required<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("missing network fixture");
  return value;
}
function fixture() {
  const f = defendNetworkFixture(scope);
  const intent = (name: string, parameters: Record<string, string>): DeploymentIntent => ({
    account: scope.account,
    region: scope.region,
    install_id: scope.install,
    target: { kind: "stack", name },
    v: 2,
    release_sha256: "a".repeat(64),
    template_sha256: "b".repeat(64),
    before_sha256: "c".repeat(64),
    nonce: "d".repeat(64),
    code: {},
    parameters,
  });
  const active = { ...f.parameters, DeploymentStage: "active" };
  const access = { ...f.resident, DefendEnabled: "yes", VerifierSecurityGroupId: f.source };
  const outputs = { ...f.allocations };
  const approval = {
    outputs,
    intents: [intent("wardensec-defend", active as Record<string, string>), intent("wardensec-cluster", access)],
  };
  const check = () => defendNetworkProblem(fakeAws(f.handlers), scope, approval);
  const complete = () => defendNetworkProblem(fakeAws(f.handlers), scope, "complete");
  const remove = () => defendReferences(fakeAws(f.handlers), scope, f.stack("wardensec-defend").StackId);
  return { ...f, outputsRead: outputs, access, active, check, complete, remove };
}
describe("the verifier network between preparation and activation", () => {
  it("guides one customer rule, admits only the reviewed path and requires its removal on either stage", async () => {
    const f = fixture();
    f.clusterGroup.IpPermissions = [];
    const missing = await f.check();
    expect(missing).toContain("warden defend on");
    expect(missing).toContain(scope.region);
    expect(missing).toContain(f.api);
    expect(JSON.parse(missing?.split("\n")[2] ?? "")).toEqual([
      { IpProtocol: "tcp", FromPort: 443, ToPort: 443, UserIdGroupPairs: [{ GroupId: f.source }] },
    ]);
    f.clusterGroup.IpPermissions = [f.ingress];
    expect(await f.check()).toBeNull();
    for (const stage of ["prepare", "active"]) {
      f.parameters.DeploymentStage = stage;
      expect(await f.remove()).toMatchObject({ ok: false, code: "DefendGroupReferenced" });
    }
    f.clusterGroup.IpPermissions = [];
    expect(await f.remove()).toEqual({ ok: true });
  });
  it("requires the real cluster access entry and both active stacks before saying complete", async () => {
    const f = fixture();
    expect(await f.complete()).not.toBeNull();
    f.parameters.DeploymentStage = "active";
    f.resident.VerifierSecurityGroupId = f.source;
    expect(await f.complete()).not.toBeNull();
    f.resident.DefendEnabled = "yes";
    expect(await f.complete()).toBeNull();
    f.resident.VerifierSecurityGroupId = "sg-ffffffff";
    expect(await f.complete()).not.toBeNull();
    f.resident.VerifierSecurityGroupId = f.source;
    f.handlers["cloudformation:ListStackResources"] = () => ({ StackResourceSummaries: [] });
    expect(await f.complete()).not.toBeNull();
  });
  const invalid: Record<string, (f: ReturnType<typeof fixture>) => void> = {
    "wrong source": (f) => (f.groupPair.GroupId = "sg-aaaaaaaa"),
    "wrong destination": (f) => (f.clusterGroup.GroupId = "sg-aaaaaaaa"),
    "wrong source account": (f) => (f.groupPair.UserId = "222222222222"),
    "wrong cluster owner": (f) => (f.clusterGroup.OwnerId = "222222222222"),
    "wrong cluster VPC": (f) => (f.clusterGroup.VpcId = "vpc-aaaaaaaa"),
    "wrong owner": (f) => (f.verifier.OwnerId = "222222222222"),
    "wrong side": (f) => (f.groupPair.VpcId = f.parameters.HubVpcId),
    "unrelated peer": (f) => (f.groupPair.VpcPeeringConnectionId = "pcx-aaaaaaaa"),
    "stale reference": (f) => (f.groupPair.PeeringStatus = "deleted"),
    "wrong protocol": (f) => (f.ingress.IpProtocol = "udp"),
    "port range": (f) => (f.ingress.FromPort = 1),
    "wrong port": (f) => (f.ingress.ToPort = 444),
    "duplicate reference": (f) => f.clusterGroup.IpPermissions.push(f.ingress),
    "peer pending": (f) => (f.connection.Status.Code = "pending-acceptance"),
    "other Region": (f) => (f.connection.RequesterVpcInfo.Region = "us-east-1"),
    "other account": (f) => (f.connection.AccepterVpcInfo.OwnerId = "222222222222"),
    "peer disconnected": (f) => (f.connection.AccepterVpcInfo.VpcId = "vpc-00000000"),
    "wrong verifier VPC": (f) => (f.verifier.VpcId = "vpc-00000000"),
    "wrong install": (f) => (f.verifier.Tags = []),
    "egress missing": (f) => (f.verifier.IpPermissionsEgress = []),
    "egress drift": (f) => (f.egress.ToPort = 444),
    "endpoint public only": (f) => (f.endpoint.resourcesVpcConfig.endpointPrivateAccess = false),
    "wrong EKS identity": (f) => (f.endpoint.arn += "other"),
    "wrong endpoint group": (f) => (f.eni.Groups = []),
    "forged endpoint": (f) => (f.eni.RequesterManaged = false),
    "foreign ENI": (f) => (f.eni.OwnerId = "222222222222"),
    "local ENI": (f) => (f.eni.Attachment.InstanceOwnerId = scope.account),
    "wrong endpoint description": (f) => (f.eni.Description = "Amazon EKS other"),
    "wrong endpoint VPC": (f) => (f.eni.VpcId = "vpc-ffffffff"),
    "wrong address": (f) => (f.eni.PrivateIpAddress = "10.0.2.5"),
    "private subnets reversed": (f) => f.clientRanges.reverse(),
    "malformed ACL identity": (f) => (f.to.NetworkAclId = "missing"),
    "unapproved ACL VPC": (f) => (f.from.VpcId = f.parameters.HubVpcId),
    "unapproved route VPC": (f) => (f.forward.VpcId = f.parameters.HubVpcId),
    "wrong control plane range": (f) => {
      f.parameters.ClusterSubnetCidr1 = "10.0.0.0/16";
      f.active.ClusterSubnetCidr1 = "10.0.0.0/16";
    },
    "wrong cluster name": (f) => (f.resident.ClusterName = "other"),
    "wrong cluster destination": (f) => (f.resident.ClusterSecurityGroupId = "sg-ffffffff"),
    "wrong install stack": (f) => (f.parameters.InstallId = "aaaa2222"),
    "missing peer identity": (f) => (f.outputs.HubPeeringId = ""),
    "wrong peer ID": (f) => (f.connection.VpcPeeringConnectionId = "pcx-aaaaaaaa"),
    "wrong egress destination": (f) => required(f.egress.IpRanges).splice(0, 1, { CidrIp: "10.0.0.0/16" }),
    "unapproved egress target": (f) => Object.assign(f.egress, { UserIdGroupPairs: [f.groupPair] }),
    "unapproved egress prefix": (f) => Object.assign(f.egress, { PrefixListIds: [{ PrefixListId: "pl-ffffffff" }] }),
    "unapproved egress IPv6": (f) => Object.assign(f.egress, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }),
    "unapproved ingress": (f) => Object.assign(f.verifier, { IpPermissions: [f.ingress] }),
    "unapproved EIP": (f) => (f.outputsRead.DefendEip = "203.0.113.2"),
    "endpoint name": (f) => (f.endpoint.endpoint = "https://example.invalid"),
    "private CIDR": (f) => (f.clientRanges[1] = "10.255.0.64/27"),
    "malformed route destination": (f) =>
      f.forward.Routes.push({ ...required(f.forward.Routes[0]), ...{ DestinationIpv6CidrBlock: "::/0" } }),
    "mixed route target": (f) => Object.assign(required(f.forward.Routes[0]), { GatewayId: "local" }),
    "broader return route": (f) => (required(required(f.back[0]).Routes[0]).DestinationCidrBlock = "10.255.0.0/24"),
    "subnet replaced": (f) => (f.clientRanges[1] = "10.255.0.128/26"),
    "no forward route": (f) => f.forward.Routes.pop(),
    "unapproved hub table": (f) => (required(f.back[1]).RouteTableId = "rtb-00000001"),
    "missing return": (f) => (required(f.back[1]).Routes = []),
    "wrong peer route": (f) => (required(f.forward.Routes[0]).VpcPeeringConnectionId = "pcx-00000001"),
    blackhole: (f) => (required(required(f.back[0]).Routes[0]).State = "blackhole"),
    "more specific route": (f) =>
      required(f.back[1]).Routes.push({
        DestinationCidrBlock: "10.255.0.64/27",
        State: "blackhole",
        VpcPeeringConnectionId: "pcx-00000001",
      }),
    "ambiguous main table": (f) => f.back.push(required(f.back[1])),
    "client egress": (f) => (required(f.from.Entries[1]).RuleAction = "deny"),
    "server ingress": (f) => (required(f.to.Entries[0]).RuleAction = "deny"),
    "server reply": (f) => (required(f.to.Entries[1]).RuleAction = "deny"),
    "client reply": (f) => (required(f.from.Entries[0]).RuleAction = "deny"),
    "stale allocation": (f) => (f.outputsRead.VerifierSecurityGroupId = "sg-11111111"),
    "reviewed access disabled": (f) => (f.access.DefendEnabled = "no"),
    "wrong access group": (f) => (f.access.VerifierSecurityGroupId = "sg-11111111"),
    "wrong activation VPC": (f) => (f.active.HubVpcId = "vpc-11111111"),
    "wrong activation table": (f) => (f.active.ClusterRouteTable1 = "rtb-00000000"),
    "wrong access cluster": (f) => (f.access.ClusterName = "other"),
    "wrong access destination": (f) => (f.access.ClusterSecurityGroupId = "sg-00000000"),
    "wrong activation stage": (f) => (f.active.DeploymentStage = "prepare"),
  };
  it.each(Object.entries(invalid))("refuses %s", async (_, change) => {
    const f = fixture();
    change(f);
    expect(await f.check()).toContain("warden defend on");
  });
  it.each(DEFEND_NETWORK_READS)("refuses unread or incomplete %s %s", async (service, action) => {
    const key = service + ":" + action;
    for (const failure of ["denied", "timeout", "throttled", "malformed", "second page"]) {
      if (failure === "second page" && service === "eks") continue;
      const f = fixture();
      const original = required(f.handlers[key]);
      f.handlers[key] = (input) => {
        if (failure === "malformed") return {};
        if (failure === "second page" && !input.NextToken) return { ...(original(input) as object), NextToken: "next" };
        throw new Error(failure);
      };
      if (action === "ListStackResources") {
        f.parameters.DeploymentStage = "active";
        Object.assign(f.resident, f.access);
        expect(await f.complete(), failure).toContain("warden defend on");
      } else expect(await f.check(), failure).toContain("warden defend on");
    }
  });
  it("checks ACLs across both halves of the private /25 and all reply ports", async () => {
    const f = fixture();
    const allow = required(f.to.Entries[1]);
    const deny = {
      ...allow,
      RuleNumber: 90,
      CidrBlock: "10.255.0.64/26",
      Protocol: "6",
      PortRange: { From: 65535, To: 65535 },
      RuleAction: "deny",
    };
    f.to.Entries.push(deny);
    expect(await f.check()).toContain("10.255.0.0/25");
    deny.PortRange = { From: 1024, To: 1024 };
    expect(await f.check()).toContain("network ACLs");
    deny.PortRange = { From: 1023, To: 1023 };
    expect(await f.check()).toBeNull();
  });
  it("refuses a customer prefix list that might override the route but accepts a service endpoint", async () => {
    const f = fixture();
    const extra = { DestinationPrefixListId: "pl-01234567", GatewayId: "tgw-01234567", State: "active" };
    const read = required(f.handlers["ec2:DescribeRouteTables"]);
    f.handlers["ec2:DescribeRouteTables"] = (i) =>
      JSON.stringify(i).includes(f.parameters.HubVpcId)
        ? read(i)
        : { RouteTables: [{ ...f.forward, Routes: [...f.forward.Routes, extra] }] };
    expect(await f.check()).toContain("prefix list");
    extra.GatewayId = "vpce-01234567";
    expect(await f.check()).toBeNull();
  });
  it.each([{ ResourceType: "AWS::IAM::Role" }, { ResourceStatus: "DELETE_COMPLETE" }, { PhysicalResourceId: "" }])(
    "refuses an unverified DefendAccessEntry %j",
    async (change) => {
      const f = fixture();
      f.parameters.DeploymentStage = "active";
      Object.assign(f.resident, f.access);
      f.handlers["cloudformation:ListStackResources"] = () => ({
        StackResourceSummaries: [
          {
            LogicalResourceId: "DefendAccessEntry",
            ResourceType: "AWS::EKS::AccessEntry",
            PhysicalResourceId: "access-entry",
            ResourceStatus: "CREATE_COMPLETE",
            ...change,
          },
        ],
      });
      expect(await f.complete()).toContain("deployed Defend access entry");
    },
  );
  it("identifies a changed rule without instructing removal as an exact TCP 443 rule", async () => {
    const f = fixture();
    f.ingress.ToPort = 8443;
    const blocked = await f.remove();
    if (blocked.ok) throw new Error("unexpected permission to delete");
    expect(blocked.lines.join(" ")).toContain("review the changed inbound rule");
    expect(blocked.lines.join(" ")).not.toContain("remove the inbound TCP 443 rule");
  });
  it("never treats an unread later page as no reference to a prepared group", async () => {
    const f = fixture();
    f.handlers["ec2:DescribeSecurityGroups"] = (i) => (i.NextToken ? {} : { SecurityGroups: [], NextToken: "next" });
    expect(await f.remove()).toMatchObject({ ok: false, code: "DefendNetworkUnread" });
  });
});
