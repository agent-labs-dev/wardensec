import type { GateRequest, KubeAnswerObject } from "../../gate/api.js";
import { hubPrivateDnsServices } from "../cost.js";
import type { GateResponse } from "../gate-client.js";
import { SdkError, type SdkHandler } from "./sdk.js";
export function qualifiedVpcEndpoints(region: string) {
  return [...hubPrivateDnsServices(region)].map((service, index) => ({
    VpcEndpointType: "Interface",
    ServiceName: `com.amazonaws.${region}.${service}`,
    VpcEndpointId: `vpce-${(index + 1).toString(16).padStart(17, "0")}`,
    State: "available",
    PrivateDnsEnabled: true,
    PolicyDocument: JSON.stringify({
      Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
    }),
    Groups: [{ GroupId: QUALIFIED_ENDPOINT_GROUP }],
  }));
}

export const QUALIFIED_ENDPOINT_GROUP = "sg-0e0e0e0e0e0e0e0e0";

/** The qualified endpoints' group: HTTPS from every fixture VPC's ranges. */
export function qualifiedEndpointGroups() {
  return {
    SecurityGroups: [
      {
        GroupId: QUALIFIED_ENDPOINT_GROUP,
        IpPermissions: [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "10.0.0.0/8" }] }],
      },
    ],
  };
}

export function eksGoReads(region: string, account: string): Record<string, SdkHandler> {
  return {
    "eks:DescribeCluster": () => ({
      cluster: {
        name: "demo-cluster",
        version: "1.32",
        arn: `arn:aws:eks:${region}:${account}:cluster/demo-cluster`,
        identity: { oidc: { issuer: `https://oidc.eks.${region}.amazonaws.com/id/EXAMPLE123` } },
        logging: { clusterLogging: [{ types: ["audit"], enabled: true }] },
        accessConfig: { authenticationMode: "API_AND_CONFIG_MAP" },
        resourcesVpcConfig: {
          endpointPrivateAccess: true,
          vpcId: "vpc-0123456789abcdef0",
          clusterSecurityGroupId: "sg-0123456789abcdef0",
          subnetIds: ["subnet-0123456789abcdef0"],
        },
      },
    }),
    // No managed VPC CNI add-on: an unmanaged CNI, which the subnet choice does not refuse.
    "eks:DescribeNodegroup": () => ({ nodegroup: { subnets: ["subnet-0123456789abcdef0"] } }),
    "eks:DescribeAddon": () => {
      throw new SdkError("ResourceNotFoundException", 404);
    },
    "ec2:DescribeSubnets": () => ({
      Subnets: [
        {
          SubnetId: "subnet-0123456789abcdef0",
          VpcId: "vpc-0123456789abcdef0",
          CidrBlock: "10.0.1.0/24",
          AvailabilityZone: `${region}a`,
          MapPublicIpOnLaunch: false,
        },
      ],
    }),
    "ec2:DescribeRouteTables": () => ({
      RouteTables: [
        {
          RouteTableId: "rtb-0123456789abcdef0",
          Associations: [{ SubnetId: "subnet-0123456789abcdef0", Main: false }],
          Routes: [{ DestinationCidrBlock: "0.0.0.0/0", NatGatewayId: "nat-0123456789abcdef0", State: "active" }],
        },
      ],
    }),
    "ec2:DescribeNatGateways": () => ({
      NatGateways: [
        {
          NatGatewayId: "nat-0123456789abcdef0",
          State: "available",
          NatGatewayAddresses: [{ PublicIp: "198.51.100.1" }],
        },
      ],
    }),
    "iam:GetOpenIDConnectProvider": () => ({}),
    "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: qualifiedVpcEndpoints(region) }),
  };
}
// Signed chart object identities for small and standard Watch. Kubernetes assigns the live UIDs, independently.
export const EKS_CHART_OBJECTS = [
  ["ClusterRole", "wardensec-gate", null],
  ["ClusterRole", "wardensec-installer-read", null],
  ["ClusterRole", "wardensec-reader", null],
  ["ClusterRole", "wardensec-retire", null],
  ["ClusterRoleBinding", "wardensec-breakglass", null],
  ["ClusterRoleBinding", "wardensec-gate", null],
  ["ClusterRoleBinding", "wardensec-installer-read", null],
  ["ClusterRoleBinding", "wardensec-reader", null],
  ["ClusterRoleBinding", "wardensec-retire", null],
  ["Namespace", "wardensec", null],
  ["ValidatingAdmissionPolicy", "wardensec-guard", null],
  ["ValidatingAdmissionPolicy", "wardensec-guard-connect", null],
  ["ValidatingAdmissionPolicy", "wardensec-guard-shared", null],
  ["ValidatingAdmissionPolicy", "wardensec-images", null],
  ["ValidatingAdmissionPolicy", "wardensec-namespace", null],
  ["ValidatingAdmissionPolicyBinding", "wardensec-guard", null],
  ["ValidatingAdmissionPolicyBinding", "wardensec-guard-connect", null],
  ["ValidatingAdmissionPolicyBinding", "wardensec-guard-shared", null],
  ["ValidatingAdmissionPolicyBinding", "wardensec-images", null],
  ["ValidatingAdmissionPolicyBinding", "wardensec-namespace", null],
  ["ConfigMap", "wardensec-config-dddddddddddddddd", "wardensec"],
  ["ConfigMap", "wardensec-egress-config-dddddddddddddddd", "wardensec"],
  ["ConfigMap", "wardensec-log-config-dddddddddddddddd", "wardensec"],
  ["ConfigMap", "wardensec-release-dddddddddddddddd", "wardensec"],
  ["CronJob", "wardensec", "wardensec"],
  ["Deployment", "wardensec-console", "wardensec"],
  ["Deployment", "wardensec-egress", "wardensec"],
  ["Deployment", "wardensec-lane", "wardensec"],
  ["Deployment", "wardensec-preview", "wardensec"],
  ["ExternalSecret", "wardensec-embers", "wardensec"],
  ["ExternalSecret", "wardensec-push-staged", "wardensec"],
  ["ExternalSecret", "wardensec-secrets", "wardensec"],
  ["NetworkPolicy", "wardensec-console", "wardensec"],
  ["NetworkPolicy", "wardensec-default-deny", "wardensec"],
  ["NetworkPolicy", "wardensec-egress", "wardensec"],
  ["NetworkPolicy", "wardensec-lane", "wardensec"],
  ["NetworkPolicy", "wardensec-preview", "wardensec"],
  ["NetworkPolicy", "wardensec-scanner", "wardensec"],
  ["PodDisruptionBudget", "wardensec-console", "wardensec"],
  ["PodDisruptionBudget", "wardensec-egress", "wardensec"],
  ["ResourceQuota", "wardensec", "wardensec"],
  ["Role", "console-reads", "wardensec"],
  ["Role", "gate", "wardensec"],
  ["Role", "installer-read", "wardensec"],
  ["Role", "retire", "wardensec"],
  ["Role", "scanner-runs", "wardensec"],
  ["RoleBinding", "console-reads", "wardensec"],
  ["RoleBinding", "gate", "wardensec"],
  ["RoleBinding", "installer-read", "wardensec"],
  ["RoleBinding", "retire", "wardensec"],
  ["RoleBinding", "scanner-runs", "wardensec"],
  ["SecretStore", "wardensec-sm", "wardensec"],
  ["Service", "wardensec-console", "wardensec"],
  ["Service", "wardensec-egress", "wardensec"],
  ["ServiceAccount", "default", "wardensec"],
  ["ServiceAccount", "wardensec", "wardensec"],
  ["ServiceAccount", "wardensec-console", "wardensec"],
  ["ServiceAccount", "wardensec-egress", "wardensec"],
  ["ServiceAccount", "wardensec-secrets-reader", "wardensec"],
  ["TargetGroupBinding", "wardensec-console", "wardensec"],
] as const;

export function eksGoKube(
  region: string,
  account: string,
  ours: string,
  release: string,
  preparedObjects?: () => KubeAnswerObject[],
) {
  let chartUp = false;
  return {
    ready: () => chartUp,
    send(r: GateRequest): Promise<GateResponse> {
      if (r.op === "kube.plan") {
        return Promise.resolve({
          ok: true,
          op: "kube.plan",
          plan: {
            v: 1,
            executor: "gate",
            plan_sha256: "7".repeat(64),
            release_sha256: release,
            values_sha256: "6".repeat(64),
            cluster_arn: `arn:aws:eks:${region}:${account}:cluster/demo-cluster`,
            delivery: "setup",
            objects: preparedObjects?.() ?? [
              { kind: "Namespace", namespace: null, name: "wardensec", action: "create" },
              { kind: "ValidatingAdmissionPolicy", namespace: null, name: "wardensec-images", action: "create" },
              { kind: "Deployment", namespace: "wardensec", name: "wardensec-console", action: "create" },
            ],
          },
        });
      }
      if (r.op === "kube.apply") {
        chartUp = chartUp || r.phase === "narrow";
        const acknowledged = r.phase === "union" ? 3 : 1;
        return Promise.resolve({
          ok: true,
          op: "kube.apply",
          applied: acknowledged,
          progress: { acknowledged },
          phase: r.phase,
        });
      }
      if (r.op === "kube.admission") {
        const refs = chartUp ? [ours] : [ours, ours.replace(/@sha256:[0-9a-f]{64}$/, `@sha256:${"9".repeat(64)}`)];
        return Promise.resolve({
          ok: true,
          op: "kube.admission",
          images: {
            read: true,
            policy: "present",
            lists: ["wardensec", "wardensec-console", "wardensec-egress"].map((service_account) => ({
              service_account,
              refs,
            })),
          },
        });
      }
      throw new Error("Unexpected Kubernetes operation");
    },
  };
}
