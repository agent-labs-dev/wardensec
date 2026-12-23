import type { ValueEnv } from "../values.js";
import {
  apiServerClusterIp,
  attestControlPlaneIps,
  attestVpceIps,
  type ClusterFacts,
  type InterfaceFacts,
  s3PrefixCidrs,
  type VpcEndpointFacts,
} from "../values-sources.js";

// A whole estate with every read present, the values resolveChartValues builds a full chart from (moved here from
// src/install/values.test.ts by so the gate's render test reads the same estate).

export const REGION = "eu-central-1";
export const ACCOUNT = "111111111111";
export const MEMBER_ACCOUNT = "222222222222";
export const CLUSTER: ClusterFacts = {
  name: "prod-eks",
  vpcId: "vpc-0123456789abcdef0",
  subnetIds: ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"],
  clusterSecurityGroupId: "sg-0ccccccccccccccc1",
};
export const cpEni = (ip: string, over: Partial<InterfaceFacts> = {}): InterfaceFacts => ({
  NetworkInterfaceId: `eni-0${ip.split(".").join("").padStart(16, "0").slice(-16)}`,
  Description: "Amazon EKS prod-eks",
  RequesterManaged: true,
  InterfaceType: "interface",
  VpcId: CLUSTER.vpcId,
  SubnetId: "subnet-0aaaaaaaaaaaaaaa1",
  Groups: [{ GroupId: "sg-0ccccccccccccccc1" }],
  PrivateIpAddresses: [{ PrivateIpAddress: ip }],
  ...over,
});
export const slices = (...addresses: string[]) => ({
  kind: "EndpointSliceList",
  items: [
    {
      metadata: { namespace: "default", labels: { "kubernetes.io/service-name": "kubernetes" } },
      addressType: "IPv4",
      endpoints: addresses.map((a) => ({ addresses: [a] })),
    },
  ],
});
export const VPCE_IF = "vpce-0123456789abcdef1";
export const VPCE_GW = "vpce-0123456789abcdef2";
export const endpoints: VpcEndpointFacts[] = [
  {
    VpcEndpointId: VPCE_IF,
    VpcEndpointType: "Interface",
    ServiceName: `com.amazonaws.${REGION}.sts`,
    NetworkInterfaceIds: ["eni-0eeeeeeeeeeeeeee1", "eni-0eeeeeeeeeeeeeee2"],
  },
  { VpcEndpointId: VPCE_GW, VpcEndpointType: "Gateway", ServiceName: `com.amazonaws.${REGION}.s3` },
];
export const vpceEni = (id: string, ip: string, over: Partial<InterfaceFacts> = {}): InterfaceFacts => ({
  NetworkInterfaceId: id,
  Description: `VPC Endpoint Interface ${VPCE_IF}`,
  RequesterManaged: true,
  InterfaceType: "vpc_endpoint",
  VpcId: CLUSTER.vpcId,
  PrivateIpAddresses: [{ PrivateIpAddress: ip }],
  ...over,
});
export const vpceEnis = new Map([
  ["eni-0eeeeeeeeeeeeeee1", vpceEni("eni-0eeeeeeeeeeeeeee1", "10.0.1.20")],
  ["eni-0eeeeeeeeeeeeeee2", vpceEni("eni-0eeeeeeeeeeeeeee2", "10.0.2.20")],
]);
export const valuesForRender = {
  v: 1,
  region: REGION,
  account: ACCOUNT,
  zone: "wardensec.example.com",
  zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"],
  console_hostname: "console.wardensec.example.com",
  signing_hostname: "sign.wardensec.example.com",
  alb_arn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-abcdefgh-e1/0123456789abcdef`,
  user_pool_id: `${REGION}_Example123`,
  client_id: "1example23456789abcdefghij",
  cognito_domain: `wardensec-edge-abcdefgh.auth.${REGION}.amazoncognito.com`,
  tg_console_arn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-con/0123456789abcdef`,
  tg_signer_arn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-sgn/fedcba9876543210`,
  edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
  setup_secret_name: "wardensec/abcdefgh/bootstrap-operator",
  first_operator: "operator@example.com",
  stack_id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-edge/3f9a1c2e-1111-4222-8333-444455556666`,
  lb_controller_service_account: "system:serviceaccount:kube-system:aws-load-balancer-controller",
};
export const ecsValuesForRender = {
  ...valuesForRender,
  edge_subnet_cidrs: ["10.96.3.0/26", "10.96.3.64/26"],
  lb_controller_service_account: "",
};
export const INDEX = `sha256:${"a".repeat(64)}`;
export const SPKI =
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw";

export function fullEnv(account = ACCOUNT): ValueEnv {
  const cp = attestControlPlaneIps(
    CLUSTER,
    ["10.0.0.10", "10.0.0.11"],
    new Map([
      ["10.0.0.10", [cpEni("10.0.0.10")]],
      ["10.0.0.11", [cpEni("10.0.0.11", { SubnetId: "subnet-0aaaaaaaaaaaaaaa2" })]],
    ]),
  );
  const vpce = attestVpceIps(REGION, [VPCE_IF, VPCE_GW], endpoints, vpceEnis);
  return {
    context: { region: REGION, accountId: account },
    outputs: {
      base: { InstallId: "abcdefgh", ImageRepositoryUri: `${account}.dkr.ecr.${REGION}.amazonaws.com/wardensec` },
      // the image comes from the gate stack's pull-through cache (the subject of image.ref changed).
      gate: {
        ImageCacheRepositoryUri: `${account}.dkr.ecr.${REGION}.amazonaws.com/wardensec-cache/wardensec/wardensec`,
      },
      hub: {
        SecretsReaderRoleArn: `arn:aws:iam::${account}:role/wardensec-secrets-reader`,
        // what the gate's documents read (install/gate-docs.ts).
        StateBucketName: `wardensec-state-${account}-abcdefgh`,
        PushStagedSecretArn: `arn:aws:secretsmanager:${REGION}:${account}:secret:wardensec/abcdefgh/push-staged-aBcD12`,
        StateRetentionDays: "400",
        LedgerLogGroupArn: `arn:aws:logs:${REGION}:${account}:log-group:/wardensec/ledger/abcdefgh:*`,
        AuthorityBucketName: `wardensec-authority-${account}-abcdefgh-g01`,
        PagerTopicArn: `arn:aws:sns:${REGION}:${account}:wardensec-pager`,
        ProxiedRegions: `${REGION},us-east-1`,
        WorkloadEgressHosts: "",
      },
      cluster: { NodeGroupName: "wardensec", FootprintSize: "standard" },
      edge: { ValuesForRender: JSON.stringify(valuesForRender).replaceAll(ACCOUNT, account) },
    },
    estate: {
      "eks.kubernetesMinor": { ok: true, value: "v1.33" },
      "eks.vpcId": { ok: true, value: "vpc-0123456789abcdef0" },
      "kubernetes.apiServerClusterIp": apiServerClusterIp({ spec: { clusterIP: "172.20.0.1" } }),
      "network.controlPlaneIps": cp,
      "network.vpceIps": vpce.ok ? { ok: true, value: vpce.value.ips } : vpce,
      "network.endpointServices": vpce.ok ? { ok: true, value: vpce.value.services } : vpce,
      "network.s3PrefixCidrs": s3PrefixCidrs([{ Cidr: "3.5.0.0/19" }, { Cidr: "52.219.0.0/16" }]),
      "witness.checkpointSpki": { ok: true, value: SPKI },
      // the hub and one member a signed `only` scope lists.
      "authority.watchAccounts": { ok: true, value: [account, MEMBER_ACCOUNT] },
    },
    release: {
      "image index": INDEX,
      bundle: { "release.txt": "wardensec-release 2\nend\n", "release.json": "{}" },
      // the release the console's genesis signs.
      release: "v1.4.2",
      "release sha256": "e".repeat(64),
      "release seq": 15,
      "file authority-kernel.js": "f".repeat(64),
    },
    keeper: { gitopsServiceAccount: "", esoServiceAccount: "", ownerEmail: "Owner@Example.com" },
    // the parameters the gate planned; only the keeper ones reach the genesis snapshot.
    params: [
      { stack: "hub", name: "OwnerEmail", class: "keeper", value_sha256: "2".repeat(64), shown: null },
      { stack: "hub", name: "InstallId", class: "derived", value_sha256: "3".repeat(64), shown: "abcdefgh" },
      { stack: "hub", name: "AlertEmail", class: "keeper", value_sha256: "1".repeat(64), shown: "alarms@example.com" },
    ],
    docs: {
      config: { "config.yaml": "v: 1\n" },
      logConfig: { "config.yaml": "v: 1\n" },
      egressConfig: { "egress.json": '{"v":1,"hosts":[{"host":"iam.amazonaws.com","class":"global_api"}]}\n' },
      shapes: { wardensec: "{}" },
    },
  };
}
