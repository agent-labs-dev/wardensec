import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { laneStore } from "../src/cli/lane.js";
import { loadIntentKey } from "../src/console/intentkey.js";
import { receiptKey } from "../src/lane/receipt.js";
import { stateKeys } from "../src/model/manifest.js";
import { parseTemplateStrict } from "../src/release/canon.js";
import { EcsNetworkOutputs } from "../src/runtime/ecs-network.js";
import { fakeBucket, manifestFor, RUN_A, silentLog } from "../src/state/__fixtures__/fakes.js";
import { StateStore } from "../src/state/s3.js";
import { type CfnValue, normalise } from "./cfn.js";
import { evaluateEndpoint, type Policy } from "./policy-eval.js";

const bytes = readFileSync(new URL("../charts/wardensec/runtime/ecs-network-v1.yaml", import.meta.url));
const doc = parseTemplateStrict(bytes) as {
  Resources: Record<string, { Type: string; Properties: Record<string, unknown> }>;
  Outputs: Record<string, unknown>;
};
const { Resources: resources, Outputs: outputs } = doc;
const ref = (Ref: string) => ({ Ref });
const props = (id: string) => resources[id]?.Properties;
const byType = (Type: string) => Object.values(resources).filter((r) => r.Type === Type);
const apps = ["Scanner", "Preview", "Lane", "Console"];
const workloads = [...apps, "Proxy"];

it("owns two IPv4-only private subnets and exports the exact planner output schema", () => {
  expect(bytes.length).toBeLessThan(51_200);
  expect(Object.keys(outputs).sort()).toEqual(Object.keys(EcsNetworkOutputs.shape).sort());
  expect(byType("AWS::EC2::VPC")).toHaveLength(1);
  expect(byType("AWS::EC2::Subnet")).toHaveLength(4);
  expect(byType("AWS::EC2::Route").map((r) => r.Properties)).toEqual([
    {
      RouteTableId: ref("AlbKeyProxyRoutes"),
      DestinationCidrBlock: "0.0.0.0/0",
      GatewayId: ref("EdgeInternetGateway"),
    },
  ]);
  expect(byType("AWS::EC2::NatGateway")).toEqual([]);
  expect(byType("AWS::EC2::VPCPeeringConnection")).toEqual([]);
  expect(byType("AWS::EC2::EIP")).toEqual([]);
  for (const zone of ["A", "B"]) {
    expect(props(`Private${zone}`)).toMatchObject({
      VpcId: ref("Vpc"),
      AvailabilityZoneId: ref(`Zone${zone}`),
      MapPublicIpOnLaunch: false,
    });
    expect(props(`Private${zone}`)).not.toHaveProperty("Ipv6CidrBlock");
    expect(props(`Private${zone}Association`)).toEqual({
      RouteTableId: ref("PrivateRoutes"),
      SubnetId: ref(`Private${zone}`),
    });
    expect(props(`AlbKeyProxy${zone}`)).toMatchObject({
      VpcId: ref("Vpc"),
      AvailabilityZoneId: ref(`Zone${zone}`),
      MapPublicIpOnLaunch: false,
      CidrBlock: zone === "A" ? "10.96.2.128/26" : "10.96.2.192/26",
    });
    expect(props(`AlbKeyProxy${zone}`)?.Ipv6CidrBlock).toBeUndefined();
    expect(props(`AlbKeyProxy${zone}Association`)).toEqual({
      RouteTableId: ref("AlbKeyProxyRoutes"),
      SubnetId: ref(`AlbKeyProxy${zone}`),
    });
  }
  expect(Object.values(resources).filter((r) => Object.hasOwn(r, "DeletionPolicy"))).toEqual([]);
  expect(Object.values(resources).some((r) => r.Type.startsWith("AWS::IAM::"))).toBe(false);
});

it("suppresses default egress and admits only the named reciprocal SG paths", () => {
  for (const w of workloads) {
    expect(props(`${w}Group`)?.SecurityGroupEgress).toEqual([
      { IpProtocol: "tcp", FromPort: 443, ToPort: 443, DestinationPrefixListId: ref("S3PrefixListId") },
    ]);
  }
  for (const w of ["BootstrapEndpoints", "RuntimeEndpoints", "ProxyEndpoints"]) {
    expect(props(`${w}Group`)?.SecurityGroupEgress).toEqual([{ IpProtocol: "-1", CidrIp: "127.0.0.1/32" }]);
  }
  expect(byType("AWS::EC2::SecurityGroup")).toHaveLength(9);
  expect(byType("AWS::EC2::SecurityGroup").every((r) => !r.Properties.SecurityGroupIngress)).toBe(true);
  expect(props("AlbKeyProxyGroup")?.SecurityGroupEgress).toEqual([
    { IpProtocol: "tcp", FromPort: 443, ToPort: 443, CidrIp: "0.0.0.0/0" },
  ]);
  const links = [
    ...workloads.map((w) => [w, "BootstrapEndpoints", 443] as const),
    ...apps.map((w) => [w, "RuntimeEndpoints", 443] as const),
    ...apps.map((w) => [w, "Proxy", 3128] as const),
    ["Proxy", "ProxyEndpoints", 443] as const,
    ["Console", "AlbKeyProxy", 3128] as const,
  ];
  expect(byType("AWS::EC2::SecurityGroupEgress").map((r) => r.Properties)).toEqual(
    expect.arrayContaining(
      links.map(([source, target, port]) => ({
        GroupId: ref(`${source}Group`),
        DestinationSecurityGroupId: ref(`${target}Group`),
        IpProtocol: "tcp",
        FromPort: port,
        ToPort: port,
      })),
    ),
  );
  expect(byType("AWS::EC2::SecurityGroupEgress")).toHaveLength(links.length);
  expect(byType("AWS::EC2::SecurityGroupIngress").map((r) => r.Properties)).toEqual(
    expect.arrayContaining(
      links.map(([source, target, port]) => ({
        GroupId: ref(`${target}Group`),
        SourceSecurityGroupId: ref(`${source}Group`),
        IpProtocol: "tcp",
        FromPort: port,
        ToPort: port,
      })),
    ),
  );
  expect(props("BootstrapEndpointsFromAlbKeyProxy")).toEqual({
    GroupId: ref("BootstrapEndpointsGroup"),
    SourceSecurityGroupId: ref("AlbKeyProxyGroup"),
    IpProtocol: "tcp",
    FromPort: 443,
    ToPort: 443,
  });
  expect(byType("AWS::EC2::SecurityGroupIngress")).toHaveLength(links.length + 1);
});

it("limits endpoint policies and keeps endpoint-AZ count and DNS rules reviewable", () => {
  const endpoints = byType("AWS::EC2::VPCEndpoint").map((e) => e.Properties);
  const interfaces = endpoints.filter((p) => p.VpcEndpointType === "Interface");
  expect(interfaces).toHaveLength(6);
  expect(endpoints).toHaveLength(7);
  for (const p of interfaces) {
    expect(p).toMatchObject({ PrivateDnsEnabled: true, SubnetIds: [ref("PrivateA"), ref("PrivateB")] });
  }
  for (const p of endpoints) {
    const statements = (p.PolicyDocument as { Statement: Record<string, unknown>[] }).Statement;
    expect(statements.length).toBeGreaterThan(0);
    for (const statement of statements) {
      const actions = [statement.Action].flat();
      expect(actions.every((a) => /^[a-z0-9]+:[A-Za-z]+$/.test(String(a)))).toBe(true);
      if (statement.Condition === undefined) {
        expect(actions).toEqual(["s3:GetObject"]);
        expect(statement.Resource).toEqual({ "Fn::Sub": `arn:aws:s3:::prod-\${AWS::Region}-starport-layer-bucket/*` });
      } else {
        expect(statement.Condition).toHaveProperty("ArnEquals");
      }
    }
  }
  expect(props("EcsRead")?.SecurityGroupIds).toEqual([ref("ProxyEndpointsGroup")]);
  expect(props("S3")).toMatchObject({
    VpcEndpointType: "Gateway",
    RouteTableIds: [ref("PrivateRoutes"), ref("AlbKeyProxyRoutes")],
  });
  expect(props("ProxyDiscovery")).toMatchObject({
    NamespaceId: ref("ProxyNamespace"),
    DnsConfig: { RoutingPolicy: "MULTIVALUE", DnsRecords: [{ Type: "A", TTL: 10 }] },
  });
  expect(props("AlbKeyProxyDiscovery")).toMatchObject({
    Name: "alb-keys",
    NamespaceId: ref("ProxyNamespace"),
    DnsConfig: { RoutingPolicy: "MULTIVALUE", DnsRecords: [{ Type: "A", TTL: 10 }] },
  });
  expect(props("AllowedDns")?.Domains).toEqual(
    expect.arrayContaining([
      { "Fn::Sub": `alb-keys.wardensec-\${InstallId}-g\${Generation}.internal` },
      { "Fn::Sub": `public-keys.auth.elb.\${AWS::Region}.amazonaws.com` },
    ]),
  );
  expect(JSON.stringify(props("AllowedDns"))).not.toContain("*");
  expect(props("OtherDns")).toMatchObject({ Domains: ["*"] });
  expect(props("DnsFirewall")?.FirewallRules).toEqual([
    {
      Action: "ALLOW",
      Priority: 100,
      FirewallDomainListId: ref("AllowedDns"),
      FirewallDomainRedirectionAction: "TRUST_REDIRECTION_DOMAIN",
    },
    {
      Action: "BLOCK",
      Priority: 200,
      BlockResponse: "NXDOMAIN",
      FirewallDomainListId: ref("OtherDns"),
    },
  ]);
  expect(props("DnsFirewallAssociation")).toMatchObject({ VpcId: ref("Vpc"), FirewallRuleGroupId: ref("DnsFirewall") });
});

const account = "123456789012";
const install = "abcdefgh";
const region = "us-east-1";
const bucketName = `wardensec-state-${account}-${install}`;
const stateBucket = `arn:aws:s3:::${bucketName}`;
const releaseBucket = `arn:aws:s3:::wardensec-release-${account}-${install}`;
const ledgerBucket = `arn:aws:s3:::wardensec-authority-${account}-${install}-g01`;
const endpoint = normalise(props("S3")?.PolicyDocument as CfnValue, {
  pseudo: { "AWS::AccountId": account, "AWS::Region": region },
  refs: { InstallId: install, Generation: "2", AuthorityGeneration: "01" },
  getAtts: {},
  conditions: {},
}) as unknown as Policy;

function access(role: string, action: string, resource: string, prefix?: string) {
  return evaluateEndpoint(endpoint, {
    principal: `arn:aws:iam::${account}:role/wardensec-${install}-g2-${role}`,
    action: `s3:${action}`,
    resource,
    ...(prefix === undefined ? {} : { context: { "s3:prefix": prefix } }),
  }).verdict;
}
it("permits snapshot reach and install check slots to their writers", () => {
  const prefix = `wardensec/${install}/`;
  const slot = `${stateBucket}/${prefix}console/install-checks/dns_delegation/slot-0.json`;
  expect(access("console", "PutObject", slot)).toBe("allow");
  expect(access("console", "DeleteObject", slot)).toBe("implicit deny");
  expect(access("scanner", "PutObject", `${stateBucket}/${prefix}live/reach-v1/${"a".repeat(64)}.json`)).toBe("allow");
  for (const dir of [
    "console/install-checks/dns_delegation/",
    "console/runs/.install-checks/dns_delegation/",
    "lane/hits/LR-13/",
  ])
    expect(access("console", "ListBucket", stateBucket, prefix + dir)).toBe("allow");
});

it("lets the event lane alone store its below-hand-off matches", () => {
  const hit = `${stateBucket}/wardensec/${install}/lane/hits/LR-13/98207928599-20261020T080500Z-0a1b2c3d.json`;
  expect(access("lane", "PutObject", hit)).toBe("allow");
  for (const role of ["console", "scanner"]) expect(access(role, "PutObject", hit), role).toBe("implicit deny");
  expect(access("lane", "DeleteObject", hit)).toBe("implicit deny");
});

it("admits the real state writer and reader calls through the signed template policy", async () => {
  const fake = fakeBucket();
  const store = new StateStore({ s3: fake.client, bucket: bucketName, instance_id: install, log: silentLog });
  const logStore = store.withProfile("log");
  const laneReceipt = receiptKey("20261117T203000Z-1234abcd");
  await store.verifyLock(30);
  await store.putManifest(manifestFor(RUN_A, { instance_id: install }));
  await logStore.putManifest(manifestFor(RUN_A, { instance_id: install, profile: "log" }));
  await laneStore(store).putIfAbsent(laneReceipt, Buffer.from("{}"));
  const previewSha = "a".repeat(64);
  await store.putPreviewOnce(previewSha, Buffer.from("{}"));
  await loadIntentKey(store, new Date("2026-11-17T20:30:00Z"), silentLog);
  await store.listRunsSince(0);
  await logStore.listRunsSince(0);
  await store.listPreviewRequests(0, 1_000);
  await store.listRunRequests(0, 1_000);
  await store.listKeys(stateKeys.countersDir(install));
  expect(fake.trace.filter((line) => line.startsWith("s3:list "))).toEqual([
    `s3:list ${stateKeys.runs(install)}`,
    `s3:list ${stateKeys.runs(logStore.scope)}`,
    `s3:list ${stateKeys.consoleRuns(install)}preview-`,
    `s3:list ${stateKeys.consoleRuns(install)}`,
    `s3:list ${stateKeys.countersDir(install)}`,
  ]);
  const putAs = new Map([
    [stateKeys.manifest(install, RUN_A), "scanner"],
    [stateKeys.manifest(logStore.scope, RUN_A), "scanner"],
    [`${store.prefix}/${laneReceipt}`, "lane"],
    [stateKeys.preview(install, previewSha), "preview"],
    [stateKeys.consoleIntentKey(install), "console"],
  ]);
  expect([...fake.puts.keys()]).toEqual([...putAs.keys()]);
  for (const [key, role] of putAs) {
    for (const caller of ["scanner", "preview", "lane", "console", "execution"])
      expect(access(caller, "PutObject", `${stateBucket}/${key}`), `${caller} ${key}`).toBe(
        caller === role ? "allow" : "implicit deny",
      );
  }
  for (const action of ["GetBucketVersioning", "GetBucketObjectLockConfiguration"]) {
    expect(access("scanner", action, stateBucket)).toBe("allow");
    expect(access("preview", action, stateBucket)).toBe("implicit deny");
    expect(access("scanner", action, `${stateBucket}-other`)).toBe("implicit deny");
  }
  for (const [role, prefix] of [
    ["scanner", stateKeys.runs(logStore.scope)],
    ["scanner", stateKeys.countersDir(install)],
    ["preview", `${stateKeys.consoleRuns(install)}preview-`],
    ["preview", stateKeys.runs(install)],
    ["console", stateKeys.consoleRuns(install)],
    ["lane", `${store.prefix}/footprint/`],
  ] as const) {
    expect(access(role, "ListBucket", stateBucket, prefix)).toBe("allow");
  }
});

it("lists and reads the Console's archived events only inside this installation", () => {
  const root = `wardensec/${install}/`;
  for (const suffix of ["events/", "events/2026/11/01/23/"]) {
    const dir = root + suffix;
    const key = `${stateBucket}/${dir}page.ndjson.gz`;
    expect(access("console", "ListBucket", stateBucket, dir)).toBe("allow");
    expect(access("console", "GetObject", key)).toBe("allow");
    expect(access("console", "PutObject", key)).toBe("implicit deny");
  }
  for (const prefix of [`${root}events`, `${root}events-private/`, "wardensec/other/events/", `${root}authority/`])
    expect(access("console", "ListBucket", stateBucket, prefix)).toBe("implicit deny");
  expect(access("console", "ListBucket", `${stateBucket}-other`, `${root}events/`)).toBe("implicit deny");
  expect(access("console", "GetObject", `${stateBucket}/wardensec/other/events/page`)).toBe("implicit deny");
});

it("keeps intent, bootstrap, trust and role boundaries narrow", () => {
  const intent = `${stateBucket}/${stateKeys.consoleIntentKey(install)}`;
  for (const action of ["GetObject", "PutObject"]) {
    expect(access("console", action, intent)).toBe("allow");
    for (const role of ["scanner", "preview", "lane", "execution", "proxy"])
      expect(access(role, action, intent)).toBe("implicit deny");
  }
  for (const role of apps.map((app) => app.toLowerCase())) {
    for (const prefix of [undefined, "", "wardensec/", `wardensec/${install}/`, "wardensec/other/runs/"])
      expect(access(role, "ListBucket", stateBucket, prefix)).toBe("implicit deny");
    expect(access(role, "GetObject", `${stateBucket}/installs/${install}/generations/2/console/intent-key.json`)).toBe(
      "implicit deny",
    );
    expect(access(role, "GetObject", `${stateBucket}/${stateKeys.consoleIntentKey("other")}`)).toBe("implicit deny");
    expect(access(role, "DeleteObject", intent)).toBe("implicit deny");
  }

  expect(access("preview", "ListBucket", stateBucket, stateKeys.consoleRuns(install))).toBe("implicit deny");
  expect(access("preview", "GetObject", `${stateBucket}/${stateKeys.consoleRun(install, "fixture")}`)).toBe(
    "implicit deny",
  );
  expect(access("preview", "GetObject", `${stateBucket}/${stateKeys.consolePreviewRun(install, "fixture")}`)).toBe(
    "allow",
  );
  expect(access("preview", "GetObjectVersion", `${stateBucket}/${stateKeys.snapshot(install, RUN_A)}`)).toBe(
    "implicit deny",
  );
  expect(access("console", "PutObject", `${stateBucket}/wardensec/${install}/defend/head.json`)).toBe("implicit deny");
  expect(access("console", "PutObject", `${stateBucket}/${stateKeys.consoleRun(install, "fixture")}`)).toBe("allow");

  for (const role of ["scanner", "lane", "console"]) {
    expect(access(role, "ListBucketVersions", ledgerBucket)).toBe("allow");
    expect(access(role, "ListBucketVersions", ledgerBucket.replace("g01", "g02"))).toBe("implicit deny");
    expect(access(role, "GetObjectVersion", `${ledgerBucket}/r/000000000000.json`)).toBe("allow");
    expect(access(role, "PutObject", `${ledgerBucket}/r/000000000000.json`)).toBe("implicit deny");
  }
  expect(access("preview", "ListBucketVersions", ledgerBucket)).toBe("implicit deny");
  expect(access("scanner", "ListBucket", releaseBucket, "gate/derived/")).toBe("allow");
  expect(access("console", "ListBucket", releaseBucket, "stock/")).toBe("allow");
  expect(access("console", "ListBucket", releaseBucket)).toBe("implicit deny");
  expect(access("console", "GetObject", `${releaseBucket}/door/fixture`)).toBe("implicit deny");
  const layer = `arn:aws:s3:::prod-${region}-starport-layer-bucket/layer`;
  expect(access("aws-presigned-layer", "GetObject", layer)).toBe("allow");
  expect(access("execution", "PutObject", layer)).toBe("implicit deny");
  expect(access("execution", "GetObject", intent)).toBe("implicit deny");
  expect(access("execution", "GetObject", layer.replace(region, "us-west-2"))).toBe("implicit deny");
  expect(JSON.stringify(endpoint).length).toBeLessThan(20_480);
});
