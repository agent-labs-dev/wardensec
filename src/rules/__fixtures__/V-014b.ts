import type { z } from "zod";
import type { EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../posture/V-014b.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  CLUSTER,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";
import { eniKey, flowInboundRecord } from "./flow.js";

// V-014b scenario builders and the fixtures/rules/V-014b/* files they generate (tools/gen-rule-fixtures.ts).
// Records are shaped as normalise/kinds.ts keeps them: ids become `<field>_h`, the any-address CIDRs survive
// literally with a prefix length of 0 beside them, every other range is a keyed hash with its prefix length.
const nativeInput = (over: Parameters<typeof baseInput>[0] = {}) => {
  const input = baseInput(over);
  return {
    ...input,
    run: { ...input.run, event_window: { from: "2026-09-07T05:00:00.000Z", to: "2026-09-08T06:00:00.000Z" } },
  };
};

export const RULE_ID = "V-014b";
const ANY_IPV4 = "0.0.0.0/0";
const ANY_IPV6 = "::/0";
const keyed = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);
const PROBED_SINCE = "2026-08-07T03:10:00.000Z";

export interface RuleOpts {
  protocol?: "tcp" | "udp" | "-1" | "icmp";
  from?: number;
  to?: number;
  // Which world ranges the rule admits; an office range is a hashed /24 instead.
  v4?: boolean;
  v6?: boolean;
  office?: boolean;
  // A peer group instead of an address range.
  peer?: string;
}

function permission(group: string, i: number, o: RuleOpts): Record<string, JsonValue> {
  const p: Record<string, JsonValue> = { IpProtocol: o.protocol ?? "tcp" };
  if ((o.protocol ?? "tcp") !== "-1") {
    p.FromPort = o.from ?? 22;
    p.ToPort = o.to ?? o.from ?? 22;
  }
  const v4: Record<string, JsonValue>[] = [];
  if (o.v4) v4.push({ CidrIp: ANY_IPV4, CidrIp_v4prefixlen: 0 });
  if (o.office) v4.push({ CidrIp_h: keyed(`office|${group}|${i}`), CidrIp_v4prefixlen: 24 });
  if (v4.length > 0) p.IpRanges = v4;
  if (o.v6) p.Ipv6Ranges = [{ CidrIpv6: ANY_IPV6, CidrIpv6_v6prefixlen: 0 }];
  if (o.peer !== undefined) p.UserIdGroupPairs = [{ GroupId_h: keyed(`sg|${o.peer}`) }];
  return p;
}

export function securityGroupRecord(name: string, rules: readonly RuleOpts[], region = REGION): EvidenceRecord {
  const id = `sg|${name}`;
  const material: Record<string, JsonValue> = {
    GroupId_h: keyed(id),
    VpcId_h: keyed("vpc|main"),
    OwnerId_h: keyed(ACCOUNT),
    IpPermissions: rules.map((r, i) => permission(name, i, r)),
  };
  return {
    eid: eidFor("ec2.security_group", ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind: "ec2.security_group",
    source: {
      api: "ec2:DescribeSecurityGroups",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: {},
    },
    resource: { type: "AWS::EC2::SecurityGroup", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.GroupName": "STR#0101", "material.Description": "STR#0102" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface ProbeOpts {
  type?: string;
  count?: number;
  firstSeen?: string;
  lastSeen?: string;
  // A port-probe finding lists the local ports probed; a brute-force finding names one connection port.
  ports?: readonly number[];
  connectionPort?: number;
  region?: string;
  // A finding whose resource block names no instance at all.
  noInstance?: boolean;
}

// A GuardDuty finding as normalise/kinds.ts keeps it: the type, severity and resource type literal, the instance it
// names keyed like the instance record's own stable id, the counts and ports volatile, the title a handle.
export function probeFindingRecord(name: string, instance: string, opts: ProbeOpts = {}): EvidenceRecord {
  const id = `gd|${name}`;
  const region = opts.region ?? REGION;
  const type = opts.type ?? "Recon:EC2/PortProbeUnprotectedPort";
  const connection = opts.connectionPort !== undefined;
  const material: Record<string, JsonValue> = {
    Type: type,
    Severity: 2,
    Region: region,
    AccountId: ACCOUNT,
    Resource: {
      ResourceType: "Instance",
      InstanceDetails: opts.noInstance ? {} : { InstanceId_h: keyed(`i|${instance}`) },
    },
    Service: {
      Archived: false,
      ServiceName: "guardduty",
      Action: { ActionType: connection ? "NETWORK_CONNECTION" : "PORT_PROBE" },
    },
    CreatedAt: "2026-08-07T03:12:00.000Z",
  };
  const action: Record<string, JsonValue> = connection
    ? { NetworkConnectionAction: { Blocked: false, LocalPortDetails: { Port: opts.connectionPort ?? 22 } } }
    : {
        PortProbeAction: {
          Blocked: false,
          PortProbeDetails: (opts.ports ?? [22]).map((p) => ({ LocalPortDetails: { Port: p } })),
        },
      };
  const volatile: Record<string, JsonValue> = {
    UpdatedAt: "2026-09-08T05:50:00.000Z",
    Service: {
      Count: opts.count ?? 1,
      EventFirstSeen: opts.firstSeen ?? "2026-09-07T22:05:00.000Z",
      EventLastSeen: opts.lastSeen ?? "2026-09-08T05:48:00.000Z",
      Action: action,
    },
  };
  return {
    eid: eidFor("guardduty.finding", ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind: "guardduty.finding",
    source: {
      api: "guardduty:GetFindings",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: { Ids: 1 },
    },
    resource: { type: "AWS::GuardDuty::Finding", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: { "material.Title": "STR#0301", "material.Description": "STR#0302" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface InstanceOpts {
  publicAddress?: boolean;
  groups?: readonly string[];
  state?: string;
  region?: string;
  // The interfaces the flow-log sensor keys its rows by (flow.ts eniKey); none = no join.
  interfaces?: readonly string[];
}

export function instanceRecord(name: string, opts: InstanceOpts = {}): EvidenceRecord {
  const id = `i|${name}`;
  const region = opts.region ?? REGION;
  const material: Record<string, JsonValue> = {
    InstanceType: "t3.micro",
    State: { Name: opts.state ?? "running" },
    ImageId_h: keyed("ami|base"),
    MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 1, HttpEndpoint: "enabled" },
    SubnetId_h: keyed("subnet|a"),
    VpcId_h: keyed("vpc|main"),
    SecurityGroups: (opts.groups ?? []).map((g) => ({ GroupId_h: keyed(`sg|${g}`) })),
    LaunchTime: "2026-08-01T00:00:00.000Z",
  };
  if (opts.publicAddress !== false) material.PublicIpAddress_h = keyed(`ip|${name}`);
  return {
    eid: eidFor("ec2.instance", ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind: "ec2.instance",
    source: {
      api: "ec2:DescribeInstances",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: {},
    },
    resource: { type: "AWS::EC2::Instance", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile:
      opts.interfaces === undefined
        ? {}
        : { NetworkInterfaces: opts.interfaces.map((n) => ({ NetworkInterfaceId_h: eniKey(n) })) },
    untrusted: { "material.Tags[0].Key": "STR#0201", "material.Tags[0].Value": "STR#0202" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function ingressRecord(
  name: string,
  scheme: "internet-facing" | "internal" | "unset",
  tls: boolean,
): EvidenceRecord {
  const identity = `${CLUSTER}:ingress|default|${name}`;
  const material: Record<string, JsonValue> = {
    namespace_h: keyed("ns|default"),
    tls,
    tls_hosts_count: tls ? 1 : 0,
    rules_count: 1,
    paths_count: 1,
    has_default_backend: false,
    wildcard_host: false,
    path_types: ["Prefix"],
    alb_scheme: scheme,
    is_self: false,
  };
  return {
    eid: eidFor("k8s.ingress", ACCOUNT, REGION2, identity),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${identity}`),
    kind: "k8s.ingress",
    source: {
      api: "k8s:ingresses",
      account: ACCOUNT,
      region: REGION2,
      cluster: CLUSTER,
      page: 1,
      response_sha256: sha256Hex(`page|${identity}`),
      request: {},
    },
    resource: { type: "K8s::Ingress", stable_id_h: keyed(identity), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.hosts[0]": "STR#0301", "material.name": "STR#0302" },
    fingerprints: {},
    asset_class: "sensitive_origin",
    collector_run_id: RUN_ID,
  };
}

export interface ServiceOpts {
  scheme?: "internet-facing" | "internal";
  ports?: readonly number[];
  // Source ranges as the collector keeps them (literal CIDRs); none listed means the world.
  ranges?: readonly string[];
}

export function serviceRecord(name: string, opts: ServiceOpts = {}): EvidenceRecord {
  const identity = `${CLUSTER}:service|default|${name}`;
  const material: Record<string, JsonValue> = {
    namespace_h: keyed("ns|default"),
    type: "LoadBalancer",
    headless: false,
    has_selector: true,
    ports: (opts.ports ?? [443]).map((port) => ({ port, protocol: "TCP", node_port: 30000 + (port % 2767) })),
    external_ips_count: 0,
    lb_source_ranges: [...(opts.ranges ?? [])],
    external_traffic_policy: "Cluster",
    lb_scheme: opts.scheme ?? "internet-facing",
    is_self: false,
  };
  return {
    eid: eidFor("k8s.service", ACCOUNT, REGION2, identity),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${identity}`),
    kind: "k8s.service",
    source: {
      api: "k8s:services",
      account: ACCOUNT,
      region: REGION2,
      cluster: CLUSTER,
      page: 1,
      response_sha256: sha256Hex(`page|${identity}`),
      request: {},
    },
    resource: { type: "K8s::Service", stable_id_h: keyed(identity), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { lb_provisioned: true, endpoint_addresses: 2 },
    untrusted: { "material.name": "STR#0401" },
    fingerprints: {},
    asset_class: "sensitive_origin",
    collector_run_id: RUN_ID,
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v014bFixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-014b/pos/ssh-and-database-open-on-public-instance.json",
      fixture: {
        name: "a public instance whose group opens SSH and Postgres to the world; its web port is not a finding",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            instanceRecord("bastion", { groups: ["edge"] }),
            securityGroupRecord("edge", [
              { from: 22, v4: true },
              { from: 5432, v4: true, v6: true },
              { from: 443, v4: true },
              { protocol: "-1", peer: "edge" },
            ]),
          ],
        }),
        expect: {
          findings: 2,
          severities: { "port_class=admin": "high", "port_class=database": "high" },
          titles: [TITLES.admin, TITLES.database],
          facts: [
            {
              port_class: "admin",
              ports: 1,
              first_port: 22,
              last_port: 22,
              world_ipv4: true,
              world_ipv6: false,
              groups: 1,
            },
            {
              port_class: "database",
              ports: 1,
              first_port: 5432,
              world_ipv4: true,
              world_ipv6: true,
              all_protocols: false,
            },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/pos/all-ports-and-other-port-open.json",
      fixture: {
        name: "every port open on one public instance says 'all' once; a non-web port on another is its own row",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            instanceRecord("wide", { groups: ["wide-open", "office-ssh"] }),
            securityGroupRecord("wide-open", [{ protocol: "-1", v4: true }]),
            securityGroupRecord("office-ssh", [{ from: 22, office: true }]),
            instanceRecord("app", { groups: ["app"] }),
            securityGroupRecord("app", [
              { from: 8000, v4: true },
              { from: 30000, to: 32767, v4: true },
            ]),
          ],
        }),
        expect: {
          findings: 2,
          severities: { "port_class=all": "critical", "port_class=other": "medium" },
          titles: [TITLES.all, TITLES.other],
          facts: [
            { port_class: "all", all_protocols: true, groups: 2, rules: 1 },
            { port_class: "other", first_port: 8000, last_port: 8000, rules: 1 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/pos/ingress-without-tls.json",
      fixture: {
        name: "an internet-facing Ingress with no TLS block; the internal one and the TLS one are silent",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            ingressRecord("plain-web", "internet-facing", false),
            ingressRecord("internal-tools", "internal", false),
            ingressRecord("api", "internet-facing", true),
          ],
        }),
        expect: {
          findings: 1,
          severities: { "*": "medium" },
          titles: [TITLES.ingress_no_tls],
          facts: [{ internet_facing: true, tls: false }],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/pos/groups-unobserved.json",
      fixture: {
        name: "a public instance naming a group the read never carried is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            instanceRecord("orphan", { groups: ["elsewhere"] }),
            // The read carried groups, just not this instance's: the kind was observed, the join has nothing.
            securityGroupRecord("unrelated", [{ from: 22, office: true }]),
          ],
        }),
        expect: {
          findings: 1,
          titles: [TITLES.groups_unobserved],
          facts: [{ decidable: false, groups_missing: 1, collector: "ec2" }],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/pos/load-balancer-non-web-ports.json",
      fixture: {
        name: "internet-facing balancers on a database port and an app port; web-only, internal and range-restricted stay silent",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            serviceRecord("postgres-lb", { ports: [5432] }),
            serviceRecord("app-lb", { ports: [443, 9000], ranges: ["0.0.0.0/0"] }),
            serviceRecord("web-lb", { ports: [80, 443] }),
            serviceRecord("internal-lb", { scheme: "internal", ports: [5432] }),
            serviceRecord("office-lb", { ports: [22], ranges: ["198.51.100.0/24"] }),
          ],
          // The app balancer is listed public by design: the row carries the fact and still stands; the -1 is
          // calibration's, not the rule's.
          policy: {
            policy: { assets: { public_by_design: [`${CLUSTER}:default/app-lb`] } },
            public_by_design_h: [keyed(`${CLUSTER}:service|default|app-lb`)],
          },
        }),
        expect: {
          findings: 2,
          severities: { "port_class=sensitive": "high", "port_class=other": "medium" },
          titles: [TITLES.lb_sensitive, TITLES.lb_other],
          facts: [
            {
              port_class: "sensitive",
              ports: 1,
              first_port: 5432,
              source_ranges: 0,
              world_open: true,
              public_by_design: false,
            },
            { port_class: "other", ports: 1, first_port: 9000, source_ranges: 1, public_by_design: true },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/pos/probed-database-port.json",
      fixture: {
        name: "a world-open database port GuardDuty saw probed and brute-forced: the row cites both, counts and dates them",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            instanceRecord("db", { groups: ["db"] }),
            securityGroupRecord("db", [{ from: 5432, v4: true }]),
            probeFindingRecord("probe-db", "db", { count: 9347, firstSeen: PROBED_SINCE, ports: [5432, 3306] }),
            probeFindingRecord("ssh-db", "db", {
              type: "UnauthorizedAccess:EC2/SSHBruteForce",
              count: 120,
              firstSeen: "2026-09-01T00:00:00.000Z",
              connectionPort: 22,
            }),
            // A probed host with no world-open rule is no row: the probe is evidence, never the finding.
            instanceRecord("quiet", { groups: ["office"] }),
            securityGroupRecord("office", [{ from: 22, office: true }]),
            probeFindingRecord("probe-quiet", "quiet", { count: 5, ports: [22] }),
            // A severe finding about the same host is not a probe and is not cited here.
            probeFindingRecord("exfil-db", "db", {
              type: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
              count: 3,
              ports: [],
            }),
          ],
        }),
        expect: {
          findings: 1,
          severities: { "port_class=database": "high" },
          titles: [TITLES.database],
          facts: [
            {
              port_class: "database",
              first_port: 5432,
              probe_findings: 2,
              probes: 9467,
              probed_days: Math.floor((Date.parse(NOW) - Date.parse(PROBED_SINCE)) / 86_400_000),
              probed_in_class: true,
            },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/pos/open-and-used-database-port.json",
      fixture: {
        name: "flow logs: the internet connected to an open database port; an open app port only refused; an unseen host claims nothing",
        rule_id: RULE_ID,
        kind: "positive",
        input: nativeInput({
          evidence: [
            instanceRecord("db", { groups: ["db"], interfaces: ["db"] }),
            securityGroupRecord("db", [{ from: 5432, v4: true }]),
            flowInboundRecord("db", 5432, "ACCEPT", { flows: 17, sources: 2, bytes: 9800 }),
            flowInboundRecord("db", 443, "ACCEPT", { flows: 4100, sources: 1800 }),
            flowInboundRecord("db", 22, "REJECT", { flows: 9347, sources: 312 }),
            instanceRecord("app", { groups: ["app"], interfaces: ["app"] }),
            securityGroupRecord("app", [{ from: 8080, v4: true }]),
            flowInboundRecord("app", 8080, "REJECT", { flows: 40, sources: 3 }),
            instanceRecord("unseen", { groups: ["unseen"] }),
            securityGroupRecord("unseen", [{ from: 3306, v4: true }]),
          ],
          // The sensor's receipt: a row citing its records stands only where the collector read (I1).
          receipts: [...healthyReceipts(), receipt("flowlogs")],
        }),
        expect: {
          findings: 3,
          severities: { "port_class=database": "high", "port_class=other": "medium" },
          facts: [
            {
              port_class: "database",
              first_port: 5432,
              used: true,
              used_ports: 1,
              used_flows: 17,
              used_sources: 2,
              refused_flows: 0,
            },
            { port_class: "other", first_port: 8080, used: false, used_ports: 0, used_flows: 0, refused_flows: 40 },
            { port_class: "database", first_port: 3306 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-014b/neg/private-hosts-office-ranges-web-and-node-ports.json",
      fixture: {
        name: "no address and a world-open group; an address behind office ranges; web and node ports; a stopped host",
        rule_id: RULE_ID,
        kind: "negative",
        input: nativeInput({
          evidence: [
            instanceRecord("private-db", { publicAddress: false, groups: ["wide-open"] }),
            securityGroupRecord("wide-open", [{ protocol: "-1", v4: true }]),
            instanceRecord("office-bastion", { groups: ["office"] }),
            securityGroupRecord("office", [
              { from: 22, office: true },
              { from: 3389, office: true },
            ]),
            instanceRecord("web-node", { groups: ["web", "nodeports"] }),
            securityGroupRecord("web", [
              { from: 80, v4: true, v6: true },
              { from: 443, v4: true, v6: true },
            ]),
            securityGroupRecord("nodeports", [{ from: 30000, to: 32767, v4: true }]),
            instanceRecord("stopped", { state: "stopped", groups: ["wide-open"] }),
            ingressRecord("internal-tools", "internal", false),
            ingressRecord("api", "internet-facing", true),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-014b/empty/ec2-receipt-failed.json",
      fixture: {
        name: "the ec2 receipt failed: nothing is decided",
        rule_id: RULE_ID,
        kind: "empty",
        input: nativeInput({
          evidence: [],
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "ec2"),
            receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
  ];
}
