import { z } from "zod";
import type { Advisory } from "../advisories/format.js";
import { clusterKeyOf } from "../graph/edges/k8s.js";
import type {
  AccountId,
  CollectorReceipt,
  Eid,
  EvidenceKind,
  EvidenceRecord,
  IsoDateTime,
  RunId,
} from "../model/index.js";
import type { KeyedHasher } from "../normalise/handles.js";
import { restricted } from "../rules/conditions.js";
import { buildCoverage, buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { buildIamIndex, type PrivilegeTier, privilegeOf } from "../rules/iam/privilege.js";
import { nodePortPath } from "../rules/posture/node-port-path.js";
import { GroupMaterial, type OpenRule, openRules } from "../rules/posture/V-014b.js";
import type { CoverageView } from "../rules/types.js";
import {
  EXPOSURE_UNKNOWN_REASONS,
  type ExposureUnknownReason,
  type FactInput,
  type InternetPath,
} from "../vulns/facts.js";
import { ecsImageTasks } from "../vulns/here.js";
import type { VulnMatch } from "../vulns/match/index.js";

// What the ranking's exposure and power facts stand on, per match, from what the run read: the workload the match is on
// (an EC2 instance, a Lambda function, or the tasks and pods that run an image), the network objects in front of it and the roles it
// holds. Pure over the run's records; a workload this file cannot tell stays "unread" with the reason, never "inside".

/** An Inspector item the sweep read, for the facts it alone knows: network reachability and exploit availability. */
export interface InspectorSeen {
  /** The resource as Inspector names it (an instance id, a function ARN, an image). */
  resource: string;
  /** A NETWORK_REACHABILITY finding, or a finding about one flaw. */
  type: "network" | "flaw";
  /** The flaw's id (flaw findings). */
  vuln_id?: string;
  exploit_available: "YES" | "NO" | "UNKNOWN";
}

/** What the run knows to read the IAM tiers by: the context the rules' own privilege code is built over. */
export interface IamScope {
  run_id: RunId;
  hub: AccountId;
  now: IsoDateTime;
}

export interface ReachInput {
  evidence: readonly EvidenceRecord[];
  receipts: readonly CollectorReceipt[];
  keyed: KeyedHasher;
  inspector: readonly InspectorSeen[];
  /** Absent, no role is judged and power reads only what the pods and the graph show. */
  iam?: IamScope;
}

export interface Reach {
  graph: FactInput["graph"];
  /** `jewels` is the attack graph's to add (vulns-view.ts); here it is 0. */
  power: FactInput["power"];
  /** The records the facts stand on: the workload, the groups that open it, its roles. At most 8. */
  path: Eid[];
  /** The records the attack graph is asked about: the workload and its roles. */
  subjects: Eid[];
}

export interface ReachIndex {
  /** The reach of a match, or undefined when its resource is not a workload this file can place. */
  of(m: VulnMatch, source?: EvidenceRecord): Reach | undefined;
  instance(record: EvidenceRecord): Reach;
  /** What Inspector says of the match's resource: a network-reachability finding, and a public exploit of this flaw. */
  inspector(m: VulnMatch, advisory: Advisory): FactInput["inspector"] | undefined;
}

const PATH_MAX = 8;

const Hashes = z.array(z.string()).default([]);
const Instance = z.looseObject({
  PublicIpAddress_h: z.string().optional(),
  has_public_ipv6: z.boolean().optional(),
  SecurityGroups: z.array(z.looseObject({ GroupId_h: z.string().optional() })).default([]),
  IamInstanceProfile: z.looseObject({ Arn_h: z.string().optional() }).optional(),
});
const TaskEni = z.looseObject({
  Status: z.literal("in-use"),
  OwnerId: z.string(),
  VpcId_h: z.string(),
  SubnetId_h: z.string(),
  PrivateIpAddress_h: z.string().optional(),
  Ipv6Addresses: z.array(z.unknown()).default([]),
  Association: z.looseObject({ PublicIp_h: z.string() }).optional(),
  Groups: z.array(z.looseObject({ GroupId_h: z.string() })).min(1),
});
const TaskGroup = GroupMaterial.extend({
  VpcId_h: z.string(),
  IpPermissions: z
    .array(
      z.looseObject({
        IpProtocol: z.string(),
        FromPort: z.number().int().optional(),
        ToPort: z.number().int().optional(),
        IpRanges: z.array(z.looseObject({ CidrIp: z.string().optional() })).default([]),
        Ipv6Ranges: z.array(z.looseObject({ CidrIpv6: z.string().optional() })).default([]),
        UserIdGroupPairs: z.array(z.looseObject({ GroupId_h: z.string().optional() })).default([]),
      }),
    )
    .default([]),
});

// The half of a group's ingress the world-open rules leave out: the prefix lists, the peer groups and the narrower ranges
// a rule names.
const PeerRules = z.looseObject({
  IpPermissions: z
    .array(
      z.looseObject({
        IpProtocol: z.string().optional(),
        FromPort: z.number().int().optional(),
        ToPort: z.number().int().optional(),
        UserIdGroupPairs: z.array(z.looseObject({ GroupId_h: z.string().optional() })).default([]),
        PrefixListIds: z.array(z.looseObject({ PrefixListId_h: z.string().optional() })).default([]),
        IpRanges: z.array(z.unknown()).default([]),
        Ipv6Ranges: z.array(z.unknown()).default([]),
      }),
    )
    .default([]),
});

// Which of a group's prefix lists are AWS's own of CloudFront's addresses (collectors/aws/ec2.ts names them).
const NamedLists = z.looseObject({
  CloudFrontPrefixLists: z
    .array(z.looseObject({ PrefixListId_h: z.string().optional(), AddressFamily: z.enum(["IPv4", "IPv6"]).optional() }))
    .default([]),
});

const Profile = z.looseObject({
  Arn_h: z.string().optional(),
  Roles: z.array(z.looseObject({ Arn_h: z.string().optional() })).default([]),
});
const Role = z.looseObject({ Arn_h: z.string().optional() });
const InstanceVolatile = z.looseObject({
  NetworkInterfaces: z.array(z.looseObject({ NetworkInterfaceId_h: z.string().optional() })).default([]),
});
const Interface = z.looseObject({ PrivateIpAddress_h: z.string().optional() });
const Balancer = z.looseObject({
  scheme: z.string().optional(),
  type: z.string().optional(),
  securityGroups_h: Hashes,
  listeners: z
    .array(
      z.looseObject({
        arn_h: z.string().optional(),
        port: z.number().int().optional(),
        protocol: z.string().optional(),
      }),
    )
    .default([]),
  listenersRead: z.boolean().optional(),
  targetsRead: z.boolean().optional(),
  instanceTargets_h: Hashes,
  ipTargets_h: Hashes,
  ipTargetPaths: z
    .array(z.looseObject({ address_h: z.string(), vpc_h: z.string(), port: z.number().int(), listener_h: z.string() }))
    .default([]),
  lambdaTargets_h: Hashes,
  balancerTargets_h: Hashes,
});
const BalancerVolatile = z.looseObject({
  balancerTargetPaths: z
    .array(z.looseObject({ balancer_h: z.string(), port: z.number().int(), listener_h: z.string() }))
    .default([]),
});
const Api = z.looseObject({
  endpointType: z.string().optional(),
  executeApiDisabled: z.boolean().optional(),
  stageCount: z.number().int().default(0),
  stagesRead: z.boolean().optional(),
  targetsRead: z.boolean().optional(),
  openLambdaTargets_h: Hashes,
  openListenerTargets_h: Hashes,
  openBalancerTargets_h: Hashes,
  openRestVpcLink: z.boolean().optional(),
  openDiscoveryTarget: z.boolean().optional(),
});
const ApiVolatile = z.looseObject({
  openLambdaRoutes: z
    .array(
      z.looseObject({
        function_h: z.string(),
        qualifier: z.enum(["latest", "version", "alias"]),
        target_h: z.string().optional(),
      }),
    )
    .default([]),
});
const Address = z.looseObject({ InstanceId_h: z.string().optional() });
const FunctionRecord = z.looseObject({
  PolicyRead: z.enum(["present", "absent"]).optional(),
  Policy: z.unknown().optional(),
  Role_h: z.string().optional(),
});
const Statement = z.looseObject({
  Effect: z.string().optional(),
  Action: z.array(z.string()).default([]),
  Principal: z.looseObject({ Any: z.boolean().optional(), Service: z.array(z.string()).default([]) }).optional(),
  Condition: z.array(z.unknown()).default([]),
});
const Policy = z.looseObject({ Statement: z.array(z.unknown()).default([]) });
const PodVolatile = z.looseObject({
  join: z.looseObject({ ns: z.string().optional() }).optional(),
  runs_as: z.string().optional(),
});
const PodIdentity = z.looseObject({
  roleArn_h: z.string().optional(),
  namespace: z.string().optional(),
  namespace_h: z.string().optional(),
  serviceAccount: z.string().optional(),
  serviceAccount_h: z.string().optional(),
});
const ServiceAccount = z.looseObject({ irsa_role_arn_h: z.string().nullish() });
const ServiceAccountVolatile = z.looseObject({
  join: z.looseObject({ ns: z.string().optional(), name: z.string().optional() }).optional(),
});
const Pod = z.looseObject({
  running_digest_ids: z.array(z.string()).default([]),
  spec: z
    .looseObject({
      host_network: z.boolean().optional(),
      host_pid: z.boolean().optional(),
      containers: z.array(z.looseObject({ privileged: z.boolean().optional() })).default([]),
      init_containers: z.array(z.looseObject({ privileged: z.boolean().optional() })).default([]),
    })
    .optional(),
});
const Service = z.looseObject({
  type: z.string().optional(),
  lb_scheme: z.string().optional(),
  external_ips_count: z.number().optional(),
});
const Ingress = z.looseObject({ alb_scheme: z.string().optional() });

const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const INSTANCE_ARN_ID = /:instance\/(i-[0-9a-f]{8,17})$/;
const FUNCTION_ARN =
  /^(arn:aws(?:-[a-z0-9]+)*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]{1,64})(?::(\$LATEST|[1-9][0-9]{0,17}))?$/;
const IMAGE_DIGEST = /sha256:[0-9a-f]{64}/;

/** Services that put a Lambda function behind a front end this run does not read (API Gateway, a load balancer). */
const FRONT_ENDS: ReadonlySet<string> = new Set(["apigateway.amazonaws.com", "elasticloadbalancing.amazonaws.com"]);

/** The paths a workload can show, in the order its own come before those a front end adds. */
const INTERNET_ORDER: readonly InternetPath[] = [
  "public_address_open_sg",
  "lambda_url_auth_none",
  "load_balancer",
  "public_api_stage",
];

/** The reason told when several hold, whatever order the records came in. */
function widest(reasons: Iterable<ExposureUnknownReason>): ExposureUnknownReason | undefined {
  const held = new Set(reasons);
  return EXPOSURE_UNKNOWN_REASONS.find((r) => held.has(r));
}

type PortRule = Pick<OpenRule, "protocol" | "from" | "to">;
type PeerRule = z.infer<typeof PeerRules>["IpPermissions"][number];

// The ports a group opens to the peers `names` picks, read as the world-open rules are; ICMP and the like have none.
function peerPorts(group: EvidenceRecord, names: (rule: PeerRule) => boolean): PortRule[] {
  const parsed = PeerRules.safeParse(group.material);
  return (parsed.success ? parsed.data.IpPermissions : []).filter(names).flatMap((p): PortRule[] => {
    const proto = p.IpProtocol ?? "-1";
    if (proto === "-1") return [{ protocol: "all", from: 0, to: 65535 }];
    const protocol = proto === "tcp" || proto === "6" ? "tcp" : proto === "udp" || proto === "17" ? "udp" : undefined;
    return protocol === undefined ? [] : [{ protocol, from: p.FromPort ?? 0, to: p.ToPort ?? 65535 }];
  });
}

// The ports a group opens to CloudFront's own addresses, by address family: anyone may put a distribution in front of
// what answers there, so the internet stands behind them.
function edgePorts(group: EvidenceRecord, family?: "IPv4" | "IPv6"): PortRule[] {
  const lists = edgeLists(group, family);
  return lists.size === 0
    ? []
    : peerPorts(group, (p) =>
        p.PrefixListIds.some((l) => l.PrefixListId_h !== undefined && lists.has(l.PrefixListId_h)),
      );
}

function edgeLists(group: EvidenceRecord, family?: "IPv4" | "IPv6"): Set<string> {
  const named = NamedLists.safeParse(group.volatile);
  return new Set(
    (named.success ? named.data.CloudFrontPrefixLists : []).flatMap((l) =>
      l.PrefixListId_h === undefined || (family !== undefined && l.AddressFamily !== family) ? [] : [l.PrefixListId_h],
    ),
  );
}

// The ports a group opens to any other prefix list: which addresses it holds is not read.
function listedPorts(group: EvidenceRecord): PortRule[] {
  const lists = edgeLists(group);
  return peerPorts(group, (p) =>
    p.PrefixListIds.some((l) => l.PrefixListId_h === undefined || !lists.has(l.PrefixListId_h)),
  );
}

// The ports a group opens to any address range. All but the widest are kept as a hash, so whom one holds is not known.
function rangedPorts(group: EvidenceRecord): PortRule[] {
  return peerPorts(group, (p) => p.IpRanges.length > 0 || p.Ipv6Ranges.length > 0);
}

// Whether a security group's rules reach a listener's port over its protocol.
function admits(rules: readonly PortRule[], port: number | undefined, protocol: string | undefined): boolean {
  const wants = protocol === "UDP" ? ["udp"] : protocol === "TCP_UDP" ? ["tcp", "udp"] : ["tcp"];
  return rules.some(
    (r) =>
      (r.protocol === "all" || wants.includes(r.protocol)) && (port === undefined || (port >= r.from && port <= r.to)),
  );
}

/** The privilege tier of a role record, or undefined when none could be worked out. */
type TierReader = (role: EvidenceRecord) => PrivilegeTier | undefined;

/** What the privilege code reads beside every `iam.` kind. */
export const IAM_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  "kms.key",
  "eks.nodegroup",
  "eks.pod_identity_assoc",
]);

/**
 * The rules' own privilege code (rules/iam/privilege.ts, the tiers V-010 judges by) over the IAM records of the run,
 * built on the first role asked about: a run whose matches hold no role pays nothing.
 */
export function tierReaderOf(
  input: Pick<ReachInput, "evidence" | "receipts">,
  scope: IamScope | undefined,
): TierReader {
  if (scope === undefined) return () => undefined;
  let built: ((r: EvidenceRecord) => PrivilegeTier) | null | undefined;
  return (role) => {
    if (built === undefined) {
      try {
        // The records are the run's own, already valid: they are handed over, never parsed into a second copy.
        const data = RuleCtxInput.parse({
          clock: { now: scope.now },
          run: { run_id: scope.run_id, hub_account: scope.hub },
          receipts: input.receipts,
        });
        const ctx = buildRuleCtx({
          ...data,
          evidence: input.evidence.filter((r) => r.kind.startsWith("iam.") || IAM_KINDS.has(r.kind)),
        });
        const index = buildIamIndex(ctx);
        built = (r) => privilegeOf(ctx, index, r).tier;
      } catch {
        // A context that cannot be built leaves every role unjudged: power then reads only what else is known.
        built = null;
      }
    }
    return built === null || built === undefined ? undefined : built(role);
  };
}

/** What a set of roles holds, by the tier of each: the facts 5.1 names `power`. */
function powerOf(roles: readonly EvidenceRecord[], tierOf: TierReader): FactInput["power"] {
  let admin = 0;
  let jewels = 0;
  let data = 0;
  for (const role of roles) {
    switch (tierOf(role)) {
      // privesc: a principal that can write itself an admin policy is as good as admin.
      case "admin":
      case "privesc":
        admin++;
        break;
      // funds: a signing key that moves value is a crown jewel.
      case "funds":
        jewels++;
        break;
      case "data":
        data++;
        break;
      default:
        break;
    }
  }
  return { admin_paths: admin, jewels, data_stores: data, privileged_workload: false };
}

const NO_POWER: FactInput["power"] = { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false };

export function reachIndexOf(input: ReachInput): ReachIndex {
  const { keyed } = input;
  const coverage: CoverageView = buildCoverage({
    receipts: [...input.receipts],
    controls: [],
    regions_by_account: {},
    clusters: [],
  });
  const byStable = new Map<string, EvidenceRecord[]>();
  const byKind = new Map<string, EvidenceRecord[]>();
  for (const r of input.evidence) {
    const list = byKind.get(r.kind);
    if (list === undefined) byKind.set(r.kind, [r]);
    else list.push(r);
    const same = byStable.get(r.resource.stable_id_h);
    if (same === undefined) byStable.set(r.resource.stable_id_h, [r]);
    else same.push(r);
  }
  const ofKind = (kind: string): readonly EvidenceRecord[] => byKind.get(kind) ?? [];
  const stableOf = (kind: string, h: string | undefined): EvidenceRecord | undefined =>
    h === undefined ? undefined : byStable.get(h)?.find((r) => r.kind === kind);
  const tierOf = tierReaderOf(input, input.iam);

  // The roles by their keyed ARN, and the roles each instance profile holds.
  const roleByArn = new Map<string, EvidenceRecord>();
  for (const r of ofKind("iam.role")) {
    const m = Role.safeParse(r.material);
    if (m.success && m.data.Arn_h !== undefined) roleByArn.set(m.data.Arn_h, r);
  }
  const profileRoles = new Map<string, string[]>();
  for (const r of ofKind("iam.instance_profile")) {
    const m = Profile.safeParse(r.material);
    if (!m.success || m.data.Arn_h === undefined) continue;
    profileRoles.set(
      m.data.Arn_h,
      m.data.Roles.flatMap((x) => (x.Arn_h === undefined ? [] : [x.Arn_h])),
    );
  }
  const rolesOf = (arns: readonly string[]): EvidenceRecord[] =>
    [...new Set(arns)]
      .flatMap((a) => roleByArn.get(a) ?? [])
      .sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
  // Whether the run read every record of a kind in the scope a record stands in.
  const readIn = (rec: EvidenceRecord, kind: EvidenceKind): boolean => {
    const scope = { account: rec.source.account, region: rec.source.region };
    return coverage.needStatus(kind, scope) === "OK" && !coverage.declaredUnread(kind, scope);
  };

  // Versioned Inspector findings also inform function-level package matches, such as an unqualified SBOM.
  const seen = new Map<string, InspectorSeen[]>();
  const versioned = new Map<string, InspectorSeen[]>();
  for (const observation of input.inspector) {
    const { resource } = observation;
    const list = seen.get(resource) ?? [];
    list.push(observation);
    seen.set(resource, list);
    const fn = FUNCTION_ARN.exec(resource)?.[1];
    if (observation.type === "flaw" && fn !== undefined && fn !== resource) {
      const versions = versioned.get(fn) ?? [];
      versions.push(observation);
      versioned.set(fn, versions);
    }
  }
  const inspectorOf = (m: VulnMatch, adv: Advisory): FactInput["inspector"] | undefined => {
    const fn = FUNCTION_ARN.exec(m.resource)?.[1];
    const exact = seen.get(m.resource) ?? [];
    const shared = fn === undefined ? [] : fn === m.resource ? (versioned.get(fn) ?? []) : (seen.get(fn) ?? []);
    const items = [...exact, ...shared];
    if (items.length === 0) return undefined;
    const ids = new Set([adv.id, ...adv.aliases.map((a) => a.id)]);
    const flaws = items.filter((i) => i.type === "flaw" && i.vuln_id !== undefined && ids.has(i.vuln_id));
    const positive = fn === m.resource ? flaws.find((i) => i.exploit_available === "YES") : undefined;
    return {
      exploit_available: (positive ?? flaws[0])?.exploit_available ?? "UNKNOWN",
      network_reachable: items.some((i) => i.type === "network"),
    };
  };

  // ---- EC2 instances ----

  const addressed = new Set<string>();
  for (const r of ofKind("ec2.address")) {
    const m = Address.safeParse(r.material);
    if (m.success && m.data.InstanceId_h !== undefined) addressed.add(m.data.InstanceId_h);
  }

  // ---- what stands in front of a workload: load balancers and API stages ----

  const balancers = ofKind("elb.load_balancer").flatMap((rec) => {
    const m = Balancer.safeParse(rec.material);
    const v = BalancerVolatile.safeParse(rec.volatile);
    return m.success ? [{ rec, m: m.data, relays: v.success ? v.data.balancerTargetPaths : [] }] : [];
  });
  const apis = ofKind("apigw.api").flatMap((rec) => {
    const m = Api.safeParse(rec.material);
    const v = ApiVolatile.safeParse(rec.volatile);
    return m.success ? [{ rec, m: m.data, routes: v.success ? v.data.openLambdaRoutes : [] }] : [];
  });
  type Balancer = (typeof balancers)[number];
  type Front = (typeof apis)[number];
  const sameScope = (a: EvidenceRecord, b: EvidenceRecord): boolean =>
    a.source.account === b.source.account && a.source.region === b.source.region;

  // Whether the world reaches a balancer's listeners: through an internet-facing scheme and a group that admits the world
  // on a listener port (a network balancer with no group admits everything). "unknown" when a listener or group was not read.
  type Opening = { open: boolean | "unknown"; guards: EvidenceRecord[] };
  // `relay` is a network balancer that sends it traffic: the port it sends to, and its groups, since a rule that names one
  // admits what comes through. A rule for a range (the VPC, or the front's subnets) may admit it too: no answer either way.
  const worldOf = (
    b: Balancer,
    listener?: string,
    viaApi = false,
    relay?: { port: number; groups: readonly string[] },
  ): Opening => {
    const m = b.m;
    if ((!viaApi && m.scheme === "internal") || m.type === "gateway") return { open: false, guards: [] };
    if (m.scheme === undefined || m.listenersRead !== true) return { open: "unknown", guards: [] };
    const listeners = m.listeners.filter(
      (l) =>
        (listener === undefined || l.arn_h === listener) &&
        (relay === undefined || l.port === undefined || l.port === relay.port),
    );
    if (listeners.length === 0) return { open: false, guards: [] };
    if (m.securityGroups_h.length === 0) return { open: true, guards: [] };
    const groups = m.securityGroups_h.map((g) =>
      byStable.get(g)?.find((r) => r.kind === "ec2.security_group" && sameScope(b.rec, r)),
    );
    const guards = groups.flatMap((g) => {
      const parsed = g === undefined ? undefined : GroupMaterial.safeParse(g.material);
      if (g === undefined || !parsed?.success) return [];
      const rules = [
        ...openRules(parsed.data),
        ...edgePorts(g),
        ...peerPorts(g, (p) =>
          p.UserIdGroupPairs.some((x) => x.GroupId_h !== undefined && relay?.groups.includes(x.GroupId_h) === true),
        ),
      ];
      return listeners.some((l) => admits(rules, l.port, l.protocol)) ? [g] : [];
    });
    if (guards.length > 0) return { open: true, guards };
    const unsure = groups.some((g) => {
      if (g === undefined) return true;
      const unread = [...listedPorts(g), ...(relay === undefined ? [] : rangedPorts(g))];
      return listeners.some((l) => admits(unread, l.port, l.protocol));
    });
    return { open: unsure ? "unknown" : false, guards: [] };
  };
  // What stands in front of a balancer is the same for every workload behind it: worked out once, on the first asked.
  const perBalancer = <T>(read: (b: Balancer) => T): ((b: Balancer) => T) => {
    const known = new Map<Balancer, { value: T }>();
    return (b) => {
      const have = known.get(b) ?? { value: read(b) };
      known.set(b, have);
      return have.value;
    };
  };
  // The network balancers that name an application balancer as their target.
  const feedersOf = perBalancer((b): readonly Balancer[] =>
    b.m.type !== "application"
      ? []
      : balancers.filter(
          (n) =>
            n.m.type === "network" &&
            sameScope(n.rec, b.rec) &&
            n.m.balancerTargets_h.includes(b.rec.resource.stable_id_h),
        ),
  );
  // The listeners of a network balancer that lead to an application balancer, each with the port it sends to.
  const relaysOf = (n: Balancer, b: Balancer) => n.relays.filter((p) => p.balancer_h === b.rec.resource.stable_id_h);
  // Whether the world reaches a balancer through a network balancer in front of it, with both of them cited: in at one
  // listener, and out to a port the balancer behind it listens on. A front whose listeners are not known to lead here is
  // no answer either way.
  const relayedOf = (b: Balancer, listener?: string): Opening => {
    let open: Opening["open"] = false;
    for (const n of feedersOf(b)) {
      const relays = relaysOf(n, b);
      if (relays.length === 0 && worldOf(n).open !== false) open = "unknown";
      for (const { listener_h, port } of relays) {
        const front = worldOf(n, listener_h);
        if (front.open === false) continue;
        const behind = worldOf(b, listener, true, { port, groups: n.m.securityGroups_h });
        if (front.open === true && behind.open === true)
          return { open: true, guards: [n.rec, ...front.guards, ...behind.guards] };
        if (behind.open !== false) open = "unknown";
      }
    }
    return { open, guards: [] };
  };
  // Whether the world reaches a balancer at all: at its own door, or through a network balancer in front of it.
  const entryOf = perBalancer((b): Opening => {
    const own = worldOf(b);
    if (own.open === true) return own;
    const relayed = relayedOf(b);
    return relayed.open === false ? own : relayed;
  });
  // Whether an API serves the internet: deployed, not private, with its default endpoint on (a disabled one may still be
  // served through a domain this run does not read).
  const servesOf = (a: Front): boolean | "unknown" => {
    if (a.m.endpointType === "PRIVATE") return false;
    if (a.m.stagesRead !== true) return "unknown";
    if (a.m.stageCount === 0) return false;
    return a.m.executeApiDisabled === true ? "unknown" : true;
  };
  const scopeOf = (r: EvidenceRecord): string => `${r.source.account}/${r.source.region}`;
  const restVpcLinkScopes = new Set(
    apis.filter((a) => a.m.openRestVpcLink === true && servesOf(a) !== false).map((a) => scopeOf(a.rec)),
  );
  // An API that hands traffic to a Cloud Map service may lead to any address registered in it, and none is read.
  const discoveryScopes = new Set(
    apis.filter((a) => a.m.openDiscoveryTarget === true && servesOf(a) !== false).map((a) => scopeOf(a.rec)),
  );
  // The REST link can lead to an internal NLB in scope, but the method read does not identify that NLB.
  const mayHaveRestVpcLink = (b: Balancer): boolean =>
    b.m.type === "network" && b.m.scheme === "internal" && restVpcLinkScopes.has(scopeOf(b.rec));

  // The public APIs that hand a balancer's listener traffic from the internet.
  const apisInto = (b: Balancer, listener?: string): Front[] => {
    const own = new Set(
      b.m.listeners.flatMap((l) =>
        l.arn_h === undefined || (listener !== undefined && listener !== l.arn_h) ? [] : [l.arn_h],
      ),
    );
    return apis.filter(
      (a) =>
        sameScope(a.rec, b.rec) &&
        (a.m.openBalancerTargets_h.includes(b.rec.resource.stable_id_h) ||
          a.m.openListenerTargets_h.some((t) => own.has(t))),
    );
  };

  // The APIs that hand traffic to a balancer, or to a network balancer in front of it: `sure` when the listener they
  // enter by leads here, and not when they name only a front that also leads elsewhere.
  const apisThrough = perBalancer((b): readonly { api: Front; sure: boolean }[] => [
    ...apisInto(b).map((api) => ({ api, sure: true })),
    ...feedersOf(b).flatMap((n) => {
      const heard = relaysOf(n, b).filter(
        ({ port }) => b.m.listenersRead !== true || b.m.listeners.some((l) => l.port === undefined || l.port === port),
      );
      const into = new Set(heard.map((p) => p.listener_h));
      const all = n.m.listenersRead === true && n.m.listeners.every((l) => l.arn_h !== undefined && into.has(l.arn_h));
      return apisInto(n).flatMap((api) => {
        const named = api.m.openListenerTargets_h.filter((t) => n.m.listeners.some((l) => l.arn_h === t));
        if (named.some((t) => into.has(t)) || (all && into.size > 0)) return [{ api, sure: true }];
        // It enters by listeners that all lead elsewhere.
        const whole = api.m.openBalancerTargets_h.includes(n.rec.resource.stable_id_h);
        return relaysOf(n, b).length > 0 && !whole ? [] : [{ api, sure: false }];
      });
    }),
  ]);

  interface Fronts {
    paths: InternetPath[];
    cites: EvidenceRecord[];
    unknown?: ExposureUnknownReason;
    /** An API runs a version of the function that the match was not checked against, and no other API settles it. */
    version_unread?: true;
  }
  interface Targeted {
    /** Whether a balancer lists the workload as a target. */
    balancer: (b: Balancer) => boolean;
    /** Whether an API names the workload as the backend of a method or route with no authorizer (functions only). */
    api?: (a: Front) => boolean | "version_unread";
    /** Ask that every balancer and API of the scope was read whole before the workload is called inside. */
    scan: boolean;
  }
  // The internet paths in front of a workload the balancers and APIs name as a target; what could not be read, if no path
  // is found.
  const frontsOf = (rec: EvidenceRecord, t: Targeted): Fronts => {
    const paths = new Set<InternetPath>();
    const cites: EvidenceRecord[] = [];
    const unread = new Set<ExposureUnknownReason>();
    const note = (reason: ExposureUnknownReason): void => {
      unread.add(reason);
    };
    const versions = new Set<true | "version_unread">();
    const serve = (a: Front, names?: true | "version_unread"): void => {
      const serves = servesOf(a);
      if (serves === true) {
        paths.add("public_api_stage");
        cites.push(a.rec);
        if (names !== undefined) versions.add(names);
      } else if (serves === "unknown") note("targets_unread");
    };
    const behind = balancers.filter((b) => sameScope(b.rec, rec) && t.balancer(b));
    for (const b of behind) {
      const world = entryOf(b);
      if (world.open === true) {
        paths.add("load_balancer");
        cites.push(b.rec, ...world.guards);
      } else if (world.open === "unknown") note("network_unread");
      for (const { api, sure } of apisThrough(b)) {
        if (sure) serve(api);
        else if (servesOf(api) !== false) note("targets_unread");
      }
      if ([b, ...feedersOf(b)].some(mayHaveRestVpcLink)) note("targets_unread");
    }
    // An API names a function by its whole ARN, so one in another account or Region is matched as well.
    const mine = t.api;
    for (const a of mine === undefined ? [] : apis) {
      const names = mine?.(a);
      if (names !== undefined && names !== false) serve(a, names);
    }
    if (paths.size > 0) {
      // A balancer settles nothing: its target is kept without the version it was registered with.
      const version_unread = versions.has("version_unread") && !versions.has(true);
      return {
        paths: INTERNET_ORDER.filter((p) => paths.has(p)),
        cites,
        ...(version_unread ? { version_unread } : {}),
      };
    }
    // Nothing found: inside only when every balancer and API that could hold the workload was read whole.
    const reason = t.api === undefined ? "network_unread" : "targets_unread";
    const apiMatters = (t.api !== undefined && t.scan) || behind.length > 0;
    if ((t.scan || behind.length > 0) && !readIn(rec, "elb.load_balancer")) note(reason);
    if (apiMatters && !readIn(rec, "apigw.api")) note(reason);
    if (t.scan) {
      for (const b of balancers) {
        if (
          sameScope(b.rec, rec) &&
          b.m.targetsRead !== true &&
          (entryOf(b).open !== false || apisThrough(b).length > 0 || [b, ...feedersOf(b)].some(mayHaveRestVpcLink))
        )
          note("targets_unread");
      }
      if (t.api === undefined && discoveryScopes.has(scopeOf(rec))) note("targets_unread");
    }
    if (apiMatters) {
      for (const a of apis) {
        if ((t.api !== undefined || sameScope(a.rec, rec)) && a.m.targetsRead !== true && servesOf(a) !== false)
          note("targets_unread");
      }
    }
    const unknown = widest(unread);
    return { paths: [], cites: [], ...(unknown === undefined ? {} : { unknown }) };
  };

  const instanceReach = (rec: EvidenceRecord | undefined): Reach => {
    if (rec === undefined) {
      return { graph: { complete: false, reason: "network_unread" }, power: NO_POWER, path: [], subjects: [] };
    }
    const m = Instance.parse(rec.material);
    const groups = m.SecurityGroups.map((g) => stableOf("ec2.security_group", g.GroupId_h));
    // A public address is reached by the rules of its own family only.
    const public_v4 = m.PublicIpAddress_h !== undefined || addressed.has(rec.resource.stable_id_h);
    const public_v6 = m.has_public_ipv6 === true;
    const opened = groups.flatMap((g) => {
      const parsed = g === undefined ? undefined : GroupMaterial.safeParse(g.material);
      if (g === undefined || !parsed?.success) return [];
      const world = openRules(parsed.data).some((r) => (public_v4 && r.v4) || (public_v6 && r.v6));
      const edge = (public_v4 && edgePorts(g, "IPv4").length > 0) || (public_v6 && edgePorts(g, "IPv6").length > 0);
      return world || edge ? [g] : [];
    });
    const listed = (public_v4 || public_v6) && groups.some((g) => g !== undefined && listedPorts(g).length > 0);
    const roles = rolesOf(profileRoles.get(m.IamInstanceProfile?.Arn_h ?? "") ?? []);
    // The instance's primary private addresses, through its interfaces: an address target of a balancer is one of them.
    const own = InstanceVolatile.safeParse(rec.volatile);
    const addresses = new Set(
      (own.success ? own.data.NetworkInterfaces : []).flatMap((n) => {
        const eni = stableOf("ec2.eni", n.NetworkInterfaceId_h);
        const a = eni === undefined ? undefined : Interface.safeParse(eni.material);
        return a?.success && a.data.PrivateIpAddress_h !== undefined ? [a.data.PrivateIpAddress_h] : [];
      }),
    );
    const id_h = rec.resource.stable_id_h;
    const fronts = frontsOf(rec, {
      balancer: (b) => b.m.instanceTargets_h.includes(id_h) || b.m.ipTargets_h.some((a) => addresses.has(a)),
      scan: true,
    });
    const own_paths: InternetPath[] = opened.length > 0 ? ["public_address_open_sg"] : [];
    let graph: FactInput["graph"];
    if (own_paths.length + fronts.paths.length > 0)
      graph = {
        complete: true,
        internet: INTERNET_ORDER.filter((p) => own_paths.includes(p) || fronts.paths.includes(p)),
      };
    else if (listed || groups.some((g) => g === undefined)) graph = { complete: false, reason: "network_unread" };
    else if (!public_v4 && !readIn(rec, "ec2.address")) graph = { complete: false, reason: "network_unread" };
    else if (fronts.unknown !== undefined) graph = { complete: false, reason: fronts.unknown };
    else graph = { complete: true, internet: [] };
    const seen = [...opened, ...fronts.cites].map((r) => r.eid);
    const path = [rec.eid, ...new Set(seen), ...roles.map((r) => r.eid)].slice(0, PATH_MAX);
    return { graph, power: powerOf(roles, tierOf), path, subjects: [rec.eid, ...roles.map((r) => r.eid)] };
  };

  // ---- Lambda functions ----

  // `version` is the published version the match is on; without one it is on the code deployed now, `$LATEST`.
  const functionReach = (arn: string, version?: string): Reach => {
    const rec = stableOf("lambda.function", keyed(arn));
    if (rec === undefined) {
      return { graph: { complete: false, reason: "network_unread" }, power: NO_POWER, path: [], subjects: [] };
    }
    const m = FunctionRecord.parse(rec.material);
    const role = m.Role_h === undefined ? [] : rolesOf([m.Role_h]);
    const url = stableOf("ai.endpoint", keyed(arn));
    const policy = m.Policy === undefined ? undefined : Policy.safeParse(m.Policy);
    const statements = (policy?.success ? policy.data.Statement : []).flatMap((s) => {
      const p = Statement.safeParse(s);
      return p.success && p.data.Effect === "Allow" ? [p.data] : [];
    });
    const ownUrlPublic = url?.material.AuthType === "NONE";
    const urlPublic =
      ownUrlPublic ||
      statements.some(
        (s) =>
          s.Principal?.Any === true &&
          s.Action.some((a) => a === "lambda:InvokeFunctionUrl" || a === "lambda:*" || a === "*") &&
          !restricted(s.Condition) &&
          !authTypeIsIam(s.Condition, keyed),
      );
    // A policy that lets a front end invoke the function: the balancers and APIs read say whether one hands it traffic.
    const fronted = statements.some((s) => s.Principal?.Service.some((x) => FRONT_ENDS.has(x)));
    const id_h = rec.resource.stable_id_h;
    const qualified_h = version === undefined ? id_h : keyed(`${arn}:${version}`);
    const fronts = frontsOf(rec, {
      balancer: (b) => b.m.lambdaTargets_h.includes(id_h),
      api: (a) => {
        const routes = a.routes.filter((r) => r.function_h === id_h);
        // A record from before the version was read names the function alone.
        if (routes.length === 0) return a.m.openLambdaTargets_h.includes(id_h) ? "version_unread" : false;
        if (routes.some((r) => (version === undefined ? r.qualifier === "latest" : r.target_h === qualified_h)))
          return true;
        // The function is public. Which version an alias runs is not read, so any of them may be the one. A match on the
        // function alone says nothing of a published version's packages: the flaw may be in the version the route runs.
        return version === undefined || routes.some((r) => r.qualifier === "alias") ? "version_unread" : false;
      },
      scan: fronted,
    });
    const paths = INTERNET_ORDER.filter((p) => (urlPublic && p === "lambda_url_auth_none") || fronts.paths.includes(p));
    let graph: FactInput["graph"];
    if (paths.length > 0)
      graph = {
        complete: true,
        internet: paths,
        // The function's own URL runs the code deployed now. A policy grant alone may be for the URL of an alias.
        ...(fronts.version_unread === true && !(ownUrlPublic && version === undefined) ? { version_unread: true } : {}),
      };
    else if (m.PolicyRead === undefined) graph = { complete: false, reason: "network_unread" };
    else if (fronts.unknown !== undefined) graph = { complete: false, reason: fronts.unknown };
    else graph = { complete: true, internet: [] };
    const seen = [...(url === undefined ? [] : [url]), ...fronts.cites].map((r) => r.eid);
    return {
      graph,
      power: powerOf(role, tierOf),
      path: [rec.eid, ...new Set(seen), ...role.map((r) => r.eid)].slice(0, PATH_MAX),
      subjects: [rec.eid, ...role.map((r) => r.eid)],
    };
  };

  // ---- the pods that run an image ----

  const podsByDigest = new Map<string, EvidenceRecord[]>();
  for (const r of ofKind("k8s.pod")) {
    const m = Pod.safeParse(r.material);
    if (!m.success) continue;
    for (const d of new Set(m.data.running_digest_ids)) {
      const list = podsByDigest.get(d);
      if (list === undefined) podsByDigest.set(d, [r]);
      else list.push(r);
    }
  }
  const internetFacing = new Map<string, boolean>();
  const clusterFronted = (pod: EvidenceRecord): boolean | undefined => {
    const cluster = pod.source.cluster;
    if (cluster === undefined) return undefined;
    const scope = { account: pod.source.account, region: pod.source.region, cluster };
    const k = `${scope.account}\u0000${scope.region}\u0000${cluster}`;
    const have = internetFacing.get(k);
    if (have !== undefined) return have;
    const read = (["k8s.service", "k8s.ingress"] as const).every(
      (kind) => coverage.needStatus(kind, scope) === "OK" && !coverage.declaredUnread(kind, scope),
    );
    let fronted: boolean | undefined;
    if (!read) fronted = undefined;
    else {
      const same = (r: EvidenceRecord) => r.source.account === scope.account && r.source.cluster === cluster;
      fronted =
        ofKind("k8s.service").some((r) => {
          const m = Service.safeParse(r.material);
          return (
            same(r) &&
            m.success &&
            ((m.data.type === "LoadBalancer" && m.data.lb_scheme === "internet-facing") ||
              (m.data.external_ips_count ?? 0) > 0)
          );
        }) ||
        ofKind("k8s.ingress").some((r) => {
          const m = Ingress.safeParse(r.material);
          return same(r) && m.success && m.data.alb_scheme === "internet-facing";
        });
    }
    if (fronted !== undefined) internetFacing.set(k, fronted);
    return fronted;
  };
  // The roles a pod's service account holds: a Pod Identity association for it, and the role its IRSA annotation names.
  // Both are keyed by cluster, namespace and account name as the collectors' join keys spell them.
  const identityKey = (r: EvidenceRecord, ns: string | undefined, name: string | undefined): string | undefined => {
    const cluster = clusterKeyOf(r);
    return cluster === undefined || ns === undefined || name === undefined ? undefined : `${cluster}|${ns}|${name}`;
  };
  const bindings = new Map<string, { record: EvidenceRecord; role: string }[]>();
  const bind = (key: string | undefined, record: EvidenceRecord, role: string | null | undefined): void => {
    if (key === undefined || role === undefined || role === null) return;
    const list = bindings.get(key);
    if (list === undefined) bindings.set(key, [{ record, role }]);
    else list.push({ record, role });
  };
  for (const r of ofKind("eks.pod_identity_assoc")) {
    const m = PodIdentity.safeParse(r.material);
    if (m.success)
      bind(
        identityKey(r, m.data.namespace ?? m.data.namespace_h, m.data.serviceAccount ?? m.data.serviceAccount_h),
        r,
        m.data.roleArn_h,
      );
  }
  for (const r of ofKind("k8s.serviceaccount")) {
    const m = ServiceAccount.safeParse(r.material);
    const j = ServiceAccountVolatile.safeParse(r.volatile);
    if (m.success && j.success) bind(identityKey(r, j.data.join?.ns, j.data.join?.name), r, m.data.irsa_role_arn_h);
  }
  const podRoles = (pod: EvidenceRecord): { records: EvidenceRecord[]; roles: EvidenceRecord[] } => {
    const v = PodVolatile.safeParse(pod.volatile);
    if (!v.success) return { records: [], roles: [] };
    const held = bindings.get(identityKey(pod, v.data.join?.ns, v.data.runs_as) ?? "") ?? [];
    const roles = rolesOf(held.map((b) => b.role));
    return { records: held.filter((b) => roleByArn.has(b.role)).map((b) => b.record), roles };
  };

  const imageReach = (digest: string): Reach | undefined => {
    const pods = podsByDigest.get(digest);
    if (pods === undefined || pods.length === 0) return undefined;
    const sorted = [...pods].sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
    const states = sorted.map(clusterFronted);
    // The selectors of the services are not read (the collector keeps only that one exists), so a cluster with a front
    // door cannot say which pods it reaches; one that has none shows no way in from outside.
    const graph: FactInput["graph"] = states.some((s) => s === undefined)
      ? { complete: false, reason: "graph_incomplete" }
      : states.some((s) => s === true)
        ? { complete: false, reason: "targets_unread" }
        : { complete: true, internet: [] };
    const privileged = sorted.some((r) => {
      const m = Pod.safeParse(r.material);
      const s = m.success ? m.data.spec : undefined;
      return (
        s !== undefined &&
        (s.host_network === true ||
          s.host_pid === true ||
          [...s.containers, ...s.init_containers].some((c) => c.privileged === true))
      );
    });
    const held = sorted.map(podRoles);
    const roles = [...new Map(held.flatMap((h) => h.roles).map((r) => [r.eid, r])).values()];
    const bound = [...new Map(held.flatMap((h) => h.records).map((r) => [r.eid, r])).values()];
    return {
      graph,
      power: { ...powerOf(roles, tierOf), privileged_workload: privileged },
      path: [...sorted, ...bound, ...roles].map((r) => r.eid).slice(0, PATH_MAX),
      subjects: [...sorted, ...roles].map((r) => r.eid),
    };
  };

  // Each result describes one running task. A public path on one copy of an image never inherits another copy's role.
  const taskReach = (image: EvidenceRecord, task: ReturnType<typeof ecsImageTasks>[number]): Reach => {
    const roles =
      task.task_role_h === undefined
        ? []
        : rolesOf([task.task_role_h]).filter((r) => r.source.account === image.source.account);
    const power = powerOf(roles, tierOf);
    const subjects = [image.eid, ...roles.map((r) => r.eid)];
    const unread: Reach = { power, subjects, path: subjects, graph: { complete: false, reason: "network_unread" } };
    const record =
      task.eni_h === undefined
        ? undefined
        : byStable
            .get(task.eni_h)
            ?.find((r) => r.kind === "ec2.eni" && sameScope(r, image) && r.collector_run_id === image.collector_run_id);
    if (record === undefined) return unread;
    const parsed = TaskEni.safeParse(record.material);
    if (!parsed.success || parsed.data.OwnerId !== image.source.account) return unread;
    const eni = parsed.data;
    const groups = eni.Groups.flatMap(({ GroupId_h }) => {
      const group = byStable.get(GroupId_h)?.find((r) => r.kind === "ec2.security_group" && sameScope(r, image));
      const g = TaskGroup.safeParse(group?.material);
      return group !== undefined && g.success && g.data.VpcId_h === eni.VpcId_h ? [{ group, rules: g.data }] : [];
    });
    const paths: InternetPath[] = [];
    const cites = [image.eid, record.eid];
    let directUnknown = false;
    if (eni.Association !== undefined) {
      for (const { group, rules } of groups) {
        if (listedPorts(group).length > 0) directUnknown = true;
        for (const rule of [...openRules(rules).filter((r) => r.v4), ...edgePorts(group, "IPv4")]) {
          const proto = rule.protocol === "udp" ? "UDP" : "TCP";
          const path = nodePortPath(
            record.volatile.SubnetNetwork,
            eni.VpcId_h,
            eni.SubnetId_h,
            true,
            proto,
            Math.max(1, rule.from),
          );
          if (path.status === "direct") {
            paths.push("public_address_open_sg");
            cites.push(group.eid);
          } else if (path.status === "unknown" || rule.protocol === "all" || rule.from !== rule.to)
            directUnknown = true;
        }
      }
    }
    let relayUnknown = false;
    let targetUnknown = !readIn(image, "elb.load_balancer") || discoveryScopes.has(scopeOf(image));
    const publicApisInScope = apis.filter((api) => sameScope(api.rec, image) && servesOf(api) !== false);
    const apiUnread = !readIn(image, "apigw.api") || publicApisInScope.some((api) => api.m.targetsRead !== true);
    const apiNamesListener = publicApisInScope.some((api) => api.m.openListenerTargets_h.length > 0);
    for (const b of balancers.filter((b) => sameScope(b.rec, image))) {
      const internal = b.m.scheme === "internal";
      const doors = [b, ...feedersOf(b)];
      const possibleApi = apisThrough(b).some(({ api }) => servesOf(api) !== false);
      const couldHaveApi =
        doors.some(mayHaveRestVpcLink) || (internal && (apiUnread || (b.m.listenersRead !== true && apiNamesListener)));
      if (entryOf(b).open === false && !possibleApi && !couldHaveApi) continue;
      if (b.m.targetsRead !== true) targetUnknown = true;
      if (eni.PrivateIpAddress_h === undefined || !b.m.ipTargets_h.includes(eni.PrivateIpAddress_h)) continue;
      const pathsToEni = b.m.ipTargetPaths.filter(
        (p) => p.address_h === eni.PrivateIpAddress_h && p.vpc_h === eni.VpcId_h,
      );
      let found = false;
      for (const p of pathsToEni) {
        const relayed: Opening = internal ? relayedOf(b, p.listener_h) : { open: false, guards: [] };
        if (relayed.open === "unknown") relayUnknown = true;
        const listening = worldOf(b, p.listener_h, internal);
        if (
          (listening.open !== true && relayed.open !== true) ||
          b.m.securityGroups_h.length === 0 ||
          b.m.type !== "application"
        )
          continue;
        const admitted = groups.filter(({ rules }) =>
          rules.IpPermissions.some(
            (rule) =>
              (rule.IpProtocol === "-1" ||
                (rule.IpProtocol === "tcp" && p.port >= (rule.FromPort ?? 65536) && p.port <= (rule.ToPort ?? -1))) &&
              (rule.IpRanges.some((r) => r.CidrIp === "0.0.0.0/0") ||
                rule.UserIdGroupPairs.some(
                  (pair) => pair.GroupId_h !== undefined && b.m.securityGroups_h.includes(pair.GroupId_h),
                )),
          ),
        );
        const publicApis =
          internal && listening.open === true ? apisInto(b, p.listener_h).filter((api) => servesOf(api) === true) : [];
        if (admitted.length === 0 || (internal && publicApis.length === 0 && relayed.open !== true)) continue;
        found = true;
        if (publicApis.length > 0) paths.push("public_api_stage");
        if (!internal || relayed.open === true) paths.push("load_balancer");
        cites.push(
          b.rec.eid,
          ...publicApis.map((a) => a.rec.eid),
          ...(relayed.open === true ? relayed : listening).guards.map((r) => r.eid),
          ...admitted.map(({ group }) => group.eid),
        );
      }
      if (!found) targetUnknown = true;
    }
    const internet = INTERNET_ORDER.filter((p) => paths.includes(p));
    const networkKnown =
      groups.length === eni.Groups.length &&
      !directUnknown &&
      eni.Ipv6Addresses.length === 0 &&
      eni.PrivateIpAddress_h !== undefined;
    const graph: Reach["graph"] =
      internet.length > 0 || (networkKnown && !targetUnknown)
        ? { complete: true, internet }
        : { complete: false, reason: networkKnown && !relayUnknown ? "targets_unread" : "network_unread" };
    return { graph, power, subjects, path: [...new Set([...cites, ...subjects])].slice(0, PATH_MAX) };
  };

  const rankReach = (r: Reach): number => {
    const internet = r.graph.complete && r.graph.internet.length > 0;
    const powerful = r.power.admin_paths > 0 || r.power.jewels > 0 || r.power.privileged_workload;
    return (internet ? 4 : 0) + (powerful ? 2 : 0) + (r.power.data_stores > 0 ? 1 : 0);
  };

  // The copy that stands for a digest: the highest rank, then the widest gap, then the records it stands on, so that the
  // order the copies were read in decides nothing.
  const byStanding = (a: Reach, b: Reach): number => {
    const gapOf = (r: Reach): number =>
      r.graph.complete ? EXPOSURE_UNKNOWN_REASONS.length : EXPOSURE_UNKNOWN_REASONS.indexOf(r.graph.reason);
    const idOf = (r: Reach): string => [...r.path, ...r.subjects].join();
    const [x, y] = [idOf(a), idOf(b)];
    return rankReach(b) - rankReach(a) || gapOf(a) - gapOf(b) || (x < y ? -1 : x > y ? 1 : 0);
  };

  // Every package on a digest uses the same task network reads and role tiers.
  const taskReachByImage = new Map<Eid, Reach[]>();
  const taskReaches = (image: EvidenceRecord): Reach[] => {
    const known = taskReachByImage.get(image.eid);
    if (known !== undefined) return known;
    const reaches = ecsImageTasks(image).map((task) => taskReach(image, task));
    taskReachByImage.set(image.eid, reaches);
    return reaches;
  };

  return {
    of(m, source) {
      const instance = INSTANCE_ID.test(m.resource) ? m.resource : INSTANCE_ARN_ID.exec(m.resource)?.[1];
      if (instance !== undefined) return instanceReach(stableOf("ec2.instance", keyed(instance)));
      const fn = FUNCTION_ARN.exec(m.resource);
      if (fn?.[1] !== undefined) return functionReach(fn[1], fn[2] === "$LATEST" ? undefined : fn[2]);
      const digest = m.digest ?? IMAGE_DIGEST.exec(m.resource)?.[0];
      if (digest === undefined) return undefined;
      const image = byStable
        .get(keyed(digest))
        ?.find((r) => r.kind === "sw.image" && (source === undefined || sameScope(r, source)));
      const pods = imageReach(digest);
      const tasks = image === undefined ? [] : taskReaches(image);
      const copies = [...tasks, ...(pods === undefined ? [] : [pods])].sort(byStanding);
      const top = copies[0];
      // A copy the internet reaches ranks first and settles it. Short of one, no copy is told inside beside a gap.
      if (top === undefined || (top.graph.complete && top.graph.internet.length > 0)) return top;
      const reason = widest(copies.flatMap((r) => (r.graph.complete ? [] : [r.graph.reason])));
      return reason === undefined ? top : { ...top, graph: { complete: false, reason } };
    },
    instance: instanceReach,
    inspector: inspectorOf,
  };
}

/** A Condition on the function URL's auth type that names AWS_IAM, never NONE: the URL is not open to everyone. */
function authTypeIsIam(conditions: readonly unknown[], keyed: KeyedHasher): boolean {
  const none = keyed("NONE");
  return conditions.some((c) => {
    const e = z.looseObject({ key: z.string(), values: z.array(z.unknown()).default([]) }).safeParse(c);
    return e.success && e.data.key.toLowerCase() === "lambda:functionurlauthtype" && !e.data.values.includes(none);
  });
}
