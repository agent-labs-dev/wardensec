import { z } from "zod";
import type {
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  FindingState,
  KeyedHash,
  Sev,
} from "../../model/index.js";
import { fingerprintFor, isProbeFindingType, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { isVerifiedTrue } from "../facts/index.js";
import { guardDutyWindow, observationWindow, windowsOverlap } from "../shared/guardduty-time.js";
import { ADMIN_PORTS, CONTROL_PLANE_PORTS, DATABASE_PORTS, NODE_PORT_RANGE, WEB_PORTS } from "../shared/ports.js";
import type { Rule, RuleCtx } from "../types.js";
import { loadBalancerNodePorts, type NodePortPath, nodePortPath } from "./node-port-path.js";
import { ingressFields, worldPermissions } from "./world-ingress.js";

// V-014b Internet exposure slice (aws NW-01, PS-09 as slices; the phase-1 slice of V-014's inside half).
const RULE_ID = "V-014b";
const VERSION = "1.3";
const SOURCES = ["aws NW-01", "aws PS-09"] as const;
const COLLECTOR = "ec2";

const DAY_MS = 86_400_000;

export const CHECKS = {
  public_address: "material.PublicIpAddress_h",
  // A GuardDuty probe finding cited beside the open port it was aimed at (guardduty, the probe pass).
  probe_type: "material.Type",
  probe_instance: "material.Resource.InstanceDetails.InstanceId_h",
  probe_count: "volatile.Service.Count",
  probe_first_seen: "volatile.Service.EventFirstSeen",
  probe_last_seen: "volatile.Service.EventLastSeen",
  probe_ports: "volatile.Service.Action.PortProbeAction.PortProbeDetails[].LocalPortDetails.Port",
  connection_port: "volatile.Service.Action.NetworkConnectionAction.LocalPortDetails.Port",
  // The flow-log sensor's row for one of the instance's interfaces and a port of the class (flowlogs row).
  flow_interface: "material.interface_id_h",
  flow_port: "material.port",
  flow_action: "material.action",
  flow_flows: "volatile.flows",
  flow_sources: "volatile.sources",
  flow_bytes: "volatile.bytes",
  instance_groups: "material.SecurityGroups[].GroupId_h",
  instance_state: "material.State.Name",
  rule_protocol: "material.IpPermissions[].IpProtocol",
  rule_from: "material.IpPermissions[].FromPort",
  rule_to: "material.IpPermissions[].ToPort",
  rule_v4: "material.IpPermissions[].IpRanges[].CidrIp",
  rule_v6: "material.IpPermissions[].Ipv6Ranges[].CidrIpv6",
  ingress_scheme: "material.alb_scheme",
  ingress_tls: "material.tls",
  service_type: "material.type",
  service_scheme: "material.lb_scheme",
  service_ports: "material.ports[].port",
  service_ranges: "material.lb_source_ranges[]",
} as const satisfies Record<string, FieldPath>;

const ANY_IPV4 = "0.0.0.0/0";
const ANY_IPV6 = "::/0";

// A port's class decides the floor; the internet modifier (exposure.internet) adds one step on top.
export const PORT_CLASSES = ["all", "database", "admin", "control_plane", "other"] as const;
export type PortClass = (typeof PORT_CLASSES)[number];
// The port classes live in shared/ports.ts (V-017a's brute-force check reads the same sets).

export const TITLES = {
  all: "All ports open to the internet on a public instance",
  database: "Database port open to the internet on a public instance",
  admin: "Admin port open to the internet on a public instance",
  control_plane: "Control-plane port open to the internet on a public instance",
  other: "Non-web port open to the internet on a public instance",
  ingress_no_tls: "Internet-facing ingress without TLS",
  lb_sensitive: "Internet-facing load balancer exposes a database, admin or control-plane port",
  lb_other: "Internet-facing load balancer on a non-web port",
  groups_unobserved: "Security groups of a public instance not observed",
  node_port_unobserved: "Direct NodePort reachability unknown",
  node_port_direct: "Direct IPv4 NodePort path configured",
  node_port_blocked: "Direct IPv4 NodePort path blocked",
  node_port_lb: "Direct IPv4 NodePort path blocked with a configured load balancer target",
} as const;

export function nodePortGuidanceTitle(title: string, facts?: Facts, state?: FindingState): string | undefined {
  switch (title) {
    case TITLES.node_port_direct:
      return state !== undefined &&
        state !== "UNOBSERVED" &&
        state !== "RESOLVED" &&
        facts?.node_port_path === "direct" &&
        facts.decidable === true
        ? title
        : TITLES.node_port_unobserved;
    case TITLES.node_port_blocked:
    case TITLES.node_port_lb:
    case TITLES.node_port_unobserved:
      return title;
    default:
      return undefined;
  }
}

const FLOORS: Readonly<Record<PortClass, Sev>> = {
  all: "high",
  database: "high",
  admin: "medium",
  control_plane: "medium",
  other: "low",
};

const Range = z.looseObject({ CidrIp: z.string().optional(), CidrIpv6: z.string().optional() });
const Permission = z.looseObject({
  IpProtocol: z.string().optional(),
  FromPort: z.number().int().optional(),
  ToPort: z.number().int().optional(),
  IpRanges: z.array(Range).default([]),
  Ipv6Ranges: z.array(Range).default([]),
});
export const GroupMaterial = z.looseObject({
  GroupId_h: KeyedHashSchema.optional(),
  IpPermissions: z.array(Permission).default([]),
});
const InstanceMaterial = z.looseObject({
  PublicIpAddress_h: KeyedHashSchema.optional(),
  has_public_ipv6: z.boolean().optional(),
  State: z.looseObject({ Name: z.string().optional() }).optional(),
  SecurityGroups: z.array(z.looseObject({ GroupId_h: KeyedHashSchema.optional() })).default([]),
});
const InstanceVolatile = z.looseObject({
  NetworkInterfaces: z.array(z.looseObject({ NetworkInterfaceId_h: KeyedHashSchema.optional() })).default([]),
});
// A flow-log sensor row for an interface × port × answer (flowlogs row): what the internet did to the port.
const FlowMaterial = z.looseObject({
  interface_id_h: KeyedHashSchema.optional(),
  port: z.number().int().optional(),
  action: z.enum(["ACCEPT", "REJECT"]).optional(),
});
const FlowVolatile = z.looseObject({
  flows: z.number().int().optional(),
  sources: z.number().int().optional(),
});

interface FlowRow {
  record: EvidenceRecord;
  port: number;
  action: "ACCEPT" | "REJECT";
  flows: number;
  sources: number;
}

// The sensor's rows by the interface they are about, keyed as the instance record keys its interfaces.
function flowIndex(ctx: RuleCtx): Map<KeyedHash, FlowRow[]> {
  const out = new Map<KeyedHash, FlowRow[]>();
  for (const record of [...ctx.snapshot.byKind("flow.inbound_port")].sort(byEid)) {
    const m = FlowMaterial.safeParse(record.material);
    if (!m.success || m.data.interface_id_h === undefined || m.data.port === undefined || m.data.action === undefined)
      continue;
    const v = FlowVolatile.safeParse(record.volatile);
    const row: FlowRow = {
      record,
      port: m.data.port,
      action: m.data.action,
      flows: v.success ? (v.data.flows ?? 0) : 0,
      sources: v.success ? (v.data.sources ?? 0) : 0,
    };
    out.set(m.data.interface_id_h, [...(out.get(m.data.interface_id_h) ?? []), row]);
  }
  return out;
}

const MAX_CITED_FLOWS = 10;

// Whether a port belongs to a class, the way the world-open rules are classed: every port is `all`, the named sets
// their own, and `other` what is neither web, node-port nor named.
function portInClass(port: number, cls: PortClass): boolean {
  if (cls === "all") return true;
  if (cls === "admin") return ADMIN_PORTS.has(port);
  if (cls === "database") return DATABASE_PORTS.has(port);
  if (cls === "control_plane") return CONTROL_PLANE_PORTS.has(port);
  return !WEB_PORTS.has(port) && !isNodePort(port) && !NAMED_PORTS.has(port);
}
const IngressMaterial = z.looseObject({ alb_scheme: z.string().optional(), tls: z.boolean().optional() });
const ServiceMaterial = z.looseObject({
  type: z.string().optional(),
  lb_scheme: z.string().optional(),
  ports: z.array(z.looseObject({ port: z.number().int().optional(), protocol: z.string().optional() })).default([]),
  lb_source_ranges: z.array(z.string()).default([]),
  is_self: z.boolean().optional(),
});

// One world-open rule, as the class of what it opens: every port the range covers is classed and the widest class wins
// for the rule (a range 0-65535 is "all", whatever else it also covers).
export interface OpenRule {
  fields: string[];
  protocol: "tcp" | "udp" | "all" | "other";
  from: number;
  to: number;
  v4: boolean;
  v6: boolean;
}

export function openRules(group: z.infer<typeof GroupMaterial>): OpenRule[] {
  const out: OpenRule[] = [];
  for (const { permission: p, v4, v6, fields } of worldPermissions(group.IpPermissions)) {
    const proto = p.IpProtocol ?? "-1";
    const all = proto === "-1";
    const protocol = all
      ? "all"
      : proto === "tcp" || proto === "6"
        ? "tcp"
        : proto === "udp" || proto === "17"
          ? "udp"
          : "other";
    if (protocol === "other") continue; // ICMP and the like: no port to reach
    out.push({ protocol, from: all ? 0 : (p.FromPort ?? 0), to: all ? 65535 : (p.ToPort ?? 65535), v4, v6, fields });
  }
  return out;
}

const NAMED_PORTS = new Set([...ADMIN_PORTS, ...DATABASE_PORTS, ...CONTROL_PLANE_PORTS]);
const WIDE_RANGE = 2048;

function isNodePort(port: number): boolean {
  return port >= NODE_PORT_RANGE[0] && port <= NODE_PORT_RANGE[1];
}

// The classes a rule's port range reaches.
export function classesOf(rule: OpenRule): Set<PortClass> {
  const out = new Set<PortClass>();
  if (rule.from === 0 && rule.to === 65535) return new Set<PortClass>(["all"]);
  if (rule.from >= NODE_PORT_RANGE[0] && rule.to <= NODE_PORT_RANGE[1]) return out;
  const covers = (port: number): boolean => port >= rule.from && port <= rule.to;
  if (rule.protocol === "tcp" || rule.protocol === "all") {
    if ([...ADMIN_PORTS].some(covers)) out.add("admin");
    if ([...DATABASE_PORTS].some(covers)) out.add("database");
    if ([...CONTROL_PLANE_PORTS].some(covers)) out.add("control_plane");
  }
  if (rule.to - rule.from + 1 > WIDE_RANGE) {
    out.add("other");
    return out;
  }
  for (let port = rule.from; port <= rule.to; port++) {
    if (WEB_PORTS.has(port) || isNodePort(port)) continue;
    if (NAMED_PORTS.has(port) && rule.protocol !== "udp") continue;
    out.add("other");
    break;
  }
  return out;
}

// A GuardDuty finding of the probe families about one instance: what the internet has been trying against it. Evidence
// beside the open port, never a finding on its own; the floor does not move for it.
const ProbeMaterial = z.looseObject({
  Type: z.string().optional(),
  Resource: z
    .looseObject({ InstanceDetails: z.looseObject({ InstanceId_h: KeyedHashSchema.optional() }).optional() })
    .optional(),
});
const LocalPort = z.looseObject({ Port: z.number().int().optional() }).optional();
const ProbeVolatile = z.looseObject({
  Service: z
    .looseObject({
      Count: z.number().int().optional(),
      EventFirstSeen: z.string().optional(),
      Action: z
        .looseObject({
          PortProbeAction: z
            .looseObject({ PortProbeDetails: z.array(z.looseObject({ LocalPortDetails: LocalPort })).default([]) })
            .optional(),
          NetworkConnectionAction: z.looseObject({ LocalPortDetails: LocalPort }).optional(),
        })
        .optional(),
    })
    .optional(),
});

interface Probe {
  record: EvidenceRecord;
  count: number;
  firstSeenMs: number | null;
  ports: number[];
  shape: "probe" | "connection";
}

// Probe findings by the instance they name, keyed as the instance record's own stable id is.
function probeIndex(ctx: RuleCtx): Map<KeyedHash, Probe[]> {
  const out = new Map<KeyedHash, Probe[]>();
  for (const record of [...ctx.snapshot.byKind("guardduty.finding")].sort(byEid)) {
    const m = ProbeMaterial.safeParse(record.material);
    if (!m.success || m.data.Type === undefined || !isProbeFindingType(m.data.Type)) continue;
    const instance = m.data.Resource?.InstanceDetails?.InstanceId_h;
    if (instance === undefined) continue;
    const v = ProbeVolatile.safeParse(record.volatile);
    const service = v.success ? v.data.Service : undefined;
    const action = service?.Action;
    const probed = action?.PortProbeAction?.PortProbeDetails.flatMap((d) =>
      d.LocalPortDetails?.Port === undefined ? [] : [d.LocalPortDetails.Port],
    );
    const connected = action?.NetworkConnectionAction?.LocalPortDetails?.Port;
    const ports = probed !== undefined && probed.length > 0 ? probed : connected === undefined ? [] : [connected];
    const first = service?.EventFirstSeen === undefined ? Number.NaN : Date.parse(service.EventFirstSeen);
    const probe: Probe = {
      record,
      count: service?.Count ?? 0,
      firstSeenMs: Number.isNaN(first) ? null : first,
      ports: [...new Set(ports)].sort((a, b) => a - b),
      shape: action?.PortProbeAction !== undefined ? "probe" : "connection",
    };
    out.set(instance, [...(out.get(instance) ?? []), probe]);
  }
  return out;
}

function probeFields(p: Probe): FieldPath[] {
  return [
    CHECKS.probe_type,
    CHECKS.probe_instance,
    CHECKS.probe_count,
    CHECKS.probe_first_seen,
    CHECKS.probe_last_seen,
    p.shape === "probe" ? CHECKS.probe_ports : CHECKS.connection_port,
  ];
}

interface Exposure {
  instance: EvidenceRecord;
  groups: { record: EvidenceRecord; open: OpenRule[] }[];
  rules: OpenRule[];
  // GuardDuty probe findings naming this instance: cited on every class row, counted and dated in its facts.
  probes: Probe[];
  probe_backlog: number;
  // The flow-log sensor's rows for the instance's interfaces; empty when the sensor read nothing about it.
  flows: FlowRow[];
  // policy.assets.public_by_design names the instance id; the entries arrive keyed the way the record's stable id is
  // (PolicyView.public_by_design_h). The -1 is calibration's (policy/allowlists.ts), never taken here (I7).
  public_by_design: boolean;
}

function interfacesOf(instance: EvidenceRecord): KeyedHash[] {
  const v = InstanceVolatile.safeParse(instance.volatile);
  if (!v.success) return [];
  return v.data.NetworkInterfaces.flatMap((n) =>
    n.NetworkInterfaceId_h === undefined ? [] : [n.NetworkInterfaceId_h],
  );
}

function keysOf(instance: EvidenceRecord, cls: PortClass | "unobserved"): string[] {
  return [instance.eid, cls];
}

function fireFor(rule: Rule, ctx: RuleCtx, x: Exposure, cls: PortClass): Finding {
  const inClass = x.rules.filter((r) => classesOf(r).has(cls));
  const ports = new Set<number>();
  const named =
    cls === "admin"
      ? ADMIN_PORTS
      : cls === "database"
        ? DATABASE_PORTS
        : cls === "control_plane"
          ? CONTROL_PLANE_PORTS
          : null;
  for (const r of inClass) {
    if (named === null) {
      ports.add(r.from);
      if (r.to !== r.from) ports.add(r.to);
    } else {
      for (const p of named) if (p >= r.from && p <= r.to) ports.add(p);
    }
  }
  const sorted = [...ports].sort((a, b) => a - b);
  const facts: Facts = {
    port_class: cls,
    ports: sorted.length,
    first_port: sorted[0] ?? 0,
    last_port: sorted.at(-1) ?? 0,
    rules: inClass.length,
    groups: x.groups.length,
    world_ipv4: inClass.some((r) => r.v4),
    world_ipv6: inClass.some((r) => r.v6),
    all_protocols: inClass.some((r) => r.protocol === "all"),
    public_address: true,
    public_by_design: x.public_by_design,
    probe_backlog: x.probe_backlog,
  };
  // The internet has been trying this host: how many findings, how many attempts, since when, and whether a probed port
  // falls inside a world-open rule of this class.
  if (x.probes.length > 0) {
    const nowMs = Date.parse(ctx.clock.now);
    let first: number | null = null;
    for (const p of x.probes) {
      if (p.firstSeenMs !== null && (first === null || p.firstSeenMs < first)) first = p.firstSeenMs;
    }
    facts.probe_findings = x.probes.length;
    facts.probes = x.probes.reduce((n, p) => n + p.count, 0);
    if (first !== null) facts.probed_days = Math.max(0, Math.floor((nowMs - first) / DAY_MS));
    facts.probed_in_class = x.probes.some((p) =>
      p.ports.some((port) => inClass.some((r) => port >= r.from && port <= r.to)),
    );
  }
  // Open AND used: what the flow logs saw on the class's ports over the window — accepted connections from the internet
  // (`used`), how many ports, flows and distinct sources, and the flows the network refused.
  const classFlows = x.flows.filter(
    (f) => portInClass(f.port, cls) && inClass.some((r) => f.port >= r.from && f.port <= r.to),
  );
  if (classFlows.length > 0) {
    const accepted = classFlows.filter((f) => f.action === "ACCEPT");
    facts.used = accepted.length > 0;
    facts.used_ports = new Set(accepted.map((f) => f.port)).size;
    facts.used_flows = accepted.reduce((n, f) => n + f.flows, 0);
    facts.used_sources = accepted.reduce((n, f) => Math.max(n, f.sources), 0);
    facts.refused_flows = classFlows.filter((f) => f.action === "REJECT").reduce((n, f) => n + f.flows, 0);
  }
  const resources: FindingResource[] = [resourceOf(x.instance), ...x.groups.map((g) => resourceOf(g.record))];
  const pbd = ctx.facts.ownership.publicByDesign(x.instance);
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: FLOORS[cls],
    ceiling: cls === "database" ? "high" : rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.internet(true, x.instance.kind, x.instance.observed_at, [x.instance.eid]),
    basis: [pbd],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: keysOf(x.instance, cls),
    mode: "state",
    title: TITLES[cls],
    account: x.instance.source.account,
    region: x.instance.source.region,
    resources,
    evidence: [
      cite(x.instance, [
        x.instance.material.PublicIpAddress_h === undefined ? "material.has_public_ipv6" : CHECKS.public_address,
        CHECKS.instance_groups,
        CHECKS.instance_state,
      ]),
      ...x.groups.map((g) =>
        cite(
          g.record,
          ingressFields(
            g.open.filter((r) => inClass.includes(r)),
            [CHECKS.rule_protocol, CHECKS.rule_from, CHECKS.rule_to, CHECKS.rule_v4, CHECKS.rule_v6],
          ),
        ),
      ),
      ...x.probes.map((p) => cite(p.record, probeFields(p))),
      ...x.flows
        .filter((f) => portInClass(f.port, cls) && inClass.some((r) => f.port >= r.from && f.port <= r.to))
        .slice(0, MAX_CITED_FLOWS)
        .map((f) =>
          cite(f.record, [
            CHECKS.flow_interface,
            CHECKS.flow_port,
            CHECKS.flow_action,
            CHECKS.flow_flows,
            CHECKS.flow_sources,
            CHECKS.flow_bytes,
          ]),
        ),
    ],
    facts,
    attack: { attck: ["T1133", "T1190"], sources: [...SOURCES] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
  });
}

// I9 for one instance: it has a public address and names groups the ec2 read did not carry (another VPC's group, a page
// the read never reached): stated UNOBSERVED with the collector named, never a silent pass.
function unobservedFor(rule: Rule, ctx: RuleCtx, instance: EvidenceRecord, missing: number): Finding {
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: rule.band[0],
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.unknownInternet("ec2_security_groups_missing", instance.kind, instance.observed_at, [
      instance.eid,
    ]),
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: keysOf(instance, "unobserved"),
    mode: "state",
    title: TITLES.groups_unobserved,
    account: instance.source.account,
    region: instance.source.region,
    resources: [resourceOf(instance)],
    evidence: [
      cite(instance, [
        instance.material.PublicIpAddress_h === undefined ? "material.has_public_ipv6" : CHECKS.public_address,
        CHECKS.instance_groups,
      ]),
    ],
    facts: { decidable: false, collector: COLLECTOR, groups_missing: missing, public_address: true },
    attack: { attck: ["T1133"], sources: [...SOURCES] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
    coverage_note: `ec2:DescribeSecurityGroups carried none of the groups the instance names (collector ${COLLECTOR})`,
  });
  return { ...f, state: "UNOBSERVED" };
}

function ingressFinding(rule: Rule, ctx: RuleCtx, record: EvidenceRecord): Finding {
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: "low",
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [record.eid, "ingress_no_tls"],
    mode: "state",
    title: TITLES.ingress_no_tls,
    account: record.source.account,
    region: record.source.region,
    ...(record.source.cluster === undefined ? {} : { cluster: record.source.cluster }),
    resources: [resourceOf(record)],
    evidence: [cite(record, [CHECKS.ingress_scheme, CHECKS.ingress_tls])],
    facts: { internet_facing: true, tls: false },
    attack: { attck: ["T1190", "T1557"], sources: ["aws NW-01"] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
  });
}

// An internet-facing LoadBalancer Service whose source ranges admit the world (none listed means everyone) on a port
// that is not a web port: the load balancer is the estate's own door, and what sits behind a non-web port there is a
// database, an admin plane or an application the world can try.
function serviceFinding(rule: Rule, ctx: RuleCtx, record: EvidenceRecord): Finding | null {
  const m = ServiceMaterial.safeParse(record.material);
  if (!m.success || m.data.type !== "LoadBalancer" || m.data.lb_scheme !== "internet-facing") return null;
  const ranges = m.data.lb_source_ranges;
  const world = ranges.length === 0 || ranges.includes(ANY_IPV4) || ranges.includes(ANY_IPV6);
  if (!world) return null;
  const ports = m.data.ports.flatMap((p) => (p.port === undefined || WEB_PORTS.has(p.port) ? [] : [p.port]));
  if (ports.length === 0) return null;
  const sensitive = ports.filter((p) => NAMED_PORTS.has(p));
  const named = sensitive.length > 0;
  const shown = (named ? sensitive : ports).sort((a, b) => a - b);
  const pbd = ctx.facts.ownership.publicByDesign(record);
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: named ? "medium" : "low",
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]),
    basis: [pbd],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [record.eid, named ? "lb_sensitive" : "lb_other"],
    mode: "state",
    title: named ? TITLES.lb_sensitive : TITLES.lb_other,
    account: record.source.account,
    region: record.source.region,
    ...(record.source.cluster === undefined ? {} : { cluster: record.source.cluster }),
    resources: [resourceOf(record)],
    evidence: [cite(record, [CHECKS.service_type, CHECKS.service_scheme, CHECKS.service_ports, CHECKS.service_ranges])],
    facts: {
      port_class: named ? "sensitive" : "other",
      ports: shown.length,
      first_port: shown[0] ?? 0,
      last_port: shown.at(-1) ?? 0,
      source_ranges: ranges.length,
      world_open: true,
      internet_facing: true,
      public_by_design: isVerifiedTrue(pbd),
    },
    attack: { attck: ["T1190", "T1133"], sources: ["aws NW-01"] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
  });
}

const NodePortService = z.looseObject({
  type: z.enum(["NodePort", "LoadBalancer"]),
  ports: z.array(
    z.looseObject({
      node_port: z.number().int().min(1).max(65535).nullish(),
      port: z.number().int().min(1).max(65535).optional(),
      protocol: z.string(),
    }),
  ),
});
const NodePortGroup = GroupMaterial.extend({ VpcId_h: KeyedHashSchema });
const NodePortInstance = InstanceMaterial.extend({ VpcId_h: KeyedHashSchema });
const NodePortInterfaces = z.looseObject({
  NetworkInterfaces: z
    .array(
      z
        .looseObject({
          NetworkInterfaceId_h: KeyedHashSchema.optional(),
          SubnetId_h: KeyedHashSchema.optional(),
          NodePortNetwork: z.unknown().optional(),
          Attachment: z.looseObject({ DeviceIndex: z.number().int().optional() }).optional(),
          Association: z.looseObject({ PublicIp_h: KeyedHashSchema.optional() }).optional(),
          Groups: z.array(z.looseObject({ GroupId_h: KeyedHashSchema.optional() }).nullable()).default([]),
        })
        .nullable(),
    )
    .default([]),
});

interface NodePortCandidate {
  node: EvidenceRecord;
  instance: EvidenceRecord;
  vpc: KeyedHash;
  groups: {
    record: EvidenceRecord;
    data: z.infer<typeof NodePortGroup>;
    world: ReturnType<typeof worldPermissions>;
    interfaceIndex: number;
    subnet?: KeyedHash | undefined;
    network?: unknown;
    publicAddress: boolean;
    primary: boolean;
  }[];
}

interface MatchedNodePort {
  permissionFields: string[];
  node: EvidenceRecord;
  instance: EvidenceRecord;
  group: NodePortCandidate["groups"][number];
  path: NodePortPath;
  lb?: { record: EvidenceRecord; preserve?: boolean | undefined; reason: string } | undefined;
}

function sourceKey(record: EvidenceRecord, id: string): string {
  return JSON.stringify([record.source.account, record.source.region, id]);
}

function nodePortFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const current = (kind: EvidenceRecord["kind"]) =>
    ctx.snapshot.byKind(kind).filter((r) => r.collector_run_id === ctx.run.run_id);
  const services = current("k8s.service")
    .sort(byEid)
    .flatMap((service) => {
      const parsed = NodePortService.safeParse(service.material);
      const cluster = service.source.cluster;
      if (!parsed.success || cluster === undefined) return [];
      const ports = parsed.data.ports.flatMap(({ node_port: port, port: servicePort, protocol: transport }) =>
        port != null && (transport === "TCP" || transport === "UDP") ? [{ port, servicePort, transport } as const] : [],
      );
      return ports.length === 0 ? [] : [{ service, cluster, ports, loadBalancer: parsed.data.type === "LoadBalancer" }];
    });
  if (services.length === 0) return [];
  const instances = new Map(current("ec2.instance").map((r) => [sourceKey(r, r.resource.stable_id_h), r]));
  const lbs = current("elb.load_balancer")
    .sort(byEid)
    .flatMap((record) => {
      const data = loadBalancerNodePorts(record);
      return data === undefined ? [] : [{ record, data }];
    });
  const groups = new Map(
    current("ec2.security_group").flatMap((record) => {
      const group = NodePortGroup.safeParse(record.material);
      if (!group.success || group.data.GroupId_h === undefined) return [];
      return [
        [
          sourceKey(record, group.data.GroupId_h),
          { record, data: group.data, world: worldPermissions(group.data.IpPermissions) },
        ],
      ] as const;
    }),
  );
  const byCluster = new Map<string, NodePortCandidate[]>();
  for (const node of [...current("k8s.node")].sort(byEid)) {
    const cluster = node.source.cluster;
    const id = KeyedHashSchema.safeParse(node.volatile.ec2_instance_id_h);
    if (cluster === undefined || !id.success || node.volatile.ready !== true) continue;
    const instance = instances.get(sourceKey(node, id.data));
    if (instance?.cluster_attribution?.cluster !== cluster) continue;
    const m = NodePortInstance.safeParse(instance.material);
    const v = NodePortInterfaces.safeParse(instance.volatile);
    if (!m.success || m.data.State?.Name !== "running" || !v.success) continue;
    const open = v.data.NetworkInterfaces.flatMap((eni, interfaceIndex) => {
      if (eni?.NetworkInterfaceId_h === undefined) return [];
      return eni.Groups.flatMap((membership) => {
        const id = membership?.GroupId_h;
        const group = id === undefined ? undefined : groups.get(sourceKey(instance, id));
        return group !== undefined && group.data.VpcId_h === m.data.VpcId_h
          ? [
              {
                ...group,
                interfaceIndex,
                subnet: eni.SubnetId_h,
                network: eni.NodePortNetwork,
                publicAddress: eni.Association?.PublicIp_h !== undefined,
                primary:
                  eni.Attachment?.DeviceIndex === 0 &&
                  v.data.NetworkInterfaces.filter((x) => x?.Attachment?.DeviceIndex === 0).length === 1,
              },
            ]
          : [];
      });
    }).sort((a, b) => byEid(a.record, b.record));
    if (open.length === 0) continue;
    const key = sourceKey(node, cluster);
    const nodes = byCluster.get(key) ?? [];
    nodes.push({ node, instance, vpc: m.data.VpcId_h, groups: open });
    byCluster.set(key, nodes);
  }
  const out: Finding[] = [];
  for (const { service, cluster, ports, loadBalancer } of services) {
    const nodes = byCluster.get(sourceKey(service, cluster));
    if (nodes === undefined) continue;
    const domains = new Set(Array.isArray(service.volatile.lb_hostnames_h) ? service.volatile.lb_hostnames_h : []);
    const serviceLbs = loadBalancer
      ? lbs.filter(
          ({ record, data }) =>
            record.source.account === service.source.account &&
            record.source.region === service.source.region &&
            domains.has(data.dnsName_h),
        )
      : [];
    const seen = new Set<string>();
    for (const { port, transport, servicePort } of ports) {
      const key = `${port}/${transport}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const protocol = transport.toLowerCase();
      const byInterface = new Map<string, MatchedNodePort>();
      for (const { node, instance, groups, vpc } of nodes) {
        for (const group of groups) {
          const ifaceKey = `${instance.eid}/${group.interfaceIndex}`;
          if (byInterface.has(ifaceKey) || (!group.publicAddress && !loadBalancer)) continue;
          const match = group.world.find(
            ({ permission: p, v4 }) =>
              v4 &&
              (p.IpProtocol === "-1" ||
                ((p.IpProtocol === protocol || p.IpProtocol === (protocol === "tcp" ? "6" : "17")) &&
                  p.FromPort !== undefined &&
                  p.FromPort <= port &&
                  p.ToPort !== undefined &&
                  p.ToPort >= port)),
          );
          if (match === undefined) continue;
          const path = nodePortPath(group.network, vpc, group.subnet, group.publicAddress, transport, port);
          const lbMatch =
            group.primary && servicePort !== undefined
              ? serviceLbs.flatMap(({ record, data }) =>
                  data.vpc_h !== vpc
                    ? []
                    : data.nodePortTargets
                        .filter(
                          (t) =>
                            t.instance_h === instance.resource.stable_id_h &&
                            t.port === port &&
                            t.listenerPort === servicePort &&
                            t.protocol === transport,
                        )
                        .map((t) => ({ record, preserve: t.preserveClientIp, reason: t.attributeReason })),
                )
              : [];
          const lb = lbMatch.length === 1 ? lbMatch[0] : undefined;
          if (!group.publicAddress && lb === undefined && group.network === undefined) continue;
          byInterface.set(ifaceKey, {
            node,
            instance,
            group,
            path,
            lb,
            permissionFields: match.fields,
          });
        }
      }
      const matches = [...byInterface.values()];
      const direct = matches.filter((m) => m.path.status === "direct");
      const unknown = matches.filter((m) => m.path.status === "unknown");
      const mediatedTarget = matches.find((m) => m.lb?.preserve !== undefined);
      const mediated = mediatedTarget?.lb;
      const attribution = mediated ?? matches.find((m) => m.lb !== undefined)?.lb;
      const first = direct[0] ?? unknown[0] ?? mediatedTarget ?? matches[0];
      if (first === undefined) continue;
      const status =
        direct.length > 0
          ? "direct"
          : unknown.length > 0
            ? "unknown"
            : mediated !== undefined
              ? "load_balancer_target_configured"
              : "blocked";
      const title =
        status === "direct"
          ? TITLES.node_port_direct
          : status === "blocked"
            ? TITLES.node_port_blocked
            : status === "load_balancer_target_configured"
              ? TITLES.node_port_lb
              : TITLES.node_port_unobserved;
      const iface = `volatile.NetworkInterfaces[${first.group.interfaceIndex}]`;
      const nodePortInternet =
        status === "direct"
          ? ctx.facts.reach.internet(true, `${service.kind}+${first.instance.kind}`, service.observed_at, [
              service.eid,
              first.instance.eid,
            ])
          : status === "unknown"
            ? ctx.facts.reach.unknownInternet("node_port_path_unknown", service.kind, service.observed_at, [
                service.eid,
              ])
            : ctx.facts.reach.internet(false, service.kind, service.observed_at, [service.eid]);
      const nodePortGraded = ctx.facts.grade({
        ruleId: rule.id,
        base: rule.band[0],
        ceiling: rule.band[1],
        band: rule.band,
        internet: nodePortInternet,
      });
      const finding = makeFinding(rule, ctx.clock, {
        conditionKeys: [service.eid, "node_port", key],
        mode: "state",
        title,
        account: service.source.account,
        region: service.source.region,
        cluster,
        resources: [
          service,
          first.node,
          first.instance,
          first.group.record,
          ...(attribution === undefined ? [] : [attribution.record]),
        ].map(resourceOf),
        evidence: [
          cite(service, [CHECKS.service_type, "material.ports[].node_port", "material.ports[].protocol"]),
          cite(first.node, ["volatile.ec2_instance_id_h", "volatile.ready"]),
          cite(first.instance, [
            CHECKS.instance_state,
            "material.VpcId_h",
            `${iface}.NetworkInterfaceId_h`,
            ...(first.group.subnet === undefined ? [] : [`${iface}.SubnetId_h`]),
            ...(first.group.network === undefined ? [] : [`${iface}.NodePortNetwork`]),
            ...(first.group.publicAddress ? [`${iface}.Association.PublicIp_h`] : []),
            `${iface}.Groups[].GroupId_h`,
          ]),
          cite(first.group.record, [
            ...first.permissionFields,
            CHECKS.rule_protocol,
            CHECKS.rule_from,
            CHECKS.rule_to,
            CHECKS.rule_v4,
            "material.VpcId_h",
          ]),
          ...(attribution === undefined
            ? []
            : [cite(attribution.record, ["material.scheme", "volatile.nodePortTargets", "volatile.dnsName_h"])]),
        ],
        facts: {
          decidable: status === "direct",
          node_port: port,
          node_port_protocol: transport,
          matching_public_nodes: new Set(matches.filter((m) => m.group.publicAddress).map((m) => m.instance.eid)).size,
          node_port_path: status,
          node_port_reason: first.path.reason,
          node_port_direct_interfaces: direct.length,
          node_port_unknown_interfaces: unknown.length,
          ...(status === "direct" && unknown[0] !== undefined
            ? { node_port_other_unknown_reason: unknown[0].path.reason }
            : {}),
          world_ipv4: true,
          load_balancer_service: loadBalancer,
          ...(loadBalancer ? { node_port_lb_read: attribution?.reason ?? "MatchingLoadBalancerPathNotRead" } : {}),
          ...(mediated?.preserve === undefined ? {} : { node_port_preserves_client_ip: mediated.preserve }),
        },
        attack: { attck: [], sources: ["aws NW-01"] },
        exposure: nodePortGraded.exposure,
        floor: nodePortGraded.floor,
        ceiling: nodePortGraded.ceiling,
      });
      out.push(status === "direct" ? finding : { ...finding, state: "UNOBSERVED" });
    }
  }
  return out;
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

export const V014B: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Instances open to the internet",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["low", "critical"],
  sources: [...SOURCES],
  needs: ["ec2.instance", "ec2.security_group"],
  remediation: "R-19",
  fixtures: {
    positive: [
      "fixtures/rules/V-014b/pos/ssh-and-database-open-on-public-instance.json",
      "fixtures/rules/V-014b/pos/all-ports-and-other-port-open.json",
      "fixtures/rules/V-014b/pos/ingress-without-tls.json",
      "fixtures/rules/V-014b/pos/groups-unobserved.json",
      "fixtures/rules/V-014b/pos/load-balancer-non-web-ports.json",
      "fixtures/rules/V-014b/pos/probed-database-port.json",
      "fixtures/rules/V-014b/pos/open-and-used-database-port.json",
    ],
    negative: ["fixtures/rules/V-014b/neg/private-hosts-office-ranges-web-and-node-ports.json"],
    empty: ["fixtures/rules/V-014b/empty/ec2-receipt-failed.json"],
  },
  evaluate(ctx) {
    const out: Finding[] = [];
    const groups = new Map<KeyedHash, { record: EvidenceRecord; open: OpenRule[] }>();
    for (const record of ctx.snapshot.byKind("ec2.security_group")) {
      const m = GroupMaterial.safeParse(record.material);
      if (!m.success || m.data.GroupId_h === undefined) continue;
      groups.set(m.data.GroupId_h, { record, open: openRules(m.data) });
    }
    const probes = probeIndex(ctx);
    const flows = flowIndex(ctx);
    for (const record of [...ctx.snapshot.byKind("ec2.instance")].sort(byEid)) {
      const m = InstanceMaterial.safeParse(record.material);
      if (!m.success || (m.data.PublicIpAddress_h === undefined && !m.data.has_public_ipv6)) continue;
      if (m.data.State?.Name !== undefined && m.data.State.Name !== "running") continue;
      const ids = m.data.SecurityGroups.flatMap((g) => (g.GroupId_h === undefined ? [] : [g.GroupId_h]));
      const found = ids.flatMap((id) => {
        const g = groups.get(id);
        return g === undefined
          ? []
          : [{ ...g, open: g.open.filter((r) => m.data.PublicIpAddress_h !== undefined || r.v6) }];
      });
      if (ids.length > 0 && found.length === 0) {
        out.push(unobservedFor(V014B, ctx, record, ids.length));
        continue;
      }
      const allProbes = probes.get(record.resource.stable_id_h) ?? [];
      const window =
        ctx.run.event_windows === undefined
          ? ctx.run.event_window
          : ctx.run.event_windows.find((w) => w.account === record.source.account && w.region === record.source.region);
      const observed = window === undefined ? null : observationWindow(window.from, window.to);
      const currentProbes = allProbes.filter((p) => {
        const activity = guardDutyWindow(p.record);
        return activity !== null && observed !== null && windowsOverlap(activity, observed);
      });
      const x: Exposure = {
        instance: record,
        groups: found,
        rules: found.flatMap((g) => g.open),
        probes: currentProbes,
        probe_backlog: allProbes.length - currentProbes.length,
        flows: interfacesOf(record).flatMap((h) => flows.get(h) ?? []),
        public_by_design: isVerifiedTrue(ctx.facts.ownership.publicByDesign(record)),
      };
      if (x.rules.length === 0) continue;
      const classes = new Set<PortClass>();
      for (const r of x.rules) for (const c of classesOf(r)) classes.add(c);
      // "all" says everything already; the named classes under it are the same exposure told twice.
      const fire = classes.has("all") ? ["all" as const] : PORT_CLASSES.filter((c) => classes.has(c));
      for (const cls of fire) out.push(fireFor(V014B, ctx, x, cls));
    }
    for (const record of [...ctx.snapshot.byKind("k8s.ingress")].sort(byEid)) {
      const m = IngressMaterial.safeParse(record.material);
      if (!m.success) continue;
      if (m.data.alb_scheme === "internet-facing" && m.data.tls === false) out.push(ingressFinding(V014B, ctx, record));
    }
    for (const record of [...ctx.snapshot.byKind("k8s.service")].sort(byEid)) {
      const f = serviceFinding(V014B, ctx, record);
      if (f !== null) out.push(f);
    }
    return [...out, ...nodePortFindings(V014B, ctx)];
  },
  fingerprint(f) {
    const ref = f.evidence[0]?.ref ?? "";
    if (typeof f.facts.node_port === "number")
      return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
        ref,
        "node_port",
        `${f.facts.node_port}/${f.facts.node_port_protocol}`,
      ]);
    const cls =
      f.facts.decidable === false
        ? "unobserved"
        : f.title === TITLES.ingress_no_tls
          ? "ingress_no_tls"
          : f.title === TITLES.lb_sensitive
            ? "lb_sensitive"
            : f.title === TITLES.lb_other
              ? "lb_other"
              : String(f.facts.port_class ?? "");
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [ref, cls]);
  },
};
