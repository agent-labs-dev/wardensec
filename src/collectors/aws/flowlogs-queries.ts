import { z } from "zod";
import { ADMIN_PORTS, CONTROL_PLANE_PORTS, DATABASE_PORTS } from "../../model/ports.js";
import { type IsoDateTime, type JsonValue, Region } from "../../model/primitives.js";
import { parseIp } from "../../normalise/ipclass.js";

// The `flowlogs` collector's Athena side, pure: the one query text it sends, the three row shapes it accepts back, and
// what a row is evidence of (flowlogs row). A scan is measured by what the network refused: replies and open services
// are accepted flows, a scanner walking closed ports is not.

export const EPHEMERAL_FLOOR = 32_768;
// A source is interesting when the network refused it on this many distinct ports of one interface (a scan worth
// carrying: the internet's background scanners walk twenty to fifty ports of every public address every day, by the
// hundreds of sources, a few dozen past a hundred ports and a handful past a thousand), or the network accepted this
// many of its flows on one port of one interface, the busiest of at most this many ports and a named admin, database or
// control-plane port (a brute force, the shape V-017a judges; every client of a public Kafka or web port makes fifty
// flows a day on one port and is nothing to any rule — a busy estate has thousands, which would fill the cap ahead of
// the scanners; a peer answering on many of our ports is neither).
export const SOURCE_PORTS_MIN = 100;
export const SOURCE_FLOWS_MIN = 50;
export const BRUTE_PORTS_MAX = 2;
// Attempts are connections, each from its own source port; one connection logged every capture window is a session, not
// a hammering.
export const BRUTE_CONNECTIONS_MIN = 20;
// Reply traffic: an accepted interface × port that this many peers or more answered on, from this many source ports or
// fewer, is replies to connections the estate opened (the peers' service ports), not the internet reaching a service;
// so is one that at least half of whose flows came from a source port below PRIVILEGED_PORTS.
export const REPLY_SOURCES_MIN = 4;
export const REPLY_SRCPORTS_MAX = 3;
export const PRIVILEGED_PORTS = 1024;
// The inbound floor: a row with fewer flows over the window is a stray, unless it is an accepted knock on a privileged
// or named port (admin, database, control plane), kept from NAMED_FLOWS_MIN.
export const INBOUND_FLOWS_MIN = 100;
export const NAMED_FLOWS_MIN = 5;
export const NAMED_PORTS: readonly number[] = [...ADMIN_PORTS, ...DATABASE_PORTS, ...CONTROL_PLANE_PORTS].sort(
  (a, b) => a - b,
);
// The row cap per shape: a shape answering exactly this many rows may have been cut.
export const QUERY_LIMIT = 5_000;
export const RESULTS_PAGE = 1_000;
// The egress shape keeps, per interface, this many peers, busiest by bytes first: a NAT gateway talks to thousands of
// addresses a day, and the row cap is shared by every interface of the bucket.
export const EGRESS_PEERS_PER_INTERFACE = 20;

// The three shapes one result set carries, told apart by the `q` column; each becomes its own page and kind.
export type QueryName = "inbound_port" | "source" | "egress_peer";
export const SHAPES: readonly QueryName[] = ["inbound_port", "source", "egress_peer"];
export const SHAPE_COLUMN = "q";
export const SHAPE_COLUMNS: Readonly<Record<QueryName, readonly string[]>> = {
  inbound_port: ["log_region", "interface_id", "port", "protocol", "action", "flows", "sources", "bytes", "packets"],
  source: ["log_region", "interface_id", "srcaddr", "ports", "refused_ports", "flows", "rejected", "bytes", "top_port"],
  egress_peer: ["log_region", "interface_id", "peer", "ports", "flows", "bytes", "packets", "peers"],
};
export const FLOW_COLUMNS: readonly string[] = [
  SHAPE_COLUMN,
  "log_region",
  "interface_id",
  "port",
  "protocol",
  "action",
  "srcaddr",
  "flows",
  "sources",
  "bytes",
  "packets",
  "ports",
  "refused_ports",
  "rejected",
  "top_port",
  "peer",
  "peers",
];

// Private, loopback, link-local and carrier-NAT space, as a Trino predicate over a dotted or colon address.
function privateSpace(column: string): string {
  return [
    `${column} LIKE '10.%'`,
    `${column} LIKE '192.168.%'`,
    `regexp_like(${column}, '^172\\.(1[6-9]|2[0-9]|3[01])\\.')`,
    `regexp_like(${column}, '^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.')`,
    `${column} LIKE '169.254.%'`,
    `${column} LIKE '127.%'`,
    `${column} LIKE 'fe80:%'`,
    `${column} LIKE 'fd%'`,
    `${column} LIKE 'fc%'`,
    `${column} = '::1'`,
  ].join(" OR ");
}

export interface QueryWindow {
  from: IsoDateTime;
  to: IsoDateTime;
}

// The partition days a window touches, in the projection's yyyy/MM/dd form.
export function partitionDays(w: QueryWindow): string[] {
  const out: string[] = [];
  const start = Date.parse(w.from);
  const end = Date.parse(w.to);
  for (let t = start - (start % 86_400_000); t <= end; t += 86_400_000) {
    const d = new Date(t);
    out.push(
      `${d.getUTCFullYear()}/${String(d.getUTCMonth() + 1).padStart(2, "0")}/${String(d.getUTCDate()).padStart(2, "0")}`,
    );
  }
  return out;
}

function ident(name: string): string {
  if (!/^[a-z0-9_]{1,255}$/.test(name)) throw new RangeError(`not an Athena identifier: ${name}`);
  return `"${name}"`;
}

// The internet reaching an interface: a source outside private space, a private destination, a port below the floor.
const INBOUND = [
  `NOT (${privateSpace("srcaddr")})`,
  `(${privateSpace("dstaddr")})`,
  `dstport BETWEEN 1 AND ${EPHEMERAL_FLOOR - 1}`,
].join(" AND ");
// An interface reaching the internet on a connection it opened, accepted: a private source, a public destination on a
// port below the floor, from an unprivileged source port above it (a reply from one of our services to a client fails
// one half or the other).
const OUTBOUND = [
  `(${privateSpace("srcaddr")})`,
  `NOT (${privateSpace("dstaddr")})`,
  `dstport BETWEEN 1 AND ${EPHEMERAL_FLOOR - 1}`,
  `srcport >= ${PRIVILEGED_PORTS}`,
  "srcport > dstport",
  "action = 'ACCEPT'",
].join(" AND ");

export interface QueryInput {
  regions?: readonly string[];
  database: string;
  table: string;
  window: QueryWindow;
}

function scope(q: QueryInput): string {
  const days = partitionDays(q.window)
    .map((d) => `'${d}'`)
    .join(", ");
  const from = Math.floor(Date.parse(q.window.from) / 1000);
  const to = Math.floor(Date.parse(q.window.to) / 1000);
  return [
    `day IN (${days})`,
    ...(q.regions === undefined
      ? []
      : [
          `region IN (${z
            .array(Region)
            .min(1)
            .parse(q.regions)
            .map((r) => `'${r}'`)
            .join(", ")})`,
        ]),
    `start >= ${from}`,
    `start < ${to}`,
    `log_status = 'OK'`,
    "protocol IN (6, 17)",
    `((${INBOUND}) OR (${OUTBOUND}))`,
  ].join("\n  AND ");
}

// What the internet did to each interface, per port and answer, who did it, per interface and source, and whom each
// interface reached, per peer — one pass.
export function flowQuery(q: QueryInput): string {
  const refused = "sum(CASE WHEN rejected > 0 THEN 1 ELSE 0 END)";
  const accepted = "max(action) = 'ACCEPT'";
  const reply = `(max(priv) * 2 >= sum(flows) OR (max(sources) >= ${REPLY_SOURCES_MIN} AND max(srcports) <= ${REPLY_SRCPORTS_MAX}))`;
  const named = `(max(port) < ${PRIVILEGED_PORTS} OR max(port) IN (${NAMED_PORTS.join(", ")}))`;
  const floor = `(sum(flows) >= ${INBOUND_FLOWS_MIN} OR (${accepted} AND sum(flows) >= ${NAMED_FLOWS_MIN} AND ${named}))`;
  return [
    // `f` sorts each flow into its direction once: the inbound columns are null on an outbound flow and the outbound
    // ones on an inbound flow, so each grouping set below sees exactly its own direction.
    "WITH f AS (",
    "  SELECT region, interface_id, protocol, action, srcport, bytes, packets,",
    `    CASE WHEN ${INBOUND} THEN dstport END AS dstport,`,
    `    CASE WHEN ${INBOUND} THEN srcaddr END AS srcaddr,`,
    `    CASE WHEN ${OUTBOUND} THEN dstaddr END AS dstaddr,`,
    `    CASE WHEN ${OUTBOUND} THEN dstport END AS peer_port`,
    `  FROM ${ident(q.database)}.${ident(q.table)}`,
    `  WHERE ${scope(q)}`,
    "), g AS (",
    "  SELECT region AS log_region, interface_id, dstport AS port, protocol, action, srcaddr, dstaddr,",
    "    grouping(protocol, action, srcaddr) AS gs,",
    "    count(*) AS flows, count(DISTINCT srcaddr) AS sources, count(DISTINCT srcport) AS srcports,",
    `    sum(CASE WHEN srcport < ${PRIVILEGED_PORTS} THEN 1 ELSE 0 END) AS priv,`,
    "    sum(bytes) AS bytes, sum(packets) AS packets,",
    "    sum(CASE WHEN action = 'REJECT' THEN 1 ELSE 0 END) AS rejected,",
    "    count(DISTINCT peer_port) AS peer_ports",
    "  FROM f",
    "  GROUP BY GROUPING SETS ((region, interface_id, dstport, protocol, action), (region, interface_id, dstport, srcaddr), (region, interface_id, dstaddr))",
    "), r AS (",
    "  SELECT CASE WHEN gs = 1 THEN 'inbound_port' WHEN gs = 6 THEN 'source' ELSE 'egress_peer' END AS q,",
    "    log_region, interface_id,",
    "    CASE WHEN gs = 1 THEN port END AS port,",
    "    CASE WHEN gs = 1 THEN protocol END AS protocol,",
    "    CASE WHEN gs = 1 THEN action END AS action,",
    "    CASE WHEN gs = 6 THEN srcaddr END AS srcaddr,",
    "    CASE WHEN gs = 7 THEN dstaddr END AS peer,",
    "    sum(flows) AS flows, max(sources) AS sources, sum(bytes) AS bytes, sum(packets) AS packets,",
    `    CASE WHEN min(gs) = 7 THEN max(peer_ports) ELSE count(*) END AS ports, ${refused} AS refused_ports, sum(rejected) AS rejected,`,
    "    max_by(port, flows - rejected) AS top_port",
    "  FROM g",
    // The inbound sets read inbound flows only (a port), the egress set outbound flows only (a peer).
    "  WHERE (gs IN (1, 6) AND port IS NOT NULL) OR (gs = 7 AND dstaddr IS NOT NULL)",
    "  GROUP BY 1, 2, 3, 4, 5, 6, 7, 8",
    `  HAVING (min(gs) = 1 AND NOT (${accepted} AND ${reply}) AND ${floor})`,
    `    OR (min(gs) = 6 AND (${refused} >= ${SOURCE_PORTS_MIN} OR (max(flows - rejected) >= ${SOURCE_FLOWS_MIN} AND count(*) <= ${BRUTE_PORTS_MAX} AND max_by(port, flows - rejected) IN (${NAMED_PORTS.join(", ")}) AND sum(priv) * 2 < sum(flows) AND max_by(srcports, flows - rejected) >= ${BRUTE_CONNECTIONS_MIN})))`,
    "    OR min(gs) = 7",
    "), e AS (",
    // Each interface's peers ranked by bytes, and how many it reached in all, before the per-interface cut.
    "  SELECT r.*, row_number() OVER (PARTITION BY q, log_region, interface_id ORDER BY bytes DESC, flows DESC, peer) AS rk,",
    "    count(*) OVER (PARTITION BY q, log_region, interface_id) AS peers",
    "  FROM r",
    ")",
    `SELECT ${FLOW_COLUMNS.join(", ")}`,
    "FROM (SELECT e.*, row_number() OVER (PARTITION BY q",
    "  ORDER BY CASE WHEN q = 'source' THEN refused_ports END DESC NULLS LAST, flows DESC) AS rn FROM e",
    `  WHERE q <> 'egress_peer' OR rk <= ${EGRESS_PEERS_PER_INTERFACE})`,
    `WHERE rn <= ${QUERY_LIMIT}`,
    "ORDER BY q, flows DESC",
  ].join("\n");
}

// Athena hands every cell back as a string; the rows are parsed fail-closed.
const int = z
  .string()
  .regex(/^-?[0-9]{1,18}$/)
  .transform((s) => Number(s));
const eni = z.string().regex(/^eni-[0-9a-f]{8,17}$/);
const awsRegion = z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/);

export const InboundPortRow = z.strictObject({
  log_region: awsRegion,
  interface_id: eni,
  port: int.pipe(z.number().int().min(1).max(65535)),
  protocol: int,
  action: z.enum(["ACCEPT", "REJECT"]),
  flows: int,
  sources: int,
  bytes: int,
  packets: int,
});
export type InboundPortRow = z.infer<typeof InboundPortRow>;

export const SourceRow = z.strictObject({
  log_region: awsRegion,
  interface_id: eni,
  srcaddr: z.string().min(1).max(45),
  ports: int,
  refused_ports: int,
  flows: int,
  rejected: int,
  bytes: int,
  top_port: int.pipe(z.number().int().min(1).max(65535)),
});
export type SourceRow = z.infer<typeof SourceRow>;

export const EgressPeerRow = z.strictObject({
  log_region: awsRegion,
  interface_id: eni,
  peer: z.string().min(1).max(45),
  ports: int,
  flows: int,
  bytes: int,
  packets: int,
  peers: int,
});
export type EgressPeerRow = z.infer<typeof EgressPeerRow>;

// A byte count as its power of two: the volume a finding may say without moving with every run's traffic.
export function bytesBucket(bytes: number): number {
  return bytes <= 0 ? 0 : Math.floor(Math.log2(bytes));
}

export function protocolName(n: number): "tcp" | "udp" | "other" {
  return n === 6 ? "tcp" : n === 17 ? "udp" : "other";
}

// A results page's header row names the columns; the rows that follow are folded into objects by those names.
export type ResultRow = Record<string, string>;

export function foldRows(columns: readonly string[], rows: readonly (readonly (string | undefined)[])[]): ResultRow[] {
  return rows.map((r) => {
    const out: ResultRow = {};
    columns.forEach((c, i) => {
      const v = r[i];
      if (v !== undefined) out[c] = v;
    });
    return out;
  });
}

// Which shape a result row is, by its `q` cell; a row naming neither is refused.
export function shapeOf(row: ResultRow): QueryName | undefined {
  const q = row[SHAPE_COLUMN];
  return q === "inbound_port" || q === "source" || q === "egress_peer" ? q : undefined;
}

// The shape's own columns of a result row: the other shape's cells (empty or meaningless for this one) and `q` are
// dropped, so the strict row grammar sees exactly its fields.
export function shapeRow(name: QueryName, row: ResultRow): ResultRow {
  const out: ResultRow = {};
  for (const c of SHAPE_COLUMNS[name]) {
    const v = row[c];
    if (v !== undefined) out[c] = v;
  }
  return out;
}

export function inboundPortBody(r: InboundPortRow, w: QueryWindow): Record<string, JsonValue> {
  return {
    log_region: r.log_region,
    interface_id: r.interface_id,
    port: r.port,
    protocol: protocolName(r.protocol),
    action: r.action,
    flows: r.flows,
    sources: r.sources,
    bytes: r.bytes,
    packets: r.packets,
    from: w.from,
    to: w.to,
  };
}

// ---- follow-up reads (`flow.by_eni`, `flow.by_addr`) ----
//
// The agent may ask for one interface's or one address's flows over a short window.
export const FOLLOWUP_MAX_HOURS = 6;
export const FOLLOWUP_LIMIT = 1_000;
export const FOLLOWUP_COLUMNS: readonly string[] = [
  "log_region",
  "interface_id",
  "dir",
  "peer",
  "port",
  "protocol",
  "action",
  "flows",
  "bytes",
  "packets",
];

export type FollowUpRefusal = "FOLLOWUP_UNSAFE_VALUE" | "FOLLOWUP_WINDOW";

export class FollowUpRefused extends Error {
  constructor(readonly code: FollowUpRefusal) {
    super(code);
    this.name = "FollowUpRefused";
  }
}

export type FollowUpTarget = { by: "eni"; interface_id: string } | { by: "addr"; address: string };

export interface FollowUpInput {
  database: string;
  table: string;
  window: QueryWindow;
  target: FollowUpTarget;
}

const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const ADDRESS_CHARS = /^[0-9a-f.:]{2,45}$/;

function safeTarget(t: FollowUpTarget): string {
  if (t.by === "eni") {
    if (!ENI_ID.test(t.interface_id)) throw new FollowUpRefused("FOLLOWUP_UNSAFE_VALUE");
    return `interface_id = '${t.interface_id}'`;
  }
  if (!ADDRESS_CHARS.test(t.address) || parseIp(t.address) === null) throw new FollowUpRefused("FOLLOWUP_UNSAFE_VALUE");
  return `(srcaddr = '${t.address}' OR dstaddr = '${t.address}')`;
}

export function flowFollowUpQuery(q: FollowUpInput): string {
  const from = Date.parse(q.window.from);
  const to = Date.parse(q.window.to);
  if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from || to - from > FOLLOWUP_MAX_HOURS * 3_600_000)
    throw new FollowUpRefused("FOLLOWUP_WINDOW");
  const target = safeTarget(q.target);
  const days = partitionDays(q.window)
    .map((d) => `'${d}'`)
    .join(", ");
  // Direction as the sensor infers it everywhere: the private side is ours.
  const inbound = `NOT (${privateSpace("srcaddr")}) AND (${privateSpace("dstaddr")})`;
  const outbound = `(${privateSpace("srcaddr")}) AND NOT (${privateSpace("dstaddr")})`;
  return [
    "SELECT region AS log_region, interface_id,",
    `  CASE WHEN ${inbound} THEN 'in' ELSE 'out' END AS dir,`,
    `  CASE WHEN ${inbound} THEN srcaddr ELSE dstaddr END AS peer,`,
    `  CASE WHEN ${inbound} THEN dstport ELSE srcport END AS port,`,
    "  protocol, action, count(*) AS flows, sum(bytes) AS bytes, sum(packets) AS packets",
    `FROM ${ident(q.database)}.${ident(q.table)}`,
    `WHERE day IN (${days})`,
    `  AND start >= ${Math.floor(from / 1000)}`,
    `  AND start < ${Math.floor(to / 1000)}`,
    "  AND log_status = 'OK'",
    `  AND ((${inbound}) OR (${outbound}))`,
    `  AND ${target}`,
    "GROUP BY 1, 2, 3, 4, 5, 6, 7",
    "ORDER BY flows DESC",
    `LIMIT ${FOLLOWUP_LIMIT}`,
  ].join("\n");
}

export const FollowUpRow = z.strictObject({
  log_region: awsRegion,
  interface_id: eni,
  dir: z.enum(["in", "out"]),
  peer: z.string().min(1).max(45),
  port: int.pipe(z.number().int().min(0).max(65535)),
  protocol: int,
  action: z.enum(["ACCEPT", "REJECT"]),
  flows: int,
  bytes: int,
  packets: int,
});
export type FollowUpRow = z.infer<typeof FollowUpRow>;
