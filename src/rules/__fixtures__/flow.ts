import type { EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { ACCOUNT, ahashOf, NOW, nextHandle, REGION, RUN_ID } from "./estate.js";

// The flow-log sensor's three kinds as normalise/kinds.ts keeps them (flowlogs row): an interface id keyed like the
// instance record keys its own (`i|<name>` → `eni|<name>` here), the counts volatile, the source already keyed and
// classified by the collector. Every address is synthetic and appears only as its key.
const keyed = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);
export const FLOW_FROM = "2026-09-07T05:00:00.000Z";

export function eniKey(name: string): KeyedHash {
  return keyed(`eni|${name}`);
}

export interface InboundOpts {
  flows?: number;
  sources?: number;
  bytes?: number;
  protocol?: "tcp" | "udp";
  region?: string;
}

export function flowInboundRecord(
  eni: string,
  port: number,
  action: "ACCEPT" | "REJECT",
  opts: InboundOpts = {},
): EvidenceRecord {
  const id = `flow|${eni}|${port}|${action}`;
  const region = opts.region ?? REGION;
  const material: Record<string, JsonValue> = {
    log_region: region,
    interface_id_h: eniKey(eni),
    port,
    protocol: opts.protocol ?? "tcp",
    action,
  };
  const volatile: Record<string, JsonValue> = {
    flows: opts.flows ?? 1,
    sources: opts.sources ?? 1,
    bytes: opts.bytes ?? 600,
    packets: opts.flows ?? 1,
    from: FLOW_FROM,
    to: NOW,
  };
  return record("flow.inbound_port", "VPC::FlowInboundPort", id, region, material, volatile);
}

export interface SourceOpts {
  ports?: number;
  refused_ports?: number;
  flows?: number;
  rejected?: number;
  top_port?: number;
  bytes?: number;
  src_class?: "org_egress" | "aws_service" | "tor_exit" | "known_bad" | "aws_cloud" | "unknown";
  network?: string;
  region?: string;
}

export function flowSourceRecord(eni: string, source: string, opts: SourceOpts = {}): EvidenceRecord {
  const id = `flow|${eni}|${source}`;
  const region = opts.region ?? REGION;
  const material: Record<string, JsonValue> = {
    log_region: region,
    interface_id_h: eniKey(eni),
    src_h: keyed(`ip|${source}`),
    net_h: keyed(`net|${opts.network ?? source}`),
    src_class: opts.src_class ?? "unknown",
  };
  const volatile: Record<string, JsonValue> = {
    ports: opts.ports ?? 1,
    refused_ports: opts.refused_ports ?? 0,
    flows: opts.flows ?? 1,
    rejected: opts.rejected ?? 0,
    top_port: opts.top_port ?? 22,
    bytes: opts.bytes ?? 600,
    from: FLOW_FROM,
    to: NOW,
  };
  return record("flow.source", "VPC::FlowSource", id, region, material, volatile);
}

export interface EgressOpts {
  peers_count?: number;
  peers_total?: number;
  flows?: number;
  bytes?: number;
  region?: string;
}

// What one interface sent to one class of peer over the window: the peers already classified and dropped by the
// collector, the volume volatile with its power of two beside it.
export function flowEgressRecord(
  eni: string,
  peerClass: "org_egress" | "aws_service" | "tor_exit" | "known_bad" | "aws_cloud" | "unknown",
  opts: EgressOpts = {},
): EvidenceRecord {
  const id = `flow|${eni}|egress|${peerClass}`;
  const region = opts.region ?? REGION;
  const bytes = opts.bytes ?? 4096;
  const material: Record<string, JsonValue> = {
    log_region: region,
    interface_id_h: eniKey(eni),
    peer_class: peerClass,
  };
  const volatile: Record<string, JsonValue> = {
    peers_count: opts.peers_count ?? 1,
    peers_total: opts.peers_total ?? opts.peers_count ?? 1,
    flows: opts.flows ?? 10,
    bytes,
    bytes_bucket: bytes <= 0 ? 0 : Math.floor(Math.log2(bytes)),
    from: FLOW_FROM,
    to: NOW,
  };
  return record("flow.egress_peer", "VPC::FlowEgressPeer", id, region, material, volatile);
}

const QUERY_OF: Readonly<Record<"flow.inbound_port" | "flow.source" | "flow.egress_peer", string>> = {
  "flow.inbound_port": "inbound_port",
  "flow.source": "source",
  "flow.egress_peer": "egress_peer",
};

function record(
  kind: "flow.inbound_port" | "flow.source" | "flow.egress_peer",
  type: string,
  id: string,
  region: string,
  material: Record<string, JsonValue>,
  volatile: Record<string, JsonValue>,
): EvidenceRecord {
  return {
    eid: eidFor(kind, ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind,
    source: {
      api: "athena:GetQueryResults",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: { query: QUERY_OF[kind], hours: 25 },
    },
    resource: { type, stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}
