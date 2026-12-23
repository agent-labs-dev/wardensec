import type { EventRecord, EvidenceRecord } from "../model/index.js";
import type { EventObservation } from "../normalise/events.js";
import type { KeyedHasher } from "../normalise/handles.js";
import {
  type KnownGoodNow,
  knownGoodProposals,
  type ReadCall,
  type ReadEgress,
} from "../normalise/known-good-proposals.js";

// The snapshot carries keyed hashes. Join them while the collector still holds the values, then retain only the
// bounded review entries. A session ARN cannot recover an issuer's role path.
export function scanProposals(input: {
  scanId: string;
  watched: readonly string[];
  installRoles: readonly string[];
  events: readonly EventRecord[];
  observations: ReadonlyMap<string, EventObservation | null>;
  evidence: readonly EvidenceRecord[];
  addresses: readonly string[];
  keyed: KeyedHasher;
  signed: KnownGoodNow;
}) {
  const { scanId, watched, installRoles, keyed } = input;
  const calls: ReadCall[] = [];
  for (const e of input.events) {
    if (e.event_source !== "cloudformation.amazonaws.com" || e.principal.type !== "AssumedRole" || e.read_only)
      continue;
    const issuerArn = input.observations.get(e.tid)?.issuer;
    if (
      !issuerArn ||
      e.principal.session_issuer_h !== keyed(issuerArn) ||
      issuerArn.split(":")[4] !== e.principal.account ||
      !watched.includes(e.principal.account)
    )
      continue;
    calls.push({
      scanId,
      eventId: e.tid,
      issuerArn,
      account: e.account,
      eventSource: e.event_source,
      eventName: e.event_name,
      failed: e.error_code !== undefined,
    });
  }
  const addresses = new Map(input.addresses.map((ip) => [keyed(ip + "/32"), ip]));
  const egress: ReadEgress[] = [];
  for (const r of input.evidence) {
    if (r.collector_run_id !== scanId) continue;
    const nat = r.kind === "ec2.nat_gateway";
    if (nat ? r.material.State !== "available" : r.kind !== "ec2.address") continue;
    const hashes = nat ? r.material.EgressHosts_h : [r.material.EgressHost_h];
    if (!Array.isArray(hashes)) continue;
    for (const hash of hashes) {
      const address = typeof hash === "string" ? addresses.get(hash) : undefined;
      if (address)
        egress.push({
          scanId,
          account: r.source.account,
          resourceId: r.eid,
          address,
          via: nat ? "nat_gateway" : "elastic_ip",
        });
    }
  }
  return knownGoodProposals({ scanId, completedFull: true, watched, installRoles, calls, egress }, input.signed);
}
