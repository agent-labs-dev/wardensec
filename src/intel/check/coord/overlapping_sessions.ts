import type { EventRecord } from "../../../model/index.js";
import type { CheckResult, ClaimOf } from "../../claims.js";
import type { EvidenceStore } from "../../store.js";
import { cite, confirmed, rejected, undecidable } from "../common.js";
import { attributableAsn } from "./same_origin_asn.js";
import { pairCalls } from "./same_tooling.js";

// `overlapping_sessions(a, b)`: two distinct principals were active in overlapping windows from the same
// /24 (or /48) or the same attributable AS, outside the estate's egress baseline and AWS's own addresses.

export const SESSION_GAP_MS = 30 * 60_000;

function windows(calls: readonly EventRecord[]): EventRecord[][] {
  const out: EventRecord[][] = [];
  for (const e of calls) {
    const w = out[out.length - 1];
    const last = w?.[w.length - 1];
    if (w !== undefined && last !== undefined && Date.parse(e.time) - Date.parse(last.time) <= SESSION_GAP_MS)
      w.push(e);
    else out.push([e]);
  }
  return out;
}

const outside = (e: EventRecord): boolean =>
  e.src.ip_class !== "org_egress" && e.src.ip_class !== "aws_service" && e.src.ip_class !== "aws_cloud";

export function checkOverlappingSessions(c: ClaimOf<"overlapping_sessions">, store: EvidenceStore): CheckResult {
  const pair = pairCalls(c.a, c.b, store);
  if (!pair.ok) return pair.result;
  const [ca, cb] = pair.v;
  const pa = new Set(ca.map((e) => e.principal.arn_h));
  if (cb.some((e) => pa.has(e.principal.arn_h))) return rejected("MISMATCH");
  for (const wa of windows(ca)) {
    const a0 = Date.parse((wa[0] as EventRecord).time);
    const a1 = Date.parse((wa[wa.length - 1] as EventRecord).time);
    for (const wb of windows(cb)) {
      const b0 = Date.parse((wb[0] as EventRecord).time);
      const b1 = Date.parse((wb[wb.length - 1] as EventRecord).time);
      if (b0 > a1 || a0 > b1) continue;
      // Where b's window came from: its /24s and attributable ASes, each with its first call.
      const from = new Map<string, EventRecord>();
      for (const e of wb.filter(outside)) {
        if (e.src.net_h !== undefined && !from.has(`net:${e.src.net_h}`)) from.set(`net:${e.src.net_h}`, e);
        const n = attributableAsn(e);
        if (n !== undefined && !from.has(`asn:${n}`)) from.set(`asn:${n}`, e);
      }
      for (const x of wa.filter(outside)) {
        const n = attributableAsn(x);
        const byNet = x.src.net_h === undefined ? undefined : from.get(`net:${x.src.net_h}`);
        const y = byNet ?? (n === undefined ? undefined : from.get(`asn:${n}`));
        if (y !== undefined) {
          const fields = ["time", "src.ip_class", byNet !== undefined ? "src.net_h" : "src.asn"];
          return confirmed([cite(x, fields), cite(y, fields)]);
        }
      }
    }
  }
  return undecidable("NOT_COVERED");
}
