import type { EventRecord } from "../../model/index.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import { workloadSession } from "../lineage.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, principalOf, rejected, undecidable } from "./common.js";

// `workload_child(creator, workload)`: the creator made the workload (an instance, function, task, service,
// access entry or pod identity association) and handed it an existing role, as the creating record shows (AWS checked
// iam:PassRole).

// The workload's first role session at or after its creation, in store order.
function sessionOf(e: EventRecord, store: EvidenceStore): EventRecord | undefined {
  const f = e.lineage;
  const ids = new Set(f?.workloads_h ?? []);
  if (ids.size === 0) return undefined;
  for (const x of store.events.values()) {
    const n = x.principal.session_name_h;
    if (n === undefined || !ids.has(n) || Date.parse(x.time) < Date.parse(e.time)) continue;
    if (workloadSession(x, f?.workload, f?.passed_h)) return x;
  }
  return undefined;
}

export function checkWorkloadChild(c: ClaimOf<"workload_child">, store: EvidenceStore): CheckResult {
  const creator = principalOf(c.creator, store);
  if (!creator.ok) return creator.result;
  const w = eventOf(c.workload, store);
  if (!w.ok) return w.result;
  const e = w.v;
  const f = e.lineage;
  if (f?.workload === undefined || e.error_code !== undefined || e.principal.arn_h !== creator.v) {
    return rejected("MISMATCH");
  }
  if (e.deployer_via === "iac") return rejected("MISMATCH", [cite(e, ["deployer_via"])]);
  if (f.passed_h === undefined || f.workloads_h === undefined) return undecidable("FIELD_ABSENT");
  const cites = [cite(e, ["event_name", "principal.arn_h", "lineage.passed_h", "lineage.workloads_h"])];
  const s = sessionOf(e, store);
  if (s !== undefined) cites.push(cite(s, ["principal.session_name_h", "time"]));
  return confirmed(cites);
}
