import { familyOf } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import type { Finding } from "../../model/finding.js";
import type { Eid, KeyedHash } from "../../model/primitives.js";
import { cite as citeRecord } from "../../rules/build.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, principalOf, rejected, undecidable } from "./common.js";

// `escalates`: `via` is a successful identity or key write on the principal, and the principal's privilege tier now is
// above its tier in the baseline.

const RULE = "V-041";
// Broadest first, as rules/iam/privilege.ts PRIVILEGE_TIERS orders them; the two undecided tiers are left out.
export const RANKED = ["admin", "funds", "privesc", "data", "scoped"] as const;
const WRITES: ReadonlySet<string> = new Set(["identity", "key"]);
const IAM_KINDS = ["iam.user", "iam.role"] as const;

/** A principal's IAM user or role record, by its keyed ARN. */
export function recordOf(principal: KeyedHash, store: EvidenceStore): EvidenceRecord | undefined {
  for (const kind of IAM_KINDS) {
    for (const eid of store.byKind.get(kind) ?? []) {
      const r = store.evidence.get(eid);
      const m = r?.material;
      if (m !== undefined && m !== null && typeof m === "object" && !Array.isArray(m) && m.Arn_h === principal) {
        return r;
      }
    }
  }
  return undefined;
}

/** The privilege tier V-041 gave a record, as its rank in RANKED (0 is broadest), or undefined. */
export function tierOf(findings: Iterable<Finding>, eid: Eid): number | undefined {
  for (const f of findings) {
    if (f.rule_id !== RULE || !f.evidence.some((c) => c.ref === eid)) continue;
    const t = f.facts.privilege;
    const rank = typeof t === "string" ? RANKED.indexOf(t as (typeof RANKED)[number]) : -1;
    if (rank >= 0) return rank;
  }
  return undefined;
}

export function checkEscalates(c: ClaimOf<"escalates">, store: EvidenceStore): CheckResult {
  const p = principalOf(c.principal, store);
  if (!p.ok) return p.result;
  const v = eventOf(c.via, store);
  if (!v.ok) return v.result;
  const via = v.v;
  const fam = familyOf(via.event_source, via.event_name);
  const onIt = via.resources.some((r) => r.arn_h === p.v);
  if (via.error_code !== undefined || fam === undefined || !WRITES.has(fam) || !onIt) return rejected("MISMATCH");
  const record = recordOf(p.v, store);
  if (record === undefined) return undecidable("BASELINE_ABSENT");
  const now = tierOf(store.findings.values(), record.eid);
  const before = tierOf(store.history.baseline, record.eid);
  if (now === undefined || before === undefined) return undecidable("BASELINE_ABSENT");
  const cites = [cite(via, ["event_name", "resources"]), citeRecord(record, ["material.Arn_h"])];
  return now < before ? confirmed(cites) : rejected("MISMATCH", cites);
}
