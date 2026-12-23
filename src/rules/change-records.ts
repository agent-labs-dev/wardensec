import type { EvidenceRecord, Finding } from "../model/index.js";

// A change record is what the tick read of one principal or bucket after a write named it (run/tick-records.ts):
// thinner than the sweep's record, so only the rules written for it may file on it. V-009 judges a role's trust
// document alone, which GetRole returns whole; V-010 says in its note what the record lacks; V-015 reads the same bucket
// reads the sweep makes.

export const CHANGE_RECORD_MARK = "change_record";

export const CHANGE_RECORD_RULES: ReadonlySet<string> = new Set(["V-009", "V-010", "V-015"]);

export function isChangeRecord(r: Pick<EvidenceRecord, "source">): boolean {
  return r.source.request[CHANGE_RECORD_MARK] === true;
}

export function admitsChangeRecords(
  f: Pick<Finding, "rule_id" | "evidence">,
  byEid: (eid: string) => Pick<EvidenceRecord, "source"> | undefined,
): boolean {
  if (CHANGE_RECORD_RULES.has(f.rule_id)) return true;
  return !f.evidence.some((e) => {
    const r = byEid(e.ref);
    return r !== undefined && isChangeRecord(r);
  });
}
