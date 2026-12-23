import { describe, expect, it } from "vitest";
import type { EvidenceRecord } from "../../model/index.js";
import { baseInput, NOW } from "../__fixtures__/estate.js";
import { INTRUDER_H, request, runWithManagers } from "../__fixtures__/V-029.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES, V029 } from "./V-029.js";

// A group of audit rows is history only when its latest row's last request was made before the install's watch start,
// over every row of the group: the citations stop at a bound, and a later row past it still makes the group judged.

const at = (min: number): string => new Date(Date.parse(NOW) + min * 60_000).toISOString();
const WATCH = at(-120);

// Rows by one identity writing role bindings in many namespaces: one group, more rows than it cites.
function rows(lastOfUncited: string): EvidenceRecord[] {
  const all = Array.from({ length: 30 }, (_x, i) =>
    request("eksaudit.rbac_write", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "rolebindings",
      namespace: `team-${i}`,
    }),
  ).sort((a, b) => (a.eid < b.eid ? -1 : 1));
  return all.map((r, i) => ({
    ...r,
    volatile: { ...r.volatile, first: at(-600), last: i === all.length - 1 ? lastOfUncited : at(-300) },
  }));
}

function rbac(evidence: EvidenceRecord[]) {
  const run = { ...runWithManagers(), watching_since: WATCH };
  const out = runEngine([V029], buildRuleCtx(RuleCtxInput.parse(baseInput({ run, evidence }))), "detect");
  expect(out.rejected).toEqual([]);
  const found = out.findings.filter((f) => f.facts.code === CODES.RBAC_WRITE_BY_NON_DEPLOYER);
  expect(found).toHaveLength(1);
  return found[0];
}

describe("V-029 history over a group's rows", () => {
  it("judges a group whose cited rows are all before the watch start when an uncited row is after it", () => {
    const evidence = rows(at(-30));
    const f = rbac(evidence);
    const uncited = evidence.at(-1) as EvidenceRecord;
    expect(f?.facts.rows_cited).toBeLessThan(evidence.length);
    expect(f?.evidence.map((c) => c.ref)).not.toContain(uncited.eid);
    expect(f?.facts.last_call_at).toBe(at(-30));
    expect(f?.facts.before_install).toBeUndefined();
    expect(f?.severity.floor).toBe("high");
  });

  it("shows the same group at INFO, as history, when every row's last request was before the watch start", () => {
    const f = rbac(rows(at(-200)));
    expect([f?.severity.floor, f?.severity.ceiling, f?.facts.before_install]).toEqual(["info", "info", true]);
  });
});
