import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { advisory, affect, chainItem, deb, guardDutyRecord, packageRecord, vulnInput } from "../__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V046 } from "./V-046.js";
import { CODES, V047 } from "./V-047.js";

// A vulnerable workload that GuardDuty saw attacked before the install watched: the sign here is history, and what
// still runs is judged by its present state. The cap on the evidence a match keeps never drops its latest activity.

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const kev = advisory({
  id: "USN-6900-1",
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { kev: { added: "2026-08-30", ransomware: false }, refs: [] },
  first_in_feed: "2026-08-30T02:00:00Z",
  affects: [
    affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});
const quiet = advisory({
  id: "USN-6901-1",
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { refs: [] },
  first_in_feed: "2026-08-30T02:00:00Z",
  affects: [
    affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});

// A GuardDuty finding on the workload, created on `day` and last active at `last`.
function gd(n: number, day: string, last: string): EvidenceRecord {
  const id = n.toString(16).padStart(32, "0");
  return guardDutyRecord({
    Id: id,
    Arn: `arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/${id}`,
    CreatedAt: day,
    UpdatedAt: last,
    Service: { EventLastSeen: last },
  });
}

function input(signs: readonly EvidenceRecord[], adv = kev) {
  const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
  const item = chainItem({
    record,
    resource: "i-0aaa1111bbbb2222c",
    component: deb("openssl", "3.0.13-0ubuntu3.1"),
    identity: U,
    advisory: adv,
    input: {
      first_seen_running: "2026-09-01T00:00:00Z",
      graph: { complete: true, internet: ["load_balancer"] },
      evidence: signs.map((r) => ({
        source: "guardduty" as const,
        type: "Backdoor:EC2/C&CActivity.B",
        at: String(r.material.CreatedAt),
        last: String((r.volatile.Service as { EventLastSeen: string }).EventLastSeen),
        ref: r.eid,
      })),
    },
  });
  if (item === undefined) throw new Error("no match");
  return { record, item, evidence: [record, ...signs] };
}

function run(o: ReturnType<typeof input>, watching: string, rules = [V047]) {
  const base = RuleCtxInput.parse(vulnInput(o.evidence, { items: [o.item] }));
  const out = runEngine(rules, buildRuleCtx({ ...base, run: { ...base.run, watching_since: watching } }), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}
const rows = (fs: readonly Finding[]) =>
  fs.map((f) => [f.rule_id, f.facts.check, f.severity.assigned, f.facts.before_install === true]).sort();

describe("V-047 when the sign of an attack here is from before the install watched", () => {
  it("shows the sign as history and still judges the exploited, exposed workload that runs now", () => {
    const o = input([gd(1, "2026-09-05T00:00:00Z", "2026-09-05T01:00:00Z")]);
    expect(o.item.facts).toMatchObject({ exploited: "here", exploited_by_feed: "wild" });
    expect(rows(run(o, "2026-09-07T00:00:00Z"))).toEqual([
      ["V-047", CODES.here, "info", true],
      ["V-047", CODES.exposed, "high", false],
    ]);
    // Watched: the sign here is judged, and is the row.
    expect(rows(run(o, "2026-09-04T00:00:00Z"))).toEqual([["V-047", CODES.here, "high", false]]);
  });

  it("judges by what the feed alone says: an advisory nobody exploits files no V-047 row beside the history", () => {
    const o = input([gd(1, "2026-09-05T00:00:00Z", "2026-09-05T01:00:00Z")], quiet);
    expect(o.item.facts).toMatchObject({ exploited: "here", exploited_by_feed: "none" });
    expect(rows(run(o, "2026-09-07T00:00:00Z"))).toEqual([["V-047", CODES.here, "info", true]]);
    // V-046 still files the vulnerable package itself, ranked by its present state: the sign here ranks it only once
    // watched.
    const v046 = (watching: string) => run(o, watching, [V046]).map((f) => [f.rule_id, f.facts.exploited]);
    expect(v046("2026-09-07T00:00:00Z")).toEqual([["V-046", "none"]]);
    expect(v046("2026-09-04T00:00:00Z")).toEqual([["V-046", "here"]]);
  });

  it("keeps a match's latest activity past the cap on its evidence, so one new sign among old ones is judged", () => {
    const old = Array.from({ length: 8 }, (_, i) => gd(i + 2, "2026-09-02T00:00:00Z", "2026-09-03T00:00:00Z"));
    // The newest sign is found last: a cap that kept the first eight found would drop it.
    const fresh = gd(0xffff, "2026-09-02T00:00:00Z", "2026-09-07T12:00:00Z");
    const o = input([...old, fresh]);
    expect(o.item.facts.here).toHaveLength(8);
    expect(o.item.facts.here).toContain(fresh.eid);
    const here = run(o, "2026-09-07T00:00:00Z").filter((f) => f.facts.check === CODES.here);
    expect(here.map((f) => [f.severity.assigned, f.facts.last_call_at])).toEqual([
      ["high", "2026-09-07T12:00:00.000Z"],
    ]);
  });
});
