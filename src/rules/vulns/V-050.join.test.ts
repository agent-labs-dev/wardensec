import { describe, expect, it } from "vitest";
import { knowledgeStates, type ResourceReads } from "../../vulns/knowledge.js";
import { resolve } from "../../vulns/match/resolve.js";
import { buildReceipts, tally } from "../../vulns/receipts.js";
import { blindRowOfKnowledge, blindRowOfResolution, cellViews } from "../../vulns/view-build.js";
import { ACCOUNT, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { imageRecord, instanceRecord, keyed, packageRecord, vulnInput } from "../__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES, V050 } from "./V-050.js";

// V-050 through the real knowledge states (src/vulns/knowledge.ts), the real resolution of a lost match and the real
// receipts' cells: the reads a run makes become rows by code, and the rows become one finding per group. The run's
// clock is 2026-09-08T06:00:00Z.

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V050], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const reads = (resource: string, over: Partial<ResourceReads> = {}): ResourceReads => ({
  resource,
  kind: "instance",
  region_read: true,
  ...over,
});

describe("V-050 joins", () => {
  it("instances whose scanner is off, read through the knowledge states, are one finding with the count", () => {
    const recs = [instanceRecord("i-0aaa0000000000001"), instanceRecord("i-0aaa0000000000002")];
    const states = knowledgeStates(
      recs.map((_, i) => reads(`i-${i}`, { scanners: [{ source: "inspector", read: "off" }] })),
    );
    const rows = states.map((k, i) => blindRowOfKnowledge(k, (recs[i] as (typeof recs)[number]).eid, false));
    expect(rows.map((r) => r?.row)).toEqual(["none", "none"]);
    const out = run(vulnInput(recs, { blind: rows.flatMap((r) => (r === null ? [] : [r])) }));
    expect(out.findings.map((f) => [f.facts.check, f.facts.option, f.facts.resources])).toEqual([
      [CODES.notEnabled, "ec2", 2],
    ]);
  });

  it("a read that failed is V-025's, not a blind spot: no row, no finding", () => {
    const k = knowledgeStates([reads("i-1", { scanners: [{ source: "inspector", read: "denied" }] })])[0];
    expect(k?.reason).toBe("access_denied");
    expect(blindRowOfKnowledge(k as NonNullable<typeof k>, instanceRecord().eid, false)?.row).toBe("none");
    const out = run(
      vulnInput([instanceRecord()], {
        blind: [blindRowOfKnowledge(k as NonNullable<typeof k>, instanceRecord().eid, false) as never],
      }),
    );
    expect(out.findings).toEqual([]);
  });

  it("a resource Inspector reports as unmanaged and one with no SSM agent group together", () => {
    const a = instanceRecord("i-0bbb0000000000001");
    const b = instanceRecord("i-0bbb0000000000002");
    const states = knowledgeStates([
      reads("i-a", { scanners: [{ source: "inspector", read: "complete", status: "UNMANAGED_EC2_INSTANCE" }] }),
      reads("i-b", { ssm: { read: "unmanaged" } }),
    ]);
    const rows = [
      blindRowOfKnowledge(states[0] as never, a.eid, false),
      blindRowOfKnowledge(states[1] as never, b.eid, false),
    ];
    const out = run(vulnInput([a, b], { blind: rows as never }));
    expect(out.findings.map((f) => [f.facts.check, f.facts.resources])).toEqual([[CODES.unmanaged, 2]]);
  });

  it("an image from a registry nothing scans, through the real registry class of its record", () => {
    const own = imageRecord({ registry_class: "ecr_private" });
    const k = knowledgeStates([reads("img", { kind: "image", registry_scanning: false })])[0];
    const out = run(vulnInput([own], { blind: [blindRowOfKnowledge(k as never, own.eid, false) as never] }));
    expect(out.findings.map((f) => [f.facts.check, f.facts.option])).toEqual([[CODES.ecrOff, "ecr_private"]]);
  });

  it("a match whose coverage lapsed is kept open and reported once", () => {
    const a = instanceRecord("i-0ccc0000000000001");
    const r = resolve(
      { raised_by: "scanner", last_seen_at: "2026-08-20T00:00:00Z" } as never,
      { matched: false, sight: "none", scanner: { status: "CLOSED", closure: "lapsed", covered: false } } as never,
    );
    const row = blindRowOfResolution(r, a.eid, { fix_now: true, reach: false });
    expect(row).toMatchObject({ row: "lost" });
    const out = run(vulnInput([a], { blind: [row as never] }));
    expect(out.findings.map((f) => [f.facts.check, f.severity.assigned, f.facts.fix_now])).toEqual([
      [CODES.lost, "medium", 1],
    ]);
  });

  it("the receipts' oldest scan makes a stale inventory finding on a record of the same scope", () => {
    const a = instanceRecord("i-0ddd0000000000001");
    const doc = buildReceipts({
      run_id: RUN_ID,
      entries: [
        {
          source: "ssm",
          scope: { account: ACCOUNT, region: REGION },
          state: "read",
          read_complete: true,
          ...tally([]),
          resources_seen: 1,
          oldest_scan: "2026-08-20T00:00:00Z",
        },
      ],
      watermark: { feed_seq: null, head_sha256: null, delegation_serial: null, baseline_release: null },
      keyed,
    });
    const cells = cellViews(doc);
    expect(cells[0]).toMatchObject({ cell: "vuln.ssm", oldest_scan: "2026-08-20T00:00:00Z" });
    // A package record of the scope stands for the capture; the finding is low and states the source.
    const pkg = packageRecord({ resource: "i-0ddd0000000000009" });
    const out = run(vulnInput([a, pkg], { cells, blind: [] }));
    expect(out.findings.map((f) => [f.facts.check, f.facts.option, f.severity.assigned])).toEqual([
      [CODES.stale, "ssm", "low"],
    ]);
    // A fresh capture raises nothing.
    const fresh = cellViews({
      ...doc,
      receipts: doc.receipts.map((r) => ({ ...r, oldest_scan: "2026-09-07T00:00:00Z" })),
    });
    expect(run(vulnInput([a, pkg], { cells: fresh, blind: [] })).findings).toEqual([]);
  });
});
