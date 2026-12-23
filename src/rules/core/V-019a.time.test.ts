import { describe, expect, it } from "vitest";
import type { EvidenceRecord } from "../../model/index.js";
import { ACCOUNT, baseInput, event, NOW, RUN_ID, receipt } from "../__fixtures__/estate.js";
import { flowInboundRecord } from "../__fixtures__/flow.js";
import { instanceRecord, probeFindingRecord, securityGroupRecord } from "../__fixtures__/V-014b.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V014B } from "../posture/V-014b.js";
import { V019A } from "./V-019a.js";

const at = (minutes: number) => new Date(Date.parse(NOW) - minutes * 60_000).toISOString();
const runInfo = { run_id: RUN_ID, hub_account: ACCOUNT, event_window: { from: at(24 * 60), to: NOW } };
const root = (name: string, first: number, last: number) =>
  probeFindingRecord(name, "web", {
    type: "Policy:IAMUser/RootCredentialUsage",
    firstSeen: at(first),
    lastSeen: at(last),
  });
function run(evidence: EvidenceRecord[], events = [event({ time: at(30), type: "Root" })]) {
  const input = RuleCtxInput.parse(baseInput({ evidence, events, run: runInfo }));
  const out = runEngine([V019A], buildRuleCtx(input), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}
const summary = (evidence: EvidenceRecord[]) => run(evidence).find((f) => f.facts.code === "PARITY_SUMMARY")?.facts;

describe("native activity and sensor time overlap", () => {
  it("counts old provider root activity as backlog without matching or missing today's root calls", () => {
    expect(summary([root("old", 14 * 24 * 60, 14 * 24 * 60)])).toMatchObject({ backlog: 1, matched: 0, unmatched: 0 });
    expect(summary([root("old", 14 * 24 * 60, 14 * 24 * 60), root("current", 45, 20)])).toMatchObject({
      guardduty_findings: 2,
      backlog: 1,
      matched: 1,
      unmatched: 0,
    });
  });

  it("does not match an event outside the provider activity interval", () => {
    expect(summary([root("later", 10, 5)])).toMatchObject({ matched: 0, unmatched: 1, backlog: 0 });
  });

  it("uses the native region's actual read interval instead of another region's wider window", () => {
    const native = root("older-than-scope", 45, 20);
    const input = RuleCtxInput.parse(
      baseInput({
        evidence: [native],
        events: [event({ time: at(30), type: "Root" })],
        run: { ...runInfo, event_windows: [{ account: ACCOUNT, region: native.source.region, from: at(5), to: NOW }] },
      }),
    );
    const out = runEngine([V019A], buildRuleCtx(input), "detect");
    expect(out.findings.find((f) => f.facts.code === "PARITY_SUMMARY")?.facts).toMatchObject({
      backlog: 1,
      matched: 0,
      unmatched: 0,
    });
  });

  it("does not use a recent record rewrite as native activity", () => {
    const unknown = { ...root("unknown", 45, 20), volatile: { UpdatedAt: at(1) } };
    expect(summary([unknown])).toMatchObject({ activity_unknown: 1, matched: 0, unmatched: 0 });
  });

  it("counts stale probes apart from current flow parity", () => {
    const evidence = [
      instanceRecord("web", { interfaces: ["web"] }),
      probeFindingRecord("old", "web", { firstSeen: at(14 * 24 * 60), lastSeen: at(14 * 24 * 60) }),
      flowInboundRecord("web", 22, "ACCEPT"),
    ];
    const input = RuleCtxInput.parse(
      baseInput({ evidence, run: runInfo, receipts: [...(baseInput().receipts ?? []), receipt("flowlogs")] }),
    );
    const out = runEngine([V019A], buildRuleCtx(input), "detect");
    expect(out.rejected).toEqual([]);
    expect(out.findings.find((f) => f.facts.code === "PARITY_SUMMARY")?.facts).toMatchObject({
      backlog: 1,
      matched: 0,
      unmatched: 0,
    });
  });

  it("keeps current exposure and flow observations while separating stale probe context", () => {
    const input = RuleCtxInput.parse(
      baseInput({
        run: runInfo,
        receipts: [...(baseInput().receipts ?? []), receipt("flowlogs")],
        evidence: [
          instanceRecord("web", { publicAddress: true, interfaces: ["web"], groups: ["web"] }),
          securityGroupRecord("web", [{ from: 22, v4: true }]),
          probeFindingRecord("old", "web", { firstSeen: at(14 * 24 * 60), lastSeen: at(14 * 24 * 60) }),
          flowInboundRecord("web", 22, "ACCEPT", { flows: 3 }),
        ],
      }),
    );
    const out = runEngine([V014B], buildRuleCtx(input), "detect");
    expect(out.rejected).toEqual([]);
    expect(out.findings[0]?.facts).toMatchObject({ probe_backlog: 1, used: true, used_flows: 3 });
    expect(out.findings[0]?.facts.probe_findings).toBeUndefined();
  });
});
