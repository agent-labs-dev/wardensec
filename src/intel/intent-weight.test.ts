import { expect, it } from "vitest";
import type { EventRecord } from "../model/event.js";
import { loadRuleFixture, runFixture } from "../rules/fixtures.js";
import { V052 } from "../rules/index.js";
import { intentWeight, intentWeightsByPrincipal } from "./cases.js";

it("weights only a nearby finding on the same principal and account", () => {
  const fixture = loadRuleFixture(V052.fixtures.positive[0] as string);
  const result = runFixture(V052, fixture);
  const source = fixture.input.events[0] as EventRecord;
  const peer: EventRecord = {
    ...source,
    tid: "t/00000005-1234-4abc-8def-0123456789ab",
    time: "2026-09-08T05:14:55.000Z",
  };
  const signal = result.findings.find((f) => f.facts.rising_intent_ids === true);
  if (signal === undefined || signal.evidence[0] === undefined) throw new Error("missing signal fixture");
  const other = { ...signal, rule_id: "V-003", evidence: [{ ...signal.evidence[0], ref: peer.tid }] };
  const weight = (event: EventRecord, findings = result.findings) => {
    const events = new Map([...fixture.input.events, event].map((e) => [e.tid, e]));
    return intentWeight(other, events, intentWeightsByPrincipal(findings, events));
  };

  expect(weight(peer)).toBe(2);
  expect(weight(peer, [{ ...signal, facts: { ...signal.facts, rising_intent_ids: false } }])).toBe(1);
  expect(weight(peer, [{ ...signal, state: "SUPPRESSED" }])).toBe(0);
  expect(weight({ ...peer, time: "2026-09-08T05:15:13.000Z" })).toBe(0);
  expect(weight({ ...peer, account: "111122223333" })).toBe(0);
  expect(weight({ ...peer, principal: { ...peer.principal, arn_h: "a".repeat(32) } })).toBe(0);
});
