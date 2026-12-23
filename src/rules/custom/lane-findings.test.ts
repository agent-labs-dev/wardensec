import { describe, expect, it } from "vitest";
import { withFindingHasher } from "../../fieldpolicy/finding-value.js";
import type { EventRecord } from "../../model/event.js";
import type { LaneCustomHit } from "../../model/lane-custom-hits.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { protectedInputs } from "../__fixtures__/finding-admission.js";
import { historyOf } from "../engine.js";
import { role, rule } from "./__fixtures__/estate.js";
import { GROUP_CPU_MS } from "./cost.js";
import type { CustomEntry } from "./engine.js";
import { CUSTOM_LANE_NEW_FINDINGS, customLaneFindings, laneHitFingerprint } from "./lane-findings.js";
import { streamAnswers } from "./stream-events.js";
import type { Wdc1Rule } from "./types.js";

// The lane's hits of a customer event rule become CR- findings only under the effective rule and only citing an event
// the run holds; anything else is UNOBSERVED or posts nothing, never clean.

const HUB = "123456789012";
const BY = "a".repeat(64);
const MINT: Wdc1Rule = rule(
  { over: "event", calls: ["iam.amazonaws.com|CreateAccessKey"], where: { eq: ["failed", false] } } as never,
  { id: "CR-007", title: "Access keys minted", severity: "medium" },
);
const ENTRY: CustomEntry = { body: MINT, provenance: "custom", enabled_by: BY, severity: "medium" };
const id = (n: number) => `${String(n).padStart(8, "0")}-0000-4000-8000-${String(n).padStart(12, "0")}`;
const hit = (n: number, over: Partial<LaneCustomHit> = {}): LaneCustomHit => ({
  rule_id: "CR-007",
  rule_version: 1,
  severity: "medium",
  enabled_by: BY,
  event_id: id(n),
  account: HUB,
  region: "us-east-1",
  ...over,
});
const event = (n: number): EventRecord =>
  ({
    tid: `t/${id(n)}`,
    account: HUB,
    region: "us-east-1",
    event_source: "iam.amazonaws.com",
    event_name: "CreateAccessKey",
    principal: { arn_h: "k1:0123456789abcdef", handle: "u/1", type: "IAMUser" },
    request: {},
    resources: [],
  }) as unknown as EventRecord;

const run = (
  hits: LaneCustomHit[],
  events: EventRecord[],
  extra: Partial<Parameters<typeof customLaneFindings>[0]> = {},
) =>
  customLaneFindings({
    lane: { hits, noisy: {}, unread: false },
    entries: [ENTRY],
    events,
    previous: new Set(),
    now: "2026-10-23T00:00:00Z",
    hub_account: HUB,
    ...extra,
  });

describe("lane hits as board findings", () => {
  it("joins signed stream calls to the IAM issuer and reports a missing issuer as unread", () => {
    const body = rule({
      over: "event",
      calls: ["kms.amazonaws.com|Sign"],
      where: { eq: ["read_only", true] },
      principal: { where: { lt: ["CreateDate", 7] } },
    });
    const caller = role(1, { created: "2026-09-07T00:00:00Z" });
    const e = event(1);
    const call = {
      ...e,
      time: "2026-09-08T05:00:00Z",
      event_source: "kms.amazonaws.com",
      event_name: "Sign",
      read_only: true,
      principal: {
        ...e.principal,
        type: "AssumedRole" as const,
        arn_h: "a".repeat(32),
        session_issuer_h: keyedHasher()(`arn:aws:iam::${HUB}:role/app-1`),
      },
    };
    const check = (evidence: (typeof caller)[]) =>
      streamAnswers({
        entries: [{ ...ENTRY, body }],
        events: [call],
        evidence,
        read_calls_on: ["sign"],
        keyed: keyedHasher(),
        baselines: { read: () => "unknown" },
        cpu_us: () => 0,
      });
    expect(check([caller]).hits).toHaveLength(1);
    expect(check([caller]).unread.size).toBe(0);
    expect(check([role(2)]).unread.has(body.id)).toBe(true);
    expect(check([role(1)]).hits).toHaveLength(0);
  });

  it("evaluates a signed rule on a stream call when the lane carries no such input", () => {
    const body = rule({ over: "event", calls: ["kms.amazonaws.com|Sign"], where: { eq: ["read_only", true] } });
    const entries = [{ ...ENTRY, body }];
    const events = [
      {
        ...event(1),
        time: "2026-09-08T05:00:00Z",
        event_source: "kms.amazonaws.com",
        event_name: "Sign",
        read_only: true,
      },
    ];
    const check = (on: boolean, elapsedUs = 0) => {
      let clockReads = 0;
      const stream = streamAnswers({
        entries,
        events,
        evidence: [],
        read_calls_on: on ? ["sign"] : ["object_data"],
        keyed: keyedHasher(),
        baselines: { read: () => "unknown" },
        cpu_us: () => clockReads++ * elapsedUs,
      });
      return run([], events, { entries, lane: { hits: [], noisy: {}, unread: true, stream } });
    };
    expect(check(true).findings).toMatchObject([{ rule_id: body.id, facts: { source: "stream" } }]);
    expect(check(false)).toMatchObject({ findings: [], unobserved: [{ rule_id: body.id, status: "PARTIAL" }] });
    expect(check(true, GROUP_CPU_MS * 1000).findings).toHaveLength(1);
    expect(check(true, GROUP_CPU_MS * 1000 + 1)).toMatchObject({
      findings: [],
      unobserved: [{ rule_id: body.id, status: "PARTIAL" }],
    });
  });
  it.each(protectedInputs)("keeps the signed event rule title out of a stored lane finding", (raw) => {
    const entries = [{ ...ENTRY, body: { ...MINT, title: raw } }];
    const result = withFindingHasher(keyedHasher(), () => run([hit(1), hit(1)], [event(1)], { entries }));
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.title).toMatch(/^wd-withheld-/);
    expect(JSON.stringify(result.findings)).not.toContain(raw);
  });

  it("time a hit by its call, so a call made before the install's watch start is history at INFO", () => {
    const at = { ...event(1), time: "2026-10-22T20:00:00Z" } as EventRecord;
    const [f] = run([hit(1)], [at]).findings;
    expect(f?.facts.last_call_at).toBe("2026-10-22T20:00:00.000Z");
    const before = historyOf(f as NonNullable<typeof f>, "2026-10-22T21:00:00Z");
    expect([before.severity.assigned, before.facts.before_install]).toEqual(["info", true]);
    const after = historyOf(f as NonNullable<typeof f>, "2026-10-22T19:00:00Z");
    expect([after.severity.assigned, after.facts.before_install]).toEqual(["medium", undefined]);
  });

  it("makes a cited hit the rule's CR- finding, once per event", () => {
    const out = run([hit(1), hit(1)], [event(1)]);
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0];
    expect(f?.rule_id).toBe("CR-007");
    expect(f?.mode).toBe("log");
    expect(f?.fingerprint).toBe(laneHitFingerprint("CR-007", 1, `t/${id(1)}`, HUB));
    expect(f?.evidence.map((e) => e.ref)).toEqual([`t/${id(1)}`]);
    expect(f?.facts.custom_enabled_by).toBe(BY);
    expect(out.unobserved).toEqual([]);
  });

  it("keeps finding IDs scoped between runs and refuses unscoped citations when both accounts are present", () => {
    const a = event(1);
    const other = "444455556666";
    const b = { ...a, account: other } as EventRecord;
    const ha = hit(1);
    const hb = hit(1, { account: other });
    const one = run([ha], [a]).findings[0];
    const two = run([hb], [b]).findings[0];
    expect(one?.finding_id).toBeDefined();
    expect(two?.finding_id).toBeDefined();
    expect(one?.finding_id).not.toBe(two?.finding_id);
    const ambiguous = run([ha, hb], [a, b]);
    expect(ambiguous).toMatchObject({ findings: [], uncited: 2 });
    expect(ambiguous.unobserved).toEqual([expect.objectContaining({ status: "PARTIAL" })]);
    // A hit from elsewhere without its own observation cannot hide the real hit.
    expect(run([hb, ha], [a]).findings.map((f) => f.finding_id)).toEqual([one?.finding_id]);
  });

  it("posts nothing for a hit its effective rule does not stand behind", () => {
    const out = run(
      [hit(1, { enabled_by: "b".repeat(64) }), hit(1, { rule_version: 2 }), hit(1, { rule_id: "CR-008" })],
      [event(1)],
    );
    expect(out.findings).toEqual([]);
    expect(out.unbacked).toBe(3);
  });

  it("holds the rule UNOBSERVED when the run does not hold a hit's event", () => {
    const out = run([hit(1), hit(2)], [event(1)]);
    expect(out.findings).toHaveLength(1);
    expect(out.uncited).toBe(1);
    expect(out.unobserved.length).toBeGreaterThan(0);
    expect(new Set(out.unobserved.map((u) => `${u.rule_id} ${u.status}`))).toEqual(new Set(["CR-007 PARTIAL"]));
  });

  it("holds every event rule UNOBSERVED (FAILED) when the hits could not be read", () => {
    const out = run([], [], { lane: { hits: [], noisy: {}, unread: true } });
    expect(out.findings).toEqual([]);
    expect(new Set(out.unobserved.map((u) => `${u.rule_id} ${u.status}`))).toEqual(new Set(["CR-007 FAILED"]));
  });

  it("caps new findings per rule and says CUSTOM_RULE_NOISY with the lane's own excess", () => {
    const n = CUSTOM_LANE_NEW_FINDINGS + 3;
    const hits = Array.from({ length: n }, (_, i) => hit(i + 1));
    const events = Array.from({ length: n }, (_, i) => event(i + 1));
    const out = run(hits, events, { lane: { hits, noisy: { "CR-007": 5 }, unread: false } });
    expect(out.findings).toHaveLength(CUSTOM_LANE_NEW_FINDINGS);
    expect(out.signals).toEqual([
      expect.objectContaining({
        code: "CUSTOM_RULE_NOISY",
        subject: "CR-007",
        facts: expect.objectContaining({ count: 8 }),
      }),
    ]);
  });
});
