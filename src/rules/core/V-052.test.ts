import { expect, it } from "vitest";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { V052 } from "./V-052.js";

const fixture = loadRuleFixture(V052.fixtures.positive[0] as string);
const source = fixture.input.events[0];

function series(marks: readonly (readonly [number, number, string?])[]): boolean {
  if (source === undefined) throw new Error("missing fixture event");
  const events = marks.map(([id, seconds, principal], i) => ({
    ...source,
    tid: `t/0000000${i}-1234-4abc-8def-0123456789ab`,
    time: new Date(Date.parse(source.time) + seconds * 1000).toISOString(),
    principal: { ...source.principal, arn_h: principal ?? source.principal.arn_h },
    request: { intent_id_name: id },
  }));
  const result = runFixture(V052, { ...fixture, input: { ...fixture.input, events } });
  expect(result.engine.errors).toEqual([]);
  expect(result.engine.rejected).toEqual([]);
  return result.findings.some((f) => f.facts.rising_intent_ids === true);
}

it("finds an ascending series despite repeats and interleaving", () => {
  expect(
    series([
      [7, 0],
      [2, 1],
      [10, 4],
      [3, 5],
      [3, 6],
      [4, 7],
    ]),
  ).toBe(true);
});

it("requires distinct identifiers, separate times and one principal within five minutes", () => {
  expect(
    series([
      [4, 0],
      [3, 1],
      [2, 2],
    ]),
  ).toBe(false);
  expect(
    series([
      [1, 0],
      [2, 0],
      [3, 2],
    ]),
  ).toBe(false);
  expect(
    series([
      [1, 0],
      [2, 50],
      [3, 301],
    ]),
  ).toBe(false);
  expect(
    series([
      [1, 0],
      [2, 1, "a".repeat(32)],
      [3, 2],
    ]),
  ).toBe(false);
});

function simultaneousMarkers(distinctSessions: boolean) {
  if (source === undefined) throw new Error("missing fixture event");
  return [1, 2, 3].map((id) => ({
    ...source,
    tid: `t/0000000${id}-1234-4abc-8def-0123456789ab`,
    time: new Date(Date.parse(source.time) + id * 1000).toISOString(),
    principal: {
      ...source.principal,
      type: "AssumedRole" as const,
      arn_h: distinctSessions ? String(id).repeat(32) : source.principal.arn_h,
      session_issuer_h: "a".repeat(32),
    },
    request: { intent_id_name: 700, intent_id_session: id },
  }));
}

it("finds a rising session series alongside a constant resource marker", () => {
  const events = simultaneousMarkers(false);
  const { findings } = runFixture(V052, { ...fixture, input: { ...fixture.input, events } });
  expect(findings.some((f) => f.facts.rising_intent_ids === true)).toBe(true);
});

it("cites the ordered observations proving a rise across sessions of one issuer", () => {
  const events = simultaneousMarkers(true).map((event) => ({
    ...event,
    request: { intent_id_session: event.request.intent_id_session },
  }));
  const { findings, engine } = runFixture(V052, { ...fixture, input: { ...fixture.input, events } });
  expect(engine.rejected).toEqual([]);
  const rising = findings.filter((f) => f.facts.rising_intent_ids === true);
  expect(rising).toHaveLength(3);
  for (const finding of rising) {
    expect(finding.evidence.map((c) => c.ref)).toEqual(events.map((e) => e.tid));
    for (const cite of finding.evidence) {
      expect(cite.fields).toEqual(
        expect.arrayContaining(["time", "principal.arn_h", "principal.session_issuer_h", "request.intent_id_session"]),
      );
    }
  }
});

it("reserves all three witness calls inside the 25-citation cap", () => {
  const events = Array.from({ length: 30 }, (_, i) => {
    const event = simultaneousMarkers(false)[0];
    if (event === undefined) throw new Error("missing fixture event");
    return {
      ...event,
      tid: `t/${String(i).padStart(8, "0")}-1234-4abc-8def-0123456789ab`,
      time: new Date(Date.parse(event.time) + i * 1000).toISOString(),
      request: { intent_id_session: Math.min(3, i + 1) },
    };
  });
  const { findings, engine } = runFixture(V052, { ...fixture, input: { ...fixture.input, events } });
  expect(engine.rejected).toEqual([]);
  const evidence = findings.find((f) => f.facts.rising_intent_ids === true)?.evidence;
  expect(evidence).toHaveLength(25);
  expect(evidence?.slice(0, 3).map((c) => c.ref)).toEqual([events[0]?.tid, events[1]?.tid, events[29]?.tid]);
});
