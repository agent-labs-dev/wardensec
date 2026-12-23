import { describe, expect, it } from "vitest";
import type { Case as ShownCase } from "../console/model/cases.js";
import type { EvidenceStore } from "../intel/store.js";
import { event } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/index.js";
import { mendedView, type RestartStep, restartStepOf } from "./live-snapshot.js";
import type { PhaseMend } from "./steps/common.js";

// The timeline step a start adds when it closes a window a case held dark: the call, who made it, once.

const START = "t/5e6f7081-92a3-4b4c-8d5e-0000000000a2";
const T = (m: number) => new Date(Date.parse("2026-11-14T04:00:00Z") + m * 60_000).toISOString();

const view = {
  case_id: "c".repeat(64),
  status: "active_attack",
  phase: "blind",
  actors: [],
  timeline: [{ id: "t/1", at: T(9) }],
  evidence: [{ id: "ev/t-one" }],
  could_not_check: [],
  dark: [{ kind: "trail", name: { estate: "trail:1:us-east-1" }, from: T(9), by_case_actor: true, fallback: null }],
} as unknown as ShownCase;

const step: RestartStep = {
  evidence: { id: "ev/t-start", at: T(11), name: "StartLogging" } as unknown as RestartStep["evidence"],
  sentence: ["The call StartLogging started the trail again."],
};

const mend = (start?: string): PhaseMend => ({
  phase: "quiet",
  dark: [],
  gaps: [{ id: "trail:1:us-east-1", from: T(9), to: T(11), ...(start === undefined ? {} : { start }) }],
  held: [],
});

describe("a closed window's start on the case's timeline", () => {
  it("adds the start as a step citing its call, once however often the mend is laid", () => {
    const once = mendedView(view, mend(START), () => step);
    const steps = once.timeline.filter((t) => t.id.startsWith("t/back-"));
    expect(steps).toEqual([
      {
        id: "t/back-5e6f7081-92a3-4b4c-8d5e-0000000000a2",
        at: T(11),
        sentence: step.sentence,
        cites: ["ev/t-start"],
        actor_ids: [],
        proposed_by: "code",
      },
    ]);
    expect(once.evidence.map((e) => e.id)).toEqual(["ev/t-one", "ev/t-start"]);
    const twice = mendedView(once, mend(START), () => step);
    expect(twice.timeline.filter((t) => t.id.startsWith("t/back-"))).toHaveLength(1);
    expect(twice.evidence).toHaveLength(2);
    const cited = mendedView({ ...view, evidence: [...view.evidence, step.evidence] }, mend(START), () => step);
    expect(cited.evidence.map((e) => e.id)).toEqual(["ev/t-one", "ev/t-start"]);
    expect(once.phase).toBe("quiet");
    expect(once.dark).toBeUndefined();
  });

  it("cites the stop whose window the start ended, and no other stop", () => {
    const stops = [
      { id: "ev/t-early", at: T(5), name: "StopLogging" },
      { id: "ev/t-stop", at: T(9), name: "StopLogging" },
      { id: "ev/t-role", at: T(9), name: "CreateRole" },
    ];
    const v = mendedView({ ...view, evidence: stops } as unknown as ShownCase, mend(START), () => step);
    expect(v.timeline.find((t) => t.id.startsWith("t/back-"))?.cites).toEqual(["ev/t-start", "ev/t-stop"]);
  });

  it("adds nothing for a window no start closed, or a start the store does not hold as one", () => {
    expect(mendedView(view, mend(), () => step).timeline).toHaveLength(1);
    expect(mendedView(view, mend(START), () => null).timeline).toHaveLength(1);
    expect(mendedView(view, mend(START)).timeline).toHaveLength(1);
  });

  it("reads the step from a successful StartLogging alone, naming who made it", () => {
    const start = { ...event(), tid: START, event_name: "StartLogging", event_source: "cloudtrail.amazonaws.com" };
    const store = (e: EventRecord) =>
      ({ events: new Map([[START, e]]), evidence: new Map() }) as unknown as EvidenceStore;
    const handles = { expand: () => undefined } as never;
    const s = restartStepOf(START, store(start as EventRecord), handles);
    expect(s?.evidence.name).toBe("StartLogging");
    expect(JSON.stringify(s?.sentence)).toContain("started the trail again");
    expect(JSON.stringify(s?.sentence)).toContain("user-7");
    expect(restartStepOf(START, store({ ...start, error_code: "AccessDenied" } as EventRecord), handles)).toBeNull();
    expect(restartStepOf(START, store({ ...start, event_name: "StopLogging" } as EventRecord), handles)).toBeNull();
    expect(restartStepOf("t/5e6f7081-92a3-4b4c-8d5e-0000000000ff", store(start as EventRecord), handles)).toBeNull();
  });
});

it("keeps sub-minute trail windows precise across installed case refreshes", () => {
  const gap = { id: "trail:1:us-east-1", from: "2026-09-12T09:59:03Z", to: "2026-09-12T09:59:53Z" };
  const phase = { ...mend(), gaps: [gap] };
  const once = mendedView(view, phase);
  const twice = mendedView(once, phase);
  const text = JSON.stringify(twice.could_not_check);
  expect(text).toContain("09:59:03 UTC to 09:59:53 UTC (50 s)");
  expect(text.match(/12 Sep 2026/g)).toHaveLength(1);
  expect(twice.could_not_check).toEqual(once.could_not_check);
  const distinct = mendedView(once, {
    ...phase,
    gaps: [{ ...gap, from: "2026-09-12T09:59:55Z", to: "2026-09-12T09:59:59Z" }],
  });
  expect(JSON.stringify(distinct.could_not_check)).toContain("(4 s)");
});

it("keeps one trail gap per source when refresh narrows a seconds or legacy minute window", () => {
  const gap = { id: "trail:1:us-east-1", from: "2026-09-12T09:59:03Z", to: "2026-09-12T09:59:53Z" };
  const phase = { ...mend(), gaps: [gap] };
  const wide = mendedView(view, {
    ...phase,
    gaps: [{ ...gap, from: "2026-09-12T09:50:00Z", to: "2026-09-12T10:10:00Z" }],
  });
  expect(mendedView(wide, phase).could_not_check).toEqual(wide.could_not_check);
  const once = mendedView(view, phase);
  for (const end of ["53.500", "53.999", "54.000"]) {
    const refresh = { ...gap, to: `2026-09-12T09:59:${end}Z` };
    expect(mendedView(once, { ...phase, gaps: [refresh] }).could_not_check, end).toHaveLength(end === "54.000" ? 2 : 1);
  }
  const jitter = { ...gap, from: "2026-09-12T09:59:04Z" };
  expect(mendedView(once, { ...phase, gaps: [jitter] }).could_not_check).toEqual(once.could_not_check);
  const legacy = {
    ...once,
    could_not_check: once.could_not_check.map((line) =>
      line.map((part) =>
        typeof part === "string"
          ? part.replace("09:59:03 UTC to 09:59:53 UTC (50 s)", "09:59 UTC to 12 Sep 2026, 09:59 UTC")
          : part,
      ),
    ),
  };
  expect(mendedView(legacy, phase).could_not_check).toEqual(legacy.could_not_check);
  expect(mendedView(once, { ...phase, gaps: [{ ...gap, id: "trail:2:us-east-1" }] }).could_not_check).toHaveLength(2);
});

it.each([50, 1800])("refreshes a shared %i second window once while retaining both sources", (seconds) => {
  const start = Date.parse("2026-09-12T09:59:03Z");
  const gaps = ["trail:1:us-east-1", "trail:2:us-east-1"].map((id) => ({
    id,
    from: new Date(start).toISOString(),
    to: new Date(start + seconds * 1000).toISOString(),
  }));
  const phase = { ...mend(), gaps };
  const once = mendedView(view, phase);
  expect(once.could_not_check).toHaveLength(1);
  expect(JSON.stringify(once.could_not_check)).toContain("1 more log source");
  expect(mendedView(once, phase).could_not_check).toEqual(once.could_not_check);
  const next = mendedView(once, { ...phase, gaps: gaps.slice(1) });
  expect(next.could_not_check).toEqual(once.could_not_check);
  expect(
    mendedView(once, { ...phase, gaps: gaps.map((g) => ({ ...g, id: "trail:3:us-east-1" })) }).could_not_check,
  ).toHaveLength(2);
});
