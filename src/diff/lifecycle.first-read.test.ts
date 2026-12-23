import { describe, expect, it } from "vitest";
import { Finding, type IsoDateTime } from "../model/index.js";
import { fnd, rcpt } from "./__fixtures__/records.js";
import { diffEvidence } from "./evidence.js";
import { computeLifecycle, type LifecycleInput } from "./lifecycle.js";

// History (a row whose every call was made before the install's watch start) is BASELINE wherever a chain first reads
// it; a row whose latest call was made after the watch start is NEW even on a chain's first run; a row with no call time
// keeps the first run's BASELINE.

const NOW = "2026-09-08T06:00:00Z" as IsoDateTime;
const WATCH = "2026-09-08T04:00:00Z" as IsoDateTime;
const receipts = [rcpt({ collector: "cloudtrail-events", region: "us-west-2", status: "OK" })];
const diff = diffEvidence({ current: [], baseline: [], receipts });

function row(tid: string, facts: Finding["facts"]): Finding {
  const f = fnd("V-012", [{ ref: tid, fields: ["event_name"] }], { mode: "log", first_seen: NOW });
  return { ...f, facts: { ...f.facts, ...facts } };
}

const HISTORY = { last_call_at: "2026-09-08T03:00:00.000Z", before_install: true } as const;
const history = row("t/0b1c9e0a-1234-4abc-8def-0123456789a1", HISTORY);
const judged = row("t/0b1c9e0a-1234-4abc-8def-0123456789a2", { last_call_at: "2026-09-08T05:00:00.000Z" });
const posture = row("t/0b1c9e0a-1234-4abc-8def-0123456789a3", {});

function lifecycle(over: Partial<LifecycleInput> & Pick<LifecycleInput, "current" | "baseline">) {
  const out = computeLifecycle({ now: NOW, diff, receipts, ...over });
  for (const f of out.findings) expect(Finding.safeParse(f).error?.issues ?? []).toEqual([]);
  return new Map(out.findings.map((f) => [f.fingerprint, f.state]));
}

describe("a chain's first run, once the watch start is known", () => {
  it("files a row whose latest call is after the watch start NEW, history and rows with no call time BASELINE", () => {
    const states = lifecycle({ current: [history, judged, posture], baseline: null, watching_since: WATCH });
    expect(states.get(judged.fingerprint)).toBe("NEW");
    expect(states.get(history.fingerprint)).toBe("BASELINE");
    expect(states.get(posture.fingerprint)).toBe("BASELINE");
  });

  it("files every row BASELINE while the watch start is unknown", () => {
    const states = lifecycle({ current: [history, judged, posture], baseline: null });
    expect([...states.values()]).toEqual(["BASELINE", "BASELINE", "BASELINE"]);
  });
});

describe("history first read after a lane-only first tick", () => {
  it("is BASELINE at the first hourly check, and a judged row first read there is NEW", () => {
    // The tick read only the lane's window: its board holds none of the day's rows.
    const tick = computeLifecycle({ now: NOW, diff, receipts, current: [], baseline: null, carry: true });
    expect(tick.findings).toEqual([]);
    const states = lifecycle({ current: [history, judged], baseline: tick.findings, watching_since: WATCH });
    expect(states.get(history.fingerprint)).toBe("BASELINE");
    expect(states.get(judged.fingerprint)).toBe("NEW");
  });

  it("is BASELINE where another profile's board told it as history", () => {
    const announced = new Map([[history.fingerprint, { first_seen: NOW, history: true as const }]]);
    const states = lifecycle({ current: [history], baseline: [], announced, watching_since: WATCH });
    expect(states.get(history.fingerprint)).not.toBe("NEW");
  });
});

describe("the watch start's own instant, and rows turned into history by an upgrade", () => {
  it("files a row whose latest call is exactly the watch start NEW on a chain's first run: it was watched", () => {
    const at = row("t/0b1c9e0a-1234-4abc-8def-0123456789a4", { last_call_at: WATCH });
    const states = lifecycle({ current: [at], baseline: null, watching_since: WATCH });
    expect(states.get(at.fingerprint)).toBe("NEW");
  });

  it("tells nothing when an upgrade turns a judged High row on the board into INFO history: it persists", () => {
    const was = { ...judged, state: "NEW" as const, severity: { ...judged.severity, assigned: "high" as const } };
    const now = {
      ...judged,
      severity: { ...judged.severity, floor: "info" as const, ceiling: "info" as const, assigned: "info" as const },
      facts: { ...judged.facts, before_install: true },
    };
    const out = computeLifecycle({ now: NOW, diff, receipts, current: [now], baseline: [was], watching_since: WATCH });
    expect(out.findings.map((f) => [f.fingerprint, f.state])).toEqual([[judged.fingerprint, "PERSISTING"]]);
    expect(out.counts).toMatchObject({ NEW: 0, CHANGED: 0, REOPENED: 0 });
  });
});
