import { describe, expect, it } from "vitest";
import { LOG_EVENTS, type LogEvent } from "./events.js";
import { isReservedEvent, QUOTA_FIRST, QUOTA_LAST, RUN_LOG_CAP_BYTES, RunLogBuffer } from "./runlog.js";

// The run log buffer (closes AB M11): per event name it keeps the first 20 and the last 5 lines and counts the rest;
// reserved events are never dropped by the quota; `dropped` per event is exact.

const TIME = "2026-10-05T10:00:00.000Z";

function line(event: string, n: number, level = "info", pad = 0): string {
  return JSON.stringify({
    level,
    time: TIME,
    service: "wardensec",
    n,
    ...(pad > 0 ? { pad: "x".repeat(pad) } : {}),
    msg: event,
  });
}

function feed(buf: RunLogBuffer, event: string, count: number, from = 1): string[] {
  const written: string[] = [];
  for (let i = from; i < from + count; i += 1) {
    const l = line(event, i);
    written.push(l);
    buf.write(`${l}\n`);
  }
  return written;
}

const numbers = (lines: readonly string[], event: string): number[] =>
  lines
    .map((l) => JSON.parse(l) as { msg: string; n: number })
    .filter((r) => r.msg === event)
    .map((r) => r.n);

// A small deterministic generator, so the property cases are the same on every run.
function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

describe("the quota", () => {
  it("is the design's: first 20, last 5, 2 MiB", () => {
    expect(QUOTA_FIRST).toBe(20);
    expect(QUOTA_LAST).toBe(5);
    expect(RUN_LOG_CAP_BYTES).toBe(2 * 1024 * 1024);
  });

  it("keeps the first 20 and the last 5 lines of an event and counts the rest", () => {
    const buf = new RunLogBuffer();
    feed(buf, "collect.item.rejected", 4_812);
    const snap = buf.snapshot();
    const kept = numbers(snap.lines, "collect.item.rejected");
    expect(kept).toEqual([...Array.from({ length: 20 }, (_, i) => i + 1), 4_808, 4_809, 4_810, 4_811, 4_812]);
    expect(snap.dropped).toEqual({ "collect.item.rejected": 4_812 - 25 });
  });

  it("drops nothing at exactly 25 lines, and the 21st line first at 26", () => {
    const buf = new RunLogBuffer();
    feed(buf, "collect.api.failed", 25);
    expect(buf.snapshot().dropped).toEqual({});
    expect(numbers(buf.snapshot().lines, "collect.api.failed")).toHaveLength(25);
    feed(buf, "collect.api.failed", 1, 26);
    const after = numbers(buf.snapshot().lines, "collect.api.failed");
    expect(after).not.toContain(21);
    expect(after).toContain(26);
    expect(buf.snapshot().dropped).toEqual({ "collect.api.failed": 1 });
  });

  it("keeps each line byte for byte: it is a tee of the logger's redacted output", () => {
    const buf = new RunLogBuffer();
    const written = feed(buf, "normalise.totals", 3);
    expect(buf.snapshot().lines).toEqual(written);
  });

  it("keeps lines in the order they arrived, across events", () => {
    const buf = new RunLogBuffer();
    const order: string[] = [];
    const events = ["collect.totals", "run.step.finished", "collect.item.rejected"] as const;
    for (let i = 1; i <= 60; i += 1) {
      const event = events[i % 3] as LogEvent;
      const l = line(event, i);
      buf.write(`${l}\n`);
      order.push(l);
    }
    const kept = buf.snapshot().lines;
    const positions = kept.map((l) => order.indexOf(l));
    expect(positions.every((p) => p >= 0)).toBe(true);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
  });

  it("splits a chunk that holds several lines, and ignores blank lines", () => {
    const buf = new RunLogBuffer();
    buf.write(`${line("diff.totals", 1)}\n\n${line("diff.totals", 2)}\n`);
    expect(numbers(buf.snapshot().lines, "diff.totals")).toEqual([1, 2]);
  });
});

describe("reserved events", () => {
  const RESERVED: readonly LogEvent[] = [
    "run.step.finished",
    "run.summary",
    "run.tick.skipped",
    "persist.finished",
    "persist.step.failed",
    "telemetry.written",
    "analytics.step",
    "export.rendered",
    "died.found",
    "stdout.foreign",
  ];

  it("are the design's set: run.*, persist.*, telemetry.*, analytics.*, export.*, died.found, stdout.foreign", () => {
    for (const e of RESERVED) expect(isReservedEvent(e), e).toBe(true);
    const others = LOG_EVENTS.filter(
      (e) => !/^(run|persist|telemetry|analytics|export)\./.test(e) && e !== "died.found" && e !== "stdout.foreign",
    );
    expect(others.length).toBeGreaterThan(100);
    for (const e of others) expect(isReservedEvent(e), e).toBe(false);
    // A prefix is matched at a dot, never as a bare prefix of a longer word.
    expect(isReservedEvent("runner.x")).toBe(false);
  });

  it("are never dropped by the quota", () => {
    const buf = new RunLogBuffer();
    for (const e of RESERVED) feed(buf, e, 300);
    const snap = buf.snapshot();
    expect(snap.dropped).toEqual({});
    for (const e of RESERVED) expect(numbers(snap.lines, e)).toHaveLength(300);
  });
});

describe("dropped per event is exact", () => {
  it("for random counts over many events", () => {
    const rand = lcg(7);
    const events = LOG_EVENTS.slice(0, 80);
    const sent = new Map<LogEvent, number>();
    const buf = new RunLogBuffer();
    for (let i = 0; i < 20_000; i += 1) {
      const e = events[Math.floor(rand() * events.length)] as LogEvent;
      const n = (sent.get(e) ?? 0) + 1;
      sent.set(e, n);
      buf.write(`${line(e, n)}\n`);
    }
    const snap = buf.snapshot();
    for (const [e, n] of sent) {
      const kept = numbers(snap.lines, e).length;
      const expected = isReservedEvent(e) ? 0 : Math.max(0, n - 25);
      expect(snap.dropped[e] ?? 0, e).toBe(expected);
      expect(kept + (snap.dropped[e] ?? 0), e).toBe(n);
    }
    expect(snap.bytes).toBe(snap.lines.reduce((s, l) => s + Buffer.byteLength(l, "utf8") + 1, 0));
  });
});

describe("debug lines", () => {
  it("are never written into the run log, and never counted", () => {
    const buf = new RunLogBuffer();
    buf.write(`${line("collect.totals", 1, "debug")}\n`);
    buf.write(`${JSON.stringify({ level: 20, time: TIME, msg: "collect.totals" })}\n`);
    buf.write(`${line("collect.totals", 2, "trace")}\n`);
    buf.write(`${line("collect.totals", 3, "info")}\n`);
    const snap = buf.snapshot();
    expect(numbers(snap.lines, "collect.totals")).toEqual([3]);
    expect(snap.dropped).toEqual({});
  });
});

describe("a line that names no catalog event", () => {
  it("is kept under log.event.refused, with that event's quota", () => {
    const buf = new RunLogBuffer();
    for (let i = 0; i < 30; i += 1) buf.write(i % 2 === 0 ? "not json at all\n" : `${line("no.such.event", i)}\n`);
    const snap = buf.snapshot();
    expect(snap.lines).toHaveLength(25);
    expect(snap.dropped).toEqual({ "log.event.refused": 5 });
  });
});

describe("the 2 MiB cap", () => {
  it("holds under a flood of a reserved event, and the run's own lines that follow are still kept", () => {
    const buf = new RunLogBuffer();
    feed(buf, "run.step.finished", 10);
    let flood = 0;
    for (let i = 1; i <= 30_000; i += 1) {
      buf.write(`${line("stdout.foreign", i, "warn", 200)}\n`);
      flood += 1;
    }
    feed(buf, "run.summary", 1);
    const snap = buf.snapshot();
    expect(snap.bytes).toBeLessThanOrEqual(RUN_LOG_CAP_BYTES);
    // The flood alone gives way; the run's own lines are all there.
    expect(numbers(snap.lines, "run.step.finished")).toHaveLength(10);
    expect(numbers(snap.lines, "run.summary")).toEqual([1]);
    const foreign = numbers(snap.lines, "stdout.foreign");
    expect(foreign.slice(0, 20)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    expect(foreign.at(-1)).toBe(30_000);
    expect(foreign.length + (snap.dropped["stdout.foreign"] ?? 0)).toBe(flood);
    expect(snap.dropped["run.step.finished"]).toBeUndefined();
  });

  it("drops a single line larger than the cap and counts it", () => {
    const buf = new RunLogBuffer({ capBytes: 1_000 });
    buf.write(`${line("collect.totals", 1, "info", 2_000)}\n`);
    feed(buf, "collect.totals", 1, 2);
    const snap = buf.snapshot();
    expect(numbers(snap.lines, "collect.totals")).toEqual([2]);
    expect(snap.dropped).toEqual({ "collect.totals": 1 });
    expect(snap.bytes).toBeLessThanOrEqual(1_000);
  });

  it("gives way at the event holding the most bytes, keeping its first 20", () => {
    const buf = new RunLogBuffer({ capBytes: 40_000 });
    for (let i = 1; i <= 400; i += 1) buf.write(`${line("persist.finished", i, "info", 150)}\n`);
    feed(buf, "collect.totals", 5);
    const snap = buf.snapshot();
    expect(snap.bytes).toBeLessThanOrEqual(40_000);
    expect(numbers(snap.lines, "collect.totals")).toEqual([1, 2, 3, 4, 5]);
    const persisted = numbers(snap.lines, "persist.finished");
    expect(persisted.slice(0, 20)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    expect(persisted.length + (snap.dropped["persist.finished"] ?? 0)).toBe(400);
  });
});
