import { describe, expect, it } from "vitest";
import type { TrailEvent } from "./event.js";
import { context, type Ev, event, ROLE, T0, USER } from "./rules/__fixtures__/lane.js";
import { evaluate, type LaneHit } from "./rules/index.js";
import { LaneWindow, WINDOW_CAPS, WINDOW_SPAN_MS, windowKey } from "./window.js";

// (step 3): the carried window. Properties over seeded random streams: the write-once object carries everything the
// rules read, so splitting a stream at any cycle boundary changes no hit; LR-04's lineage burst fires whatever order
// the mints arrive in; the window stays under its ceilings under a flood; a tampered object is refused, never
// half-read.

const MIN = 60_000;

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;

const cycleOf = (i: number): string =>
  `20261020T08${String(i % 60).padStart(2, "0")}00Z-${(0x10000000 + i).toString(16)}`;

// A random stream that exercises every windowed rule: mints along lineages, assumed sessions, launches across regions,
// sign-in failures, reads and region spread.
function stream(seed: number, n: number): Ev[] {
  const r = lcg(seed);
  const users = ["u0", "u1", "u2", "u3"];
  const keys = users.map((u, i) => `AKIA${u.toUpperCase()}${String(i).padStart(14, "0")}`);
  const regions = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-west-2", "eu-central-1"];
  let at = T0;
  const out: Ev[] = [];
  for (let i = 0; i < n; i++) {
    at += Math.floor(r() * 3 * MIN);
    const u = Math.floor(r() * users.length);
    const who = USER(users[u] as string, keys[u]);
    const k = Math.floor(r() * 6);
    const region = pick(r, regions);
    if (k === 0) out.push({ name: "CreateUser", who, rp: { userName: pick(r, users) }, at });
    else if (k === 1) {
      const t = Math.floor(r() * users.length);
      out.push({
        name: "CreateAccessKey",
        who,
        rp: { userName: users[t] },
        re: { accessKey: { accessKeyId: keys[t] } },
        at,
      });
    } else if (k === 2)
      out.push({
        name: "RunInstances",
        source: "ec2.amazonaws.com",
        who,
        region,
        rp: { instanceType: "t3.micro", instancesSet: { items: [{ maxCount: 1 + Math.floor(r() * 8) }] } },
        at,
      });
    else if (k === 3) out.push({ name: "CreateTags", source: "ec2.amazonaws.com", who: ROLE("Builder"), region, at });
    else if (k === 4) out.push({ name: `List${Math.floor(r() * 50)}`, who, readOnly: true, at });
    else
      out.push({
        name: "ConsoleLogin",
        source: "signin.amazonaws.com",
        detailType: "AWS Console Sign In via CloudTrail",
        who,
        re: { ConsoleLogin: "Failure" },
        at,
      });
  }
  return out;
}

function runAll(evs: readonly TrailEvent[], cuts: ReadonlySet<number>, carry: boolean): LaneHit[][] {
  const ctx = context({ networkBaseline: () => "new", bedrockBaseline: () => "new" });
  let w = new LaneWindow();
  const out: LaneHit[][] = [];
  evs.forEach((e, i) => {
    if (cuts.has(i)) {
      const now = Date.parse(evs[i - 1]?.eventTime ?? "") || T0;
      if (carry) {
        const cycle = cycleOf(i);
        const next = LaneWindow.parse(w.serialise(cycle, now), cycle, now);
        if (next === null) throw new Error("window refused its own object");
        w = next;
      } else {
        w.prune(now);
      }
    }
    out.push([...evaluate(e, w, ctx)]);
  });
  return out;
}

describe("the carried window", () => {
  it("changes no hit when a stream is split into cycles at any boundary", () => {
    for (let seed = 1; seed <= 25; seed++) {
      const evs = stream(seed, 120).map(event);
      const r = lcg(seed * 7919);
      const cuts = new Set<number>();
      for (let i = 1; i < evs.length; i++) if (r() < 0.15) cuts.add(i);
      const carried = runAll(evs, cuts, true);
      expect(carried).toEqual(runAll(evs, cuts, false));
      expect(carried.flat().length).toBeGreaterThan(0);
    }
  });

  it("writes the same bytes after a round trip", () => {
    for (let seed = 1; seed <= 20; seed++) {
      const r = lcg(seed);
      const w = new LaneWindow();
      for (let i = 0; i < 300; i++) {
        const at = T0 + Math.floor(r() * 50 * MIN);
        const op = Math.floor(r() * 4);
        if (op === 0) w.link(`user:1:${Math.floor(r() * 40)}`, `user:1:${Math.floor(r() * 40)}`, at);
        else if (op === 1) w.add(`b:${Math.floor(r() * 9)}`, `m${Math.floor(r() * 30)}`, at, 1 + Math.floor(r() * 4));
        else if (op === 2) w.mark(`k:${Math.floor(r() * 50)}`, at);
        else w.seen.add("111122223333", `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`, at);
      }
      const now = T0 + 55 * MIN;
      const cycle = cycleOf(seed);
      const a = w.serialise(cycle, now);
      const back = LaneWindow.parse(a, cycle, now);
      expect(back?.serialise(cycle, now)).toBe(a);
    }
  });

  it("never lets creator links form a loop, so a lineage root is always reached", () => {
    for (let seed = 1; seed <= 30; seed++) {
      const r = lcg(seed);
      const w = new LaneWindow();
      for (let i = 0; i < 200; i++) w.link(`n${Math.floor(r() * 15)}`, `n${Math.floor(r() * 15)}`, T0 + i);
      for (let i = 0; i < 15; i++) {
        const root = w.rootOf(`n${i}`);
        expect(w.linked(root)).toBe(false);
      }
    }
  });

  it("fires LR-04 on a lineage burst whatever order the mints arrive in", () => {
    const base: Ev[] = [
      { name: "CreateUser", who: USER("root", "AKIAROOT000000000001"), rp: { userName: "c" }, at: T0 },
      {
        name: "CreateAccessKey",
        who: USER("root", "AKIAROOT000000000001"),
        rp: { userName: "c" },
        re: { accessKey: { accessKeyId: "AKIACHILD00000000001" } },
        at: T0 + MIN,
      },
      { name: "CreateRole", who: USER("root", "AKIAROOT000000000001"), rp: { roleName: "r" }, at: T0 + 2 * MIN },
      { name: "CreateUser", who: USER("x", "AKIAXXXX000000000001"), rp: { userName: "d" }, at: T0 + 30 * MIN },
    ];
    for (let seed = 1; seed <= 24; seed++) {
      const r = lcg(seed);
      const order = [...base].sort(() => r() - 0.5);
      const w = new LaneWindow();
      const fired = order.flatMap((e) => evaluate(event(e), w, context())).filter((h) => h.rule === "LR-04");
      expect(fired.length).toBeGreaterThan(0);
    }
  });

  it("stays under its ceilings under a flood", () => {
    const w = new LaneWindow();
    for (let i = 0; i < WINDOW_CAPS.marks + 5_000; i++) w.mark(`k:${i}`, T0 + i);
    for (let i = 0; i < 2_000; i++) w.add("one", `m${i}`, T0 + i);
    for (let i = 0; i < WINDOW_CAPS.links + 5_000; i++) w.link(`c${i}`, `p${i}`, T0 + i);
    const s = w.sizes;
    expect(s.marks).toBeLessThanOrEqual(WINDOW_CAPS.marks);
    expect(s.links).toBeLessThanOrEqual(WINDOW_CAPS.links);
    expect(s.members).toBeLessThanOrEqual(WINDOW_CAPS.members);
    const many = new LaneWindow();
    for (let b = 0; b < 600; b++) for (let m = 0; m < 400; m++) many.add(`b${b}`, `m${m}`, T0 + m);
    expect(many.sizes.members).toBeLessThanOrEqual(WINDOW_CAPS.totalMembers);
    expect(many.burst("b599", T0, 1_000)).toBeGreaterThan(0);
  });

  it("reports every entry a ceiling drops, exactly, once (LANE_WINDOW_EVICTED's count), and none that age drops", () => {
    for (const [extra, perBucket] of [
      [1, 513],
      [37, 600],
      [1_000, 2_000],
    ] as const) {
      const w = new LaneWindow();
      for (let i = 0; i < WINDOW_CAPS.marks + extra; i++) w.mark(`k:${i}`, T0 + i);
      for (let i = 0; i < WINDOW_CAPS.links + extra; i++) w.link(`c${i}`, `p${i}`, T0 + i);
      for (let i = 0; i < perBucket; i++) w.add("one", `m${i}`, T0 + i);
      expect(w.takeEvicted()).toBe(extra + extra + (perBucket - WINDOW_CAPS.members));
      expect(w.takeEvicted()).toBe(0);
    }
    // Age is not eviction: a pruned hour is not reported.
    const aged = new LaneWindow();
    for (let i = 0; i < 100; i++) aged.mark(`k:${i}`, T0);
    aged.prune(T0 + 2 * WINDOW_SPAN_MS);
    expect(aged.takeEvicted()).toBe(0);
  });

  it("holds a flood of whole buckets to the member ceiling and counts the buckets it drops", () => {
    const w = new LaneWindow();
    for (let b = 0; b < 600; b++) for (let m = 0; m < 400; m++) w.add(`b${b}`, `m${m}`, T0 + m);
    expect(w.sizes.members).toBeLessThanOrEqual(WINDOW_CAPS.totalMembers);
    expect(w.takeEvicted()).toBe(600 * 400 - w.sizes.members);
  });

  it("drops what is older than an hour", () => {
    const w = new LaneWindow();
    w.mark("old", T0);
    w.add("b", "m", T0);
    w.link("c", "p", T0);
    w.prune(T0 + WINDOW_SPAN_MS + 1);
    expect(w.sizes).toEqual({ links: 0, buckets: 0, members: 0, marks: 0 });
  });

  it("refuses a tampered or foreign object, and never throws", () => {
    const w = new LaneWindow();
    w.link("user:1:a", "user:1:b", T0);
    w.add("b", "m", T0, 2);
    w.mark("k", T0);
    const cycle = cycleOf(3);
    const good = w.serialise(cycle, T0 + MIN);
    expect(LaneWindow.parse(good, cycleOf(4), T0 + MIN)).toBeNull();
    const r = lcg(99);
    for (let i = 0; i < 500; i++) {
      const at = Math.floor(r() * good.length);
      const bad = good.slice(0, at) + String.fromCharCode(32 + Math.floor(r() * 95)) + good.slice(at + 1);
      const back = LaneWindow.parse(bad, cycle, T0 + MIN);
      if (back !== null) expect(typeof back.serialise(cycle, T0 + MIN)).toBe("string");
    }
    for (const bad of ["", "null", "[]", "{}", good.replace('"v":1', '"v":2'), good.replace("}", ',"x":1}')]) {
      expect(LaneWindow.parse(bad, cycle, T0 + MIN)).toBeNull();
    }
  });

  it("is keyed by the cycle id it was written for", () => {
    expect(windowKey("20261020T080000Z-0a0b0c0d")).toBe("lane/window/20261020T080000Z-0a0b0c0d.outputs.json");
    expect(() => windowKey("../x")).toThrow();
  });
});
