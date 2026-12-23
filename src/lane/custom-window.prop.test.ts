import { describe, expect, it } from "vitest";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import type { EventContext } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { rule } from "../rules/custom/__fixtures__/estate.js";
import type { CustomEntry } from "../rules/custom/engine.js";
import type { EventMatch } from "../rules/custom/types.js";
import { CustomLane, trailNormaliser } from "./custom.js";
import { CUSTOM_WINDOW_CAPS, CustomWindow } from "./custom-window.js";
import { ACCT, context, type Ev, event, ROLE, T0, USER } from "./rules/__fixtures__/lane.js";
import { evaluate } from "./rules/index.js";
import { LaneWindow } from "./window.js";

// the customer window is an object of its own. Properties: its ceilings hold under any flood and never evict an
// existing group; and no sequence of customer-rule events, however hostile its networks, changes any vendor lane rule's
// output or any byte of the carried window.

const MIN = 60_000;
const hex = (n: number): string => n.toString(16).padStart(32, "0");

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;

describe("the customer window's ceilings", () => {
  it("holds 10,000 groups per rule and 50,000 in all under any flood, and refuses rather than evicts", () => {
    for (const seed of [1, 2, 3]) {
      const r = lcg(seed);
      const w = new CustomWindow();
      const rules = ["CR-001", "CR-002", "CR-003", "CR-004", "CR-005", "CR-006"];
      for (let i = 0; i < 62_000; i++) {
        const rule_ = pick(r, rules);
        const key = hex(Math.floor(r() * 2 ** 40));
        if (r() < 0.8) w.count(rule_, key, T0 + i, 10);
        else w.markOnce(rule_, key, T0 + i);
        if (i % 1000 === 0) {
          for (const id of rules) expect(w.groupsOf(id)).toBeLessThanOrEqual(CUSTOM_WINDOW_CAPS.perRule);
          expect(w.sizes.groups).toBeLessThanOrEqual(CUSTOM_WINDOW_CAPS.total);
        }
      }
      for (const id of rules) expect(w.groupsOf(id)).toBeLessThanOrEqual(CUSTOM_WINDOW_CAPS.perRule);
      expect(w.sizes.groups).toBeLessThanOrEqual(CUSTOM_WINDOW_CAPS.total);
      expect(w.fullRules().length).toBeGreaterThan(0);
    }
  });

  it("never loses a group a rule already holds to another rule's flood", () => {
    const w = new CustomWindow();
    const mine = hex(1);
    expect(w.count("CR-001", mine, T0, 10)).toBe(1);
    for (let i = 0; i < CUSTOM_WINDOW_CAPS.perRule + 100; i++) w.count("CR-002", hex(1000 + i), T0, 10);
    expect(w.isFull("CR-002")).toBe(true);
    expect(w.isFull("CR-001")).toBe(false);
    expect(w.count("CR-001", mine, T0 + MIN, 10)).toBe(2);
    expect(w.groupsOf("CR-002")).toBe(CUSTOM_WINDOW_CAPS.perRule);
  });

  it("counts inside the window only, and ages groups out", () => {
    const w = new CustomWindow();
    const g = hex(7);
    for (const m of [0, 1, 2, 12]) w.count("CR-001", g, T0 + m * MIN, 10);
    expect(w.count("CR-001", g, T0 + 13 * MIN, 10)).toBe(2);
    w.prune(T0 + 200 * MIN);
    expect(w.sizes.groups).toBe(0);
  });

  it("takes only closed group keys", () => {
    const w = new CustomWindow();
    expect(w.count("CR-001", "attacker text", T0, 5)).toBeNull();
    expect(w.markOnce("CR-001", "x".repeat(40), T0)).toBeNull();
    expect(w.sizes.groups).toBe(0);
  });
});

describe("customer events never reach a vendor lane rule", () => {
  const c = (): EventContext => ({
    keyed: keyedHasher(),
    handles: new HandleTable({ rng: seededRng(9) }),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set([ACCT]),
  });
  const entry = (id: string, over: Partial<EventMatch>): CustomEntry => {
    const body = rule(
      {
        over: "event",
        calls: ["iam.amazonaws.com|CreateAccessKey", "iam.amazonaws.com|CreateUser", "iam.amazonaws.com|CreateRole"],
        where: { eq: ["failed", false] },
        ...over,
      },
      { id: id as never },
    );
    return { body, provenance: "custom", enabled_by: "a".repeat(64), severity: body.severity };
  };
  const customLane = (): CustomLane => {
    const ctx = c();
    const l = new CustomLane({
      entries: [
        entry("CR-001", { count: { at_least: 2, within_minutes: 10, per: "source_net" } }),
        entry("CR-002", { count: { at_least: 3, within_minutes: 30, per: "principal" } }),
        entry("CR-003", { count: { at_least: 2, within_minutes: 5, per: "account" } }),
        entry("CR-004", { first_time: { dimension: "principal_net" } }),
      ],
      keyed: ctx.keyed,
      normalise: trailNormaliser(ctx),
      baselines: { read: () => "new" },
      cpu_ms: () => 0,
    });
    l.startCycle();
    // The rules must be live, or the isolation below proves nothing.
    expect(l.refused).toEqual([]);
    expect(l.ruleCount).toBe(4);
    return l;
  };

  function stream(seed: number, n: number, hostile: boolean): Ev[] {
    const r = lcg(seed);
    const users = ["u0", "u1", "u2"].map((u, i) => USER(u, `AKIA${u.toUpperCase()}${String(i).padStart(14, "0")}`));
    const names = ["CreateAccessKey", "CreateUser", "ListUsers", "AssumeRole", "RunInstances"];
    const regions = ["us-east-1", "us-west-2", "eu-west-1"];
    let at = T0;
    const out: Ev[] = [];
    for (let i = 0; i < n; i++) {
      at += Math.floor(r() * 2 * MIN);
      const ip = hostile
        ? `${20 + Math.floor(r() * 150)}.${Math.floor(r() * 256)}.${Math.floor(r() * 256)}.${Math.floor(r() * 256)}`
        : `198.51.100.${Math.floor(r() * 4)}`;
      out.push({
        name: pick(r, names),
        who: r() < 0.3 ? ROLE("Builder") : pick(r, users),
        at,
        region: pick(r, regions),
        readOnly: r() < 0.2,
        extra: { sourceIPAddress: ip },
        rp: { userName: `v${Math.floor(r() * 5)}` },
      });
    }
    return out;
  }

  it("changes no vendor hit and no byte of the carried window, for any stream, hostile networks included", () => {
    for (const seed of [11, 12, 13, 14]) {
      for (const hostile of [false, true]) {
        const events = stream(seed, 400, hostile).map(event);
        const ctx = context({ now: () => T0 + 400 * 2 * MIN });
        const alone = new LaneWindow();
        const beside = new LaneWindow();
        const custom = customLane();
        let customRan = 0;
        const a: unknown[] = [];
        const b: unknown[] = [];
        for (const e of events) {
          a.push(evaluate(e, alone, ctx));
          b.push(evaluate(e, beside, ctx));
          customRan += custom.evaluate(e).length;
        }
        expect(customRan).toBeGreaterThan(0);
        expect(b).toEqual(a);
        const cycle = "20261020T080000Z-00000001";
        const now = T0 + 800 * MIN;
        expect(beside.serialise(cycle, now)).toBe(alone.serialise(cycle, now));
        expect(beside.takeEvicted()).toBe(alone.takeEvicted());
      }
    }
  });

  it("fills only the customer window when the keys are attacker-chosen networks", () => {
    const l = customLane();
    const carried = new LaneWindow();
    const before = carried.sizes;
    const ctx = context();
    for (let i = 0; i < 3000; i++) {
      const e = event({
        name: "CreateAccessKey",
        who: USER("alice", "AKIAALICE00000000001"),
        at: T0 + i,
        extra: { sourceIPAddress: `${20 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}.1` },
      });
      l.evaluate(e);
    }
    expect(l.window.sizes.groups).toBeGreaterThan(2900);
    expect(carried.sizes).toEqual(before);
    expect(carried.takeEvicted()).toBe(0);
    expect(evaluate(event({ name: "ListUsers", readOnly: true, at: T0 }), carried, ctx)).toEqual([]);
  });
});
