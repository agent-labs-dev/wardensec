import { describe, expect, it } from "vitest";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import type { EventContext } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { role, rule } from "../rules/custom/__fixtures__/estate.js";
import type { CustomEntry } from "../rules/custom/engine.js";
import type { EventMatch, Wdc1Rule } from "../rules/custom/types.js";
import { world } from "./__fixtures__/worker.js";
import {
  baselinesFromAggregates,
  CUSTOM_EVENT_SHARE_MS,
  CustomLane,
  type CustomLaneDeps,
  codeOfSkip,
  type FirstTimeBaselines,
  trailNormaliser,
} from "./custom.js";
import { CUSTOM_WINDOW_CAPS } from "./custom-window.js";
import { ACCT, type Ev, event, ROLE, T0, USER } from "./rules/__fixtures__/lane.js";
import { type CustomRulesSource, CustomState } from "./run.js";

// customer event rules in the lane. They run after the vendor rules on each event, inside a CPU share of at most 20
// percent of the lane's per-event budget; an overrun skips that rule for the cycle, UNOBSERVED, with
// CUSTOM_RULE_BUDGET. `count` keeps its groups in a window of its own: 10,000 groups a rule and 50,000 in all, and an
// overflow marks that rule alone UNOBSERVED with CUSTOM_WINDOW_FULL. `first_time` reads the sweep's baselines.

const ectx = (): EventContext => ({
  keyed: keyedHasher(),
  handles: new HandleTable({ rng: seededRng(5) }),
  ipClass: IpClassifier.from([], [], [], [], []),
  orgAccounts: new Set([ACCT]),
});

const CALL = "iam.amazonaws.com|CreateAccessKey";
const MIN = 60_000;

function eventRule(id: string, over: Partial<EventMatch> = {}, extra: Partial<Wdc1Rule> = {}): CustomEntry {
  const body = rule(
    { over: "event", calls: [CALL], where: { eq: ["failed", false] }, ...over },
    { id: id as never, ...extra },
  );
  return { body, provenance: "custom", enabled_by: "a".repeat(64), severity: body.severity };
}

function lane(entries: CustomEntry[], over: Partial<CustomLaneDeps> = {}): CustomLane {
  const c = ectx();
  const l = new CustomLane({ entries, keyed: c.keyed, normalise: trailNormaliser(c), cpu_ms: () => 0, ...over });
  l.startCycle();
  return l;
}

const mint = (n: number, over: Partial<Ev> = {}, ip = "198.51.100.7"): Ev => ({
  name: "CreateAccessKey",
  who: USER("alice", "AKIAALICE00000000001"),
  at: T0 + n * 1000,
  extra: { sourceIPAddress: ip },
  ...over,
});

describe("customer event rules in the lane", () => {
  it("finds a late threshold crossing once without joining events outside the span", () => {
    const fired = (minutes: number[]) => {
      const l = lane([eventRule("CR-001", { count: { at_least: 3, within_minutes: 5, per: "principal" } })]);
      return minutes.map((m) => l.evaluate(event(mint(0, { at: T0 + m * MIN }))).length);
    };
    expect(fired([3, 2, 1, 4, 14, 13, 12])).toEqual([0, 0, 1, 0, 0, 0, 1]);
    expect(fired([0, 8, 4])).toEqual([0, 0, 0]);
    expect(fired([0, 5, 1])).toEqual([0, 0, 0]);
    expect(fired([1, 5, 3])).toEqual([0, 0, 1]);
  });

  it("shares issuer counts and first-time marks across role sessions while separating session counts", () => {
    const assessed: string[] = [];
    const l = lane(
      [
        eventRule("CR-001", { count: { at_least: 2, within_minutes: 10, per: "principal" } }),
        eventRule("CR-002", { count: { at_least: 2, within_minutes: 10, per: "session" } }),
        eventRule("CR-003", { first_time: { dimension: "principal_event" } }),
      ],
      {
        baselines: {
          read: (_d, principal) => {
            assessed.push(principal);
            return "new";
          },
        },
      },
    );
    const who = ROLE("Builder");
    const call = (session: string) =>
      l
        .evaluate(
          event(
            mint(0, { who: { ...who, arn: who.arn + session, accessKeyId: who.accessKeyId.slice(0, -1) + session } }),
          ),
        )
        .map((h) => h.rule_id);
    expect(call("1")).toEqual(["CR-003"]);
    expect(call("2")).toEqual(["CR-001"]);
    expect(call("2")).toEqual(["CR-002"]);
    expect(new Set(assessed)).toEqual(new Set([ectx().keyed(who.sessionContext.sessionIssuer.arn)]));
  });

  it("uses this cycle's handles, baseline and principal lookup even when the rules are unchanged", () => {
    let ctx = ectx();
    const first = ctx;
    const entries = [
      eventRule("CR-001", { first_time: { dimension: "principal_event" } }),
      eventRule("CR-002", { principal: { where: { lt: ["CreateDate", 7] } } }),
    ];
    let src: CustomRulesSource = { version: "v1", entries, cpu_ms: () => 0 };
    const { d } = world({ custom: () => src });
    const deps = { ...d, handOff: { ...d.handOff, events: () => ctx } };
    const state = new CustomState();
    const before = state.forCycle(deps);
    before?.evaluate(event(mint(0)));
    expect(before?.endCycle(T0).unobserved).toEqual({ "CR-001": "baseline", "CR-002": "principal" });
    const size = first.handles.size;
    ctx = ectx();
    src = { ...src, baselines: { read: () => "new" }, principalOf: () => role(1, { created: "2026-10-19T00:00:00Z" }) };
    const next = state.forCycle(deps);
    expect(
      next
        ?.evaluate(event(mint(1, { who: ROLE("Different") })))
        .map((h) => h.rule_id)
        .sort(),
    ).toEqual(["CR-001", "CR-002"]);
    expect(first.handles.size).toBe(size);
    expect(ctx.handles.size).toBeGreaterThan(0);
    src = { version: "v1", entries, cpu_ms: () => 0 };
    const last = state.forCycle(deps);
    last?.evaluate(event(mint(2)));
    expect(last?.endCycle(T0).unobserved).toEqual({ "CR-001": "baseline", "CR-002": "principal" });
  });

  it("keeps only unchanged rules' counts and drops marks when disabled", () => {
    const counted = { count: { at_least: 2, within_minutes: 5, per: "principal" as const } };
    const stable = eventRule("CR-001", counted);
    let src: CustomRulesSource | undefined = {
      version: "one",
      entries: [stable, eventRule("CR-002", counted), eventRule("CR-003", counted)],
      cpu_ms: () => 0,
    };
    const { d } = world({ custom: () => src });
    const state = new CustomState();
    expect(state.forCycle(d)?.evaluate(event(mint(0)))).toHaveLength(0);
    expect(state.window.sizes.groups).toBe(3);
    src = { ...src, version: "two", entries: [stable, eventRule("CR-002", counted, { version: 2 })] };
    expect(
      state
        .forCycle(d)
        ?.evaluate(event(mint(1)))
        .map((h) => h.rule_id),
    ).toEqual(["CR-001"]);
    expect(state.window.groupsOf("CR-003")).toBe(0);
    state.window.markOnce("CR-002", "a".repeat(32), T0);
    src = undefined;
    expect(state.forCycle(d)).toBeNull();
    expect(state.window.sizes.groups).toBe(0);
    src = { version: "two", entries: [stable], cpu_ms: () => 0 };
    expect(state.forCycle(d)?.evaluate(event(mint(2)))).toHaveLength(0);
  });

  it("answers with closed fields when its call and predicate hold, and ignores other calls", () => {
    const l = lane([eventRule("CR-001")]);
    const hit = l.evaluate(event(mint(0)));
    expect(hit).toHaveLength(1);
    expect(hit[0]).toMatchObject({ rule_id: "CR-001", rule_version: 1, severity: "medium", account: ACCT });
    expect(Object.keys(hit[0] ?? {}).sort()).toEqual(
      ["account", "enabled_by", "eventId", "region", "rule_id", "rule_version", "severity"].sort(),
    );
    expect(l.evaluate(event(mint(1, { name: "DeleteAccessKey" })))).toEqual([]);
    expect(l.evaluate(event(mint(2, { error: "AccessDenied" })))).toEqual([]);
  });

  it("counts per group in its own window: fires on the event that reaches the threshold, once, per principal", () => {
    const l = lane([eventRule("CR-001", { count: { at_least: 3, within_minutes: 10, per: "principal" } })]);
    const bob = USER("bob", "AKIABOB0000000000001");
    const fired = [0, 1, 2, 3].map((i) => l.evaluate(event(mint(i))).length);
    expect(fired).toEqual([0, 0, 1, 0]);
    // Another principal's events are another group.
    expect(l.evaluate(event(mint(4, { who: bob }))).length).toBe(0);
    expect(l.evaluate(event(mint(5, { who: bob }))).length).toBe(0);
    expect(l.evaluate(event(mint(6, { who: bob }))).length).toBe(1);
    // Events spread wider than the window never reach the threshold.
    const carol = USER("carol", "AKIACAROL00000000001");
    const slow = [0, 1, 2, 3, 4].map((i) => l.evaluate(event(mint(0, { who: carol, at: T0 + i * 11 * MIN }))).length);
    expect(slow).toEqual([0, 0, 0, 0, 0]);
  });

  it("groups by source network, by session and by account", () => {
    const net = lane([eventRule("CR-001", { count: { at_least: 2, within_minutes: 5, per: "source_net" } })]);
    expect(net.evaluate(event(mint(0, {}, "203.0.113.5"))).length).toBe(0);
    expect(net.evaluate(event(mint(1, { who: ROLE("Builder") }, "203.0.113.99"))).length).toBe(1);
    const acct = lane([eventRule("CR-001", { count: { at_least: 2, within_minutes: 5, per: "account" } })]);
    expect(acct.evaluate(event(mint(0))).length).toBe(0);
    expect(acct.evaluate(event(mint(1, { who: ROLE("Builder") }))).length).toBe(1);
  });

  it("first_time reads the sweep's baselines: a new value fires once, a seen one never, a missing baseline is UNOBSERVED", () => {
    const first = { first_time: { dimension: "principal_event" as const } };
    const answers: Record<string, "seen" | "new" | "unknown"> = {};
    const baselines: FirstTimeBaselines = { read: (_d, _p, v) => answers[v] ?? "unknown" };
    answers.CreateAccessKey = "new";
    const l = lane([eventRule("CR-001", first)], { baselines });
    expect(l.evaluate(event(mint(0))).length).toBe(1);
    // The same principal and call again before the next sweep: the mark holds, no second finding.
    expect(l.evaluate(event(mint(1))).length).toBe(0);
    answers.CreateAccessKey = "seen";
    const seen = lane([eventRule("CR-001", first)], { baselines });
    expect(seen.evaluate(event(mint(0))).length).toBe(0);
    expect(seen.endCycle(T0).unobserved).toEqual({});
    // No baselines at all, and baselines the sweep could not warm: UNOBSERVED, not false.
    const none = lane([eventRule("CR-001", first)]);
    expect(none.evaluate(event(mint(0))).length).toBe(0);
    expect(none.endCycle(T0).unobserved).toEqual({ "CR-001": "baseline" });
    answers.CreateAccessKey = "unknown";
    const cold = lane([eventRule("CR-001", first)], { baselines });
    cold.evaluate(event(mint(0)));
    expect(cold.endCycle(T0).unobserved).toEqual({ "CR-001": "baseline" });
  });

  it("reads the behavioral aggregates as baselines", () => {
    const day = (event_: Record<string, number>) => ({
      principal_event: event_,
      principal_regions: {},
      principal_net: {},
    });
    const days = Object.fromEntries(
      Array.from({ length: 7 }, (_, i) => [
        `2026-10-0${i + 1}`,
        i === 0 ? day({ [`${"a".repeat(32)}|CreateUser`]: 2 }) : day({}),
      ]),
    );
    const b = baselinesFromAggregates({ daily: days } as never);
    expect(b.read("principal_event", "a".repeat(32), "CreateUser")).toBe("seen");
    expect(b.read("principal_event", "a".repeat(32), "CreateRole")).toBe("new");
    expect(b.read("principal_regions", "a".repeat(32), "us-east-1")).toBe("new");
    expect(baselinesFromAggregates(null).read("principal_net", "a".repeat(32), "x")).toBe("unknown");
    expect(
      baselinesFromAggregates({ daily: { "2026-10-01": day({}) } } as never).read("principal_event", "a", "b"),
    ).toBe("unknown");
  });

  it("a rule that reads the calling identity's record is UNOBSERVED without a lookup, never false", () => {
    const p = { principal: { where: { lt: ["CreateDate", 7] as [string, number] } } };
    const l = lane([eventRule("CR-001", p)]);
    expect(l.evaluate(event(mint(0)))).toEqual([]);
    expect(l.endCycle(T0).unobserved).toEqual({ "CR-001": "principal" });
  });

  it("refuses a body the scanner would refuse, and a severity that is not the entry's; neither runs", () => {
    const bad = { ...eventRule("CR-001"), body: { ...(eventRule("CR-001").body as object), lang: "other" } };
    const mismatch = { ...eventRule("CR-002"), severity: "high" as const };
    const l = lane([bad, mismatch, eventRule("CR-003")]);
    expect(l.refused).toEqual([
      { rule_id: "CR-001", code: "CUSTOM_RULE_INVALID" },
      { rule_id: "CR-002", code: "CUSTOM_RULE_INVALID" },
    ]);
    expect(l.evaluate(event(mint(0))).map((h) => h.rule_id)).toEqual(["CR-003"]);
  });

  it("ignores asset rules (the scanner's) and holds count rules to 20", () => {
    const asset: CustomEntry = {
      body: rule({ over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "optional"] } }),
      provenance: "custom",
      enabled_by: "a".repeat(64),
      severity: "medium",
    };
    const count = { count: { at_least: 2, within_minutes: 5, per: "account" as const } };
    const rules = Array.from({ length: 22 }, (_, i) => eventRule(`CR-${String(i + 1).padStart(3, "0")}`, count));
    const l = lane([asset, ...rules]);
    expect(l.ruleCount).toBe(22);
    l.evaluate(event(mint(0)));
    const r = l.endCycle(T0);
    expect(Object.values(r.unobserved)).toEqual(["count_rules", "count_rules"]);
    expect(Object.keys(r.unobserved)).toEqual(["CR-021", "CR-022"]);
    expect(codeOfSkip("count_rules")).toBe("CUSTOM_RULE_BUDGET");
  });
});

describe("the CPU share", () => {
  // A CPU clock the test moves: each first_time baseline read costs `cost` milliseconds, so a rule's cost is chosen.
  function costed(cost: number) {
    const clock = { ms: 0 };
    const baselines: FirstTimeBaselines = {
      read: () => {
        clock.ms += cost;
        return "seen";
      },
    };
    return { clock, baselines, cpu_ms: () => clock.ms };
  }
  const ids = (n: number) => Array.from({ length: n }, (_, i) => `CR-${String(i + 1).padStart(3, "0")}`);

  it("is at most 20 percent of the lane's per-event budget", () => {
    expect(CUSTOM_EVENT_SHARE_MS).toBe(10);
  });

  it("holds under a 100-rule load: the rules past the share are skipped for the cycle, UNOBSERVED, CUSTOM_RULE_BUDGET", () => {
    const c = costed(1);
    const first = { first_time: { dimension: "principal_event" as const } };
    const l = lane(
      ids(100).map((id) => eventRule(id, first)),
      { baselines: c.baselines, cpu_ms: c.cpu_ms },
    );
    const spent: number[] = [];
    for (let i = 0; i < 5; i++) {
      const before = c.clock.ms;
      l.evaluate(event(mint(i)));
      spent.push(c.clock.ms - before);
    }
    // Ten 1 ms rules fill the 10 ms share; the first event spends no more than that, the others nothing more.
    expect(spent[0]).toBeLessThanOrEqual(CUSTOM_EVENT_SHARE_MS);
    expect(spent.slice(1).every((s) => s <= CUSTOM_EVENT_SHARE_MS)).toBe(true);
    const r = l.endCycle(T0);
    const skipped = Object.entries(r.unobserved);
    expect(skipped.length).toBe(90);
    expect(skipped.every(([, why]) => why === "cpu_share" && codeOfSkip(why) === "CUSTOM_RULE_BUDGET")).toBe(true);
    // The rules that were skipped stay skipped for the rest of the cycle: later events cost nothing more.
    const before = c.clock.ms;
    l.evaluate(event(mint(9)));
    expect(c.clock.ms - before).toBeLessThanOrEqual(CUSTOM_EVENT_SHARE_MS);
  });

  it("drops a rule that overruns the whole share, with no partial answer, and runs it again next cycle", () => {
    const c = costed(25);
    const first = { first_time: { dimension: "principal_event" as const } };
    const l = lane([eventRule("CR-001", first)], { baselines: c.baselines, cpu_ms: c.cpu_ms });
    expect(l.evaluate(event(mint(0)))).toEqual([]);
    expect(l.endCycle(T0).unobserved).toEqual({ "CR-001": "cpu_share" });
    const after = c.clock.ms;
    l.evaluate(event(mint(1)));
    expect(c.clock.ms).toBe(after);
    l.startCycle();
    l.evaluate(event(mint(2)));
    expect(c.clock.ms).toBe(after + 25);
  });

  it("starts from a different rule each cycle, so one slow rule cannot starve the same neighbours for ever", () => {
    const c = costed(6);
    const first = { first_time: { dimension: "principal_event" as const } };
    const l = lane(
      ids(3).map((id) => eventRule(id, first)),
      { baselines: c.baselines, cpu_ms: c.cpu_ms },
    );
    const skippedByCycle: string[][] = [];
    for (let i = 0; i < 3; i++) {
      l.startCycle();
      l.evaluate(event(mint(i)));
      skippedByCycle.push(Object.keys(l.endCycle(T0).unobserved));
    }
    expect(new Set(skippedByCycle.flat()).size).toBeGreaterThan(1);
  });
});

describe("the customer window", () => {
  it("refuses a new group past 10,000 for one rule: that rule alone is UNOBSERVED with CUSTOM_WINDOW_FULL, the others go on", () => {
    const flood = eventRule("CR-001", { count: { at_least: 2, within_minutes: 5, per: "source_net" } });
    const other = eventRule("CR-002", { count: { at_least: 2, within_minutes: 5, per: "principal" } });
    // A still clock: this test is about the window, not the share (a loaded CI box must not make it a timing test).
    const l = lane([flood, other], { cpu_ms: () => 0 });
    const net = (i: number) => `${20 + Math.floor(i / 65_536)}.${Math.floor(i / 256) % 256}.${i % 256}.9`;
    for (let i = 0; i < CUSTOM_WINDOW_CAPS.perRule + 5; i++) l.evaluate(event(mint(0, { id: undefined }, net(i))));
    expect(l.window.groupsOf("CR-001")).toBe(CUSTOM_WINDOW_CAPS.perRule);
    const r = l.endCycle(T0);
    expect(r.unobserved).toEqual({ "CR-001": "window_full" });
    expect(codeOfSkip("window_full")).toBe("CUSTOM_WINDOW_FULL");
    // CR-002 kept counting: alice's second mint reached its threshold at some point in the flood.
    expect(r.hits_by_rule["CR-002"]).toBe(1);
    // The next cycle gives the rule its window again; groups already held keep counting.
    l.startCycle();
    expect(l.window.isFull("CR-001")).toBe(false);
    expect(l.window.groupsOf("CR-001")).toBe(CUSTOM_WINDOW_CAPS.perRule);
  });
});
