import { describe, expect, it } from "vitest";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { type NightWatchOrder, readNightWatchOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import {
  ACCT,
  at,
  createAccessKey,
  event,
  OTHER_ACCT,
  type Raw,
  role,
  user,
  uuid,
} from "../../rules/clauses/__fixtures__/trail.js";
import type { Inventory } from "../../rules/clauses/trail-view.js";
import { DEACTIVATE, ROLE_QUARANTINE, type Target, USER_QUARANTINE } from "./derive.js";
import { type Delivered, eventSlotKey, type FiringSlots, type JudgeFacts } from "./firing.js";
import {
  evaluateNightWatch,
  type NightDecision,
  type NightWatchContext,
  nightBoxSeconds,
  nightSlotKeys,
  windowAt,
} from "./night-watch.js";

/** Alice calling with her access key. The default baselines make her unusual: her first creation in 30 days. */
const alice = (): Raw => user("alice");
const FIRST_CREATION = {
  creations: () => "new" as const,
  network: () => "seen" as const,
  nightActivity: () => "seen" as const,
};

// Night watch freezes only what a principal created in the last 15 minutes, inside the night window, on a trigger
// re-proved from the record; never a target older than 15 minutes, never past its caps, never while rehearsing, and
// never the principal that made them, even if a keeper listed it.

const ORDER_HASH = "a".repeat(64);
const T0 = Date.parse(at(0)); // 2026-10-20T02:00:00Z
const NOW = T0 + 60_000;
const ALICE_ID = "AIDAEXAMPLEALICE00000";

function body(over: Record<string, Json> = {}): Record<string, Json> {
  return {
    subtype: "night_watch",
    name: "night-watch",
    window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" },
    scope: { accounts: [ACCT], regions: ["us-east-1"] },
    may_contain: { roles: [], users: [] },
    automation: [],
    max_per_night: 3,
    max_targets: 10,
    class: "standard",
    not_before: "2026-10-10T00:00:00Z",
    rehearse_until: "2026-10-17T00:00:00Z",
    expires: "2026-11-08T00:00:00Z",
    ...over,
  };
}

function order(over: Record<string, Json> = {}): NightWatchOrder {
  const o = readNightWatchOrder(body(over));
  if (o === null) throw new Error("bad order");
  return o;
}

class MemoryStore implements FiringSlots {
  readonly keys = new Set<string>();
  fail = false;
  readonly by = new Map<string, string>();
  claimant(key: string): Promise<string | null> {
    if (this.fail) return Promise.reject(new Error("503"));
    return Promise.resolve(this.keys.has(key) ? (this.by.get(key) ?? "") : null);
  }
  putIfAbsent(key: string, by = ""): Promise<boolean> {
    if (this.fail) return Promise.reject(new Error("503"));
    if (this.keys.has(key)) return Promise.resolve(false);
    this.by.set(key, by);
    this.keys.add(key);
    return Promise.resolve(true);
  }
}

const INVENTORY: Inventory = {
  ipClass: () => "unknown",
  keyOwner: () => ({ arn: "user-name:bob" }),
  tor_list_fresh: true,
};

const JUDGE: JudgeFacts = {
  crown_jewel_accounts: [],
  crown_jewel_resource_accounts: [],
  management_account: "999999999999",
  workload_consumer: () => false,
  judge_class: "standard",
  plan_marks: [],
};

function ctx(o: NightWatchOrder, over: Partial<NightWatchContext> = {}): NightWatchContext {
  const now = over.now_ms ?? NOW;
  return {
    order: o,
    order_hash: ORDER_HASH,
    effective_at: Date.parse("2026-10-10T00:00:00Z"),
    now_ms: now,
    at: fromLastModified(now),
    inventory: INVENTORY,
    judge: JUDGE,
    defend_accounts: [ACCT],
    protected_ids: [],
    defend_role_arns: [`arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`],
    all_firings_per_hour: 6,
    used: () => false,
    fanout: null,
    creator: FIRST_CREATION,
    // The rehearsal report was opened the day after the rehearsal ended.
    reviewed_at: Date.parse("2026-10-18T00:00:00Z"),
    ...over,
  };
}

const delivered = (raw: Raw): Delivered => ({ raw, sha256: "c".repeat(64), delivery: "eventbridge" });

/** V-004's trigger: alice mints a key on bob, at `s` seconds after 02:00Z. */
const mint = (s = 0, over: Raw = {}) => createAccessKey(alice(), "bob", { eventTime: at(s), eventID: uuid(), ...over });

function createUser(name: string, s = 0, caller: Raw = alice()): Raw {
  return event({
    userIdentity: caller,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: at(s),
    eventID: uuid(),
    requestParameters: { userName: name },
    responseElements: {
      user: {
        arn: `arn:aws:iam::${ACCT}:user/${name}`,
        userId: `AIDAEXAMPLE${name.toUpperCase().padEnd(10, "0").slice(0, 10)}`,
        userName: name,
        path: "/",
        createDate: "Oct 20, 2026 2:00:00 AM",
      },
    },
  });
}

function createRole(name: string, s = 0): Raw {
  return event({
    userIdentity: alice(),
    eventName: "CreateRole",
    readOnly: false,
    eventTime: at(s),
    eventID: uuid(),
    responseElements: {
      role: { arn: `arn:aws:iam::${ACCT}:role/${name}`, roleId: "AROAEXAMPLE0000000077", roleName: name, path: "/" },
    },
  });
}

function createLoginProfile(name: string, s = 0): Raw {
  return event({
    userIdentity: alice(),
    eventName: "CreateLoginProfile",
    readOnly: false,
    eventTime: at(s),
    eventID: uuid(),
    responseElements: {
      loginProfile: { userName: name, createDate: "Oct 20, 2026 2:00:00 AM", passwordResetRequired: true },
    },
  });
}

async function decide(
  trigger: Raw,
  o = order(),
  c: Partial<NightWatchContext> = {},
  offspring: readonly Raw[] = [],
  store = new MemoryStore(),
) {
  return { d: await evaluateNightWatch(delivered(trigger), offspring.map(delivered), ctx(o, c), store), store };
}

const kinds = (xs: readonly { readonly target: Target; readonly role: string }[]) =>
  xs.map((x) => `${x.role}:${x.target.kind}`);
const holds = (d: NightDecision) => (d.outcome === "ignore" ? [] : d.held.map((h) => `${h.role}:${h.hold}`));
const why = (d: NightDecision) => (d.outcome === "ignore" ? d.why : d.outcome);

describe("night watch fires on the minted key and holds its maker", () => {
  it("deactivates the key minted on another user, boxed to two hours after the window, and holds the origin", async () => {
    const { d, store } = await decide(mint());
    expect(why(d)).toBe("fire");
    if (d.outcome === "ignore") throw new Error();
    expect(d.trigger).toBe("V-004::Access key minted on another user");
    expect(d.fire.map((t) => [t.target.kind, t.action])).toEqual([["access_key", DEACTIVATE]]);
    expect(d.fire[0]?.target).toMatchObject({ key_id: "AKIAEXAMPLE000000077", user_name: "bob" });
    // 02:01 to 07:00 is 4 h 59 min; plus two hours.
    expect(d.fire[0]?.time_box_s).toBe((6 * 60 + 59) * 60);
    expect(holds(d)).toEqual(["origin:origin"]);
    expect(d.held[0]?.target).toMatchObject({ kind: "access_key", key_id: "AKIAEXAMPLE000000001" });
    expect(d.alarms).toContain("DEFEND_ORDER_HELD");
    expect(store.keys.size).toBe(3);
  });

  it("holds the user made just before the signed night opened", async () => {
    const o = order({ window: { mode: "nightly", start: "02:00", end: "07:00", time_zone: "UTC" } });
    const { d } = await decide(mint(), o, {}, [createUser("before", -60)]);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(kinds(d.fire)).toEqual(["offspring:access_key"]);
    expect(holds(d)).toEqual(["offspring:not_offspring", "origin:origin"]);
  });

  it("holds the origin even when a keeper named it in may_contain", async () => {
    const o = order({ may_contain: { users: [{ arn: `arn:aws:iam::${ACCT}:user/alice`, unique_id: ALICE_ID }] } });
    const { d } = await decide(mint(), o);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(kinds(d.fire)).toEqual(["offspring:access_key"]);
    expect(holds(d)).toEqual(["origin:origin"]);
  });

  it("quarantines a role and a user the principal just created, and a login profile only on such a user", async () => {
    const offspring = [createUser("mallory", 10), createRole("backdoor", 20), createLoginProfile("mallory", 30)];
    const { d } = await decide(mint(), order(), {}, offspring);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.fire.map((t) => [t.target.kind, t.action])).toEqual([
      ["access_key", DEACTIVATE],
      ["user", USER_QUARANTINE],
      ["role", ROLE_QUARANTINE],
    ]);
    const older = await decide(mint(), order(), {}, [createLoginProfile("carol", 30)]);
    expect(holds(older.d)).toEqual(["offspring:not_offspring", "origin:origin"]);
  });

  it("never quarantines a long-standing administrator an attacker gives a console password", async () => {
    const { d } = await decide(mint(), order(), {}, [createUser("temp", 10), createLoginProfile("admin", 30)]);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(holds(d)).toEqual(["offspring:not_offspring", "origin:origin"]);
    const users = d.fire.flatMap((t) => (t.target.kind === "user" ? [t.target.arn] : []));
    expect(users).toEqual([`arn:aws:iam::${ACCT}:user/temp`]);
  });

  it("holds a console password on a user someone other than its caller made, by name or not", async () => {
    // Bob made a user named mallory in the lineage; alice gave it a password. The password is not alice's offspring.
    const offspring = [createUser("mallory", 10, user("bob")), createLoginProfile("mallory", 30)];
    const { d } = await decide(mint(), order(), {}, offspring);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(holds(d)).toContain("offspring:not_offspring");
  });
});

describe("no firing on a target older than 15 minutes", () => {
  it("ignores a trigger made more than 15 minutes ago", async () => {
    const { d, store } = await decide(mint(), order(), { now_ms: T0 + 15 * 60_000 + 1000 });
    expect(why(d)).toBe("stale");
    expect(store.keys.size).toBe(0);
    expect(why((await decide(mint(), order(), { now_ms: T0 + 15 * 60_000 })).d)).toBe("fire");
  });

  it("drops offspring older than 15 minutes: never acted on, never offered", async () => {
    const now = T0 + 10 * 60_000;
    const { d } = await decide(mint(540), order(), { now_ms: now }, [createUser("old", -400), createUser("new", 500)]);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.too_old).toBe(1);
    expect(kinds(d.fire)).toEqual(["offspring:user", "offspring:access_key"]);
    expect([...d.fire, ...d.held].some((t) => t.target.kind === "user" && t.target.arn.endsWith("/old"))).toBe(false);
  });

  it("holds an offspring that anything used since it was made, or whose use cannot be read", async () => {
    expect(holds((await decide(mint(), order(), { used: () => true })).d)).toEqual([
      "offspring:target_used",
      "origin:origin",
    ]);
    const unknown = (await decide(mint(), order(), { used: () => null })).d;
    expect(why(unknown)).toBe("hold");
    expect(holds(unknown)).toEqual(["offspring:use_unknown", "origin:origin"]);
  });
});

describe("caps hold", () => {
  it("fires at most max_per_night a night, then holds the whole firing, and counts again the next night", async () => {
    const store = new MemoryStore();
    const o = order({ max_per_night: 1 });
    expect(why((await decide(mint(0), o, {}, [], store)).d)).toBe("fire");
    const second = (await decide(mint(5), o, {}, [], store)).d;
    expect(why(second)).toBe("hold");
    expect(holds(second)).toEqual(["origin:origin", "offspring:budget"]);
    expect(store.keys.has(nightSlotKeys(ORDER_HASH, "2026-10-19", 1)[0] as string)).toBe(true);
    const tomorrow = T0 + 24 * 3600_000;
    const next = (await decide(mint(24 * 3600), o, { now_ms: tomorrow + 60_000 }, [], store)).d;
    expect(why(next)).toBe("fire");
  });

  it("acts on at most max_targets a firing and holds the rest", async () => {
    const offspring = [createUser("u1", 10), createUser("u2", 20), createUser("u3", 30)];
    const { d } = await decide(mint(), order({ max_targets: 2 }), {}, offspring);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.fire).toHaveLength(2);
    expect(holds(d)).toEqual(["offspring:targets_cap", "offspring:targets_cap", "origin:origin"]);
  });

  it("fires once per event across every order: a second judgement of one event claims nothing", async () => {
    const store = new MemoryStore();
    const m = mint();
    expect(why((await decide(m, order(), {}, [], store)).d)).toBe("fire");
    expect(why((await decide(m, order(), {}, [], store)).d)).toBe("already_claimed");
    const general = new MemoryStore();
    const id = String(m.eventID);
    await general.putIfAbsent(eventSlotKey(`${id}`.toLowerCase()));
    expect(why((await decide(m, order(), {}, [], general)).d)).toBe("already_claimed");
  });

  it("leaves the event to another order when its own night is spent", async () => {
    const store = new MemoryStore();
    const spent = order({ max_per_night: 1 });
    expect(why((await decide(mint(0), spent, {}, [], store)).d)).toBe("fire");
    const m = mint(5);
    const held = (await decide(m, spent, {}, [], store)).d;
    expect(holds(held)).toEqual(["origin:origin", "offspring:budget"]);
    const key = eventSlotKey(String(m.eventID).toLowerCase());
    expect(store.keys.has(key)).toBe(false);
    const other = await decide(m, order(), { order_hash: "d".repeat(64) }, [], store);
    expect(why(other.d)).toBe("fire");
    expect(store.keys.has(key)).toBe(true);
  });

  it("spends none of the night on an event another order claimed, and drops an offspring another claimed", async () => {
    const store = new MemoryStore();
    const m = mint(40);
    store.keys.add(eventSlotKey(String(m.eventID).toLowerCase()));
    expect(why((await decide(m, order(), {}, [], store)).d)).toBe("already_claimed");
    expect(store.keys.size).toBe(1);
    const [u1, u2] = [createUser("u1", 10), createUser("u2", 20)];
    store.keys.add(eventSlotKey(String(u1.eventID).toLowerCase()));
    const { d } = await decide(mint(41), order(), {}, [u1, u2], store);
    if (d.outcome === "ignore") throw new Error(d.why);
    const ids = d.fire.map((x) => x.event.event_id);
    expect(ids).toHaveLength(2);
    expect(ids).toContain(String(u2.eventID).toLowerCase());
    expect(ids).not.toContain(String(u1.eventID).toLowerCase());
  });

  it("claims nothing when every target it could act on is already claimed", async () => {
    const store = new MemoryStore();
    const [u1, u2] = [createUser("u1", 10), createUser("u2", 20)];
    // The trigger itself is no target: a console password on a user nobody here made.
    const t = createLoginProfile("bob", 30);
    for (const u of [u1, u2]) store.keys.add(eventSlotKey(String(u.eventID).toLowerCase()));
    const { d } = await decide(t, order(), { fanout: () => true }, [u1, u2], store);
    expect(why(d)).toBe("hold");
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.slots).toEqual([]);
    expect(store.keys.size).toBe(2);
  });

  it("spends one budget slot on one event, however often it is retried before its hold is recorded", async () => {
    const store = new MemoryStore();
    const full = { all_firings_per_hour: 1 };
    expect(why((await decide(mint(0), order(), full, [], store)).d)).toBe("fire");
    const m = mint(5);
    const spent = store.keys.size;
    for (let i = 0; i < 3; i++)
      expect(holds((await decide(m, order(), full, [], store)).d)).toContain("offspring:budget");
    expect(store.keys.size).toBe(spent + 1);
  });

  it("holds every target when once-only cannot be recorded", async () => {
    const store = new MemoryStore();
    store.fail = true;
    const { d } = await decide(mint(), order(), {}, [], store);
    expect(holds(d)).toEqual(["origin:origin", "offspring:store_failed"]);
  });
});

describe("rehearsal holds", () => {
  it("rehearses for 7 days after the order took effect, whatever rehearse_until says, and claims nothing", async () => {
    const late = { effective_at: Date.parse("2026-10-15T00:00:00Z") };
    const { d, store } = await decide(mint(), order(), late);
    expect(why(d)).toBe("rehearse");
    if (d.outcome === "ignore") throw new Error();
    expect(kinds(d.fire)).toEqual(["offspring:access_key"]);
    expect(holds(d)).toEqual(["origin:origin"]);
    expect(d.slots).toEqual([]);
    expect(store.keys.size).toBe(0);
  });

  it("rehearses until rehearse_until when that is later", async () => {
    const o = order({ rehearse_until: "2026-10-21T00:00:00Z" });
    expect(why((await decide(mint(), o)).d)).toBe("rehearse");
  });
});

describe("the origin is always held", () => {
  it.each<[string, Partial<NightWatchContext>, Record<string, Json>]>([
    ["when its offspring fire", {}, {}],
    ["while rehearsing", { effective_at: Date.parse("2026-10-19T00:00:00Z") }, {}],
    ["in a crown-jewel account", { judge: { ...JUDGE, crown_jewel_accounts: [ACCT] } }, {}],
    ["when the creator is on the automation list", {}, { automation: [`arn:aws:iam::${ACCT}:user/alice`] }],
    ["when its offspring is protected", { protected_ids: ["AKIAEXAMPLE000000077"] }, {}],
  ])("%s", async (_, c, over) => {
    const { d } = await decide(mint(), order(over), c);
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.held.find((h) => h.role === "origin")?.hold).toBe("origin");
    expect(d.fire.some((t) => t.role === "origin")).toBe(false);
  });

  it("holds the origin, a role, for a session's creations too", async () => {
    const byRole = createAccessKey(role("deployer"), "bob", { eventTime: at(0), eventID: uuid() });
    // A role's session is not a person, so only its baselines can make it unusual: a first creation.
    const firstTime = {
      creations: () => "new" as const,
      network: () => "seen" as const,
      nightActivity: () => "seen" as const,
    };
    const { d } = await decide(byRole, order(), { creator: firstTime });
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.held.map((h) => [h.role, h.target.kind, h.hold])).toEqual([["origin", "role", "origin"]]);
  });

  it("holds the whole firing in a crown-jewel, incomplete-coverage or management account, and below the judge's class", async () => {
    const jewel = (await decide(mint(), order(), { judge: { ...JUDGE, crown_jewel_resource_accounts: [ACCT] } })).d;
    expect(holds(jewel)).toEqual(["offspring:crown_jewel_account", "origin:origin"]);
    const incomplete = (await decide(mint(), order(), { judge: { ...JUDGE, incomplete_coverage_accounts: [ACCT] } })).d;
    expect(holds(incomplete)).toEqual(["offspring:coverage_incomplete", "origin:origin"]);
    const cls = (await decide(mint(), order(), { judge: { ...JUDGE, judge_class: "critical" } })).d;
    expect(holds(cls)).toEqual(["offspring:class_below_judge", "origin:origin"]);
  });
});

describe("the window, the trigger and the scope", () => {
  it("does nothing outside the night window, and always means always", async () => {
    const day = order({ window: { mode: "nightly", start: "09:00", end: "17:00", time_zone: "UTC" } });
    expect(why((await decide(mint(), day)).d)).toBe("outside_window");
    expect(why((await decide(mint(), order({ window: { mode: "always" } }))).d)).toBe("fire");
  });

  it("reads the window in the keeper's time zone, and never fires on a zone this host cannot resolve", async () => {
    // 02:01Z is 22:01 in New York (EDT): inside 22:00 to 07:00 there, outside it in Tokyo (11:01).
    const ny = order({ window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "America/New_York" } });
    const tokyo = order({ window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "Asia/Tokyo" } });
    const nowhere = order({
      window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "Mars/Olympus_Mons" },
    });
    expect(why((await decide(mint(), ny)).d)).toBe("fire");
    expect(why((await decide(mint(), tokyo)).d)).toBe("outside_window");
    expect(why((await decide(mint(), nowhere)).d)).toBe("window_unreadable");
  });

  it("boxes to two hours after the window's end, at most 12 hours, across a clock change", () => {
    const utc = { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" } as const;
    const late = Date.parse("2026-10-19T22:30:00Z");
    const w = windowAt(utc, late);
    if (!w.inside) throw new Error();
    expect(w.night).toBe("2026-10-19");
    // 22:30 to 07:00 is 8 h 30 min; plus two hours.
    expect(nightBoxSeconds(w, late)).toBe(10.5 * 3600);
    const long = windowAt({ mode: "nightly", start: "01:00", end: "23:00", time_zone: "UTC" }, NOW);
    if (!long.inside) throw new Error();
    expect(nightBoxSeconds(long, NOW)).toBe(12 * 3600);
    // New York leaves daylight saving at 02:00 on 1 November: 01:00 EDT (05:00Z) to 07:00 EST (12:00Z) is 7 hours.
    const ny = { mode: "nightly", start: "22:00", end: "07:00", time_zone: "America/New_York" } as const;
    const fall = Date.parse("2026-11-01T05:00:00Z");
    const f = windowAt(ny, fall);
    if (!f.inside) throw new Error();
    expect(f.ends_ms).toBe(Date.parse("2026-11-01T12:00:00Z"));
    expect(f.night).toBe("2026-10-31");
    expect(nightBoxSeconds(f, fall)).toBe(9 * 3600);
    const always = windowAt({ mode: "always" }, fall);
    if (!always.inside) throw new Error();
    expect(nightBoxSeconds(always, fall)).toBe(12 * 3600);
  });

  it("fires on LR-04 only through its re-proved clause, never on a creation alone", async () => {
    const make = createUser("mallory", 0);
    expect(why((await decide(make)).d)).toBe("clause_false");
    const { d } = await decide(make, order(), { fanout: () => true });
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.trigger).toBe("LR-04::Mint fan-out");
    expect(d.fire.map((t) => t.target.kind)).toEqual(["user"]);
  });

  it("stays out of accounts outside the order's or Defend's scope, and out of its own calls", async () => {
    expect(why((await decide(mint(), order(), { defend_accounts: [OTHER_ACCT] })).d)).toBe("out_of_scope");
    expect(why((await decide(mint(0, { awsRegion: "eu-west-1" }))).d)).toBe("out_of_scope");
    const own = createAccessKey(
      role("Wardensec-Defend-Act", { sourceIdentity: "wd-defend-0123456789abcdef0123456789abcdef" }),
      "bob",
      { eventTime: at(0), eventID: uuid() },
    );
    expect(why((await decide(own)).d)).toBe("own_event");
  });

  it("is not in force before it starts, before it took effect, or once it expires", async () => {
    expect(why((await decide(mint(), order(), { effective_at: NOW + 1 })).d)).toBe("not_in_force");
    const o = order({
      not_before: "2026-10-20T02:00:00Z",
      rehearse_until: "2026-10-27T02:00:00Z",
      expires: "2026-11-01T00:00:00Z",
    });
    expect(why((await decide(mint(), o, { effective_at: T0 - 1000, now_ms: T0 - 500 })).d)).toBe("not_in_force");
    expect(why((await decide(mint(), order(), { now_ms: Date.parse("2026-11-08T00:00:00Z") })).d)).toBe("not_in_force");
  });
});
