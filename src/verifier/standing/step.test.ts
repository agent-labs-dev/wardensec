import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { fold as foldAuthority } from "../../authority/kernel/fold.js";
import { readManagedOrder } from "../../authority/kernel/kinds/order.js";
import { objectLine, parseLaneMessage } from "../../lane/event.js";
import { ACCT, createAccessKey, event, type Raw, user, uuid } from "../../rules/clauses/__fixtures__/trail.js";
import { generationKey, HOUR_MS, pointerKey, sliceCount, windowOf } from "../../rules/clauses/creation-history.js";
import { historyHash } from "../../rules/clauses/creation-history-record.js";
import { historyScopeSince } from "../../rules/clauses/creation-history-scope.js";
import { h32 } from "../../rules/clauses/creator-digest.js";
import { Ledger as AuthorityLedger, DAY, hex, keeperId, MIN, newKey } from "../../testing/authority-ledger.js";
import { ADOPTED_KERNEL, estate, foldNow } from "../../testing/defend-authority.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { defendAuthority } from "../authority.js";
import { authenticEvent, bodySha256 } from "../intake/authentic.js";
import { indexKey, readLaneEnvelopes, serialiseBodies, serialiseIndex } from "../intake/event-index.js";
import { MemoryLane, MemoryStore } from "../intake/testing.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import {
  type AppendResult,
  type DefendEntry,
  EMPTY_STATE,
  type EntryDraft,
  fold,
  type Ledger,
  sealEntry,
} from "../ledger.js";
import { standingFireHold } from "../license.js";
import { nightScope } from "../main.js";
import { readEntry, readFiringBody } from "../parse.js";
import { type Hands, reconcile } from "../reconcile.js";
import { newFacts } from "../steps.js";
import { envelope, indexOf, MemorySlots, ORDER_HASH, order, T0 } from "./__fixtures__/night.js";
import { createRole, loginProfile } from "./__fixtures__/templates.js";
import { acceptMessage } from "./accept.js";
import { DISCARD_SLOTS, eventSlotKey, storeSlots } from "./firing.js";
import { authoriseFiringHistory } from "./firing-history.js";
import { foldCreators } from "./night-baseline.js";
import {
  type DraftManifests,
  draftsKey,
  drainNight,
  type LiveNightOrder,
  liveOrderActs,
  type NightFiring,
  type NightStepPorts,
  storeDraftManifests,
} from "./step.js";
import { TEMPLATE_REGISTRY } from "./templates.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A night watch order past its rehearsal, on a composition with no act path for a firing ((2) is ): every target the
// firing would act on is held `act_unavailable`, and no `standing_fired` is written.

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
// A person's console session without MFA: unusual whatever its history.
const eve = { ...user("eve"), accessKeyId: "ASIAEXAMPLE000000009" };

function createUser(name: string, s: number): Raw {
  return event({
    userIdentity: eve,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: iso(T0 + s * 1000),
    eventID: uuid(),
    requestParameters: { userName: name },
    responseElements: {
      user: { arn: `arn:aws:iam::${ACCT}:user/${name}`, userId: `AIDA${name.toUpperCase()}0000000`, userName: name },
    },
  });
}

function memoryManifests(m: Map<string, readonly EntryDraft[]> = new Map()): DraftManifests {
  return {
    put: (id, d) => {
      if (m.has(id)) return Promise.resolve("exists");
      m.set(id, structuredClone([...d]));
      return Promise.resolve("written");
    },
    get: (id) => Promise.resolve(m.get(id) ?? null),
  };
}

interface World {
  /** Every entry written, in order. */
  readonly entries: DefendEntry[];
  readonly manifests: Map<string, readonly EntryDraft[]>;
  readonly slots: MemorySlots;
  /** Appends that fail, by the draft's 1-based position among all appends (a partial write). */
  failAt?: number;
}

function world(): World {
  return { entries: [], manifests: new Map(), slots: new MemorySlots() };
}

const EVE_ARN = `arn:aws:iam::${ACCT}:user/eve`;

function seedHistory(
  intake: Pick<MemoryStore, "putIfAbsent">,
  mode: "new" | "seen" | "disagrees" | "stale",
  number = 1,
  started = T0 + 120_000 - (mode === "stale" ? 7 * HOUR_MS : 0),
) {
  const window = windowOf(started);
  const attempt = "00000000-0000-4000-8000-000000000000";
  const generation = canon({
    account: ACCT,
    number,
    started,
    ...window,
    finished: started,
    attempt,
    slices: Array.from({ length: sliceCount(window.start, window.end) }, () => "f".repeat(64)),
    seen: mode === "seen" ? { [h32(EVE_ARN)]: [window.start, window.start] } : {},
    days: mode === "disagrees" ? { [window.start]: 0 } : {},
    disagrees: mode === "disagrees",
  });
  void intake.putIfAbsent(generationKey(ACCT, number, attempt), generation);
  return canon({
    current: { number, attempt, sha256: historyHash(generation) },
    build: null,
    lease: 0,
    failures: 0,
    failure: null,
    retry: 0,
  });
}

function ports(
  bodies: string[],
  trigger: string,
  drafts: EntryDraft[],
  o: {
    readonly w?: World;
    readonly act?: NightStepPorts["act"];
    readonly fired?: NightFiring[];
    readonly history?: Parameters<typeof seedHistory>[1];
  } = {},
): NightStepPorts {
  const w = o.w ?? world();
  const intake = new MemoryStore();
  const lane = new MemoryLane();
  const key = indexKey(T0 + 120_000, 0);
  void intake.putIfAbsent(key, serialiseIndex(T0 + 120_000, [...indexOf(bodies).values()]));
  void intake.putIfAbsent(key.replace("/index/", "/bodies/"), serialiseBodies(T0 + 120_000, bodies));
  if (o.history !== undefined) void intake.putIfAbsent(pointerKey(ACCT), seedHistory(intake, o.history));
  lane.putEvents(T0 + 120_000, bodies);
  const queue = [{ receiptHandle: "r1", body: trigger }];
  return {
    queues: [
      {
        receive: async () => {
          await foldCreators(intake, T0 + 180_000);
          return queue.splice(0, 10);
        },
        delete: () => Promise.resolve(0),
      },
    ],
    scope: () => ({
      fire_hold: standingFireHold({ state: "valid", features: ["defend"] }, T0),
      defend_accounts: [ACCT],
      history_scope_since: T0 - 8 * HOUR_MS,
      protected_ids: [],
      orders: [
        {
          order: order(),
          order_hash: ORDER_HASH,
          effective_at: Date.parse("2026-10-10T00:00:00Z"),
          reviewed_at: Date.parse("2026-10-18T00:00:00Z"),
        },
      ],
      judge: {
        crown_jewel_accounts: [],
        crown_jewel_resource_accounts: [],
        management_account: null,
        workload_consumer: () => null,
        judge_class: "standard",
        plan_marks: [],
      },
    }),
    intake,
    history: intake,
    lane,
    iam: { accessKey: () => Promise.resolve("never"), role: () => Promise.resolve("never") },
    slots: w.slots,
    append: (draft): Promise<AppendResult> => {
      drafts.push(draft);
      if (w.failAt === drafts.length) return Promise.resolve({ ok: false, why: "conflict" } as unknown as AppendResult);
      const entry = { ...draft, seq: w.entries.length } as unknown as DefendEntry;
      w.entries.push(entry);
      return Promise.resolve({ ok: true, entry, echo: "ok", head: "written" });
    },
    drafts: memoryManifests(w.manifests),
    entriesFor: (id) =>
      Promise.resolve(w.entries.filter((e) => (e.event as { event_id?: unknown } | undefined)?.event_id === id)),
    act: o.act ?? null,
    fired: o.act === undefined ? null : async (f) => void o.fired?.push(f),
    recover: null,
    alarm: () => undefined,
    defend_role_arns: [],
    all_firings_per_hour: 20,
    limits: DEFAULT_LIMITS,
    now: () => T0 + 180_000,
    discard: () => false,
  };
}

describe("a night watch firing without an act path", () => {
  it("admits witnessed events but never an advisory case as a standing trigger", async () => {
    const users = [createUser("svcalpha", 0), createUser("svcbravo", 60)];
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const bodies = [...users, trigger].map(envelope);
    const advisory = canon({ origin: "model-found", status: "active_attack", refs: [String(trigger.eventID)] });
    const drafts: EntryDraft[] = [];
    const owner = vi.fn(() => Promise.resolve(null));
    const act = { scope: { instance_id: "wd-test", hub_account_id: ACCT }, owner, live: () => [] };
    const fired: NightFiring[] = [];
    const result = await drainNight(ports(bodies, advisory, drafts, { act, fired }), () => true);
    expect(result).toMatchObject({ received: 1, fired: 0, held: 0 });
    expect(drafts).toEqual([]);
    expect(owner).not.toHaveBeenCalled();
    expect(fired).toEqual([]);
  });

  it("is held for a keeper, every target act_unavailable, and never recorded as acted", async () => {
    const users = [createUser("svcalpha", 0), createUser("svcbravo", 60)];
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const bodies = [...users, trigger].map(envelope);
    const drafts: EntryDraft[] = [];
    const r = await drainNight(ports(bodies, envelope(trigger), drafts), () => true);
    expect(r).toMatchObject({ received: 1, fired: 0, held: 1, failed: 0, alarms: ["DEFEND_ORDER_HELD"] });
    expect(drafts.some((d) => d.kind === "standing_fired")).toBe(false);
    expect(drafts.map((d) => [d.kind, d.hold]).sort()).toEqual(
      [
        ["held_firing", "act_unavailable"],
        ["held_firing", "act_unavailable"],
        ["held_firing", "act_unavailable"],
        ["held_firing", "origin"],
      ].sort(),
    );
  });
});

describe("a decision whose entries were only partly written", () => {
  it("is finished from the event's manifest on redelivery, every target's entry written once", async () => {
    const users = [createUser("svcalpha", 0), createUser("svcbravo", 60)];
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const bodies = [...users, trigger].map(envelope);
    const drafts: EntryDraft[] = [];
    const p = ports(bodies, envelope(trigger), drafts);
    const ledger: DefendEntry[] = [];
    let appends = 0;
    const queue: { receiptHandle: string; body: string }[] = [];
    let deleted = 0;
    const p2: NightStepPorts = {
      ...p,
      queues: [
        {
          receive: () => Promise.resolve(queue.splice(0, 10)),
          delete: (h) => {
            deleted += h.length;
            return Promise.resolve(h.length);
          },
        },
      ],
      append: (draft): Promise<AppendResult> => {
        appends += 1;
        // The second append of the first sweep fails (a throttle, a lost race).
        if (appends === 2) return Promise.resolve({ ok: false } as unknown as AppendResult);
        const entry = { ...draft, seq: ledger.length } as unknown as DefendEntry;
        ledger.push(entry);
        return Promise.resolve({ ok: true, entry, echo: "ok", head: "written" });
      },
      entriesFor: (id) =>
        Promise.resolve(ledger.filter((e) => (e.event as { event_id?: unknown } | undefined)?.event_id === id)),
    };
    queue.push({ receiptHandle: "r1", body: envelope(trigger) });
    const first = await drainNight(p2, () => true);
    expect(first.failed).toBe(1);
    expect(deleted).toBe(0);
    expect(ledger).toHaveLength(1);

    // Redelivered: the event slot is spent, and the manifest names the three targets still unwritten.
    queue.push({ receiptHandle: "r2", body: envelope(trigger) });
    const second = await drainNight(p2, () => true);
    expect(second).toMatchObject({ failed: 0, held: 1 });
    expect(deleted).toBe(1);
    expect(ledger.map((e) => [e.kind, e.hold]).sort()).toEqual(
      [
        ["held_firing", "act_unavailable"],
        ["held_firing", "act_unavailable"],
        ["held_firing", "act_unavailable"],
        ["held_firing", "origin"],
      ].sort(),
    );
    // A third delivery writes nothing more.
    queue.push({ receiptHandle: "r3", body: envelope(trigger) });
    await drainNight(p2, () => true);
    expect(ledger).toHaveLength(4);
  });
});

describe("the event manifests in the verifier's store", () => {
  const store = () => {
    const m = new Map<string, string>();
    return {
      m,
      putOnce: (k: string, t: string) => {
        if (m.has(k)) return Promise.resolve("exists" as const);
        m.set(k, t);
        return Promise.resolve("written" as const);
      },
      read: (k: string) => {
        const text = m.get(k);
        return Promise.resolve(text === undefined ? { state: "absent" } : { state: "present", text });
      },
    };
  };
  const draft: EntryDraft = {
    kind: "held_firing",
    order: ORDER_HASH,
    delivery: "eventbridge",
    event: { account: ACCT, region: "us-east-1", event_id: "e-1", event_time: "2026-10-20T02:00:00Z", sha256: "a" },
    hold: "origin",
  };

  it("reads back exactly the drafts written once, under the event's hashed key", async () => {
    const s = store();
    const d = storeDraftManifests(s);
    await expect(d.get("e-1")).resolves.toBeNull();
    await expect(d.put("e-1", [draft])).resolves.toBe("written");
    await expect(d.put("e-1", [draft])).resolves.toBe("exists");
    await expect(d.get("e-1")).resolves.toEqual([draft]);
    expect([...s.m.keys()]).toEqual([draftsKey("e-1")]);
    expect(draftsKey("e-1")).toMatch(/^defend\/slots\/drafts\/[0-9a-f]{64}\.json$/);
  });

  it("refuses a manifest off its shape: another event's, a kind that claims nothing, a field draftsOf never writes", async () => {
    for (const bad of [
      { v: 1, event_id: "e-2", drafts: [draft] },
      { v: 1, event_id: "e-1", drafts: [{ ...draft, kind: "accepted" }] },
      { v: 1, event_id: "e-1", drafts: [{ ...draft, act_hash: "f".repeat(64) }] },
      { v: 1, event_id: "e-1", drafts: [] },
    ]) {
      const s = store();
      s.m.set(draftsKey("e-1"), canon(bad as never));
      await expect(storeDraftManifests(s).get("e-1")).rejects.toThrow();
    }
  });
});

// ((2)): the same firing with the act path composed. Each target it fires on is one act, derived from the signed order
// and the decision and carried on its `standing_fired` entry; a target that cannot be pinned, or one the ledger already
// holds live, is held instead. A write that stops part way is completed from the decision's manifest.
describe("a night watch firing with an act path", () => {
  const scope = { instance_id: "wd-test", hub_account_id: "111122223333" };
  const owner = (arn: string | null) => () =>
    Promise.resolve(arn === null ? null : { arn, unique_id: "AIDASVCBRAVO00000000" });
  const setup = () => {
    const users = [createUser("svcalpha", 0), createUser("svcbravo", 60)];
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    return { users, trigger, bodies: [...users, trigger].map(envelope) };
  };

  it("acts on each offspring through a body derived from the order and the decision", async () => {
    const { trigger, bodies } = setup();
    const drafts: EntryDraft[] = [];
    const fired: NightFiring[] = [];
    const act = { scope, owner: owner(`arn:aws:iam::${ACCT}:user/svcbravo`), live: () => [] };
    const r = await drainNight(ports(bodies, envelope(trigger), drafts, { act, fired }), () => true);
    expect(r).toMatchObject({ received: 1, fired: 1, failed: 0 });
    const acts = drafts.filter((d) => d.kind === "standing_fired");
    expect(acts).toHaveLength(3);
    for (const d of acts) {
      const body = readFiringBody(d.firing as never);
      expect(body).toMatchObject({ order: ORDER_HASH, night: "2026-10-19", instance_id: "wd-test", role: "offspring" });
      expect(typeof d.act_hash).toBe("string");
    }
    // The minted key is pinned to its user as IAM answers for it now.
    const key = acts
      .map((d) => readFiringBody(d.firing as never))
      .find((b) => JSON.stringify(b).includes("iam.access_key"));
    expect(JSON.stringify(key)).toContain("AIDASVCBRAVO00000000");
    expect(fired).toHaveLength(1);
    expect(fired[0]?.entries.filter((e) => e.kind === "standing_fired")).toHaveLength(3);
  });

  it("holds a key whose user IAM does not answer for, and a target another act holds live", async () => {
    const { trigger, bodies } = setup();
    const drafts: EntryDraft[] = [];
    // svcalpha's user target is already held live by another act: its target hash is in the ledger's live items.
    const first: EntryDraft[] = [];
    const probe = { scope, owner: owner(null), live: () => [] };
    await drainNight(ports(bodies, envelope(trigger), first, { act: probe, fired: [] }), () => true);
    const alpha = first.find((d) => d.kind === "standing_fired" && JSON.stringify(d.firing).includes("svcalpha"));
    if (alpha === undefined) throw new Error("the first firing acted on no user");
    const items = (alpha.firing as { plan: { items: { target: unknown }[] } }).plan.items;
    const { createHash } = await import("node:crypto");
    const { canon } = await import("../../authority/kernel/canon.js");
    const busy = createHash("sha256")
      .update(canon(items[0]?.target as never))
      .digest("hex");
    const act = { scope, owner: owner(null), live: () => [busy] };
    await drainNight(ports(bodies, envelope(trigger), drafts, { act, fired: [] }), () => true);
    const holds = drafts.filter((d) => d.kind === "held_firing").map((d) => d.hold);
    expect(holds.sort()).toEqual(["act_unavailable", "budget", "origin"].sort());
    expect(drafts.filter((d) => d.kind === "standing_fired")).toHaveLength(1);
  });

  it("H4 counts other orders in the account's live limit before binding night watch targets", async () => {
    const { trigger, bodies } = setup();
    const drafts: EntryDraft[] = [];
    const act = {
      scope,
      owner: owner(`arn:aws:iam::${ACCT}:user/svcbravo`),
      live: () => [],
      orders: () => [{ order: "e".repeat(64), account: ACCT }],
    };
    const p = ports(bodies, envelope(trigger), drafts, { act });
    const limits = { ...p.limits, order_live_items_per_account: 2 };
    await drainNight({ ...p, limits }, () => true);
    expect(drafts.filter((d) => d.kind === "standing_fired")).toHaveLength(1);
    expect(drafts.filter((d) => d.hold === "budget")).toHaveLength(2);
  });

  it("completes missing held siblings after a partial append without duplicating the trigger", async () => {
    const { trigger, bodies } = setup();
    const w = world();
    const held = () => {
      const p = ports(bodies, envelope(trigger), [], { w, act: { scope, owner: owner(null), live: () => [] } });
      const sc = p.scope();
      if (sc === null) throw new Error("missing order scope");
      return { ...p, scope: () => ({ ...sc, judge: { ...sc.judge, management_account: ACCT } }) };
    };
    w.failAt = 2;
    await drainNight(held(), () => true);
    expect(w.entries).toHaveLength(1);
    w.failAt = undefined;
    await drainNight(held(), () => true);
    const ids = w.entries.map((e) => (e.event as { event_id: string }).event_id);
    expect(ids.length).toBeGreaterThan(1);
    expect(new Set(ids).size).toBe(ids.length);
  });
  it("C4 anchors a partial night watch hold to its trigger before any offspring row", async () => {
    const { trigger, bodies } = setup();
    const w = world();
    w.failAt = 2;
    const act = { scope, owner: owner(null), live: () => [] };
    const p = ports(bodies, envelope(trigger), [], { w, act });
    const initial = p.scope();
    if (initial === null) throw new Error("missing order scope");
    const held = { ...p, scope: () => ({ ...initial, judge: { ...initial.judge, management_account: ACCT } }) };
    await drainNight(held, () => true);
    expect(w.entries).toHaveLength(1);
    expect(w.entries[0]?.event).toMatchObject({ event_id: trigger.eventID });
    w.failAt = undefined;
    await drainNight(ports(bodies, envelope(trigger), [], { w, act }), () => true);
    expect(w.entries.some((e) => e.kind === "standing_fired")).toBe(false);
    expect(w.slots.keys.size).toBe(0);
  });

  it("completes a decision whose entries were written only in part, once, when the message comes back", async () => {
    const { trigger, bodies } = setup();
    const w = world();
    w.failAt = 2;
    const act = { scope, owner: owner(`arn:aws:iam::${ACCT}:user/svcbravo`), live: () => [] };
    const drafts: EntryDraft[] = [];
    const first = await drainNight(ports(bodies, envelope(trigger), drafts, { w, act, fired: [] }), () => true);
    expect(first.failed).toBe(1);
    expect(w.entries).toHaveLength(1);
    // Redelivered: the event's slot is spent, so the ledger and the manifest decide; nothing is judged twice.
    w.failAt = undefined;
    const again: EntryDraft[] = [];
    const second = await drainNight(ports(bodies, envelope(trigger), again, { w, act, fired: [] }), () => true);
    expect(second.failed).toBe(0);
    expect(w.entries.map((e) => [e.kind, e.hold ?? null, e.act_hash ?? null]).sort()).toEqual(
      [...w.manifests.values()].flatMap((ds) => ds.map((d) => [d.kind, d.hold ?? null, d.act_hash ?? null])).sort(),
    );
    expect(w.entries).toHaveLength(4);
  });
});

describe("the order queues while no order is in force", () => {
  /**
   * Two lanes of `n` messages each under a scope with no order, every delete call recorded; `discard` is whether the
   * sweep still has time to delete past the judging cap.
   */
  function idle(n: number, discard: boolean) {
    const lanes = [0, 1].map((l) => Array.from({ length: n }, (_, i) => ({ receiptHandle: `${l}-${i}`, body: "{}" })));
    const deletes: number[] = [];
    const base = ports([], "", []);
    const p: NightStepPorts = {
      ...base,
      queues: lanes.map((q) => ({
        receive: (max: number) => Promise.resolve(q.splice(0, Math.min(10, max))),
        delete: (handles: readonly string[]) => {
          deletes.push(handles.length);
          return Promise.resolve(0);
        },
      })),
      scope: () => {
        const s = base.scope();
        return s === null ? null : { ...s, orders: [] };
      },
      discard: () => discard,
    };
    return { p, lanes, deletes };
  }

  it("deletes them unread, ten to a call, past the judging cap while the sweep has time", async () => {
    const { p, lanes, deletes } = idle(300, true);
    const r = await drainNight(p, () => true);
    expect(lanes.map((q) => q.length)).toEqual([0, 0]);
    expect(r).toMatchObject({ received: 600, ignored: 600, refused: {}, failed: 0 });
    expect(deletes).toHaveLength(60);
    expect(deletes.every((k) => k === 10)).toBe(true);
  });

  it("stops at the judging cap once the sweep's time for it is spent, and reads nothing behind a shut effect gate", async () => {
    const capped = idle(300, false);
    expect((await drainNight(capped.p, () => true)).received).toBe(200);
    expect(capped.lanes.map((q) => q.length)).toEqual([100, 300]);
    const shut = idle(300, true);
    expect((await drainNight(shut.p, () => false)).received).toBe(0);
    expect(shut.lanes.map((q) => q.length)).toEqual([300, 300]);
  });
});

// Managed orders drain through the same path: accept, rewitness over the index, judge by the order's own subtype, bind
// each fired target to an act body, record, hand on, page. One event acts once across every order.
describe("a managed order beside night watch", () => {
  const scope = { instance_id: "wd-test", hub_account_id: "111122223333" };
  const MANAGED_HASH = "b".repeat(64);
  const managed = (id: "T1-fresh-key" | "T2-fresh-identity"): LiveNightOrder => {
    const e = TEMPLATE_REGISTRY.find((x) => x.ok && x.template.id === id);
    if (e === undefined || !e.ok) throw new Error();
    const start = "2026-10-10T00:00:00Z";
    const o = readManagedOrder(
      {
        subtype: "managed",
        template: { id, version: 1, sha256: e.sha256, release: "0.3.0-alpha.3" },
        scope: { accounts: [ACCT], regions: ["us-east-1"] },
        exclude: { principals: [], paths: [] },
        protect: [],
        origin: { mode: "never" },
        caps: { per_hour: 30, per_activation: 10, live: 30 },
        class: "standard",
        box_s: 3600,
        undo: "box_end",
        not_before: start,
        rehearse_until: start,
        expires: "2026-10-30T00:00:00Z",
      },
      Date.parse(start),
    );
    if (o === null) throw new Error("the order does not read");
    return { order: o, order_hash: MANAGED_HASH, effective_at: Date.parse(start) + 3_600_000, reviewed_at: null };
  };
  const t1 = () => managed("T1-fresh-key");
  const withOrders = (p: NightStepPorts, orders: (base: readonly LiveNightOrder[]) => LiveNightOrder[]) => ({
    ...p,
    scope: () => {
      const sc = p.scope();
      return sc === null ? null : { ...sc, orders: orders(sc.orders) };
    },
  });
  const act = (live: () => readonly string[] = () => []) => ({
    scope,
    owner: () => Promise.resolve({ arn: `arn:aws:iam::${ACCT}:user/svcbravo`, unique_id: "AIDASVCBRAVO00000000" }),
    live,
  });

  it("acts at once on a minted key through a body derived from the managed order, boxed to the order's box", async () => {
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const drafts: EntryDraft[] = [];
    const fired: NightFiring[] = [];
    const p = withOrders(
      ports([envelope(trigger)], envelope(trigger), drafts, { act: act(), fired, history: "new" }),
      () => [t1()],
    );
    const r = await drainNight(p, () => true);
    expect(r).toMatchObject({ received: 1, fired: 1, failed: 0 });
    const acts = drafts.filter((d) => d.kind === "standing_fired");
    expect(acts).toHaveLength(1);
    const body = readFiringBody(acts[0]?.firing as never);
    expect(body).toMatchObject({ order: MANAGED_HASH, night: "2026-10-20", role: "offspring", class: "standard" });
    const item = (body.plan as { items: { action: string; time_box_s: number }[] }).items[0];
    expect(item).toMatchObject({ action: "aws.iam.access_key.deactivate", time_box_s: 3600 });
    expect(fired[0]?.order.order_hash).toBe(MANAGED_HASH);
    expect(acts[0]?.event).toMatchObject({ history: { account: ACCT, reason: null, generation: { number: 1 } } });
    const store = new Map<string, string>();
    const manifest = storeDraftManifests({
      putOnce: (key, text) => {
        store.set(key, text);
        return Promise.resolve("written");
      },
      read: (key) => {
        const text = store.get(key);
        return Promise.resolve(text === undefined ? { state: "absent" } : { state: "present", text });
      },
    });
    const eventId = String(trigger.eventID);
    await manifest.put(eventId, acts);
    await expect(manifest.get(eventId)).resolves.toEqual(acts);
  });

  const seed = {
    verifier_build: "b".repeat(64),
    at: iso(T0 + 180_000),
    authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
  };

  it.each(["T1-fresh-key", "T2-fresh-identity"] as const)(
    "%s fires on the first generation started one minute after Defend became effective",
    async (id) => {
      const ledger = new AuthorityLedger();
      ledger.t = T0 - HOUR_MS - MIN;
      const key = newKey(keeperId(1));
      ledger.genesis([key], undefined, { license: defendTestLicense(ACCT, ledger.t - DAY) });
      ledger.put(
        "defend.enable",
        key.keeper,
        {
          classes: ["identity"],
          scope: { accounts: [ACCT], clusters: [] },
          hold: [{ account_id: ACCT, mode: "account" }],
          release_keyset_sha256: "9".repeat(64),
          settings: {},
        },
        { key },
      );
      // Read the applied record after settlement. The event and first read use its effective time.
      const state = foldAuthority(ledger.input(), ledger.now(HOUR_MS + 10 * MIN));
      const cfg = state.defend.on;
      if (!cfg) throw new Error("Defend was not enabled");
      const since = historyScopeSince(state, cfg, T0 + 10 * MIN);
      expect(since).toBe(T0);
      const raw =
        id === "T1-fresh-key"
          ? createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 2 * MIN), eventID: uuid() })
          : createUser("svcbravo", 120);
      const body = envelope(raw);
      const drafts: EntryDraft[] = [];
      const p = withOrders(ports([body], body, drafts, { act: act() }), () => [managed(id)]);
      await p.intake.putIfAbsent(pointerKey(ACCT), seedHistory(p.intake, "new", 1, T0 + MIN));
      const base = p.scope();
      if (!base) throw new Error("Missing standing scope");
      const scope = () => ({ ...base, history_scope_since: since });
      expect(await drainNight({ ...p, scope }, () => true)).toMatchObject({ fired: 1, held: 0, failed: 0 });
      expect(drafts).toMatchObject([
        { kind: "standing_fired", event: { history: { generation: { number: 1 }, reason: null } } },
      ]);
    },
  );

  it("proves the original EKS timestamp against the intake hash and fires T2 for an unused role", async () => {
    const trigger = envelope(createRole(eve, "svcbravo", 120));
    const createdAt = 1_794_445_479.335;
    const javaDouble = createdAt.toExponential().replace("e+", "E");
    const eks = envelope(
      event({
        eventTime: iso(T0 + 125_000),
        eventSource: "eks.amazonaws.com",
        eventName: "CreateAddon",
        readOnly: false,
        responseElements: { addon: { createdAt } },
      }),
    ).replace(String(createdAt), javaDouble);
    expect(eks).toContain(`"createdAt":${javaDouble}`);
    const scope = { accounts: new Set([ACCT]), regions: new Set(["us-east-1"]) };
    const indexed = authenticEvent(eks, scope);
    const parsed = parseLaneMessage(eks, scope);
    if (!indexed.ok || !parsed.ok) throw new Error("EKS event rejected");
    const line = objectLine(parsed.event, { queue: "lane", messageId: "eks", body: eks });
    const lane = new MemoryLane();
    lane.putEvents(T0 + 120_000, [trigger]);
    const key = lane.putEvents(T0 + 125_000, []);
    lane.objects.set(key, gzipSync(line));
    const now = T0 + 12 * MIN;
    const read = await readLaneEnvelopes(lane, T0, now);
    if (!read.complete) throw new Error("incomplete lane");
    expect(read.bodies.map(bodySha256)).toContain(indexed.event.sha256);

    const attempt = async () => {
      const drafts: EntryDraft[] = [];
      const p = withOrders(ports([trigger, eks], trigger, drafts, { act: act(), history: "new" }), () => [
        managed("T2-fresh-identity"),
      ]);
      const result = await drainNight({ ...p, lane, now: () => now }, () => true);
      return { result, drafts };
    };
    expect(await attempt()).toMatchObject({
      result: { fired: 1, held: 0, waiting: 0, failed: 0 },
      drafts: [{ kind: "standing_fired" }],
    });
    // Even a byte change that leaves the parsed envelope intact must still fail the intake proof.
    lane.objects.set(key, gzipSync(line.replace(javaDouble, String(createdAt))));
    expect(await attempt()).toMatchObject({
      result: { fired: 0, held: 1 },
      drafts: [{ kind: "held_firing", hold: "use_unknown" }],
    });
  });

  it("waits for the indexed role creation to reach the lane before firing T2, even on a busy lane", async () => {
    const body = envelope(createRole(eve, "svcbravo", 120));
    const drafts: EntryDraft[] = [];
    const p = withOrders(ports([body], body, drafts, { act: act(), history: "new" }), () => [
      managed("T2-fresh-identity"),
    ]);
    const lane = new MemoryLane();
    const start = p.now();
    let now = start;
    const deleted: string[] = [];
    const result = await drainNight(
      {
        ...p,
        lane,
        now: () => now,
        queues: p.queues.map((q) => ({
          ...q,
          delete: (handles) => {
            deleted.push(...handles);
            return Promise.resolve(0);
          },
        })),
        sleep: async (ms) => {
          expect(drafts).toEqual([]);
          expect(deleted).toEqual([]);
          now += ms;
          if (now >= start + 4_000) lane.putEvents(now, [body]);
          // New events can enter the index faster than intake can persist them to the lane.
          const later = envelope(createUser("other", (now - T0) / 1000));
          await p.intake.putIfAbsent(
            indexKey(now, (now - start) / 1000),
            serialiseIndex(now, [...indexOf([later]).values()]),
          );
        },
      },
      () => true,
    );
    expect(now - start).toBe(4_000);
    expect(result).toMatchObject({ fired: 1, held: 0, waiting: 0, failed: 0 });
    expect(drafts).toMatchObject([{ kind: "standing_fired" }]);
    expect(deleted).toEqual(["r1"]);
  });

  it("keeps a fresh T2 message when lane evidence is missing, then holds when the wait expires", async () => {
    const body = envelope(createRole(eve, "svcbravo", 120));
    const drafts: EntryDraft[] = [];
    const lane = new MemoryLane();
    const attempt = (now: number) => {
      const p = withOrders(ports([body], body, drafts, { act: act(), history: "new" }), () => [
        managed("T2-fresh-identity"),
      ]);
      return drainNight({ ...p, lane, now: () => now }, () => true);
    };
    expect(await attempt(T0 + 3 * MIN)).toMatchObject({ waiting: 1, fired: 0, held: 0 });
    expect(drafts).toEqual([]);
    expect(await attempt(T0 + 12 * MIN)).toMatchObject({ waiting: 0, fired: 0, held: 1 });
    expect(drafts).toMatchObject([{ kind: "held_firing", hold: "use_unknown" }]);
  });

  it("fires T2 through the standing step and records the generation evidence", async () => {
    const body = envelope(createUser("svcbravo", 120));
    const drafts: EntryDraft[] = [];
    const p = withOrders(ports([body], body, drafts, { act: act(), history: "new" }), () => [
      managed("T2-fresh-identity"),
    ]);
    expect(await drainNight(p, () => true)).toMatchObject({ fired: 1, failed: 0 });
    expect(drafts).toHaveLength(1);
    const draft = drafts[0];
    if (draft === undefined) throw new Error("no firing recorded");
    expect(readEntry(sealEntry(draft, null, seed))).toMatchObject({
      kind: "standing_fired",
      event: {
        history: {
          account: ACCT,
          generation: { number: 1, sha256: expect.stringMatching(/^[a-f0-9]{64}$/) },
          reason: null,
        },
      },
    });
  });

  it.each(["T1-fresh-key", "T2-fresh-identity"] as const)(
    "%s holds on missing, seen, disputed and stale history",
    async (id) => {
      for (const [history, hold, reason] of [
        [undefined, "creator_unknown", "no_generation"],
        ["seen", "creator_usual", "seen"],
        ["disagrees", "creator_unknown", "disagrees"],
        ["stale", "creator_unknown", "stale"],
      ] as const) {
        const raw =
          id === "T1-fresh-key"
            ? createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() })
            : createUser("svcbravo", 120);
        const body = envelope(raw);
        const drafts: EntryDraft[] = [];
        const p = withOrders(
          ports([body], body, drafts, { act: act(), ...(history === undefined ? {} : { history }) }),
          () => [managed(id)],
        );
        expect(await drainNight(p, () => true)).toMatchObject({ fired: 0, held: 1, failed: 0 });
        const draft = drafts[0];
        if (draft === undefined) throw new Error("no hold recorded");
        expect(readEntry(sealEntry(draft, null, seed))).toMatchObject({
          kind: "held_firing",
          hold,
          event: { history: { account: ACCT, reason } },
        });
        expect(drafts.every((d) => d.firing === undefined)).toBe(true);
      }
    },
  );

  for (const { name, hold } of [
    { name: "svcbravo", hold: "protected" },
    { name: "rescue", hold: null },
  ]) {
    it.each(["T1-fresh-key", "T2-fresh-identity"] as const)(
      `%s ${hold ? "holds" : "acts on"} a fresh credential when ${name} is designated for recovery`,
      async (id) => {
        const body = envelope(
          id === "T1-fresh-key"
            ? createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() })
            : createUser("svcbravo", 120),
        );
        const { L } = estate(true, {
          breakglass: [
            {
              arn: `arn:aws:iam::${ACCT}:user/${name}`,
              unique_id: name === "svcbravo" ? "AIDASVCBRAVO00000000" : "AIDARESCUE0000000001",
            },
          ],
        });
        const served = foldNow(L);
        const authority = defendAuthority({
          fold: served,
          lkg: null,
          anchor: null,
          kernel_sha256: ADOPTED_KERNEL,
          defend_marks: new Map(),
          now: L.now(),
        });
        expect(authority.health).toBe("healthy");
        const policy = nightScope({ ...newFacts(), served, authority }, L.t);
        if (!policy) throw new Error("missing signed scope");
        const drafts: EntryDraft[] = [];
        const fired: NightFiring[] = [];
        const p = withOrders(ports([body], body, drafts, { act: act(), fired, history: "new" }), () => [managed(id)]);
        const sc = p.scope();
        if (!sc) throw new Error("missing template order");
        const scope = () => ({ ...sc, protected_ids: policy.protected_ids, fire_hold: policy.fire_hold });
        if (hold === null) {
          expect(await drainNight({ ...p, scope }, () => true)).toMatchObject({ fired: 1, held: 0, failed: 0 });
          expect(fired).toHaveLength(1);
          return;
        }
        expect(await drainNight({ ...p, scope }, () => true)).toMatchObject({ fired: 0, held: 1, failed: 0 });
        expect(drafts).toMatchObject([{ kind: "held_firing", hold, event: { history: { reason: null } } }]);
        expect(fired).toEqual([]);
      },
    );
  }

  it("binds each burst key to the event that minted it and leaves an earlier key untouched", async () => {
    const times = [-240, 0, 60, 120];
    const keys = times.map((_, i) => `AKIAEXAMPLE00000000${i}`);
    const bodies = times.map((t, i) =>
      envelope(
        createAccessKey(eve, "svcbravo", {
          eventTime: iso(T0 + t * 1000),
          responseElements: { accessKey: { userName: "svcbravo", accessKeyId: keys[i] } },
        }),
      ),
    );
    const drafts: EntryDraft[] = [];
    const fired: NightFiring[] = [];
    const trigger = bodies[3] as string;
    const p = ports(bodies, trigger, drafts, { act: act(), fired, history: "new" });
    await drainNight(
      withOrders(p, () => [t1()]),
      () => true,
    );
    expect(fired).toHaveLength(1);
    const targets = drafts
      .filter((d) => d.kind === "standing_fired")
      .map((d) => {
        const { plan } = readFiringBody(d.firing);
        return (plan as { items: { target: { key_id: string } }[] }).items[0]?.target.key_id;
      });
    expect(targets.sort()).toEqual(keys.slice(1));
  });

  it("records a profile on a user created before the trigger without sending an act", async () => {
    const raw = loginProfile(eve, "CreateLoginProfile", "svcbravo");
    const body = envelope({ ...raw, eventTime: iso(T0 + 120_000) });
    const drafts: EntryDraft[] = [];
    const fired: NightFiring[] = [];
    const p = ports([envelope(createUser("svcbravo", 60)), body], body, drafts, { act: act(), fired, history: "new" });
    await drainNight(
      withOrders(p, () => [managed("T2-fresh-identity")]),
      () => true,
    );
    expect(drafts).toMatchObject([{ kind: "held_firing", hold: "not_offspring" }]);
    expect(fired).toEqual([]);
  });

  it.each([
    ["operator", "hub", "OperatorRoleName"],
    ["installer", "base", "InstallerPrincipals"],
    ["deployer", "hub", "DeployRoleArn"],
    ["service", "base", "NodeRoleArn"],
    ["emergency", "gate", "BreakglassPrincipals"],
    ["assumer", "", ""],
    ["customer", "", ""],
    ["WardensecWitnessKeeper", "", ""],
    ["Wardensec-Defend-Act", "", ""],
    ["AWSReservedSSO_Example", "", ""],
  ])("holds a newly created %s role with the protected reason", async (name, stack, param) => {
    const path = name.startsWith("AWSReserved") ? "aws-reserved/sso.amazonaws.com/" : "";
    const arn = `arn:aws:iam::${ACCT}:role/${path}${name}`;
    const unique_id = "AROAEXAMPLEPROBE0001";
    const raw = createRole(eve, name, 120);
    raw.responseElements = { role: { roleName: name, roleId: unique_id, arn } };
    const body = envelope(raw);
    const value = name === "operator" ? name : arn;
    const { L } = estate(
      true,
      {
        deploy_assumers: name === "assumer" ? [{ arn, unique_id }] : [],
        protected_add: name === "customer" ? [unique_id] : [],
      },
      [],
      {
        witness: name === "WardensecWitnessKeeper" ? "extended" : true,
        params: stack ? [{ stack, name: param, value_sha256: hex(value), shown: value }] : [],
      },
    );
    const served = foldNow(L);
    const authority = defendAuthority({
      fold: served,
      lkg: null,
      anchor: null,
      kernel_sha256: ADOPTED_KERNEL,
      defend_marks: new Map(),
      now: L.now(),
    });
    expect(authority.health).toBe("healthy");
    const policy = nightScope({ ...newFacts(), served, authority }, L.t);
    if (!policy) throw new Error("missing signed scope");
    const drafts: EntryDraft[] = [];
    const fired: NightFiring[] = [];
    const p = withOrders(ports([body], body, drafts, { act: act(), fired, history: "new" }), () => [
      managed("T2-fresh-identity"),
    ]);
    const sc = p.scope();
    if (!sc) throw new Error("missing order");
    await drainNight(
      { ...p, scope: () => ({ ...sc, protected_ids: policy.protected_ids, fire_hold: policy.fire_hold }) },
      () => true,
    );
    expect(drafts).toMatchObject([{ kind: "held_firing", hold: "protected" }]);
    expect(fired).toEqual([]);
  });

  it("reads historical ledger entries without a history field", () => {
    const event = {
      account: ACCT,
      region: "us-east-1",
      event_id: uuid(),
      event_time: iso(T0),
      sha256: "f".repeat(64),
    };
    const old = sealEntry({ kind: "held_firing", event, hold: "creator_unknown", order: MANAGED_HASH }, null, seed);
    expect(readEntry(old).event).toEqual(event);
    expect(() =>
      sealEntry(
        {
          kind: "held_firing",
          event: { ...event, history: { source: "other" } },
          hold: "creator_unknown",
          order: MANAGED_HASH,
        },
        null,
        seed,
      ),
    ).toThrow("entry.event.history");
  });

  it("rejects history evidence from another account, Region, or the unshipped format", () => {
    const event = {
      account: ACCT,
      region: "us-east-1",
      event_id: uuid(),
      event_time: iso(T0),
      sha256: "f".repeat(64),
    };
    const history = {
      account: ACCT,
      generation: null,
      reason: "no_generation",
      creator: null,
      trigger_at: T0,
      trigger_sha256: event.sha256,
    };
    const seal = (e: typeof event, h: unknown) =>
      sealEntry(
        { kind: "held_firing", event: { ...e, history: h } as never, hold: "creator_unknown", order: MANAGED_HASH },
        null,
        seed,
      );
    expect(readEntry(seal(event, history)).event).toEqual({ ...event, history });
    for (const [e, h] of [
      [event, { ...history, account: "000000000001" }],
      [{ ...event, region: "us-east-2" }, history],
      [event, { account: ACCT, source: "cloudtrail_lookup", result: "new" }],
      [event, { ...history, live_through: null }],
    ] as const) {
      expect(() => seal(e, h)).toThrow("entry.event.history");
    }
  });

  it("appends and hands off the original firing evidence on replay", async () => {
    const body = envelope(createUser("svcbravo", 120));
    const w = world();
    w.failAt = 1;
    const option = { w, act: act(), history: "new" as const };
    const raw = new Map<string, string>();
    const manifests = storeDraftManifests({
      putOnce(key, text) {
        raw.set(key, text);
        return Promise.resolve("written");
      },
      read(key) {
        const text = raw.get(key);
        return Promise.resolve(text === undefined ? { state: "absent" } : { state: "present", text });
      },
    });
    const prepare = (drafts: EntryDraft[]) => ({
      ...withOrders(ports([body], body, drafts, option), () => [managed("T2-fresh-identity")]),
      drafts: manifests,
    });
    const first: EntryDraft[] = [];
    await drainNight(prepare(first), () => true);
    expect(first).toHaveLength(1);
    expect(first[0]?.expires_at).toEqual(expect.any(String));
    expect(raw.size).toBe(1);
    expect(w.entries).toEqual([]);
    delete w.failAt;
    const again: EntryDraft[] = [];
    let calls = 0;
    const recover: NonNullable<NightStepPorts["recover"]> = () => {
      calls++;
      return Promise.resolve();
    };
    const replay = prepare(again);
    const pointer = await replay.intake.get(pointerKey(ACCT));
    if (pointer === null) throw new Error("missing pointer");
    await replay.intake.putIfMatch(pointerKey(ACCT), seedHistory(replay.intake, "disagrees", 2), pointer.etag);
    const saved = [...raw.entries()][0];
    if (saved === undefined) throw new Error("missing manifest");
    const [key, text] = saved;
    const h = first[0]?.event?.history as { generation: { sha256: string } };
    const oldRef = seedHistory(replay.intake, "new", 3, T0 - 24 * HOUR_MS);
    const old = JSON.parse(oldRef).current as { number: number; sha256: string };
    const rewritten = (patch: Record<string, unknown>) => {
      const data = JSON.parse(text);
      Object.assign(data.drafts[0].event.history, patch);
      return canon(data);
    };
    for (const changed of [
      rewritten({ reason: "seen" }),
      rewritten({ generation: null }),
      rewritten({ generation: old }),
      text.replace(h.generation.sha256, "0".repeat(64)),
      text.replace('"number":1', '"number":99'),
      text.replace(`"history":{"account":"${ACCT}"`, '"history":{"account":"000000000001"'),
    ]) {
      expect(changed).not.toBe(text);
      raw.set(key, changed);
      const refused: EntryDraft[] = [];
      const attempt = prepare(refused);
      seedHistory(attempt.intake, "new", 3, T0 - 24 * HOUR_MS);
      expect(await drainNight({ ...attempt, recover }, () => true)).toMatchObject({ failed: 1 });
      expect(refused).toEqual([]);
      expect(calls).toBe(0);
    }
    raw.set(key, text);
    const blockedDrafts: EntryDraft[] = [];
    const blocked = prepare(blockedDrafts);
    const sc = blocked.scope();
    if (!sc) throw new Error("missing signed scope");
    const scope = () => ({ ...sc, protected_ids: [`arn:aws:iam::${ACCT}:user/svcbravo`] });
    expect(await drainNight({ ...blocked, scope, recover }, () => true)).toMatchObject({ failed: 1 });
    expect(blockedDrafts).toEqual([]);
    expect(calls).toBe(0);
    const result = await drainNight({ ...replay, recover, now: () => T0 + HOUR_MS }, () => true);
    expect(result).toMatchObject({ failed: 0, fired: 0 });
    expect(calls).toBe(1);
    expect(again[0]?.event).toEqual(first[0]?.event);
  });

  it("resumes a stored firing only with readable history and an unprotected target", async () => {
    const body = envelope(createUser("svcbravo", 120));
    const chosen = managed("T2-fresh-identity");
    const drafts: EntryDraft[] = [];
    const p = withOrders(ports([body], body, drafts, { act: act(), history: "new" }), () => [chosen]);
    await drainNight(p, () => true);
    if (drafts[0] === undefined) throw new Error("no firing");
    const firing = sealEntry(drafts[0], null, seed);
    const state = fold(EMPTY_STATE, firing);
    expect(state.active.size).toBe(1);
    const ledger = { state, stopped: false, append: async () => ({ ok: true }) } as unknown as Ledger;
    let writes = 0;
    const hands = {
      prior: async () => undefined,
      session: async () => ({}),
      call: () => {
        writes++;
        return Promise.resolve({ outcome: "ok" });
      },
    } as unknown as Hands;
    const ctx = { ledger, hands, now: () => T0 + 180_001, mayStartEffect: () => true };
    const allow =
      (get: (key: string) => Promise<string | null>, ids: string[] = []) =>
      (entry: DefendEntry) =>
        authoriseFiringHistory(get, entry, chosen.order, T0 - 8 * HOUR_MS, ids);

    const get = async (key: string) => (await p.intake.get(key))?.text ?? null;
    expect(await authoriseFiringHistory(get, firing, chosen.order, T0, [])).toBe(true);
    for (const since of [null, T0 + 120_000, T0 + 120_001])
      expect(await authoriseFiringHistory(get, firing, chosen.order, since, [])).toBe(false);
    expect(await authoriseFiringHistory(get, { ...firing, order: "0".repeat(64) }, chosen.order, 0, [])).toBe(false);
    await reconcile({ ...ctx, allowFiring: allow(get, [`arn:aws:iam::${ACCT}:user/svcbravo`]) }, [firing]);
    expect(writes).toBe(0);
    await reconcile({ ...ctx, allowFiring: allow(async () => null) }, [firing]);
    expect(writes).toBe(0);
    const expired = await reconcile(
      { ...ctx, now: () => Date.parse(String(firing.at)) + HOUR_MS, allowFiring: allow(async () => null) },
      [firing],
    );
    expect(expired.compensated).toBe(1);
    expect(writes).toBe(0);
    await reconcile({ ...ctx, allowFiring: allow(async (key) => (await p.intake.get(key))?.text ?? null) }, [firing]);
    expect(writes).toBeGreaterThan(0);
  });

  it("records a store hold when a claimed firing has no surviving manifest", async () => {
    const body = envelope(createUser("svcbravo", 120));
    const w = world();
    const prepare = (drafts: EntryDraft[]) =>
      withOrders(ports([body], body, drafts, { w, act: act(), history: "new" }), () => [managed("T2-fresh-identity")]);
    w.failAt = 1;
    await drainNight(prepare([]), () => true);
    expect(w.manifests.size).toBe(1);
    w.manifests.clear();
    delete w.failAt;
    const kept: EntryDraft[] = [];
    await drainNight(prepare(kept), () => true);
    const draft = kept[0];
    if (draft === undefined) throw new Error("no recovery hold");
    expect(sealEntry(draft, null, seed)).toMatchObject({
      kind: "held_firing",
      hold: "store_failed",
    });
  });

  it("records a key another trigger's firing claimed once, whichever order its own message then reaches", async () => {
    const minted = (s: number, key: string): Raw => {
      const raw = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + s * 1000), eventID: uuid() });
      const accessKey = { ...(raw.responseElements as { accessKey: object }).accessKey, accessKeyId: key };
      return { ...raw, responseElements: { accessKey } };
    };
    const [y, x] = [minted(120, "AKIAEXAMPLE000000071"), minted(150, "AKIAEXAMPLE000000072")];
    const bodies = [createUser("svcbravo", 0), y, x].map(envelope);
    const w = world();
    // IAM answers for no owner, so night watch claims both keys on the newer mint and then holds them.
    const nobody = { ...act(), owner: () => Promise.resolve(null) };
    const drain = (body: string) =>
      drainNight(
        withOrders(ports(bodies, body, [], { w, act: nobody, fired: [], history: "new" }), (base) => [...base, t1()]),
        () => true,
      );
    await drain(envelope(x));
    const id = String(y.eventID).toLowerCase();
    const about = () => w.entries.filter((e) => (e.event as { event_id: string }).event_id === id);
    expect(about().map((e) => [e.kind, e.order])).toEqual([["held_firing", ORDER_HASH]]);
    expect(await drain(envelope(y))).toMatchObject({ held: 0, failed: 0 });
    expect(about()).toHaveLength(1);
  });

  const mint = () => envelope(createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() }));
  /** Drains over one world, each with its orders in force or halted by a pause, and what each deleted and alarmed. */
  function pausable(body = mint()) {
    const w = world();
    const fired: NightFiring[] = [];
    type Over = Partial<NightStepPorts> & { readonly undeletable?: boolean };
    const drain = async (halted: boolean, delivered = body, { undeletable, ...over }: Over = {}) => {
      const deleted: string[] = [];
      const alarms: [string, number][] = [];
      const p = withOrders(ports([body], delivered, [], { w, act: act(), fired, history: "new" }), () => [t1()]);
      const [q] = p.queues;
      if (q === undefined) throw new Error("no queue");
      const report = await drainNight(
        {
          ...p,
          queues: [{ receive: q.receive, delete: async (h) => (undeletable ? 0 : deleted.push(...h)) }],
          scope: () => {
            const sc = p.scope();
            return sc === null || !halted ? sc : { ...sc, orders: [], halted: sc.orders };
          },
          alarm: (code, count) => void alarms.push([code, count]),
          ...over,
        },
        () => true,
      );
      return { report, deleted, alarms };
    };
    return { w, fired, drain };
  }

  describe("a trigger that arrives under a pause", () => {
    const counted = (n: number) => [["DEFEND_PAUSED", n]];

    it("fires nothing when it is delivered again after Defend resumes", async () => {
      const { w, fired, drain } = pausable();
      expect(await drain(true)).toMatchObject({ report: { discarded: 1 }, deleted: ["r1"], alarms: counted(1) });
      const again = await drain(false);
      expect(again).toMatchObject({ report: { fired: 0, ignored: 1, discarded: 0 }, deleted: ["r1"], alarms: [] });
      expect([w.entries, fired, [...w.manifests]]).toEqual([[], [], []]);
      // The same event with no pause before it does fire.
      const open = pausable();
      expect((await open.drain(false)).report.fired).toBe(1);
    });

    it("is counted once across wakes whose delete failed, and still fires nothing", async () => {
      const { fired, drain } = pausable();
      expect((await drain(true, undefined, { undeletable: true })).alarms).toEqual(counted(1));
      const second = await drain(true, undefined, { undeletable: true });
      expect(second).toMatchObject({ report: { discarded: 0, ignored: 1 }, alarms: [] });
      expect(await drain(false)).toMatchObject({ report: { fired: 0 }, deleted: ["r1"], alarms: [] });
      expect(fired).toEqual([]);
    });

    it("is counted even when the queue then fails the drain", async () => {
      const { drain } = pausable();
      const alarms: [string, number][] = [];
      const body = mint();
      const queue = {
        receive: async () => [{ receiptHandle: "r1", body }],
        delete: () => Promise.reject(new Error("queue unavailable")),
      };
      const alarm = (code: string, count: number) => void alarms.push([code, count]);
      await expect(drain(true, body, { queues: [queue], alarm })).rejects.toThrow("queue unavailable");
      expect(alarms).toEqual(counted(1));
    });

    it("counts each new trigger once, beside duplicates and events no order watches", async () => {
      const { drain } = pausable();
      const [a, b] = [mint(), mint()];
      const batch = (...bodies: string[]) => {
        const left = bodies.map((body, i) => ({ receiptHandle: `r${i}`, body }));
        return { queues: [{ receive: async () => left.splice(0, 10), delete: async () => 1 }] };
      };
      const idle = envelope(createUser("svcbravo", 120));
      const elsewhere = envelope({
        ...createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() }),
        awsRegion: "eu-west-1",
      });
      expect((await drain(true, a, batch(idle, elsewhere))).alarms).toEqual([]);
      expect((await drain(true, a, batch(a, a, idle, b))).alarms).toEqual(counted(2));
      expect((await drain(true, a, batch(a, b))).alarms).toEqual([]);
    });

    it("stays on its queue while its discard cannot be recorded or the authority cannot be read", async () => {
      const { w, fired, drain } = pausable();
      const discard = vi.spyOn(w.slots, "discard").mockRejectedValue(new Error("throttled"));
      expect(await drain(true)).toMatchObject({ report: { failed: 1, discarded: 0 }, deleted: [], alarms: [] });
      discard.mockRestore();
      const unread = { refresh: () => Promise.resolve(false) };
      for (const halted of [true, false])
        expect(await drain(halted, undefined, unread)).toMatchObject({ report: { failed: 1 }, deleted: [] });
      expect([w.entries, fired, w.slots.keys.size, w.slots.discards.size]).toEqual([[], [], 0, 0]);
    });

    it("leaves a claim that landed first to be settled as a claim, uncounted", async () => {
      const { w, fired, drain } = pausable();
      const { discard } = w.slots;
      vi.spyOn(w.slots, "discard").mockImplementation(async (key) => {
        await w.slots.putIfAbsent(key, MANAGED_HASH);
        return discard.call(w.slots, key);
      });
      const got = await drain(true);
      expect(got).toMatchObject({ report: { discarded: 0, held: 1 }, deleted: ["r1"] });
      expect(got.alarms).toEqual([["DEFEND_ORDER_HELD", 0]]);
      expect(w.entries.map((e) => [e.kind, e.hold])).toEqual([["held_firing", "store_failed"]]);
      expect(fired).toEqual([]);
    });

    it.each(["claim", "discard"] as const)(
      "is never both claimed and unseen by the other side (%s first)",
      async (first) => {
        const kept = new Map<string, string>();
        const slots = storeSlots({
          putOnce: async (rel, text) => (kept.has(rel) ? "exists" : (kept.set(rel, text), "written")),
          read: async (rel) =>
            kept.has(rel) ? { state: "present", text: kept.get(rel) as string } : { state: "absent" },
        });
        const slot = eventSlotKey(uuid());
        expect(await slots.claimant?.(slot)).toBeNull();
        const claim = () => slots.putIfAbsent(slot, MANAGED_HASH);
        if (first === "claim") expect(await claim()).toBe(true);
        expect(await slots.discard?.(slot)).toBe(true);
        expect(await slots.discard?.(slot)).toBe(false);
        if (first === "discard") expect(await claim()).toBe(false);
        expect(await slots.claimant?.(slot)).toBe(MANAGED_HASH);
        // The sweep lists every slot, so a discard is kept elsewhere.
        expect([...kept.keys()].filter((k) => k.startsWith("defend/slots/"))).toEqual([slot]);
      },
    );
  });

  describe("a discarded event's own slot, for a rollback to v0.1.0, which reads no discards", () => {
    /** The write-once store, and `v010`: a claim as v0.1.0 makes it, by this put alone. */
    function kept() {
      const held = new Map<string, string>();
      const store = {
        putOnce: (rel: string, text: string): Promise<"written" | "exists"> => {
          if (held.has(rel)) return Promise.resolve("exists");
          held.set(rel, text);
          return Promise.resolve("written");
        },
        read: (rel: string) => {
          const text = held.get(rel);
          return Promise.resolve(text === undefined ? { state: "absent" } : { state: "present", text });
        },
      };
      const under = (prefix: string) => [...held.keys()].filter((k) => k.startsWith(prefix));
      const v010 = (key: string) => store.putOnce(key, canon({ v: 1, kind: "slot" }));
      return { held, store, under, v010 };
    }
    const events = (n: number) => Array.from({ length: n }, () => eventSlotKey(uuid()));

    const discarded = async (slots: ReturnType<typeof storeSlots>, key: string) => [
      await slots.discard?.(key),
      await slots.fill?.(key),
    ];

    it("is filled up to the cap, so v0.1.0 cannot claim the event; past it only the discard is kept", async () => {
      const { held, store, under, v010 } = kept();
      const slots = storeSlots(store, undefined, DISCARD_SLOTS - 2);
      const keys = events(3);
      for (const key of keys) expect(await discarded(slots, key)).toEqual([true, true]);
      expect(under("defend/slots/")).toEqual(keys.slice(0, 2));
      for (const key of keys.slice(0, 2)) expect(held.get(key)).toBe('{"by":"discarded","kind":"slot","v":1}');
      expect(under("defend/notices/discards/event/")).toHaveLength(3);
      for (const key of keys) expect(await slots.claimant?.(key)).toBe("discarded");
      expect(await Promise.all(keys.map(v010))).toEqual(["exists", "exists", "written"]);
    });

    it.each([DISCARD_SLOTS, DISCARD_SLOTS + 1, undefined])(
      "is never filled at the cap (%s held), and the discard still stands",
      async (listed) => {
        const { store, under } = kept();
        const slots = storeSlots(store, undefined, listed);
        const [key] = events(1) as [string];
        expect(await discarded(slots, key)).toEqual([true, true]);
        expect(under("defend/slots/")).toEqual([]);
        expect(await slots.claimant?.(key)).toBe("discarded");
        expect(await slots.putIfAbsent(key, MANAGED_HASH)).toBe(false);
      },
    );

    it("never replaces a claim that landed first", async () => {
      const { store } = kept();
      const slots = storeSlots(store, undefined, 0);
      const [key] = events(1) as [string];
      expect(await slots.putIfAbsent(key, MANAGED_HASH)).toBe(true);
      expect(await discarded(slots, key)).toEqual([true, true]);
      expect(await slots.claimant?.(key)).toBe(MANAGED_HASH);
    });

    it("keeps the discard and its place when the slot cannot be written, and fills it from any later wake", async () => {
      const { store, under } = kept();
      const putOnce = (rel: string, text: string) =>
        rel.startsWith("defend/slots/") ? Promise.reject(new Error("throttled")) : store.putOnce(rel, text);
      const [first, second] = events(2) as [string, string];
      const failing = storeSlots({ ...store, putOnce }, undefined, DISCARD_SLOTS - 2);
      expect(await discarded(failing, first)).toEqual([true, false]);
      expect([under("defend/slots/"), await failing.claimant?.(first)]).toEqual([[], "discarded"]);
      // Another event takes the last place. The first still has its own, though the listing then shows one slot left.
      expect(await discarded(storeSlots(store, undefined, DISCARD_SLOTS - 2), second)).toEqual([true, true]);
      expect(await storeSlots(store, undefined, DISCARD_SLOTS - 1).fill?.(first)).toBe(true);
      expect(under("defend/slots/")).toEqual([second, first]);
      const [third] = events(1) as [string];
      expect(await discarded(storeSlots(store, undefined, DISCARD_SLOTS - 1), third)).toEqual([true, true]);
      expect(under("defend/slots/")).toHaveLength(2);
    });

    it.each([
      ["discard", "never landed"],
      ["place", "never landed"],
      ["place", "landed unanswered"],
      ["slot", "never landed"],
    ] as const)("still fills an event whose %s write %s, after another event filled the next slot", async (at, how) => {
      const { held, store, under, v010 } = kept();
      const prefix = {
        discard: "defend/notices/discards/event/",
        place: "defend/notices/discards/places/",
        slot: "defend/slots/",
      }[at];
      const putOnce = async (rel: string, text: string) => {
        if (!rel.startsWith(prefix)) return store.putOnce(rel, text);
        if (how === "landed unanswered") await store.putOnce(rel, text);
        throw new Error("503");
      };
      const [first, second, third] = events(3) as [string, string, string];
      const failing = storeSlots({ ...store, putOnce }, undefined, DISCARD_SLOTS - 2);
      if (at === "discard") await expect(failing.discard?.(first)).rejects.toThrow("503");
      else expect(await discarded(failing, first)).toEqual([true, false]);
      expect(await discarded(storeSlots(store, undefined, DISCARD_SLOTS - 2), second)).toEqual([true, true]);
      expect(under("defend/slots/")).toEqual([second]);
      // The event comes back when the listing shows one slot more. Only its first record counts it.
      expect(await discarded(storeSlots(store, undefined, DISCARD_SLOTS - 1), first)).toEqual([at === "discard", true]);
      expect(held.get(first)).toBe('{"by":"discarded","kind":"slot","v":1}');
      expect(await discarded(storeSlots(store, undefined, DISCARD_SLOTS), third)).toEqual([true, true]);
      expect(under("defend/slots/")).toEqual([second, first]);
      expect(under("defend/notices/discards/places/")).toHaveLength(2);
      expect(await Promise.all([first, second, third].map(v010))).toEqual(["exists", "exists", "written"]);
    });

    it("finds its one place again behind many others, and never takes a second", async () => {
      const { store, under } = kept();
      const places = () => under("defend/notices/discards/places/");
      const failing = (prefix: string) => ({
        ...store,
        putOnce: (rel: string, text: string) =>
          rel.startsWith(prefix) ? Promise.reject(new Error("503")) : store.putOnce(rel, text),
      });
      const [key, ...others] = events(131) as [string, ...string[]];
      const noPlace = storeSlots(failing("defend/notices/discards/places/"), undefined, 100);
      expect(await discarded(noPlace, key)).toEqual([true, false]);
      const wake = storeSlots(store, undefined, 100);
      for (const other of others.slice(0, 120)) expect(await discarded(wake, other)).toEqual([true, true]);
      expect(await storeSlots(failing("defend/slots/"), undefined, 220).fill?.(key)).toBe(false);
      expect(places()).toHaveLength(121);
      const later = storeSlots(store, undefined, 220);
      for (const other of others.slice(120)) expect(await discarded(later, other)).toEqual([true, true]);
      expect(await storeSlots(store, undefined, 230).fill?.(key)).toBe(true);
      expect([places().length, under("defend/slots/").length]).toEqual([131, 131]);
    });

    it("keeps the message until it is filled, under the pause or after it, and counts the event once", async () => {
      for (const later of [true, false]) {
        const { w, fired, drain } = pausable();
        const fill = vi.fn(() => Promise.resolve(false));
        const slots = Object.assign(w.slots, { fill });
        const first = await drain(true, undefined, { slots });
        expect(first).toMatchObject({ report: { discarded: 1, failed: 1, ignored: 0 }, deleted: [] });
        expect(first.alarms).toEqual([["DEFEND_PAUSED", 1]]);
        const second = await drain(later, undefined, { slots });
        expect(second).toMatchObject({ report: { discarded: 0, failed: 1, ignored: 0 }, deleted: [], alarms: [] });
        fill.mockResolvedValue(true);
        const third = await drain(later, undefined, { slots });
        expect(third).toMatchObject({ report: { discarded: 0, failed: 0, ignored: 1 }, deleted: ["r1"], alarms: [] });
        expect([fill.mock.calls.length, fired, w.entries]).toEqual([3, [], []]);
      }
    });
  });

  describe("when the verifier's own pause lands after a firing claimed its event", () => {
    /** The first delivery, its entry lost; then the pause, under which the orders judge nothing. */
    async function claimedThenPaused(body = mint()) {
      const { w, fired, drain } = pausable(body);
      w.failAt = 1;
      expect((await drain(false)).deleted).toEqual([]);
      expect(w.entries).toEqual([]);
      delete w.failAt;
      return { w, fired, drain };
    }
    const rows = (w: World) => w.entries.map((e) => [e.kind, e.order, e.hold]);
    const once = [["held_firing", MANAGED_HASH, "store_failed"]];

    it.each([true, false])("records it held once, with its manifest kept: %s, and acts on nothing", async (kept) => {
      const { w, fired, drain } = await claimedThenPaused();
      expect(w.manifests.size).toBe(1);
      if (!kept) w.manifests.clear();
      const got = await drain(true);
      expect(got.report).toMatchObject({ fired: 0, held: 1, failed: 0, alarms: ["DEFEND_ORDER_HELD"] });
      expect(got.deleted).toEqual(["r1"]);
      expect(rows(w)).toEqual(once);
      await drain(true);
      await drain(false);
      expect(rows(w)).toEqual(once);
      expect(fired).toEqual([]);
    });

    it("keeps the message while its record cannot be written or its claim cannot be read", async () => {
      const { w, drain } = await claimedThenPaused();
      w.failAt = 1;
      expect(await drain(true)).toMatchObject({ report: { failed: 1 }, deleted: [] });
      delete w.failAt;
      const read = vi.spyOn(w.slots, "claimant").mockRejectedValue(new Error("throttled"));
      expect(await drain(true)).toMatchObject({ report: { failed: 1 }, deleted: [] });
      read.mockRestore();
      expect(rows(w)).toEqual([]);
    });

    it("discards an event no firing claimed, unjudged", async () => {
      const { w, drain } = await claimedThenPaused();
      const got = await drain(true, mint());
      expect(got).toMatchObject({ report: { received: 1, ignored: 0, discarded: 1, held: 0 }, deleted: ["r1"] });
      expect(w.entries).toEqual([]);
    });
  });

  it("settles a claim by an order out of force once, however many orders its event then reaches", async () => {
    const body = envelope(createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() }));
    const w = world();
    const drain = (orders: LiveNightOrder[]) =>
      drainNight(
        withOrders(ports([body], body, [], { w, act: act(), fired: [], history: "new" }), () => orders),
        () => true,
      );
    w.failAt = 1;
    await drain([t1()]);
    w.manifests.clear();
    delete w.failAt;
    const later = ["c", "d"].map((x) => ({ ...t1(), order_hash: x.repeat(64) }));
    for (let i = 0; i < 3; i++) await drain(later);
    expect(w.entries.map((e) => [e.kind, e.order, e.hold])).toEqual([["held_firing", "c".repeat(64), "store_failed"]]);
  });

  describe("beside an order whose hour is spent", () => {
    const mint = (id = uuid()) =>
      envelope(createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: id }));
    const rows = (w: World) => w.entries.map((e) => [e.kind, e.order, e.hold]);
    const OTHER = "e".repeat(64);
    /** Two orders on one template: the first signed for one act an hour, and that act taken. */
    async function spent() {
      const base = t1();
      if (base.order.subtype !== "managed") throw new Error("not a managed order");
      const first = { ...base, order: { ...base.order, caps: { ...base.order.caps, per_hour: 1 } } };
      const second = { ...base, order_hash: OTHER };
      const w = world();
      const drain = (body: string, orders: LiveNightOrder[], fired: NightFiring[] = []) =>
        drainNight(
          withOrders(ports([body], body, [], { w, act: act(), fired, history: "new" }), () => orders),
          () => true,
        );
      expect(await drain(mint(), [first])).toMatchObject({ fired: 1 });
      w.entries.splice(0);
      w.manifests.clear();
      return { w, first, second, drain };
    }

    it("judges the event under the next order in the same delivery, and records each once", async () => {
      const { w, first, second, drain } = await spent();
      const body = mint();
      const fired: NightFiring[] = [];
      expect(await drain(body, [first, second], fired)).toMatchObject({ fired: 1, held: 1, failed: 0 });
      const want = [
        ["held_firing", MANAGED_HASH, "budget"],
        ["standing_fired", OTHER, undefined],
      ];
      expect(rows(w)).toEqual(want);
      expect(fired.map((f) => f.order.order_hash)).toEqual([OTHER]);
      await drain(body, [first, second]);
      expect(rows(w)).toEqual(want);
    });

    it("fires the next order on redelivery when the sweep ended after the first order's hold", async () => {
      const { w, first, second, drain } = await spent();
      const body = mint();
      expect(await drain(body, [first])).toMatchObject({ fired: 0, held: 1 });
      expect(await drain(body, [first, second])).toMatchObject({ fired: 1, failed: 0 });
      expect(rows(w)).toEqual([
        ["held_firing", MANAGED_HASH, "budget"],
        ["standing_fired", OTHER, undefined],
      ]);
    });

    it("still pages a claim of the next order that left no manifest", async () => {
      const { w, first, second, drain } = await spent();
      const body = mint();
      w.failAt = 2;
      await drain(body, [first, second]);
      expect(rows(w)).toEqual([["held_firing", MANAGED_HASH, "budget"]]);
      w.manifests.clear();
      delete w.failAt;
      await drain(body, [first, second]);
      expect(rows(w)).toEqual([
        ["held_firing", MANAGED_HASH, "budget"],
        ["held_firing", OTHER, "store_failed"],
      ]);
    });
  });

  it("lets a managed order act despite recent mints in the folded intake", async () => {
    const users = [createUser("svcalpha", 0), createUser("svcbravo", 60)];
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const bodies = [...users, trigger].map(envelope);
    const drafts: EntryDraft[] = [];
    const p = withOrders(ports(bodies, envelope(trigger), drafts, { act: act(), fired: [], history: "new" }), () => [
      t1(),
    ]);
    expect(await drainNight(p, () => true)).toMatchObject({ fired: 1, failed: 0 });
    expect(drafts).toMatchObject([{ kind: "standing_fired", event: { history: { reason: null } } }]);
  });

  it("holds a managed target another act holds live", async () => {
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const first: EntryDraft[] = [];
    const p1 = withOrders(
      ports([envelope(trigger)], envelope(trigger), first, { act: act(), fired: [], history: "new" }),
      () => [t1()],
    );
    await drainNight(p1, () => true);
    const firing = first[0]?.firing as { plan: { items: { target: unknown }[] } } | undefined;
    if (firing === undefined) throw new Error("the first firing wrote nothing");
    const items = firing.plan.items;
    const { createHash } = await import("node:crypto");
    const busy = createHash("sha256")
      .update(canon(items[0]?.target as never))
      .digest("hex");
    const again = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const drafts: EntryDraft[] = [];
    const p2 = withOrders(
      ports([envelope(again)], envelope(again), drafts, { act: act(() => [busy]), fired: [], history: "new" }),
      () => [t1()],
    );
    await drainNight(p2, () => true);
    expect(drafts.map((d) => [d.kind, d.hold])).toEqual([["held_firing", "budget"]]);
  });

  it("reads the orders afresh before each judgement where it can: a cancel signed meanwhile acts on nothing", async () => {
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    let cancelled = false;
    const drafts: EntryDraft[] = [];
    const fired: NightFiring[] = [];
    const base = withOrders(
      ports([envelope(trigger)], envelope(trigger), drafts, { act: act(), fired, history: "new" }),
      () => (cancelled ? [] : [t1()]),
    );
    const p: NightStepPorts = {
      ...base,
      refresh: () => {
        cancelled = true;
        return Promise.resolve(true);
      },
    };
    const r = await drainNight(p, () => true);
    expect(r).toMatchObject({ received: 1, fired: 0, failed: 0 });
    expect([drafts, fired]).toEqual([[], []]);
    // A ledger that cannot be read again judges nothing and keeps the message.
    const kept: EntryDraft[] = [];
    const unread: NightStepPorts = {
      ...withOrders(ports([envelope(trigger)], envelope(trigger), kept, { act: act(), history: "new" }), () => [t1()]),
      refresh: () => Promise.resolve(false),
    };
    expect(await drainNight(unread, () => true)).toMatchObject({ received: 1, fired: 0, failed: 1 });
    expect(kept).toEqual([]);
  });

  it("writes a hold that claims nothing once, however often its event comes back, and claims no slot", async () => {
    // No digests: the creator's history is unread, so the fresh-key order holds and claims nothing.
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const w = world();
    const first: EntryDraft[] = [];
    await drainNight(
      withOrders(ports([envelope(trigger)], envelope(trigger), first, { w }), () => [t1()]),
      () => true,
    );
    expect(first.map((d) => [d.kind, d.hold])).toEqual([["held_firing", "creator_unknown"]]);
    expect(w.slots.keys.size).toBe(0);
    const again: EntryDraft[] = [];
    const r = await drainNight(
      withOrders(ports([envelope(trigger)], envelope(trigger), again, { w }), () => [t1()]),
      () => true,
    );
    expect(r.failed).toBe(0);
    expect(again).toEqual([]);
    expect(w.entries).toHaveLength(1);
  });

  it("does not count the same held target twice when the reason changes", async () => {
    const trigger = envelope(createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120000), eventID: uuid() }));
    const w = world(),
      order = t1();
    await drainNight(
      withOrders(ports([trigger], trigger, [], { w, act: act() }), () => [order]),
      () => true,
    );
    const full = {
      ...act(),
      orders: () => Array.from({ length: 30 }, () => ({ order: order.order_hash, account: ACCT })),
    };
    await drainNight(
      withOrders(ports([trigger], trigger, [], { w, act: full, history: "new" }), () => [order]),
      () => true,
    );
    expect(w.entries.map((e) => e.hold)).toEqual(["creator_unknown"]);
  });
  it("C4 preserves an order's hold when creator history becomes available on redelivery", async () => {
    const trigger = envelope(createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 120_000), eventID: uuid() }));
    const w = world();
    const held = t1();
    await drainNight(
      withOrders(ports([trigger], trigger, [], { w, act: act() }), () => [held]),
      () => true,
    );
    expect(w.entries).toMatchObject([{ kind: "held_firing", hold: "creator_unknown" }]);
    expect(w.slots.keys.size).toBe(0);

    const other = { ...held, order_hash: "e".repeat(64) };
    const p = withOrders(ports([trigger], trigger, [], { w, act: act(), history: "new" }), () => [held, other]);
    expect(await drainNight(p, () => true)).toMatchObject({ fired: 1, failed: 0 });
    expect(w.entries.map((e) => [e.kind, e.order])).toEqual([
      ["held_firing", held.order_hash],
      ["standing_fired", other.order_hash],
    ]);
  });

  it("H4 rechecks room at a missing manifest append and keeps the budget hold final", async () => {
    const trigger = envelope(createUser("svcbravo", 120));
    const chosen = managed("T2-fresh-identity");
    const w = world();
    w.failAt = 1;
    let live: { order: string; account: string }[] = [];
    const bound = { ...act(), orders: () => live };
    const prepare = () => withOrders(ports([trigger], trigger, [], { w, act: bound, history: "new" }), () => [chosen]);

    expect(await drainNight(prepare(), () => true)).toMatchObject({ failed: 1 });
    expect(w.entries).toHaveLength(0);
    expect(w.manifests.size).toBe(1);
    w.failAt = undefined;
    live = Array.from({ length: chosen.order.subtype === "managed" ? chosen.order.caps.live : 0 }, () => ({
      order: chosen.order_hash,
      account: ACCT,
    }));
    expect(await drainNight(prepare(), () => true)).toMatchObject({ failed: 0 });
    expect(w.entries).toMatchObject([{ kind: "held_firing", hold: "budget" }]);
    expect(w.entries[0]?.firing).toBeUndefined();

    live = [];
    await drainNight(prepare(), () => true);
    expect(w.entries).toHaveLength(1);
  });

  it("keeps the message while the index cannot answer for a fresh trigger", async () => {
    // A key on the caller's own user: only a burst over the index could match it, so it waits for the index.
    const trigger = createAccessKey(eve, null, { eventTime: iso(T0 + 120_000), eventID: uuid() });
    const drafts: EntryDraft[] = [];
    // The index holds nothing: the burst cannot find its trigger yet.
    const p = withOrders(ports([], envelope(trigger), drafts, { act: act(), fired: [] }), () => [t1()]);
    const r = await drainNight(p, () => true);
    expect(r).toMatchObject({ received: 1, waiting: 1, fired: 0 });
    expect(drafts).toEqual([]);
  });

  it("counts the standing-order acts live now by order and account, from their standing_fired entries", () => {
    const fired = (order: string, act: string, account: string) =>
      ({
        kind: "standing_fired",
        order,
        act_hash: act.repeat(64),
        firing: { plan: { items: [{ target: { account } }] } },
      }) as unknown as DefendEntry;
    const entries = [
      fired("a".repeat(64), "1", ACCT),
      fired("b".repeat(64), "2", "444455556666"),
      fired("c".repeat(64), "3", ACCT),
    ];
    expect(liveOrderActs(entries, new Set(["1".repeat(12), "2".repeat(12)]))).toEqual([
      { order: "a".repeat(64), account: ACCT },
      { order: "b".repeat(64), account: "444455556666" },
    ]);
  });
});

it.each([
  ["responseElements", { role: { arn: "arn:aws:iam::111122223333:role/fixture" } }],
  ["responseElements", { role: { roleId: "AROAEXAMPLE000000001" } }],
  ["responseElements", { role: { roleName: "fixture" } }],
  ["responseElements", { user: { arn: "arn:aws:iam::111122223333:user/fixture" } }],
  ["responseElements", { loginProfile: { userName: "fixture" } }],
  ["sessionCredentialFromConsole", true],
])("M1 binds decision input %s (%j) to the trigger digest", (field, value) => {
  const raw = event({ eventName: "CreateRole", readOnly: false });
  const scope = { defend_accounts: [String(raw.recipientAccountId)], regions: [String(raw.awsRegion)] };
  const original = acceptMessage(envelope(raw), scope);
  const changed = acceptMessage(envelope({ ...raw, [field]: value }), scope);
  if (!original.ok || !changed.ok) throw new Error("fixture rejected");
  expect(changed.delivered.sha256).not.toBe(original.delivered.sha256);
});
