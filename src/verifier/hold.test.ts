import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { type AwsInstant, formatUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { isoSecondWords } from "../console/words/when.js";
import { actHash, cancelHash } from "./challenge.js";
import {
  announceHold,
  announcePlanHold,
  CANCEL_MAX_SPAN_S,
  type CancelContext,
  cancelDir,
  cancelKey,
  cancels,
  claimKeeperAct,
  countedOf,
  HOLD_SETTLE_S,
  type HoldPorts,
  heldRecord,
  heldRecordText,
  holdGate,
  holdKey,
  holdsPending,
  judgeCancel,
  keeperActCap,
  keeperActSlotKeys,
  keeperCapSpent,
  readHeldRecord,
} from "./hold.js";
import { type CountedSig, HELD_GRACE_S, heldRanOut, type Roster } from "./judge/quorum.js";
import { planHash } from "./plan/challenge.js";
import {
  actor as caseActor,
  caseOf,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "./testing/case-input.js";
import { actBody, HUB, INSTANCE, keeper, passkey, roster, signAct, type TestKey } from "./testing/judge.js";
import { PlanWorld } from "./testing/plan-world.js";
import { build as buildPlanFor } from "./testing/response-plan.js";

// A held act announces HOLD before its hold starts, runs only on a sweep a settle minute after the hold's end with no
// cancel listed, and past its `not_after` only within one sweep window (the bound check 8 holds); a Defend cancel by
// any key of any confirmed keeper stops it; each keeper's standard acts are counted in fixed slots per UTC day.

const S = 1000;
const MIN = 60 * S;
const LM = Date.UTC(2026, 9, 9, 12, 2, 0);
const HASH = actHash(canon(actBody()));
const aws = (ms: number): AwsInstant => ms as AwsInstant;
const K1 = "k_01J9ZK4A1B2C3D4E5F6G7H8J9K";
const K2 = "k_01J9ZK4A1B2C3D4E5F6G7H8J9M";

const signer = (k: TestKey, counter = 1): CountedSig => ({
  keeper_id: k.keeper,
  credential_id: k.cred.credential_id,
  kind: "webauthn",
  key_class: k.cred.key_class,
  counter,
  mark: { last_counter: counter, last_counter_at: LM },
});

describe("keys", () => {
  it("names the held record and the cancel prefix by checked hashes only", () => {
    expect(holdKey(HASH)).toBe(`defend/holds/${HASH}.json`);
    expect(cancelDir(HASH)).toBe(`console/defend/cancels/${HASH}/`);
    expect(cancelKey(HASH, "c".repeat(64))).toBe(`console/defend/cancels/${HASH}/${"c".repeat(64)}.json`);
    for (const bad of ["../x", "A".repeat(64), "a".repeat(63)]) {
      expect(() => holdKey(bad)).toThrow(RangeError);
      expect(() => cancelDir(bad)).toThrow(RangeError);
      expect(() => cancelKey(HASH, bad)).toThrow(RangeError);
    }
  });
});

describe("the held record", () => {
  const a = passkey("k_alice");
  const b = passkey("k_alice");

  it("starts the hold from the later of the last counted signature and the notice, rounded up", () => {
    const until = LM + 16 * MIN;
    // Notice sent at once: the judged end stands.
    const prompt = heldRecord({
      act_hash: HASH,
      signers: [signer(a)],
      until_ms: until,
      hold_s: 900,
      now: at(LM + MIN),
    });
    expect(prompt.hold_until).toBe(formatUtcSeconds(until));
    expect(prompt.notice_at).toBe(formatUtcSeconds(LM + MIN));
    // A notice that went out ten minutes late gives the keeper the whole hold from the notice.
    const late = heldRecord({
      act_hash: HASH,
      signers: [signer(a)],
      until_ms: until,
      hold_s: 900,
      now: at(LM + 11 * MIN + 400),
    });
    expect(late.notice_at).toBe(formatUtcSeconds(LM + 11 * MIN + S));
    expect(late.hold_until).toBe(formatUtcSeconds(LM + 26 * MIN + S));
    expect(() => heldRecord({ act_hash: HASH, signers: [], until_ms: until, hold_s: 46 * 60, now: at(LM) })).toThrow();
  });

  it("round-trips strictly and carries the counted counters for the next judgement", () => {
    const r = heldRecord({
      act_hash: HASH,
      signers: [signer(b, 7), signer(a, 3)],
      until_ms: LM + 16 * MIN,
      hold_s: 900,
      now: at(LM + MIN),
    });
    const text = heldRecordText(r);
    expect(readHeldRecord(text)).toEqual(r);
    expect(countedOf(r)).toEqual(
      new Map([
        [a.cred.credential_id, 3],
        [b.cred.credential_id, 7],
      ]),
    );
    const o = JSON.parse(text) as Record<string, Json>;
    for (const bad of [
      { ...o, extra: 1 },
      { ...o, act12: "0".repeat(12) },
      { ...o, hold_s: 46 * 60 },
      { ...o, hold_until: "soon" },
      { ...o, kind: "accepted" },
      { ...o, counted: [{ credential_id: "x", counter: 1 }] },
    ]) {
      expect(readHeldRecord(canon(bad))).toBeNull();
    }
    for (const junk of ["", "{", "null", "[]", "x".repeat(20_000), JSON.stringify(o, null, 1)]) {
      expect(readHeldRecord(junk)).toBeNull();
    }
  });
});

describe("announceHold", () => {
  const a = passkey(K1);
  const body_c14n = canon(actBody());
  function ports(o: { publish?: "ok" | "throw"; put?: "written" | "exists" | "throw" } = {}) {
    const sent: { subject: string; message: string }[] = [];
    const puts: { key: string; text: string }[] = [];
    const p: HoldPorts = {
      topic: {
        publish: (subject, message) => {
          if (o.publish === "throw") return Promise.reject(new Error("sns down"));
          sent.push({ subject, message });
          return Promise.resolve();
        },
      },
      store: {
        read: async () => ({ state: "absent" as const }),
        scan: async () => ({ keys: [], tampered: [] }),
        putOnce: (key, text) => {
          if (o.put === "throw") return Promise.reject(new Error("s3 down"));
          puts.push({ key, text });
          return Promise.resolve(o.put ?? "written");
        },
      },
      mail: { console_origin: "https://console.wd.example.test" },
    };
    return { p, sent, puts };
  }
  const input = {
    body_c14n,
    act_hash: HASH,
    signers: [signer(a)],
    until_ms: LM + 16 * MIN,
    hold_s: 900,
    now: at(LM + MIN),
  };

  it("publishes HOLD with the time it takes effect, then writes the record once", async () => {
    const { p, sent, puts } = ports();
    const out = await announceHold(p, input);
    expect(out.state).toBe("announced");
    expect(sent).toHaveLength(1);
    expect(sent[0]?.subject).toMatch(/^Warden HOLD [0-9a-f]{12}$/);
    expect(sent[0]?.message).toContain(
      `It can take effect after ${isoSecondWords(formatUtcSeconds(LM + 16 * MIN))}. Once it applies`,
    );
    expect(sent[0]?.message).toContain(K1);
    expect(puts.filter((p) => p.key.startsWith("defend/holds/"))).toEqual([
      { key: holdKey(HASH), text: out.state === "announced" ? heldRecordText(out.record) : "" },
    ]);
  });

  it("gives overlapping wakes one notice and the full cancellation window after delivery", async () => {
    const world = new PlanWorld();
    let now = input.now.late;
    world.bucket.clock = () => now;
    const store = world.store();
    const sent: string[] = [];
    const ports: HoldPorts = {
      store,
      mail: { console_origin: "https://console.wd.example.test" },
      now: () => now,
      topic: {
        publish: (subject) => {
          sent.push(subject);
          now += 5000;
          return Promise.resolve();
        },
      },
    };
    const results = await Promise.all([announceHold(ports, input), announceHold(ports, input)]);
    expect(results.map((r) => r.state).sort()).toEqual(["announced", "exists"]);
    expect(sent).toHaveLength(1);
    const held = await store.read(holdKey(HASH));
    expect(held.state).toBe("present");
    if (held.state === "present") expect(Date.parse(JSON.parse(held.text).hold_until)).toBe(now + input.hold_s * 1000);
  });

  it("writes nothing when the notice fails, so the hold never starts unannounced", async () => {
    const { p, puts } = ports({ publish: "throw" });
    expect(await announceHold(p, input)).toEqual({ state: "notice_failed" });
    expect(puts.filter((p) => (typeof p === "string" ? p : p.key).startsWith("defend/holds/"))).toEqual([]);
  });

  it("reports a record another sweep wrote, and a failed put, without throwing", async () => {
    expect(await announceHold(ports({ put: "exists" }).p, input)).toEqual({ state: "exists" });
    expect(await announceHold(ports({ put: "throw" }).p, input)).toEqual({ state: "store_failed" });
  });
});

describe("holdGate", () => {
  const a = passkey("k_alice");
  const until = LM + 16 * MIN;
  const record = heldRecord({ act_hash: HASH, signers: [signer(a)], until_ms: until, hold_s: 900, now: at(LM + MIN) });
  const notAfter = LM + 15 * MIN;
  const gate = (now: number, o: { cancelled?: boolean; rec?: typeof record | null } = {}) =>
    holdGate({
      act_hash: HASH,
      record: o.rec === undefined ? record : o.rec,
      not_after_ms: notAfter,
      now: at(now),
      cancelled: o.cancelled ?? false,
    });

  it("runs only on a sweep a settle minute after the hold's end", () => {
    expect(gate(until)).toBe("wait");
    expect(gate(until + HOLD_SETTLE_S * S - 1)).toBe("wait");
    expect(gate(until + HOLD_SETTLE_S * S)).toBe("execute");
  });

  it("never runs an act whose notice was never recorded, or a record for another act", () => {
    expect(gate(until + 2 * MIN, { rec: null })).toBe("wait");
    const other = heldRecord({
      act_hash: "f".repeat(64),
      signers: [],
      until_ms: until,
      hold_s: 900,
      now: at(LM + MIN),
    });
    expect(gate(until + 2 * MIN, { rec: other })).toBe("wait");
  });

  it("stops at a listed cancel, before or after the hold's end", () => {
    expect(gate(LM + 2 * MIN, { cancelled: true })).toBe("cancelled");
    expect(gate(until + 2 * MIN, { cancelled: true })).toBe("cancelled");
  });

  it("holds check 8's bound at execution: past not_after, one sweep window after the hold, then expired", () => {
    const edge = until + HELD_GRACE_S * S;
    expect(
      holdGate({
        act_hash: HASH,
        record,
        not_after_ms: notAfter,
        now: { early: edge - S, late: edge },
        cancelled: false,
      }),
    ).toBe("execute");
    expect(gate(edge + S)).toBe("expired");
    expect(gate(until + 2 * 24 * 60 * MIN)).toBe("expired");
    for (const t of [until, edge, edge + S, until + 3 * 60 * MIN]) {
      expect(gate(t) === "expired").toBe(heldRanOut(until, notAfter, { late: t }));
    }
    // A critical act still inside its own life is not expired by the grace.
    const longLife = holdGate({
      act_hash: HASH,
      record,
      not_after_ms: LM + 60 * MIN,
      now: at(until + 20 * MIN),
      cancelled: false,
    });
    expect(longLife).toBe("execute");
  });

  it("counts held records not yet decided, once each", () => {
    const other = heldRecord({ act_hash: "e".repeat(64), signers: [], until_ms: until, hold_s: 900, now: at(LM) });
    expect(holdsPending([record, other, record], () => false)).toBe(2);
    expect(holdsPending([record, other], (h) => h === HASH)).toBe(1);
    expect(holdsPending([], () => false)).toBe(0);
  });
});

describe("judgeCancel", () => {
  const CREATED = "2026-10-09T12:05:00Z";
  const NOT_AFTER = "2026-10-09T12:20:00Z";
  const T = Date.UTC(2026, 9, 9, 12, 6, 0);
  function cancelBody(o: Record<string, Json> = {}): Record<string, Json> {
    return {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: INSTANCE,
      hub_account_id: HUB,
      created: CREATED,
      not_after: NOT_AFTER,
      nonce: "Q2FuY2VsTm9uY2VBQUFBQUFB",
      note: "Not me.",
      act_hash: HASH,
      ...o,
    };
  }
  function filed(k: TestKey, body = cancelBody(), sigOpts: Parameters<typeof signAct>[2] = {}): string {
    return canon({ body, sig: signAct(k, canon(body), sigOpts) });
  }
  function ctx(stored: string, r: Roster, o: Partial<CancelContext> = {}): CancelContext {
    return {
      stored,
      last_modified_ms: T,
      env: { instance_id: INSTANCE, hub_account_id: HUB },
      roster: r,
      waiting: (h) => h === HASH,
      ...o,
    };
  }

  it("accepts any key of any confirmed keeper, at any class, frozen too, and names the act", () => {
    const synced = passkey("k_alice");
    const frozen = passkey("k_bob", { state: "frozen" });
    const strict = roster([keeper("k_alice", [synced]), keeper("k_bob", [frozen])], {
      "assurance.key_floor.defend": "device_bound",
      "assurance.key_floor.defend_critical": "device_bound",
    });
    expect(judgeCancel(ctx(filed(synced), strict))).toEqual({
      outcome: "accepted",
      act_hash: HASH,
      keeper_id: "k_alice",
      credential_id: synced.cred.credential_id,
      at_ms: T,
    });
    expect(judgeCancel(ctx(filed(frozen), strict)).outcome).toBe("accepted");
  });

  it("does not judge the counter: a clone or a second tab can only stop an act", () => {
    const hw = passkey("k_alice", { key_class: "device_bound", mark: { last_counter: 9, last_counter_at: T } });
    const r = roster([keeper("k_alice", [hw])]);
    expect(judgeCancel(ctx(filed(hw, cancelBody(), { counter: 3 }), r)).outcome).toBe("accepted");
  });

  it("refuses a stranger, a pending keeper, a revoked or distrusted key", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    expect(judgeCancel(ctx(filed(passkey("k_mallory")), r))).toEqual({ outcome: "refused", why: "not_keeper" });
    expect(judgeCancel(ctx(filed(a), roster([keeper("k_alice", [a], "pending_confirm")])))).toMatchObject({
      why: "not_keeper",
    });
    for (const state of ["revoked", "distrusted"] as const) {
      const k = passkey("k_alice", { state });
      expect(judgeCancel(ctx(filed(k), roster([keeper("k_alice", [k])])))).toMatchObject({ why: "not_keeper" });
    }
  });

  it("refuses a bad signature, the confirm tag, another origin and a changed body", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const body = cancelBody();
    for (const sig of [
      signAct(a, canon(body), { tag: "WDDC" }),
      signAct(a, canon(body), { origin: "https://evil.example.test" }),
      signAct(a, canon(cancelBody({ note: "Other." }))),
      signAct(a, canon(body), { untagged: true }),
    ]) {
      expect(judgeCancel(ctx(canon({ body, sig }), r))).toEqual({ outcome: "refused", why: "signature" });
    }
  });

  it("refuses a cancel for another install, an act that is not waiting, and out-of-time filings", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    expect(judgeCancel(ctx(filed(a, cancelBody({ instance_id: "staging" })), r))).toMatchObject({ why: "schema" });
    expect(judgeCancel(ctx(filed(a, cancelBody({ hub_account_id: "999988887777" })), r))).toMatchObject({
      why: "schema",
    });
    expect(judgeCancel(ctx(filed(a), r, { waiting: () => false }))).toMatchObject({ why: "unknown_act" });
    expect(judgeCancel(ctx(filed(a), r, { last_modified_ms: Date.UTC(2026, 9, 9, 12, 20, 1) }))).toMatchObject({
      why: "expired",
    });
    expect(judgeCancel(ctx(filed(a), r, { last_modified_ms: Date.UTC(2026, 9, 9, 11, 59, 59) }))).toMatchObject({
      why: "future",
    });
    const long = formatUtcSeconds(Date.UTC(2026, 9, 9, 12, 5, 0) + (CANCEL_MAX_SPAN_S + 1) * S);
    expect(judgeCancel(ctx(filed(a, cancelBody({ not_after: long })), r))).toMatchObject({ why: "stale" });
  });

  it("refuses an act body, extra keys and junk as schema, and never throws", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const act = actBody();
    expect(judgeCancel(ctx(canon({ body: act, sig: signAct(a, canon(act)) }), r))).toMatchObject({ why: "schema" });
    const body = cancelBody();
    const sig = signAct(a, canon(body));
    expect(judgeCancel(ctx(canon({ body, sig, extra: 1 }), r))).toMatchObject({ why: "schema" });
    expect(judgeCancel(ctx(canon({ body: { ...body, words: ["a"] }, sig }), r))).toMatchObject({ why: "schema" });
    for (const junk of [
      "",
      "{",
      "null",
      "[1]",
      '{"body":1,"sig":2}',
      "x".repeat(70_000),
      JSON.stringify({ body, sig }, null, 1),
    ]) {
      expect(judgeCancel(ctx(junk, r))).toMatchObject({ outcome: "refused", why: "schema" });
    }
  });

  it("files under its own tagged hash, and stops only the act it names", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const v = judgeCancel(ctx(filed(a), r));
    expect(cancelKey(HASH, cancelHash(canon(cancelBody())))).toMatch(
      /^console\/defend\/cancels\/[0-9a-f]{64}\/[0-9a-f]{64}\.json$/,
    );
    expect(cancels([v], HASH)).toBe(true);
    expect(cancels([v], "f".repeat(64))).toBe(false);
    expect(cancels([{ outcome: "refused", why: "signature" }], HASH)).toBe(false);
  });
});

describe("the per-keeper cap on standard acts", () => {
  const read = (policy: Record<string, Json> = {}) => roster([], policy).read;
  const DAY = "2026-10-09";

  it("is 12 a day by default, or the signed cap inside its bounds", () => {
    expect(keeperActCap(read())).toBe(12);
    expect(keeperActCap(read({ "assurance.unlocked_caps": { defend_act: 6 } }))).toBe(6);
    expect(keeperActCap(read({ "assurance.unlocked_caps": { defend_act: 2 } }))).toBe(12);
    expect(keeperActCap(read({ "assurance.unlocked_caps": { defend_act: 13 } }))).toBe(12);
  });

  it("counts in fixed slots per keeper and UTC day of the request, spent only when every slot is taken", () => {
    const keys = keeperActSlotKeys(K1, aws(LM), read());
    expect(keys).toHaveLength(12);
    expect(keys[0]).toBe(`defend/slots/keeper/${K1}/defend_act/${DAY}/00.json`);
    expect(keeperCapSpent(new Set(keys.slice(0, 11)), K1, aws(LM), read())).toBe(false);
    expect(keeperCapSpent(new Set(keys), K1, aws(LM), read())).toBe(true);
    // Another keeper's slots, or another day's, are not this keeper's.
    expect(keeperCapSpent(new Set(keys), K2, aws(LM), read())).toBe(false);
    expect(keeperCapSpent(new Set(keys), K1, aws(LM + 24 * 60 * MIN), read())).toBe(false);
    expect(() => keeperActSlotKeys("k_alice/../x", aws(LM), read())).toThrow(RangeError);
  });

  it("lets two sweeps racing for the last slot both claim it only once", async () => {
    const taken = new Set<string>();
    const store = {
      putIfAbsent: async (k: string) => {
        await Promise.resolve();
        if (taken.has(k)) return false;
        taken.add(k);
        return true;
      },
    };
    const keys = keeperActSlotKeys(K1, aws(LM), read());
    for (const k of keys.slice(0, 11)) taken.add(k);
    const [x, y] = await Promise.all([
      claimKeeperAct(store, K1, aws(LM), read()),
      claimKeeperAct(store, K1, aws(LM), read()),
    ]);
    expect([x.ok, y.ok].sort()).toEqual([false, true]);
    expect([x, y].find((c) => !c.ok)).toEqual({ ok: false, reason: "cap_hit" });
    expect(keeperCapSpent(taken, K1, aws(LM), read())).toBe(true);
    const broken = { putIfAbsent: async () => Promise.reject(new Error("s3 down")) };
    expect(await claimKeeperAct(broken, K2, aws(LM), read())).toEqual({ ok: false, reason: "store_failed" });
  });
});

function at(ms: number): { early: number; late: number } {
  return { early: ms, late: ms };
}

// A response plan's held tranche is held like one critical act over the plan hash.
describe("announcePlanHold", () => {
  const a = passkey(K1);
  const near = caseActor(
    "near",
    "principal",
    { kind: "iam.role", target: roleTarget("near") },
    {
      entry: "linked",
      keeper_added: true,
    },
  );
  const key = caseActor(
    "key",
    "access_key",
    { kind: "iam.access_key", target: keyTarget("ci", "k1") },
    {
      role_in_case: "origin",
    },
  );
  const plan = buildPlanFor(caseOf([key, near]), {
    inventory: inventory({
      users: { [String(userTarget("ci").unique_id)]: PLAIN_USER },
      roles: { [String(roleTarget("near").unique_id)]: NO_CONSUMERS },
    }),
  });
  const PLAN_HASH = planHash(canon(plan as unknown as Json));
  const input = {
    plan,
    plan_hash: PLAN_HASH,
    signers: [signer(a)],
    until_ms: LM + 15 * MIN,
    hold_s: 15 * 60,
    now: { early: LM + MIN, late: LM + MIN },
  };
  function ports(publish: "ok" | "throw" = "ok") {
    const sent: { subject: string; message: string }[] = [];
    const puts: string[] = [];
    const p: HoldPorts = {
      topic: {
        publish: (subject, message) =>
          publish === "throw"
            ? Promise.reject(new Error("sns down"))
            : Promise.resolve(void sent.push({ subject, message })),
      },
      store: {
        read: async () => ({ state: "absent" as const }),
        scan: async () => ({ keys: [], tampered: [] }),
        putOnce: (key) => {
          puts.push(key);
          return Promise.resolve("written" as const);
        },
      },
      mail: { console_origin: "https://console.wd.example.test" },
    };
    return { p, sent, puts };
  }

  it("publishes HOLD with the held steps in the preview's words and the plan's seal, then writes the record once", async () => {
    const { p, sent, puts } = ports();
    const out = await announcePlanHold(p, input);
    expect(out.state).toBe("announced");
    expect(sent[0]?.subject).toBe(`Warden HOLD p-${PLAN_HASH.slice(0, 12)}`);
    const held = plan.preview.filter((l) => l.startsWith("3. ") || l.startsWith("(3) "));
    for (const l of held) expect(sent[0]?.message).toContain(l);
    expect(sent[0]?.message).not.toContain(plan.preview.find((l) => l.startsWith("1. ")) as string);
    expect(sent[0]?.message).toContain("Once they apply, each step ends by itself at the end of its time box.");
    expect(sent[0]?.message).not.toMatch(/cancel/i);
    expect(puts.filter((p) => p.startsWith("defend/holds/"))).toEqual([holdKey(PLAN_HASH)]);
    if (out.state === "announced") expect(out.record.act_hash).toBe(PLAN_HASH);
  });

  it("writes nothing when the notice fails, so the plan's hold never starts unannounced", async () => {
    const { p, puts } = ports("throw");
    expect((await announcePlanHold(p, input)).state).toBe("notice_failed");
    expect(puts.filter((p) => p.startsWith("defend/holds/"))).toEqual([]);
  });

  it("lets a keeper's cancel name the plan hash while the held tranche waits", () => {
    const body = {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: INSTANCE,
      hub_account_id: HUB,
      created: formatUtcSeconds(LM),
      not_after: formatUtcSeconds(LM + 20 * MIN),
      nonce: "Q2FuY2VsTm9uY2VBQUFBQUFB",
      note: "Not me.",
      act_hash: PLAN_HASH,
    };
    const v = judgeCancel({
      stored: canon({ body, sig: signAct(a, canon(body)) }),
      last_modified_ms: LM + MIN,
      env: { instance_id: INSTANCE, hub_account_id: HUB },
      roster: roster([keeper(K1, [a])]),
      waiting: (h) => h === PLAN_HASH,
    });
    expect(v.outcome).toBe("accepted");
    expect(cancels([v], PLAN_HASH)).toBe(true);
  });
});
