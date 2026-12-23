import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { s3Client } from "../awslite/s3.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { actHash } from "./challenge.js";
import { type DefendEntry, type EchoLogs, Ledger, loadLedger } from "./ledger.js";
import { type CallDraft, executeAccepted, type Hands, reconcile } from "./reconcile.js";
import { DefendStore, type StoreS3 } from "./store.js";

// (6 crash.prop.test.ts): fault injection at every ledger write and every call, with eventually consistent reads, a
// trail that lags or cannot be read, and calls that land after their answer was lost. Within three sweeps after the
// crash the world is fully applied with its revert due (a step left `unknown` excepted: its inverse is issued at revert
// regardless), or fully as before; never an effect with no live act behind it; and no call happened that a stored
// intent did not describe.

type Obj = { [k: string]: Json };
const ROOT = "wardensec/prod/";
const CREDS = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40), sessionToken: "t" };
const BUILD = "b".repeat(64);
const ANCHOR = { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 };
const T0 = Date.UTC(2026, 9, 19, 12, 0, 0);
const ROLE = "arn:aws:iam::444455556666:role/ci-deployer";
const OTHER = "arn:aws:iam::444455556666:role/other";

const vector = JSON.parse(readFileSync(join(import.meta.dirname, "__vectors__", "records", "00.json"), "utf8")) as {
  text: string;
};
const REQUEST = JSON.parse(vector.text) as Obj;

const FORWARD: readonly [string, Obj][] = [
  ["attach_role_policy", { PolicyArn: "arn:aws:iam::444455556666:policy/wardensec-defend-denyall" }],
  ["tag_role", { Key: "wd-quarantine", Value: "yes" }],
  [
    "put_role_permissions_boundary",
    { PermissionsBoundary: "arn:aws:iam::444455556666:policy/wardensec-defend-denyall" },
  ],
];
const INVERSE: Readonly<Record<string, string>> = {
  attach_role_policy: "detach_role_policy",
  tag_role: "untag_role",
  put_role_permissions_boundary: "restore_role_permissions_boundary",
};

/** The recorded request with `steps[n]` forward steps on item n (one or two items). */
function request(steps: readonly number[]): { request: Obj; act_hash: string } {
  const body = structuredClone(REQUEST.body as Obj);
  body.created = "2026-10-19T11:59:00Z";
  body.not_after = "2026-10-19T12:14:00Z";
  const items = (body.plan as Obj).items as Obj[];
  const base = items[0] as Obj;
  const out: Obj[] = [];
  for (const [n, count] of steps.entries()) {
    const item = structuredClone(base);
    const arn = n === 0 ? ROLE : OTHER;
    (item.target as Obj).arn = arn;
    (item.target as Obj).unique_id = n === 0 ? "AROAEXAMPLEROLEID0001" : "AROAEXAMPLEEXAMPLE99";
    (item.binding as Obj).forward = FORWARD.slice(0, count).map(([op, params], i) => ({
      account: "444455556666",
      i,
      op,
      params,
      region: "global",
      resource_arn: arn,
    }));
    out.push(item);
  }
  (body.plan as Obj).items = out;
  return { request: { body, sigs: REQUEST.sigs as Json }, act_hash: actHash(canon(body)) };
}

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

class Crash extends Error {}

type CallFault = "ok" | "error" | "lost_before" | "lost_after" | "late";
type PutFault = "ok" | "fail_before" | "fail_after";

/** A world of effects, a versioned bucket and a trail, with faults the test schedules. */
class World {
  t = T0;
  readonly bucket = new Bucket("wd-state");
  /** Per `item/step`: the effect's history, [time it took hold, on]. */
  readonly effects = new Map<string, [number, boolean][]>();
  readonly trailRecords: { key: string; landed: number }[] = [];
  readonly calls: { access_key_id: string; described: boolean }[] = [];
  readonly priorsRead: CallDraft[] = [];
  /** Faults for the current sweep: when set, each operation draws from it; `crashAt` ends the sweep's operations. */
  faulty = false;
  crashAt = Number.POSITIVE_INFINITY;
  ops = 0;
  keyCounter = 0;
  readLag = 30_000;
  trailLag = 180_000;
  trailUnreadable = 0.2;
  constructor(readonly rand: () => number) {}

  tick(): void {
    this.t += Math.floor(this.rand() * 2_000);
  }
  /** Counts one operation; past the crash point every operation fails. */
  op(): "crash" | "at_crash" | "go" {
    this.ops++;
    if (!this.faulty) return "go";
    if (this.ops > this.crashAt) return "crash";
    return this.ops === this.crashAt ? "at_crash" : "go";
  }
  truth(key: string, at: number): boolean {
    const h = (this.effects.get(key) ?? []).filter(([t]) => t <= at).sort((a, b) => a[0] - b[0]);
    return h.at(-1)?.[1] ?? false;
  }
  set(key: string, at: number, on: boolean): void {
    const h = this.effects.get(key) ?? [];
    h.push([at, on]);
    this.effects.set(key, h);
  }
  intentStored(accessKeyId: string): boolean {
    return this.bucket.objects.some((o) => {
      const text = o.body.toString("utf8");
      return (
        o.key.startsWith(`${ROOT}defend/ledger/`) &&
        o.kind === "version" &&
        text.includes(accessKeyId) &&
        /"kind":"(intent|revert_intent)"/.test(text)
      );
    });
  }

  store(): DefendStore {
    const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: this.bucket.transport });
    const put =
      <A extends unknown[], R>(f: (...a: A) => Promise<R>) =>
      async (...a: A): Promise<R> => {
        const o = this.op();
        this.tick();
        let fault: PutFault = "ok";
        if (o === "crash") fault = "fail_before";
        else if (o === "at_crash" || (this.faulty && this.rand() < 0.08))
          fault = this.rand() < 0.5 ? "fail_before" : "fail_after";
        if (fault === "fail_before") throw new Crash("put lost");
        const r = await f(...a);
        if (fault === "fail_after") throw new Crash("answer lost");
        return r;
      };
    const wrapped: StoreS3 = {
      listObjectVersions: (...a) => s3.listObjectVersions(...a),
      listAllVersions: (...a) => s3.listAllVersions(...a),
      versionsOfKey: (...a) => s3.versionsOfKey(...a),
      getObject: (...a) => s3.getObject(...a),
      putObjectIfAbsent: put((...a: Parameters<StoreS3["putObjectIfAbsent"]>) => s3.putObjectIfAbsent(...a)),
      putObjectIfMatch: put((...a: Parameters<StoreS3["putObjectIfMatch"]>) => s3.putObjectIfMatch(...a)),
    };
    return new DefendStore({ s3: wrapped, bucket: "wd-state", instance: "prod" });
  }

  hands(act_hash: string): Hands {
    const key = (c: { item: Json; step: Json }): string => `${String(c.item)}/${String(c.step)}`;
    return {
      prior: (_h, call) => {
        this.priorsRead.push(call);
        return Promise.resolve({ attached: 3 });
      },
      session: (_h, _call, mode) => {
        if (this.op() === "crash") return Promise.reject(new Crash("no session"));
        this.keyCounter++;
        return Promise.resolve({
          role_arn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
          session_name: `wd-${mode === "act" ? "a" : "r"}-${act_hash.slice(0, 32)}`,
          source_identity: `wd-defend-${act_hash.slice(0, 32)}`,
          access_key_id: `ASIA${String(this.keyCounter).padStart(16, "0")}`,
          mode,
          expires: "2026-10-19T13:00:00Z",
        });
      },
      call: (_h, c) => {
        const o = this.op();
        this.tick();
        const session = c.session as Obj;
        const akid = String(session.access_key_id);
        this.calls.push({ access_key_id: akid, described: this.intentStored(akid) });
        const forward = Object.hasOwn(INVERSE, String(c.op));
        let fault: CallFault = "ok";
        if (o === "crash") fault = "lost_before";
        else if (o === "at_crash") fault = this.rand() < 0.5 ? "late" : "lost_after";
        else if (this.faulty && this.rand() < 0.3) {
          const r = this.rand();
          fault = r < 0.25 ? "lost_before" : r < 0.5 ? "lost_after" : r < 0.75 ? "late" : forward ? "error" : "late";
        }
        const k = key(c as { item: Json; step: Json });
        const was = this.truth(k, this.t);
        if (fault === "lost_before") return Promise.reject(new Crash("timeout"));
        if (fault === "error") return Promise.resolve({ outcome: "AccessDenied", aws_request_id: "req-err" });
        const landed = fault === "late" ? this.t + 1 + Math.floor(this.rand() * 20_000) : this.t;
        this.set(k, landed, forward);
        this.trailRecords.push({ key: akid, landed });
        if (fault !== "ok") return Promise.reject(new Crash("answer lost"));
        return Promise.resolve({ outcome: was === forward ? "already" : "ok", aws_request_id: "req-1" });
      },
      observe: (_h, c) => {
        const lag = Math.floor(this.rand() * this.readLag);
        return Promise.resolve(this.truth(key(c as { item: Json; step: Json }), this.t - lag) ? "effect" : "none");
      },
      trail: (_h, c) => {
        if (this.rand() < this.trailUnreadable) return Promise.reject(new Error("trail not readable"));
        const akid = String((c.session as Obj).access_key_id);
        const lag = Math.floor(this.rand() * this.trailLag);
        return Promise.resolve(
          this.trailRecords.some((r) => r.key === akid && r.landed + lag <= this.t) ? "seen" : "not_seen",
        );
      },
      inverse: (_h, f) => ({
        item: f.item as number,
        step: f.step as number,
        op: INVERSE[String(f.op)] as string,
        account: String(f.account),
        region: String(f.region),
        resource_arn: String(f.resource_arn),
        params: {},
      }),
    };
  }

  entries(): DefendEntry[] {
    return this.bucket.objects
      .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`) && o.kind === "version")
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .map((o) => {
        const p = parseCanonical(o.body.toString("utf8"));
        if (!p.ok) throw new Error("bad entry");
        return p.value as DefendEntry;
      });
  }
}

const echo: EchoLogs = { putLogEvents: () => Promise.resolve({}) };

async function openLedger(w: World): Promise<Ledger> {
  const loaded = await loadLedger(w.store());
  if (!loaded.ok) throw new Error(`ledger ${loaded.reason}`);
  return new Ledger({
    store: w.store(),
    loaded,
    echo,
    verifier_build: BUILD,
    authority_anchor: ANCHOR,
    now: () => w.t,
  });
}

interface Scenario {
  readonly seed: number;
  readonly steps: readonly number[];
  /** How long before the crashing sweep the act was accepted: under 10 minutes later it converges forward, else back. */
  readonly acceptAgeMs: number;
}

async function play(s: Scenario): Promise<{ w: World; act_hash: string; acceptedStored: boolean }> {
  const rand = rng(s.seed);
  const w = new World(rand);
  const { request: req, act_hash } = request(s.steps);
  // Sweep 1: accept and execute, with faults and a crash somewhere among its operations.
  w.faulty = true;
  w.crashAt = 1 + Math.floor(rand() * 24);
  try {
    const ledger = await openLedger(w);
    w.t = T0 - s.acceptAgeMs;
    const acc = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T13:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    w.t = Math.max(w.t, T0);
    if (acc.ok)
      await executeAccepted(
        { ledger, hands: w.hands(act_hash), now: () => w.t, mayStartEffect: () => true },
        acc.entry,
      );
  } catch (e) {
    if (!(e instanceof Crash)) throw e;
  }
  w.faulty = false;
  // Three sweeps, a minute apart, the first within 30 s of the crash (an S3 event can wake one at once).
  w.t += Math.floor(rand() * 30_000);
  for (let i = 0; i < 3; i++) {
    const ledger = await openLedger(w);
    await reconcile({ ledger, hands: w.hands(act_hash), now: () => w.t, mayStartEffect: () => true }, w.entries());
    w.t += 60_000;
  }
  const acceptedStored = w.entries().some((e) => e.kind === "accepted");
  return { w, act_hash, acceptedStored };
}

async function check(s: Scenario): Promise<void> {
  const { w, act_hash, acceptedStored } = await play(s);
  const settle = w.t + 60_000;
  const ledger = await openLedger(w);
  const entries = w.entries();
  const unknown = new Set(
    entries
      .filter((e) => e.kind === "applied" && (e.call as Obj).outcome === "unknown")
      .map((e) => `${String((e.call as Obj).item)}/${String((e.call as Obj).step)}`),
  );
  const label = `seed ${s.seed} steps ${s.steps.join(",")} age ${s.acceptAgeMs}`;
  // A young act never settles on `unknown`: it re-issues instead.
  if (s.acceptAgeMs === 0) expect([...unknown], label).toEqual([]);
  for (const c of w.calls) expect(c.described, `${label}: a call with no stored intent`).toBe(true);
  if (!acceptedStored) expect(w.calls, label).toEqual([]);
  for (const [n, count] of s.steps.entries()) {
    const live = ledger.state.active.get(`${act_hash.slice(0, 12)}.${n}`);
    for (let step = 0; step < count; step++) {
      const on = w.truth(`${n}/${step}`, settle);
      if (live === undefined) expect(on, `${label}: item ${n} step ${step} on with no live act`).toBe(false);
      else if (!unknown.has(`${n}/${step}`))
        expect(on, `${label}: item ${n} step ${step} off on a live act`).toBe(true);
    }
    if (live !== undefined) expect(live.expires_at, label).toBe("2026-10-19T13:00:00Z");
  }
  // At rest: a fourth sweep makes no call at all.
  const before = w.calls.length;
  await reconcile({ ledger, hands: w.hands(act_hash), now: () => w.t, mayStartEffect: () => true }, entries);
  expect(w.calls.length, `${label}: not at rest`).toBe(before);
}

const RUNS = 150;
const stepsFor = (seed: number): number[] => [1 + (seed % 3), 1 + ((seed >> 2) % 3)].slice(0, 1 + ((seed >> 4) % 2));

describe("crash reconciliation", { timeout: 60_000 }, () => {
  it("converges forward within three sweeps of a crash on a young act", async () => {
    for (let seed = 1; seed <= RUNS; seed++) await check({ seed, steps: stepsFor(seed), acceptAgeMs: 0 });
  });

  it("converges back within three sweeps when the act is older than ten minutes", async () => {
    for (let seed = 1001; seed <= 1000 + RUNS; seed++)
      await check({ seed, steps: stepsFor(seed), acceptAgeMs: 594_000 });
  });
});

describe("the reconciliation rules, one at a time", () => {
  /** Accepts a one-item act at T0 whose first call's answer is lost (it did not land), leaving its intent open. */
  async function openIntent(steps = [1]) {
    const w = new World(rng(7));
    const { request: req, act_hash } = request(steps);
    const ledger = await openLedger(w);
    const acc = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T13:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    if (!acc.ok) throw new Error("accept");
    const hands = { ...w.hands(act_hash), call: () => Promise.reject(new Crash("timeout")) };
    await executeAccepted({ ledger, hands, now: () => w.t, mayStartEffect: () => true }, acc.entry);
    return { w, act_hash };
  }

  async function sweepWith(w: World, act_hash: string, over: Partial<Hands>, gate = true) {
    const ledger = await openLedger(w);
    const before = w.calls.length;
    const r = await reconcile(
      { ledger, hands: { ...w.hands(act_hash), ...over }, now: () => w.t, mayStartEffect: () => gate },
      w.entries(),
    );
    return { r, calls: w.calls.length - before, kinds: w.entries().map((e) => e.kind) };
  }

  it("makes no call when its intent cannot be stored", async () => {
    const w = new World(rng(3));
    const { request: req, act_hash } = request([1]);
    const ledger = await openLedger(w);
    const acc = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T13:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    if (!acc.ok) throw new Error("accept");
    w.faulty = true;
    w.crashAt = w.ops; // the next ledger write fails before it is stored
    await executeAccepted({ ledger, hands: w.hands(act_hash), now: () => w.t, mayStartEffect: () => true }, acc.entry);
    expect(w.calls).toEqual([]);
  });

  it("waits out the propagation window before reading", async () => {
    const { w, act_hash } = await openIntent();
    w.t += 30_000;
    const { r, calls } = await sweepWith(w, act_hash, {});
    expect(r.waiting).toBe(1);
    expect(calls).toBe(0);
  });

  it("re-issues a young act's open call under a new intent that keeps the first prior", async () => {
    const { w, act_hash } = await openIntent();
    w.t += 61_000;
    const { calls, kinds } = await sweepWith(w, act_hash, {});
    expect(calls).toBe(1);
    expect(kinds).toEqual(["accepted", "intent", "intent", "applied"]);
    expect(w.priorsRead).toHaveLength(1);
    const intents = w.entries().filter((e) => e.kind === "intent");
    const [first, second] = intents.map((e) => (e.call as Obj).recorded_prior);
    expect(first).toEqual({ attached: 3 });
    expect(second).toEqual(first);
  });

  it("on an old act compensates an unanswered call unless both sources confirm its effect", async () => {
    const cases: [string, Partial<Hands>, string[]][] = [
      [
        "both none",
        { observe: () => Promise.resolve("none"), trail: () => Promise.resolve("not_seen") },
        ["applied", "revert_intent", "applied", "compensated"],
      ],
      ["both effect", { observe: () => Promise.resolve("effect"), trail: () => Promise.resolve("seen") }, ["applied"]],
      [
        "read none, trail seen",
        { observe: () => Promise.resolve("none"), trail: () => Promise.resolve("seen") },
        ["applied", "revert_intent", "applied", "compensated"],
      ],
      [
        "trail unreadable",
        { observe: () => Promise.resolve("none"), trail: () => Promise.reject(new Error("x")) },
        ["applied", "revert_intent", "applied", "compensated"],
      ],
    ];
    for (const [name, over, tail] of cases) {
      const { w, act_hash } = await openIntent();
      w.t += 11 * 60_000;
      const { kinds } = await sweepWith(w, act_hash, over);
      expect(kinds.slice(2), name).toEqual(tail);
      const outcome = (w.entries().find((e) => e.kind === "applied")?.call as Obj | undefined)?.outcome;
      if (name === "both effect") expect(outcome, name).toBe("already");
      if (name !== "both effect") expect(outcome, name).toBe("unknown");
    }
  });

  it("always re-issues an open inverse, even when the target reads as already undone", async () => {
    const { w, act_hash } = await openIntent([2]);
    // Second step fails outright: compensation starts, and its inverse's answer is lost.
    w.t += 61_000;
    let n = 0;
    await sweepWith(w, act_hash, {
      call: (_h, c) => {
        n++;
        if (n === 1) return w.hands(act_hash).call(act_hash, c);
        if (n === 2) return Promise.resolve({ outcome: "AccessDenied" });
        return Promise.reject(new Crash("timeout"));
      },
    });
    expect(
      w
        .entries()
        .map((e) => e.kind)
        .slice(-2),
    ).toEqual(["step_failed", "revert_intent"]);
    w.t += 61_000;
    const { calls, kinds } = await sweepWith(w, act_hash, { observe: () => Promise.resolve("none") });
    expect(calls).toBe(1);
    expect(kinds.slice(-1)).toEqual(["compensated"]);
  });

  it("ends an item whose one-write step was refused without sending an undo", async () => {
    // the attach was refused, and so was its undo, every minute for an hour. A refused call did not happen.
    const w = new World(rng(7));
    const { request: req, act_hash } = request([1]);
    const ledger = await openLedger(w);
    const acc = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T13:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    if (!acc.ok) throw new Error("accept");
    let n = 0;
    const refuse: Partial<Hands> = {
      call: () => {
        n++;
        return Promise.resolve({ outcome: "AccessDenied" });
      },
    };
    const hands = { ...w.hands(act_hash), ...refuse };
    await executeAccepted({ ledger, hands, now: () => w.t, mayStartEffect: () => true }, acc.entry);
    const first = await sweepWith(w, act_hash, refuse);
    expect(first.kinds.slice(-3)).toEqual(["intent", "step_failed", "compensated"]);
    const end = w.entries().at(-1)?.call as Obj;
    expect([end.op, end.outcome]).toEqual(["attach_role_policy", "NoMutation"]);
    const tried = n;
    for (let sweep = 0; sweep < 3; sweep++) {
      w.t += 61_000;
      const again = await sweepWith(w, act_hash, refuse);
      expect(again.kinds).toEqual(first.kinds);
    }
    expect(n).toBe(tried);
  });

  it("keeps undoing a refused step re-issued over an unanswered call: the first may have landed", async () => {
    const { w, act_hash } = await openIntent();
    w.t += 61_000;
    let n = 0;
    const refuse: Partial<Hands> = {
      call: () => {
        n++;
        return Promise.resolve({ outcome: "AccessDenied" });
      },
    };
    const first = await sweepWith(w, act_hash, refuse);
    expect(first.kinds.slice(-4)).toEqual(["intent", "step_failed", "revert_intent", "step_failed"]);
    expect(first.kinds).not.toContain("compensated");
    const tried = n;
    w.t += 61_000;
    const again = await sweepWith(w, act_hash, refuse);
    expect(again.kinds).not.toContain("compensated");
    expect(n).toBeGreaterThan(tried);
  });

  it("cannot resume forward execution after partial cleanup begins and a renewal arrives", async () => {
    const w = new World(rng(11));
    const req = request([2]).request;
    const body = req.body as Obj;
    const item = ((body.plan as Obj).items as Obj[])[0] as Obj;
    item.time_box_s = 60;
    const act_hash = actHash(canon(body));
    const ledger = await openLedger(w);
    const accepted = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T12:01:00Z",
    });
    if (!accepted.ok) throw new Error("accept");
    let gateChecks = 0;
    await executeAccepted(
      {
        ledger,
        hands: w.hands(act_hash),
        now: () => w.t,
        mayStartEffect: () => gateChecks++ === 0,
      },
      accepted.entry,
    );
    expect(w.entries().filter((e) => e.kind === "intent")).toHaveLength(1);
    w.t = T0 + 60_000;
    await sweepWith(w, act_hash, { call: () => Promise.reject(new Crash("undo reply lost")) });
    expect(w.entries().at(-1)?.kind).toBe("revert_intent");
    const renewed = await (await openLedger(w)).append({
      kind: "renewed",
      act_hash,
      expires_at: "2026-10-19T12:09:00Z",
    });
    expect(renewed.ok).toBe(true);
    w.t += 61_000;
    const cooled = await sweepWith(w, act_hash, {});
    expect(cooled.kinds.at(-1)).toBe("compensated");
    expect(w.entries().filter((e) => e.kind === "intent")).toHaveLength(1);
  });

  it("finishes an age-based compensation that a shut gate interrupted between two inverses", async () => {
    const w = new World(rng(11));
    const { request: req, act_hash } = request([3]);
    const ledger = await openLedger(w);
    const acc = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T13:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    if (!acc.ok) throw new Error("accept");
    const gate = (open: number) => {
      let left = open;
      return () => left-- > 0;
    };
    // Steps 0 and 1 land; the gate shuts before step 2 has an intent.
    await executeAccepted({ ledger, hands: w.hands(act_hash), now: () => w.t, mayStartEffect: gate(2) }, acc.entry);
    expect(w.entries().filter((e) => e.kind === "intent")).toHaveLength(2);
    // Past ten minutes: compensation starts, the inverse of step 1 lands, the gate shuts before step 0's.
    w.t += 11 * 60_000;
    const first = await openLedger(w);
    await reconcile({ ledger: first, hands: w.hands(act_hash), now: () => w.t, mayStartEffect: gate(1) }, w.entries());
    expect(w.entries().filter((e) => e.kind === "revert_intent")).toHaveLength(1);
    expect(w.truth("0/0", w.t)).toBe(true);
    // The next sweep resumes the compensation instead of mistaking it for a revert by expiry.
    w.t += 61_000;
    const { kinds } = await sweepWith(w, act_hash, {});
    expect(kinds.at(-1)).toBe("compensated");
    for (let step = 0; step < 3; step++) expect(w.truth(`0/${step}`, w.t + 60_000), `step ${step}`).toBe(false);
    const after = await openLedger(w);
    expect(after.state.active.has(`${act_hash.slice(0, 12)}.0`)).toBe(false);
  });

  it("makes no call while the sweep's effect gate is shut", async () => {
    const { w, act_hash } = await openIntent();
    w.t += 61_000;
    const { calls } = await sweepWith(w, act_hash, {}, false);
    expect(calls).toBe(0);
  });
});
