import { describe, expect, it } from "vitest";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { context, type Ev, event, messageBody, ROLE, T0, USER } from "../../lane/rules/__fixtures__/lane.js";
import { lr04 } from "../../lane/rules/lr-04.js";
import { LaneWindow } from "../../lane/window.js";
import { authenticEvent, type IntakeScope } from "../../verifier/intake/authentic.js";
import {
  bodiesKeyOf,
  entryOf,
  INDEX_ROOT,
  type IndexEntry,
  LaneIds,
  refOf,
} from "../../verifier/intake/event-index.js";
import { type IntakeMessage, type IntakePorts, runIntake } from "../../verifier/intake/index.js";
import { MemoryLane, MemoryStore, settle } from "../../verifier/intake/testing.js";
import { decisionDigest } from "../../verifier/standing/accept.js";
import type { Delivered } from "../../verifier/standing/firing.js";
import { readFanoutWitness, witnessAlarms, witnessFanout } from "../../verifier/standing/rewitness.js";
import { type FanoutRecord, LR04_SPAN_MS, mintFanout } from "./LR-04.js";

// LR-04's REWITNESS clause, held equal to the lane rule over every lane fixture, and evaluated by the verifier only
// over records its own index vouches for: a forged record never counts.

const ACCT = "111122223333";
const SCOPE: IntakeScope = { accounts: new Set([ACCT, "444455556666"]) };
const MIN = 60_000;
const id = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
const key = (s: string): string => `AKIA${s.toUpperCase().padEnd(16, "0").slice(0, 16)}`;

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

/** Give every event of a stream its own fixed id, in stream order. */
function ided(evs: readonly Ev[], base = 1): Ev[] {
  return evs.map((e, i) => ({ ...e, id: e.id ?? id(base + i) }));
}

const timeOf = (e: Ev): number => Math.floor((e.at ?? T0) / 1000) * 1000;
const byTime = (a: Ev, b: Ev): number =>
  timeOf(a) - timeOf(b) || ((a.id ?? "") < (b.id ?? "") ? -1 : (a.id ?? "") > (b.id ?? "") ? 1 : 0);

/** The lane rule's verdict for each event, the stream delivered in event-time order. */
function laneVerdicts(evs: readonly Ev[]): Map<string, boolean> {
  const w = new LaneWindow();
  const out = new Map<string, boolean>();
  for (const e of [...evs].sort(byTime)) out.set(e.id ?? "", lr04(event(e), w, context()).length > 0);
  return out;
}

function recordOf(e: Ev): FanoutRecord {
  const p = parseStrict(messageBody(e));
  if (!p.ok) throw new Error("fixture");
  const env = p.value as { account: string; detail: unknown };
  return { account: env.account, detail: env.detail };
}

/** The verifier's index and kept bodies for a stream, as the intake builds them. */
function indexed(evs: readonly Ev[]): { bodies: string[]; index: Map<string, IndexEntry> } {
  const bodies = evs.map(messageBody);
  const index = new Map<string, IndexEntry>();
  for (const b of bodies) {
    const a = authenticEvent(b, SCOPE);
    if (a.ok) index.set(refOf(a.event), entryOf(a.event));
  }
  return { bodies, index };
}

function delivered(e: Ev): Delivered {
  const r = recordOf(e);
  return { raw: r.detail, sha256: decisionDigest(r.detail), delivery: "eventbridge" };
}

/** Clause, witness and lane agree on every event of the stream. */
function expectDifferential(evs: readonly Ev[]): number {
  const lane = laneVerdicts(evs);
  const records = evs.map(recordOf);
  const { bodies, index } = indexed(evs);
  let hits = 0;
  for (const e of evs) {
    const expected = lane.get(e.id ?? "") ?? false;
    const clause = mintFanout({ account: e.account ?? ACCT, event_id: e.id ?? "" }, records).holds;
    const witness = witnessFanout(delivered(e), bodies, index, SCOPE).holds;
    expect({ id: e.id, clause, witness }).toEqual({ id: e.id, clause: expected, witness: expected });
    if (expected) hits++;
  }
  return hits;
}

const root = USER("intruder", "AKIAINTRUDER00000001");

// The LR-04 streams of src/lane/rules/rules.test.ts and window.prop.test.ts, restated with fixed ids.
const LANE_FIXTURES: readonly (readonly Ev[])[] = [
  ided([
    { name: "CreateUser", who: root, rp: { userName: "child1" }, at: T0 },
    {
      name: "CreateAccessKey",
      who: root,
      rp: { userName: "child1" },
      re: { accessKey: { accessKeyId: key("child1") } },
      at: T0 + MIN,
    },
    { name: "CreateRole", who: USER("child1", key("child1")), rp: { roleName: "r1" }, at: T0 + 2 * MIN },
    { name: "CreateUser", who: USER("child1", key("child1")), rp: { userName: "child2" }, at: T0 + 3 * MIN },
  ]),
  ided(
    [
      { name: "CreateUser", who: root, rp: { userName: "u1" }, at: T0 },
      {
        name: "AssumeRole",
        source: "sts.amazonaws.com",
        who: root,
        rp: { roleArn: `arn:aws:iam::${ACCT}:role/Ops` },
        re: { credentials: { accessKeyId: "ASIASESSION000000001" } },
        at: T0 + MIN,
      },
      {
        name: "CreateUser",
        who: { ...ROLE("Ops"), accessKeyId: "ASIASESSION000000001" },
        rp: { userName: "u2" },
        at: T0 + 2 * MIN,
      },
      {
        name: "CreateRole",
        who: { ...ROLE("Ops"), accessKeyId: "ASIASESSION000000001" },
        rp: { roleName: "r2" },
        at: T0 + 3 * MIN,
      },
    ],
    100,
  ),
  ided(
    [
      { name: "CreateUser", who: USER("a", "AKIAAAAAAAAAAAAAAAA1"), rp: { userName: "a1" }, at: T0 },
      { name: "CreateUser", who: USER("b", "AKIABBBBBBBBBBBBBBB1"), rp: { userName: "b1" }, at: T0 },
      { name: "CreateUser", who: USER("a", "AKIAAAAAAAAAAAAAAAA1"), rp: { userName: "a2" }, at: T0 + MIN },
      { name: "CreateUser", who: USER("b", "AKIABBBBBBBBBBBBBBB1"), rp: { userName: "b2" }, at: T0 + MIN },
      { name: "CreateUser", who: USER("a", "AKIAAAAAAAAAAAAAAAA1"), rp: { userName: "a3" }, at: T0 + 11 * MIN },
    ],
    200,
  ),
  ided(
    [
      { name: "CreateUser", who: root, rp: { userName: "c1" }, at: T0 },
      {
        name: "CreateAccessKey",
        who: root,
        rp: { userName: "c1" },
        re: { accessKey: { accessKeyId: key("c7") } },
        at: T0 + MIN,
      },
      { name: "CreateRole", who: USER("c1", key("c7")), rp: { roleName: "x" }, at: T0 + 6 * MIN },
    ],
    300,
  ),
  ided(
    [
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
    ],
    400,
  ),
  // Failed mints, a login profile, root, a federated caller and a nameless CreateUser.
  ided(
    [
      { name: "CreateUser", who: root, rp: { userName: "f1" }, error: "AccessDenied", at: T0 },
      { name: "CreateLoginProfile", who: root, rp: { userName: "f2" }, at: T0 + MIN },
      { name: "CreateUser", who: root, rp: {}, at: T0 + 2 * MIN },
      { name: "CreateRole", who: root, rp: { roleName: "f3" }, at: T0 + 3 * MIN },
      { name: "CreateUser", who: { type: "Root", arn: `arn:aws:iam::${ACCT}:root`, accountId: ACCT }, at: T0 },
      {
        name: "CreateUser",
        who: { type: "Root", arn: `arn:aws:iam::${ACCT}:root`, accountId: ACCT },
        rp: { userName: "g1" },
        at: T0 + MIN,
      },
      {
        name: "CreateRole",
        who: { type: "FederatedUser", arn: `arn:aws:sts::${ACCT}:federated-user/fed`, accountId: ACCT },
        rp: { roleName: "g2" },
        at: T0 + 2 * MIN,
      },
      { name: "TagRole", who: root, rp: { roleName: "f3" }, at: T0 + 4 * MIN },
    ],
    500,
  ),
];

const NAMES = ["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile", "AssumeRole", "TagUser"];
const CALLERS = ["boss", "u0", "u1", "u2", "u3"];

/** A seeded stream: a few callers, each a user with its own key, minting users, keys, roles and sessions. */
function seeded(seed: number): Ev[] {
  const r = lcg(seed);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;
  const evs: Ev[] = [];
  for (let i = 0; i < 4 + Math.floor(r() * 18); i++) {
    const name = pick(NAMES);
    const caller = pick(CALLERS);
    const viaSession = r() < 0.2;
    const who = viaSession
      ? { ...ROLE("Ops"), accessKeyId: `ASIA${caller.toUpperCase().padEnd(16, "S")}` }
      : USER(caller, key(caller));
    const target = pick(CALLERS);
    const e: Ev = {
      name,
      who,
      at: T0 + Math.floor(r() * 25) * MIN + (r() < 0.3 ? 30_000 : 0),
      ...(r() < 0.1 ? { error: "AccessDenied" } : {}),
    };
    if (name === "CreateUser" || name === "CreateLoginProfile" || name === "TagUser") {
      e.rp = r() < 0.1 ? {} : { userName: target };
    } else if (name === "CreateRole") {
      e.rp = { roleName: `role${Math.floor(r() * 4)}` };
    } else if (name === "CreateAccessKey") {
      e.rp = { userName: target };
      e.re = { accessKey: { accessKeyId: key(target) } };
    } else {
      e.source = "sts.amazonaws.com";
      e.rp = { roleArn: `arn:aws:iam::${ACCT}:role/Ops` };
      e.re = { credentials: { accessKeyId: `ASIA${target.toUpperCase().padEnd(16, "S")}` } };
    }
    evs.push(e);
  }
  return ided(evs, seed * 1000);
}

describe("LR-04's clause equals the lane rule", () => {
  it("over every lane fixture, through the clause and through the verifier's witness", () => {
    let hits = 0;
    for (const f of LANE_FIXTURES) hits += expectDifferential(f);
    // The fixtures fire as the lane tests say (2 + 1 + 0 + 1 + 1), and the last on its third live mint only.
    expect(hits).toBe(6);
  });

  it("over 300 seeded streams of mints, keys and sessions across one estate", () => {
    let hits = 0;
    let misses = 0;
    for (let seed = 1; seed <= 300; seed++) {
      const s = seeded(seed);
      const n = expectDifferential(s);
      hits += n;
      misses += s.length - n;
    }
    // Both verdicts are exercised in volume.
    expect(hits).toBeGreaterThan(100);
    expect(misses).toBeGreaterThan(200);
  });

  it("counts only the lineage's mints inside the 10 minutes up to the trigger, and names them", () => {
    const f = LANE_FIXTURES[0] as readonly Ev[];
    const v = mintFanout({ account: ACCT, event_id: f[3]?.id ?? "" }, f.map(recordOf));
    expect(v).toEqual({ holds: true, why: null, count: 4, mints: f.map((e) => e.id) });
    const late = ided([
      ...f,
      { name: "CreateUser", who: root, rp: { userName: "late" }, at: T0 + 3 * MIN + LR04_SPAN_MS + 1000 },
    ]);
    const w = mintFanout({ account: ACCT, event_id: late[4]?.id ?? "" }, late.map(recordOf));
    expect(w.holds).toBe(false);
    expect(w.count).toBe(1);
  });
});

describe("a forged event never counts", () => {
  const stream = LANE_FIXTURES[0] as readonly Ev[];
  const trigger = stream[2] as Ev; // the third mint: the lane fires on it

  it("holds on the indexed stream", () => {
    const { bodies, index } = indexed(stream);
    expect(witnessFanout(delivered(trigger), bodies, index, SCOPE).holds).toBe(true);
  });

  it("not when one mint is a body the index never saw", () => {
    const { bodies, index } = indexed(stream);
    index.delete(`${ACCT}:${stream[0]?.id}`);
    expect(witnessFanout(delivered(trigger), bodies, index, SCOPE)).toMatchObject({ holds: false, count: 2 });
  });

  it("not when a body is altered after it was indexed, or one is re-sent under another account's name", () => {
    const { bodies, index } = indexed(stream);
    const altered = bodies.map((b, i) => (i === 0 ? b.replace('"child1"', '"child9"') : b));
    expect(witnessFanout(delivered(trigger), altered, index, SCOPE).holds).toBe(false);
    // A forged body for an id the index holds, with a lineage-joining caller, still cannot take the indexed one's place.
    const forged = messageBody({ ...(stream[0] as Ev), who: USER("child1", key("child1")) });
    expect(witnessFanout(delivered(trigger), [forged, ...bodies.slice(1)], index, SCOPE).holds).toBe(false);
    // Bodies are judged against the first proved copy, so a forged duplicate placed after the real one changes nothing.
    expect(witnessFanout(delivered(trigger), [...bodies, forged], index, SCOPE).holds).toBe(true);
  });

  it("not when forged bodies try to link three lineages into one", () => {
    const evs = ided(
      [
        { name: "CreateUser", who: USER("a", key("a")), rp: { userName: "a1" }, at: T0 },
        { name: "CreateUser", who: USER("b", key("b")), rp: { userName: "b1" }, at: T0 + MIN },
        { name: "CreateUser", who: USER("c", key("c")), rp: { userName: "c1" }, at: T0 + 2 * MIN },
      ],
      900,
    );
    const { bodies, index } = indexed(evs);
    // Unindexed records claiming a minted b's and c's keys: a lane fed them would join the lineages and fire.
    const links = ided(
      [
        {
          name: "CreateAccessKey",
          who: USER("a", key("a")),
          re: { accessKey: { accessKeyId: key("b") } },
          at: T0 - MIN,
        },
        {
          name: "CreateAccessKey",
          who: USER("a", key("a")),
          re: { accessKey: { accessKeyId: key("c") } },
          at: T0 - MIN,
        },
      ],
      950,
    );
    expect(laneVerdicts([...links, ...evs]).get(evs[2]?.id ?? "")).toBe(true);
    const all = [...links.map(messageBody), ...bodies];
    expect(witnessFanout(delivered(evs[2] as Ev), all, index, SCOPE).holds).toBe(false);
  });

  it("not when the trigger itself is unindexed, or night watch is judging a different record under its id", () => {
    const { bodies, index } = indexed(stream);
    const without = new Map(index);
    without.delete(`${ACCT}:${trigger.id}`);
    expect(witnessFanout(delivered(trigger), bodies, without, SCOPE).why).toBe("trigger_absent");
    const other = { ...delivered(trigger), sha256: "0".repeat(64) };
    expect(witnessFanout(other, bodies, index, SCOPE).why).toBe("trigger_differs");
  });

  it("not for a body outside Defend scope, though its hash is in the index", () => {
    const evs = stream.map((e) => ({ ...e, account: "999988887777" }));
    const bodies = evs.map(messageBody);
    const index = new Map<string, IndexEntry>();
    for (const b of bodies) {
      const a = authenticEvent(b, { accounts: new Set(["999988887777"]) });
      if (a.ok) index.set(refOf(a.event), entryOf(a.event));
    }
    expect(witnessFanout(delivered(evs[2] as Ev), bodies, index, SCOPE).holds).toBe(false);
  });

  it("hands night watch a fanout true only for the proved trigger, and the counted mints as offspring", () => {
    const { bodies, index } = indexed(stream);
    const w = witnessFanout(delivered(trigger), bodies, index, SCOPE);
    expect(w.fanout(delivered(trigger))).toBe(true);
    expect(w.fanout(delivered(stream[3] as Ev))).toBe(false);
    expect(w.offspring.map((d) => (d.raw as { eventID: string }).eventID)).toEqual(stream.slice(0, 3).map((e) => e.id));
    expect(w.offspring.every((d) => d.sha256 === decisionDigest(d.raw))).toBe(true);
  });
});

describe("the intake keeps what the witness reads", () => {
  class Queue {
    messages: IntakeMessage[] = [];
    receive(max: number): Promise<readonly IntakeMessage[]> {
      return settle(() => this.messages.splice(0, max));
    }
    delete(): Promise<number> {
      return settle(() => 0);
    }
  }

  async function intake(evs: readonly Ev[], store = new MemoryStore(), pages: string[] = []) {
    const queue = new Queue();
    queue.messages = evs.map((e, i) => ({ receiptHandle: `h${i}`, body: messageBody(e) }));
    const ports: IntakePorts = {
      queue,
      store,
      lane: new MemoryLane(),
      pager: {
        publish: (subject: string) => {
          pages.push(subject);
          return Promise.resolve();
        },
      },
      scope: async () => SCOPE,
    };
    return { store, r: await runIntake(ports, { lane: new LaneIds() }, () => T0 + 5 * MIN) };
  }

  it("keeps no failed assume: a flood of refused AssumeRole calls cannot fill the bodies and blind the witness", async () => {
    const stream = LANE_FIXTURES[0] as readonly Ev[];
    const refused = Array.from(
      { length: 50 },
      (_, i) =>
        ({
          name: "AssumeRole",
          source: "sts.amazonaws.com",
          who: USER("mallory", key("mallory")),
          rp: { roleArn: `arn:aws:iam::${ACCT}:role/locked`, roleSessionName: "x" },
          error: "AccessDenied",
          at: T0,
          id: id(5000 + i),
        }) as Ev,
    );
    const { store, r } = await intake([...stream, ...refused]);
    expect(r.outcome).toBe("ok");
    expect(r.bodies_capped).toBe(0);
    const indexKey = [...store.objects.keys()].find((k) => k.startsWith(INDEX_ROOT)) ?? "";
    const kept = JSON.parse(store.objects.get(bodiesKeyOf(indexKey) ?? "")?.text ?? "{}") as { bodies: string[] };
    expect(kept.bodies).toHaveLength(stream.length);
    expect(await readFanoutWitness(store, delivered(stream[2] as Ev), SCOPE, T0 + 6 * MIN)).toMatchObject({
      holds: true,
    });
  });

  it("records a capped bodies object in the receipt, pages DEFEND_WITNESS_CAPPED, and the witness raises it", async () => {
    const stream = LANE_FIXTURES[0] as readonly Ev[];
    // Successful assumes whose bodies pass the object's byte cap.
    const pad = "p".repeat(64 * 1024);
    const flood = Array.from(
      { length: 140 },
      (_, i) =>
        ({
          name: "AssumeRole",
          source: "sts.amazonaws.com",
          who: USER("ci", key("ci")),
          rp: { roleArn: `arn:aws:iam::${ACCT}:role/ci`, roleSessionName: pad },
          at: T0,
          id: id(7000 + i),
        }) as Ev,
    );
    const pages: string[] = [];
    const { store, r } = await intake([...flood, ...stream], new MemoryStore(), pages);
    expect(r.bodies_capped).toBeGreaterThan(0);
    expect(pages).toContain("Warden ALERT DEFEND_WITNESS_CAPPED");
    const w = await readFanoutWitness(store, delivered(stream[2] as Ev), SCOPE, T0 + 6 * MIN);
    expect(w).toMatchObject({ holds: false, why: "bodies_capped" });
    expect(witnessAlarms(w)).toEqual(["DEFEND_WITNESS_CAPPED"]);
    expect(witnessAlarms(await readFanoutWitness(new MemoryStore(), delivered(stream[2] as Ev), SCOPE, T0))).toEqual(
      [],
    );
  });

  it("re-proves the fan-out from the intake's own index and kept bodies, end to end", async () => {
    const stream = LANE_FIXTURES[0] as readonly Ev[];
    const extra = { name: "TagUser", who: root, rp: { userName: "child1" }, at: T0, id: id(77) } as Ev;
    const { store, r } = await intake([...stream, extra]);
    expect(r.outcome).toBe("ok");
    const keys = [...store.objects.keys()];
    const indexKey = keys.find((k) => k.startsWith(INDEX_ROOT)) ?? "";
    const bodies = JSON.parse(store.objects.get(bodiesKeyOf(indexKey) ?? "")?.text ?? "{}") as { bodies: string[] };
    // Only the records the clause reads are kept.
    expect(bodies.bodies).toHaveLength(stream.length);
    const w = await readFanoutWitness(store, delivered(stream[2] as Ev), SCOPE, T0 + 6 * MIN);
    expect(w).toMatchObject({ holds: true, count: 3 });
  });

  it("a body object written by anyone else proves nothing, and one it cannot read says nothing", async () => {
    const stream = LANE_FIXTURES[0] as readonly Ev[];
    const { store } = await intake(stream.slice(0, 2));
    // A third mint smuggled into the kept bodies without an index entry.
    const indexKey = [...store.objects.keys()].find((k) => k.startsWith(INDEX_ROOT)) ?? "";
    const bk = bodiesKeyOf(indexKey) ?? "";
    const o = JSON.parse(store.objects.get(bk)?.text ?? "{}") as { bodies: string[] };
    o.bodies.push(messageBody(stream[2] as Ev));
    store.objects.set(bk, { text: JSON.stringify(o), etag: "x" });
    const w = await readFanoutWitness(store, delivered(stream[2] as Ev), SCOPE, T0 + 6 * MIN);
    expect(w.holds).toBe(false);
    store.failGet = true;
    expect((await readFanoutWitness(store, delivered(stream[1] as Ev), SCOPE, T0 + 6 * MIN)).why).toBe("index_unread");
  });

  it("deletes nothing when the bodies cannot be kept, so the queue delivers them again", async () => {
    const store = new MemoryStore();
    store.failPut = (k) => k.includes("/intake/bodies/");
    const { r } = await intake(LANE_FIXTURES[0] as readonly Ev[], store);
    expect(r.outcome).toBe("index_failed");
    expect(r.deleted).toBe(0);
  });
});
