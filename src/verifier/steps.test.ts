import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ACT_MAIL_WORDS } from "../defend/words.js";
import type { ObsLine } from "../obs/line.js";
import { hex, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import { actHash } from "./challenge.js";
import { mailContext, type PagerTopic } from "./echo.js";
import type { DefendEntry } from "./ledger.js";
import { bucketFacts } from "./ports.js";
import {
  type ActMailPorts,
  BAKED,
  bakedIntact,
  bakedSha256,
  buildSteps,
  type CoreStepPorts,
  EFFECTS_DESPITE_LEDGER,
  EFFECTS_DESPITE_TAMPER,
  effectsAllowed,
  foldAuthority,
  genesisPinned,
  MAILS_PER_SWEEP,
  newFacts,
  newFoldMemo,
  publishActMail,
  sweepNow,
  TAMPER_PREFIXES,
  tamperStep,
  withActMail,
} from "./steps.js";
import { BUILT_STEPS, STEP_IDS, type SweepContext } from "./sweep.js";
import { actBody } from "./testing/judge.js";

// The sweep publishes Defend act mail through the verifier's own pager topic, once per ledger event, in fixed words; a
// failed publish is logged and changes nothing.

const K1 = "k_01J9ZK3Q8V5W2X7Y4N6M0P1R2S";
const PLAN_ID = "01J9ZK3Q8V5W2X7Y4N6M0P1R2T";

type Obj = Record<string, Json>;

function bodyOf(over: Obj = {}): { body: Obj; c14n: string; hash: string } {
  const body = { ...actBody(), ...over };
  const c14n = canon(body);
  return { body, c14n, hash: actHash(c14n) };
}

const A = bodyOf();
const Q = bodyOf({ nonce: "BBECAwQFBgcICQoLDA0ODw" });
const D = bodyOf({ nonce: "CCECAwQFBgcICQoLDA0ODw", drill: true });
const PLAN = "ab".repeat(32);

function ledger(): DefendEntry[] {
  const rows: Obj[] = [
    { kind: "accepted", act_hash: A.hash, request: { body: A.body, sigs: [] }, expires_at: "2026-10-09T13:15:00Z" },
    { kind: "intent", act_hash: A.hash },
    { kind: "applied", act_hash: A.hash },
    { kind: "pending_quorum", act_hash: Q.hash },
    { kind: "drill_passed", act_hash: D.hash, drill: true },
    { kind: "reasserted", act_hash: A.hash },
    { kind: "held_contested", act_hash: A.hash },
    { kind: "revert_held", act_hash: A.hash },
    {
      kind: "plan_accepted",
      act_hash: PLAN,
      plan: { plan_id: PLAN_ID, case_id: "c".repeat(64), tranche: "now", steps: [1, 2, 3], apply_at: "x" },
    },
    { kind: "plan_step_outcome", act_hash: PLAN, step: { n: 1, outcome: "applied" } },
    { kind: "plan_step_outcome", act_hash: PLAN, step: { n: 2, outcome: "failed", code: "LimitExceeded" } },
    { kind: "plan_step_outcome", act_hash: PLAN, step: { n: 3, outcome: "applied" } },
    {
      kind: "plan_done",
      act_hash: PLAN,
      drill: false,
      done: { tranche: "now", state: "partial", contained: 2, steps: 3 },
    },
  ];
  return ledgerRows(rows);
}

function ledgerRows(rows: readonly Obj[], firstSeq = 1): DefendEntry[] {
  return rows.map(
    (r, i) =>
      Object.freeze({ v: 1, seq: firstSeq + i, prev_hash: "0".repeat(64), hash: "1".repeat(64), ...r }) as DefendEntry,
  );
}

interface World {
  readonly ports: ActMailPorts;
  readonly sent: { subject: string; text: string }[];
  readonly logged: { level: string; event: string; fields: unknown }[];
  cursor: number | null;
  down: boolean;
}

function world(entries: readonly DefendEntry[], cursor: number | null = 0): World {
  const sent: World["sent"] = [];
  const logged: World["logged"] = [];
  const at =
    (level: string) =>
    (event: string, fields: unknown): void =>
      void logged.push({ level, event, fields });
  const log = { debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") } as unknown as ObsLine;
  const w: World = {
    sent,
    logged,
    cursor,
    down: false,
    ports: {
      entries: () => Promise.resolve(entries),
      cursor: {
        deliver: (_seq, send) => send(),
        read: () => Promise.resolve(w.cursor),
        write: (seq) => {
          w.cursor = seq;
          return Promise.resolve();
        },
      },
      act: (h) =>
        Promise.resolve(
          h === Q.hash
            ? { body_c14n: Q.c14n, signers: [{ keeper: K1, key_class: "synced" as const }] }
            : h === D.hash
              ? { body_c14n: D.c14n, signers: [] }
              : null,
        ),
      topic: {
        publish: (subject, text) => {
          if (w.down) return Promise.reject(new Error("throttled"));
          sent.push({ subject, text });
          return Promise.resolve();
        },
      } satisfies PagerTopic,
      mail: {},
      log,
    },
  };
  return w;
}

const first = (m: { text: string }): string => m.text.split("\n")[0] ?? "";
const second = (m: { text: string }): string => m.text.split("\n")[1] ?? "";

describe("Defend act mail from the sweep", () => {
  it("publishes each kind once per event with its fixed words, and nothing for the other entries", async () => {
    const entries = ledger();
    const w = world(entries);
    const r = await publishActMail(w.ports);
    expect(r).toEqual({ sent: 7, failed: 0, unworded: 0 });
    expect(w.sent.map(first)).toEqual(["APPROVED", "SIGN", "TEST RUN", "UNDONE", "ALERT", "ALERT", "ACTED"]);
    expect(second(w.sent[3] as { text: string })).toBe(ACT_MAIL_WORDS.reasserted);
    expect(second(w.sent[4] as { text: string })).toBe(ACT_MAIL_WORDS.held_contested);
    expect(second(w.sent[5] as { text: string })).toBe(ACT_MAIL_WORDS.revert_held);
    const plan = w.sent[6] as { subject: string; text: string };
    expect(second(plan)).toBe(ACT_MAIL_WORDS.acted.partial);
    expect(plan.text).toContain("Confirmed in place: 2 of 3 steps.");
    expect(plan.text).toMatch(/^Step 2: .*\(LimitExceeded\)/m);
    expect(plan.text).not.toMatch(/^Step [13]:/m);
    expect(plan.text).toContain("Open Defend in your console.");
    expect(plan.text).not.toContain("https://");
    expect(w.sent[1]?.text).toContain(`Signed by: ${K1}`);
    // Code words and counts only: no estate name reaches any mail.
    for (const m of w.sent) {
      expect(`${m.subject}\n${m.text}`).not.toContain("ci-deployer");
      expect(`${m.subject}\n${m.text}`).not.toContain("444455556666");
    }
    expect(w.cursor).toBe(entries.length);
    // Once: a second sweep over the same ledger publishes nothing.
    expect(await publishActMail(w.ports)).toEqual({ sent: 0, failed: 0, unworded: 0 });
    expect(w.sent).toHaveLength(7);
  });

  it("reports an unread firing result without claiming containment or further work", async () => {
    const entries = ledgerRows([
      { kind: "standing_fired", act_hash: A.hash, firing: {} },
      { kind: "read_back_failed", act_hash: A.hash },
    ]);
    const w = world(entries);
    expect((await publishActMail(w.ports)).sent).toBe(1);
    expect(w.sent[0]?.text).toContain("could not verify whether the target was frozen");
    expect(w.sent[0]?.text.split("\n")[0]).toBe("ALERT");
  });

  it("retries the first standing notice when the new installation has no mail cursor", async () => {
    const entries = ledgerRows([{ kind: "held_firing", order: PLAN }], 0);
    const w = world(entries, null);
    w.down = true;
    expect((await publishActMail(w.ports)).failed).toBe(1);
    w.down = false;
    expect((await publishActMail(w.ports)).sent).toBe(1);
    expect(w.sent[0]?.subject).toBe(`Warden HELD standing order ${PLAN.slice(0, 12)}`);
    expect(w.cursor).toBe(0);
  });

  it("starts at the head when no cursor exists, so an upgrade never mails the history", async () => {
    const entries = ledger();
    const w = world(entries, null);
    expect(await publishActMail(w.ports)).toEqual({ sent: 0, failed: 0, unworded: 0 });
    expect(w.sent).toEqual([]);
    expect(w.cursor).toBe(entries.length);
  });

  it("logs a failed publish, changes no action's state, and publishes the event once on the next sweep", async () => {
    const entries = ledger();
    const before = JSON.stringify(entries);
    const w = world(entries);
    w.down = true;
    expect(await publishActMail(w.ports)).toEqual({ sent: 0, failed: 1, unworded: 0 });
    expect(w.logged).toEqual([{ level: "warn", event: "defend.mail.failed", fields: { kind: "accepted", seq: 1 } }]);
    expect(w.cursor).toBe(0);
    expect(JSON.stringify(entries)).toBe(before);
    w.down = false;
    expect((await publishActMail(w.ports)).sent).toBe(7);
    expect(w.sent.filter((m) => m.text.includes("Warden is applying it."))).toHaveLength(1);
  });

  it("sends the failed-undo alert when the authority ledger is unread", async () => {
    const w = world(
      ledgerRows([{ kind: "revert_failed", act_hash: A.hash, call: { op: "detach_role_policy", outcome: "failed" } }]),
    );
    const unread = { ...w.ports, mail: mailContext(null) };
    expect(await publishActMail(unread)).toEqual({ sent: 1, failed: 0, unworded: 0 });
    expect(first(w.sent[0] as { text: string })).toBe("ALERT");
    expect(w.sent[0]?.text).toContain("Install check words not read.");
    expect(w.cursor).toBe(1);
  });

  it("logs and passes an event it cannot word, so one bad entry never stops the others", async () => {
    const entries = ledger().filter((e) => e.kind !== "accepted");
    const w = world(entries);
    // reasserted, held_contested and revert_held have no accepted entry to read the body from.
    const r = await publishActMail(w.ports);
    expect(r).toEqual({ sent: 5, failed: 0, unworded: 3 });
    // The two that need a person page with fixed words; the action put back does not ask for one.
    const fixed = w.sent.filter((m) => m.subject === "Warden ALERT Defend needs a person");
    expect(fixed).toHaveLength(2);
    expect(w.logged.filter((l) => l.event === "defend.mail.unworded").map((l) => l.fields)).toEqual([
      { kind: "reasserted", seq: 6 },
      { kind: "held_contested", seq: 7 },
      { kind: "revert_held", seq: 8 },
    ]);
    expect(w.cursor).toBe(entries.at(-1)?.seq);
  });

  it("sends a fixed alert for an event it cannot word, and tries it again when the publish fails", async () => {
    const w = world(ledgerRows([{ kind: "keeper_task", act_hash: A.hash, task: { op: "unknown_op" } }]));
    w.down = true;
    expect(await publishActMail(w.ports)).toEqual({ sent: 0, failed: 1, unworded: 1 });
    expect(w.cursor).toBe(0);
    w.down = false;
    expect(await publishActMail(w.ports)).toEqual({ sent: 1, failed: 0, unworded: 1 });
    expect(await publishActMail(w.ports)).toEqual({ sent: 0, failed: 0, unworded: 0 });
    expect(w.sent.map((m) => m.subject)).toEqual(["Warden ALERT Defend needs a person"]);
    expect(first(w.sent[0] as { text: string })).toBe("ALERT");
    expect(w.sent[0]?.text).toContain("Defend recorded an event that needs a person.");
  });

  // A hash and counts the mail refuses stand for any entry whose details cannot be worded.
  const NO_HASH = "not-a-hash";
  const follow = (outcome: string, more: Obj) => ({
    kind: "follow_fired",
    act_hash: NO_HASH,
    follow: { outcome, n: 1, ...more },
  });
  it.each<[string, Obj[]]>([
    ["a step that failed", [{ kind: "step_failed", act_hash: NO_HASH }]],
    ["a result Warden could not verify", [{ kind: "read_back_failed", act_hash: NO_HASH }]],
    ["an action put back", [{ kind: "compensated", act_hash: NO_HASH }]],
    ["a step that failed and names no action", [{ kind: "step_failed" }]],
    ["a held match that names no order", [{ kind: "held_firing" }]],
    ["a held follow firing", [follow("follow_held", { page: true, held: 1 })]],
    ["a follow firing at its limit", [follow("follow_cap", { page: true })]],
    ["a contradicted follow firing", [follow("follow_contradicted", {})]],
  ])("sends the fixed alert for %s when it cannot be worded", async (_, last) => {
    const fired = { kind: "standing_fired", act_hash: NO_HASH, firing: {} };
    const w = world(ledgerRows([fired, ...last]), 1);
    expect(await publishActMail(w.ports)).toEqual({ sent: 1, failed: 0, unworded: 1 });
    expect(w.sent.map((m) => m.subject)).toEqual(["Warden ALERT Defend needs a person"]);
    expect(w.cursor).toBe(2);
  });

  it("passes an unworded follow firing that contained its targets, and a failed step of an act with no firing", async () => {
    const contained = world(ledgerRows([follow("followed", { items: [1], held: 0 })]));
    expect(await publishActMail(contained.ports)).toEqual({ sent: 0, failed: 0, unworded: 1 });
    const step = world(ledgerRows([{ kind: "step_failed", act_hash: A.hash }]));
    expect(await publishActMail(step.ports)).toEqual({ sent: 0, failed: 0, unworded: 0 });
    expect(step.logged).toEqual([]);
  });

  it("publishes at most MAILS_PER_SWEEP in one sweep and the rest on the next", async () => {
    const many = Array.from(
      { length: MAILS_PER_SWEEP + 3 },
      (_, i) =>
        Object.freeze({
          v: 1,
          seq: i + 1,
          prev_hash: "0".repeat(64),
          hash: "1".repeat(64),
          kind: "pending_quorum",
          act_hash: Q.hash,
        }) as DefendEntry,
    );
    const w = world(many);
    expect((await publishActMail(w.ports)).sent).toBe(MAILS_PER_SWEEP);
    expect((await publishActMail(w.ports)).sent).toBe(3);
  });

  it("runs after the steps that write these entries and never changes their outcome", async () => {
    expect(withActMail(BUILT_STEPS, null)).toBe(BUILT_STEPS);
    const w = world(ledger());
    w.down = true;
    const steps = withActMail(BUILT_STEPS, w.ports);
    const ctx = { elapsed: () => 0 } as unknown as SweepContext;
    for (const id of STEP_IDS) expect(await steps[id](ctx), id).toBe("unbuilt");
    const wrapped = STEP_IDS.filter((id) => steps[id] !== BUILT_STEPS[id]);
    expect(wrapped).toEqual(["recover", "reverts", "hold_check", "standing_orders", "act_requests"]);
    expect(w.logged.filter((l) => l.event === "defend.mail.failed").length).toBeGreaterThan(0);
    const ok = withActMail({ ...BUILT_STEPS, reverts: async () => "ok" }, world(ledger()).ports);
    expect(await ok.reverts(ctx)).toBe("ok");
  });
});

// ----: baked, fold and tamper, and the effect gate -----------------------------------------------------------

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const noop = (): void => undefined;

describe("baked data (sweep step 1)", () => {
  it("pins every data file the verifier bakes, at the hash of the file on disk", () => {
    const dir = join(ROOT, "src/verifier/data");
    expect(BAKED.map((b) => b.file).sort()).toEqual(
      readdirSync(dir)
        .filter((f) => f.endsWith(".json"))
        .map((f) => `src/verifier/data/${f}`)
        .sort(),
    );
    for (const b of BAKED) {
      const onDisk = JSON.parse(readFileSync(join(ROOT, b.file), "utf8")) as Json;
      expect(bakedSha256(onDisk), b.file).toBe(b.sha256);
    }
    expect(bakedIntact()).toBe(true);
  });

  it("fails closed on any changed byte of meaning, an empty table, or a value that cannot be hashed", () => {
    const [first] = BAKED;
    expect(
      bakedIntact([{ value: { ...(first?.value as object), extra: 1 } as Json, sha256: first?.sha256 as string }]),
    ).toBe(false);
    expect(bakedIntact([])).toBe(false);
    expect(bakedIntact([{ value: { n: Number.NaN } as unknown as Json, sha256: "0".repeat(64) }])).toBe(false);
  });
});

describe("the step map", () => {
  const core = (): CoreStepPorts => ({
    env: { WD_GENESIS_SHA256: "a".repeat(64), WD_RELEASE: "v1.0.0" },
    ports: { store: null as never, hub: null as never, tags: null as never, bucket: null },
    memo: newFoldMemo(),
    now: () => 0,
    log: { info: noop, warn: noop, error: noop, debug: noop } as unknown as ObsLine,
  });

  it("builds baked, fold and tamper, accepts injected steps for the rest, and leaves the others unbuilt", async () => {
    const facts = newFacts();
    const steps = buildSteps(core(), facts, { plan_requests: async () => "ok" });
    expect(Object.keys(steps).sort()).toEqual([...STEP_IDS].sort());
    const ctx = { mayStartEffect: () => true } as unknown as SweepContext;
    expect(await steps.baked(ctx)).toBe("ok");
    expect(facts.baked).toBe(true);
    // No authority bucket of the right shape: the fold fails rather than folding nothing.
    expect(await steps.fold(ctx)).toBe("failed");
    expect(await steps.plan_requests(ctx)).toBe("ok");
    expect(await steps.act_requests(ctx)).toBe("unbuilt");
  });

  it("opens the effect gate only for a healthy fold with nothing tampered, reverts excepted", () => {
    const f = newFacts();
    const allowed = () => STEP_IDS.filter((id) => effectsAllowed(f, id));
    expect(allowed()).toEqual([]);
    f.baked = true;
    expect(allowed()).toEqual([]);
    f.listing = new Set();
    expect(allowed()).toEqual([...EFFECTS_DESPITE_LEDGER]);
    f.authority = { health: "healthy" } as never;
    expect(allowed()).toEqual(STEP_IDS);
    f.tampered = true;
    expect(allowed()).toEqual([...EFFECTS_DESPITE_TAMPER]);
    expect([...EFFECTS_DESPITE_TAMPER]).toEqual(["reverts"]);
  });

  it.each(["trusted", "head"])("closes every effect on an incomplete %s version read", async (fault) => {
    const f = newFacts();
    f.baked = true;
    f.authority = { health: "healthy" } as never;
    const p = core();
    const scan = vi.fn(() => {
      if (fault === "trusted") return Promise.reject(new RangeError("listing bound"));
      return Promise.resolve({ keys: [], tampered: [] });
    });
    const store = { scan, readHead: () => Promise.reject(new Error("head unread")) };
    await expect(tamperStep({ ...p, ports: { ...p.ports, store: store as never } }, f)()).rejects.toThrow();
    expect(f.listing).toBeNull();
    expect(STEP_IDS.some((id) => effectsAllowed(f, id))).toBe(false);
  });

  it("keeps the integrity gate independent of console history on the plan schedule and main sweep", async () => {
    const p = core();
    const scan = vi.fn(() => Promise.resolve({ keys: [], tampered: [] }));
    const store = { scan, readHead: () => Promise.resolve({ state: "absent" }) };
    const first = { ...p, ports: { ...p.ports, store: store as never } };
    expect(
      await tamperStep(
        first,
        newFacts(),
        TAMPER_PREFIXES.filter((k) => k !== "defend/plans/"),
      )(),
    ).toBe("ok");
    expect(scan).toHaveBeenCalledTimes(1);
    expect(TAMPER_PREFIXES.every((k) => k.startsWith("defend/"))).toBe(true);
    scan.mockClear();
    expect(await tamperStep(first, newFacts())()).toBe("ok");
    expect(scan).toHaveBeenNthCalledWith(1, TAMPER_PREFIXES);
    expect(scan).toHaveBeenCalledTimes(1);
  });

  it("lists only the write-once Defend prefixes, never a key rewritten on purpose", () => {
    for (const p of TAMPER_PREFIXES) expect(p).toMatch(/^defend\/[a-z]+\/$/);
    for (const swapped of ["defend/head.json", "defend/heartbeat.json", "defend/intake/cursor.json"])
      expect(
        TAMPER_PREFIXES.some((p) => swapped.startsWith(p)),
        swapped,
      ).toBe(false);
  });
});

describe("the fold's inputs", () => {
  const v = (key: string, text: string, del = false) => ({
    key,
    version_id: "v1",
    lm: 1,
    delete_marker: del,
    size: text.length,
    etag: "e",
    storage_class: "STANDARD",
    bytes: del ? null : Buffer.from(text),
  });
  const input = (hub: ReturnType<typeof v>[] | null) => ({ hub }) as never;
  const sha = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"; // sha256("foo")

  it("holds position 0 to the pinned first signature by its stored bytes", () => {
    expect(genesisPinned(input([v("r/000000000000.json", "foo")]), sha)).toBe(true);
    expect(genesisPinned(input([v("r/000000000000.json", "bar")]), sha)).toBe(false);
    expect(genesisPinned(input([]), sha)).toBe(false);
    expect(genesisPinned(input(null), sha)).toBe(false);
  });

  it("reads the ledger bucket's generation from its name, and nothing off that shape", () => {
    expect(bucketFacts("wardensec-authority-111122223333-abcdefgh-g01")).toEqual({
      name: "wardensec-authority-111122223333-abcdefgh-g01",
      generation: 1,
    });
    expect(bucketFacts("wardensec-authority-111122223333-abcdefgh-g00")).toBeNull();
    expect(bucketFacts("wardensec-state-111122223333")).toBeNull();
  });

  it("judges at the sweep's own instant, in whole seconds", () => {
    expect(sweepNow(1_700_000_000_999)).toEqual({ early: 1_700_000_000_000, late: 1_700_000_000_000 });
  });

  it("wires Defend counter_floors into the authority fold so cross-ledger rollbacks distrust the key", async () => {
    const L = new Ledger();
    const k1 = keeperId(1);
    const a = newKey(k1);
    L.genesis([a]);
    a.counter = 5;
    const okRec = L.put(
      "keeper.invite",
      k1,
      {
        person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
        expires: "2026-10-12T12:00:00Z",
      },
      { key: a },
    );
    const floorAt = okRec.lm + 30_000;
    L.wait(2 * MIN);
    L.put(
      "keeper.invite",
      k1,
      {
        person: { keeper_id: keeperId(3), email_hmac: "c".repeat(64), display: "EF" },
        expires: "2026-10-12T12:00:00Z",
      },
      { key: a, counter: 8, refused: true },
    );
    const sources = ledgerSources(L)(new AbortController().signal);
    const genSha = hex(L.hub[0]?.bytes ?? new Uint8Array());
    const out = await foldAuthority(
      {
        env: { WD_GENESIS_SHA256: genSha, WD_RELEASE: "v1.0.0" },
        ports: {
          store: null as never,
          hub: sources.hub,
          tags: sources.tags,
          bucket: { name: "wardensec-authority-111122223333-a2b3c4d5-g01", generation: 1 },
        },
        marks: () => Promise.resolve(new Map([[a.credential_id, { last_counter: 10, last_counter_at: floorAt }]])),
        memo: newFoldMemo(),
        now: () => L.now().early,
        log: { info: noop, warn: noop, error: noop, debug: noop } as unknown as ObsLine,
      },
      false,
    );
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.served?.roster.keepers[0]?.credentials[0]?.state).toBe("distrusted");
    expect(out.served?.alarms.map((x) => x.code)).toContain("KEEPER_KEY_CLONED");
  });
});
