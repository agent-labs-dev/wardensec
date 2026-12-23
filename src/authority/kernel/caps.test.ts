import { describe, expect, it, vi } from "vitest";
import {
  DAY,
  HOUR,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../../testing/authority-ledger.js";
import {
  BURST_KINDS,
  baselineLockSeconds,
  baselinePass,
  baselineRule,
  baselineWindow,
  CAPS_ALARMS,
  capWindow,
  checkRunFacts,
  claimSlot,
  countedAs,
  effectiveCaps,
  MAX_RUN_FACTS,
  pastCap,
  type RunFact,
  type RunFacts,
  type SlotStore,
  signingBursts,
  slotKeys,
  type UnlockedSignature,
  withinCap,
} from "./caps.js";
import { FLOORS, holdSeconds, lockRow, parseFloors, UNLOCKED_CAP_KINDS, unlockedCapMin } from "./classes.js";
import { fromLastModified } from "./clock.js";
import floorsFile from "./data/floors.json" with { type: "json" };
import { type FoldState, fold } from "./fold.js";
import { exceptionHashes } from "./kinds/exceptions.js";
import { evaluateChange } from "./policykeys.js";
import type { Json } from "./strictjson.js";
import { meetTrust, ownTrust, trustDelta } from "./trust.js";

// Policy writes need a licence the test ledger cannot mint (the issuer's keys are not in this repository). The fold's
// licence gate is licstate.test.ts's subject; here it admits policy writes so the caps can be seen in the fold.
vi.mock("./licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./licstate.js")>();
  return {
    ...real,
    licenseAdmits: (need: Parameters<typeof real.licenseAdmits>[0], st: Parameters<typeof real.licenseAdmits>[1]) =>
      need === "license" ? { ok: true } : real.licenseAdmits(need, st),
  };
});

// Unlocked caps per keeper, `KEEPER_SIGNING_BURST` and the first-week baseline.

const K1 = keeperId(1);
const K2 = keeperId(2);
const S = 1000;

describe("the caps a keeper may use unlocked", () => {
  it("are the floors defaults unless the estate signed one inside its bounds", () => {
    const def = Object.fromEntries(UNLOCKED_CAP_KINDS.map((k) => [k, FLOORS.assurance.unlocked_caps[k].default]));
    expect(effectiveCaps({})).toEqual(def);
    expect(effectiveCaps(null)).toEqual(def);
    expect(effectiveCaps({ authority: 5, quiet_narrow: 30 })).toEqual({ ...def, authority: 5, quiet_narrow: 30 });
    // Past either bound, or not a whole number: the default stands, never the signed value.
    expect(effectiveCaps({ authority: unlockedCapMin("authority") - 1 })).toEqual(def);
    expect(effectiveCaps({ quiet_narrow: 31, bridge_renewal: 1.5, other: 1 })).toEqual(def);
  });

  it("counts restraint and locked records never, stand-downs for the burst only", () => {
    for (const cls of ["restraint", "countermand", "special"] as const) expect(countedAs(cls, 0)).toBeNull();
    expect(countedAs("standdown", 0)).toBe("standdown");
    expect(countedAs("quiet.narrow", 0)).toBe("quiet_narrow");
    for (const cls of ["loud", "quiet", "access", "root", "defend"] as const) {
      expect(countedAs(cls, 0)).toBe("authority");
      expect(countedAs(cls, 1)).toBeNull();
    }
    expect(countedAs("quiet.narrow", 3600)).toBeNull();
  });

  it("says what happens past each cap", () => {
    expect(withinCap(9, 10)).toBe(true);
    expect(withinCap(10, 10)).toBe(false);
    expect(pastCap("quiet_narrow", true)).toEqual({ kind: "lock", lock_s: 3600 });
    expect(pastCap("authority", false)).toEqual({ kind: "lock", lock_s: 3600 });
    // A founder in a large incident is never refused a standard act: a confirmation, and alone the 15-minute hold.
    expect(pastCap("defend_act", true)).toEqual({ kind: "confirm", hold_s: holdSeconds("defend.act.past_cap") });
    expect(pastCap("defend_act", false)).toEqual({ kind: "confirm", hold_s: 0 });
    expect(pastCap("bridge_renewal", true)).toEqual({ kind: "refused", reason: "unlocked_cap_reached" });
  });
});

describe("slots", () => {
  it("are fixed keys per keeper, kind and UTC day", () => {
    const t = Date.UTC(2026, 9, 5, 23, 59, 59);
    expect(capWindow(t)).toBe("2026-10-05");
    expect(capWindow(t + S)).toBe("2026-10-06");
    expect(slotKeys("defend_act", K1, fromLastModified(t), 3)).toEqual([
      `defend/slots/keeper/${K1}/defend_act/2026-10-05/00.json`,
      `defend/slots/keeper/${K1}/defend_act/2026-10-05/01.json`,
      `defend/slots/keeper/${K1}/defend_act/2026-10-05/02.json`,
    ]);
    expect(() => slotKeys("defend_act", "../x", fromLastModified(t), 1)).toThrow(RangeError);
    expect(() => slotKeys("defend_act", K1, fromLastModified(t), 0)).toThrow(RangeError);
  });

  it("cannot be claimed twice: two parallel claims of the last slot never both succeed", async () => {
    const taken = new Set<string>();
    let calls = 0;
    const store: SlotStore = {
      async putIfAbsent(key) {
        calls += 1;
        // Yield first so the two claims interleave, then swap atomically, as `If-None-Match: *` does.
        await Promise.resolve();
        if (taken.has(key)) return false;
        taken.add(key);
        return true;
      },
    };
    const keys = slotKeys("defend_act", K1, fromLastModified(Date.UTC(2026, 9, 5)), 3);
    taken.add(keys[0] as string);
    taken.add(keys[1] as string);
    const [a, b] = await Promise.all([claimSlot(store, keys), claimSlot(store, keys)]);
    expect([a, b].filter((r) => r.ok)).toEqual([{ ok: true, index: 2, key: keys[2] }]);
    expect([a, b].filter((r) => !r.ok)).toEqual([{ ok: false, reason: "cap_hit" }]);
    expect(calls).toBe(6);
  });

  it("stops at the first store failure rather than skip a slot or count it", async () => {
    const store: SlotStore = {
      putIfAbsent: () => Promise.reject(new Error("unreachable")),
    };
    await expect(claimSlot(store, slotKeys("authority", K1, fromLastModified(0), 2))).resolves.toEqual({
      ok: false,
      reason: "store_failed",
    });
  });
});

describe("KEEPER_SIGNING_BURST", () => {
  const sig = (keeper: string, at: number, kind: UnlockedSignature["kind"] = "authority"): UnlockedSignature => ({
    keeper,
    at_ms: at,
    kind,
  });
  const T = Date.UTC(2026, 9, 5, 12);

  it("is high and paged, counting Defend acts, stand-downs and non-narrow records only", () => {
    expect(CAPS_ALARMS.KEEPER_SIGNING_BURST).toBe("high");
    expect([...BURST_KINDS].sort()).toEqual(["authority", "defend_act", "standdown"]);
  });

  it("fires on five unlocked signatures by one keeper inside ten minutes", () => {
    const five = [0, 1, 2, 3, 4].map((i) => sig(K1, T + i * 2 * MIN, i === 2 ? "defend_act" : "authority"));
    expect(signingBursts(five)).toEqual([{ keeper: K1, at_ms: T + 8 * MIN, index: 4 }]);
    const stand = [0, 1, 2, 3, 4].map((i) => sig(K1, T + i * MIN, i % 2 === 0 ? "standdown" : "authority"));
    expect(signingBursts(stand)).toHaveLength(1);
  });

  it("does not fire on four, on five spread past ten minutes, or across two keepers", () => {
    expect(signingBursts([0, 1, 2, 3].map((i) => sig(K1, T + i * MIN)))).toEqual([]);
    expect(signingBursts([0, 1, 2, 3, 4].map((i) => sig(K1, T + i * (150 * S + 1))))).toEqual([]);
    expect(signingBursts([0, 1, 2, 3, 4].map((i) => sig(i % 2 === 0 ? K1 : K2, T + i * MIN)))).toEqual([]);
  });

  it("never counts narrow suppressions or bridge renewals", () => {
    const narrow = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => sig(K1, T + i * S, "quiet_narrow"));
    expect(signingBursts(narrow)).toEqual([]);
    const renew = [0, 1, 2, 3].map((i) => sig(K1, T + i * S)).concat([sig(K1, T + 5 * S, "bridge_renewal")]);
    expect(signingBursts(renew)).toEqual([]);
  });

  it("reports each run of five once, in any input order", () => {
    const ten = [9, 8, 7, 6, 5, 4, 3, 2, 1, 0].map((i) => sig(K1, T + i * S));
    expect(signingBursts(ten).map((b) => b.at_ms)).toEqual([T + 4 * S, T + 9 * S]);
  });
});

describe("the first-week baseline", () => {
  const first = Date.UTC(2026, 9, 5);
  const ok = {
    cls: "quiet" as const,
    solo: true,
    first_complete_run_ms: first,
    record_ms: first + 2 * DAY,
    basis_run_ms: first + DAY,
    quiets: 4,
    quiets_total: 4,
    ceiling: 4,
    critical: false,
  };

  it("waits the quiet row's own hour for a quiet that only quiets findings already seen", () => {
    expect(baselinePass(ok)).toBe(true);
    expect(baselineLockSeconds()).toBe(3600);
    expect(baselineLockSeconds()).toBeLessThanOrEqual(lockRow("quiet").solo_lock_s);
    expect(baselineLockSeconds()).toBeGreaterThanOrEqual(lockRow("quiet").lock_s);
  });

  it("is refused for anything else", () => {
    const no: [string, Partial<typeof ok>][] = [
      ["two keepers", { solo: false }],
      ["no complete run yet", { first_complete_run_ms: null as unknown as number }],
      ["after seven days", { record_ms: first + 7 * DAY }],
      ["before the first run", { record_ms: first - 1 }],
      ["a basis run after the record", { basis_run_ms: ok.record_ms }],
      ["no basis run", { basis_run_ms: null as unknown as number }],
      ["a ceiling above what was seen", { ceiling: 5 }],
      ["a critical finding", { critical: true }],
      ["nothing quieted", { quiets: 0, quiets_total: 0, ceiling: 0 }],
    ];
    for (const [why, over] of no) expect(baselinePass({ ...ok, ...over }), why).toBe(false);
    for (const cls of ["quiet.narrow", "access", "root", "loud"] as const)
      expect(baselinePass({ ...ok, cls })).toBe(false);
  });
});

describe("floors", () => {
  const raw = (): Record<string, Json> => structuredClone(floorsFile) as unknown as Record<string, Json>;
  const at = (f: (x: Record<string, Record<string, Record<string, Json>>>) => void): string | null => {
    const r = structuredClone(floorsFile) as unknown as Record<string, Record<string, Record<string, Json>>>;
    f(r);
    const p = parseFloors(r);
    return p.ok ? null : p.at;
  };

  it("holds the caps group whole", () => {
    expect(raw().caps).toEqual({
      past_cap_lock_s: 3600,
      burst: { count: 5, window_s: 600 },
      baseline: { window_s: 604800, solo_lock_s: 3600 },
    });
    expect(at(() => undefined)).toBeNull();
    expect(at((r) => delete r.caps)).toBe("root");
    expect(at((r) => ((r.caps as Record<string, Json>).burst = { count: 1, window_s: 600 }))).toBe("caps.burst.count");
    expect(at((r) => ((r.caps as Record<string, Json>).past_cap_lock_s = 0))).toBe("caps.past_cap_lock_s");
    expect(at((r) => ((r.caps as Record<string, Json>).baseline = { window_s: 604800, solo_lock_s: 3601 }))).toBe(
      "caps.baseline.solo_lock_s",
    );
    expect(at((r) => ((r.caps as Record<string, Json>).baseline = { window_s: 604801, solo_lock_s: 3600 }))).toBe(
      "caps.baseline.window_s",
    );
  });

  it("treats a higher cap, a larger burst count or a longer baseline as looser in a release and in the meet", () => {
    const own = ownTrust();
    const looser = structuredClone(own) as unknown as { floors: Record<string, Record<string, Json>> };
    const caps = looser.floors.assurance?.unlocked_caps as Record<string, Record<string, number>>;
    (caps.authority as Record<string, number>).default = 25;
    const cg = looser.floors.caps as Record<string, Record<string, number>>;
    (cg.burst as Record<string, number>).count = 6;
    (cg.baseline as Record<string, number>).window_s = 86400;
    const d = trustDelta(own, looser as never, { adopted: "k", next: "k" });
    expect(d.widens).toBe(true);
    expect(d.items.map((i) => `${i.change}:${i.subject}`)).toEqual([
      "floor_lowered:assurance.unlocked_caps.authority.default",
      "floor_raised:caps.baseline.window_s",
      "floor_lowered:caps.burst.count",
    ]);
    const m = meetTrust(looser as never, own);
    expect(m).not.toBeNull();
    const num = (path: string): unknown =>
      path.split(".").reduce<unknown>((o, k) => (o as Record<string, unknown> | undefined)?.[k], m?.set.floors);
    expect(num("assurance.unlocked_caps.authority.default")).toBe(20);
    expect(num("caps.burst.count")).toBe(5);
    expect(num("caps.baseline.window_s")).toBe(86400);
  });
});

// The fold counts every keeper's unlocked authority records and stand-downs.

const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const bursts = (s: FoldState) => s.alarms.filter((a) => a.code === "KEEPER_SIGNING_BURST");

function change(L: Ledger, by: Key, raw: Json, before: Json): Placed {
  const v = evaluateChange(raw, before);
  if (!v.ok) throw new Error(v.reason);
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: raw,
      effect: {
        class: v.class,
        before_sha256: v.before_sha256,
        after_sha256: v.after_sha256,
        ...(v.class === "quiet" ? { basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64) } } : {}),
      },
      reason: "Tune.",
      ...(v.class === "quiet" ? { expires: iso(L.t + 7 * DAY) } : {}),
    },
    // Restraint floats on an anchor; every other class chains on the head.
    { key: by, link: v.class === "restraint" ? "anchor" : "prev" },
  );
}

// Lowers `rules.shadow_days` from `from` one day at a time: each step is loud, unlocked.
function louder(L: Ledger, by: Key, from: number, n: number, gapMs = 0): Placed[] {
  const out: Placed[] = [];
  for (let i = 0; i < n; i += 1) {
    out.push(change(L, by, { key: "rules.shadow_days", op: "set", value: from - i - 1 }, from - i));
    L.wait(gapMs);
  }
  return out;
}

describe("caps and the burst in the fold", () => {
  it("raises KEEPER_SIGNING_BURST on five unlocked records in ten minutes, high, for a day", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const recs = louder(L, k, 7, 5);
    const s = fold(L.input(), L.now());
    expect(recs.map((r) => decisionOf(s, r)?.lock_s)).toEqual([0, 0, 0, 0, 0]);
    expect(bursts(s).map((a) => [a.severity, a.seq])).toEqual([["high", recs[4]?.seq]]);
    expect(bursts(fold(L.input(), L.now(DAY + MIN)))).toEqual([]);
  });

  it("does not raise it for the same records spread out, or for five locked records", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    louder(L, k, 7, 5, 3 * MIN);
    expect(bursts(fold(L.input(), L.now()))).toEqual([]);
    // Raising shadow days is quiet: with one keeper each waits its 12-hour solo lock, already announced.
    const M = new Ledger();
    const m = newKey(K1);
    M.genesis([m]);
    const locked = [8, 9, 10, 11, 12].map((d) => change(M, m, { key: "rules.shadow_days", op: "set", value: d }, 7));
    const s = fold(M.input(), M.now());
    expect(s.refused).toEqual([]);
    expect(locked.every((r) => (decisionOf(s, r)?.lock_s ?? 0) > 0)).toBe(true);
    expect(bursts(s)).toEqual([]);
  });

  it("locks each unlocked record past the keeper's cap for an hour; restraint is never counted", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    // Lowering a cap is restraint and takes effect at once; it is not counted against the cap.
    const lower = change(L, k, { key: "assurance.unlocked_caps", op: "set", subject: "authority", value: 5 }, {});
    L.wait(HOUR);
    const recs = louder(L, k, 7, 6, 3 * MIN);
    const s = fold(L.input(), L.now());
    expect(decisionOf(s, lower)?.status).toBe("applied");
    expect(recs.map((r) => decisionOf(s, r)?.status)).toEqual([
      "applied",
      "applied",
      "applied",
      "applied",
      "applied",
      "locked",
    ]);
    expect(decisionOf(s, recs[5] as Placed)?.effective_at).toBe((recs[5] as Placed).lm + HOUR);
    expect(decisionOf(fold(L.input(), L.now(HOUR + 6 * MIN)), recs[5] as Placed)?.status).toBe("applied");
  });

  it("starts each keeper's count again on the next UTC day", () => {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    change(L, k, { key: "assurance.unlocked_caps", op: "set", subject: "authority", value: 5 }, {});
    louder(L, k, 7, 5, 3 * MIN);
    L.wait(DAY);
    const next = louder(L, k, 2, 1);
    expect(decisionOf(fold(L.input(), L.now()), next[0] as Placed)?.status).toBe("applied");
  });
});

// The run facts in the kernel input wire the first-week baseline into the fold, both ways.
describe("the first-week baseline in the fold", () => {
  const H = (c: string) => c.repeat(64);
  const CLASS = { rule_id: "V-021", facts: { check: "role_unused", days: 120 }, max_severity: "medium" };
  const RUN = "01JA0000000000000000000000";

  function quietLedger(): { L: Ledger; rec: Placed } {
    const L = new Ledger();
    const k = newKey(K1);
    L.genesis([k]);
    const created = Math.floor((L.t + MIN - 10 * S) / S) * S;
    const rec = L.put(
      "accept_class",
      K1,
      {
        class: CLASS,
        reason: "Unused roles in the sandbox",
        expires: iso(created + 90 * DAY),
        effect: {
          class: "quiet",
          ...exceptionHashes(CLASS as never),
          basis: { run_id: RUN, report_hash: H("e") },
          quiets: ["a1", "a2", "a3"],
          quiets_total: 3,
          ceiling: 3,
        },
      },
      { key: k },
    );
    return { L, rec };
  }

  const facts = (rec: Placed, over: Partial<RunFacts> = {}, run: Partial<RunFact> = {}): RunFacts => ({
    first_complete_ms: rec.lm - DAY,
    runs: [{ run_id: RUN, at_ms: rec.lm - HOUR, critical: false, ...run }],
    ...over,
  });
  const lockOf = (L: Ledger, rec: Placed, f: unknown) =>
    decisionOf(fold(L.input({ run_facts: f as RunFacts }), L.now()), rec)?.lock_s;
  const SOLO = lockRow("quiet").solo_lock_s;

  it("waits one hour for a solo quiet of an earlier proven run inside the first week", () => {
    const { L, rec } = quietLedger();
    expect(SOLO).toBe(3600);
    expect(lockOf(L, rec, facts(rec))).toBe(3600);
    const s = fold(L.input({ run_facts: facts(rec) }), L.now(HOUR + 10 * MIN));
    expect(decisionOf(s, rec)?.status).toBe("applied");
    expect(s.baseline).toEqual({ from_ms: rec.lm - DAY, until_ms: rec.lm + 6 * DAY, open: true, lock_s: 3600 });
  });

  it("holds the full solo lock whenever a fact is absent or unproven", () => {
    const { L, rec } = quietLedger();
    const cases: [string, unknown][] = [
      ["no facts", undefined],
      ["null facts", null],
      ["no complete run proven", facts(rec, { first_complete_ms: null })],
      ["basis run not proven", facts(rec, {}, { run_id: "01JA0000000000000000000001" })],
      ["basis run had a CRITICAL", facts(rec, {}, { critical: true })],
      ["basis run after the record", facts(rec, {}, { at_ms: rec.lm + 1 })],
      ["after the first week", facts(rec, { first_complete_ms: rec.lm - 7 * DAY })],
      ["before the first complete run", facts(rec, { first_complete_ms: rec.lm + 1 })],
      ["malformed facts", { first_complete_ms: rec.lm - DAY, runs: [{ run_id: RUN, at_ms: -1, critical: false }] }],
      ["extra keys", { ...facts(rec), extra: true }],
    ];
    for (const [why, f] of cases) expect(lockOf(L, rec, f), why).toBe(SOLO);
    expect(fold(L.input(), L.now()).baseline).toBeUndefined();
    expect(fold(L.input({ run_facts: facts(rec) }), L.now(7 * DAY)).baseline?.open).toBe(false);
  });

  it("never applies with two keepers: the lock there is not a solo lock", () => {
    const f = { first_complete_run_ms: 0, record_ms: DAY, basis_run_ms: 1, quiets: 1, quiets_total: 1, ceiling: 1 };
    expect(baselinePass({ ...f, cls: "quiet", solo: false, critical: false })).toBe(false);
  });

  it("takes the stricter of its own baseline and the met floors'", () => {
    expect(baselineRule({ window_s: 86400, solo_lock_s: 7200 })).toEqual({ window_s: 86400, solo_lock_s: 7200 });
    expect(baselineRule({ window_s: 9e9, solo_lock_s: 1 })).toEqual(FLOORS.caps.baseline);
    const f = {
      cls: "quiet" as const,
      solo: true,
      first_complete_run_ms: 0,
      record_ms: 2 * DAY,
      basis_run_ms: 1,
      quiets: 1,
      quiets_total: 1,
      ceiling: 1,
      critical: false,
    };
    expect(baselinePass(f, baselineRule({ window_s: 86400, solo_lock_s: 3600 }))).toBe(false);
  });

  it("reads run facts exactly, or not at all", () => {
    const ok = { first_complete_ms: 5, runs: [{ run_id: RUN, at_ms: 4, critical: true }] };
    expect(checkRunFacts(ok)).toEqual(ok);
    expect(baselineWindow(checkRunFacts(ok))).toEqual({ from_ms: 5, until_ms: 5 + 7 * DAY });
    for (const bad of [
      null,
      [],
      { first_complete_ms: 5 },
      { first_complete_ms: "5", runs: [] },
      { first_complete_ms: 5, runs: [ok.runs[0], ok.runs[0]] },
      { first_complete_ms: 5, runs: [{ run_id: "a/b", at_ms: 1, critical: false }] },
      { first_complete_ms: 5, runs: [{ run_id: RUN, at_ms: 1, critical: "no" }] },
      {
        first_complete_ms: 5,
        runs: Array.from({ length: MAX_RUN_FACTS + 1 }, (_, i) => ({ run_id: `r${i}`, at_ms: i, critical: false })),
      },
    ]) {
      expect(checkRunFacts(bad)).toBeNull();
    }
  });
});
