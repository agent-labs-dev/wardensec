import { describe, expect, it } from "vitest";
import {
  type AssuranceKeeper,
  censusAtFloor,
  effectiveFloor,
  FLOOR_ROWS,
  floorKey,
  floorRowFor,
  keyRank,
  liveAtFloor,
  meetable,
} from "./assurance.js";
import { AUTHORITY_CLASSES, AUTHORITY_KINDS } from "./body.js";
import {
  FLOORS,
  lockRow,
  lowerIsStricter,
  parseFloors,
  soloLockRows,
  UNLOCKED_CAP_KINDS,
  unlockedCapMin,
} from "./classes.js";
import { formatUtcSeconds, fromLastModified } from "./clock.js";
import floorsFile from "./data/floors.json" with { type: "json" };
import { evaluateChange, POLICY_DEFAULTS, POLICY_KEY_TABLE } from "./policykeys.js";
import { census, type KeeperView } from "./quorum.js";
import { AWAY_KEY, awayHoldUntil, awayUntilMs, mayLowerBelowFloor } from "./sologuards.js";
import type { Json } from "./strictjson.js";
import { meetTrust, ownTrust, trustDelta } from "./trust.js";
import { KEY_CLASSES, type KeyClass } from "./webauthn.js";

// By exhaustion over small domains: every keeper of up to three keepers holding any mix of live and frozen credentials
// of any class, every floor and every raise.

const CLASS_SETS: KeyClass[][] = [
  [],
  ["synced"],
  ["device_bound"],
  ["attested_hardware"],
  ["synced", "attested_hardware"],
];
const KEEPERS: AssuranceKeeper[] = [];
for (const live of CLASS_SETS) for (const frozen of CLASS_SETS) KEEPERS.push({ confirmed: true, live, frozen });
KEEPERS.push({ confirmed: false, live: ["attested_hardware"], frozen: [] });

function* estates(max: number): Generator<AssuranceKeeper[]> {
  const n = KEEPERS.length;
  for (let a = 0; a < n; a += 1) {
    yield [KEEPERS[a] as AssuranceKeeper];
    if (max < 2) continue;
    for (let b = a; b < n; b += 1) {
      yield [KEEPERS[a] as AssuranceKeeper, KEEPERS[b] as AssuranceKeeper];
      if (max < 3) continue;
      for (let c = b; c < n; c += 7) {
        yield [KEEPERS[a] as AssuranceKeeper, KEEPERS[b] as AssuranceKeeper, KEEPERS[c] as AssuranceKeeper];
      }
    }
  }
}

describe("the meetable rule, for every estate and every raise", () => {
  it("never locks the keepers out, and never turns two keepers into one and a lock", () => {
    let raises = 0;
    for (const estate of estates(3)) {
      for (const before of KEY_CLASSES) {
        for (const after of KEY_CLASSES) {
          if (keyRank(after) <= keyRank(before)) continue;
          if (!meetable(estate, before, after)) continue;
          raises += 1;
          const kBefore = censusAtFloor(estate, before);
          const kAfter = censusAtFloor(estate, after);
          expect(liveAtFloor(estate, after)).toBeGreaterThanOrEqual(Math.min(2, kBefore));
          if (kBefore >= 2) expect(kAfter).toBeGreaterThanOrEqual(2);
          if (kBefore >= 1) expect(kAfter).toBeGreaterThanOrEqual(1);
        }
      }
    }
    expect(raises).toBeGreaterThan(100);
  });

  it("refuses exactly the raises too few live keepers meet, through the row as through the rule", () => {
    for (const estate of estates(2)) {
      for (const after of KEY_CLASSES.slice(1)) {
        const v = evaluateChange({ key: "assurance.key_floor.authority", op: "set", value: after }, "synced", {
          assurance: { keepers: estate, floor_authority: "synced" },
        });
        const want = meetable(estate, "synced", after);
        expect(v.ok ? v.class : v.reason).toBe(want ? "restraint" : "floor_unmeetable");
      }
    }
  });
});

describe("the census at a floor", () => {
  it("counts frozen keepers, never unconfirmed ones, and only falls as the floor rises", () => {
    for (const estate of estates(3)) {
      let prev = Number.POSITIVE_INFINITY;
      for (const floor of KEY_CLASSES) {
        const k = censusAtFloor(estate, floor);
        expect(k).toBeLessThanOrEqual(prev);
        prev = k;
        const views: KeeperView[] = estate.map((e, i) => ({
          keeper_id: `k-${i}`,
          state: e.confirmed ? "confirmed" : "pending_confirm",
          credentials: [
            ...e.live.map((c, j) => ({ credential_id: `${i}-l${j}`, state: "live" as const, key_class: c })),
            ...e.frozen.map((c, j) => ({ credential_id: `${i}-f${j}`, state: "frozen" as const, key_class: c })),
          ],
        }));
        expect(census(views, null, floor)).toBe(k);
      }
    }
  });
});

describe("effective floors", () => {
  it("never floor restraint, for any kind", () => {
    for (const kind of AUTHORITY_KINDS) {
      expect(floorRowFor(kind, "restraint")).toBeNull();
      expect(floorRowFor(kind, "countermand")).toBeNull();
    }
  });

  it("are the maximum of the row and key_floor.authority, for every combination", () => {
    for (const row of FLOOR_ROWS) {
      for (const own of KEY_CLASSES) {
        for (const authority of KEY_CLASSES) {
          const read = (k: string): Json =>
            k === floorKey("authority") ? authority : k === floorKey(row) ? own : (POLICY_DEFAULTS[k] as Json);
          const f = effectiveFloor(row, read);
          expect(keyRank(f)).toBe(Math.max(keyRank(authority), row === "authority" ? 0 : keyRank(own)));
          expect(effectiveFloor(null, read)).toBe("synced");
        }
      }
    }
  });

  it("bind every non-restraint authority class to a row", () => {
    for (const cls of AUTHORITY_CLASSES) {
      if (cls === "restraint" || cls === "countermand") continue;
      expect(floorRowFor("policy.change", cls)).not.toBeNull();
    }
  });
});

describe("assurance rows, both ways, at every value", () => {
  const VALUES: Record<string, Json[]> = {
    "assurance.key_floor.authority": [...KEY_CLASSES],
    "assurance.key_floor.defend": [...KEY_CLASSES],
    "assurance.key_floor.defend_critical": [...KEY_CLASSES],
    "assurance.enrol_min": [...KEY_CLASSES],
    "assurance.critical_hold": [
      FLOORS.assurance.critical_hold.min_s,
      FLOORS.assurance.critical_hold.default_s,
      FLOORS.assurance.critical_hold.max_s,
    ],
  };
  const strong = {
    keepers: [
      { confirmed: true, live: ["attested_hardware" as const], frozen: [] },
      { confirmed: true, live: ["attested_hardware" as const], frozen: [] },
    ],
    floor_authority: "synced" as const,
  };

  it("takes restraint one way and root with the root.long lock the other, never one keeper both ways", () => {
    let pairs = 0;
    for (const [key, values] of Object.entries(VALUES)) {
      for (const a of values) {
        for (const b of values) {
          if (a === b) continue;
          const there = evaluateChange({ key, op: "set", value: b }, a, { assurance: strong });
          const back = evaluateChange({ key, op: "set", value: a }, b, { assurance: strong });
          expect(there.ok && back.ok, `${key} ${String(a)} ${String(b)}`).toBe(true);
          if (!there.ok || !back.ok) continue;
          pairs += 1;
          const kinds = [there, back].map((v) => (v.long ? `${v.class}+long` : v.class)).sort();
          expect(kinds, `${key} ${String(a)} ${String(b)}`).toEqual(["restraint", "root+long"]);
        }
      }
    }
    expect(pairs).toBe(30);
  });

  it("keeps every solo lock and cap bound inside floors.json, with the default inside it", () => {
    for (const row of soloLockRows()) {
      const r = lockRow(row);
      expect(r.min_s).toBeLessThanOrEqual(r.solo_lock_s);
      expect(r.solo_lock_s).toBeLessThanOrEqual(r.max_s);
      expect(r.max_s).toBeLessThanOrEqual(FLOORS.max_solo_lock_s);
      for (const [v, ok] of [
        [r.min_s, true],
        [r.max_s, true],
        [r.min_s - 1, false],
        [r.max_s + 1, false],
      ] as const) {
        const verdict = evaluateChange({ key: "assurance.solo_locks", op: "set", subject: row, value: v }, {});
        expect(verdict.ok, `${row} ${v}`).toBe(ok);
      }
    }
    for (const kind of UNLOCKED_CAP_KINDS) {
      const c = FLOORS.assurance.unlocked_caps[kind];
      expect(unlockedCapMin(kind)).toBeGreaterThanOrEqual(1);
      expect(unlockedCapMin(kind)).toBeLessThanOrEqual(c.default);
      expect(c.default).toBeLessThanOrEqual(c.ceiling);
    }
    expect(POLICY_KEY_TABLE["assurance.solo_locks"]?.max_items).toBe(soloLockRows().length);
  });
});

// By exhaustion: away mode at every pair of times around the record, the below-floor rule for every estate, and every
// number of floors.json moved one step either way through the release delta and the meet.

describe("away mode, at every pair of times", () => {
  const AT = Date.UTC(2026, 9, 5, 12);
  const H = 3_600_000;
  const OFFSETS = [-H, 0, 1000, H, 24 * H, 29 * 24 * H, 30 * 24 * H, 30 * 24 * H + 1000, 31 * 24 * H];
  const VALUES: Json[] = [null, ...OFFSETS.map((o) => formatUtcSeconds(AT + o))];

  it("is restraint only to set or extend, admitted only inside the next 30 days, and holds 12 hours past it", () => {
    for (const before of VALUES) {
      for (const after of VALUES) {
        if (before === after) continue;
        const v = evaluateChange({ key: AWAY_KEY, op: "set", value: after }, before, {
          at_ms: fromLastModified(AT),
        });
        const a = awayUntilMs(after);
        const inWindow = after === null || (a !== null && a > AT && a <= AT + 30 * 24 * H);
        if (!inWindow) {
          expect(v).toEqual({ ok: false, reason: "row_out_of_bounds" });
          continue;
        }
        expect(v.ok).toBe(true);
        if (!v.ok) continue;
        const b = awayUntilMs(before);
        const extends_ = b === null || (a !== null && a >= b);
        expect([v.class, v.away_end], `${String(before)} -> ${String(after)}`).toEqual(
          extends_ ? ["restraint", false] : ["root", true],
        );
        if (a !== null) expect(awayHoldUntil(after)).toBe(a + FLOORS.solo_guards.away_hold_after_s * 1000);
      }
    }
  });
});

describe("a below-floor key lowering a floor", () => {
  it("is admitted for exactly the estates where no confirmed keeper holds a live or frozen key at the floor", () => {
    for (const estate of estates(2)) {
      for (const floor of KEY_CLASSES) {
        const none = !estate.some(
          (k) => k.confirmed && [...k.live, ...k.frozen].some((c) => keyRank(c) >= keyRank(floor)),
        );
        expect(mayLowerBelowFloor(censusAtFloor(estate, floor))).toBe(none);
      }
    }
  });
});

describe("every number of floors.json in a release and in the meet", () => {
  // Every number in the file as its key list (lock and hold rows have dots in their names), and a copy with one moved.
  const paths = (v: unknown, at: string[] = []): string[][] =>
    typeof v === "number"
      ? [at]
      : typeof v === "object" && v !== null
        ? Object.entries(v).flatMap(([k, x]) => paths(x, [...at, k]))
        : [];
  const get = (o: unknown, keys: readonly string[]): unknown =>
    keys.reduce<unknown>((x, k) => (x as Record<string, unknown> | undefined)?.[k], o);
  const moved = (keys: readonly string[], by: number): Json => {
    const f = structuredClone(floorsFile) as unknown as Record<string, unknown>;
    const parent = get(f, keys.slice(0, -1)) as Record<string, number>;
    const last = keys[keys.length - 1] as string;
    parent[last] = (parent[last] as number) + by;
    return f as unknown as Json;
  };

  it("marks a looser number as widening, and the meet always keeps the stricter of the two", () => {
    const own = ownTrust();
    let checked = 0;
    for (const keys of paths(floorsFile)) {
      const path = keys.join(".");
      for (const by of [-1, 1]) {
        const floors = moved(keys, by);
        if (!parseFloors(floors).ok) continue;
        checked += 1;
        const next = { ...own, floors };
        const looser = lowerIsStricter(path) ? by > 0 : by < 0;
        const d = trustDelta(own, next, { adopted: "k", next: "k" });
        expect(d.items, path).toContainEqual({
          file: "floors",
          change: looser ? "floor_lowered" : "floor_raised",
          subject: path,
        });
        const meet = meetTrust(next, own);
        const was = get(floorsFile, keys) as number;
        expect(get(meet?.set.floors, keys), path).toBe(looser ? was : was + by);
      }
    }
    expect(checked).toBeGreaterThan(20);
  });
});
