import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CLASSES as PARAM_CLASSES } from "../../../tools/param-class.js";
import { AUTHORITY_CLASSES, AUTHORITY_KINDS, type AuthorityClass, FLOATING_CLASSES, KIND_CLASSES } from "./body.js";
import {
  classRule,
  FLOORS,
  HOLD_ROWS,
  holdSeconds,
  isCountermandable,
  isPairClass,
  isVetoable,
  LOCK_ROWS,
  lockRow,
  lockSeconds,
  lowerIsStricter,
  parseFloors,
  soloLockInBounds,
  standdownLapseSeconds,
  timing,
} from "./classes.js";
import { INDEXED_KINDS, kindSpec, lockRowFor } from "./kinds/index.js";

// Classes, floors and locks.
//
// Every number that decides how many keepers a decision needs or how long it waits is in data/floors.json, checked
// whole when the kernel loads. These tests hold the file to the design's tables, so a change to any number is a
// change to a test and a reviewed change to the pinned hash below.

const FLOORS_PATH = new URL("./data/floors.json", import.meta.url);
const rawFloors = (): Record<string, unknown> => JSON.parse(readFileSync(FLOORS_PATH, "utf8"));

// A floors file as plain mutable data, for the refusal cases.
// biome-ignore lint/suspicious/noExplicitAny: test edits arbitrary paths of the parsed file
type Json = Record<string, any>;

const H = 3600;
const D = 86_400;

describe("floors.json", () => {
  it("is pinned: any change to a floor, lock or hold is a reviewed change to this hash", () => {
    const sha = createHash("sha256").update(readFileSync(FLOORS_PATH)).digest("hex");
    // The hash covers, among the rest, the `install` group (the decommission and time-boxed parameter windows) and the
    // `exceptions` group (the V-047 row).
    expect(sha).toBe("fde8ec433cc1897f1bb9a1dc4d30650203ceea8962ea0e05358d0d09cf1fa4bc");
  });

  it("reads the exceptions group, refuses a malformed row, and prices a longer cap as looser", () => {
    expect(parseFloors(rawFloors()).ok).toBe(true);
    const row = (f: Record<string, unknown>) =>
      (f.exceptions as Record<string, Record<string, unknown>>)["V-047"] as Record<string, unknown>;
    const set = (f: Record<string, unknown>, key: string, value: unknown) => {
      row(f)[key] = value;
    };
    const mutations: ((f: Record<string, unknown>) => void)[] = [
      (f) => set(f, "suppress_max_s", 0),
      (f) => set(f, "suppress_max_s", 91 * 86400),
      (f) => set(f, "check_max_s", { lower: 5 }),
      (f) => set(f, "check_max_s", { MALICIOUS_PACKAGE: 31 * 86400 }),
      (f) => {
        delete row(f).accept_class_max_s;
      },
      (f) => {
        (f.exceptions as Record<string, unknown>).nonsense = {};
      },
    ];
    for (const mutate of mutations) {
      const f = rawFloors();
      mutate(f);
      expect(parseFloors(f).ok).toBe(false);
    }
    expect(lowerIsStricter("exceptions.V-047.suppress_max_s")).toBe(true);
    expect(lowerIsStricter("exceptions.V-047.accept_class_max_s")).toBe(true);
    expect(lowerIsStricter("exceptions.V-047.check_max_s.MALICIOUS_PACKAGE")).toBe(true);
  });

  it("parses whole", () => {
    expect(parseFloors(rawFloors()).ok).toBe(true);
  });

  it("refuses a file that is not whole, naming the place and never the value", () => {
    const cases: [string, (f: Json) => void][] = [
      ["root", (f) => delete f.timing],
      ["root", (f) => (f.extra = 1)],
      ["version", (f) => (f.version = 2)],
      ["classes", (f) => delete f.classes.quiet],
      ["classes.quiet.floor", (f) => (f.classes.quiet.floor = "two")],
      ["classes.restraint.floats", (f) => (f.classes.restraint.floats = false)],
      ["classes.loud.floats", (f) => (f.classes.loud.floats = true)],
      ["quiet_narrow.ceiling", (f) => (f.quiet_narrow.ceiling = 2)],
      ["quiet_narrow.max_days", (f) => (f.quiet_narrow.max_days = 31)],
      ["quiet_narrow.below_severity", (f) => (f.quiet_narrow.below_severity = "HIGH")],
      ["locks", (f) => delete f.locks.root],
      ["locks.quiet.lock_s", (f) => (f.locks.quiet.lock_s = -1)],
      ["locks.quiet.lock_s", (f) => (f.locks.quiet.lock_s = 1.5)],
      ["locks.quiet.min_s", (f) => (f.locks.quiet.min_s = 50_000)],
      ["locks.quiet.max_s", (f) => (f.locks.quiet.max_s = 90_000)],
      ["locks.access.solo_lock_s", (f) => (f.locks.access.lock_s = 2 * D)],
      ["holds.defend.act.critical.hold_s", (f) => (f.holds["defend.act.critical"].hold_s = 2701)],
      ["holds.defend.act.critical.min_s", (f) => (f.holds["defend.act.critical"].min_s = 901)],
      ["max_hold_min", (f) => (f.max_hold_min = 60)],
      ["max_solo_lock_s", (f) => (f.max_solo_lock_s = 8 * D)],
      ["timing.settle_s", (f) => (f.timing.settle_s = 0)],
      ["timing", (f) => delete f.timing.freeze_lapse_s],
    ];
    for (const [at, edit] of cases) {
      const f = rawFloors() as Json;
      edit(f);
      const r = parseFloors(f);
      expect(r, at).toEqual({ ok: false, at });
    }
    expect(parseFloors(null)).toEqual({ ok: false, at: "root" });
    expect(parseFloors([])).toEqual({ ok: false, at: "root" });
  });

  it("is frozen once loaded", () => {
    expect(Object.isFrozen(FLOORS)).toBe(true);
    expect(Object.isFrozen(FLOORS.classes.quiet)).toBe(true);
    expect(Object.isFrozen(FLOORS.locks.root)).toBe(true);
  });
});

describe("the class table (3.7, as amended)", () => {
  const table: Record<AuthorityClass, [floor: "one" | "pair", veto: boolean, countermand: boolean, floats: boolean]> = {
    restraint: ["one", false, false, true],
    standdown: ["one", false, true, true],
    loud: ["one", false, false, false],
    "quiet.narrow": ["one", false, false, false],
    quiet: ["pair", true, false, false],
    access: ["pair", true, false, false],
    root: ["pair", true, false, false],
    defend: ["pair", true, false, false],
    countermand: ["one", false, false, true],
  };

  it("has every class, and only those, with the design's floor, veto, countermand and floats", () => {
    expect(Object.keys(FLOORS.classes).sort()).toEqual([...AUTHORITY_CLASSES].sort());
    for (const cls of AUTHORITY_CLASSES) {
      const [floor, veto, countermand, floats] = table[cls];
      expect(classRule(cls), cls).toEqual({ floor, veto, countermand, floats });
      expect(isPairClass(cls)).toBe(floor === "pair");
      expect(isVetoable(cls)).toBe(veto);
      expect(isCountermandable(cls)).toBe(countermand);
      expect(FLOATING_CLASSES.has(cls)).toBe(floats);
    }
  });

  it("every class that wanted two keepers is a pair class, including defend (min(2, K))", () => {
    expect(AUTHORITY_CLASSES.filter(isPairClass)).toEqual(["quiet", "access", "root", "defend"]);
  });

  it("only a stand-down is countermandable", () => {
    expect(AUTHORITY_CLASSES.filter(isCountermandable)).toEqual(["standdown"]);
  });

  it("holds quiet.narrow to one finding, below CRITICAL, at most 30 days", () => {
    expect(FLOORS.quiet_narrow).toEqual({ ceiling: 1, max_days: 30, below_severity: "CRITICAL" });
  });

  it("throws on a class that is not in the table", () => {
    expect(() => classRule("louder" as AuthorityClass)).toThrow(RangeError);
    expect(() => classRule("__proto__" as AuthorityClass)).toThrow(RangeError);
  });
});

describe("authority locks", () => {
  // [row, two or more keepers, one keeper, the shortest a looser solo_locks row may set]
  const rows: [string, number, number, number][] = [
    ["none", 0, 0, 0],
    ["quiet", 0, H, 0],
    ["access", 0, H, 0],
    // A viewer: the 15 minutes a one-keeper Defend act is held, not the day.
    ["access.viewer", 15 * 60, 15 * 60, 15 * 60],
    ["root", 0, H, 0],
    ["root.long", H, D, H],
    ["credential.add", 0, H, 0],
    ["keeper.confirm", 0, 0, 0],
    ["keeper.confirm.census_raise", 0, H, 0],
    ["census.drop", H, D, H],
    ["defend.enable", 0, H, 0],
    ["defend.settings", 0, H, 0],
    ["defend.order", 0, H, 0],
    ["defend.resume", 0, H, 0],
    ["defend.resume.after_verifier_pause", 0, 4 * H, H],
    ["defend.resume.after_recovery", 0, H, 0],
    ["defend.disable", 0, H, 0],
    // Decommission and below-floor adoption.
    ["install.decommission", 0, H, 0],
    ["release.adopt.below_floor", 0, H, 0],
    // Ending away mode early takes 12 hours, with any number of keepers.
    ["assurance.away_end", 12 * H, 12 * H, 12 * H],
  ];

  it("has the design's length for every row, with two keepers and with one", () => {
    expect(rows.map((r) => r[0])).toEqual([...LOCK_ROWS]);
    for (const [id, lock, solo, min] of rows) {
      const row = lockRow(id as (typeof LOCK_ROWS)[number]);
      expect([row.lock_s, row.solo_lock_s, row.min_s], id).toEqual([lock, solo, min]);
      expect(lockSeconds(id as (typeof LOCK_ROWS)[number], false)).toBe(lock);
      expect(lockSeconds(id as (typeof LOCK_ROWS)[number], true)).toBe(solo);
    }
  });

  it("bounds a signed solo_locks value: never below the minimum, at most twice the length, never above 7 days", () => {
    expect(soloLockInBounds("quiet", -1)).toBe(false);
    expect(soloLockInBounds("quiet", 0)).toBe(true);
    expect(soloLockInBounds("quiet", 2 * H)).toBe(true);
    expect(soloLockInBounds("quiet", 2 * H + 1)).toBe(false);
    expect(soloLockInBounds("root.long", H - 1)).toBe(false);
    expect(soloLockInBounds("root.long", H)).toBe(true);
    expect(soloLockInBounds("root.long", 2 * D)).toBe(true);
    expect(soloLockInBounds("root.long", 2 * D + 1)).toBe(false);
    expect(soloLockInBounds("defend.resume", 0)).toBe(true);
    expect(soloLockInBounds("quiet", 1.5 * H + 0.5)).toBe(false);
    for (const id of LOCK_ROWS) {
      const r = lockRow(id);
      expect(r.max_s).toBe(Math.min(2 * r.solo_lock_s, 7 * D));
      expect(r.solo_lock_s).toBeGreaterThanOrEqual(r.lock_s);
      expect(r.max_s).toBeLessThanOrEqual(FLOORS.max_solo_lock_s);
    }
  });

  it("holds a one-keeper Defend act at most 45 minutes", () => {
    expect(HOLD_ROWS.map((h) => [h, holdSeconds(h), FLOORS.holds[h].min_s])).toEqual([
      ["defend.act.past_cap", 15 * 60, 5 * 60],
      ["defend.act.solo_keeper", 15 * 60, 5 * 60],
      ["defend.act.critical", 15 * 60, 5 * 60],
      ["defend.act.early_revert", 30 * 60, 10 * 60],
      ["defend.act.critical_renewal", 0, 0],
    ]);
    for (const h of HOLD_ROWS) expect(holdSeconds(h)).toBeLessThanOrEqual(45 * 60);
  });

  it("carries the kernel's other timings", () => {
    expect(timing("settle_s")).toBe(300);
    expect(timing("pending_lapse_s")).toBe(7 * D);
    expect(timing("interference_extend_s")).toBe(D);
    expect(timing("countermand_window_s")).toBe(D);
    expect(timing("countermand_relock_s")).toBe(H);
    expect(timing("standdown_solo_durable_s")).toBe(H);
    // The lapse is per Defend kind, in floors.json `standdown_lapse_s`.
    expect(standdownLapseSeconds("defend.pause")).toBe(H);
    expect(standdownLapseSeconds("defend.order_end")).toBe(H);
    expect(timing("freeze_lapse_s")).toBe(3 * D);
    expect(timing("freeze_repeat_s")).toBe(7 * D);
    expect(timing("census_drop_unavailable_s")).toBe(7 * D);
    expect(timing("recovery_lock_min_s")).toBe(7 * D);
    expect(timing("recovery_lock_max_s")).toBe(30 * D);
  });

  it("throws on a row it does not know", () => {
    expect(() => lockRow("toString" as never)).toThrow(RangeError);
    expect(() => holdSeconds("x" as never)).toThrow(RangeError);
    expect(() => timing("x" as never)).toThrow(RangeError);
  });
});

describe("the kind index", () => {
  it("has one line for every kind", () => {
    expect(INDEXED_KINDS).toEqual([...AUTHORITY_KINDS]);
  });

  it("maps every kind and class it can take to a known lock row", () => {
    for (const kind of AUTHORITY_KINDS) {
      for (const cls of KIND_CLASSES[kind]) {
        if (cls === "special") continue;
        expect(LOCK_ROWS).toContain(lockRowFor(kind, cls));
        expect(LOCK_ROWS).toContain(lockRowFor(kind, cls, { long: true, census_drop: true }));
      }
    }
  });

  it("classes that never wait take no lock", () => {
    for (const kind of AUTHORITY_KINDS) {
      for (const cls of KIND_CLASSES[kind]) {
        if (
          cls === "restraint" ||
          cls === "standdown" ||
          cls === "loud" ||
          cls === "quiet.narrow" ||
          cls === "countermand"
        ) {
          expect(lockRowFor(kind, cls, { long: true }), `${kind} ${cls}`).toBe("none");
        }
      }
    }
  });

  it("picks the root.long row for the root decisions the design names", () => {
    expect(lockRowFor("quorum.set", "root")).toBe("root");
    expect(lockRowFor("quorum.set", "root", { long: true })).toBe("root.long");
    expect(lockRowFor("release.adopt", "root", { long: true })).toBe("root.long");
    expect(lockRowFor("policy.change", "root", { long: true })).toBe("root.long");
    expect(lockRowFor("witness.bind", "root")).toBe("root.long");
    expect(lockRowFor("trust.restrict", "root")).toBe("root");
  });

  it("keeper.confirm: floor one, subject excluded, no lock unless it raises the census from one to two", () => {
    expect(kindSpec("keeper.confirm")).toMatchObject({ floor_one: true, acts_on_keeper: true });
    expect(lockRowFor("keeper.confirm", "root")).toBe("keeper.confirm");
    expect(lockRowFor("keeper.confirm", "root", { census_raise: true })).toBe("keeper.confirm.census_raise");
    expect(lockSeconds("keeper.confirm.census_raise", true)).toBe(H);
  });

  it("a record that drops the census from two to one waits the census-drop row", () => {
    expect(kindSpec("keeper.remove").acts_on_keeper).toBe(true);
    expect(kindSpec("credential.revoke").acts_on_keeper).toBe(true);
    expect(lockRowFor("keeper.remove", "root")).toBe("root");
    expect(lockRowFor("keeper.remove", "root", { census_drop: true })).toBe("census.drop");
    expect(lockRowFor("credential.revoke", "root", { census_drop: true })).toBe("census.drop");
    // Revoking your own key is restraint and never waits.
    expect(lockRowFor("credential.revoke", "restraint", { census_drop: true })).toBe("none");
  });

  it("Defend kinds take their own rows", () => {
    expect(lockRowFor("defend.enable", "defend")).toBe("defend.enable");
    expect(lockRowFor("defend.order", "defend")).toBe("defend.order");
    expect(lockRowFor("defend.settings", "defend")).toBe("defend.settings");
    // defend.settings is always class defend, so restraint is not a class it takes.
    expect(() => lockRowFor("defend.settings", "restraint")).toThrow(RangeError);
    expect(lockRowFor("defend.disable", "defend")).toBe("defend.disable");
    expect(lockRowFor("defend.resume", "defend")).toBe("defend.resume");
    expect(lockRowFor("defend.resume", "defend", { after_verifier_pause: true })).toBe(
      "defend.resume.after_verifier_pause",
    );
    expect(lockRowFor("defend.resume", "defend", { after_recovery: true })).toBe("defend.resume.after_recovery");
    expect(lockRowFor("credential.add", "root")).toBe("credential.add");
    expect(lockRowFor("secret.stage", "access")).toBe("access");
  });

  it("throws for a class the kind cannot take, or a kind it does not know", () => {
    expect(() => lockRowFor("defend.pause", "root")).toThrow(RangeError);
    expect(() => lockRowFor("nope" as never, "root")).toThrow(RangeError);
    expect(() => kindSpec("hasOwnProperty" as never)).toThrow(RangeError);
  });
});

// The SBOM export's install parameter. The class an install.params change takes is the strongest change's effect in the
// release's params.json: SbomExport is "louder", which the kernel classes loud, and its sentence is the plain one the
// Install page shows.
describe("the SBOM export's install parameter", () => {
  it("requires a loud signed change to start the daily Inspector export", () => {
    expect(PARAM_CLASSES.SbomExport).toMatchObject({ class: "keeper", effect: "louder" });
    expect(PARAM_CLASSES.SbomExport?.because).toBe(
      "Runs the daily Inspector export with the reserved key and approved source account.",
    );
    expect(KIND_CLASSES["install.params"]).toContain("loud");
    // Naming the member that administers Inspector gives a Warden role reach there: widens, which is root.
    expect(PARAM_CLASSES.SbomAdminAccount?.effect).toBe("widens");
    expect(PARAM_CLASSES.SbomExportAccount?.effect).toBe("widens");
    expect(classRule("loud").floor).toBe("one");
  });
});
