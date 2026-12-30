import { describe, expect, it } from "vitest";
import { z } from "zod";
import { BehavioralAggregates } from "../src/model/aggregates.js";
import { EventFamily } from "../src/model/event.js";
import { dashboardInput } from "../src/render/__fixtures__/dashboard.js";
import { DashboardInput } from "../src/render/dashboard-types.js";
import {
  currentShapes,
  DECIDE_AGAIN,
  factsSchema,
  fingerprint,
  main,
  numberFaults,
  OPAQUE,
  opaquePaths,
  readTable,
  SHAPES,
  staleShapes,
  type Table,
  tokensOf,
} from "./store-schemas.js";

// The table of store schema numbers holds a fingerprint of every shape each store persists. A shape that moves fails
// here until its store's numbers are decided again and the table updated; a number never goes below a released one.

const table = readTable();
const copy = (): Table => structuredClone(table);
const alpha1 = (() => {
  const r = table.released[0];
  if (r === undefined) throw new Error("the table names no released numbers");
  return r.schema;
})();
const alpha2 = { ...alpha1, config: { writes: 2, reads_min: 1 }, state: { writes: 2, reads_min: 1 } };
const alpha3 = {
  authority: { writes: 2, reads_min: 1 },
  config: { writes: 2, reads_min: 1 },
  ledger: { writes: 2, reads_min: 1 },
  state: { writes: 11, reads_min: 7 },
};
// The numbers the signed v0.1.0 release.txt states.
const v010 = {
  authority: { writes: 10, reads_min: 1 },
  config: { writes: 4, reads_min: 4 },
  ledger: { writes: 4, reads_min: 1 },
  state: { writes: 26, reads_min: 17 },
};

describe("store schema table", () => {
  it("holds the fingerprint of every persisted shape, and only those", () => {
    const stale = staleShapes(table);
    expect(stale, `${stale.join("\n")}\nFor each, ${DECIDE_AGAIN}.`).toEqual([]);
  });

  it("fails, naming the store and the shape, when a stored shape moves", () => {
    const moved = (shape: z.ZodType) =>
      staleShapes(table, { ...SHAPES, state: { ...SHAPES.state, "behavioural aggregates": shape } });
    // A new key in a strict object.
    expect(moved(BehavioralAggregates.extend({ extra: z.string() }))).toEqual([
      expect.stringMatching(
        /^state store: shape "behavioural aggregates" changed \(fingerprint [0-9a-f]{64}, the table has [0-9a-f]{64}\)$/,
      ),
    ]);
    // A shape the stores do not persist, and a new one.
    const { "behavioural aggregates": _gone, ...rest } = SHAPES.state;
    expect(staleShapes(table, { ...SHAPES, state: rest })).toEqual([
      'state store: shape "behavioural aggregates" is in the table but not persisted',
    ]);
    expect(staleShapes(table, { ...SHAPES, ledger: { ...SHAPES.ledger, x: z.string() } })[0]).toMatch(
      /^ledger store: shape "x" is not in the table/,
    );
  });

  it("moves with a key, an enum member, a pattern or optionality, never with key order or a description", () => {
    const base = fingerprint(z.strictObject({ a: z.string(), b: z.number() }));
    expect(fingerprint(z.strictObject({ b: z.number(), a: z.string() }))).toBe(base);
    expect(fingerprint(z.strictObject({ a: z.string().describe("prose"), b: z.number() }))).toBe(base);
    expect(fingerprint(z.strictObject({ a: z.string(), b: z.number(), c: z.string() }))).not.toBe(base);
    expect(fingerprint(z.strictObject({ a: z.string(), b: z.number().optional() }))).not.toBe(base);
    expect(fingerprint(z.enum([...EventFamily.options, "added"]))).not.toBe(fingerprint(EventFamily));
    expect(fingerprint(z.string().regex(/^a$/))).not.toBe(fingerprint(z.string().regex(/^b$/)));
    // A field behind a transform keeps its pattern.
    const t = (re: RegExp) =>
      fingerprint(
        z.strictObject({
          h: z
            .string()
            .regex(re)
            .transform((s) => s.length),
        }),
      );
    expect(t(/^a$/)).not.toBe(t(/^b$/));
    // A property named description is a key, not prose.
    expect(fingerprint(z.strictObject({ description: z.string() }))).not.toBe(fingerprint(z.strictObject({})));
    // A regex's flags.
    expect(fingerprint(z.string().regex(/^a$/i))).not.toBe(fingerprint(z.string().regex(/^a$/)));
    // A field left unchecked is marked, so a custom check and an unknown differ from each other and from nothing.
    const opaque = (f: z.ZodType) => fingerprint(z.strictObject({ f }));
    expect(new Set([opaque(z.unknown()), opaque(z.custom(() => true)), opaque(z.any())]).size).toBe(3);
  });

  it("fingerprints a hand-written reader by its code's tokens, never its comments", () => {
    const code = 'const KEYS = ["a", "b"]; const ID = /^[0-9]{4}$/;';
    expect(tokensOf(`// the keys\n${code} /* and the pattern */`)).toBe(tokensOf(code));
    expect(tokensOf(code.replace('"b"', '"c"'))).not.toBe(tokensOf(code));
    expect(tokensOf(code.replace("{4}", "{5}"))).not.toBe(tokensOf(code));
    expect(fingerprint({ sources: ["src/lane/window.ts"] })).not.toBe(fingerprint({ sources: ["src/lane/drain.ts"] }));
    // A directory is every non-test file in it.
    const kinds = fingerprint({ sources: ["src/authority/kernel/kinds/"] });
    expect(kinds).toMatch(/^[0-9a-f]{64}$/);
    expect(fingerprint({ sources: ["src/authority/kernel/kinds/order.ts"] })).not.toBe(kinds);
  });

  it("names, for every field a validator leaves unchecked, the hand-written reader that checks it", () => {
    for (const [store, shapes] of Object.entries(SHAPES)) {
      for (const [name, shape] of Object.entries(shapes)) {
        const listed = OPAQUE[`${store}/${name}`] ?? {};
        expect(opaquePaths(shape), `${store}/${name}`).toEqual(Object.keys(listed).sort());
        for (const reader of Object.values(listed)) {
          const r = (shapes as Record<string, unknown>)[reader];
          expect(r !== undefined && !(r instanceof z.ZodType), `${store}/${name} is read by ${reader}`).toBe(true);
        }
      }
    }
  });

  it("an older strict dashboard reader refuses the new DNS flag", () => {
    const olderDashboard = DashboardInput.omit({ console_dns_unchecked: true });
    const olderBoard = dashboardInput();
    const newerBoard = { ...olderBoard, console_dns_unchecked: true as const };
    expect(DashboardInput.safeParse(olderBoard).success).toBe(true);
    expect(DashboardInput.safeParse(newerBoard).success).toBe(true);
    expect(olderDashboard.safeParse(olderBoard).success).toBe(true);
    expect(olderDashboard.safeParse(newerBoard).error?.issues).toEqual([
      expect.objectContaining({ code: "unrecognized_keys", keys: ["console_dns_unchecked"] }),
    ]);
  });

  // Older readers reject signed model ARNs in the ledger and the new strict state fields.
  // The case index now allows prior_unread. Older strict readers reject it, but indexes without it still read.
  // State stays at the 26 v0.1.0 signed: a release that writes a higher number cannot be rolled back to v0.1.0.
  it("states the numbers decided for this release", () => {
    expect(factsSchema(table)).toBe(
      '{"authority":{"writes":10,"reads_min":1},"config":{"writes":4,"reads_min":4},"ledger":{"writes":4,"reads_min":1},"state":{"writes":26,"reads_min":17}}\n',
    );
    expect(numberFaults(table)).toEqual([]);
  });

  it("keeps every released number, and released numbers never fall", () => {
    expect(table.released[0]).toEqual({
      release: "v0.1.0-alpha.1",
      schema: Object.fromEntries(
        ["authority", "config", "ledger", "state"].map((s) => [s, { writes: 1, reads_min: 1 }]),
      ),
    });
    expect(table.released[1]).toEqual({
      release: "v0.1.0-alpha.2",
      schema: alpha2,
    });
    expect(table.released[2]).toEqual({
      release: "v0.1.0-alpha.3",
      schema: alpha3,
    });
    expect(table.released[3]).toEqual({
      release: "v0.1.0",
      schema: v010,
    });
    expect(table.released).toHaveLength(4);
    const fell = copy();
    fell.released.push({ release: "v0.1.1", schema: alpha1 });
    expect(numberFaults(fell)).toEqual([
      "authority store: v0.1.1's numbers are below v0.1.0's",
      "config store: v0.1.1's numbers are below v0.1.0's",
      "ledger store: v0.1.1's numbers are below v0.1.0's",
      "state store: v0.1.1's numbers are below v0.1.0's",
    ]);
  });

  it("refuses a number below a released one, and reads_min above writes", () => {
    const down = copy();
    down.stores.state = { ...down.stores.state, writes: 1, reads_min: 1 };
    expect(numberFaults(down)).toEqual([
      "state store: writes 1 is below v0.1.0-alpha.2's 2",
      "state store: writes 1 is below v0.1.0-alpha.3's 11",
      "state store: reads_min 1 is below v0.1.0-alpha.3's 7",
      "state store: writes 1 is below v0.1.0's 26",
      "state store: reads_min 1 is below v0.1.0's 17",
    ]);
    const floor = copy();
    floor.released.push({
      release: "v9.0.0",
      schema: { ...v010, ledger: { writes: 4, reads_min: 2 } },
    });
    expect(numberFaults(floor)).toEqual(["ledger store: reads_min 1 is below v9.0.0's 2"]);
    const above = copy();
    above.stores.config = { ...above.stores.config, reads_min: above.stores.config.writes + 1 };
    expect(numberFaults(above)).toEqual([
      `config store: reads_min ${above.stores.config.reads_min} is above writes ${above.stores.config.writes}`,
    ]);
    const zero = copy();
    zero.stores.authority = { ...zero.stores.authority, writes: 0 };
    expect(numberFaults(zero)).toEqual(["authority store: writes and reads_min must be positive integers"]);
  });

  it("prints the facts' schema with `facts`, and refuses an out-of-date table naming each difference", () => {
    const said: string[] = [];
    expect(main(["facts"], (s) => said.push(s), table)).toBe(0);
    expect(said).toEqual([factsSchema(table)]);
    const stale = copy();
    stale.stores.config.shapes["config.yaml"] = "0".repeat(64);
    stale.stores.ledger.reads_min = 5;
    said.length = 0;
    expect(main(["facts"], (s) => said.push(s), stale)).toBe(1);
    expect(said.join("")).toContain('config store: shape "config.yaml" changed');
    expect(said.join("")).toContain("ledger store: reads_min 5 is above writes 4");
    expect(said.join("")).toContain("decide that store's writes and reads_min again");
    said.length = 0;
    expect(main([], (s) => said.push(s), table)).toBe(1);
    expect(said).toEqual(["usage: store-schemas.ts facts | shapes\n"]);
    said.length = 0;
    expect(main(["shapes"], (s) => said.push(s), table)).toBe(0);
    expect(JSON.parse(said.join(""))).toEqual(currentShapes());
  });
});

it("registers both alert history and confirmation checkpoint readers", () => {
  expect(SHAPES.state).toHaveProperty("alert publication history");
  expect(SHAPES.state).toHaveProperty("alert publication checkpoint");
});
