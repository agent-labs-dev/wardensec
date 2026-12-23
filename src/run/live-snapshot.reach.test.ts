import { describe, expect, it } from "vitest";
import { DemoScenario } from "../console/__fixtures__/scenarios.js";
import { type Case as ConsoleCase, say } from "../console/model/cases.js";
import { reachTest } from "../console/model/reach-test.js";
import { REACH_WORDS } from "../console/words/reach.js";
import { ACCOUNT } from "../model/__fixtures__/samples.js";
import { sha256Hex } from "../model/primitives.js";
import { reachOf, withKept } from "./live-snapshot.js";

const jewel = (n: number): ConsoleCase["blast_radius"]["jewels"][number] => ({
  class: "secret",
  jewel: { estate: `arn:aws:secretsmanager:us-east-1:111122223333:secret:s-${n}` },
  certainty: "allowed",
  how: say`The principal can read the secret.`,
  since: "2026-10-20T08:00:00Z",
  evidence: [],
});

const baseReach: ConsoleCase["blast_radius"] = {
  basis: "simulator",
  jewels: [jewel(1)],
  principals_reachable: 1,
  complete: true,
  missing: [],
};

describe("reachOf blast-radius merging", () => {
  it("merges every order of tested, not tested and unread for each case", async () => {
    let wall = Date.parse("2026-01-01T00:00:00Z");
    const scenario = new DemoScenario("attack", { wall: () => wall });
    wall += 200000;
    const sample = (await scenario.snapshot()).cases[0];
    if (!sample) throw new Error("Expected case");
    type Radius = typeof baseReach;
    const noTest = "Access was not tested because no simulator evaluation was available.";
    const unread = "Reach details could not be read (invalid JSON).";
    const rows: Radius[] = [
      { ...baseReach, evaluations: { [sha256Hex("target")]: true }, tested_count: 1 },
      { ...baseReach, missing: [[noTest]] },
      { ...baseReach, missing: [[unread]] },
    ];
    const visit = (states: (Radius | undefined)[], remaining: number[]) => {
      if (!remaining.length) return;
      for (const id of remaining) {
        const target = id % 2;
        const row = rows[Math.floor(id / 2)] as Radius;
        const cases = states.flatMap((r, i) =>
          r ? [{ ...sample, case_id: sha256Hex(String(i)), blast_radius: r }] : [],
        );
        const prior = new Map(cases.map((c) => [c.case_id, c]));
        const update = { ...sample, case_id: sha256Hex(String(target)), blast_radius: row };
        const merged = withKept([update], prior)[0]?.blast_radius;
        if (!merged) throw new Error("Expected merged case");
        const next = states.slice();
        next[target] = merged;
        const rest = remaining.filter((n) => n !== id);
        for (const [i, r] of next.entries()) {
          if (!r) continue;
          const state = reachTest(r);
          const expected = !rest.includes(i) ? "tested" : !rest.includes(i + 2) ? "not_tested" : "unread";
          expect(state.state).toBe(expected);
          expect(r.missing.some((gap) => gap[0] === noTest)).toBe(expected === "not_tested");
          expect(r.missing.some((gap) => gap[0] === unread)).toBe(expected === "unread");
          if (expected === "tested") expect(REACH_WORDS.tests(state)).toContain("1 allowed");
        }
        visit(next, rest);
      }
    };
    visit([], [0, 1, 2, 3, 4, 5]);
  });
  const sizes = [
    [0, 0, 0],
    [40, 0, 0],
    [0, 40, 0],
    [40, 40, 40],
    [40, 40, 19],
    [40, 40, 0],
  ] as const;
  it.each(sizes.flatMap((size) => [false, true].map((sharedName) => [...size, sharedName] as const)))(
    "counts %i and %i resources offset by %i, same administrator name %s",
    (first, second, offset, sharedName) => {
      const raw = (length: number, start: number) => Array.from({ length }, (_, i) => start + i);
      const one = (values: number[]) => {
        const arns = values.map((i) =>
          sharedName ? `arn:aws:iam::${String(Number(ACCOUNT) + i)}:role/Admin` : jewel(i).jewel.estate,
        );
        const rows = values.map((i) =>
          sharedName ? { ...jewel(i), class: "admin_principal" as const, jewel: { estate: "Admin" } } : jewel(i),
        );
        const ids = rows.map((row, i) => sha256Hex(`${row.class}|${arns[i]}`));
        const hidden = ids.slice(20);
        return {
          ...baseReach,
          missing: values.length ? [] : [say`Access was not tested because no simulator evaluation was available.`],
          jewels: rows.slice(0, 20),
          observed_ids: sharedName ? [] : ids,
          observed_count: sharedName ? 0 : ids.length,
          principal_ids: sharedName ? ids : [],
          principals_reachable: sharedName ? ids.length : 0,
          jewel_ids: ids.slice(0, 20),
          hidden_ids: hidden,
          hidden_count: hidden.length,
          evaluations: Object.fromEntries(values.map((i) => [sha256Hex(String(i)), i % 3 !== 0])),
        };
      };
      const a = raw(first, 0),
        b = raw(second, offset);
      const merged = reachOf(one(a), one(b));
      const all = [...new Set([...a, ...b])];
      expect(merged.observed_count ?? 0).toBe(sharedName ? 0 : all.length);
      expect(merged.principals_reachable).toBe(sharedName ? all.length : 0);
      const denied = all.filter((i) => i % 3 === 0).length;
      expect(merged.tested_count).toBe(all.length || undefined);
      expect(merged.denied_count).toBe(all.length ? denied : undefined);
      expect(merged.hidden_count ?? 0).toBe(all.length - Math.min(20, all.length));
      expect(REACH_WORDS.tests(reachTest(merged))).toContain(
        all.length === 0
          ? "not tested because no simulator evaluation was available"
          : `${all.length - denied} allowed or possibly allowed, ${denied} denied`,
      );
    },
  );
  it("does not infer an identity from a name in an older snapshot", () => {
    const older = {
      ...baseReach,
      jewels: Array.from({ length: 20 }, (_, i) => ({
        ...jewel(i),
        class: "admin_principal" as const,
        jewel: { estate: "Admin" },
      })),
    };
    const current = {
      ...older,
      jewels: older.jewels.slice(0, 1),
      jewel_ids: [sha256Hex(`arn:aws:iam::${ACCOUNT}:role/Admin`)],
    };
    const merged = reachOf(older, current);
    expect(merged.jewels).toHaveLength(20);
    expect(merged.hidden_count).toBeUndefined();
    expect(merged.complete).toBe(false);
  });
  it("keeps hidden_count from either side across merges and counts overflow past the 20-jewel cap", () => {
    const keptFromWas = reachOf(
      {
        ...baseReach,
        tested_count: 10,
        denied_count: 4,
        hidden_count: 3,
        hidden_ids: [1, 2, 3].map((i) => sha256Hex(String(i))),
      },
      { ...baseReach, jewels: [jewel(2)] },
    );
    expect(keptFromWas.hidden_count).toBe(3);

    const keptMax = reachOf(
      {
        ...baseReach,
        tested_count: 10,
        denied_count: 4,
        hidden_count: 3,
        hidden_ids: [1, 2, 3].map((i) => sha256Hex(String(i))),
      },
      {
        ...baseReach,
        tested_count: 12,
        denied_count: 5,
        hidden_count: 7,
        hidden_ids: [1, 2, 3, 4, 5, 6, 7].map((i) => sha256Hex(String(i))),
      },
    );
    expect(keptMax.hidden_count).toBe(7);
    const partial = reachOf({ ...baseReach, hidden_count: 3 }, baseReach);
    expect(partial.hidden_count).toBe(3);
    expect(partial.complete).toBe(false);

    const overflow = reachOf(
      { ...baseReach, jewels: Array.from({ length: 15 }, (_, i) => jewel(i)) },
      { ...baseReach, jewels: Array.from({ length: 10 }, (_, i) => jewel(i + 15)) },
    );
    expect(overflow.jewels).toHaveLength(20);
    expect(overflow.hidden_count).toBe(5);
  });
});

it("counts a legacy resource once after its description and evidence change", () => {
  const older = { ...jewel(1), class: "admin_principal" as const, jewel: { estate: "Admin" } };
  const newer = { ...older, how: say`Access was recorded by a later scan.`, since: "2026-10-21T08:00:00Z" };
  const id = sha256Hex(`arn:aws:iam::${ACCOUNT}:role/Admin`);
  const legacy = { ...baseReach, jewels: [older] };
  const identified = { ...baseReach, jewels: [newer], jewel_ids: [id] };
  expect(reachOf(legacy, identified)).toMatchObject({ jewels: [newer], jewel_ids: [id] });
  expect(reachOf(identified, legacy)).toMatchObject({ jewels: [older], jewel_ids: [id] });
  expect(reachOf(legacy, { ...identified, jewels: [newer, newer], jewel_ids: [id, id] }).jewels).toEqual([newer]);
});

it("does not reuse old denials when the newer aggregate did not record them", () => {
  const prior = { ...baseReach, tested_count: 2, denied_count: 0 };
  const latest = { ...baseReach, tested_count: 3 };
  expect(reachOf(prior, latest)).toMatchObject({ tested_count: 3 });
  expect(reachOf(prior, latest).denied_count).toBeUndefined();
  const oldPairs = { ...prior, evaluations: { [sha256Hex("a")]: true, [sha256Hex("b")]: true } };
  const result = reachOf(oldPairs, { ...latest, tested_count: 2 });
  expect(reachTest(result)).toMatchObject({ state: "tested", tested: 2, denied: undefined });
});
