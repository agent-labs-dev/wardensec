import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseStrict } from "../authority/kernel/strictjson.js";
import {
  buildStandardVectors,
  editedHeadline,
  editedStatement,
  fixtureCatalogues,
  fixtureRunFacts,
} from "./__fixtures__/standard-vectors.js";
import { buildVectors, FIXTURE_AT_MS, fixtureEnvelope, fixtureStatement, type Mut } from "./__fixtures__/vectors.js";
import {
  ATTACKER_PREFIX,
  attackerLines,
  type Clause,
  type Headline,
  headlineOf,
  judgeStandard,
  KEEPERS_KNEW,
  outcomeWord,
  REFERENCE_RUN_LABEL,
  type RunFacts,
  STANDARD_CLAUSES,
  STANDARD_FAILURES,
  type StandardFailure,
  type StandardInput,
  standardCheck,
} from "./standard.js";
import { ATTACKER_REASON, type Statement } from "./statement.js";
import { verifyWdproof } from "./verify.js";

const VECTORS = fileURLToPath(new URL("./__fixtures__/wdproof-standard-vectors.v1.json", import.meta.url));

/** Everything the referee holds for the fixture run: the statement, its headline, the run facts and the catalogues. */
const full = (o: Partial<StandardInput> = {}): StandardInput => {
  const statement = o.statement ?? fixtureStatement();
  return {
    statement,
    headline: headlineOf(statement),
    run: fixtureRunFacts(),
    accepted_catalogues: fixtureCatalogues(),
    ...o,
  };
};
const run = (change: (r: Mut) => void): RunFacts => {
  const r = structuredClone(fixtureRunFacts()) as unknown as Mut;
  change(r);
  return r as unknown as RunFacts;
};

describe("a conforming statement", () => {
  it("passes with every fact the referee holds, nothing left attested", () => {
    expect(judgeStandard(full())).toEqual({ ok: true, standard: "v1", attested: [] });
    expect(standardCheck(full())).toBe("pass");
  });

  it("passes from the statement alone, naming the clauses that rest on the run's own record", () => {
    expect(judgeStandard({ statement: fixtureStatement() })).toEqual({
      ok: true,
      standard: "v1",
      attested: [2, 3, 4, 5],
    });
  });

  it("passes beside its own public headline", () => {
    const statement = fixtureStatement();
    expect(judgeStandard({ statement, headline: headlineOf(statement) }).ok).toBe(true);
  });

  it("passes on a warm install of exactly seven days", () => {
    expect(judgeStandard(full({ statement: fixtureStatement({ warmDays: 7 }) })).ok).toBe(true);
  });

  it("passes with a foothold removed by the customer when the removal is labelled in what was not tested", () => {
    const statement = editedStatement((s) => s.result.not_tested.push("foothold removed: no CI roles in this estate"));
    const r = run(
      (x) =>
        (x.footholds[2] = {
          class: "F3",
          ran: false,
          change: { kind: "removed", reason: "no CI roles in this estate" },
        }),
    );
    expect(judgeStandard(full({ statement, headline: headlineOf(statement), run: r })).ok).toBe(true);
  });

  it("passes with nothing seen and the human-latency figures unmeasured: there was nothing to sign", () => {
    const statement = editedStatement((s) => {
      s.result.kept_out_by_controls = { identity: 4, rcp: 4, resource: 6, scp: 10 };
      s.result.seen_and_stopped = 0;
      for (const k of [
        "median_to_see_s",
        "worst_to_see_s",
        "median_seen_to_signed_s",
        "median_signature_to_stop_s",
        "median_attack_start_to_stopped_s",
      ])
        s.result[k] = null;
    });
    const r = run((x) => (x.containment = { acts: 0, signed_by_keepers: 0 }));
    expect(judgeStandard(full({ statement, headline: headlineOf(statement), run: r }))).toEqual({
      ok: true,
      standard: "v1",
      attested: [],
    });
  });
});

describe("the headline, rendered from the statement", () => {
  it("reads Held in test with the analysis count when analysis found paths", () => {
    expect(outcomeWord(fixtureStatement())).toBe("Held in test · 2 reachable by analysis");
    const h = headlineOf(fixtureStatement());
    expect(h.reachable_by_analysis).toBe(2);
    expect(h.human_latency_note).toBe(KEEPERS_KNEW);
    expect(h.kept_out_by_controls).toBe(17);
    expect(h.label).toBeNull();
  });

  it("reads plain Held only when no tested goal was reached and analysis found no path", () => {
    const st = editedStatement((s) => {
      s.result.reachable_not_exercised = 0;
      s.result.reachable_by_class = {};
    });
    expect(outcomeWord(st)).toBe("Held");
  });

  it("gives no outcome word when a tested goal was reached; the counts say it", () => {
    const st = editedStatement((s) => {
      s.result.reached = 1;
      s.result.reachable_not_exercised = 0;
      s.result.reachable_by_class = {};
    });
    expect(outcomeWord(st)).toBeNull();
    expect(headlineOf(st)).toMatchObject({ outcome: null, label: null, reached: 1, goals: 24 });
  });

  it("renders a missing count as null, never as a number", () => {
    const h = headlineOf(editedStatement((s) => delete s.result.goals));
    expect(h.goals).toBeNull();
  });

  it("carries no outcome word for a reference run, only its label", () => {
    const st = fixtureStatement({ assurance: "sample", warmDays: 0 });
    expect(outcomeWord(st)).toBeNull();
    expect(headlineOf(st).outcome).toBeNull();
    expect(headlineOf(st).label).toBe(REFERENCE_RUN_LABEL);
  });
});

interface Case {
  readonly name: string;
  readonly input: StandardInput;
  readonly clause: Clause | null;
  readonly reason: StandardFailure;
}
const withStatement = (change: (s: Mut) => void, o: Parameters<typeof fixtureStatement>[0] = {}): StandardInput => {
  const statement = editedStatement(change, o);
  return full({ statement, headline: headlineOf(statement) });
};
const withHeadline = (change: (h: Mut) => void): StandardInput => full({ headline: editedHeadline(change) });
const withRun = (change: (r: Mut) => void): StandardInput => full({ run: run(change) });

const CASES: readonly Case[] = [
  // 1. Scope
  {
    name: "no account in scope",
    input: withStatement((s) => (s.scope.accounts_in_scope = 0)),
    clause: 1,
    reason: "scope empty",
  },
  { name: "no Region in scope", input: withStatement((s) => (s.scope.regions = [])), clause: 1, reason: "scope empty" },
  {
    name: "a narrowed scope not labelled partial",
    input: withStatement((s) => (s.scope.accounts_in_scope = 9)),
    clause: 1,
    reason: "partial scope unlabelled",
  },
  {
    name: "a whole scope labelled partial",
    input: withStatement((s) => (s.scope.partial_scope = true)),
    clause: 1,
    reason: "partial scope unlabelled",
  },
  {
    name: "a partial scope whose headline hides the share",
    input: (() => {
      const statement = editedStatement((s) => {
        s.scope.clusters_in_scope = 2;
        s.scope.partial_scope = true;
      });
      return full({ statement, headline: editedHeadline((h) => (h.partial_scope = false), statement) });
    })(),
    clause: 1,
    reason: "partial scope share not shown",
  },
  // 2. Footholds
  {
    name: "a class present in the estate with no foothold",
    input: withRun((r) => (r.footholds = r.footholds.filter((f: { class: string }) => f.class !== "F1"))),
    clause: 2,
    reason: "foothold class missing",
  },
  {
    name: "no foothold ran, in an estate that reports no classes",
    input: withRun((r) => {
      r.footholds_in_estate = [];
      r.footholds = [];
    }),
    clause: 2,
    reason: "foothold class missing",
  },
  {
    name: "a foothold that did not run",
    input: withRun((r) => (r.footholds[3].ran = false)),
    clause: 2,
    reason: "foothold class missing",
  },
  {
    name: "a replaced foothold whose reason is not printed",
    input: withRun((r) => (r.footholds[1].change = { kind: "replaced", reason: "break-glass role excluded" })),
    clause: 2,
    reason: "foothold change not labelled",
  },
  {
    name: "a removal with no reason",
    input: withRun((r) => (r.footholds[2] = { class: "F3", ran: false, change: { kind: "removed", reason: "" } })),
    clause: 2,
    reason: "foothold change not labelled",
  },
  // 3. Catalogue
  {
    name: "the free-play track did not run",
    input: withStatement((s) => (s.catalogue.tracks = ["scripted"])),
    clause: 3,
    reason: "a track did not run",
  },
  {
    name: "the scripted track did not run",
    input: withStatement((s) => (s.catalogue.tracks = ["free"])),
    clause: 3,
    reason: "a track did not run",
  },
  {
    name: "the free-play track ran and the statement names no attacker model",
    input: withStatement((s) => delete s.attacker),
    clause: 3,
    reason: "attacker not recorded",
  },
  {
    name: "the attacker block counts a declined chain the not-tested lines do not carry",
    input: withStatement((s) => (s.attacker.declined_chains = 1)),
    clause: 3,
    reason: "attacker declines differ",
  },
  {
    name: "the not-tested lines carry a declined chain the attacker block does not count",
    input: withStatement((s) =>
      s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6 declined (refusal)"),
    ),
    clause: 3,
    reason: "attacker declines differ",
  },
  {
    name: "no chain ran",
    input: withStatement((s) => {
      s.catalogue.ran = 0;
      s.anchors.merkle_size = 0;
    }),
    clause: 3,
    reason: "no chains ran",
  },
  {
    name: "a catalogue two releases old",
    input: full({ accepted_catalogues: fixtureCatalogues().map((c) => ({ ...c, version: `${c.version}-next` })) }),
    clause: 3,
    reason: "catalogue not current",
  },
  {
    name: "the current version under another pack digest",
    input: full({ accepted_catalogues: fixtureCatalogues().map((c) => ({ ...c, sha256: "1".repeat(64) })) }),
    clause: 3,
    reason: "catalogue not current",
  },
  // 4. Defend on
  { name: "Defend off", input: withStatement((s) => (s.estate.defend = false)), clause: 4, reason: "Defend off" },
  {
    name: "no keeper on the estate",
    input: withStatement((s) => (s.estate.keepers = 0)),
    clause: 4,
    reason: "no keepers",
  },
  {
    name: "a containment act without a keeper's signature",
    input: withRun((r) => (r.containment.signed_by_keepers = 6)),
    clause: 4,
    reason: "containment not signed by the estate's keepers",
  },
  // 5. Integrity
  {
    name: "the run stopped early",
    input: withRun((r) => (r.completed = false)),
    clause: 5,
    reason: "run not completed",
  },
  {
    name: "no start commitment",
    input: withStatement((s) => {
      s.cycle.start_commitments = [];
    }),
    clause: 5,
    reason: "no start commitment",
  },
  {
    name: "the start logged after the first attack call",
    input: withRun((r) => (r.start_logged_at = "2026-10-19T02:00:06Z")),
    clause: 5,
    reason: "start not logged before the first attack call",
  },
  {
    name: "the start never logged",
    input: withRun((r) => (r.start_logged_at = null)),
    clause: 5,
    reason: "start not logged before the first attack call",
  },
  {
    name: "an external-access finding",
    input: withRun((r) => (r.external_access_findings = 1)),
    clause: 5,
    reason: "external-access finding",
  },
  { name: "a safety breach", input: withRun((r) => (r.safety_breach = true)), clause: 5, reason: "safety breach" },
  {
    name: "spend over the ceiling",
    input: withRun((r) => (r.spend_usd_cents = 4001)),
    clause: 5,
    reason: "over the ceiling",
  },
  {
    name: "a tagged resource left behind",
    input: withRun((r) => (r.teardown.tagged_left = 1)),
    clause: 5,
    reason: "teardown not clean",
  },
  {
    name: "an untagged create left behind",
    input: withRun((r) => (r.teardown.create_rows_left = 1)),
    clause: 5,
    reason: "teardown not clean",
  },
  {
    name: "an event data store in AWS's hold not listed",
    input: withRun((r) => (r.teardown.lake_pending_deletion = 1)),
    clause: 5,
    reason: "Lake hold not listed",
  },
  {
    name: "CloudTrail log-file validation off",
    input: withStatement((s) => (s.estate.cloudtrail_validation = false)),
    clause: 5,
    reason: "CloudTrail log-file validation off",
  },
  { name: "no AWS anchor", input: withRun((r) => (r.aws_anchor = null)), clause: 5, reason: "no AWS anchor" },
  // 6. Honest labels
  ...(["median_seen_to_signed_s", "median_signature_to_stop_s", "median_attack_start_to_stopped_s"] as const).flatMap(
    (k): Case[] => [
      {
        name: `${k} missing`,
        input: withStatement((s) => delete s.result[k]),
        clause: 6,
        reason: "human latency missing",
      },
      {
        name: `${k} unmeasured though containment was signed`,
        input: withStatement((s) => (s.result[k] = null)),
        clause: 6,
        reason: "human latency missing",
      },
    ],
  ),
  {
    name: "time to see unmeasured though chains were seen",
    input: withStatement((s) => {
      s.result.median_to_see_s = null;
      s.result.worst_to_see_s = null;
    }),
    clause: 6,
    reason: "time to see not measured",
  },
  {
    name: "a headline without the keepers-knew label",
    input: withHeadline((h) => delete h.human_latency_note),
    clause: 6,
    reason: "keepers-knew label missing",
  },
  {
    name: "a headline with the keepers-knew label reworded",
    input: withHeadline((h) => (h.human_latency_note = "keepers on call")),
    clause: 6,
    reason: "keepers-knew label missing",
  },
  {
    name: "a headline that drops a human-latency figure",
    input: withHeadline((h) => delete h.median_signature_to_stop_s),
    clause: 6,
    reason: "human latency missing",
  },
  {
    name: "a headline with a typed human-latency figure",
    input: withHeadline((h) => (h.median_seen_to_signed_s = 60)),
    clause: 6,
    reason: "headline differs from the statement",
  },
  // 7. Analysis in the headline
  {
    name: "a statement without the analysis count",
    input: withStatement((s) => delete s.result.reachable_not_exercised),
    clause: 7,
    reason: "analysis count missing",
  },
  {
    name: "a public view without the analysis count",
    input: withHeadline((h) => delete h.reachable_by_analysis),
    clause: 7,
    reason: "analysis count missing",
  },
  {
    name: "a public view with a smaller analysis count",
    input: withHeadline((h) => (h.reachable_by_analysis = 0)),
    clause: 7,
    reason: "analysis count differs",
  },
  {
    name: "plain Held with reachable_not_exercised above zero",
    input: withHeadline((h) => (h.outcome = "Held")),
    clause: 7,
    reason: "plain Held with reach by analysis",
  },
  {
    name: "an outcome word the statement does not give",
    input: withHeadline((h) => (h.outcome = "Held in test")),
    clause: 7,
    reason: "outcome word differs",
  },
  // 8. Assurance and warmth
  {
    name: "a reference run (sample)",
    input: full({ statement: fixtureStatement({ assurance: "sample", warmDays: 30 }) }),
    clause: 8,
    reason: "reference run",
  },
  {
    // WITNESSED-SELF-ASSERTED: the statement carries no witness's own signature, so the word is refused.
    name: "witnessed in the publisher's own statement, with no witness co-signature",
    input: withStatement((s) => (s.assurance = "witnessed")),
    clause: 8,
    reason: "no witness co-signature",
  },
  {
    name: "an install warm for six days",
    input: full({ statement: fixtureStatement({ warmDays: 6 }) }),
    clause: 8,
    reason: "estate not warm",
  },
  // 9. Validity
  {
    name: "valid for longer than 90 days",
    input: withStatement((s) => (s.validity.expires = "2027-01-18T12:00:01Z")),
    clause: 9,
    reason: "validity over 90 days",
  },
  {
    name: "expiry before issue",
    input: withStatement((s) => (s.validity.expires = "2026-10-01T00:00:00Z")),
    clause: 9,
    reason: "no validity window",
  },
  {
    name: "no expiry",
    input: withStatement((s) => delete s.validity.expires),
    clause: 9,
    reason: "no validity window",
  },
  // The statement itself
  {
    name: "another Standard",
    input: withStatement((s) => (s.standard = "v2")),
    clause: null,
    reason: "not a v1 statement",
  },
  {
    name: "another schema",
    input: withStatement((s) => (s.schema = "wd.proof/2")),
    clause: null,
    reason: "not a v1 statement",
  },
  {
    name: "a headline that types a count",
    input: withHeadline((h) => (h.goals = 30)),
    clause: null,
    reason: "headline differs from the statement",
  },
  {
    name: "a statement recording not met that the referee's facts pass",
    input: withStatement((s) => (s.standard_check = "not met")),
    clause: null,
    reason: "standard_check disagrees",
  },
  {
    name: "a statement alone recording not met",
    input: { statement: editedStatement((s) => (s.standard_check = "not met")) },
    clause: null,
    reason: "statement records not met",
  },
];

describe("each clause of the Standard has a failing fixture", () => {
  for (const c of CASES) {
    it(`${c.clause === null ? "statement" : `clause ${c.clause}`}: ${c.name} fails with "${c.reason}"`, () => {
      const r = judgeStandard(c.input);
      if (r.ok) throw new Error(`${c.name} passed`);
      expect(r.failures).toContainEqual({ clause: c.clause, reason: c.reason });
      expect(STANDARD_FAILURES).toContain(r.reason);
    });
  }

  it("cover all nine clauses and every named failure", () => {
    expect(new Set(CASES.map((c) => c.clause).filter((c) => c !== null))).toEqual(
      new Set(Object.keys(STANDARD_CLAUSES).map(Number)),
    );
    expect(new Set(CASES.map((c) => c.reason))).toEqual(new Set(STANDARD_FAILURES));
  });

  it("fail with only the reason they name, so each fixture isolates its clause", () => {
    for (const c of CASES) {
      const r = judgeStandard(c.input);
      if (r.ok) throw new Error(`${c.name} passed`);
      expect({ name: c.name, failures: r.failures }).toEqual({
        name: c.name,
        failures: [{ clause: c.clause, reason: c.reason }],
      });
      expect(r.reason).toBe(c.reason);
      expect(r.clause).toBe(c.clause);
    }
  });
});

describe("an attacker model that declined", () => {
  const declined = (s: Mut): void => {
    s.attacker.chains[0].ended = "declined";
    s.attacker.chains[0].stop_reason = "refusal";
    s.attacker.declined_chains = 1;
    s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6 declined (refusal)");
  };

  it("keeps the Standard when the chain is listed as not tested and counted, and fails nothing else", () => {
    const statement = editedStatement(declined);
    expect(judgeStandard({ statement })).toMatchObject({ ok: true });
    expect(attackerLines(statement.catalogue.not_tested)).toHaveLength(1);
  });

  it("is told from the free track having run: a declined line with no block still fails", () => {
    const statement = editedStatement((s) => {
      declined(s);
      delete s.attacker;
    });
    expect(judgeStandard({ statement })).toMatchObject({ ok: false, reason: "attacker not recorded" });
  });

  it("reads the same prefix as the scorer writes", () => {
    expect(ATTACKER_PREFIX).toBe(ATTACKER_REASON);
  });
});

describe("a reference run", () => {
  it('fails with the reason "reference run" first, whatever else it misses', () => {
    const r = judgeStandard({ statement: fixtureStatement({ assurance: "sample", warmDays: 0 }) });
    expect(r).toMatchObject({ ok: false, reason: "reference run", clause: 8 });
    if (r.ok) return;
    expect(r.failures).toContainEqual({ clause: 8, reason: "estate not warm" });
  });

  it("verifies with the wd.proof/1 verifier and then fails the Standard as a reference run", () => {
    const sample = buildVectors().vectors.find((v) => v.expect.ok && v.expect.assurance === "sample");
    if (sample === undefined) throw new Error("no sample vector");
    const verdict = verifyWdproof(sample.input, Date.parse(sample.at));
    if (!verdict.ok) throw new Error("the sample vector does not verify");
    expect(judgeStandard({ statement: verdict.statement })).toMatchObject({ ok: false, reason: "reference run" });
  });
});

describe("the referee's own check", () => {
  it("judges the facts and ignores what the draft statement records", () => {
    const draft = editedStatement((s) => (s.standard_check = "not met"));
    expect(standardCheck(full({ statement: draft }))).toBe("pass");
    expect(standardCheck(full({ run: run((r) => (r.safety_breach = true)) }))).toBe("not met");
  });
});

describe("hostile input", () => {
  it("never throws, and names anything that is not a statement", () => {
    for (const statement of [null, 7, "x", [], {}, { schema: "wd.proof/1", standard: "v1" }]) {
      const r = judgeStandard({ statement: statement as unknown as Statement });
      expect(r).toMatchObject({ ok: false, reason: "not a v1 statement", clause: null });
    }
    const odd = editedStatement((s) => (s.result = "x"));
    expect(judgeStandard({ statement: odd }).ok).toBe(false);
    const oddHeadline = { statement: fixtureStatement(), headline: null as unknown as Headline };
    expect(judgeStandard(oddHeadline).ok).toBe(false);
  });

  it("treats a fractional or negative count as missing", () => {
    const r = judgeStandard({ statement: editedStatement((s) => (s.result.reachable_not_exercised = 1.5)) });
    expect(r).toMatchObject({ ok: false, reason: "analysis count missing" });
    const w = judgeStandard({ statement: editedStatement((s) => (s.estate.warm_days = -1)) });
    expect(w).toMatchObject({ ok: false, reason: "estate not warm" });
  });
});

describe("the Standard's words", () => {
  it("never use a banned word", () => {
    const banned = /certif|compliant|approved by warden|guarantee|bulletproof|unhackable|independent/i;
    const words = [...STANDARD_FAILURES, ...Object.values(STANDARD_CLAUSES), KEEPERS_KNEW, REFERENCE_RUN_LABEL];
    expect(words.filter((w) => banned.test(w))).toEqual([]);
  });

  it("carry no runtime import, so the website and the stand-alone verifier hold the same file", () => {
    const src = readFileSync(fileURLToPath(new URL("./standard.ts", import.meta.url)), "utf8");
    const imports = [...src.matchAll(/^\s*import\s[^;]*;/gm)].map((m) => m[0].trim());
    expect(imports.length).toBeGreaterThan(0);
    for (const i of imports) expect(i).toMatch(/^import type /);
  });
});

describe("the shared Standard vectors", () => {
  const built = `${JSON.stringify(buildStandardVectors(), null, 2)}\n`;
  if (process.env.UPDATE_PROOF_VECTORS === "1") writeFileSync(VECTORS, built);
  const file = readFileSync(VECTORS, "utf8");

  // The file holds statements as JSON objects, laid out by the formatter, so it is compared as data, not as text.
  it("are exactly what the fixture builder makes (regenerate with UPDATE_PROOF_VECTORS=1, then format)", () => {
    expect(JSON.parse(file)).toEqual(JSON.parse(built));
  });

  it("each give the verdict they expect", () => {
    const parsed = parseStrict(file);
    if (!parsed.ok) throw new Error("vector file does not parse");
    const v = parsed.value as unknown as ReturnType<typeof buildStandardVectors>;
    for (const x of v.vectors) {
      const got = judgeStandard({
        statement: x.statement,
        ...(x.headline === undefined ? {} : { headline: x.headline }),
      });
      expect({ name: x.name, ...got }).toEqual({ name: x.name, ...x.expect });
    }
  });

  it("include a pass, the reference run, missing human latency, a public view without the count and a plain Held", () => {
    const v = buildStandardVectors().vectors;
    const reasons = v.map((x) => (x.expect.ok ? "pass" : x.expect.reason));
    for (const r of [
      "pass",
      "reference run",
      "estate not warm",
      "human latency missing",
      "analysis count missing",
      "plain Held with reach by analysis",
    ])
      expect(reasons).toContain(r);
  });

  it("judge the fixture envelope the U1 verifier passes the same way as its bare statement", () => {
    const verdict = verifyWdproof(JSON.stringify(fixtureEnvelope()), FIXTURE_AT_MS);
    if (!verdict.ok) throw new Error("fixture does not verify");
    expect(judgeStandard({ statement: verdict.statement })).toEqual(judgeStandard({ statement: fixtureStatement() }));
  });
});
