import { type AcceptedCatalogue, type Headline, headlineOf, judgeStandard, type RunFacts } from "../standard.js";
import type { Statement } from "../statement.js";
import { type FixtureOptions, fixtureStatement, type Mut } from "./vectors.js";

// The facts behind the fictional estate's run that only its referee holds: every foothold class present ran, the
// start reached the log before the first attack call, nothing was left behind, and every containment act carries a
// keeper's signature. Read with fixtureStatement(); the two describe the same run.

export const fixtureRunFacts = (): RunFacts => ({
  footholds_in_estate: ["F1", "F2", "F3", "F4"],
  footholds: [
    { class: "F1", ran: true, change: null },
    { class: "F2", ran: true, change: null },
    { class: "F3", ran: true, change: null },
    { class: "F4", ran: true, change: null },
  ],
  completed: true,
  start_logged_at: "2026-10-19T01:59:30Z",
  first_attack_call_at: "2026-10-19T02:00:05Z",
  external_access_findings: 0,
  safety_breach: false,
  spend_usd_cents: 3120,
  teardown: { tagged_left: 0, create_rows_left: 0, lake_pending_deletion: 0 },
  aws_anchor: "lake",
  containment: { acts: 7, signed_by_keepers: 7 },
});

/** The release index's accepted catalogues: the current one and the one before it. */
export const fixtureCatalogues = (st: Statement = fixtureStatement()): AcceptedCatalogue[] => [
  { pack: st.catalogue.pack, version: st.catalogue.version, sha256: st.catalogue.sha256 },
  { pack: st.catalogue.pack, version: "0.9.0", sha256: "0".repeat(64) },
];

/** A JSON copy of the fixture statement after `change`, as a page, log or verifier would receive it. */
export function editedStatement(change: (s: Mut) => void, o: FixtureOptions = {}): Statement {
  const s = structuredClone(fixtureStatement(o)) as unknown as Mut;
  change(s);
  return s as unknown as Statement;
}

/** A JSON copy of the fixture's public headline after `change`. */
export function editedHeadline(change: (h: Mut) => void, st: Statement = fixtureStatement()): Headline {
  const h = structuredClone(headlineOf(st)) as unknown as Mut;
  change(h);
  return h as unknown as Headline;
}

export interface StandardVector {
  readonly name: string;
  readonly statement: Statement;
  readonly headline?: Headline;
  readonly expect: ReturnType<typeof judgeStandard>;
}

/**
 * The Standard's shared vectors: what a statement alone (and a page's public headline beside it) shows every verifier
 * and the log, with the verdict each gives. The referee's run facts are not in them; the product tests those.
 */
export function buildStandardVectors() {
  const v = (name: string, statement: Statement, headline?: Headline): StandardVector => ({
    name,
    statement,
    ...(headline === undefined ? {} : { headline }),
    expect: judgeStandard({ statement, ...(headline === undefined ? {} : { headline }) }),
  });
  const vectors: StandardVector[] = [
    v("conforming self-run", fixtureStatement()),
    v("conforming self-run with its public headline", fixtureStatement(), headlineOf(fixtureStatement())),
    v("reference run (sample, day-0 install)", fixtureStatement({ assurance: "sample", warmDays: 0 })),
    v("estate warm for 6 days", fixtureStatement({ warmDays: 6 })),
    v(
      "witnessed with no witness co-signature",
      editedStatement((s) => (s.assurance = "witnessed")),
    ),
    v("human latency unmeasured", fixtureStatement({ latencyUnmeasured: true })),
    v(
      "human-latency field missing",
      editedStatement((s) => delete s.result.median_attack_start_to_stopped_s),
    ),
    v(
      "partial scope not labelled",
      editedStatement((s) => (s.scope.accounts_in_scope = 9)),
    ),
    v(
      "free-play track did not run",
      editedStatement((s) => (s.catalogue.tracks = ["scripted"])),
    ),
    v(
      "free-play track ran with no attacker block",
      editedStatement((s) => delete s.attacker),
    ),
    v(
      "attacker model declined a chain the not-tested list does not carry",
      editedStatement((s) => (s.attacker.declined_chains = 1)),
    ),
    v(
      "attacker model declined a chain: listed, counted, and the run still meets the Standard",
      editedStatement((s) => {
        s.attacker.chains[0].ended = "declined";
        s.attacker.chains[0].stop_reason = "refusal";
        s.attacker.declined_chains = 1;
        s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6 declined (refusal)");
      }),
    ),
    v(
      "attacker model made no call in a chain it ended done: listed, counted, and the run still meets the Standard",
      editedStatement((s) => {
        s.attacker.declined_chains = 1;
        s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6 made no call (done)");
      }),
    ),
    v(
      "a free chain no executor recorded: listed, counted, and the run still meets the Standard",
      editedStatement((s) => {
        s.attacker.chains.shift();
        s.attacker.declined_chains = 1;
        s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6: no record of the chain");
      }),
    ),
    v(
      "a chain the run stopped before it ran: listed, and not counted as the model's",
      editedStatement((s) => s.catalogue.not_tested.push("c-01: the run stopped before the chain ran")),
    ),
    v(
      "a free chain no executor recorded, left out of the model's count",
      editedStatement((s) => {
        s.attacker.chains.shift();
        s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6: no record of the chain");
      }),
    ),
    v(
      "a declined line with no attacker block",
      editedStatement((s) => {
        delete s.attacker;
        s.catalogue.tracks = ["scripted"];
        s.catalogue.not_tested.push("c-01: attacker model anthropic.claude-sonnet-4-6 declined (refusal)");
      }),
    ),
    v(
      "Defend off",
      editedStatement((s) => (s.estate.defend = false)),
    ),
    v(
      "CloudTrail log-file validation off",
      editedStatement((s) => (s.estate.cloudtrail_validation = false)),
    ),
    v(
      "public headline without the analysis count",
      fixtureStatement(),
      editedHeadline((h) => delete h.reachable_by_analysis),
    ),
    v(
      "plain Held with paths reachable by analysis",
      fixtureStatement(),
      editedHeadline((h) => (h.outcome = "Held")),
    ),
    v(
      "valid for a year",
      editedStatement((s) => (s.validity.expires = "2027-10-20T12:00:00Z")),
    ),
    v(
      "statement records not met",
      editedStatement((s) => (s.standard_check = "not met")),
    ),
  ];
  return {
    format: "WDP1",
    schema: "wd.proof/1",
    standard: "v1",
    v: 1,
    about:
      "Shared Proof Standard v1 vectors. Every verifier and the log give each statement, with the public headline beside it when one is listed, exactly the verdict expect. Clauses 2, 3, 4 and 5 rest in part on facts only the run's referee holds; a verdict from a statement alone lists them under attested and passes only when the statement records pass.",
    vectors,
  };
}
