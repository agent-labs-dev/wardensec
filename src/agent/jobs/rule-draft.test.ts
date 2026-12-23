import { describe, expect, it } from "vitest";
import { ALICE, consoleHarness } from "../../console/__fixtures__/signing.js";
import { SignOutcomes } from "../../console/authority/decide.js";
import { K1, Ledger, newKey, run } from "../../console/pages/__fixtures__/authority.js";
import { draftFromAgent, readDraft, renderWizard } from "../../console/pages/rule-wizard.js";
import { RULE_WORDS } from "../../console/words/rules.js";
import { HardenRecord } from "../../model/agents-result.js";
import { RuleDraftStructure } from "../../model/rule-draft.js";
import { FIELD_TABLE, FIELDS_SHA256 } from "../../rules/custom/fields.js";
import { type ProposalDraft, type ProposalKind, TURN_SCHEMAS } from "../turn.js";
import { checkTurn } from "../turn-check.js";
import { admitHarden, type FixCatalog, ruleDraftConfirmed, type TightenCatalog } from "./harden.js";

// (4.7; H10): HARDEN may propose a draft customer rule, `rule.draft`, carrying only typed structure: the kind or calls,
// field ids, operators, the join. Never a literal, a severity, a title or a sentence, never an existing CR- id. Code
// confirms it against the field table; it opens the wizard at step 2 marked drafted by an agent, with every value the
// keeper's. Agents never enable, edit, demote or remove a rule.

const FIELD = "PublicAccessBlockConfiguration.BlockPublicAcls";
const DRAFT = {
  kind: "rule.draft",
  over: "asset",
  asset_kind: "s3.bucket",
  combine: "all",
  conds: [
    { field: FIELD, op: "eq" },
    { field: "CreationDate", op: "gt" },
  ],
  because: ["s1"],
};
const turn = (proposal: Record<string, unknown>) => ({
  queries: [],
  reads: [],
  claims: [],
  done: true,
  proposals: [proposal],
});
// The schema and its twin must agree, and both must refuse.
const verdicts = (proposal: Record<string, unknown>) => [
  TURN_SCHEMAS.harden.safeParse(turn(proposal)).success,
  checkTurn("harden", turn(proposal)).ok,
];

describe("a rule.draft is typed structure, and the schema refuses anything else", () => {
  it("admits the structure on a HARDEN turn, in the schema and its twin alike", () => {
    expect(verdicts(DRAFT)).toEqual([true, true]);
    const calls = {
      ...DRAFT,
      over: "event",
      asset_kind: undefined,
      calls: ["iam.amazonaws.com|CreateUser"],
      conds: [{ field: "failed", op: "eq" }],
    };
    delete (calls as Record<string, unknown>).asset_kind;
    expect(verdicts(calls)).toEqual([true, true]);
  });

  it("refuses a draft with any literal or text field", () => {
    const bad: Record<string, unknown>[] = [
      { ...DRAFT, conds: [{ field: FIELD, op: "eq", value: false }] },
      { ...DRAFT, conds: [{ field: FIELD, op: "in", values: ["a"] }] },
      { ...DRAFT, conds: [{ field: "tags", op: "has_tag", key: "env" }] },
      { ...DRAFT, title: "Open buckets" },
      { ...DRAFT, what: "Flags open buckets." },
      { ...DRAFT, severity: "high" },
      { ...DRAFT, why: [{ text: "because", cites: ["s1"] }] },
      { ...DRAFT, id: "CR-001" },
      { ...DRAFT, rule: "CR-001" },
      { ...DRAFT, status: "live" },
      { ...DRAFT, fix: "R-01" },
      { ...DRAFT, techniques: ["T1078"] },
      { ...DRAFT, count: { at_least: 5, within_minutes: 10, per: "principal" } },
      { ...DRAFT, conds: [{ field: "Name with spaces", op: "eq" }] },
      { ...DRAFT, conds: [{ field: FIELD, op: "matches" }] },
      { ...DRAFT, conds: [] },
    ];
    for (const b of bad) expect(verdicts(b), JSON.stringify(b)).toEqual([false, false]);
    // Only a HARDEN or TRIAGE turn carries proposals at all; a HUNT or INVESTIGATE turn carrying one is refused.
    expect(TURN_SCHEMAS.investigate.safeParse(turn(DRAFT)).success).toBe(false);
    expect(TURN_SCHEMAS.hunt.safeParse(turn(DRAFT)).success).toBe(false);
  });

  it("names no rule, status or value, so no proposal can enable, edit, demote or remove a rule", () => {
    expect(Object.keys(RuleDraftStructure.shape).sort()).toEqual(
      ["asset_kind", "calls", "combine", "conds", "join", "over"].sort(),
    );
    // The other kinds name vendor rules only (V-…), and none of them names rules.custom or a CR- id.
    const kinds: ProposalKind[] = ["suppression", "rule.tighten", "rule.instance", "posture.fix", "rule.draft"];
    for (const k of kinds) {
      const p = { kind: k, rule: "CR-001", subject: "user-1", expires_days: 1, because: ["s1"] };
      expect(TURN_SCHEMAS.harden.safeParse(turn(p)).success, k).toBe(false);
    }
  });
});

describe("code confirms a draft against the field table", () => {
  const FIXES: FixCatalog = { ids: [], covers: () => false };
  const TIGHTEN: TightenCatalog = { settings: [], tighter: () => false, replay: () => null };
  const admit = (p: Record<string, unknown>) =>
    admitHarden([p as ProposalDraft], [], FIXES, TIGHTEN, { exploited: [] } as never);

  it("keeps a confirmed draft as a row a later run reads, and drops one code cannot confirm", () => {
    const kept = admit(DRAFT);
    expect(kept.rows).toHaveLength(1);
    const row = kept.rows[0];
    expect(row).toMatchObject({ kind: "rule.draft", provenance: "model", findings: [] });
    expect(row?.rule_draft?.conds).toEqual(DRAFT.conds);
    expect(HardenRecord.safeParse(row).success).toBe(true);
    for (const bad of [
      { ...DRAFT, asset_kind: "s3.nothing" },
      { ...DRAFT, conds: [{ field: "NoSuchField", op: "eq" }] },
      { ...DRAFT, conds: [{ field: FIELD, op: "lt" }] },
      { ...DRAFT, over: "event", calls: ["iam.amazonaws.com|NotACall"] },
      { ...DRAFT, join: { via: "instance_role", mode: "any", conds: [{ field: "CreateDate", op: "gt" }] } },
    ]) {
      expect(admit(bad).rows, JSON.stringify(bad)).toEqual([]);
      expect(admit(bad).drops).toEqual({ draft_unconfirmed: 1 });
    }
    const { kind: _k, because: _b, ...structure } = DRAFT;
    expect(ruleDraftConfirmed(RuleDraftStructure.parse(structure))).toBe(true);
  });
});

describe("a draft opens the wizard at step 2, marked, with every value the keeper's", () => {
  const structure = RuleDraftStructure.parse({
    over: DRAFT.over,
    asset_kind: DRAFT.asset_kind,
    combine: DRAFT.combine,
    conds: DRAFT.conds,
  });

  it("carries no value, title, sentence or severity into the wizard", () => {
    const d = draftFromAgent("CR-004", structure);
    expect(d).toMatchObject({ id: "CR-004", agent: true, title: null, what: null, severity: null, fix: null });
    expect(d?.conds).toEqual([
      { field: FIELD, op: "eq" },
      { field: "CreationDate", op: "gt" },
    ]);
    const html = renderWizard({
      mode: "new",
      step: 2,
      draft: d as NonNullable<typeof d>,
      error: null,
      table: FIELD_TABLE,
      fields_sha256: FIELDS_SHA256,
      intent: "i",
      draft_intent: "j",
      pickers: {},
      preview: null,
      preview_refused: null,
      preview_queued: false,
    });
    expect(html).toContain(RULE_WORDS.drafted_by_agent);
    // Every condition arrives with its control empty.
    expect(html).toContain(
      '<option value="">…</option><option value="true">yes</option><option value="false">no</option>',
    );
    expect(html).toContain('name="c.1.v" step="1" min="0" value=""');
  });

  it("is opened by /rules/new?draft=<row> under an id the install never used", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const rowId = "d".repeat(64);
    h.deps.rules = {
      inventory: () => Promise.resolve([]),
      preview: () => Promise.resolve(null),
      ruleDraft: (id) => Promise.resolve(id === rowId ? structure : null),
    };
    const res = await h.get(ALICE, `/rules/new?draft=${rowId}`);
    expect(res.status, res.body.slice(0, 300)).toBe(200);
    expect(res.body).toContain(RULE_WORDS.drafted_by_agent);
    const m = /name="d" value="([^"]*)"/.exec(res.body);
    const d = readDraft((m?.[1] ?? "").replaceAll("&quot;", '"').replaceAll("&amp;", "&"));
    expect(d).toMatchObject({ id: "CR-001", agent: true, over: "asset", kind: "s3.bucket" });
    expect((await h.get(ALICE, `/rules/new?draft=${"e".repeat(64)}`)).status).toBe(404);
    // A stored draft that carries a literal is not opened.
    h.deps.rules = {
      ...h.deps.rules,
      ruleDraft: () => Promise.resolve({ ...structure, conds: [{ field: FIELD, op: "eq", value: true }] }),
    };
    expect((await h.get(ALICE, `/rules/new?draft=${rowId}`)).status).toBe(404);
  });
});
