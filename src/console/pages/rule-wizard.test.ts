import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { FIELD_TABLE, FIELD_TYPES, FIELDS_SHA256, type FieldDef, type FieldType } from "../../rules/custom/fields.js";
import type { Wdc1Rule } from "../../rules/custom/types.js";
import { readPolicyForm } from "../authority/policy-form.js";
import { dumpViolations } from "../words/plain.js";
import { PREVIEW_REFUSAL_WORDS, RULE_WORDS } from "../words/rules.js";
import {
  draftFromBody,
  draftText,
  emptyDraft,
  entryOf,
  matchOf,
  opsFor,
  type PreviewRead,
  previewKey,
  readConditions,
  readDescribe,
  readDraft,
  readPreview,
  renderWizard,
  ruleBody,
  ruleWordsHtml,
  valueControl,
  type WizardDraft,
  type WizardView,
} from "./rule-wizard.js";

// The wizard's model and pages. Every field type has its control; the signed body is the body built from the reviewed
// draft; no literal reaches a page unescaped; title, sentence and severity are never prefilled; "matched nothing" is
// red; a refused preview says why.

const field = (type: FieldType, over: Partial<FieldDef> = {}): FieldDef => ({
  name: `f_${type}`,
  type,
  many: false,
  attacker_text: type === "keyed_text" || type === "tags",
  need: "s3.bucket",
  read: { from: "material", path: "x", store: "plain" },
  ...(type === "enum" ? { values: ["Enabled", "Suspended"] } : {}),
  ...over,
});

function view(draft: WizardDraft, over: Partial<WizardView> = {}): WizardView {
  return {
    mode: "new",
    step: 1,
    draft,
    error: null,
    table: FIELD_TABLE,
    fields_sha256: FIELDS_SHA256,
    intent: "i1",
    draft_intent: "i2",
    pickers: {},
    preview: null,
    preview_refused: null,
    preview_queued: false,
    ...over,
  };
}

const FIELD = "PublicAccessBlockConfiguration.BlockPublicAcls";
const asset = (over: Partial<WizardDraft> = {}): WizardDraft => ({
  ...emptyDraft("CR-007"),
  over: "asset",
  kind: "s3.bucket",
  conds: [{ field: FIELD, op: "eq", value: false }],
  ...over,
});

it("round-trips a multi-line region list through the conditions form and hidden draft", () => {
  const d = asset({ conds: [{ field: "region", op: "in" }] });
  const form = new URLSearchParams({ "c.0.field": "region", "c.0.op": "in", "c.0.v": "us-east-1\r\nus-west-2" });
  const result = readConditions(d, form, FIELD_TABLE);
  if (!result.ok) throw new Error(result.error);
  const restored = readDraft(draftText(result.draft));
  expect(restored?.conds).toEqual([{ field: "region", op: "in", values: ["us-east-1", "us-west-2"] }]);
  expect(renderWizard(view(result.draft, { step: 2 }))).toContain("us-east-1\nus-west-2</textarea>");
});

function preview(key: string, o: { now?: number; days?: number[]; first?: string[] } = {}): PreviewRead {
  const bytes = new TextEncoder().encode(
    canon({
      v: 1,
      key,
      now: o.now ?? 0,
      window_days: 30,
      days: o.days ?? Array.from({ length: 30 }, () => 0),
      first: (o.first ?? []).map((name) => ({ name })),
      unread: 2,
      estimated: true,
      cost_per_run: 40,
      fixtures: { matched: [], unmatched: [] },
    }),
  );
  const p = readPreview(bytes, key);
  if (p === null) throw new Error("fixture preview did not read");
  return p;
}

const keyOf = (d: WizardDraft) => previewKey(matchOf(d) as Wdc1Rule["match"], FIELDS_SHA256);

describe("every field type has its control", () => {
  it("draws a control for each of the nine types and each operator the type admits", () => {
    const want: Record<FieldType, RegExp> = {
      bool: /<select[^>]*><option value="">…<\/option><option value="true">yes<\/option><option value="false">no/,
      enum: /<select[^>]*>.*<option value="Enabled">Enabled<\/option>/,
      int: /<input type="number"/,
      age_days: /<input type="number"[^>]* min="0"/,
      cidr: /<input type="text"/,
      account: /<input type="text"/,
      ref: /<input type="checkbox" name="c\.0\.v" value="0{32}"> <code/,
      tags: /name="c\.0\.tag_key"/,
      keyed_text: /<input type="text"/,
    };
    expect(Object.keys(want).sort()).toEqual([...FIELD_TYPES].sort());
    for (const type of FIELD_TYPES) {
      const f = field(type);
      const ops = opsFor(f);
      expect(ops.length, type).toBeGreaterThan(0);
      const first = ops.find((o) => o !== "exists") ?? "exists";
      const html = valueControl(f, { field: f.name, op: first }, "c.0", [{ ref_h: "0".repeat(32), name: "bucket-a" }]);
      expect(html, type).toMatch(want[type]);
      for (const op of ops)
        expect(valueControl(f, { field: f.name, op }, "c.0", []).length, `${type} ${op}`).toBeGreaterThan(0);
    }
    // A list operator takes one value per line, or a multiple choice for a closed list.
    expect(valueControl(field("cidr"), { field: "f_cidr", op: "cidr_in" }, "c.0", null)).toContain("<textarea");
    expect(valueControl(field("enum"), { field: "f_enum", op: "in" }, "c.0", null)).toContain('type="checkbox"');
    // A picker the inventory could not fill says so and offers nothing.
    expect(valueControl(field("ref"), { field: "f_ref", op: "is" }, "c.0", null)).toContain(RULE_WORDS.picker_unread);
  });

  it("offers every field of every kind in the table at least one operator", () => {
    for (const [kind, fields] of Object.entries(FIELD_TABLE.kinds)) {
      for (const f of fields ?? []) expect(opsFor(f).length, `${kind} ${f.name}`).toBeGreaterThan(0);
    }
  });
});

describe("no literal reaches a page unescaped", () => {
  const hostile = '<script>alert(1)</script>"><img src=x onerror=1>';
  it("escapes the approver's literals, words and picked names at every step", () => {
    const d = asset({
      kind: "iam.user",
      conds: [
        { field: "GroupList[]", op: "eq", value: hostile.slice(0, 60) },
        { field: "GroupList[]", op: "in", values: ["<b>bold</b>", "x&y"] },
      ],
      title: '"><svg onload=1>',
      what: "<iframe src=//x>",
      severity: "low",
    });
    const picker = [{ ref_h: "a".repeat(32), name: "‮evil<script>‬" }];
    const p = preview(keyOf(d), { now: 1, first: ['<img src=x onerror="1">'] });
    for (const step of [1, 2, 3, 4, 5] as const) {
      const html = renderWizard(view(d, { step, pickers: { "GroupList[]": picker }, preview: p }));
      expect(html, `step ${step}`).not.toContain("<script>");
      expect(html, `step ${step}`).not.toContain("<img src=x");
      expect(html, `step ${step}`).not.toContain("<svg onload");
      expect(html, `step ${step}`).not.toContain("<iframe");
      expect(html, `step ${step}`).not.toContain("<b>bold</b>");
    }
    expect(ruleWordsHtml(d)).toContain("&lt;script&gt;");
    // A picked name goes through the quarantine display path: fenced, the bidi run marked.
    const pick = valueControl(field("ref"), { field: "f_ref", op: "is" }, "c.0", [
      { ref_h: "a".repeat(32), name: "‮evil" },
    ]);
    expect(pick).toContain("‹");
    expect(pick).toContain("⟦bidi⟧");
  });
});

describe("title, what and severity are never prefilled", () => {
  it("arrives at Describe empty for a new rule, an edit and an agent's draft", () => {
    const signed: Wdc1Rule = {
      lang: "wdc1",
      id: "CR-003",
      version: 4,
      title: "Signed title",
      what: "Signed words.",
      severity: "high",
      fields_sha256: FIELDS_SHA256,
      match: { over: "asset", kind: "s3.bucket", where: { eq: [FIELD, false] } },
      fix: "R-01",
      techniques: ["T1078"],
      tests: { matched: [], unmatched: [] },
    };
    const edit = draftFromBody(signed);
    expect(edit).toMatchObject({ id: "CR-003", version: 5, title: null, what: null, severity: null, fix: null });
    expect(edit?.techniques).toEqual([]);
    for (const d of [asset(), edit as WizardDraft, asset({ agent: true })]) {
      const html = renderWizard(view(d, { step: 4 }));
      expect(html).toContain('name="title" maxlength="80" value=""');
      expect(html).toContain('name="what" maxlength="280" value=""');
      expect(html).not.toMatch(/<option value="(info|low|medium|high)" selected/);
      expect(html).not.toContain("Signed title");
    }
    expect(renderWizard(view(asset({ agent: true }), { step: 2 }))).toContain(RULE_WORDS.drafted_by_agent);
  });

  it("lets conditions wrap independently of findings rows and labels each value", () => {
    const html = renderWizard(view(asset(), { step: 2 }));
    expect(html).toContain('class="wizard-condition"');
    expect(html).not.toContain('class="row condition"');
    expect(html).toMatch(/value="del:0"[^>]*formnovalidate/);
    for (const control of [
      html,
      valueControl(field("cidr"), { field: "f_cidr", op: "cidr_in" }, "c.0", null),
      valueControl(field("int"), { field: "f_int", op: "eq" }, "c.0", null),
    ])
      expect(control).toContain('<label for="rw-c-0">Value</label>');
    const describe = renderWizard(view(asset(), { step: 4 }));
    expect(describe).toMatch(/value="back"[^>]*formnovalidate/);
    expect(describe).toContain('name="severity" required');
  });

  it("refuses Describe without a title, a sentence or a severity", () => {
    const f = (o: Record<string, string>) => new URLSearchParams({ title: "T", what: "W", severity: "low", ...o });
    expect(readDescribe(asset(), f({})).ok).toBe(true);
    for (const [key, value, why] of [
      ["title", "can’t", "ASCII"],
      ["what", "can’t", "ASCII"],
      ["severity", "", "severity"],
      ["techniques", "T99", "T1078"],
      ["fix", "X", "R-01"],
    ] as const)
      expect(readDescribe(asset(), f({ [key]: value }))).toMatchObject({
        ok: false,
        error: expect.stringContaining(why),
      });
    expect(readDescribe(asset(), f({ title: "" })).ok).toBe(false);
    expect(readDescribe(asset(), f({ what: "" })).ok).toBe(false);
    expect(readDescribe(asset(), f({ severity: "" })).ok).toBe(false);
    expect(readDescribe(asset(), f({ severity: "critical" })).ok).toBe(false);
    expect(readDescribe(asset(), f({ techniques: "T1078\nnot-one" })).ok).toBe(false);
  });
});

describe("the signed body equals the reviewed words", () => {
  it("posts exactly the body built from the draft the review shows, severity in the entry", () => {
    const d = asset({
      conds: [
        { field: FIELD, op: "eq", value: false },
        { field: "CreationDate", op: "gt", value: 30 },
      ],
      title: "Old open buckets",
      what: "Flags an old bucket that does not block public ACLs.",
      severity: "medium",
    });
    const p = preview(keyOf(d), { now: 3 });
    const html = renderWizard(view(d, { step: 5, preview: p }));
    // The review shows the rule in plain words, the edit-waits sentence and Turn on in shadow as the default.
    expect(html).toContain(ruleWordsHtml(d));
    expect(html).toContain(RULE_WORDS.edit_waits);
    expect(html).toMatch(/value="&quot;shadow&quot;" checked> Turn on in shadow/);
    const fields = new URLSearchParams();
    const form = html.slice(html.indexOf('action="/authority/policy.change/draft"'));
    for (const m of form.matchAll(/<input type="(?:hidden|radio)" name="([^"]+)" value="([^"]*)"(?: checked)?/g)) {
      if (m[0].includes('type="radio"') && !m[0].endsWith("checked")) continue;
      const un = (s: string) =>
        s
          .replaceAll("&quot;", '"')
          .replaceAll("&#39;", "'")
          .replaceAll("&lt;", "<")
          .replaceAll("&gt;", ">")
          .replaceAll("&amp;", "&");
      fields.set(un(m[1] ?? ""), un(m[2] ?? ""));
    }
    fields.set("note", "x");
    const read = readPolicyForm(fields);
    const built = ruleBody(d, FIELDS_SHA256, p.file.fixtures) as Wdc1Rule;
    const { entry } = entryOf(built, "shadow", p.sha256);
    expect(read?.change).toEqual({ key: "rules.custom", op: "set", subject: "CR-007", value: entry });
    expect(entry.body).toBe(canon(built as never));
    expect(entry.body_sha256).toBe(
      createHash("sha256")
        .update(entry.body as string)
        .digest("hex"),
    );
    expect(JSON.parse(entry.body as string)).toMatchObject({
      title: d.title,
      what: d.what,
      severity: "medium",
      match: {
        over: "asset",
        kind: "s3.bucket",
        where: { all: [{ eq: [FIELD, false] }, { gt: ["CreationDate", 30] }] },
      },
    });
    expect(entry.severity).toBe("medium");
  });

  it("keeps Sign off until a preview has run on these exact conditions", () => {
    const d = asset({ title: "T", what: "W", severity: "low" });
    const html = renderWizard(view(d, { step: 5, preview: null }));
    expect(html).toContain(RULE_WORDS.sign_off);
    expect(html).toContain("disabled>");
    expect(html).not.toContain('action="/authority/policy.change/draft"');
    // A preview of other conditions does not read for these.
    const other = asset({ conds: [{ field: FIELD, op: "eq", value: true }] });
    expect(keyOf(other)).not.toBe(keyOf(d));
    const bytes = new TextEncoder().encode(canon({ ...preview(keyOf(other)).file } as never));
    expect(readPreview(bytes, keyOf(d))).toBeNull();
  });
});

describe("the preview step", () => {
  it("says matched nothing in red, and shows counts, places not read and the estimate", () => {
    const d = asset();
    const html = renderWizard(view(d, { step: 3, preview: preview(keyOf(d)) }));
    expect(html).toContain(`<p class="bad">${RULE_WORDS.matched_nothing(30)}</p>`);
    expect(html).toContain(RULE_WORDS.preview_unread(2));
    expect(html).toContain(RULE_WORDS.preview_estimated);
    const some = renderWizard(view(d, { step: 3, preview: preview(keyOf(d), { now: 4 }) }));
    expect(some).toContain(RULE_WORDS.preview_now(4));
    expect(some).not.toContain('class="bad"');
    expect(dumpViolations(`<main>${some}</main>`)).toEqual([]);
  });

  it("shows the reason a preview was refused", () => {
    const d = asset();
    for (const reason of Object.keys(PREVIEW_REFUSAL_WORDS) as (keyof typeof PREVIEW_REFUSAL_WORDS)[]) {
      const html = renderWizard(view(d, { step: 3, preview_refused: reason }));
      expect(html).toContain(PREVIEW_REFUSAL_WORDS[reason]);
    }
    // The attack words appear only inside an element licensed by the case status they come from.
    expect(renderWizard(view(d, { step: 3, preview_refused: "under_attack" }))).toContain(
      'data-attack="active_attack"',
    );
  });
});
