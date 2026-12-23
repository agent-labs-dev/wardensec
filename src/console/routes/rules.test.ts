import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { fold } from "../../authority/kernel/fold.js";
import { evaluateChange, POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { runPreviewJob } from "../../preview/job.js";
import { keyed, norm } from "../../rules/custom/__fixtures__/estate.js";
import { compileCustomEntry } from "../../rules/custom/event-eval.js";
import { FIELDS_SHA256 } from "../../rules/custom/fields.js";
import type { EventMatch } from "../../rules/custom/types.js";
import {
  checkDraft,
  checkWarrant,
  fillDraftForm,
  placeDraftSubmission,
} from "../../signer/__fixtures__/draft-roundtrip.js";
import { silentLog } from "../../state/__fixtures__/fakes.js";
import { DAY, RP_ID } from "../../testing/authority-ledger.js";
import { licensedLedger } from "../../testing/policy-change.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { readPolicyForm } from "../authority/policy-form.js";
import { K1, Ledger, newKey, run } from "../pages/__fixtures__/authority.js";
import { matchOf, previewKey, readDraft, type WizardDraft } from "../pages/rule-wizard.js";
import { ruleWizardReads } from "../rule-reads.js";
import type { RuleWizardReads } from "../types.js";
import { dumpViolations } from "../words/plain.js";
import { RULE_SIGN_WORDS, RULE_WORDS } from "../words/rules.js";
import { checkRuleSign, nextRuleId, RULE_WIZARD_FORM } from "./rules.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// /rules/new and /rules/<id>/edit, walked through the console's own routes: the five steps, the generic policy form on
// rules.custom at the end, and the draft route's refusal to draft a rule without a preview on its exact conditions.

const unHtml = (s: string) =>
  s
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");

function draftOf(body: string): WizardDraft {
  const m = /name="d" value="([^"]*)"/.exec(body);
  const d = readDraft(m === null ? null : unHtml(m[1] ?? ""));
  if (d === null) throw new Error("no draft on the page");
  return d;
}

// The fields of the sign form, as a browser would post them (hidden inputs and the checked radio).
function signFields(body: string): Record<string, string> {
  const start = body.indexOf('<form method="post" action="/authority/policy.change/draft"');
  if (start < 0) throw new Error("no sign form");
  const form = body.slice(start, body.indexOf("</form>", start));
  const out: Record<string, string> = {};
  for (const m of form.matchAll(/<input type="(hidden|radio)" name="([^"]+)" value="([^"]*)"( checked)?/g)) {
    if (m[1] === "radio" && m[4] === undefined) continue;
    out[unHtml(m[2] ?? "")] = unHtml(m[3] ?? "");
  }
  out.note = "Catch open buckets.";
  return out;
}

function previewBytes(key: string, now = 4, full = false): Uint8Array {
  const rows = (value: boolean) =>
    Array.from({ length: full ? 20 : 0 }, () => ({
      fields: { "PublicAccessBlockConfiguration.BlockPublicAcls": [value] },
    }));
  return new TextEncoder().encode(
    canon({
      v: 1,
      key,
      now,
      window_days: 30,
      days: Array.from({ length: 30 }, () => 0),
      first: [],
      unread: 0,
      estimated: false,
      cost_per_run: 120,
      fixtures: { matched: rows(false), unmatched: rows(true) },
    }),
  );
}

async function harness(rules?: RuleWizardReads, L = new Ledger(), bindPasskey = false) {
  if (L.hub.length === 0) L.genesis([newKey(K1)]);
  const h = await consoleHarness(
    undefined,
    bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
  );
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  if (rules !== undefined) h.deps.rules = rules;
  return { h, L };
}

it("checks a read rule against the same current coverage at selection and signing", async () => {
  const match = {
    over: "event" as const,
    calls: ["kms.amazonaws.com|Sign"],
    where: { eq: ["read_only", true] as [string, boolean] },
  };
  const key = previewKey(match, FIELDS_SHA256);
  const preview = previewBytes(key);
  let ready = true;
  const { h } = await harness({
    readCalls: () => Promise.resolve(ready ? ["sign"] : ["management"]),
    inventory: () => Promise.resolve([]),
    preview: () => Promise.resolve(preview),
  });
  const body = {
    lang: "wdc1",
    id: "CR-001",
    version: 1,
    title: "Signing calls",
    what: "Signing calls",
    severity: "medium",
    fields_sha256: FIELDS_SHA256,
    match,
    tests: { matched: [], unmatched: [] },
  };
  const change = {
    key: "rules.custom",
    subject: body.id,
    op: "set" as const,
    value: {
      body: JSON.stringify(body),
      version: 1,
      severity: body.severity,
      preview_sha256: createHash("sha256").update(preview).digest("hex"),
    },
  };
  expect((await h.get(ALICE, "/rules/new")).body).toContain("kms.amazonaws.com|Sign");
  expect(await checkRuleSign({ deps: h.deps }, change)).toEqual({ ok: true });
  ready = false;
  expect((await h.get(ALICE, "/rules/new")).body).not.toContain("kms.amazonaws.com|Sign");
  expect(await checkRuleSign({ deps: h.deps }, change)).toEqual({ ok: false, refusal: "invalid" });
});

it("signs and runs each severity raise with matching body and entry", async () => {
  const match: EventMatch = {
    over: "event",
    calls: ["iam.amazonaws.com|CreateAccessKey"],
    where: { eq: ["failed", false] },
  };
  const bytes = previewBytes(previewKey(match, FIELDS_SHA256));
  const { h } = await harness({ inventory: async () => [], preview: async () => bytes });
  let prior: Json = {};
  for (const [index, severity] of (["low", "medium", "high"] as const).entries()) {
    const version = index + 1;
    const body = {
      lang: "wdc1",
      id: "CR-001",
      title: "New key",
      what: "Flags new keys.",
      version,
      severity,
      match,
      fields_sha256: FIELDS_SHA256,
      tests: { matched: [], unmatched: [] },
    };
    const text = canon(body);
    const value = {
      version,
      severity,
      status: "live",
      body: text,
      body_sha256: createHash("sha256").update(text).digest("hex"),
      preview_sha256: createHash("sha256").update(bytes).digest("hex"),
    };
    const change = { key: "rules.custom", subject: body.id, op: "set" as const, value };
    expect(await checkRuleSign({ deps: h.deps }, change)).toEqual({ ok: true });
    expect(evaluateChange(change, prior)).toMatchObject({ ok: true, class: severity === "high" ? "access" : "loud" });
    expect(
      compileCustomEntry({ body, severity, enabled_by: "a".repeat(64), provenance: "custom" }, { keyed }),
    ).toMatchObject({ kind: "event", rule: { severity, version } });
    prior = { [body.id]: value };
  }
});

type H = Awaited<ReturnType<typeof harness>>["h"];

const post = (h: H, path: string, d: WizardDraft, step: number, fields: Record<string, string> = {}) =>
  h.post(ALICE, path, { step: String(step), d: canon(d as unknown as Json), go: "next", ...fields }, RULE_WIZARD_FORM);

// Walks a new rule to step 5: S3 buckets whose BlockPublicAcls is false, described by the keeper.
async function walk(h: H): Promise<{ body: string; draft: WizardDraft }> {
  const first = await h.get(ALICE, "/rules/new");
  expect(first.status).toBe(200);
  let d = draftOf(first.body);
  let res = await post(h, "/rules/new", d, 1, { over: "asset", kind: "s3.bucket" });
  expect(res.status, res.body.slice(0, 300)).toBe(200);
  d = draftOf(res.body);
  const field = "PublicAccessBlockConfiguration.BlockPublicAcls";
  res = await post(h, "/rules/new", d, 2, { go: "add", "new.field": field, combine: "all" });
  d = draftOf(res.body);
  expect(d.conds).toEqual([{ field, op: "eq" }]);
  res = await post(h, "/rules/new", d, 2, { "c.0.field": field, "c.0.op": "eq", "c.0.v": "false", combine: "all" });
  expect(res.status, res.body.slice(0, 600)).toBe(200);
  d = draftOf(res.body);
  res = await post(h, "/rules/new", d, 3);
  d = draftOf(res.body);
  // Step 4 arrives empty: title, sentence and severity are the keeper's to type.
  expect(res.body).toContain('name="title" maxlength="80" value=""');
  expect(res.body).toContain('name="what" maxlength="280" value=""');
  expect(res.body).not.toMatch(/<option value="(info|low|medium|high)" selected/);
  res = await post(h, "/rules/new", d, 4, {
    title: "Buckets open to ACLs",
    what: "Flags a bucket that does not block public ACLs.",
    severity: "medium",
  });
  expect(res.status).toBe(200);
  return { body: res.body, draft: draftOf(res.body) };
}

describe("navigation and headings on the rule wizard's pages", () => {
  it("answers an approver with the page title, an h1, Rules marked as the page and no raw dump", async () => {
    const { h } = await harness();
    const res = await h.get(ALICE, "/rules/new");
    expect(res.status).toBe(200);
    expect(res.body).toContain(`<title>${RULE_WORDS.title_new} · Warden AI</title>`);
    expect(res.body).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
    // Only the destination in Settings is selected.
    expect([...res.body.matchAll(/<a href="([^"]+)" aria-current="(page|true)"/g)].map((m) => [m[1], m[2]])).toEqual([
      ["/rules", "page"],
    ]);
    expect(dumpViolations(res.body)).toEqual([]);
    const { body } = await walk(h);
    expect(dumpViolations(body)).toEqual([]);
  });

  it("refuses a viewer", async () => {
    const { h } = await harness();
    expect((await h.get(VIEWER, "/rules/new")).status).toBe(403);
  });
});

describe("signing a rule needs a preview on its exact conditions", () => {
  it("queues an ECS request, previews stored evidence once, and signs that result and its fixtures", async () => {
    const { L, k } = licensedLedger();
    const { h } = await harness(undefined, L, true);
    h.deps.config.hosting = "ecs";
    const store = h.state;
    const clock = () => h.clock.now;
    const instanceId = store.instance_id;
    h.deps.rules = ruleWizardReads({ store, clock, instanceId });
    const off = await walk(h);
    expect(off.body).toContain(RULE_WORDS.sign_off);
    const match = matchOf(off.draft);
    if (!match) throw new Error("no match");
    const key = previewKey(match, FIELDS_SHA256);
    const queued = await post(h, "/rules/new", off.draft, 3, { go: "preview" });
    expect(queued.body).toContain(RULE_WORDS.preview_queued);
    expect(queued.body).not.toContain("requires EKS");
    const records = Array.from({ length: 40 }, (_, i) =>
      norm("s3.bucket", {
        Name: `bucket-${i}`,
        Arn: `arn:aws:s3:::bucket-${i}`,
        PublicAccessBlockConfiguration: { BlockPublicAcls: i % 2 === 0 },
      }),
    );
    const worker = () =>
      runPreviewJob({
        store,
        clock,
        instanceId,
        keyed,
        log: silentLog,
        source: { evidence: async () => ({ at: clock().toISOString(), records }), events: async () => null },
        guards: { underAttack: async () => false, laneBehind: async () => false },
      });
    expect(await worker()).toEqual({ kind: "written", key });
    expect(await worker()).toEqual({ kind: "idle" });
    const bytes = await store.getPreviewBytes(key);
    if (!bytes) throw new Error("no preview");
    const review = await post(h, "/rules/new", off.draft, 4, {
      title: "Buckets open to ACLs",
      what: "Flags a bucket that does not block public ACLs.",
      severity: "medium",
    });
    const fields = fillDraftForm(review.body, "policy.change", { note: "Catch open buckets." });
    const signed = await checkDraft({ L, a: k, h }, "policy.change", fields);
    expect(signed.change).toMatchObject({
      key: "rules.custom",
      op: "set",
      value: { status: "shadow", preview_sha256: createHash("sha256").update(bytes).digest("hex") },
    });
  });

  it("signs and folds the wizard's selected review control", async () => {
    const previews = new Map<string, Uint8Array>();
    const { L, k } = licensedLedger();
    const { h } = await harness(
      { inventory: () => Promise.resolve([]), preview: (key) => Promise.resolve(previews.get(key) ?? null) },
      L,
      true,
    );
    const off = await walk(h);
    const match = matchOf(off.draft);
    if (match === null) throw new Error("no match");
    const key = previewKey(match, FIELDS_SHA256);
    previews.set(key, previewBytes(key, 4, true));
    const review = await post(h, "/rules/new", off.draft, 4, {
      title: "Buckets open to ACLs",
      what: "Flags a bucket that does not block public ACLs.",
      severity: "medium",
    });
    const fields = fillDraftForm(review.body, "policy.change", { note: "Catch open buckets." });
    expect(fields["v.status"]).toBe('"shadow"');
    const signed = await checkDraft({ L, a: k, h }, "policy.change", fields);
    expect(signed.change).toMatchObject({ key: "rules.custom", op: "set", value: { status: "shadow" } });
  });

  it("drafts through the generic policy form when a preview ran, in shadow by default", async () => {
    const previews = new Map<string, Uint8Array>();
    const { L, k } = licensedLedger();
    const { h } = await harness(
      {
        inventory: () => Promise.resolve([]),
        preview: (key) => Promise.resolve(previews.get(key) ?? null),
      },
      L,
      true,
    );
    // Without a preview, Sign is off and no sign form is on the page.
    const off = await walk(h);
    expect(off.body).toContain(RULE_WORDS.sign_off);
    expect(off.body).toContain(" disabled>");
    expect(off.body).not.toContain('action="/authority/policy.change/draft"');

    const match = matchOf(off.draft);
    if (match === null) throw new Error("no match");
    const key = previewKey(match, FIELDS_SHA256);
    const preview = previewBytes(key, 4, true);
    previews.set(key, preview);
    const back = await post(h, "/rules/new", off.draft, 4, {
      title: "Buckets open to ACLs",
      what: "Flags a bucket that does not block public ACLs.",
      severity: "medium",
    });
    expect(back.body).toContain(RULE_WORDS.edit_waits);
    const fields = signFields(back.body);
    expect(fields["v.status"]).toBe('"shadow"');
    // What the form posts reads back into one rules.custom set, which the kernel row admits as loud.
    const read = readPolicyForm(new URLSearchParams(fields));
    expect(read?.change).toMatchObject({ key: "rules.custom", op: "set", subject: "CR-001" });
    const v = evaluateChange(read?.change, POLICY_DEFAULTS["rules.custom"] as Json);
    expect(v.ok && v.class).toBe("loud");
    const value = read?.change.value as Record<string, Json>;
    expect(value.preview_sha256).toBe(createHash("sha256").update(preview).digest("hex"));
    expect(canon(value).length).toBeGreaterThan(2000);
    const body = JSON.parse(value.body as string) as Record<string, Json>;
    expect(body.match).toEqual(match);
    expect(body.severity).toBe(value.severity);

    const drafted = await h.post(ALICE, "/authority/policy.change/draft", fields, AUTHORITY_DRAFT_FORM);
    expect(drafted.status, drafted.body.slice(0, 600)).toBe(200);

    // A changed preview, or none at all, and the draft route refuses.
    const tampered = { ...fields, "v.preview_sha256": "0".repeat(64) };
    const refused = await h.post(ALICE, "/authority/policy.change/draft", tampered, AUTHORITY_DRAFT_FORM);
    expect(refused.status).toBe(422);
    expect(refused.body).toContain(RULE_SIGN_WORDS.preview_mismatch);
    previews.clear();
    const gone = await h.post(ALICE, "/authority/policy.change/draft", fields, AUTHORITY_DRAFT_FORM);
    expect(gone.status).toBe(422);
    expect(gone.body).toContain(RULE_SIGN_WORDS.no_preview);

    const signed = await checkWarrant("policy.change", drafted, L.t, k, "console.wd.example.test");
    const added = placeDraftSubmission(L, signed);
    expect(run(L).head?.hash).toBe(added.hash);
    L.wait(DAY);
    h.clock.now = new Date(L.t);
    const rule = await h.get(ALICE, "/rules/CR-001");
    expect(rule.status).toBe(200);
    previews.set(key, preview);
    const promotion = rule.body.match(/<form\b[^>]*>(?:(?!<\/form>)[\s\S])*?Promote to live[\s\S]*?<\/form>/)?.[0];
    if (!promotion) throw new Error("missing promotion");
    const promote = fillDraftForm(promotion, "policy.change", { note: "Ready for live findings." });
    const promoted = await checkDraft({ L, a: k, h }, "policy.change", promote);
    expect(promoted.change).toEqual({
      key: "rules.custom",
      op: "set",
      subject: "CR-001",
      value: { ...value, status: "live" },
    });
    L.wait(DAY);
    h.clock.now = new Date(L.t);
    expect(run(L).policy["rules.custom"]).toEqual({ "CR-001": { ...value, status: "live" } });
    const live = await h.get(ALICE, "/rules/CR-001");
    expect(live.body).not.toContain("Promote to live");
    const authority = h.deps.authority;
    if (!authority) throw new Error("missing policy fixture");
    authority.quietBasis = () =>
      Promise.resolve({
        run_id: "run-2026-10-05",
        report_hash: "e".repeat(64),
        quiets: [],
        quiets_total: 0,
      });
    const turnOff = fillDraftForm(live.body, "policy.change", { note: "We retired this rule." });
    const removed = await checkDraft({ L, a: k, h }, "policy.change", turnOff);
    expect(removed.change).toEqual({ key: "rules.custom", op: "unset", subject: "CR-001" });
  });

  it("refuses to draft a rule when the console has no preview reader at all", async () => {
    const { h } = await harness();
    const { draft } = await walk(h);
    const match = matchOf(draft);
    if (match === null) throw new Error("no match");
    const raw = canon({
      lang: "wdc1",
      id: "CR-001",
      version: 1,
      title: "t",
      what: "w",
      severity: "low",
      fields_sha256: FIELDS_SHA256,
      match,
      tests: { matched: [], unmatched: [] },
    } as unknown as Json);
    const fields = {
      key: "rules.custom",
      op: "set",
      subject: "CR-001",
      "v.version": "1",
      "v.status": '"live"',
      "v.severity": '"low"',
      "v.body_sha256": createHash("sha256").update(raw).digest("hex"),
      "v.body": raw,
      "v.preview_sha256": "a".repeat(64),
      note: "x",
    };
    const res = await h.post(ALICE, "/authority/policy.change/draft", fields, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(RULE_SIGN_WORDS.no_preview);
  });
});

describe("ids and edits", () => {
  it("never reuses an id a signed change named, and opens an edit at step 2 with nothing described", async () => {
    const L = new Ledger();
    const raw = canon({
      lang: "wdc1",
      id: "CR-001",
      version: 1,
      title: "Old title",
      what: "Old words.",
      severity: "high",
      fields_sha256: FIELDS_SHA256,
      match: {
        over: "asset",
        kind: "s3.bucket",
        where: { eq: ["PublicAccessBlockConfiguration.BlockPublicAcls", false] },
      },
      tests: { matched: [], unmatched: [] },
    } as unknown as Json);
    const entry = {
      version: 1,
      status: "shadow",
      severity: "high",
      body_sha256: createHash("sha256").update(raw).digest("hex"),
      body: raw,
      preview_sha256: "a".repeat(64),
    };
    L.genesis([newKey(K1)], undefined, {
      policy: [{ key: "rules.custom", op: "set", subject: "CR-001", value: entry }],
    });
    const state = fold(L.input(), L.now());
    expect(state.policy["rules.custom"]).toEqual({ "CR-001": entry });
    expect(nextRuleId(state)).toBe("CR-002");

    const { h } = await harness(undefined, L);
    const res = await h.get(ALICE, "/rules/CR-001/edit");
    expect(res.status, res.body.slice(0, 300)).toBe(200);
    const d = draftOf(res.body);
    expect(d).toMatchObject({ id: "CR-001", version: 2, title: null, what: null, severity: null });
    expect(res.body).toContain(RULE_WORDS.title_edit);
    expect((await h.get(ALICE, "/rules/CR-009/edit")).status).toBe(404);
    // A new rule takes the next unused id, and a posted draft cannot claim a used one.
    expect(draftOf((await h.get(ALICE, "/rules/new")).body).id).toBe("CR-002");
    const reused = await post(h, "/rules/new", { ...d, id: "CR-001", version: 1 }, 1, {
      over: "asset",
      kind: "s3.bucket",
    });
    expect(reused.status).toBe(422);
  });
});
