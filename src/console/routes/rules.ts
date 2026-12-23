import { readFold as foldOf, takeDisplayReadFailure } from "../display-reads.js";
import { readFailures } from "../words/read-failures.js";
// The rule wizard's routes: Only a keeper writes a rule.

import { createHash } from "node:crypto";
import { ruleDraftConfirmed } from "../../agent/jobs/harden.js";
import { canon } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { PolicyChange } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import { laneHourOf } from "../../lane/obs.js";
import { RuleDraftStructure } from "../../model/rule-draft.js";
import { FIELD_TABLE, FIELDS_SHA256, fieldOf } from "../../rules/custom/fields.js";
import { Wdc1Rule } from "../../rules/custom/types.js";
import { isWdcRefusal, validateRule } from "../../rules/custom/validate.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { messagePage, shell } from "../html.js";
import { html } from "../http.js";
import { readLiveAudit } from "../model/live-audit.js";
import {
  checkConditions,
  draftFromAgent,
  draftFromBody,
  emptyDraft,
  matchOf,
  type PickerItem,
  type PreviewRead,
  previewKey,
  readConditions,
  readDescribe,
  readDraft,
  readPreview,
  readWatch,
  renderWizard,
  type WizardDraft,
  type WizardView,
} from "../pages/rule-wizard.js";
import { quietWait } from "../pages/settings/waits.js";
import { installedAiWords } from "../scanner-ai.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { type PreviewRefusal, RULE_WORDS, type RuleSignRefusal } from "../words/rules.js";

export const RULE_WIZARD_FORM = "rules:wizard";
const MAX_RULES = 100;
const CR = "(?<id>CR-[0-9]{3})";

type Step = WizardView["step"];

function page(ctx: RequestContext, status: number, title: string, body: string): ConsoleResponse {
  return html(
    status,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "rules",
      body,
    }),
  );
}

type Gate = { readonly state: FoldState; readonly keeper: string } | ConsoleResponse;

async function keeperGate(ctx: RequestContext): Promise<Gate> {
  const state = await foldOf(ctx);
  if (state === null || ctx.deps.authority === undefined) {
    return messagePage(
      ctx,
      503,
      RULE_WORDS.title_new,
      takeDisplayReadFailure("ledger", readFailures.ruleWrite) ?? RULE_WORDS.unreachable,
    );
  }
  const keeper = ctx.role === "viewer" ? null : ctx.deps.authority.keeperOf(ctx.identity, state);
  if (keeper === null) return messagePage(ctx, 403, RULE_WORDS.title_new, RULE_WORDS.viewer);
  return { state, keeper };
}

function entries(state: FoldState): Readonly<Record<string, Readonly<Record<string, Json>>>> {
  const v = state.policy["rules.custom"];
  return typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Readonly<Record<string, Readonly<Record<string, Json>>>>)
    : {};
}

/** Every CR- id any signed change has named, so an id is never reused. */
export function usedRuleIds(state: FoldState): ReadonlySet<string> {
  const used = new Set(Object.keys(entries(state)));
  for (const c of state.policy_changes["rules.custom"] ?? []) {
    if (typeof c.change.subject === "string") used.add(c.change.subject);
  }
  return used;
}

/** The next CR- id this install has never used, or null when all thousand are spent. */
export function nextRuleId(state: FoldState): string | null {
  const used = usedRuleIds(state);
  for (let n = 1; n < 1000; n += 1) {
    const id = `CR-${String(n).padStart(3, "0")}`;
    if (!used.has(id)) return id;
  }
  return null;
}

/** The signed body of a rule of yours, read strictly, or null. */
export function signedBody(state: FoldState, id: string): Wdc1Rule | null {
  const e = entries(state)[id];
  if (e === undefined || typeof e.body !== "string") return null;
  let v: unknown;
  try {
    v = JSON.parse(e.body);
  } catch {
    return null;
  }
  const r = Wdc1Rule.safeParse(v);
  return r.success && r.data.id === id ? r.data : null;
}

async function pickersOf(ctx: RequestContext, d: WizardDraft): Promise<Record<string, readonly PickerItem[] | null>> {
  const out: Record<string, readonly PickerItem[] | null> = {};
  const over = d.over === "asset" ? d.kind : d.over === "event" ? "event" : null;
  if (over === null) return out;
  for (const c of d.conds) {
    const f = fieldOf(FIELD_TABLE, over as never, c.field);
    if (f?.type !== "ref" || Object.hasOwn(out, c.field)) continue;
    const reads = ctx.deps.rules;
    if (reads === undefined) {
      out[c.field] = null;
      continue;
    }
    try {
      const items = await reads.inventory(over, c.field);
      out[c.field] = Array.isArray(items)
        ? items.filter(
            (x): x is PickerItem =>
              typeof x?.ref_h === "string" && /^[0-9a-f]{32}$/.test(x.ref_h) && typeof x.name === "string",
          )
        : null;
    } catch {
      out[c.field] = null;
    }
  }
  return out;
}

async function readCalls(ctx: Pick<RequestContext, "deps">) {
  return (await ctx.deps.rules?.readCalls?.().catch(() => false)) ?? false;
}

async function previewOf(ctx: RequestContext, d: WizardDraft): Promise<PreviewRead | null> {
  const match = matchOf(d);
  const reads = ctx.deps.rules;
  if (match === null || reads === undefined) return null;
  const key = previewKey(match, FIELDS_SHA256);
  try {
    return readPreview(await reads.preview(key), key);
  } catch {
    return null;
  }
}

interface Render {
  readonly mode: "new" | "edit";
  readonly step: Step;
  readonly draft: WizardDraft;
  readonly error?: string | null;
  readonly refused?: PreviewRefusal | null;
  readonly queued?: boolean;
}

async function liveArrivingInHour(ctx: RequestContext, now: number): Promise<boolean> {
  const audit = await readLiveAudit(ctx.deps, ctx.now);
  if (audit === null || !audit.hasLaneReceipts) return false;
  const hour = laneHourOf(audit.receipts, audit.now_ms);
  const hourAgo = now - 3_600_000;
  return hour.receipts.some((r) => {
    const end = Date.parse(r.ended);
    return Number.isFinite(end) && end >= hourAgo && end <= now + 60_000 && r.persisted > 0;
  });
}

async function render(
  ctx: RequestContext,
  r: Render,
  status = 200,
  state: FoldState | null = null,
): Promise<ConsoleResponse> {
  const now = ctx.now.getTime();
  const [pickers, preview, liveArriving] = await Promise.all([
    r.step === 2 ? pickersOf(ctx, r.draft) : Promise.resolve({}),
    r.step === 3 || r.step === 5 ? previewOf(ctx, r.draft) : Promise.resolve(null),
    r.step === 1 ? liveArrivingInHour(ctx, now) : Promise.resolve(true),
  ]);
  const view: WizardView = {
    read_calls_on: r.step === 1 ? await readCalls(ctx) : false,
    mode: r.mode,
    step: r.step,
    draft: r.draft,
    error: r.error ?? null,
    table: FIELD_TABLE,
    fields_sha256: FIELDS_SHA256,
    intent: ctx.deps.intents.issue(ctx.identity.key, RULE_WIZARD_FORM, now),
    draft_intent: ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, now),
    pickers,
    preview,
    preview_refused: r.refused ?? null,
    preview_queued: r.queued ?? false,
    live_arriving: liveArriving,
    quietWait: quietWait(state, "rules.custom"),
    nonce: ctx.nonce,
  };
  return page(ctx, status, r.mode === "new" ? RULE_WORDS.title_new : RULE_WORDS.title_edit, renderWizard(view));
}

async function newRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx);
  if (!("state" in g)) return g;
  const id = nextRuleId(g.state);
  if (id === null || Object.keys(entries(g.state)).length >= MAX_RULES) {
    return messagePage(ctx, 409, RULE_WORDS.title_new, RULE_WORDS.full);
  }
  // an agent's rule.draft opens at step 2, marked drafted by an agent, every value still the keeper's.
  const from = ctx.req.query.get("draft");
  if (from !== null) {
    if (ctx.deps.config.installedScanner && !installedInvestigationLanes(g.state))
      return messagePage(ctx, 422, RULE_WORDS.title_new, installedAiWords(g.state));
    const draft = /^[0-9a-f]{64}$/.test(from) ? await agentDraft(ctx, from, id) : null;
    if (draft === null) return messagePage(ctx, 404, RULE_WORDS.title_new, RULE_WORDS.no_draft);
    return render(ctx, { mode: "new", step: 2, draft }, 200, g.state);
  }
  return render(ctx, { mode: "new", step: 1, draft: emptyDraft(id) }, 200, g.state);
}

async function agentDraft(ctx: RequestContext, rowId: string, id: string): Promise<WizardDraft | null> {
  const read = ctx.deps.rules?.ruleDraft;
  if (read === undefined) return null;
  let raw: unknown;
  try {
    raw = await read(rowId);
  } catch {
    return null;
  }
  const s = RuleDraftStructure.safeParse(raw);
  return s.success && ruleDraftConfirmed(s.data) ? draftFromAgent(id, s.data) : null;
}

async function editRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx);
  if (!("state" in g)) return g;
  const body = signedBody(g.state, ctx.params.id ?? "");
  const draft = body === null ? null : draftFromBody(body);
  if (draft === null) return messagePage(ctx, 404, RULE_WORDS.title_edit, RULE_WORDS.not_found);
  return render(ctx, { mode: "edit", step: 2, draft });
}

function stepOf(raw: string | null): Step | null {
  const n = Number(raw);
  return n === 1 || n === 2 || n === 3 || n === 4 || n === 5 ? n : null;
}

async function stepRoute(ctx: RequestContext, mode: "new" | "edit"): Promise<ConsoleResponse> {
  const g = await keeperGate(ctx);
  if (!("state" in g)) return g;
  const form = ctx.req.form ?? new URLSearchParams();
  const step = stepOf(form.get("step"));
  const d = readDraft(form.get("d"));
  if (step === null || d === null) return messagePage(ctx, 422, RULE_WORDS.title_new, RULE_WORDS.bad_form);
  // The id is the install's to give: a new rule's must be unused, an edit's must be the rule being edited.
  if (mode === "edit" ? d.id !== ctx.params.id || signedBody(g.state, d.id) === null : usedRuleIds(g.state).has(d.id)) {
    return messagePage(ctx, 422, RULE_WORDS.title_new, RULE_WORDS.bad_form);
  }
  const go = form.get("go") ?? "next";
  if (go === "back") return render(ctx, { mode, step: Math.max(1, step - 1) as Step, draft: d }, 200, g.state);
  const stay = (draft: WizardDraft, error: string | null = null, extra: Partial<Render> = {}) =>
    render(ctx, { mode, step, draft, error, ...extra }, error === null ? 200 : 400, g.state);
  switch (step) {
    case 1: {
      const r = readWatch(d, form, FIELD_TABLE);
      return r.ok ? render(ctx, { mode, step: 2, draft: r.draft }, 200, g.state) : stay(d, r.error);
    }
    case 2: {
      const r = readConditions(d, form, FIELD_TABLE);
      if (!r.ok) return stay(d, r.error);
      if (go !== "next") return stay(r.draft);
      const refused = checkConditions(r.draft, FIELD_TABLE, FIELDS_SHA256, await readCalls(ctx));
      return refused === null ? render(ctx, { mode, step: 3, draft: r.draft }, 200, g.state) : stay(r.draft, refused);
    }
    case 3: {
      if (go !== "preview") return render(ctx, { mode, step: 4, draft: d }, 200, g.state);
      const match = matchOf(d);
      const ask = ctx.deps.rules?.requestPreview;
      if (match === null) return stay(d, RULE_WORDS.bad_form);
      if (ask === undefined) return stay(d, null, { refused: "unavailable" });
      try {
        const r = await ask(previewKey(match, FIELDS_SHA256), match, g.keeper);
        return r.ok ? stay(d, null, { queued: true }) : stay(d, null, { refused: r.reason });
      } catch {
        return stay(d, null, { refused: "unavailable" });
      }
    }
    case 4: {
      const r = readDescribe(d, form);
      return r.ok ? render(ctx, { mode, step: 5, draft: r.draft }, 200, g.state) : stay(d, r.error);
    }
    case 5:
      return stay(d);
  }
}

// ---------------------------------------------------------------------------------------------------------------
//
// Signing: the draft route's check before it drafts a rules.custom change

export type RuleSignCheck = { readonly ok: true } | { readonly ok: false; readonly refusal: RuleSignRefusal };

const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");

/**
 * Whether a `rules.custom` set may be drafted: its body passes the full WDC1 check against this release's field table,
 * its id, version and severity are the entry's, and a preview has run on its exact conditions, with the entry naming
 * that preview file's hash and the body carrying that preview's fixtures.
 */
export async function checkRuleSign(ctx: Pick<RequestContext, "deps">, change: PolicyChange): Promise<RuleSignCheck> {
  if (change.key !== "rules.custom" || change.op !== "set") return { ok: true };
  const v = change.value as Readonly<Record<string, Json>> | undefined;
  if (typeof v !== "object" || v === null || typeof v.body !== "string") return { ok: false, refusal: "invalid" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(v.body);
  } catch {
    return { ok: false, refusal: "invalid" };
  }
  const r = validateRule(parsed, {
    table: FIELD_TABLE,
    fields_sha256: FIELDS_SHA256,
    read_calls_on: await readCalls(ctx),
  });
  if (isWdcRefusal(r)) return { ok: false, refusal: "invalid" };
  const body = r.rule;
  if (body.id !== change.subject || body.version !== v.version || body.severity !== v.severity) {
    return { ok: false, refusal: "mismatch" };
  }
  const reads = ctx.deps.rules;
  if (reads === undefined) return { ok: false, refusal: "no_preview" };
  const key = previewKey(body.match, FIELDS_SHA256);
  let bytes: Uint8Array | null;
  try {
    bytes = await reads.preview(key);
  } catch {
    bytes = null;
  }
  const preview = readPreview(bytes, key);
  if (preview === null) return { ok: false, refusal: "no_preview" };
  if (preview.sha256 !== v.preview_sha256 || bytes === null || sha(bytes) !== v.preview_sha256) {
    return { ok: false, refusal: "preview_mismatch" };
  }
  if (canon(body.tests as unknown as Json) !== canon(preview.file.fixtures as unknown as Json)) {
    return { ok: false, refusal: "preview_mismatch" };
  }
  return { ok: true };
}

export const RULE_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/rules\/new$/, template: "/rules/new", role: "keeper", handle: newRoute },
  {
    method: "POST",
    pattern: /^\/rules\/new$/,
    template: "/rules/new",
    role: "keeper",
    form: RULE_WIZARD_FORM,
    handle: (ctx) => stepRoute(ctx, "new"),
  },
  {
    method: "GET",
    pattern: new RegExp(`^/rules/${CR}/edit$`),
    template: "/rules/:id/edit",
    role: "keeper",
    handle: editRoute,
  },
  {
    method: "POST",
    pattern: new RegExp(`^/rules/${CR}/edit$`),
    template: "/rules/:id/edit",
    role: "keeper",
    form: RULE_WIZARD_FORM,
    handle: (ctx) => stepRoute(ctx, "edit"),
  },
];
