import { DEFAULT_LIMITS } from "../../../verifier/judge/limits.js";
import { authorityDraftForm } from "../../authority/draft-form.js";
import type { HistoryLine } from "../../model/creator-history.js";
import { renderCreatorHistory } from "./creator-history.js";
// Settings › Defend › Standing orders › managed templates: the list of the release's templates, the page of one
// template (its choices and the review of what a first signature would say), and each live order's activity.
//
// Every line a person reads here is built from the template's own data (verifier/standing/templates.ts) and from the
// order's signed body as the kernel's reader gives it (kinds/order.ts readManagedOrder): never from the form's own
// words. The review is rendered from the canonical body the passkey signs, and its last table shows every field of
// that body beside its signed value (`data-field`, `data-value`), so a test holds what is shown equal to what is
// signed. Nothing here, and none of the words it uses (words/orders.ts), says what the order might stop: it says what
// the order does.

import { parseUtcSeconds } from "../../../authority/kernel/clock.js";
import { type ManagedOrder, type OrderPrincipal, readOrder } from "../../../authority/kernel/kinds/order.js";
import { type Json, parseStrict } from "../../../authority/kernel/strictjson.js";
import { displayWords } from "../../../defend/display-words.js";
import { ACTION_WORDS, CAVEAT_WORDS, KEY_HOLD_WORDS } from "../../../defend/words.js";
import { escHtml } from "../../../render/html-escape.js";
import { actionOf, type DefendActionId } from "../../../verifier/actions/table.js";
import { FRESH_MAX_S } from "../../../verifier/standing/template-binders.js";
import {
  type RegistryEntry,
  resolveTemplate,
  TEMPLATE_REGISTRY,
  type Template,
  usesEventHistory,
} from "../../../verifier/standing/templates.js";
import { DEFEND_FORM_FIELD } from "../../authority/defend-forms.js";
import {
  boxCeiling,
  bundledTemplates,
  canDraftTemplate,
  formDefaults,
  mayActAtOnce,
  ORDER_DAYS,
  ORDER_TEMPLATE_FIELD,
  rehearsalSeconds,
} from "../../authority/managed-order-form.js";
import { discloseSentences, splitSentences } from "../../html.js";
import {
  ORDER_ACTIVITY_WORDS as A,
  BINDER_WORDS,
  ORDER_FORM_WORDS as F,
  ORDER_REVIEW_WORDS as R,
  SIGNED_FIELD_WORDS,
  SIGNED_VALUE_WORDS,
  sharedOrderLimit,
  ORDERS_TEMPLATES_WORDS as T,
  TEMPLATE_CAVEATS,
  templateSentence,
} from "../../words/orders.js";
import { CREATOR_HISTORY_WORDS, durationWords, listWords } from "../../words/settings.js";
import { timeWords } from "./row.js";

const e = escHtml;
const p = (text: string): string => `<p>${e(text)}</p>`;
const h = (level: 2 | 3, text: string): string => `<h${level}>${e(text)}</h${level}>`;
const code = (text: string): string => `<code>${e(text)}</code>`;
const list = (items: readonly string[]): string =>
  `<ul class="list">${items.map((i) => `<li>${i}</li>`).join("")}</ul>`;

/** The page of one template: where its choices are made and its review read. */
export const templatePath = (id: string): string => `/defend/orders/template/${id}`;

/** The minutes a name-reading binder's freshness is stated in; the words say "15 minutes" for exactly this window. */
export const FRESH_MINUTES = FRESH_MAX_S / 60;

// ---- The list in Settings › Defend and on the orders page.

export function templatesList(
  registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY,
  heading: "h2" | "h3" = "h3",
): string {
  const rows = bundledTemplates(registry).map(({ template: t }) => {
    const note = mayActAtOnce(t) ? T.can_act_at_once : T.rehearses(Math.round(rehearsalSeconds(t) / 3600));
    const critical = t.ceilings.class_min === "critical" ? T.needs_critical : "";
    const history = usesEventHistory(t) ? CREATOR_HISTORY_WORDS.reach : "";
    const extra = [history, note, critical].filter((x) => x !== "").join(" ");
    const sentence = templateSentence(t.sentence);
    const parts = splitSentences(sentence);
    const desc =
      parts.length > 3
        ? `<p class="muted">${e(parts.slice(0, 2).join(" "))}</p><p class="muted">${e(parts.slice(2).join(" "))}</p>`
        : `<p class="muted">${e(sentence)}</p>`;
    return `<li><b>${e(t.title)}</b>${desc}<p><a href="${templatePath(t.id)}">${e(T.choose)}</a></p><details class="fold"><summary>Conditions and timing</summary><p class="muted">${e(extra)}</p></details></li>`;
  });
  const unread = registry.filter((r) => !r.ok).length;
  const body = rows.length === 0 ? p(T.none) : `<ul class="list">${rows.join("")}</ul>`;
  return `<${heading}>${e(T.title)}</${heading}>${discloseSentences(T.lede, "How standing orders work")}${body}${unread === 0 ? "" : p(T.unreadable)}`;
}

// ---- The review of one order, from its signed body and its template.

/** What a back-rehearsal found, when the data is at hand; the page says a live rehearsal will show it when it is not. */
export interface BackRehearsal {
  readonly days: number;
  readonly rows: readonly { readonly when_ms: number; readonly target: string; readonly acts: boolean }[];
}

const actionLines = (t: Template): string =>
  list(
    t.bind.targets.map((x) => {
      const w = ACTION_WORDS[x.action as DefendActionId];
      const name = displayWords(w.name);
      return `<b>${e(BINDER_WORDS[x.binder])}</b> ${e(R.action_line(name, displayWords(w.does)))} <span class="muted">${e(R.undo_line(displayWords(w.undo)))}</span>`;
    }),
  );

// What may happen depending on the target, then what the action never stops whatever the target: a person signs
// knowing both.
const caveatLines = (t: Template): string => {
  const conditional = new Set<string>();
  const unstopped = new Set<string>();
  for (const x of t.bind.targets) {
    for (const c of actionOf(x.action)?.caveats ?? []) {
      const words = TEMPLATE_CAVEATS[c];
      if (words !== undefined) conditional.add(words);
      else unstopped.add(displayWords(CAVEAT_WORDS[c]));
    }
  }
  return `${conditional.size === 0 ? "" : `${h(3, R.caveats)}${p(R.caveats_unbound)}${list([...conditional].map(e))}`}${unstopped.size === 0 ? "" : `${h(3, R.unstopped)}${list([...unstopped].map(e))}`}`;
};

const principalLine = (x: OrderPrincipal): string => `${code(x.arn)} ${code(x.unique_id)}`;

const originSection = (o: ManagedOrder): string => {
  const head = h(3, R.origin);
  if (o.origin.mode === "never") return `${head}${p(R.origin_never)}`;
  return `${head}${p(R.origin_listed)}${list([...o.origin.roles, ...o.origin.users].map(principalLine))}`;
};

export type OrgRoleRead = "management" | "member" | "none" | "unobserved";

function crownLineFor(orgRole?: OrgRoleRead): string {
  const N = R.never_lines;
  if (orgRole === "management") return N.crown_management;
  if (orgRole === "member") return N.crown_member;
  if (orgRole === "none") return N.crown_standalone;
  return N.crown;
}

function neverSection(o: ManagedOrder, t: Template, orgRole?: OrgRoleRead): string {
  const N = R.never_lines;
  const lines = [e(crownLineFor(orgRole)), e(N.protected), e(N.reserved), e(N.only_listed), e(N.own_calls)];
  lines.push(t.reach === "offspring" ? e(N.fresh(FRESH_MINUTES)) : e(N.unlisted));
  const named = (label: string, items: readonly string[]): string =>
    `<li>${e(label)} ${items.length === 0 ? e(R.none_listed) : items.map(code).join(" ")}</li>`;
  lines.push(
    named(R.never_callers, o.exclude.principals),
    named(R.never_paths, o.exclude.paths),
    named(R.never_protected, o.protect),
  );
  return `${h(3, R.never)}<ul class="list">${lines.map((l) => (l.startsWith("<li>") ? l : `<li>${l}</li>`)).join("")}</ul>`;
}

function limitsSection(o: ManagedOrder, t: Template): string {
  const c = t.ceilings;
  const box = durationWords(o.box_s);
  return `${h(3, R.caps)}${p(R.caps_line(o.caps.per_hour, o.caps.per_activation, o.caps.live))}${p(sharedOrderLimit(DEFAULT_LIMITS.all_firings_per_hour))}${p(R.ceilings(c.per_hour, c.per_activation, c.live, durationWords(boxCeiling(t))))}${p(R.box(box))}`;
}

function rehearsalSection(o: ManagedOrder): string {
  const span = o.rehearse_until_ms - o.not_before_ms;
  const body =
    span === 0
      ? p(R.rehearsal_none)
      : `${p(R.rehearsal_on(timeWords(o.rehearse_until_ms)))}${p(R.rehearsal_from_signing)}`;
  return `${h(3, R.rehearsal)}${body}`;
}

function backSection(o: ManagedOrder, back: BackRehearsal | null): string {
  if (back === null) {
    const none = o.rehearse_until_ms === o.not_before_ms ? R.back_no_rehearsal : R.back_none;
    return `${h(3, R.back)}${p(none)}`;
  }
  const rows =
    back.rows.length === 0
      ? p(R.back_nothing)
      : list(
          back.rows.map(
            (r) => `${e(timeWords(r.when_ms))} ${code(r.target)} ${e(r.acts ? R.back_would_act : R.back_would_wait)}`,
          ),
        );
  return `${h(3, R.back)}${p(R.back_days(back.days))}${rows}`;
}

/**
 * Every field of the signed body in the order the ledger reads it, each with its signed value: `data-field` is the
 * field's name in the body and `data-value` the value as the body carries it, which a test reads back and holds equal
 * to the body the passkey signs.
 */
function signedTable(o: ManagedOrder): string {
  const rows: [string, unknown, string][] = [
    ["subtype", o.subtype, SIGNED_VALUE_WORDS.subtype[o.subtype]],
    ["template", o.template, `${o.template.id} v${o.template.version} ${o.template.sha256} ${o.template.release}`],
    ["scope", o.scope, `${listWords([...o.scope.accounts])}; ${listWords([...o.scope.regions])}`],
    [
      "exclude",
      { principals: o.exclude.principals, paths: o.exclude.paths },
      `${listWords([...o.exclude.principals])}; ${listWords([...o.exclude.paths])}`,
    ],
    ["protect", o.protect, listWords([...o.protect])],
    [
      "origin",
      o.origin.mode === "never" ? { mode: "never" } : { mode: "listed", roles: o.origin.roles, users: o.origin.users },
      o.origin.mode === "never"
        ? SIGNED_VALUE_WORDS.origin.never
        : listWords([...o.origin.roles, ...o.origin.users].map((x) => `${x.arn} ${x.unique_id}`)),
    ],
    ["caps", o.caps, `${o.caps.per_hour}, ${o.caps.per_activation}, ${o.caps.live}`],
    ["class", o.class, SIGNED_VALUE_WORDS.class[o.class]],
    ["box_s", o.box_s, `${o.box_s} (${durationWords(o.box_s)})`],
    ["undo", o.undo, SIGNED_VALUE_WORDS.undo[o.undo]],
    ["not_before", o.not_before, timeWords(o.not_before_ms)],
    ["rehearse_until", o.rehearse_until, timeWords(o.rehearse_until_ms)],
    ["expires", o.expires, timeWords(o.expires_ms)],
  ];
  const body = rows
    .map(
      ([field, value, words]) =>
        `<tr data-field="${e(field)}"><th scope="row">${e(SIGNED_FIELD_WORDS[field] ?? field)}</th><td data-value="${e(JSON.stringify(value))}">${e(words)}</td></tr>`,
    )
    .join("");
  return `${h(3, R.signed)}${p(R.signed_lede)}<div class="scroll"><table class="signed-fields"><thead class="sr-only"><tr><th scope="col">Field</th><th scope="col">Value</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

/**
 * What a person reads before signing one managed order: the trigger, the exact action and its undo, what is never
 * touched, the limits, the time box, the rehearsal, the end, how to cancel and every signed field. `t` is the template
 * the order names (the caller resolves it by id, version and digest); `back` is the back-rehearsal when its data is at
 * hand, else null.
 */
export function managedReview(o: ManagedOrder, t: Template, back: BackRehearsal | null, orgRole?: OrgRoleRead): string {
  const history = usesEventHistory(t) ? p(CREATOR_HISTORY_WORDS.reach) : "";
  const scope = R.scope_line(listWords([...o.scope.accounts]), listWords([...o.scope.regions]));
  return `<section class="card order-review">${h(2, R.heading(t.title, t.version))}${p(R.from_release(o.template.release))}${h(3, R.trigger)}${p(templateSentence(t.sentence))}${history}${h(3, R.scope)}${p(scope)}${h(3, R.action)}${actionLines(t)}${caveatLines(t)}${originSection(o)}${neverSection(o, t, orgRole)}${limitsSection(o, t)}${rehearsalSection(o)}${backSection(o, back)}${h(3, R.ends)}${p(R.ends_line(timeWords(o.expires_ms)))}${h(3, R.cancel)}${list(R.cancel_lines.map(e))}${signedTable(o)}</section>`;
}

// ---- The page of one template: the choices, then the review of what the defaults would sign.

export interface TemplatePageView {
  readonly template: Template;
  /** The review of the order the template's defaults draft now, or null when the console cannot draft one. */
  readonly review: string | null;
  readonly history?: readonly HistoryLine[];
  /** Why the console could not draft the order, in words, when it could not. */
  readonly refused?: string | null;
  /** The draft intent of an approver; null for anyone else, who reads and signs nothing. */
  readonly intent: string | null;
  /** The regions to offer, one per line. */
  readonly regions: string;
}

const field = (id: string, label: string, inner: string): string => `<label for="${e(id)}">${e(label)}</label>${inner}`;

const number = (id: string, name: string, label: string, max: number, value: number): string =>
  field(
    id,
    label,
    `<input type="number" id="${e(id)}" name="${e(name)}" min="1" max="${max}" step="1" value="${value}">`,
  );

const area = (id: string, name: string, label: string, value = ""): string =>
  field(id, label, `<textarea id="${e(id)}" name="${e(name)}" rows="2">${e(value)}</textarea>`);

function rehearseChoice(t: Template): string {
  if (!mayActAtOnce(t)) return p(F.rehearse_fixed);
  const radio = (value: string, label: string, said: string, checked: boolean): string =>
    `<label for="order-rehearse-${value}"><input type="radio" id="order-rehearse-${value}" name="order_rehearse" value="${value}"${checked ? " checked" : ""}> ${e(label)}</label>${p(said)}`;
  return `<fieldset><legend>${e(F.rehearse_legend)}</legend>${radio("first", F.rehearse_first_label, F.rehearse_first, true)}${radio("now", F.rehearse_now_label, F.rehearse_now, false)}</fieldset>`;
}

function choiceForm(v: TemplatePageView, intent: string): string {
  const t = v.template;
  const c = t.ceilings;
  const d = formDefaults(t);
  const inner = [
    rehearseChoice(t),
    area("order-regions", "order_regions", F.regions, v.regions),
    number("order-per-hour", "order_per_hour", F.per_hour(c.per_hour), c.per_hour, d.per_hour),
    number(
      "order-per-activation",
      "order_per_activation",
      F.per_activation(c.per_activation),
      c.per_activation,
      d.per_activation,
    ),
    number("order-live", "order_live", F.live(c.live), c.live, d.live),
    number(
      "order-box-hours",
      "order_box_hours",
      F.box_hours(Math.floor(boxCeiling(t) / 3600)),
      Math.floor(boxCeiling(t) / 3600),
      d.box_hours,
    ),
    field(
      "order-days",
      F.days,
      `<input type="number" id="order-days" name="order_days" min="${ORDER_DAYS.min}" max="${ORDER_DAYS.max}" step="1" value="${ORDER_DAYS.default}">`,
    ),
    area("order-exclude", "order_exclude", F.exclude),
    area("order-exclude-paths", "order_exclude_paths", F.exclude_paths),
    area("order-protect", "order_protect", F.protect),
    t.bind.origin_max === "listed" ? `${p(F.origin_note)}${area("order-may", "order_may_contain", F.may_contain)}` : "",
  ].join("");
  return authorityDraftForm(
    "defend.order",
    `<input type="hidden" name="intent" value="${e(intent)}"><input type="hidden" name="${DEFEND_FORM_FIELD}" value="1"><input type="hidden" name="${ORDER_TEMPLATE_FIELD}" value="${e(t.id)}">${p(F.lede)}${inner}<label for="order-note">${e(F.why)}</label><input type="text" id="order-note" name="note" maxlength="200" required><button type="submit" class="primary">${e(F.submit)}</button>`,
    "policy-form",
  );
}

export function renderTemplatePage(v: TemplatePageView): string {
  const t = v.template;
  if (!canDraftTemplate(t)) return p(T.no_such);
  const form =
    v.refused !== undefined && v.refused !== null
      ? p(v.refused)
      : v.intent === null
        ? p(F.viewer)
        : choiceForm(v, v.intent);
  const history = v.review === null && usesEventHistory(t) ? p(CREATOR_HISTORY_WORDS.reach) : "";
  const hold =
    v.review === null && t.bind.targets.some(({ action }) => action === "aws.iam.access_key.deactivate")
      ? p(KEY_HOLD_WORDS)
      : "";
  return `<div class="page-title"><h1>${e(R.heading(t.title, t.version))}</h1><p class="sub">${e(templateSentence(t.sentence))}</p>${history}${hold}${v.review === null ? p(sharedOrderLimit(DEFAULT_LIMITS.all_firings_per_hour)) : ""}</div><section class="card">${form}</section>${renderCreatorHistory(v.history ?? [])}${v.review ?? ""}<p><a href="/defend/orders">${e(T.back)}</a></p>`;
}

// ---- A live order's activity.

/** What the verifier's ledger says one order did: acted, waited for a person, and recorded in rehearsal. */
export interface OrderActivity {
  readonly acted: number;
  readonly never_started?: number;
  readonly applying?: number;
  readonly failed?: number;
  readonly held: number;
  readonly would: number;
  /** Whether the ledger was read back to the order's start. */
  readonly complete: boolean;
}

export function activityLine(a: OrderActivity | null | undefined): string {
  if (a === undefined) return "";
  if (a === null) return A.unread;
  const parts: string[] = [];
  if (a.acted > 0) parts.push(A.acted(a.acted));
  if (a.never_started) parts.push(A.never_started(a.never_started));
  if (a.applying) parts.push(A.applying(a.applying));
  if (a.failed) parts.push(A.failed(a.failed));
  if (a.held > 0) parts.push(A.held(a.held));
  if (a.would > 0) parts.push(A.would(a.would));
  const said = parts.length === 0 ? A.none : parts.join(" ");
  return a.complete ? said : [...parts, A.partial].join(" ");
}

/**
 * The review of a drafted `defend.order` record, from the canonical text the signer link carries: the body is read by
 * the kernel's own reader (as the fold reads it), its template is the bundled one of exactly that id, version and
 * digest, and nothing else is read. Null for any other kind of order, or when the template is not the one this release
 * carries.
 */
export function managedDetailOf(text: string, registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY): string | null {
  const parsed = parseStrict(text);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
    return null;
  const body = parsed.value as { readonly [key: string]: Json };
  const created = typeof body.created === "string" ? parseUtcSeconds(body.created) : null;
  if (created === null || body.subtype !== "managed") return null;
  const order = readOrder(body, created);
  if (order === null || order.subtype !== "managed") return null;
  const found = resolveTemplate(order.template, registry);
  return found.ok ? managedReview(order, found.template, null) : null;
}
