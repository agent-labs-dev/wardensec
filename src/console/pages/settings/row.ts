import { POLICY_DEFAULT_WHY, POLICY_DEFAULTS, type PolicyRow } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { dayInWords } from "../../../notify/license.js";
import { escHtml } from "../../../render/html-escape.js";
import {
  type FormChoices,
  fixedPolicyValue,
  opensOnOwnPage,
  type PolicyFormPrecheck,
  policyForm,
  renderPolicyForm,
} from "../../authority/policy-form.js";
import { LEDGER_WORDS } from "../../words/ledger.js";
import {
  FORM_WORDS,
  PROVENANCE_WORDS,
  plainValueWords,
  READER_WORDS,
  SETTINGS_PAGE,
  STATE_WORDS,
  screenWhy,
  settingHeadline,
  settingScreenValueWords,
  WHY_WORDS,
} from "../../words/settings.js";
import { dateTimeWords } from "../../words/when.js";
import { whyHtml } from "../why.js";
import { type Pending, type RowState, type RowStatus, readerOf } from "./state.js";

export { changeWaits } from "./waits.js";

/** How the row is offered: an approver may change it (with the intent for the draft form), anyone else only reads. */
export type RowAccess =
  | { readonly kind: "keeper"; readonly intent: string; readonly keeper?: string }
  | { readonly kind: "read" };

export function valueWords(v: Json): string {
  return plainValueWords(v);
}

export function timeWords(ms: number): string {
  return dateTimeWords(ms);
}

export function readerWords(reader: string): string {
  return READER_WORDS[reader] ?? reader;
}

export function statusWords(s: RowStatus): string | null {
  switch (s.kind) {
    case "none":
      return null;
    case "in_effect":
      return STATE_WORDS.in_effect;
    case "waits_gate":
      return STATE_WORDS.waits_gate;
    case "attempt_unknown":
      return LEDGER_WORDS.attempt_pending;
    case "applying":
      return STATE_WORDS.applying;
    case "applied":
      return STATE_WORDS.applied;
    case "could_not_apply":
      return STATE_WORDS.could_not_apply(s.refusal);
  }
}

function pendingHtml(p: Pending): string {
  const words = p.kind === "waiting" ? STATE_WORDS.waiting(timeWords(p.until_ms)) : STATE_WORDS.approvals(p.more);
  const cancel = p.kind === "waiting" ? ` <a href="/pending">${SETTINGS_PAGE.cancel}</a>` : "";
  return `<span class="setting-state">${escHtml(words)}${cancel}</span>`;
}

export function rowId(key: string): string {
  return `s-${key.replaceAll(".", "-")}`;
}

/** What a row shows beside its state: every key's value now (for a sentence naming another), and the signer's note. */
export interface RowView {
  readonly policy?: Readonly<Record<string, Json>>;
  readonly note?: string | null;
  /** A row's own change form in place of the generic one (Watching's accounts picker). */
  readonly changeForm?: string;
  /** What the row's picker offers (the regions or clusters Warden has found). */
  readonly choices?: FormChoices;
  /**
   * The row sits inside a disclosure already, so its Change form opens over the page instead of in a second
   * disclosure; the form is still on Settings, naming its key.
   */
  readonly folded?: boolean;
  /** The row's own page: the change form stands open, under the setting's name as the page's h1. */
  readonly formOpen?: boolean;
  readonly addValue?: string;
  readonly subject?: string;
  /** What a change to this setting waits now, shown with the change form before Review (changeWaits). */
  readonly waits?: string;
  /** Pre-draft requirements shown before Review, disabling submit when no alternative value is allowed. */
  readonly precheck?: PolicyFormPrecheck;
  /** Whether any reachable value on this row can make Warden quieter. */
  readonly canQuiet?: boolean;
  /** Computed change-effect line shown inside the form. */
  readonly effectText?: string;
  /** Serialized computed change-effect metadata for live form preview. */
  readonly effectMeta?: string;
}

const waitsHtml = (view: RowView): string =>
  view.waits === undefined ? "" : `<p class="hint setting-waits">${escHtml(view.waits)}</p>`;

/** The why under the value: the default's why, or the signer's note; nothing when the note cannot be read. */
export function whyOf(row: Pick<PolicyRow, "key">, s: RowState, view: RowView): string | null {
  if (s.provenance.kind === "default") {
    const release = POLICY_DEFAULT_WHY[row.key];
    return WHY_WORDS[row.key] ?? (release === undefined ? null : screenWhy(release));
  }
  return view.note ?? null;
}

function provenanceWhyHtml(s: RowState, why: string | null): string {
  if (why === null) return "";
  const label = s.provenance.kind === "default" ? PROVENANCE_WORDS.why_default : PROVENANCE_WORDS.why_signed;
  return whyHtml(`<p>${escHtml(why)}</p>`, label);
}

function provenanceHtml(key: string, s: RowState, defaultWords: string): string {
  const p = s.provenance;
  if (p.kind === "default") return escHtml(defaultWords);
  if (p.by.trim() !== "" && p.on_ms !== null) {
    return escHtml(PROVENANCE_WORDS.signed(p.by.trim() === "FK" ? "an approver" : p.by, timeWords(p.on_ms)));
  }
  const unread = `<span data-code="provenance_unavailable">${escHtml(PROVENANCE_WORDS.unavailable)}</span>`;
  return p.body_sha256 === null
    ? `${unread} <a href="/ledger">Open the signed record</a>`
    : `${unread} <a href="/ledger/value/${escHtml(key)}">${escHtml(PROVENANCE_WORDS.open_record)}</a>`;
}

export function renderRow(row: PolicyRow, s: RowState, access: RowAccess, view: RowView = {}): string {
  const id = rowId(row.key);
  const headline = settingHeadline(row.key);
  const prov = provenanceHtml(row.key, s, PROVENANCE_WORDS.default);
  const status = statusWords(s.status);
  const why = whyOf(row, s, view);
  const states = [
    ...(status === null ? [] : [`<span class="setting-state">${escHtml(status)}</span>`]),
    ...s.pending.map(pendingHtml),
    ...(s.expires_ms === null
      ? []
      : [
          `<span class="setting-state">${escHtml(STATE_WORDS.expires(dayInWords(s.expires_ms)))}${
            access.kind === "keeper" && !s.degraded ? ` <a href="#${id}-change">${SETTINGS_PAGE.renew}</a>` : ""
          }</span>`,
        ]),
    ...(s.degraded ? [`<span class="setting-state warn">${escHtml(SETTINGS_PAGE.degraded)}</span>`] : []),
  ];
  const effectHtml = view.effectText === undefined || view.effectText === "" ? undefined : escHtml(view.effectText);
  const form = (intent: string) =>
    (view.changeForm ??
      renderPolicyForm(policyForm(row), s.value, {
        intent,
        id,
        ...(view.formOpen === true ? { omitNow: true } : {}),
        ...(view.canQuiet === undefined ? {} : { canQuiet: view.canQuiet }),
        ...(effectHtml === undefined ? {} : { effectHtml }),
        ...(view.effectMeta === undefined ? {} : { effectMeta: view.effectMeta }),
        ...(view.choices === undefined ? {} : { choices: view.choices }),
        ...(view.addValue === undefined ? {} : { addValue: view.addValue }),
        ...(view.subject === undefined ? {} : { subject: view.subject }),
        ...(view.precheck === undefined ? {} : { precheck: view.precheck }),
      })) + waitsHtml(view);
  const change =
    access.kind !== "keeper" || s.degraded || fixedPolicyValue(policyForm(row))
      ? ""
      : view.formOpen === true
        ? `<div class="setting-change" id="${id}-change">${form(access.intent)}</div>`
        : `<details class="setting-change" id="${id}-change"><summary class="button">${SETTINGS_PAGE.change}</summary>${form(access.intent)}</details>`;
  const record =
    s.provenance.kind === "signed" && s.provenance.body_sha256 !== null
      ? `<dt>${SETTINGS_PAGE.record}</dt><dd><a class="mono" href="/ledger/value/${escHtml(row.key)}">${escHtml(s.provenance.body_sha256.slice(0, 16))}</a></dd>`
      : "";
  const details = `<details class="setting-details"><summary>${SETTINGS_PAGE.details}</summary><dl class="kv"><dt>${SETTINGS_PAGE.key}</dt><dd class="mono">${escHtml(row.key)}</dd>${record}<dt>${SETTINGS_PAGE.reader}</dt><dd>${escHtml(row.applies === "gate" && row.reader ? `${readerWords(readerOf(row))} and the install service` : readerWords(readerOf(row)))}</dd></dl></details>`;
  const shownVal = settingScreenValueWords(row, s.value, view.policy ?? POLICY_DEFAULTS);
  const valHtml =
    view.formOpen === true
      ? `<p class="setting-value">${FORM_WORDS.now} <strong>${escHtml(shownVal)}</strong></p>`
      : `<p class="setting-value">${escHtml(shownVal)}</p>`;
  return `<div class="setting" id="${id}"><div class="setting-head"><${view.formOpen === true ? "h1" : "h3"}>${escHtml(headline)}</${view.formOpen === true ? "h1" : "h3"}><span class="setting-prov">${prov}</span></div>${valHtml}${scopeTerm(s)}${provenanceWhyHtml(
    s,
    why,
  )}${states.length === 0 ? "" : `<p class="setting-states">${states.join(" ")}</p>`}${change}${details}</div>`;
}

/** A row that differs from the release's default: signed, waiting, ending, or degraded. Only these open in full. */
function scopeTerm(s: RowState) {
  if (!s.key.startsWith("scope.") || s.degraded) return "";
  const term =
    s.expires_ms === null
      ? s.provenance.kind === "default"
        ? "Does not end (set at setup)"
        : "Does not end"
      : `Ends ${dateTimeWords(s.expires_ms)}`;
  return `<span class="setting-note">${escHtml(term)}</span>`;
}

export function changedRow(s: RowState): boolean {
  return s.provenance.kind === "signed" || s.pending.length > 0 || s.expires_ms !== null || s.degraded;
}

/** One setting as one row: a row at its default shows its value alone; a row that differs opens in full. */
export function renderSettingRow(row: PolicyRow, s: RowState, access: RowAccess, view: RowView = {}): string {
  const id = rowId(row.key);
  const headline = settingHeadline(row.key);
  const value = settingScreenValueWords(row, s.value, view.policy ?? POLICY_DEFAULTS);
  const effectHtml = view.effectText === undefined || view.effectText === "" ? undefined : escHtml(view.effectText);
  const form = (intent: string) =>
    (view.changeForm ??
      renderPolicyForm(policyForm(row), s.value, {
        intent,
        id,
        ...(view.canQuiet === undefined ? {} : { canQuiet: view.canQuiet }),
        ...(effectHtml === undefined ? {} : { effectHtml }),
        ...(view.effectMeta === undefined ? {} : { effectMeta: view.effectMeta }),
        ...(view.choices === undefined ? {} : { choices: view.choices }),
        ...(view.precheck === undefined ? {} : { precheck: view.precheck }),
      })) + waitsHtml(view);
  const change =
    access.kind !== "keeper" || s.degraded || fixedPolicyValue(policyForm(row))
      ? ""
      : opensOnOwnPage(row.key)
        ? `<a class="button secondary" href="${escHtml(changeHref(row.key))}">${SETTINGS_PAGE.change}</a>`
        : view.folded === true
          ? `<button type="button" class="secondary" popovertarget="${id}-change">${SETTINGS_PAGE.change}</button><div class="setting-change setting-pop" id="${id}-change" popover><p class="setting-pop-head">${escHtml(headline)}</p>${form(access.intent)}<p class="setting-pop-foot"><a href="${escHtml(changeHref(row.key))}">${SETTINGS_PAGE.own_page}</a><button type="button" class="secondary" popovertarget="${id}-change" popovertargetaction="hide">${SETTINGS_PAGE.close}</button></p></div>`
          : `<details class="setting-change" id="${id}-change"><summary>${SETTINGS_PAGE.change}</summary>${form(access.intent)}</details>`;
  const open = changedRow(s);
  const extra = (() => {
    if (!open) return "";
    const prov = provenanceHtml(row.key, s, PROVENANCE_WORDS.default_long);
    const why = whyOf(row, s, view);
    const status = statusWords(s.status);
    const states = [
      ...(status === null ? [] : [`<span class="setting-state">${escHtml(status)}</span>`]),
      ...s.pending.map(pendingHtml),
      ...(s.expires_ms === null
        ? []
        : [
            `<span class="setting-state">${escHtml(STATE_WORDS.expires(dayInWords(s.expires_ms)))}${
              access.kind === "keeper" && !s.degraded
                ? ` <a href="${view.folded === true ? escHtml(changeHref(row.key)) : `#${id}-change`}">${SETTINGS_PAGE.renew}</a>`
                : ""
            }</span>`,
          ]),
      ...(s.degraded ? [`<span class="setting-state warn">${escHtml(SETTINGS_PAGE.degraded)}</span>`] : []),
    ];
    const record =
      s.provenance.kind === "signed" && s.provenance.body_sha256 !== null
        ? ` <a class="mono" href="/ledger/value/${escHtml(row.key)}">${escHtml(s.provenance.body_sha256.slice(0, 16))}</a>`
        : "";
    return `<span class="setting-note">${prov}${record}</span>${provenanceWhyHtml(
      s,
      why,
    )}${states.length === 0 ? "" : `<span class="setting-note setting-states">${states.join(" ")}</span>`}`;
  })();
  return `<tr class="setting" id="${id}" data-setting="${escHtml(row.key)}"${open ? ' data-changed="true"' : ""}><th scope="row" title="${escHtml(row.key)}">${escHtml(headline)}</th><td><span class="setting-value">${escHtml(value)}</span>${scopeTerm(s)}${extra}</td><td class="change"${change ? "" : ' data-label=""'}>${change}</td></tr>`;
}

export const changeHref = (key: string): string => `/settings/change/${key}`;

/**
 * One setting's own page: what it is now, who set it and why, its states, the change form for a keeper, and its
 * name, record and reader behind one Details.
 */
export function settingChangeBody(row: PolicyRow, s: RowState, access: RowAccess, view: RowView = {}): string {
  const block = renderRow(row, s, access, { ...view, formOpen: true });
  return `<p class="crumb-line"><a href="/settings#${escHtml(rowId(row.key))}">${escHtml(SETTINGS_PAGE.back)}</a></p>${block}`;
}

export function settingRowsTable(rows: string): string {
  return rows === ""
    ? ""
    : `<div class="scroll"><table class="setting-rows"><thead class="sr-only"><tr><th scope="col">Setting</th><th scope="col">Value</th><th scope="col">Action</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
