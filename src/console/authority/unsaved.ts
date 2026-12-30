import { escHtml } from "../../render/html-escape.js";
import { readFirstScan } from "../first-scan.js";
import { backOf, shell } from "../html.js";
import { html } from "../http.js";
import { postedAlertForm } from "../pages/settings/alerts.js";
import { alertsTab, changeNotSavedPage } from "../pages/settings/index.js";
import { typedAgain, withReason } from "../pages/settings/typed-again.js";
import { targetPaths } from "../review.js";
import { activeNavForPath, backTargetFor } from "../route-registry.js";
import { nextFullScanAt } from "../routes/live-status.js";
import type { ConsoleResponse, RequestContext } from "../types.js";
import { ALERTS_WORDS, CHANNEL_FORM_WORDS } from "../words/alerts.js";
import { EXCEPTIONS_SECTION, FINDING_EXCEPTION_WORDS, PASS_EXTEND_WORDS } from "../words/exceptions.js";
import { COUNTER_TICK } from "../words/harden.js";
import { EFFECT_REFUSAL_WORDS, FORM_WORDS, SCAN_FIRST_WORDS, settingHeadline } from "../words/settings.js";
import { clockOrDateTimeWords } from "../words/when.js";
import type { ChannelFormRefusal } from "./channels.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import { authorityDraftForm } from "./draft-form.js";
import { newestFinishedScan } from "./effect-draft.js";

// A change that was not saved goes back to the person who asked for it: the reason, the step that comes first, and their
// own form with everything they typed. Nothing they wrote is worth writing twice.

/** Why the change waits: no scan has finished, or the newest one has not counted what the change would quiet. */
export type ScanFirstRefusal = "basis_unavailable" | "measure_queued" | "measure_unavailable";
/** The changes that a finished scan has to judge: a setting that quiets something, and every kind of exception. */
export type JudgedByScan = "policy.change" | "suppress" | "accept_class" | "pass.extend";

const W = SCAN_FIRST_WORDS;
/** A scan takes longer than a form's usual ten minutes, so these forms stay good for the hour an intent may last. */
const KEEP_MS = 60 * 60_000;

/** When the scan this waits for started or starts, in words; null when the console cannot tell. */
async function scanTimeOf(ctx: RequestContext): Promise<{ readonly at: string; readonly running: boolean } | null> {
  const now = ctx.now.getTime();
  const at = (ms: number) => clockOrDateTimeWords(ms, now).replace(/ today$/, "");
  const first = await readFirstScan(ctx.deps, now).catch(() => null);
  if (first !== null) return { at: at(Date.parse(first.running)), running: true };
  const next = await nextFullScanAt(ctx).catch(() => null);
  return next === null ? null : { at: at(next), running: false };
}

async function noticeOf(ctx: RequestContext, refusal: ScanFirstRefusal | "basis_unread", what: string) {
  const first = refusal === "basis_unavailable";
  const waits = first || refusal === "measure_queued";
  const time = waits ? await scanTimeOf(ctx) : null;
  const when =
    time === null ? [] : [time.running ? W.running(time.at) : first ? W.next(time.at) : W.next_counts(time.at)];
  const words = [EFFECT_REFUSAL_WORDS[refusal], ...when].join(" ");
  const intent = ctx.deps.intents.issue(
    ctx.identity.key,
    targetPaths({ kind: "run" }).draftForm,
    ctx.now.getTime(),
    KEEP_MS,
  );
  // The scan is asked for in a tab of its own, so the form under this notice stays as it is. No button while one runs,
  // and none for a count that was not asked for: a scan would not count it.
  const start =
    time?.running === true || refusal === "measure_unavailable"
      ? ""
      : `<form method="post" action="/runs/request" target="_blank"><input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="note" value="${escHtml(W.why(what).slice(0, 200))}"><button type="submit" class="primary">${escHtml(W.start)}</button> <span class="muted">${escHtml(W.new_tab)}</span></form>`;
  return (formHref: string) =>
    `<div class="banner notice notice-warn" data-notice="warn" data-not-saved role="alert"><p><strong class="notice-head">${escHtml(W.title)}.</strong> ${escHtml(words)}</p>${start}<p>${escHtml(W.kept)} <a href="${escHtml(formHref)}">${escHtml(W.form)}</a>.${waits ? ` ${escHtml(W.again)}` : ""}</p></div>`;
}

/** What a person fills in themselves, each with its label; every other posted value is carried along unseen. */
function field(name: string, value: string, id: string): string {
  const E = FINDING_EXCEPTION_WORDS;
  const v = escHtml(value);
  const label = (words: string) => `<label for="${id}">${escHtml(words)}</label>`;
  switch (name) {
    case "reason_code":
      return `${label(E.kind)}<select id="${id}" name="${name}" required>${Object.entries(E.kinds)
        .map(([k, words]) => `<option value="${k}"${k === value ? " selected" : ""}>${escHtml(words)}</option>`)
        .join("")}</select>`;
    case "note":
      return `${label(E.reason)}<input type="text" id="${id}" name="${name}" maxlength="200" required value="${v}">`;
    case "days":
      return `${label(E.days)}<input type="number" id="${id}" name="${name}" min="1" max="90" step="1" required value="${v}">`;
    case "expires":
      return `${label(FORM_WORDS.ends_utc)}<input type="datetime-local" id="${id}" name="${name}" value="${v}">`;
    case "read_counter_evidence":
      return `<label class="choice"><input type="checkbox" name="${name}" value="${v}" checked> ${escHtml(COUNTER_TICK)}</label>`;
    default:
      return `<input type="hidden" name="${escHtml(name)}" value="${v}">`;
  }
}

/** The posted form on a page of its own, for a form no page can draw again by itself. */
function formPage(
  ctx: RequestContext,
  kind: JudgedByScan,
  notice: (formHref: string) => string,
  intent: string,
  heading: string,
  finding?: { readonly fid: string; readonly title: string },
): ConsoleResponse {
  const posted = [...(ctx.req.form ?? new URLSearchParams())].filter(([name]) => name !== "intent");
  const fields = posted.map(([name, value], i) => field(name, value, `again-${i}`)).join("");
  const form = authorityDraftForm(
    kind,
    `<input type="hidden" name="intent" value="${escHtml(intent)}">${fields}<p class="button-row"><button type="submit" class="primary">${escHtml(FINDING_EXCEPTION_WORDS.review)}</button></p>`,
    "policy-form",
  );
  const back = finding === undefined ? backOf(ctx) : backTargetFor(`/${finding.fid}`);
  const body = `<p class="crumb-line"><a href="${escHtml(back.href)}">${escHtml(back.label)}</a></p>${notice("#again")}<div class="setting" id="again"><div class="setting-head"><h1>${escHtml(heading)}</h1></div>${finding === undefined ? "" : `<p class="setting-value">${escHtml(finding.title)}</p>`}${form}</div>`;
  return html(
    422,
    shell({
      title: W.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: activeNavForPath(back.href),
      body,
    }),
  );
}

function exceptionHeading(kind: JudgedByScan, posted: URLSearchParams | null): string {
  if (posted?.has("renew")) return EXCEPTIONS_SECTION.renew;
  if (kind === "pass.extend") return PASS_EXTEND_WORDS.let_through;
  return kind === "accept_class" ? FINDING_EXCEPTION_WORDS.all : FINDING_EXCEPTION_WORDS.one;
}

/**
 * The answer to a change that has to wait for a scan: nothing was saved, why, when the next scan starts, a button for
 * one now, and the same form with every typed value. `key` names the setting; without it the form is an exception's.
 */
export async function scanFirstPage(
  ctx: RequestContext,
  kind: JudgedByScan,
  refusal: ScanFirstRefusal,
  key: string | null,
): Promise<ConsoleResponse> {
  const store = ctx.deps.store;
  // A scan did finish and its results did not load: that is another sentence than "no scan yet".
  const finished = refusal === "basis_unavailable" && (await newestFinishedScan(store).catch(() => undefined)) !== null;
  const intent = ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime(), KEEP_MS);
  const heading = key === null ? exceptionHeading(kind, ctx.req.form) : settingHeadline(key);
  const notice = await noticeOf(ctx, finished ? "basis_unread" : refusal, heading);
  if (key !== null) {
    const posted = ctx.req.form ?? new URLSearchParams();
    const page = await changeNotSavedPage(ctx, key, { notice, posted, intent });
    if (page !== null) return page;
  }
  const fid = ctx.req.form?.get("finding") ?? null;
  const board = fid === null ? null : await store.dashboard().catch(() => null);
  return formPage(
    ctx,
    kind,
    notice,
    intent,
    heading,
    board?.findings.find((f) => f.fid === fid),
  );
}

/**
 * Settings › Alerts after a form there was refused: the same form, open, with everything the person typed and the
 * reason under the field it is about. Null when the page has no such form.
 */
export async function channelNotSavedPage(
  ctx: RequestContext,
  refusal: ChannelFormRefusal,
): Promise<ConsoleResponse | null> {
  const posted = new URLSearchParams(ctx.req.form ?? undefined);
  const { id, field } = postedAlertForm(posted, refusal);
  // The question is asked again, so no answer to it is ticked.
  if (field === "op") posted.delete("op");
  const page = await alertsTab(ctx);
  const fold = `<details class="setting-change" id="${id}"`;
  const start = page.body.indexOf(`${fold}>`);
  if (page.status !== 200 || start < 0) return null;
  const end = page.body.indexOf("</details>", start);
  const to_remove = refusal === "remove_or_replace" ? ` ${ALERTS_WORDS.to_remove}` : "";
  const words = `${CHANNEL_FORM_WORDS[refusal]} ${ALERTS_WORDS.not_saved}${to_remove}`;
  const form = typedAgain(page.body.slice(start + fold.length, end), posted);
  const body = `${page.body.slice(0, start)}${fold} open${withReason(form, `${id}-error`, field, words)}${page.body.slice(end)}`;
  return { ...page, status: 422, body };
}
