import { z } from "zod";
import { commandBlock } from "../terminal-command.js";
// The assurance panel on the console: /assurance, and the /health block "How this install is set up".

import { stateKeys } from "../../model/manifest.js";
import { errorInfo } from "../../obs/errors.js";
import { type AssuranceRow, assuranceOf, PostureFacts, summaryLines } from "../../posture/assurance.js";
import { displayAssuranceRow } from "../../posture/assurance-display.js";
import { decodePosture, POSTURE_MAX_BYTES, PostureRecord } from "../../posture/store.js";
import { uncheckedRow } from "../../posture/unchecked.js";
import { escHtml } from "../../render/escape.js";
import { baselineLine } from "../authority/baseline-words.js";
import { emptyState, noticeBox } from "../components.js";
import { shell, splitSentences } from "../html.js";
import { html } from "../http.js";
import { parseAllowedQuery } from "../query.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { ASSURANCE_BLOCK_WORDS } from "../words/install.js";
import { PLAIN, WITNESS_DEFINITION, WITNESS_WORD } from "../words/plain.js";
import { dateTimeWords } from "../words/when.js";

export const ASSURANCE_NOT_READ = "The setup record read failed.";
const ASSURANCE_RETRY = '<a href="/assurance">Retry setup record</a>';
/** The read answered and nothing is stored: a new install, before its first scan wrote the panel. */
export const ASSURANCE_NONE = "Warden has no setup record to show.";

/**
 * What the panel read came to: its rows; `"none"` when the read answered and the object is not there (the first scan
 * writes it); `null` when it could not be read (a throw, a stale or malformed object, or no reader wired). Only "none"
 * may say a scan has yet to write it.
 */
export type AssuranceRead = readonly AssuranceRow[] | "none" | null;
const TITLE = `${PLAIN.posture.charAt(0).toUpperCase()}${PLAIN.posture.slice(1)}`;
const DEPARTED = "Departed from what was signed";
const INTRO = ASSURANCE_BLOCK_WORDS.intro;
// A row that names the Witness exists only when the ledger binds one; it is marked so the launch text check skips it.
const V11 = ' data-release="v1.1"';

const displayFacts = z.object(PostureFacts.shape);
const displayRecord = z.object({ ...PostureRecord.shape, facts: displayFacts });

/** The panel's rows, "none" when the object is not there yet, or null when the facts were not read. */
export async function readAssurance(ctx: Pick<RequestContext, "deps" | "now">): Promise<AssuranceRead> {
  if (ctx.deps.assurance === undefined) return null;
  try {
    const raw = await ctx.deps.assurance();
    if (raw === null) return "none";
    if (raw === "unreadable") {
      const state = ctx.deps.store.state;
      const record = await state.getJson(displayRecord, stateKeys.posture(state.scope), POSTURE_MAX_BYTES);
      // Reuse the stored reader's age and clock checks after projecting away unknown display fields.
      const recovered = record === null ? null : decodePosture(Buffer.from(JSON.stringify(record)), ctx.now.getTime());
      return recovered === null ? null : assuranceOf(recovered);
    }
    const facts = displayFacts.safeParse(raw);
    return facts.success ? assuranceOf(facts.data) : null;
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "assurance", error: errorInfo(e) });
    return null;
  }
}

function departedLine(rows: readonly AssuranceRow[]): string {
  const departed = rows.some((r) => r.drift);
  const unchecked = rows.filter(uncheckedRow).map((r) => r.label);
  const checked = rows.filter((r) => !uncheckedRow(r));
  const allHeld = unchecked.length > 0 && !checked.some((r) => r.drift || r.unread === true);
  return [
    ...(allHeld ? [ASSURANCE_BLOCK_WORDS.checked_held] : summaryLines(checked)),
    ...(unchecked.length === 0 ? [] : [ASSURANCE_BLOCK_WORDS.unchecked_line(unchecked)]),
  ]
    .map((line, i) => `<p${departed && i === 0 ? ' class="warn"' : ""}>${escHtml(line)}</p>`)
    .join("");
}

function rowState(r: AssuranceRow): string {
  if (r.drift) return `<strong>${escHtml(DEPARTED)}</strong>`;
  if (r.value === "watch" && r.id === "containment_hold") return "Watch mode";
  if (r.id === "flow_logs" && r.value === "off" && !r.unread) return "Off as signed";
  if (r.id === "guard" && r.value === "management_account") return escHtml(r.attacker_needs);
  if (uncheckedRow(r)) return ASSURANCE_BLOCK_WORDS.unchecked;
  return r.unread === true ? "not read" : r.value === "never" ? "not run yet" : "as signed";
}

function stepUpHtml(r: AssuranceRow): string {
  const s = displayAssuranceRow(r).step_up;
  if (s === null) return "";
  const opens =
    s.opens === null
      ? ""
      : s.opens.kind === "page"
        ? ` <a href="${escHtml(s.opens.href)}">${escHtml(s.opens.label)}</a>`
        : ` ${commandBlock(s.opens.command)}`;
  return `<p class="step-up"><span class="step-up-head">Make it stronger:</span> ${escHtml(s.text)}${opens}</p>`;
}

/** The /assurance body: every row, drifted ones marked, with what an attacker needs and the step up. */
export function assurancePageBody(rows: AssuranceRead, baseline: string | null = null, now?: number): string {
  const first = baseline === null ? "" : `<p class="baseline" data-row="first-week">${escHtml(baseline)}</p>`;
  const head = `<h1>${escHtml(TITLE)}</h1><p class="lede">${escHtml(INTRO)}</p>${first}`;
  if (rows === "none") {
    return `${head}${emptyState({
      what: `${ASSURANCE_NONE} The setup record appears here after the first full scan finishes.`,
      next: { href: "/install", label: "Open Install" },
    })}`;
  }
  if (rows === null) {
    const checked = now === undefined ? "" : ` Last attempt at ${dateTimeWords(now)}.`;
    return `${head}${noticeBox({
      tone: "warn",
      messageHtml: `${escHtml(`${ASSURANCE_NOT_READ}${checked} The setup details are unknown.`)}`,
      next: { href: "/assurance", label: "Retry setup record" },
    })}`;
  }
  const items = rows
    .map((r) => {
      const since = r.since === null ? "" : `<p class="muted since">As signed on ${escHtml(r.since)}.</p>`;
      const mark = r.drift ? `<p class="departed">${escHtml(DEPARTED)}.</p>` : "";
      const v11 = WITNESS_WORD.test(`${r.label} ${r.attacker_needs} ${r.step_up?.text ?? ""}`) ? V11 : "";
      const defined =
        r.id === "witness" ? `<p class="quiet">${escHtml(`The Watchdog is ${WITNESS_DEFINITION}.`)}</p>` : "";
      const needs = uncheckedRow(r) ? ASSURANCE_BLOCK_WORDS.unchecked_card : r.attacker_needs;
      const parts = splitSentences(needs);
      const needsHtml =
        parts.length > 3
          ? `<ul>${parts.map((s) => `<li>${escHtml(s)}</li>`).join("")}</ul>`
          : `<p>${escHtml(needs)}</p>`;
      return `<section class="card assurance-row" data-row="${escHtml(r.id)}"${v11}><h2>${escHtml(r.label)}</h2>${defined}${mark}${needsHtml}${since}${stepUpHtml(r)}</section>`;
    })
    .join("");
  return `${head}${departedLine(rows)}${items}`;
}

/** The /health block: outside the verdict, one line per row, linking to /assurance. */
export function assuranceBlock(
  all: AssuranceRead,
  defendOn: boolean | null = null,
  noPagerSubscriber = false,
  compact = false,
): string {
  const rows =
    all === "none" || all === null
      ? all
      : all
          .filter((r) => !(defendOn === false && r.id === "defend_code" && r.unread))
          .map((r) => {
            if (defendOn !== false || r.id !== "containment_hold" || !r.unread) return r;
            const { unread: _unread, ...row } = r;
            return { ...row, value: "watch" };
          });
  const open = `<section class="card" id="assurance"><h2>${escHtml(TITLE)}</h2><p class="sub">${compact ? "" : `${escHtml(ASSURANCE_BLOCK_WORDS.sub)} `}<a href="/assurance">${escHtml(ASSURANCE_BLOCK_WORDS.link)}</a></p>`;
  if (rows === "none") return `${open}<p>${escHtml(ASSURANCE_NONE)}</p></section>`;
  if (rows === null) return `${open}<p>${escHtml(ASSURANCE_NOT_READ)} ${ASSURANCE_RETRY}</p></section>`;
  // This release binds no Witness: its row is the assurance page's (marked with the data-release attribute), and the one-line
  // block names it only when it departed from what was signed.
  const shown = rows.filter((row) =>
    compact
      ? row.drift ||
        row.unread === true ||
        row.value === "never" ||
        (row.id === "guard" && row.value === "management_account")
      : row.drift || !WITNESS_WORD.test(row.label),
  );
  const items = shown
    .map(
      (r) =>
        `<li data-row="${escHtml(r.id)}"><span class="row-name">${escHtml(r.label)}</span>: ${rowState(r)}${r.id === "notice_channels" && noPagerSubscriber ? escHtml(ASSURANCE_BLOCK_WORDS.no_pager_subscriber) : ""}</li>`,
    )
    .join("");
  if (compact && items === "") return `${open}<p>${ASSURANCE_BLOCK_WORDS.summary_held}</p></section>`;
  return `${open}${compact ? `<p>${ASSURANCE_BLOCK_WORDS.summary_exceptions(shown.length, rows.length)}</p>` : departedLine(rows)}<ul class="assurance-rows">${items}</ul></section>`;
}

export async function renderAssurancePage(ctx: RequestContext): Promise<ConsoleResponse> {
  const queryNotice = parseAllowedQuery(ctx.req.query, [], "/assurance").noticeHtml;
  const rows = await readAssurance(ctx);
  // the first-week window, from the fold, while it is open. A fold that cannot be read names nothing.
  let baseline: string | null = null;
  try {
    baseline = ctx.deps.authority === undefined ? null : baselineLine((await ctx.deps.authority.fold()).baseline);
  } catch {
    baseline = null;
  }
  return html(
    200,
    shell({
      title: TITLE,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "assurance",
      body: `${queryNotice}${assurancePageBody(rows, baseline, ctx.now.getTime())}`,
    }),
  );
}

export const ASSURANCE_ROUTES: readonly Route[] = [
  {
    method: "GET",
    pattern: /^\/assurance$/,
    template: "/assurance",
    role: "viewer",
    handle: (ctx) => renderAssurancePage(ctx),
  },
];
