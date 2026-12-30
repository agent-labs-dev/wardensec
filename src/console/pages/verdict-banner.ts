import { escHtml } from "../../render/escape.js";
import { sentenceHtml } from "../model/cases.js";
import type { ConsoleVerdict, WardenPart } from "../model/verdict.js";
import { GAP_WORDS, PART_WORDS, STATE_WORDS } from "../words/verdict.js";

export interface VerdictBannerOptions {
  readonly compact?: boolean;
}

// The menu's foot repeats the label of whichever of these the page carries (html.ts fillChrome), so a page never holds
// two answers to "is Warden working".
const marks = (v: ConsoleVerdict): string =>
  `data-shell-state="${v.state}" data-shell-verdict="${v.kind}" data-verdict-label="${escHtml(v.label)}"${v.needsYou === undefined ? "" : ` data-needs-you="${v.needsYou}"`}${v.openFindings === undefined ? "" : ` data-open-findings="${v.openFindings}"`}`;

const act = (v: ConsoleVerdict, look = ""): string =>
  v.primaryAction === null
    ? ""
    : ` <a${look} href="${escHtml(v.primaryAction.href)}">${escHtml(v.primaryAction.label)}</a>`;

/** The words of the state. The age of the newest event counts on in the page, so it is no part of the state itself. */
function wordsHtml(v: ConsoleVerdict): string {
  const event =
    v.event === null
      ? ""
      : ` ${escHtml(STATE_WORDS.last_event)} <time datetime="${escHtml(v.event.at)}" data-hb="event" data-ago="${escHtml(v.event.at)}" data-long>${escHtml(v.event.ago)}</time>.`;
  const rest = sentenceHtml(v.line.rest);
  return `<b>${escHtml(v.line.lead)}</b>${event}${rest === "" ? "" : ` ${rest}`}`;
}

/**
 * Home's one line about Warden, below the title. Under an attack a Warden that works says that alone: the first screen
 * is for the attack, and Health has the last full scan.
 */
export function stateLine(v: ConsoleVerdict, attack = false): string {
  const words = attack && v.state === "working" ? `<b>${escHtml(v.line.lead)}</b>` : wordsHtml(v);
  return `<p class="state-line" data-warden-state="${v.state}" ${marks(v)}${v.tone === "bad" ? ' role="status"' : ""}>${words}${act(v)}</p>`;
}

/** The state in one string, as /live.json gives it: its words, and where its link goes. */
const said = (v: ConsoleVerdict): string => `${v.summary} ${v.primaryAction?.href ?? ""}`;

/** An approver's pause of Defend, on a line of its own below the state. */
export function pauseLine(v: ConsoleVerdict): string {
  return v.paused == null
    ? ""
    : `<p class="state-line" data-defend-paused>${escHtml(v.paused)} <a href="/settings#defend">${escHtml(STATE_WORDS.pause_act)}</a></p>`;
}

// Health draws the state in its own section, so the frame of that page leaves it out.
const onHealth = new WeakSet<ConsoleVerdict>();

/**
 * A red box on every page but Home and Health, and only while the state is red. In any other state the page carries
 * the box hidden and empty, and its script fills it when an alarm starts while the page is open (client.ts). Health's
 * own line does both there.
 */
export function shellVerdictStrip(v: ConsoleVerdict, cases = false): string {
  if (onHealth.has(v)) return `<span hidden ${marks(v)}></span>`;
  const more = cases ? ` data-quiet="${escHtml(STATE_WORDS.cases_quiet)}"` : "";
  if (v.tone !== "bad")
    return `<span hidden ${marks(v)}></span><div class="warden-alert" role="status" data-warden-alert=""${more} hidden></div>`;
  const quiet = cases && v.state === "not-watching" ? ` ${escHtml(STATE_WORDS.cases_quiet)}` : "";
  return `<div class="warden-alert" role="status" data-warden-alert="${v.state}"${more} ${marks(v)}><p>${wordsHtml(v)}${quiet}</p>${act(v, ' class="button"')}</div>`;
}

export function verdictBanner(v: ConsoleVerdict, _opts: VerdictBannerOptions = {}): string {
  return shellVerdictStrip(v);
}

const link = (a: { readonly href: string; readonly label: string } | null): string =>
  a === null ? "" : ` <a href="${escHtml(a.href)}">${escHtml(a.label)}</a>`;

/** Every gap, then everything Warden leaves out by choice, in one sentence each. */
function notChecked(v: ConsoleVerdict): string {
  if (v.gaps.length + v.choices.length === 0) return "";
  const gaps = v.gaps.map(
    (g) => `<li data-gap>${sentenceHtml(g.words)}${link({ href: g.href, label: g.actionLabel })}</li>`,
  );
  // The findings the last scan did not look at again are one line with their number, and their names closed below it.
  const again = v.choices.filter((c) => c.again !== undefined);
  const names = again.map((c) => {
    const why = c.why === "unsaid" ? "" : ` <span class="muted">${escHtml(GAP_WORDS.why[c.why])}.</span>`;
    return `<li data-choice="${c.why}"><a href="${escHtml(c.href)}">${sentenceHtml(c.words.slice(1))}</a>${why}</li>`;
  });
  const once =
    again.length === 0
      ? ""
      : `<li data-not-again>${escHtml(GAP_WORDS.not_again(again.reduce((n, c) => n + (c.again ?? 0), 0)))}<details class="fold"><summary>${escHtml(GAP_WORDS.not_again_names)}</summary><ul>${names.join("")}</ul></details></li>`;
  const choices = v.choices
    .filter((c) => c.again === undefined)
    .map(
      (c) =>
        `<li data-choice="${c.why}">${sentenceHtml(c.words)} <span class="muted">${escHtml(GAP_WORDS.why[c.why])}.</span>${link({ href: c.href, label: GAP_WORDS.choice_act })}</li>`,
    );
  return `<section class="now-sect not-checked" id="not-checked"><h2>${escHtml(GAP_WORDS.title)}</h2><ul class="gap-list">${gaps.join("")}${once}${choices.join("")}</ul></section>`;
}

const partRow = (p: WardenPart): string =>
  `<li data-part="${p.key}" data-tone="${p.tone}"><b>${escHtml(PART_WORDS[p.key])}</b><span>${escHtml(p.words)}${link(p.act)}</span>${p.when === null ? "" : `<span class="when">${escHtml(p.when)}</span>`}</li>`;

/** Is Warden running: four lines with a time in each, then the alarms that change nothing. */
function running(v: ConsoleVerdict): string {
  const alarms = v.quietAlarms === null ? "" : `<p class="muted" data-quiet-alarms>${escHtml(v.quietAlarms)}</p>`;
  return `<section class="now-sect" id="is-warden-running"><h2>${escHtml(PART_WORDS.title)}</h2><ul class="parts">${v.parts.map(partRow).join("")}</ul>${alarms}</section>`;
}

const VIEWER_WORDS = Object.freeze({ view_plan: "View plan", waiting: "Waiting for an approver" });
const APPROVER_LINK = /<a class="([^"]*)"(?: data-primary)? data-approver href="([^"]*)">[^<]*<\/a>/g;
const COACH_LINE = /<p class="coach" data-coach>[^<]*<\/p>/g;

/**
 * Home and Needs you as a person who only reads sees them: the plan can be opened, and an approver signs it. The server
 * applies this to every answer for that role (server.ts), the live fragment included.
 */
export function viewerControls(html: string): string {
  if (!html.includes(" data-approver ")) return html;
  return html.replace(COACH_LINE, "").replace(APPROVER_LINK, (_, cls: string, href: string) => {
    const plan = href.replace(/^(\/defend\/plans\/[^/]+)\/sign$/, "$1");
    const link = `<a class="${cls.replace(/\bsign\b/, "secondary")}" href="${plan}">${VIEWER_WORDS.view_plan}</a>`;
    return `<span class="viewer-plan">${link}<span class="muted">${VIEWER_WORDS.waiting}</span></span>`;
  });
}

/**
 * Health's head: the state, what is not checked, and the four parts. Everything else stands in the fold below. The page
 * writes a new state into the line while it is open, and `data-health-said` tells it which one the line holds.
 */
export function mergeVerdictIntoStatus(statusHtml: string, v: ConsoleVerdict): string {
  if (!statusHtml.includes('id="status"')) return statusHtml;
  onHealth.add(v);
  // The list right below names every gap, so the line does not repeat the biggest one.
  const line =
    v.state === "gaps" && v.heldFrom === null ? `<b>${escHtml(v.line.lead)}</b>` : `${wordsHtml(v)}${act(v)}`;
  const status = statusHtml
    .replace("<section ", `<section data-verdict="${v.kind}" `)
    .replace(
      /(<section [^>]*>)/,
      (open) =>
        `${open}<p class="state-line" role="status" data-health-state="${v.state}" data-health-said="${escHtml(said(v))}" ${marks(v)}>${line}</p>`,
    );
  return `${status}${notChecked(v)}${running(v)}`;
}
