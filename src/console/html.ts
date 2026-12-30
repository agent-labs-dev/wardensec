import { createHash } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";
import { PRIMARY_INSTANCE_ID } from "../model/config.js";
import { type SignInMilestone, signInReadyWords } from "../model/signin-words.js";
import { escHtml } from "../render/dashboard.js";
import { MARK as KIT_MARK } from "./brand-geometry.js";
import { CONSOLE_JS } from "./client.js";
import { CHAT_JS } from "./client-chat.js";
import { RENEW_JS } from "./client-renew.js";
import { errorCard, noticeBox } from "./components.js";
import { CONSOLE_CSS, FAVICON_LINK } from "./css.js";
import { CASE_SUMMARY_CSS } from "./css-case-summary.js";
import { PLAN_CSS } from "./css-plan.js";
import { FONT_FACE_CSS } from "./fonts.js";
import { html, isSameOriginPath } from "./http.js";
import { LIVE_POLL_JS } from "./live-poll.js";
import { quotedHtml } from "./model/cases.js";
import type { WardenState } from "./model/verdict.js";
import { checkAnchorHref } from "./pages/health-links.js";
import { activeNavForPath, backTargetFor, type NavKey, REGISTRY_RAIL_OWNER, routeMetaByKey } from "./route-registry.js";
import { type TerminalCommand, type TerminalGroup, terminalCommand, terminalGroup } from "./terminal-command.js";
import { TEST_BUILD_BANNER } from "./test-build-banner.js";
import { THEME_TOGGLE_HTML, themeHead } from "./theme.js";
import type { ConsoleResponse, ConsoleRole, RequestContext } from "./types.js";
import { SHELL_GLOSSARY } from "./words/glossary.js";
import { HOURLY_WORDS } from "./words/hourly.js";
import { attackLicence } from "./words/plain.js";
import { RAIL_WORDS, ROLE_WORDS } from "./words/rail.js";
import { START_WORDS } from "./words/start.js";
import { activeAttackWords, CASE_STATUS_WORDS, STATUS_WORDS } from "./words/status.js";
import { OPERATING_GAP } from "./words/verdict.js";

export type { NavKey } from "./route-registry.js";
export type { TerminalCommand } from "./terminal-command.js";

export interface ShellStatus {
  lastRun: string;
  nextRun: string;
  running: string;
  hourlyFailure?: string;
}

export interface ShellFooter {
  image: string;
  rules: string;
  policy: string;
}

export interface ShellInput {
  title: string;
  nonce: string;
  instance: string;
  role: ConsoleRole;
  active: NavKey | null;
  body: string;
  status?: ShellStatus;
  footer?: ShellFooter;
  flash?: { kind: "ok" | "error"; text: string };
  // The 44px header's left-hand breadcrumb, as markup so it can carry a link: a screen that is one object says
  // "Findings › f/1UJPRYfnu2".
  crumb?: string;
  // Rendered at the right of the 44px header, ahead of the sign-out link: the screen's own view controls.
  headRight?: string;
  // A count beside a nav row. Zero renders nothing, because a repeated zero is not a signal.
  counts?: Partial<Record<NavKey, number>>;
  // The share of the current Findings count added by the latest change check.
  findingsSince?: { readonly n: number; readonly critical: number };
  // A full-bleed screen: the list takes main's padding off so a row's severity rail sits on the window's own edge, and
  // the list's sticky headers can reach the page header.
  flush?: boolean;
  // The watch strip at the foot of the rail: the last 30 runs, oldest first, each a state from a closed list and a
  // short label the caller has already built. Absent or empty, no strip is drawn.
  watch?: readonly WatchTick[];
  // The one-line attack strip under the header (server-filled, live-polled).
  attackStrip?: boolean;
  // With scripts off, the page reloads itself every this many seconds (a <noscript> meta refresh; Now's state, A3.1).
  refreshSeconds?: number;
  // The case this page is about (the case page and its plan pages): the attack strip stays hidden while that case is
  // the one it would name, because the page already says it and the strip would link to itself.
  attackCaseId?: string;
  demoLabel?: string | null;
  setupOnly?: boolean;
}

// A run's state on the strip. Closed: the state becomes a class name, and nothing a run carries may become one.
export const WATCH_STATES = ["ok", "partial", "failed", "running"] as const;
export type WatchState = (typeof WATCH_STATES)[number];
export interface WatchTick {
  state: WatchState;
  label: string;
}
export const WATCH_STRIP_LENGTH = 30;

export interface RailRow {
  readonly key: NavKey;
  readonly href: string;
  readonly label: string;
  readonly group: 1 | 2;
}
export const RAIL: readonly RailRow[] = Object.freeze([
  { key: "now", href: "/", label: "Home", group: 1 },
  { key: "posture", href: "/posture", label: "Risks", group: 1 },
  { key: "cases", href: "/cases", label: "Cases", group: 1 },
  { key: "defend", href: "/defend", label: "Defend", group: 1 },
  { key: "runs", href: "/runs", label: "Runs", group: 2 },
  { key: "settings", href: "/settings", label: "Settings", group: 2 },
] satisfies RailRow[]);

// Each place's label is its page's title, and the words the console's own sentences use for it ("as Runs lists it").
export const TABS = {
  posture: [
    ["posture", "/posture", "Risks"],
    ["findings", "/findings", "Findings"],
    ["vulns", "/vulnerabilities", "Vulnerabilities"],
    ["overview", "/overview", "Overview"],
  ],
  runs: [
    ["runs", "/runs", "Runs"],
    ["ledger", "/ledger", "Ledger"],
  ],
  settings: [
    ["settings", "/settings", "Settings"],
    ["install", "/install", "Install"],
    ["rules", "/rules", "Rules"],
    ["agents", "/agents", "Agents"],
    ["passkeys", "/passkeys", "Passkeys"],
  ],
} satisfies Partial<Record<NavKey, readonly (readonly [NavKey, string, string])[]>>;

export function consolePageHref(key: NavKey): string | undefined {
  const tab = Object.values(TABS)
    .flat()
    .find(([page]) => page === key);
  return tab?.[1] ?? RAIL.find((row) => row.key === key)?.href;
}

export const RAIL_OWNER: Readonly<Partial<Record<NavKey, NavKey>>> = REGISTRY_RAIL_OWNER;

// The stylesheet lives in its own leaf module (css.ts) so the signer function can inline it without reaching the
// console's dependencies.
export { CONSOLE_CSS, FAVICON_LINK };

// The file the console serves: the local @font-face rules, then the rules above. The faces are kept out of CONSOLE_CSS
// because the signer inlines CONSOLE_CSS under its own policy, which loads no file from anywhere; there a face that
// pointed at /a/ would be a refused request on every page.
export const CONSOLE_STYLESHEET = `${FONT_FACE_CSS}\n${CONSOLE_CSS}\n${PLAN_CSS}\n${CASE_SUMMARY_CSS}`;

export const CONSOLE_CSS_SHA = createHash("sha256").update(CONSOLE_STYLESHEET, "utf8").digest("hex").slice(0, 32);
export const CONSOLE_CSS_PATH = `/a/${CONSOLE_CSS_SHA}.css`;

const STYLE_LINK = `<link rel="stylesheet" href="${CONSOLE_CSS_PATH}">`;

// The crossfade between pages only where it cannot fight the phone's own viewport changes (an aborted transition on a
// resize throws) and only for a reader who has not asked for less motion.
export const FIRST_PAINT_CSS =
  "html{background:#0A0E14;color-scheme:dark}html:where([data-theme=light]){background:#F5F6F8;color-scheme:light}@media (min-width:721px) and (prefers-reduced-motion:no-preference){@view-transition{navigation:auto}}";
const NONCE_SHAPE = /^[A-Za-z0-9+/_=-]{1,64}$/;

export function firstPaintHead(nonce: string): string {
  if (!NONCE_SHAPE.test(nonce)) throw new Error("not a nonce");
  return `<meta name="color-scheme" content="dark"><style nonce="${nonce}" data-snappy>${FIRST_PAINT_CSS}</style>`;
}

// Where the server writes this request's chrome (server.ts). The first slot sits at the right of the 44px header and
// takes the sign-out link; the second sits above the page body and takes the setup banner, which is a sentence and
// cannot live inside a 44px bar.
export const CHROME_SLOT = "<!--warden:chrome-->";
export const SETUP_SLOT = "<!--warden:setup-->";
const LICENSE_BANNER_SLOT = "<!--warden:license-banner-->";
export const LICENSE_SLOT = "<!--warden:license-->";
// The live command center's part of every page (an attack is impossible to miss): the attack strip under the header,
// and the Cases count on pages that did not draw their own.
export const ATTACK_SLOT = "<!--warden:attack-->";
export const VERDICT_SLOT = "<!--warden:verdict-->";
const NEEDS_COUNT_SLOT = "<!--warden:count:needs-->";
const CASE_COUNT_SLOT = "<!--warden:count:cases-->";
const FINDINGS_COUNT_SLOT = "<!--warden:count:findings-->";

/** The live source's part of the chrome. Absent where no source is wired: nothing is drawn and nothing polls. */
export interface LiveChrome {
  // `unread`: the source is wired and its snapshot could not be read; the strip says so, never quiet.
  kind: "ok" | "unread";
  needsYou: number;
  openCases: number;
  // The worst active case, when any case is under active attack: its id and its headline as sentenceText.
  attack: { caseId: string; headline: string; count: number } | null;
  // How many cases stand contained, so the rail says Contained rather than Watching once an attack is held.
  contained?: number;
}

export interface PageChrome {
  // The server still sends these three. The foot says Warden's one state and reads none of them.
  selfChecks?: string;
  checkGrade?: Exclude<HealthState, typeof STATUS_WORDS.ok> | null;
  held?: boolean;
  signOut: boolean;
  signOutIntent?: string;
  // DashboardInput.setup_open_since: when the edge's setup plane opened, while it is open; null once it is closed.
  setupOpenSince: string | null;
  now: Date;
  licensePill?: string;
  licenseBanner?: string;
  verdictHtml?: string;
  // What the newest full scan was built from, for Health's Data sources fold.
  footer?: ShellFooter | undefined;
  // The ledger has no first signature yet: the rail offers the one page that matters, Set up Warden, and nothing else.
  beforeSetup?: boolean;
  // Above a page that opens before the first signature: the step that is left.
  stepLeftHtml?: string;
  installedScanner?: boolean;
  // The rail foot's health headline (plain text, escaped here) and pill (healthPill's output).
  healthHeadline?: string;
  // What could not be read for this page, with the way to try again.
  healthHeadlineHtml?: string;
  healthPill?: string;
  healthScanHtml?: string;
  live?: LiveChrome;
  defendAttention?: boolean;
  // Hide the activity shortcut when the scanner has no enabled lane. Settings still offers model choice.
  noModel?: boolean;
}

// The rail foot's health line: one line for the headline and a pill beside it, filled for every shell page by
// the server from pages/health.ts.
export const HEALTH_HEADLINE_SLOT = "<!--warden:health-headline-->";
export const HEALTH_SLOT = "<!--warden:health-->";
export const HEALTH_SCAN_SLOT = "<!--warden:health-scan-->";

// "Failing" is a Health check that fails, never the watch stopping: only Now's own verdict says Not watching.
export const HEALTH_STATES = [STATUS_WORDS.ok, STATUS_WORDS.look, STATUS_WORDS.failing, STATUS_WORDS.unknown] as const;
const HEALTH_TONE = {
  [STATUS_WORDS.ok]: "watching",
  [STATUS_WORDS.look]: "look",
  [STATUS_WORDS.failing]: "failing",
  [STATUS_WORDS.unknown]: "unknown",
} as const;
export type HealthState = (typeof HEALTH_STATES)[number];

export const SETUP_PILL_WORDS = "Not set up yet";
export const SETUP_HEADLINE = "The first signature is next.";
export function setupPill(): string {
  return `<a class="pill health health-setup" href="/genesis">${SETUP_PILL_WORDS}</a>`;
}

// A new install that has not run a scan: neutral, not a state to look at.
export const WAITING_PILL_WORDS = "Waiting for the first scan";
export function waitingPill(): string {
  return `<a class="pill health health-waiting" href="/install#health">${WAITING_PILL_WORDS}</a>`;
}

// A new install whose first full scan is running: neutral, as the wait before it.
export function startingPill(): string {
  return `<a class="pill health health-waiting" href="/runs">${escHtml(START_WORDS.pill)}</a>`;
}

export type HealthLabel = HealthState | typeof OPERATING_GAP;

export function healthPill(state: HealthLabel, check?: string): string {
  if (state === OPERATING_GAP) return `<a class="pill health health-look" href="/install#health">${escHtml(state)}</a>`;
  if (!HEALTH_STATES.includes(state)) throw new Error("not a health state");
  const href = state === STATUS_WORDS.ok ? "/install#health" : checkAnchorHref(check, "/install#health");
  return `<a class="pill health health-${HEALTH_TONE[state]}" href="${href}">${state}</a>`;
}

export interface RailState {
  readonly attack: { readonly caseId: string; readonly count: number } | null;
  /** A started Defend install that AWS refused: the foot carries the mark for the page script and the tests. */
  readonly defendAttention?: boolean;
}

export function railState(live: LiveChrome | undefined, defendAttention = false): RailState {
  const a = live?.kind === "ok" ? live.attack : null;
  return {
    attack: a == null || !CASE_ID_HEX.test(a.caseId) ? null : a,
    ...(defendAttention ? { defendAttention } : {}),
  };
}

const FOOT_LOOK: Readonly<Record<WardenState, string>> = {
  starting: "waiting",
  "not-watching": "failing",
  "alerts-reach-nobody": "failing",
  "check-install": "failing",
  unknown: "unknown",
  gaps: "look",
  working: "watching",
};

/** Warden's own state as the page or its frame says it: the same words, once more, at the foot of the menu. */
function footPill(html: string, defendAttention: boolean): string {
  const tag = /<[a-z]+ [^>]*data-verdict-label="[^"]+"[^>]*>/.exec(html)?.[0] ?? "";
  const words = /data-verdict-label="([^"]+)"/.exec(tag)?.[1] ?? "Warden: see Health";
  const state = /data-shell-state="([a-z-]+)"/.exec(tag)?.[1] ?? "";
  const look = state in FOOT_LOOK ? FOOT_LOOK[state as WardenState] : "waiting";
  return `<a class="pill health health-${look}" data-rail-status data-rail-checks${defendAttention ? " data-rail-defend-attention" : ""} href="/install#health">${words}</a>`;
}

/** The foot of the menu: an open attack on a red line of its own, then one group of words for Warden itself. */
export function railBadgeHtml(state: RailState, pill: string): string {
  const a = state.attack;
  const attack =
    a === null
      ? `<a class="pill health health-under-attack" data-rail-attack${attackLicence("active_attack")} aria-hidden="true" hidden></a>`
      : `<a class="pill health health-under-attack" data-rail-attack${attackLicence("active_attack")} href="/c/${a.caseId}">${escHtml(activeAttackWords(a.count))}</a>`;
  return `${attack}${pill}`;
}

export const FINISH_SETUP = "Finish setup: make your first signature";
const FINISH_SETUP_NEXT =
  "Warden is installed. Your first signature turns it on. Have ready: the setup words from the installation and a passkey device.";

/** The page before the first signature when the scan's results cannot be read: what is left, and the one button. */
export function finishSetupBody(): string {
  return `${pageHeader(escHtml(FINISH_SETUP))}<p>${escHtml(FINISH_SETUP_NEXT)}</p><p>${button("/genesis", "Make your first signature", "primary")}</p>`;
}

function setupBanner(): string {
  return noticeBox({
    tone: "warn",
    tag: "p",
    className: "setup-banner",
    exactClass: true,
    messageHtml: '<a href="/needs">Setup is not finished: 1 thing</a>',
  });
}

// The one banner a screen puts above its own <h1> when what it is showing is not what is true now (freshness.ts).
export function warnBanner(notices: readonly string[]): string {
  if (notices.length === 0) return "";
  return noticeBox({
    tone: "warn",
    className: "banner warn",
    exactClass: true,
    messageHtml: notices.map(escHtml).join(" "),
  });
}

export function chromeHtml(chrome: PageChrome): string {
  const aiOff =
    chrome.installedScanner === true
      ? `<span class="shell-status-note" data-ai-status="off">${escHtml(RAIL_WORDS.ai_checks_off)}</span>`
      : "";
  const help = chrome.beforeSetup === true ? "" : '<a class="help-link" href="#console-help">Help</a>';
  const signout = chrome.signOut
    ? `<form class="signout" method="post" action="/signout"><input type="hidden" name="intent" value="${escHtml(chrome.signOutIntent ?? "")}"><button type="submit">Sign out</button></form>`
    : "";
  return aiOff + help + signout;
}

const CASE_ID_HEX = /^[0-9a-f]{64}$/;

export function attackStripHtml(live: LiveChrome | undefined, ownCase: string | null = null): string {
  if (live === undefined) return "";
  const a = live.attack;
  if (live.kind === "unread") {
    return `<p class="attack-strip strip-unread" data-attack-strip role="status"><b>Could not read the agent</b><span data-attack-text>The live record did not answer; that does not mean your accounts are quiet. Open Health for the latest check.</span><a data-attack-link href="/install#health">Health</a></p>`;
  }
  if (a === null || !CASE_ID_HEX.test(a.caseId)) {
    return `<p class="attack-strip" data-attack-strip${attackLicence("active_attack")} role="status" hidden><b></b><span data-attack-text></span><a data-attack-link></a></p>`;
  }
  const more = a.count > 1 ? ` (${a.count} cases)` : "";
  // On the case's own page (or its plan) the strip is drawn hidden, so the poller can still light it for another case.
  if (a.caseId === ownCase) {
    return `<p class="attack-strip" data-attack-strip${attackLicence("active_attack")} role="status" hidden><b></b><span data-attack-text></span><a data-attack-link></a></p>`;
  }
  return `<p class="attack-strip" data-attack-strip${attackLicence("active_attack")} role="alert"><b>${CASE_STATUS_WORDS.active_attack}${escHtml(more)}</b><span data-attack-text>${quotedHtml(a.headline)}</span><a data-attack-link href="/c/${a.caseId}">Open the case</a></p>`;
}

/**
 * The strip before the first signature: a count and the way on. Nobody has proved to be the owner yet, so it holds no
 * headline and no case id. It carries none of the poller's marks, which would hide it or fill it again.
 */
function attackBeforeSignature(live: LiveChrome | undefined): string {
  if (live?.kind !== "ok" || live.attack === null) return "";
  return `<p class="attack-strip"${attackLicence("active_attack")} role="alert"><b>${escHtml(activeAttackWords(live.attack.count))}</b><a href="/genesis">${escHtml(FINISH_SETUP)}</a></p>`;
}

/** The number the page itself holds. A page that read no state falls back on the live record's own rows. */
function needsYouOf(markup: string): number | undefined {
  const said = / data-needs-you="(\d{1,6})"/.exec(markup)?.[1];
  return said === undefined ? undefined : Number(said);
}

function openFindingsOf(markup: string): number | undefined {
  const said = / data-open-findings="(\d{1,7})"/.exec(markup)?.[1];
  return said === undefined ? undefined : Number(said);
}

const countHtml = (n: number | undefined) =>
  n === undefined || n <= 0 ? "" : `<span class="count">${escHtml(String(n))}</span>`;

const ICON_PATHS: Readonly<Record<string, string>> = Object.freeze({
  now: "M2 8 9 2l7 6M4 7v9h4v-5h2v5h4V7",
  posture: "M9 2 1.8 15h14.4L9 2ZM9 7v3m0 2.5v.1",
  cases: "M2 5V3h5l2 2h7v10H2V5ZM5 9h8m-8 3h5",
  defend: "M9 2 2.5 4.5v4Q3 13 9 16q6-3 6.5-7.5v-4ZM6 9l2 2 4-4",
  runs: "M3 6a6.5 6.5 0 1 1 0 6M3 2v4h4M9 5v4l3 2",
  settings: "M2 5h3m4 0h7M2 13h7m4 0h3M5 3h4v4H5ZM9 11h4v4H9Z",
});

export function railIcon(key: string): string {
  const d = ICON_PATHS[key];
  if (d === undefined) return "";
  return `<svg class="wd-icon" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="${d}"/></svg>`;
}

function ownCaseOf(page: string): string | null {
  const m = /<body data-attack-case="([0-9a-f]{64})"/.exec(page);
  return m === null ? null : (m[1] ?? null);
}

export function fillChrome(given: string, chrome: PageChrome): string {
  let page = given;
  // The markers around the rail are always taken out; before the first signature what they held is swapped for one row.
  const from = page.indexOf(NAV_OPEN);
  const to = page.indexOf(NAV_CLOSE);
  if (from >= 0 && to > from) {
    const rail = chrome.beforeSetup === true ? SETUP_RAIL : page.slice(from + NAV_OPEN.length, to);
    const more = page.indexOf(NAV_MORE, to);
    const end = to + NAV_CLOSE.length;
    const keepMore = chrome.beforeSetup === true && more === end ? end + NAV_MORE.length : end;
    page = `${page.slice(0, from)}${rail}${page.slice(keepMore)}`;
  }
  const tabs = page.indexOf(TABS_OPEN);
  if (tabs >= 0) {
    const end = page.indexOf(TABS_CLOSE, tabs);
    if (end > tabs) {
      const held = chrome.beforeSetup === true ? "" : page.slice(tabs + TABS_OPEN.length, end);
      const keep =
        chrome.noModel === true || chrome.installedScanner === true
          ? held.replace(/<a href="\/agents"[^>]*>[^<]*(?:<span[^>]*>[^<]*<\/span>)?<\/a>/, "")
          : held;
      page = page.slice(0, tabs) + keep + page.slice(end + TABS_CLOSE.length);
    }
  }
  const pill = chrome.healthPill ?? "";
  const setup = chrome.beforeSetup === true || chrome.setupOpenSince === null ? "" : setupBanner();
  const verdictStrip =
    chrome.beforeSetup === true
      ? (chrome.stepLeftHtml ?? "")
      : page.includes('data-verdict-label="')
        ? ""
        : (chrome.verdictHtml ?? "");
  const attention = chrome.defendAttention === true;
  const badge = railBadgeHtml(
    railState(chrome.beforeSetup === true ? undefined : chrome.live, attention),
    chrome.beforeSetup === true ? pill : footPill(verdictStrip === "" ? page : verdictStrip, attention),
  );
  return (
    page
      .replace(CHROME_SLOT, () => chromeHtml(chrome))
      .replace(SETUP_SLOT, () => setup)
      .replace(LICENSE_BANNER_SLOT, () => chrome.licenseBanner ?? "")
      .replace(VERDICT_SLOT, () => verdictStrip)
      // The foot says the state. Its fold adds only what could not be read, with the way to try again.
      .replace(HEALTH_HEADLINE_SLOT, () => {
        const said =
          chrome.beforeSetup === true ? escHtml(chrome.healthHeadline ?? "") : (chrome.healthHeadlineHtml ?? "");
        return said === "" ? "" : `<div class="health-row"><span class="health-line">${said}</span></div>`;
      })
      .replace(HEALTH_SLOT, () => badge)
      .replace(HEALTH_SCAN_SLOT, () =>
        chrome.healthScanHtml === undefined
          ? ""
          : `<span class="rail-scan" data-rail-scan>${chrome.healthScanHtml.replace(/^(?:· )?(\w)/, (_, first: string) => first.toUpperCase())}</span>`,
      )
      .replace(LICENSE_SLOT, () => chrome.licensePill ?? "")
      .replace(FOOTER_SLOT, () => footerHtml(chrome.footer))
      .replace(ATTACK_SLOT, () =>
        chrome.beforeSetup === true
          ? attackBeforeSignature(chrome.live)
          : attackStripHtml(chrome.live, ownCaseOf(page)),
      )
      .replace(NEEDS_COUNT_SLOT, () =>
        countHtml(
          needsYouOf(verdictStrip === "" ? page : verdictStrip) ??
            (chrome.live?.kind === "ok" ? chrome.live.needsYou : undefined),
        ),
      )
      .replace(FINDINGS_COUNT_SLOT, () => {
        const badge = countHtml(openFindingsOf(verdictStrip === "" ? page : verdictStrip));
        return badge === "" ? "" : ` ${badge}`;
      })
      .replace(CASE_COUNT_SLOT, () => countHtml(chrome.live?.kind === "ok" ? chrome.live.openCases : undefined))
  );
}

// "+21" after the Findings count, with the words a screen reader and a pointer's title read: "and 21 found since by
// change checks, 7 critical".
function sinceBadge(since: ShellInput["findingsSince"]): string {
  if (since === undefined || since.n <= 0) return "";
  const words = HOURLY_WORDS.since_meta(String(since.n), since.critical > 0 ? String(since.critical) : null);
  return `<span class="since" title="Includes ${escHtml(words)}"><span class="sr-only">, including ${escHtml(words)}</span><span aria-hidden="true"> (${since.n} new)</span></span>`;
}

// Subpages stay beside their parent in both the reading order and the tab order. The common destinations are
// always available on desktop. A narrow screen keeps the active family as a single row of tabs.
const SHORTCUTS: Partial<Record<NavKey, readonly NavKey[]>> = {
  now: ["needs"],
  posture: ["findings"],
  settings: ["install", "health", "rules"],
};
const TABS_OPEN = "<!--warden:tabs-->";
const TABS_CLOSE = "<!--warden:/tabs-->";

function childNav(input: ShellInput, parent: RailRow, selected: boolean): string {
  if (input.active === null || input.setupOnly === true) return "";
  const key = parent.key;
  const family = key === "posture" || key === "runs" || key === "settings" ? TABS[key] : [];
  const keys = new Set<NavKey>(SHORTCUTS[key]);
  // Every page draws the same entries, so none of them moves when another page opens. Passkeys, the keeper's own, is
  // the last one and joins only while Settings is open.
  for (const [child] of family) {
    if (child !== key && (child !== "passkeys" || (selected && input.role === "keeper"))) keys.add(child);
  }
  if (selected) {
    if (input.active === "pending" || input.active === "chat" || input.active === "harden") keys.add(input.active);
  }
  if (keys.size === 0) return "";
  const current = input.active === "footprint" ? "install" : input.active === "decisions" ? "ledger" : input.active;
  const links = [...keys]
    .map((child) => {
      const tab = family.find(([k]) => k === child);
      const meta = routeMetaByKey(child);
      const href = child === "health" ? "/install/reference/health" : (tab?.[1] ?? meta?.path);
      const title = child === "health" ? RAIL_WORDS.health_link : (tab?.[2] ?? meta?.name);
      if (!href || !title) throw new Error(`no route registered for ${child}`);
      const since = child === "findings" ? sinceBadge(input.findingsSince) : "";
      const count = input.counts?.[child] ?? 0;
      const badge =
        child === "needs" && input.counts?.needs === undefined
          ? NEEDS_COUNT_SLOT
          : child === "findings" && input.counts?.findings === undefined && since === ""
            ? FINDINGS_COUNT_SLOT
            : count > 0 || since !== ""
              ? ` <span class="count">${count}${since}</span>`
              : "";
      return `<a href="${escHtml(href)}"${child === current ? ' aria-current="page"' : ""}>${escHtml(title)}${badge}</a>`;
    })
    .join("");
  const content = selected
    ? `<nav class="section-tabs" aria-label="${parent.label}">${links}</nav>`
    : `<div class="rail-shortcuts" role="group" aria-label="${parent.label}">${links}</div>`;
  const group = `<div class="rail-context">${content}</div>`;
  return key === "settings" ? `${TABS_OPEN}${group}${TABS_CLOSE}` : group;
}

function navHtml(input: ShellInput): string {
  const owner = input.active === null ? null : (RAIL_OWNER[input.active] ?? input.active);
  const rows = (group: 1 | 2) =>
    RAIL.filter((nav) => nav.group === group)
      .map((nav) => {
        const given = input.counts?.[nav.key];
        const badge = nav.key === "cases" ? (given === undefined ? CASE_COUNT_SLOT : countHtml(given)) : "";
        const children = childNav(input, nav, nav.key === owner);
        const current =
          nav.key === input.active
            ? ' aria-current="page"'
            : nav.key === owner && !children.includes('aria-current="page"')
              ? ' aria-current="true"'
              : "";
        return `<div class="nav"><span class="rail-item">${railIcon(nav.key)}<a href="${nav.href}"${current}>${nav.label}${badge}</a></span></div>${children}`;
      })
      .join("");
  const g1 = `<span class="nav-group-label">${escHtml(RAIL_WORDS.group_monitor)}</span>`;
  const g2 = `<span class="nav-group-label">${escHtml(RAIL_WORDS.group_system)}</span>`;
  return `${NAV_OPEN}${g1}${rows(1)}<div class="nav-rule"></div>${g2}${rows(2)}${NAV_CLOSE}`;
}

// Before the first signature every other row leads to an empty page: the rail is one row until the ledger has a genesis.
// The server marks the request (PageChrome.beforeSetup) and fillChrome swaps the markers' contents for it.
const NAV_OPEN = "<!--warden:nav-->";
const NAV_CLOSE = "<!--warden:/nav-->";
export const SETUP_RAIL_LABEL = "Set up Warden";
const SETUP_RAIL = `<div class="nav"><a href="/genesis" aria-current="page">${SETUP_RAIL_LABEL}</a></div>`;

export const PHONE_ROWS: readonly string[] = Object.freeze(["/", "/posture", "/cases"]);

// Under 720px the rail is one row; More opens the rest. Without script the link still works: it targets the rail, and
// the rail's :target rule opens it.
const NAV_MORE =
  '<a class="nav-more" href="#main-nav" aria-controls="main-nav" aria-expanded="false" aria-hidden="true" tabindex="-1">More</a>';

// Same monochrome mark and Inter wordmark as the site header.
export const MARK = `<svg class="mark" viewBox="0 0 64 64" width="28" height="28" aria-hidden="true" focusable="false"><path fill-rule="evenodd" d="${KIT_MARK.mono}"/></svg>`;
export const WORDMARK = '<span class="wordmark">Warden</span>';

export function pageHeader(titleHtml: string, contentHtml = "", className = ""): string {
  return `<header class="page-head${className === "" ? "" : ` ${escHtml(className)}`}"><h1>${titleHtml}</h1>${contentHtml}</header>`;
}

export function button(href: string, label: string, style: "primary" | "secondary" | "quiet" = "secondary"): string {
  return `<a class="${style === "quiet" ? "quiet-link" : `button ${style}`}" href="${escHtml(href)}">${escHtml(label)}</a>`;
}

/** Splits prose into sentences for readable length and progressive disclosure. */
export function splitSentences(text: string): string[] {
  return text
    .replace(/\s+/g, " ")
    .trim()
    .split(/(?<=[.!?])\s+(?=[A-Z0-9‹"'])/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Renders prose of three sentences or fewer as one paragraph; longer blocks become a concise lead with the remaining
 * sentences verbatim inside a closed disclosure.
 */
export function discloseSentences(
  text: string,
  summary: string,
  opts?: { readonly className?: string; readonly leadCount?: number; readonly attr?: string },
): string {
  const trimmed = text.trim();
  if (trimmed === "") return "";
  const sentences = splitSentences(trimmed);
  const cls = opts?.className ? ` class="${escHtml(opts.className)}"` : "";
  const attr = opts?.attr ? ` ${opts.attr}` : "";
  if (sentences.length <= 3) return `<p${cls}${attr}>${escHtml(trimmed)}</p>`;
  const take = Math.max(1, Math.min(opts?.leadCount ?? 2, sentences.length - 1));
  const lead = sentences.slice(0, take).join(" ");
  const rest = sentences.slice(take).join(" ");
  return `<p${cls}${attr}>${escHtml(lead)}</p><details class="fold"><summary>${escHtml(summary)}</summary><p${cls}>${escHtml(rest)}</p></details>`;
}

/**
 * Splits long inline prose (such as a list item) into a short lead plus a closed disclosure holding the remaining
 * sentences verbatim.
 */
export function discloseInline(text: string, summary: string, leadCount = 2): string {
  const trimmed = text.trim();
  const sentences = splitSentences(trimmed);
  if (sentences.length <= 3) return escHtml(trimmed);
  const take = Math.max(1, Math.min(leadCount, sentences.length - 1));
  const lead = sentences.slice(0, take).join(" ");
  const rest = sentences.slice(take).join(" ");
  return `${escHtml(lead)}<details class="fold"><summary>${escHtml(summary)}</summary><p>${escHtml(rest)}</p></details>`;
}

function watchStrip(watch: readonly WatchTick[] | undefined): string {
  const runs = (watch ?? []).filter((tick) => tick.state !== "running" && WATCH_STATES.includes(tick.state));
  if (runs.length < 7) return "";
  const ticks = runs
    .slice(-WATCH_STRIP_LENGTH)
    .map(
      (tick) =>
        `<li class="tick tick-${tick.state}" aria-label="${escHtml(tick.label)}" title="${escHtml(tick.label)}"></li>`,
    )
    .join("");
  return `<p class="watch-label" id="watch-runs">${escHtml(RAIL_WORDS.runs_label)}</p><ol class="watch-strip" aria-labelledby="watch-runs">${ticks}</ol>`;
}

export function glossaryHtml(): string {
  const rows = SHELL_GLOSSARY.map(
    (g) =>
      `<p data-term="${escHtml(g.id)}"><b>${quotedHtml(g.term)}${g.continues === true ? "" : ":"}</b> ${escHtml(g.means)}</p>`,
  ).join("");
  return `<span id="console-help"></span><details class="glossary"><summary>Help</summary>${rows}</details>`;
}

/** Pre-sign-in milestone notice for console standalone and setup headers, shared with setup and Cognito mail. */
export function signInMilestoneHtml(milestone: SignInMilestone = "pre_sign_in"): string {
  return `<p class="muted" data-signin-milestone="${escHtml(milestone)}">${escHtml(signInReadyWords(milestone))}</p>`;
}

function noscriptRefresh(seconds: number | undefined): string {
  if (seconds === undefined || !Number.isInteger(seconds) || seconds < 5 || seconds > 3600) return "";
  return `<noscript><meta http-equiv="refresh" content="${seconds}"></noscript>`;
}

/** Health is a section of Install, and a page of its own under it (pages/install.ts), never a tab. */
const HEALTH_SECTION = /<section class="install-section[^"]*" id="health"|<h1 id="health">/;

const FOOTER_SLOT = "<!--warden:footer-->";

/** The build and record ids behind a page, in one fold for support: never a line of ids at its foot. */
function footerHtml(f: ShellFooter | undefined): string {
  if (f === undefined) return "";
  return `<footer class="prov"><details class="fold support-fold" data-support-fold><summary>Data sources</summary><p class="support-code"><code>image ${escHtml(f.image)} · rules ${escHtml(f.rules)} · policy ${escHtml(f.policy)}</code> <button type="button" data-copy>Copy</button></p></details></footer>`;
}

const TITLE_END = " · Warden AI</title>";

export function installedPageTitle(page: string): string {
  return page.replace(TITLE_END, " · Warden</title>");
}

export function shell(input: ShellInput): string {
  // The role, at the foot of the rail with the other ambient state, in plain words: whether this person approves
  // changes or reads.
  // The default id is the product's own name: the header chip is dropped for it below, and so is this line.
  const installId =
    input.instance.toLowerCase() === PRIMARY_INSTANCE_ID
      ? ""
      : `<span class="install-id">Install <b class="mono">${escHtml(input.instance)}</b></span>`;
  const who = `<span class="who">${escHtml(ROLE_WORDS[input.role])}</span>`;
  // One group of words at the foot: Warden's own state. The scan times, the run strip, the licence and the role sit in
  // its fold.
  const line = `<summary class="rail-line" aria-label="Show account status"></summary>`;
  const hourlyGap =
    input.status?.hourlyFailure === undefined
      ? ""
      : `<span class="warn" data-live="hourly_failure">${escHtml(input.status.hourlyFailure)}</span>`;
  const more =
    input.status === undefined
      ? `${HEALTH_HEADLINE_SLOT}${HEALTH_SCAN_SLOT}${LICENSE_SLOT}${installId}${who}`
      : `${HEALTH_HEADLINE_SLOT}${hourlyGap}${HEALTH_SCAN_SLOT}<span class="next-scan">Next full scan <b data-live="next_run">${escHtml(input.status.nextRun)}</b></span><span class="running" data-live="running">${escHtml(input.status.running)}</span>${watchStrip(input.watch)}${LICENSE_SLOT}${installId}${who}`;
  const status = `<div class="sidebar-foot"><span class="rail-badge"${input.status === undefined ? "" : ' role="status"'}>${HEALTH_SLOT}</span><details class="rail-state">${line}<div class="rail-more">${more}</div></details></div>`;
  const flash =
    input.flash === undefined
      ? ""
      : noticeBox({
          tone: input.flash.kind === "error" ? "bad" : "info",
          className: `flash ${input.flash.kind}`,
          messageHtml: escHtml(input.flash.text),
        });
  // Runs and Health are where someone checks what a page was built from: elsewhere it is noise. Health's page has no
  // board of its own, so the server fills its slot.
  const footer = HEALTH_SECTION.test(input.body)
    ? input.footer === undefined
      ? FOOTER_SLOT
      : footerHtml(input.footer)
    : input.active === "runs"
      ? footerHtml(input.footer)
      : "";
  // The instance chip is dropped on the default instance: there it says nothing the header does not, and while the
  // default id is the product's own name the header read "Warden wardensec", which looks like a typo.
  const instanceChip =
    input.instance.toLowerCase() === PRIMARY_INSTANCE_ID
      ? ""
      : `<small title="${escHtml(`Install ${input.instance}`)}">${escHtml(input.instance)}</small>`;
  const renewScript = input.body.includes("data-bulk-renew") ? `\n${RENEW_JS}` : "";
  const chatScript = /data-chat=|data-plan=/.test(input.body) ? `\n${CHAT_JS}` : "";
  const label =
    input.demoLabel === undefined || input.demoLabel === null || input.demoLabel === ""
      ? ""
      : `<span class="pill demo-tag">${escHtml(input.demoLabel)}</span>`;
  // A crumb that only repeats the selected tab is the phone's second "Home": the narrow header drops it (css-first.ts).
  const tab =
    input.active === null
      ? undefined
      : [
          ...RAIL.map((row) => [row.key, row.label] as const),
          ...Object.values(TABS)
            .flat()
            .map(([k, , t]) => [k, t] as const),
        ].some(([k, t]) => k === input.active && t === input.title);
  // A phone cuts a long crumb: its title has all of it.
  const whole =
    input.crumb === undefined
      ? ""
      : ` title="${input.crumb
          .replace(/<[^>]*>/g, " ")
          .replace(/\s+/g, " ")
          .trim()}"`;
  const crumb = `<span class="crumb${input.crumb === undefined && tab === true ? " crumb-tab" : ""}"${whole}>${input.crumb ?? escHtml(input.title)}</span>${label}`;
  const own =
    input.attackCaseId !== undefined && /^[0-9a-f]{64}$/.test(input.attackCaseId)
      ? ` data-attack-case="${input.attackCaseId}"`
      : "";
  const headRight = input.headRight ?? "";
  const flush = input.flush === true ? " flush" : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">${firstPaintHead(input.nonce)}${themeHead(input.nonce)}<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${escHtml(input.title)}${TITLE_END}${FAVICON_LINK}${STYLE_LINK}${noscriptRefresh(input.refreshSeconds)}</head><body${own}>${TEST_BUILD_BANNER}<a class="skip" href="#main">Skip to the content</a><div class="app"><div class="rail-dock"><nav class="sidebar" id="main-nav" aria-label="Main"><div class="sidebar-brand">${MARK}${WORDMARK}${instanceChip}</div>${navHtml(input)}${NAV_MORE}${input.setupOnly === true ? "" : status}</nav></div><div class="content"><header class="pagehead">${crumb}<span class="head-right">${headRight}${CHROME_SLOT}</span>${THEME_TOGGLE_HTML}</header>${input.attackStrip === false ? "" : ATTACK_SLOT}${SETUP_SLOT}<main id="main" tabindex="-1" class="body${flush}">${LICENSE_BANNER_SLOT}${input.setupOnly === true ? "" : VERDICT_SLOT}${flash}${input.body}</main>${input.setupOnly === true ? "" : glossaryHtml()}${footer}</div></div><script nonce="${input.nonce}">${LIVE_POLL_JS}
${CONSOLE_JS}${chatScript}${renewScript}</script></body></html>`;
}

// The answers the console gives before it knows who is asking (401 and 503): the shell's stylesheet and one card, and
// no navigation — nothing here may imply a session that does not exist.
export function noticePage(nonce: string, status: number, title: string, lines: readonly string[]): ConsoleResponse {
  const body = lines.map((line) => `<p>${escHtml(line)}</p>`).join("");
  return standalonePage(nonce, status, title, body);
}

export function standalonePage(nonce: string, status: number, title: string, body: string): ConsoleResponse {
  return html(
    status,
    `<!doctype html><html lang="en"><head><meta charset="utf-8">${firstPaintHead(nonce)}${themeHead(nonce)}<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${escHtml(title)}${TITLE_END}${FAVICON_LINK}${STYLE_LINK}</head><body><header class="theme-bar">${THEME_TOGGLE_HTML}</header><main><h1>${escHtml(title)}</h1>${body}</main></body></html>`,
  );
}

export function standaloneErrorPage(
  nonce: string,
  status: number,
  title: string,
  cause: string,
  back: { readonly href: string; readonly label: string } = { href: "/", label: "Back to Home" },
): ConsoleResponse {
  const card = errorCard({ status, title, cause, back });
  return html(
    status,
    `<!doctype html><html lang="en"><head><meta charset="utf-8">${firstPaintHead(nonce)}${themeHead(nonce)}<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${escHtml(title)}${TITLE_END}${FAVICON_LINK}${STYLE_LINK}</head><body><header class="theme-bar">${THEME_TOGGLE_HTML}</header><main>${card}</main></body></html>`,
  );
}

/** The one 404 an address with no page gets, with two ways on. */
export function notFoundPage(
  ctx: Pick<RequestContext, "nonce" | "deps" | "role"> & { standalone?: boolean },
): ConsoleResponse {
  const page = messagePage(ctx, 404, "Page not found.", "The link may be old or mistyped.", {
    href: "/",
    label: "Home",
  });
  return {
    ...page,
    body: page.body.replace(
      '<p class="error-back"><a href="/">Home</a></p>',
      '<p class="error-back"><a href="/">Home</a><a href="/findings">Findings</a></p>',
    ),
  };
}

/** One step of signing in, outside the shell: a centred card under the logo, with what happens next and one action. */
export function signInCardPage(
  nonce: string,
  title: string,
  lines: readonly string[],
  action: { readonly href: string; readonly label: string },
): ConsoleResponse {
  const text = lines.map((line) => `<p>${escHtml(line)}</p>`).join("");
  return html(
    200,
    `<!doctype html><html lang="en"><head><meta charset="utf-8">${firstPaintHead(nonce)}${themeHead(nonce)}<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${escHtml(title)}${TITLE_END}${FAVICON_LINK}${STYLE_LINK}</head><body><header class="theme-bar">${THEME_TOGGLE_HTML}</header><main class="signin-page"><div class="sidebar-brand">${MARK}${WORDMARK}</div><div class="card signin-card"><h1>${escHtml(title)}</h1>${text}<p class="button-row"><a class="button primary" href="${escHtml(action.href)}">${escHtml(action.label)}</a></p></div></main></body></html>`,
  );
}

export function backOf(
  ctx: Pick<RequestContext, "deps"> & { readonly req: { readonly headers: IncomingHttpHeaders } },
): { href: string; label: string } {
  const host = ctx.deps.config.config.console.hostname;
  const raw = ctx.req.headers.referer;
  const ref = typeof raw === "string" ? raw : undefined;
  if (host !== undefined && host !== null && ref !== undefined) {
    try {
      const u = new URL(ref);
      if (u.protocol === "https:" && u.hostname.toLowerCase() === host.toLowerCase()) {
        const href = `${u.pathname}${u.search}`;
        if (href !== "/" && isSameOriginPath(href)) return backTargetFor(href);
      }
    } catch {
      // not a URL: Home
    }
  }
  return { href: "/", label: "Back to Home" };
}

export function messagePage(
  ctx: Pick<RequestContext, "nonce" | "deps" | "role"> & { standalone?: boolean },
  status: number,
  title: string,
  text: string,
  back: { href: string; label: string } = { href: "/", label: "Back to Home" },
  next?: TerminalCommand | TerminalGroup,
): ConsoleResponse {
  const command = next === undefined ? undefined : "actions" in next ? terminalGroup(next) : terminalCommand(next);
  if (ctx.standalone) return standaloneErrorPage(ctx.nonce, status, title, text, back);
  const body = errorCard({
    status,
    title,
    cause: text,
    back,
    ...(command === undefined ? {} : { commandHtml: command }),
  });
  return html(
    status,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: activeNavForPath(back.href),
      body,
    }),
  );
}
