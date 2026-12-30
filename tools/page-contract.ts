import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ALICE, consoleHarness, HOST, NOW } from "../src/console/__fixtures__/signing.js";
import { SignOutcomes } from "../src/console/authority/decide.js";
import type { LiveSnapshot } from "../src/console/model/cases.js";
import { K1, Ledger, run } from "../src/console/pages/__fixtures__/authority.js";
import { handleConsoleRequest } from "../src/console/server.js";
import type { AuthorityConsoleDeps, ConsoleDeps } from "../src/console/types.js";
import { OWN_ALARMS } from "../src/run/self.js";
import { type CfnValue, parseTemplate } from "./cfn.js";
import { freshConsole } from "./console-fresh.js";
import { ECS, type LocalConsole, localConsole } from "./console-local.js";

// The page contract: what every console page holds, read as a person reads the page. Each check takes a page and
// answers with the problems it found, in words. page-contract.test.ts runs them on every page in seven states, and
// word-list.test.ts reads the words of the same pages. The numbers are the rules of the design contract.

// ---- a page, as a person sees it ----

export interface El {
  readonly tag: string;
  readonly attrs: ReadonlyMap<string, string>;
  readonly parent: El | null;
  readonly children: (El | string)[];
}

const VOID = new Set("area base br col embed hr img input link meta source track wbr".split(" "));
const INLINE = new Set(
  "a abbr b bdi cite code em i kbd label mark small span strong sub sup time tspan var wbr".split(" "),
);
const NEVER_SHOWN = new Set("head title script style template noscript".split(" "));
const CODE_TAGS = new Set("code pre kbd samp".split(" "));
/** What css.ts draws for a screen reader, on a phone or on request, never when a page opens. */
const HIDDEN_CLASS =
  /(?:^|\s)(?:sr-only|nm-q|vh|visually-hidden|peek|panel-hint|nav-more|nav-group-label|beat)(?:\s|$)/;

const ENTITIES: Readonly<Record<string, string>> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const decode = (s: string): string =>
  s.replace(/&(?:#x([0-9a-f]+)|#(\d+)|([a-z]+));/gi, (all, hex?: string, dec?: string, name?: string) =>
    name === undefined
      ? String.fromCodePoint(Number.parseInt(hex ?? dec ?? "", hex ? 16 : 10))
      : (ENTITIES[name] ?? all),
  );

const ATTRS = `((?:"[^"]*"|'[^']*'|[^>"'])*)`;
const TOKEN = new RegExp(
  String.raw`<!--[\s\S]*?-->|<![^>]*>|<(script|style|textarea|title|template|noscript)\b${ATTRS}>([\s\S]*?)</\1\s*>|<(/?)([a-z][a-z0-9-]*)${ATTRS}>|([^<]+|<)`,
  "gi",
);
const ATTR = /([^\s=/"'>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;

const attrsOf = (text: string): ReadonlyMap<string, string> =>
  new Map([...text.matchAll(ATTR)].map((m) => [(m[1] ?? "").toLowerCase(), decode(m[2] ?? m[3] ?? m[4] ?? "")]));

/** The console writes plain server-made HTML, so this small reader is enough: no browser and no new package. */
export function parsePage(html: string): El {
  const page: El = { tag: "#page", attrs: new Map(), parent: null, children: [] };
  let at = page;
  const add = (tag: string, attrs = ""): El => {
    const el: El = { tag: tag.toLowerCase(), attrs: attrsOf(attrs), parent: at, children: [] };
    at.children.push(el);
    return el;
  };
  for (const [, raw, rawAttrs, rawText, close, tag, attrs, text] of html.matchAll(TOKEN)) {
    if (raw !== undefined) add(raw, rawAttrs).children.push(rawText ?? "");
    else if (text !== undefined) at.children.push(text);
    else if (tag !== undefined && close === "/") {
      let open: El | null = at;
      while (open !== null && open.tag !== tag.toLowerCase()) open = open.parent;
      at = open?.parent ?? at;
    } else if (tag !== undefined) {
      const el = add(tag, attrs);
      if (!VOID.has(el.tag) && !/\/\s*$/.test(attrs ?? "")) at = el;
    }
  }
  return page;
}

const attr = (el: El, name: string): string => el.attrs.get(name) ?? "";
const isHidden = (el: El): boolean =>
  NEVER_SHOWN.has(el.tag) ||
  el.attrs.has("hidden") ||
  attr(el, "aria-hidden") === "true" ||
  attr(el, "type") === "hidden" ||
  HIDDEN_CLASS.test(attr(el, "class")) ||
  (el.tag === "dialog" && !el.attrs.has("open"));

type Seen = { readonly el: El; readonly text?: string };
/** What to read: the page as it opens, where a closed fold shows its title alone; the folds too; or all but code. */
type Reach = "open" | "folds" | "words";

function* seen(el: El, reach: Reach = "open"): Generator<Seen> {
  if (isHidden(el) || (reach === "words" && CODE_TAGS.has(el.tag))) return;
  yield { el };
  const closed = el.tag === "details" && reach === "open" && !el.attrs.has("open");
  for (const child of el.children) {
    if (typeof child === "string") {
      if (!closed) yield { el, text: child };
    } else if (!closed || child.tag === "summary") yield* seen(child, reach);
  }
}

const tidy = (s: string): string =>
  decode(s)
    .replace(/\s+/g, " ")
    .replace(/ ([.,:;!?)\]])/g, "$1")
    .replace(/([([]) /g, "$1")
    .trim();

export function textOf(el: El, reach: Reach = "open"): string {
  let out = "";
  let last: El | null = null;
  for (const s of seen(el, reach)) {
    if (s.text === undefined) continue;
    out += s.el === last ? s.text : ` ${s.text}`;
    last = s.el;
  }
  return tidy(out);
}

function up(el: El, is: (el: El) => boolean): El | null {
  for (let at: El | null = el; at !== null; at = at.parent) if (is(at)) return at;
  return null;
}
const blockOf = (el: El): El => up(el, (e) => !INLINE.has(e.tag)) ?? el;

export interface Line {
  /** The block the line stands in. */
  readonly el: El;
  readonly text: string;
}

export function linesOf(el: El, reach: Reach = "open"): Line[] {
  const lines: { el: El; text: string; last: El }[] = [];
  let fresh = true;
  for (const s of seen(el, reach)) {
    if (s.text === undefined) {
      if (!INLINE.has(s.el.tag)) fresh = true;
      continue;
    }
    const block = blockOf(s.el);
    const top = lines.at(-1);
    if (fresh || top === undefined || top.el !== block) lines.push({ el: block, text: s.text, last: s.el });
    else {
      top.text += top.last === s.el ? s.text : ` ${s.text}`;
      top.last = s.el;
    }
    fresh = false;
  }
  return lines.map((l) => ({ el: l.el, text: tidy(l.text) })).filter((l) => l.text !== "");
}

export const wordsOf = (s: string): readonly string[] => s.match(/[A-Za-z0-9][A-Za-z0-9'’-]*/g) ?? [];

export const shown = (el: El, is: (el: El) => boolean, reach: Reach = "open"): El[] =>
  [...seen(el, reach)].filter((s) => s.text === undefined && is(s.el)).map((s) => s.el);
export const inside = (el: El, is: (el: El) => boolean): boolean => up(el, is) !== null;

/** What a page says for itself, without the frame around it. A bare page is all its own. */
export const mainOf = (page: El): El => shown(page, (e) => e.tag === "main")[0] ?? page;
/** The folds a line stands in, as an end of a sentence: ' in the fold "Details for support"'. */
export function place(line: Line): string {
  let at = "";
  for (let el: El | null = line.el; el !== null; el = el.parent) {
    const summary = el.tag === "details" ? shown(el, (e) => e.tag === "summary")[0] : undefined;
    const title = summary === undefined ? "" : textOf(summary);
    if (title !== "") at += ` in the fold ${quote(title, 50)}`;
  }
  return at;
}
const isRow = (el: El): boolean => /^(?:li|tr|article)$/.test(el.tag) || attr(el, "role") === "row";
const rowOf = (el: El): El => up(el, isRow) ?? blockOf(el);
const isAct = (el: El): boolean =>
  ((el.tag === "a" && attr(el, "href") !== "") ||
    el.tag === "button" ||
    (el.tag === "input" && /^(?:submit|button)$/.test(attr(el, "type")))) &&
  !el.attrs.has("disabled");

function wordsBefore(root: El, el: El): number {
  let text = "";
  for (const s of seen(root)) {
    if (s.el === el) break;
    if (s.text !== undefined) text += ` ${s.text}`;
  }
  return wordsOf(tidy(text)).length;
}

const quote = (s: string, max = 90): string => `"${s.length > max ? `${s.slice(0, max - 3)}...` : s}"`;

// ---- findings, as rows ----

const FINDING_HREF = /^\/f\/([^/?#]+)/;
const findingId = (a: El): string => FINDING_HREF.exec(attr(a, "href"))?.[1] ?? "";
const findingLinks = (el: El): El[] => shown(el, (e) => e.tag === "a" && findingId(e) !== "");

const LABELS = /^(?:(?:critical|high|medium|low|info|new)\b[\s:·]*)+/i;
/** "press-kit: anyone on the internet can read this bucket." names the bucket. A hidden name is no name. */
const NAME = /^(?!.*\bhidden names?:)(.{1,160}?): \S/;
const nameIn = (row: string): string | null => NAME.exec(row.replace(LABELS, ""))?.[1] ?? null;

/** Rule 1. Home answers "what is wrong in my account" first: a problem with its name, within the first 40 words. */
export function firstProblem(home: string, limit = 40): string[] {
  const main = mainOf(parsePage(home));
  const rows = findingLinks(main).map(rowOf);
  const first = rows[0];
  if (first === undefined) return ["Home links to no finding"];
  const named = rows.find((r) => nameIn(textOf(r)) !== null);
  if (named === undefined)
    return [
      `no problem has a name; the first one, ${quote(textOf(first))}, comes after ${wordsBefore(main, first)} words`,
    ];
  const text = textOf(named);
  const before = wordsBefore(main, named) + wordsOf(LABELS.exec(text)?.[0] ?? "").length;
  return before < limit ? [] : [`the first named problem, ${quote(text)}, comes after ${before} words`];
}

// ---- the state of Warden ----

export const WARDEN_STATES = [
  "starting",
  "not-watching",
  "alerts-reach-nobody",
  "check-install",
  "unknown",
  "gaps",
  "working",
] as const;
const RED: ReadonlySet<string> = new Set(["not-watching", "alerts-reach-nobody", "check-install"]);
const STATE_LINE =
  /^(?:Warden is (?:working|starting|watching, but)|Warden stopped reading live events|Warden cannot tell if it is working|Check your Warden install|The last full scan did not finish)/;
/** The words of the places that told a state on every page: the head, the strip above each title and the menu foot. */
const STATE_TALK =
  /\bHealth (?:OK|Failing|Attention|Not checked|Cannot tell)\b|\bNeeds attention\b|\bAction needed\b|\bAI checks off\b|^Self checks? · \d/;

const marks = (el: El, name: string, reach: Reach = "open"): El[] => shown(el, (e) => e.attrs.has(name), reach);
const isAlert = (el: El): boolean => el.attrs.has("data-warden-alert");

const stateTalk = (el: El): string[] =>
  linesOf(el)
    .filter((l) => STATE_TALK.test(l.text) && !inside(l.el, isAlert))
    .map((l) => STATE_TALK.exec(l.text.slice(0, 200))?.[0].replace(/^Action needed$/, l.text.slice(0, 120)) ?? "");

/** What Home says about Warden: its mark, or without one every place that talks about a state. */
export function statesOf(home: string): string[] {
  const page = parsePage(home);
  const mark = marks(mainOf(page), "data-warden-state")[0];
  return mark === undefined ? stateTalk(page) : [attr(mark, "data-warden-state")];
}

function foot(page: El): string[] {
  const says = (el: El): boolean => /^Warden: \S/.test(textOf(el, "folds"));
  const nav = shown(page, (e) => e.tag === "nav", "folds");
  const said = nav
    .flatMap((n) => shown(n, says, "folds"))
    .filter((e) => shown(e, (x) => x !== e && says(x), "folds").length === 0);
  const mark = marks(page, "data-rail-checks", "folds").filter(says);
  if (said.length === 1 && mark.length === 1) return [];
  return [`${said.length} texts in the menu foot begin with "Warden: ", ${mark.length} with the mark data-rail-checks`];
}

/** Rule 2. Home says the state of Warden in one line, and the menu foot in one word. */
export function stateOnHome(home: string): string[] {
  const page = parsePage(home);
  const lines = marks(mainOf(page), "data-warden-state");
  const problems = foot(page);
  if (lines.length !== 1) problems.unshift(`Home has ${lines.length} lines with the mark data-warden-state`);
  for (const line of lines) {
    const state = attr(line, "data-warden-state");
    if (!WARDEN_STATES.some((s) => s === state)) problems.push(`${quote(state)} is not a state of Warden`);
    if (!STATE_LINE.test(textOf(line))) problems.push(`the state line does not say the state: ${quote(textOf(line))}`);
  }
  return problems;
}

/** Rule 2. Any other page says nothing about the state of Warden, but for the red box while the state is red. */
export function stateElsewhere(html: string, state: string): string[] {
  const page = parsePage(html);
  const own = linesOf(mainOf(page)).filter(
    (l) => !inside(l.el, isAlert) && (STATE_LINE.test(l.text) || inside(l.el, (e) => e.attrs.has("data-warden-state"))),
  );
  const alerts = RED.has(state) ? [] : marks(page, "data-warden-alert");
  return [
    ...foot(page),
    ...own.map((l) => `the page tells the state of Warden: ${quote(l.text)}`),
    ...alerts.map((a) => `a red box while the state is ${state || "not known"}: ${quote(textOf(a))}`),
  ];
}

/** Rule 2. No page tells a state in a third place: the head, a strip above the title, a count of self checks. */
export const stateAgain = (html: string): string[] =>
  stateTalk(parsePage(html)).map((s) => `the page tells a state here too: ${quote(s)}`);

/** The alarms that can mean that someone else changed Warden. Only these may change the state by ringing. */
export const TAMPER_ALARMS: ReadonlySet<string> = new Set([
  "wardensec-unexpected-write",
  "wardensec-self-critical-new",
  "wardensec-authority-alarm",
] satisfies (typeof OWN_ALARMS)[number][]);

/** Rule 3. An alarm that rings while the facts are good changes nothing. */
export function falseAlarm(alarm: string, quiet: string, ringing: string): string[] {
  const [before, after] = [statesOf(quiet), statesOf(ringing)];
  if (before.join() === after.join() || TAMPER_ALARMS.has(alarm)) return [];
  const only = (says: string[], not: string[]): string =>
    says.flatMap((s) => (not.includes(s) ? [] : [quote(s, 130)])).join(", ") || "nothing";
  return [`Home changes from ${only(before, after)} to ${only(after, before)}`];
}

// ---- a way on ----

/** Rule 7. A page has a link or a button. Its title and the red box do not count. `none`: setup runs, nothing to do. */
export function wayOn(html: string, none = false): string[] {
  const acts = shown(mainOf(parsePage(html)), isAct).filter((a) => !inside(a, isAlert));
  const [title] = acts;
  if (title === undefined) return none ? [] : ["the page has no link and no button"];
  const only = acts.every((a) => inside(a, (e) => e.tag === "h1"));
  return only ? [`the title is the only link: ${quote(textOf(title))}`] : [];
}

/** Rule 7. Before the first signature a page has one main button. While setup runs it has none. */
export function mainButton(html: string, want: 0 | 1): string[] {
  const main = shown(mainOf(parsePage(html)), (e) => isAct(e) && /(?:^|\s)primary(?:\s|$)/.test(attr(e, "class")));
  const names = main.length === 0 ? "" : `: ${main.map((b) => quote(textOf(b))).join(", ")}`;
  return main.length === want ? [] : [`main buttons: ${main.length}, not ${want}${names}`];
}

// ---- rows with a name ----

const NO_NAME = /\bwithheld\b|(?<![\w:.])\+ ?\d+\b|\baccount[ -]wide\b(?! block)/gi;
/** A check's code, a hash and the words that only sort a row. What is left is its name, or nothing. */
const CODE = /\b[A-Z]-\d{3}[a-z]?\b|\b[0-9a-f]{12,64}\b/g;
const SORTING =
  /\b(?:critical|high|medium|low|info|new|open|unresolved|confirmed|failing|look|not checked|cannot tell|global|baseline)\b/gi;

/** Rule 4. A row names a thing: never "withheld", "+8 more", "Account-wide" or a bare code. */
export function namelessRows(html: string): string[] {
  const main = mainOf(parsePage(html));
  const bare = shown(main, isRow).filter((row) => {
    const text = textOf(row).replace(/^\/?f\//, "");
    const ids = findingLinks(row).map(findingId);
    const left = ids.reduce((s, id) => s.replaceAll(id, " "), text).replace(CODE, " ");
    return left !== text && !/[A-Za-z]{2}/.test(left.replace(SORTING, " "));
  });
  return [
    ...linesOf(main).flatMap((l) => [...l.text.matchAll(NO_NAME)].map((m) => `${quote(m[0])} in ${quote(l.text)}`)),
    ...bare.map((row) => `a row with a code for a name: ${quote(textOf(row))}`),
  ];
}

const sentence = (s: string): string => s.replace(LABELS, "").replace(/[.\s]+$/, "");

/** Rule 4. A finding is said in one sentence: the title of its own page stands in every list that links to it. */
export function sameSentence(finding: Pick<Page, "url" | "html">, list: Pick<Page, "url" | "html">): string[] {
  const id = FINDING_HREF.exec(finding.url)?.[1];
  const h1 = shown(mainOf(parsePage(finding.html)), (e) => e.tag === "h1")[0];
  if (h1 === undefined) return [`${finding.url} has no title`];
  const title = sentence(textOf(h1));
  const rows = findingLinks(mainOf(parsePage(list.html))).filter((a) => findingId(a) === id);
  const texts = rows.map((a) => textOf(rowOf(a)));
  if (texts.length === 0 || texts.some((t) => t.includes(title))) return [];
  return [`one finding is ${quote(title)} on its own page and ${quote(texts[0] ?? "")} on ${list.url}`];
}

const AWS_CONSOLE = /^https:\/\/[\w.-]*\bconsole\.[\w.-]+(?=\/)/;
/** The end of an address that opens a start page or a list: /console/home, /ecs/v2/clusters, #LoadBalancers: */
const NO_THING = /(?:\/(?:home|buckets|clusters|repositories|listsecrets|user-pools)|#\/?\w+:?)$/;

/** Rule 4. A link to AWS opens the thing itself, never a start page or a list. */
export const lostAwsLinks = (html: string): string[] =>
  shown(mainOf(parsePage(html)), (e) => e.tag === "a" && AWS_CONSOLE.test(attr(e, "href")), "folds").flatMap((a) => {
    const to = attr(a, "href")
      .replace(AWS_CONSOLE, "")
      .replace(/([?&])region=[\w-]*&?/, "$1")
      .replace(/[?&](?=#|$)/, "");
    return NO_THING.test(to) ? [`the link ${quote(textOf(a, "folds"))} names no thing: it opens ${to} in AWS`] : [];
  });

// ---- honest numbers ----

const numberIn = (s: string): number | null => {
  const m = /(?<![\w.:/-])\d[\d,]*(?![\w:/-]|\.\d)/.exec(s);
  return m === null ? null : Number(m[0].replaceAll(",", ""));
};
const outerRows = (el: El): El[] =>
  shown(el, isRow, "folds").filter((r) => r.parent === null || !inside(r.parent, isRow));
const fromGuardDuty = (row: El): boolean => /\bGuardDuty says\b|\bfrom GuardDuty\b/i.test(textOf(row));
const SEE_ALL = /\bsee all (\d[\d,]*) critical problems?\b/i;

/** The link below "Fix these first" to the whole list, when Home shows only the first ten. */
export function seeAllHref(home: string): string | null {
  const link = shown(mainOf(parsePage(home)), (e) => e.tag === "a" && SEE_ALL.test(textOf(e)))[0];
  return link === undefined ? null : attr(link, "href");
}

/** Rule 4. The number in Home's title is the number of rows below it, or of the page that "See all" opens. */
export function honestTitle(home: string, opened: string | null): string[] {
  const main = mainOf(parsePage(home));
  const title = textOf(shown(main, (e) => e.tag === "h1")[0] ?? main);
  const n = numberIn(title);
  if (n === null) return [];
  const mark = shown(main, (e) => attr(e, "id") === "fix-first")[0];
  if (mark === undefined) return [`${quote(title)} has no list "Fix these first" (id fix-first) below it`];
  const list = /^h[1-6]$/.test(mark.tag) ? (mark.parent ?? mark) : mark;
  const rows = outerRows(list).filter((r) => findingLinks(r).length > 0 && !fromGuardDuty(r)).length;
  const all = SEE_ALL.exec(textOf(list))?.[1] ?? SEE_ALL.exec(textOf(main))?.[1];
  if (all === undefined) return rows === n ? [] : [`${quote(title)} has ${rows} rows below it`];
  const said = Number(all.replaceAll(",", ""));
  const problems = said === n ? [] : [`${quote(title)} links to all ${said}`];
  if (opened === null) return [...problems, `the link to all ${said} opens no page`];
  const there = mainOf(parsePage(opened));
  const counted = outerRows(there).filter((r) => findingLinks(r).length > 0).length;
  const words = linesOf(there).map((l) => l.text.replaceAll(",", ""));
  if (counted === said || words.some((t) => new RegExp(`(?<![\\w.])${said}(?![\\w.])`).test(t))) return problems;
  return [...problems, `the link to all ${said} opens a page that does not say ${said}`];
}

/** A row with something to do asks for a person, unless it stands below its own heading "Can wait". */
const asks = (row: El): boolean => {
  const heading = (section: El): string => shown(section, (h) => /^h[2-4]$/.test(h.tag)).map((h) => textOf(h))[0] ?? "";
  return shown(row, isAct).length > 0 && !inside(row, (e) => e.tag === "section" && heading(e) === "Can wait");
};

/** Rule 4. The number at "Needs you", in the menu and in the title there, is the number of rows that ask. */
export function honestNeeds(home: string, needs: string): string[] {
  const pages = [home, needs].map(parsePage);
  const said = pages.flatMap((page) => [
    ...shown(page, (e) => attr(e, "data-count") === "needs_you").map((e) => textOf(e)),
    ...linesOf(page).flatMap((l) => /^Needs you ?(\d+)$/.exec(l.text)?.[1] ?? []),
  ]);
  const rows = outerRows(mainOf(parsePage(needs))).filter(asks).length;
  return [...new Set(said.map(Number))].filter((n) => n !== rows).map((n) => `"Needs you ${n}" has ${rows} rows`);
}

/** Rule 5. A gap is said in things, not as a count of reads. */
export const countOfReads = (html: string): string[] =>
  linesOf(parsePage(html), "folds").flatMap((l) =>
    /\b\d[\d,]* of \d[\d,]* reads\b/i.test(l.text) ? [quote(l.text)] : [],
  );

const ALL_CLEAR = /\bno (?:problems?|(?:open |new |known )?findings)\b|(?<![\w.,])0 (?:open|critical)\b/i;

/** Rule 4. "No problems" is said only after a finished scan, and so is "0 open". */
export const allClear = (html: string): string[] =>
  linesOf(parsePage(html), "folds").flatMap((l) =>
    ALL_CLEAR.test(l.text) ? [`all clear too early: ${quote(l.text)}`] : [],
  );

/** What stands together in one frame. */
const isBox = (el: El): boolean =>
  /^(?:section|article|aside|form|details|dialog)$/.test(el.tag) ||
  /(?:^|\s)(?:card|notice|banner)(?:\s|$)/.test(attr(el, "class"));
const DOUBT = /\b(?:may be|could not|cannot tell|unknown)\b/i;

/** A doubt needs an act: a box that says "could not" or "unknown" has a link or a button. */
export const doubts = (html: string): string[] =>
  linesOf(mainOf(parsePage(html)), "words").flatMap((l) => {
    const said = l.text.split(/(?<=[.!?]) /).find((s) => DOUBT.test(s));
    if (said === undefined || shown(up(l.el, isBox) ?? l.el, isAct, "folds").length > 0) return [];
    const doubt = DOUBT.exec(said)?.[0].toLowerCase() ?? "";
    return [`${quote(doubt)} and nothing to do about it: ${quote(said, 160)}${place(l)}`];
  });

// ---- the first form ----

const isField = (el: El): boolean =>
  /^(?:input|select|textarea)$/.test(el.tag) && !/^(?:hidden|submit|button)$/.test(attr(el, "type"));
const formsIn = (html: string): El[] => shown(mainOf(parsePage(html)), (e) => e.tag === "form", "folds");

/** Rule 6. The first form asks for what everybody needs. What stands in a closed part is not sent unseen. */
export const longForm = (html: string): string[] =>
  formsIn(html).flatMap((form) => {
    const open = new Set(shown(form, isField));
    return shown(form, isField, "folds").flatMap((f) => {
      const name = attr(f, "name");
      if (/^(?:invite_|scope)/.test(name)) return [`the form asks for ${name}`];
      return open.has(f) || f.attrs.has("disabled") ? [] : [`a closed part of the form sends ${name}`];
    });
  });

export interface Filled {
  readonly action: string;
  readonly fields: Record<string, string>;
}

/** What a browser would post: every field of the form that holds `field`, as the page drew it. */
export function fillForm(html: string, field: string, typed: Readonly<Record<string, string>>): Filled | null {
  const form = formsIn(html).find((f) => shown(f, isField, "folds").some((x) => attr(x, "name") === field));
  if (form === undefined) return null;
  const fields: Record<string, string> = {};
  const walk = (el: El): void => {
    const name = attr(el, "name");
    const box = /^(?:checkbox|radio)$/.test(attr(el, "type"));
    if (el.tag === "input" && name !== "" && (!box || el.attrs.has("checked"))) fields[name] = attr(el, "value");
    if (el.tag === "textarea" && name !== "") fields[name] = decode(el.children.join("")).trim();
    if (el.tag === "select" && name !== "") {
      const options = shown(el, (e) => e.tag === "option");
      const picked = options.find((o) => o.attrs.has("selected")) ?? options[0];
      if (picked !== undefined) fields[name] = attr(picked, "value");
    }
    for (const child of el.children) if (typeof child !== "string") walk(child);
  };
  walk(form);
  return { action: attr(form, "action"), fields: { ...fields, ...typed } };
}

/** Rule 6. After a mistake the name is still in its field, and no setup word comes back. */
export function lostWork(answer: string, name: string, setupWords: readonly string[]): string[] {
  const fields = formsIn(answer).flatMap((f) => shown(f, isField, "folds"));
  const kept = fields.some((f) => attr(f, "value") === name || textOf(f) === name);
  const back = setupWords.filter((w) => new RegExp(`\\b${w}\\b`, "i").test(answer));
  return [
    ...(kept ? [] : [`the name ${quote(name)} is gone after a mistake`]),
    ...(back.length === 0 ? [] : [`${back.length} of ${setupWords.length} setup words come back in the page`]),
  ];
}

// ---- style and speed ----

const everything = (el: El): El[] => [el, ...el.children.flatMap((c) => (typeof c === "string" ? [] : everything(c)))];

/** The style sheet a page links to, or null. */
export const styleSheet = (html: string): string | null =>
  everything(parsePage(html))
    .filter((e) => e.tag === "link" && attr(e, "rel") === "stylesheet")
    .map((e) => attr(e, "href"))[0] ?? null;

/** Rule 11. A page has its style: a linked sheet, or its rules inside the page. */
export function unstyled(html: string): string[] {
  const page = parsePage(html);
  const own = everything(page).some(
    (e) => e.tag === "style" && !e.attrs.has("data-snappy") && e.children.join("").trim() !== "",
  );
  return own || styleSheet(html) !== null ? [] : [`no style on the page that says ${quote(textOf(page))}`];
}

const filesOf = (html: string): string[] =>
  everything(parsePage(html)).flatMap((e) => [attr(e, "href"), attr(e, "src")].filter((f) => f.startsWith("/a/")));

/** Rule 11. A page asks for no file that its reader cannot load. */
export const lostFiles = (html: string, files: readonly string[]): string[] =>
  filesOf(html)
    .filter((f) => !files.includes(f))
    .map((f) => `the page asks for ${f}, which is behind the sign-in`);

/** The script a page carries, but for the theme's, which asks for nothing. */
export const pageScript = (html: string): string =>
  everything(parsePage(html))
    .filter((e) => e.tag === "script" && !e.attrs.has("data-wd-theme"))
    .map((e) => e.children.join(""))
    .join("\n");

/** A page that answers nothing but the poll, and its own clock. On a busy install every read brings news. */
async function askTimes(script: string, ms: number, busy: boolean): Promise<number[]> {
  let now = 0;
  const asked: number[] = [];
  const timers: { at: number; every: number | null; run: () => void }[] = [];
  const later = (every: boolean) => (run: () => void, wait: number) =>
    timers.push({ at: now + Math.max(1, wait), every: every ? wait : null, run });
  const nothing = {
    querySelector: () => null,
    querySelectorAll: () => [],
    setAttribute: () => undefined,
    removeAttribute: () => undefined,
  };
  const document = {
    ...nothing,
    hidden: false,
    body: nothing,
    addEventListener: () => undefined,
    dispatchEvent: () => true,
    getElementById: () => null,
    querySelector: (selector: string) => (selector === "[data-attack-strip]" ? nothing : null),
  };
  const fetch = (url: string) => {
    if (url === "/live.json") asked.push(now);
    if (!busy && asked.length > 1) return Promise.resolve(new Response(null, { status: 304 }));
    const body = { v: 1, live: true, version: `v${now}` };
    return Promise.resolve(new Response(JSON.stringify(body), { headers: { etag: `"${now}"` } }));
  };
  class PageDate extends Date {
    static override now = (): number => now;
  }
  const world = {
    document,
    window: { addEventListener: () => undefined },
    location: { pathname: "/", search: "", hash: "" },
    navigator: {},
    fetch,
    setInterval: later(true),
    setTimeout: later(false),
    Date: PageDate,
  };
  new Function(...Object.keys(world), script)(...Object.values(world));
  for (now = 1; now <= ms; now += 1) {
    const due = timers.filter((t) => t.at === now);
    for (const t of due) {
      if (t.every === null) timers.splice(timers.indexOf(t), 1);
      else t.at += t.every;
      t.run();
      await new Promise(setImmediate);
    }
  }
  return asked;
}

/** Rule 11. An open page asks for the live state at most every two seconds, and every ten while nothing changes. */
export async function asksTooOften(script: string): Promise<string[]> {
  const gaps = (asked: number[]): number[] => asked.slice(1).map((t, i) => t - (asked[i] ?? 0));
  const busy = await askTimes(script, 60_000, true);
  if (busy.length === 0) return ["the page never asks for /live.json: this check no longer finds the question"];
  const least = Math.min(...gaps(busy), 60_000);
  if (least < 2000) return [`an open page asks for /live.json every ${least / 1000} seconds`];
  const settled = gaps(await askTimes(script, 120_000, false)).at(-1) ?? 60_000;
  return settled >= 10_000
    ? []
    : [`with nothing new, an open page still asks for /live.json every ${settled / 1000} seconds`];
}

// ---- exceptions ----

/** A place that still breaks a rule, and why. */
export interface Exception {
  /** The rule of the contract. 12 is for all that word-list.test.ts reads. */
  readonly rule: 2 | 6 | 7 | 11 | 12;
  /** A page as `pageName` writes it, or "every page". */
  readonly page: string;
  /** The words a person reads there, as they are written. Without words: all that the check finds on the page. */
  readonly words?: string;
  /** How the problem begins, for one that has no words of the page. */
  readonly problem?: string;
  readonly reason: string;
}

const each = (page: string, words: readonly string[], reason: string): Exception[] =>
  words.map((word) => ({ rule: 12, page, words: word, reason }));

/** The only list of exceptions. It can only get shorter: one that nothing needs any more fails the test. */
export const EXCEPTIONS: readonly Exception[] = Object.freeze([
  {
    rule: 2,
    page: "every page",
    words: "AI checks off",
    reason: "It tells a choice of the approver and not a state of Warden. It belongs in Settings.",
  },
  {
    rule: 11,
    page: "GET /sign-in-help",
    reason: "It links the one style sheet of the console. It needs a style of its own, as the other open pages have.",
  },
  {
    rule: 11,
    page: "a fixed answer",
    reason: "The load balancer and the sign-in service give it by themselves. Its own policy allows no style yet.",
  },
  {
    rule: 12,
    page: "every page",
    words: "Ledger",
    reason: "The name of a menu entry (src/console/html.ts) and of its page. It needs one new name in one step.",
  },
  {
    rule: 12,
    page: "/ledger",
    words: "Signers",
    reason: "A heading of the page of the signed records. It changes together with its name.",
  },
  {
    rule: 12,
    page: "/ledger",
    words: "unknown",
    reason: "A heading, not a doubt: files in the bucket that are no signed record.",
  },
  {
    rule: 12,
    page: "/ledger",
    words: "could not",
    reason: "The list of refused records has a reason for each, and no act yet.",
  },
  {
    rule: 12,
    page: "/install",
    words: "Details for support",
    reason: "A closed fold for the people who repair Warden. The names that machines use stand there on purpose.",
  },
  {
    rule: 12,
    page: "/vulnerabilities",
    words: "ledger",
    reason: '"The scan or ledger read is incomplete." Better: "The scan or the list of exceptions is not complete."',
  },
  ...["/genesis", "/settings?tab=defend", "/settings?tab=waits"].map((page) => ({
    rule: 12 as const,
    page,
    words: "break-glass",
    reason: "The name of a signed setting. The signing page and the signed record show the same words.",
  })),
  ...["/settings?tab=defend", "/settings?tab=waits"].map((page) => ({
    rule: 12 as const,
    page,
    words: "Break-glass",
    reason: "The same name at the start of a line.",
  })),
  ...each(
    "/install",
    [
      ...["Gate", "gate", "wardensec-gate-deploy-window-stale", "ledger", "lane", "signer", "operator", "keeper"],
      ...["reconcile", "reconciles", "verdict", "break-glass", "could not", "unknown"],
    ],
    "What each role, alarm and part of the install is for (src/footprint). Setup prints the same texts, so they change together.",
  ),
  ...["/genesis", "/ledger", "/settings?tab=agents"].flatMap((page) =>
    each(
      page,
      ["lanes", "ledger"],
      "The note on a missing model choice (src/model/scanner-words.ts). The mails print it too.",
    ),
  ),
  ...each(
    "/settings?tab=defend",
    ["night watch"],
    "The name of a signed order. The signing page shows the same words.",
  ),
  ...each(
    "/settings?tab=watching",
    ["keeper"],
    "The help beside the forms of the scope. It changes together with them.",
  ),
  ...each(
    "/f/<finding>",
    ["UNOBSERVED"],
    "The closed fold of the stored record explains the word that stands in the record.",
  ),
  {
    rule: 12,
    page: "/posture",
    words: "baseline",
    reason: "The title of the check V-100. It stands in the rule, in its texts and in the records of earlier scans.",
  },
  {
    rule: 12,
    page: "/c/<case>",
    words: "break-glass",
    reason: "The words of a step that a person signs. The signing page shows the same words.",
  },
  {
    rule: 12,
    page: "/c/<case>",
    words: "could not",
    reason: '"1 could not be checked" is only a count. Better: name what was not checked, with a link to it.',
  },
] satisfies Exception[]);

export interface Found {
  readonly page: string;
  readonly state?: State;
  /** What is wrong, with the words of the page in quotes. */
  readonly problem: string;
}

/** The problems as a list to work through, each one once with the places where it stands. Empty when all is well. */
export function report(found: readonly Found[]): string {
  const same = new Map<string, Set<string>>();
  for (const { page, state, problem } of found) {
    const places = same.get(problem) ?? new Set();
    same.set(problem, places.add(state === undefined ? page : `${page} (${state})`));
  }
  const lines = [...same].map(([problem, places]) => {
    const more = places.size > 3 ? ` and ${places.size - 3} more` : "";
    return `${[...places].slice(0, 3).join(", ")}${more}: ${problem}`;
  });
  return lines.length === 0 ? "" : [`${found.length} problems, ${lines.length} different`, ...lines.sort()].join("\n");
}

/** The problems that no exception covers, and the exceptions that no problem needs. */
export function except(found: readonly Found[], list: readonly Exception[]) {
  const covers = (e: Exception, f: Found): boolean =>
    (e.page === "every page" || e.page === f.page) &&
    (e.words === undefined || f.problem.includes(`"${e.words}"`)) &&
    f.problem.startsWith(e.problem ?? "");
  return {
    left: found.filter((f) => !list.some((e) => covers(e, f))),
    unneeded: list.filter((e) => !found.some((f) => covers(e, f))),
  };
}

// ---- the seven states ----

export const SETUP = "setup running";
export const UNSIGNED = "before the first signature";
export const UNSIGNED_SCANNED = "before the first signature, with a finished scan";
export const SCANNING = "first scan running";
export const NOTHING = "nothing found";
export const NORMAL = "normal";
export const BUSY = "normal, with many problems";
export const ALARM = "false alarm";
export const ATTACK = "under attack";
/** Seven states. Two count twice: before the first signature, without and with a finished scan; and normal, as the demo
 * shows its first scan, and on an install that works well and found many problems. */
export const STATES = [SETUP, UNSIGNED, UNSIGNED_SCANNED, SCANNING, NOTHING, NORMAL, BUSY, ALARM, ATTACK] as const;
export type State = (typeof STATES)[number];

export const PAGES = [
  "/",
  "/needs",
  "/posture",
  "/posture/ranking",
  "/findings",
  "/vulnerabilities",
  "/overview",
  "/cases",
  "/defend",
  "/runs",
  "/rules",
  "/settings",
  "/settings?tab=watching",
  "/settings?tab=agents",
  "/settings?tab=defend",
  "/settings?tab=people",
  "/settings?tab=alerts",
  "/settings?tab=waits",
  "/settings?tab=licence",
  "/install",
  "/ledger",
  "/pending",
  "/passkeys",
  "/genesis",
] as const;

type OwnAlarm = (typeof OWN_ALARMS)[number];

export interface Page {
  readonly url: string;
  readonly status: number;
  readonly html: string;
}
/** One name for all pages of a kind: every finding and every case. */
export const pageName = (url: string): string =>
  url.replace(FINDING_HREF, "/f/<finding>").replace(/^\/c\/[0-9a-f]{64}/, "/c/<case>");

export interface OpenConsole {
  get(url: string): Promise<Page>;
  post(url: string, fields: Readonly<Record<string, string>>): Promise<Page>;
  /** Let one of Warden's own alarms ring, or none. The others are OK and the facts stay as they are. */
  ring(alarm: OwnAlarm | null): void;
}

/** What a console holds before the first signature: an empty ledger and the settings of the first form. */
function unsigned(): { readonly at: number; readonly authority: AuthorityConsoleDeps } {
  const ledger = new Ledger();
  return {
    at: ledger.t,
    authority: {
      fold: () => Promise.resolve(run(ledger)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      emailHmac: () => "a".repeat(64),
      genesis: {
        founderEmail: ALICE,
        hubAccountId: "111122223333",
        authorityBucket: "wardensec-authority-111122223333-prod-1-g01",
        generation: 1,
        release: {
          version: "1.0.0",
          release_sha256: "a".repeat(64),
          kernel_sha256: "b".repeat(64),
          seq: 1,
          fold_rules: [],
        },
        params: [],
        acceptedGaps: [],
      },
    },
  };
}

async function unsignedConsole(setupRuns: boolean): Promise<OpenConsole> {
  const h = await consoleHarness();
  const { at, authority } = unsigned();
  h.clock.now = new Date(at);
  h.deps.authority = authority;
  // Setup closes this window as its last step.
  if (setupRuns)
    h.deps.hubParameterStack = () =>
      Promise.resolve({
        retryAt: at + 30_000,
        checks: { gate: { verified: true, createdMs: at - 60_000, params: { GateBootstrap: "yes" } } },
      });
  return {
    get: async (url) => ({ url, ...answer(await h.get(ALICE, url)) }),
    post: async (url, fields) => ({ url, ...answer(await h.post(ALICE, url, { ...fields })) }),
    ring: () => undefined,
  };
}

const answer = (r: { status: number; body: string | Buffer }) => ({
  status: r.status,
  html: typeof r.body === "string" ? r.body : r.body.toString("utf8"),
});

function demoConsole(c: LocalConsole): OpenConsole {
  const headers = { cookie: "wardensec_local_as=alice" };
  const { deps, clock } = c.harness;
  const live = deps.live;
  // A finished scan ranks every finding (run/risk-ranking.ts); the demo ranks only what one page shows.
  const ranked = async (): Promise<LiveSnapshot | null> => {
    const [snap, board] = [(await live?.snapshot()) ?? null, await deps.store.dashboard()];
    const ids = board?.findings.map((f) => f.fid).slice(0, 20) ?? [];
    if (snap === null || board === null || ids.length === 0) return snap;
    const count = snap.posture.length + ids.length;
    return { ...snap, risk_ranking: { started_at: board.run.started, count, gaps: [], remaining: ids } };
  };
  return {
    get: async (url) => {
      const ranking = url === "/posture/ranking" && live !== undefined;
      if (ranking) deps.live = { version: () => live.version(), snapshot: ranked };
      const page = { url, ...answer(await c.serve({ method: "GET", url, headers, body: "" })) };
      if (ranking) deps.live = live;
      return page;
    },
    post: async (url, fields) => ({
      url,
      ...answer(await c.serve({ method: "POST", url, headers, body: new URLSearchParams(fields).toString() })),
    }),
    ring: (ringing) => {
      const at = clock.now.toISOString();
      const since = new Date(clock.now.getTime() - 40 * 60_000).toISOString();
      const alarms = OWN_ALARMS.map((name) => {
        const state = name === ringing ? ("ALARM" as const) : ("OK" as const);
        return { name, state, since, pages: true, condition: null };
      });
      deps.installAlarms = () => Promise.resolve({ at, alarms });
    },
  };
}

/** One console of the product's own demo, in this state. Every name in it is invented. */
export async function openConsole(state: State): Promise<OpenConsole> {
  if (state === SETUP || state === UNSIGNED) return unsignedConsole(state === SETUP);
  let t = 0;
  const wall = () => NOW.getTime() + t * 1000;
  if (state === SCANNING) {
    return demoConsole(await freshConsole({ defend: true, startedAgoMs: 390_000, installedScanner: true, wall }));
  }
  const scenario = state === NOTHING || state === BUSY ? "quiet" : state === ATTACK ? "attack" : ECS;
  const board = state === NOTHING ? { total: 0, critical: 0 } : { total: 120, critical: 14 };
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario }, { wall, ...(scenario === ECS ? {} : { board }) });
  if (state === UNSIGNED_SCANNED) c.harness.deps.authority = unsigned().authority;
  const open = demoConsole(c);
  await open.get("/live.json");
  // The attack is five minutes old when the page opens.
  if (state === ATTACK) t = 300;
  await open.get("/live.json");
  open.ring(state === ALARM ? "wardensec-lane-stalled" : null);
  return open;
}

/** A page that a person can meet without a sign-in that works, and the files of the console that this person gets. */
export interface SignedOutPage extends Page {
  readonly files: readonly string[];
}

/** Every page that the load balancer or the sign-in service gives by itself. */
function fixedPages(template: string): SignedOutPage[] {
  const read = (v: CfnValue): string[] => {
    if (typeof v === "string") return /^<!doctype html/i.test(v) ? [v] : [];
    return v !== null && typeof v === "object" ? Object.values(v).flatMap(read) : [];
  };
  const file = fileURLToPath(new URL(`../infra/cloudformation/${template}`, import.meta.url));
  const pages = [...new Set(read(parseTemplate(readFileSync(file, "utf8"))))];
  return pages.map((html) => ({ url: "a fixed answer", status: 0, html, files: [] }));
}

/** What a person can meet before sign-in, or when the sign-in fails. */
export async function signedOutPages(): Promise<SignedOutPage[]> {
  const { deps } = await consoleHarness();
  const down: ConsoleDeps = {
    ...deps,
    identity: {
      ...deps.identity,
      verify: () => Promise.resolve({ ok: false, reason: "keys_unavailable", status: 503 }),
    },
  };
  const ask = async (url: string, method = "GET", by = deps): Promise<Page> => ({
    url: url.length > 90 ? "an address that is too long" : `${method} ${url}`,
    ...answer(await handleConsoleRequest({ method, url, headers: { host: HOST }, body: "" }, by)),
  });
  // The load balancer wants a sign-in for every path but /sign-in-help (wardensec-edge.yaml). Whoever reads another
  // answer has passed it, and gets each file that the console gives out before a check of its own.
  const passed = async (page: Page): Promise<SignedOutPage> => {
    const files: string[] = [];
    for (const f of filesOf(page.html)) if ((await ask(f, "GET", down)).status === 200) files.push(f);
    return { ...page, files };
  };
  return [
    { ...(await ask("/sign-in-help")), files: [] },
    await passed(await ask("/")),
    await passed(await ask("/", "POST")),
    await passed({ ...(await ask("/", "GET", down)), url: "GET / while the sign-in cannot be checked" }),
    await passed(await ask("/", "PUT")),
    await passed(await ask(`/findings?q=${"a".repeat(2048)}`)),
    ...fixedPages("wardensec-edge.yaml"),
    ...fixedPages("wardensec-base-sign-in.yaml"),
  ];
}

export interface Built {
  readonly open: OpenConsole;
  readonly pages: readonly Page[];
}

/** One console for each state, and all its pages. */
export async function everyState(): Promise<ReadonlyMap<State, Built>> {
  const built = new Map<State, Built>();
  for (const state of STATES) {
    const open = await openConsole(state);
    built.set(state, { open, pages: await pagesOf(open) });
  }
  return built;
}

/** Every page of a state, with the first five findings of its list and, under attack, one case. */
export async function pagesOf(open: OpenConsole): Promise<Page[]> {
  const pages: Page[] = [];
  for (const url of PAGES) pages.push(await open.get(url));
  const links = (url: string, is: RegExp): string[] => {
    const page = parsePage(pages.find((p) => p.url === url)?.html ?? "");
    const hrefs = shown(page, (e) => e.tag === "a" && is.test(attr(e, "href"))).map((a) => attr(a, "href"));
    return [...new Set(hrefs.map((h) => h.replace(/[?#].*$/, "")))];
  };
  for (const url of links("/findings", FINDING_HREF).slice(0, 5)) pages.push(await open.get(url));
  for (const url of links("/cases", /^\/c\/[0-9a-f]{64}/).slice(0, 1)) pages.push(await open.get(url));
  return pages;
}
