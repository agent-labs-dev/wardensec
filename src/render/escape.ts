import type { z } from "zod";
import type { AcctHandle, Handle } from "../model/primitives.js";
import { type DisplayName, displayNameOf, MARKER_CLOSE, MARKER_OPEN } from "../normalise/handles.js";
import type { NameForm } from "../normalise/nameform.js";
import { type DetectorPackId, sweep } from "../redact/redact.js";
import { escHtml } from "./html-escape.js";
import { NAME_FORM_NOTES, WITHHELD_LINK } from "./name-notes.js";

type AcctHandleValue = z.infer<typeof AcctHandle>;

// Slack mrkdwn escaping and the only path an untrusted string takes into a digest (never-post list: "verbatim untrusted
// strings (escaped, truncated to 48 chars, ‹…›-tagged)").

export const UNTRUSTED_MAX = 48;
// The most of a name the sweep reads.
const SWEPT_MAX = 4096;
export const TAG_OPEN = "‹";
export const TAG_CLOSE = "›";
export const ELLIPSIS = "…";

// A cut that lands inside a ‹…› span leaves an estate string outside its own quarantine, and the gate's untagged probe
// cannot see it — that probe looks for the whole side-table value and a cut leaves a prefix.
export function cutBeforeSpan(text: string, max: number): string {
  if (text.length <= max) return text;
  let end = max - 1;
  const head = text.slice(0, end);
  const open = head.lastIndexOf(TAG_OPEN);
  if (open > head.lastIndexOf(TAG_CLOSE)) return `${text.slice(0, open).trimEnd()}${ELLIPSIS}`;
  const last = text.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${text.slice(0, end)}${ELLIPSIS}`;
}

// The one HTML escape function lives in its own leaf (html-escape.ts) so the signer function reaches no package.
export { escHtml };

export function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// The redaction markers the sweep leaves behind; their underscores are not mrkdwn.
const REDACTION_MARKER = /(\[REDACTED:[a-z0-9_]+\])/g;
// mrkdwn control characters neutralised by their fullwidth forms, and a URL scheme by a division slash, so a name never
// formats, mentions or links (NFKC ran already, so the substitutes stay).
const MRKDWN: readonly (readonly [RegExp, string])[] = [
  // The tag delimiters first: content that carries them breaks out of its own ‹…› frame, so text an attacker controls
  // would read as the digest's own words and the never-post gate would measure the wrong span (Appendix B DIGEST-03).
  [/‹/g, "<"],
  [/›/g, ">"],
  [/\*/g, "＊"],
  [/_/g, "＿"],
  [/~/g, "～"],
  [/`/g, "｀"],
  [/:\/\//g, ":∕∕"],
];

// Pictographs go entirely.
const PICTOGRAPH = /\p{Extended_Pictographic}|\p{Regional_Indicator}|\uFE0F|\u20E3/gu;

// Fewer words before the cut than the `bip39` detector knows.
const PHRASE_START = /(?<![\w-])(?:[a-z]{3,8} ){0,10}[a-z]{3,8}(?=…$)/;

// Fewer groups of digits before the cut than the `phone` detector knows.
const PHONE_START = /(?<![\w/.:-])\+?[0-9]{1,3}(?:[ .-]?\(?[0-9]{2,4}\)?(?:[ .-]?[0-9]{3,4})?)?(?=…$)/;

// Cut between words: no detector knows half a token, or the start of a phrase or a phone number.
function sweptWords(text: string, packs: readonly DetectorPackId[]): string {
  if (text.length <= SWEPT_MAX) return sweep(text, { packs }).text;
  const cut = `${text.slice(0, Math.max(0, text.lastIndexOf(" ", SWEPT_MAX)))}${ELLIPSIS}`;
  const swept = sweep(cut, { packs }).text.replace(PHONE_START, "");
  return packs.includes("crypto") ? swept.replace(PHRASE_START, "") : swept;
}

function neutralise(segment: string): string {
  let out = segment
    .replace(PICTOGRAPH, "")
    .replace(/@/g, "＠")
    .replace(/[0-9]{12,}/g, (d) => `${d.slice(0, 4)}${ELLIPSIS}`);
  for (const [re, to] of MRKDWN) out = out.replace(re, to);
  return out;
}

// NFKC, no control/format characters (bidi overrides, zero-width joiners), single spaces; the detector sweep so an
// email, IP, key or token in a name renders as `[REDACTED:<type>]`; `@` and mrkdwn control characters neutralised so a
// bare mention or formatting never parses; digit runs that could be an account number masked; then escaped and cut to
// 48.
export function expandUntrusted(raw: string, packs: readonly DetectorPackId[] = ["core"]): string {
  const normalised = raw
    .normalize("NFKC")
    .replace(/\s+/g, " ")
    .replace(/[\p{Cc}\p{Cf}]/gu, "")
    .trim();
  const clean = sweptWords(normalised, packs)
    .split(REDACTION_MARKER)
    .map((part, i) => (i % 2 === 1 ? part : neutralise(part)))
    .join("");
  // Cut the raw value, then defang and escape: cutting the escaped form lands inside an entity (`&am`), `isEscaped()`
  // then refuses the whole message, and a resource name 47 characters long with an `&` in it becomes a denial of the
  // digest.
  return `${TAG_OPEN}${boundedRender(clean, UNTRUSTED_MAX, (t) => esc(defang(t)))}${TAG_CLOSE}`;
}

// The longest head of `text` whose rendering fits `max`, with an ellipsis when anything was cut. Never splits a
// surrogate pair.
function boundedRender(text: string, max: number, render: (t: string) => string): string {
  const whole = render(text);
  if (whole.length <= max) return whole;
  for (let n = Math.min(text.length, max) - 1; n > 0; n--) {
    let end = n;
    const last = text.charCodeAt(end - 1);
    if (last >= 0xd800 && last <= 0xdbff) end -= 1;
    const out = render(`${text.slice(0, end)}${ELLIPSIS}`);
    if (out.length <= max) return out;
  }
  return ELLIPSIS;
}

// ---- Defanging (closes I17) ----
//
// A name shaped like a domain is a link in most mail and chat clients, so a resource named `login.evil.example` would
// make Warden's own message a phishing carrier.
const LABEL = "[\\p{L}\\p{N}](?:[\\p{L}\\p{N}_-]*[\\p{L}\\p{N}])?";
const DOT = "[.\\uFF0E\\u3002\\uFF61]";
const DOTTED = new RegExp(`${LABEL}(?:${DOT}${LABEL})+`, "gu");
const SEPARATOR = new RegExp(DOT, "gu");
export function defang(s: string): string {
  return s.replace(DOTTED, (token) => {
    const labels = token.split(SEPARATOR);
    if (labels.every((l) => /^[0-9]+$/.test(l)) && labels.length < 4) return token;
    return token.replace(SEPARATOR, "[.]");
  });
}

// ---- Display names (closes O17 and I17) ----
//
// The one path a brief, an e-mail or a console page takes to show an estate name: from the DisplayName the handle table
// made from the raw value (src/normalise/handles.ts), never from its NFKC form.

export interface DisplayOptions {
  // The name's form from the name-form detector (src/normalise/nameform.ts); `url_like` withholds the name.
  form?: NameForm | undefined;
  // What the name names, for the withheld form: "role", "bucket".
  what?: string | undefined;
  // The run handle printed beside a withheld name, so the reader can still ask for it in the console.
  handle?: string | undefined;
  // The account id printed beside a principal's name.
  account?: string | undefined;
  // Visible units inside the fence (a code point or a marker); UNTRUSTED_MAX by default.
  max?: number | undefined;
}

const MARKER_UNIT = new RegExp(`${MARKER_OPEN}[a-z-]+${MARKER_CLOSE}|.`, "gsu");

// The fence characters mapped again at render: displayNameOf maps them at the source, and this keeps a DisplayName
// built any other way from closing its own fence.
const RENDER_FENCE_MAP: Readonly<Record<string, string>> = { [TAG_OPEN]: "<", [TAG_CLOSE]: ">" };
const RENDER_FENCE = new RegExp(`[${TAG_OPEN}${TAG_CLOSE}]`, "gu");

// A cut name in plain text ends with its full length. On a page the length is the span's title instead, and a name the
// display form holds whole is cut in the middle: the tail of an ARN or a path is what tells two names apart.
function fencedInner(d: DisplayName, max: number, page = false): string {
  const units = d.text.replace(RENDER_FENCE, (c) => RENDER_FENCE_MAP[c] ?? "").match(MARKER_UNIT) ?? [];
  const cut = d.truncated || units.length > max;
  if (!cut) return defang(units.join(""));
  if (page) {
    const keep = Math.max(2, max - 1);
    if (d.truncated) return `${defang(units.slice(0, keep).join(""))}${ELLIPSIS}`;
    const head = Math.ceil(keep / 3);
    return `${defang(units.slice(0, head).join(""))}${ELLIPSIS}${defang(units.slice(units.length - (keep - head)).join(""))}`;
  }
  const marker = `${ELLIPSIS}(${d.total} chars)`;
  const keep = Math.max(1, max - Array.from(marker).length);
  return `${defang(units.slice(0, keep).join(""))}${marker}`;
}

// The fenced name and what is printed beside it, as two pieces: the HTML form escapes each and spans only the first.
function displayParts(d: DisplayName, o: DisplayOptions, page = false): { fenced: string; beside: string } {
  const besides: string[] = [];
  if (o.account !== undefined) besides.push(o.account);
  if (o.form === "url_like" || d.linkish) {
    if (o.handle !== undefined) besides.unshift(o.handle);
    const what = o.what === undefined ? "" : `${o.what}, `;
    return { fenced: `${TAG_OPEN}${what}${WITHHELD_LINK}${TAG_CLOSE}`, beside: joinBeside(besides) };
  }
  const note = o.form === undefined ? null : NAME_FORM_NOTES[o.form];
  if (note !== null) besides.push(note);
  return {
    fenced: `${TAG_OPEN}${fencedInner(d, o.max ?? UNTRUSTED_MAX, page)}${TAG_CLOSE}`,
    beside: joinBeside(besides),
  };
}

function joinBeside(parts: readonly string[]): string {
  return parts.length === 0 ? "" : ` (${parts.join(", ")})`;
}

// Plain text: an e-mail body, a webhook's text, a terminal.
export function displayName(d: DisplayName, o: DisplayOptions = {}): string {
  const { fenced, beside } = displayParts(d, o);
  return `${fenced}${beside}`;
}

// A principal's name always travels with its account id.
export function principalName(d: DisplayName, account: string, o: Omit<DisplayOptions, "account"> = {}): string {
  return displayName(d, { ...o, account });
}

// HTML: the name inside a non-link `<code>` span whose title names every non-ASCII code point it shows, so the reader
// can tell `ｃ` from `c` on hover; what is printed beside it stays outside the span.
export function displayNameHtml(d: DisplayName, o: DisplayOptions = {}): string {
  const { span, beside } = htmlParts(d, o);
  return `${span}${beside}`;
}

function htmlParts(d: DisplayName, o: DisplayOptions): { span: string; beside: string } {
  const { fenced, beside } = displayParts(d, o, true);
  const withheld = o.form === "url_like" || d.linkish;
  const shown = withheld ? [] : d.nonAscii;
  const units = d.text.match(MARKER_UNIT)?.length ?? 0;
  const cut = !withheld && (d.truncated || units > (o.max ?? UNTRUSTED_MAX)) ? [`${d.total} characters, cut`] : [];
  const notes = [...cut, ...shown];
  const title = notes.length === 0 ? "" : ` title="${escHtml(notes.join(" "))}"`;
  return {
    span: `<code class="estate-name" translate="no"${title}>${escHtml(fenced)}</code>`,
    beside: escHtml(beside),
  };
}

// The console's one path for an estate name in a drill row, a log row or a heading (closes AB L3): the display name's
// HTML form, its fence characters mapped before escaping, isolated in `<bdi class="untrusted">` so a right-to-left name
// cannot reorder the words around it.
export function untrustedHtml(value: string | DisplayName, o: DisplayOptions = {}): string {
  const d = typeof value === "string" ? displayNameOf(value, o.max) : value;
  const { span, beside } = htmlParts(d, o);
  return `<bdi class="untrusted">${span}</bdi>${beside}`;
}

export interface AccountLabel {
  handle: AcctHandleValue;
  alias?: string | undefined;
}

export type SideTable = Readonly<Record<string, string>>;

// `‹raw›(user-07)` for a principal or resource with a side-table string, the bare handle otherwise; STR#n expands to
// its tagged string; an account renders as its reviewer-given alias or `acct-A`, never its number.
export function handleLabel(
  handle: Handle,
  table: SideTable,
  accounts: Readonly<Record<string, AccountLabel>>,
  packs: readonly DetectorPackId[] = ["core"],
): string {
  if (handle.startsWith("acct-")) {
    const entry = Object.values(accounts).find((a) => a.handle === handle);
    return entry?.alias ?? handle;
  }
  const raw = table[handle]?.trim();
  if (raw === undefined || raw.length === 0) return handle;
  return handle.startsWith("STR#") ? expandUntrusted(raw, packs) : `${expandUntrusted(raw, packs)}(${handle})`;
}

export function accountLabel(accountId: string, accounts: Readonly<Record<string, AccountLabel>>): string {
  const entry = accounts[accountId];
  if (entry === undefined) return "acct-?";
  return entry.alias ?? entry.handle;
}

// The suppression owner renders as `owner:x`: local part only, never an address, never a mention.
export function ownerLabel(owner: string): string {
  const local = owner.split("@")[0] ?? "";
  return `owner:${esc(local.length > 0 ? local : "unknown")}`;
}

export function isEscaped(text: string): boolean {
  return !/[<>]/.test(text) && !/&(?!amp;|lt;|gt;)/.test(text);
}

// Short form of a hash in a swept page or mail: its first twelve characters in groups of four joined by `_`, a word
// character that breaks decimal runs so neither the phone sweep nor the mail gate's account-number check matches it.
export function pageHashPrefix(hash: string): string {
  return hash.slice(0, 12).replace(/.{4}(?=.)/g, "$&_");
}
