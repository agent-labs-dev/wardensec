// The genesis readback mail: after genesis, one mail for the owner lists what the founder chose that differs
// from Warden's defaults, so a page that lied about a choice is caught where the page could not write.

import { canon } from "../authority/kernel/canon.js";
import { fromLastModified } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { SCOPE_BOUNDARY_KEYS } from "../authority/kernel/genesiscarry.js";
import { POLICY_DEFAULTS, replayKey } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { installedAiWords } from "../authority/scanner-ai.js";
import { signedModelRuleDeclared } from "../model/scanner-route.js";
import { READBACK_WORDS } from "./words.js";

/** The reader the mail names. Every address of the notice topic gets it, so it holds no address. */
export const READBACK_RECIPIENT = "owner_address" as const;

export interface ReadbackMail {
  readonly to: typeof READBACK_RECIPIENT;
  readonly subject: string;
  readonly lines: readonly string[];
}

/** The Settings section each onboarding screen's keys live in, in screen order. */
const SECTIONS: readonly { readonly section: string; readonly match: RegExp }[] = [
  { section: "People", match: /^assurance\./ },
  {
    section: "Watching",
    match: /^(?:rules|detectors|assets|network|kubernetes|guardduty|cognito|dns|sensors|scan|budget)\.|^revocations$/,
  },
  { section: "Exceptions", match: /^allowlists\./ },
  { section: "Agents", match: /^(?:llm|agent|agents)\./ },
  { section: "Alerts", match: /^(?:digest|observe|export)\./ },
];

/** The order the readback lists the sections in: the quieting exceptions first, then screen order. */
const READ_ORDER = [
  ...SECTIONS.filter((s) => s.section === "Exceptions"),
  ...SECTIONS.filter((s) => s.section !== "Exceptions"),
];

function sectionOf(key: string): string {
  return SECTIONS.find((s) => s.match.test(key))?.section ?? "Settings";
}

function scopeWords(key: string, v: Json): string {
  const o = v as Readonly<Record<string, Json>>;
  const what = key.slice("scope.".length);
  const items = (o[what] as readonly string[]).join(", ");
  return o.mode === "only" ? `only these ${what}: ${items}` : `all ${what} except: ${items}`;
}

function valueWords(v: Json): string {
  return JSON.stringify(v);
}

/** The values genesis set (its carried changes replayed over the defaults) that differ from the defaults. */
function carriedValues(state: FoldState): [string, Json][] {
  const out: [string, Json][] = [];
  for (const [key, changes] of Object.entries(state.policy_changes)) {
    const atZero = changes.filter((c) => c.seq === 0);
    if (atZero.length === 0) continue;
    const value = replayKey(key, atZero, fromLastModified(0)).value;
    if (canon(value) !== canon(POLICY_DEFAULTS[key] as Json)) out.push([key, value]);
  }
  return out.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

/** The readback mail for a verified genesis, or null when there is none to read back. */
export function genesisReadbackMail(state: FoldState, installed = false): ReadbackMail | null {
  const g = state.genesis;
  if (state.degraded !== null || g === null) return null;
  const values = carriedValues(state);
  const boundary = values.filter(([k]) => SCOPE_BOUNDARY_KEYS.includes(k));
  const rest = values.filter(([k]) => !SCOPE_BOUNDARY_KEYS.includes(k));
  const lines: string[] = [READBACK_WORDS.intro, READBACK_WORDS.undoHint, ""];
  lines.push("What is watched:");
  if (boundary.length === 0) lines.push(READBACK_WORDS.everything);
  for (const [key, value] of boundary) {
    lines.push(`  ${scopeWords(key, value)}.`);
    lines.push(READBACK_WORDS.undoScope);
  }
  // The Defend line next, beside the boundary: the two choices a lying page most wants unread, never last.
  lines.push("", g.defend === null ? READBACK_WORDS.defendOff : READBACK_WORDS.defendChosen);
  if (installed) lines.push("", installedAiWords(state));
  // Then the quieter choices first: the exceptions, then each other screen in screen order.
  for (const { section } of [...READ_ORDER, { section: "Settings" }]) {
    const here = rest.filter(([k]) => sectionOf(k) === section);
    if (here.length === 0) continue;
    lines.push("", `${section}:`);
    for (const [key, value] of here) {
      lines.push(READBACK_WORDS.value(key, valueWords(value), valueWords(POLICY_DEFAULTS[key] as Json)));
      if (installed && key === "agents.model_target") {
        lines.push(READBACK_WORDS.stopLane);
        continue;
      }
      if (
        installed &&
        section === "Agents" &&
        key !== "agent.standing_rules" &&
        (!signedModelRuleDeclared(state) || key === "agents.models" || key === "agents.allow_global_profile")
      )
        continue;
      lines.push(`    To undo: Settings > ${section} > ${key}, Change, back to the default.`);
    }
  }
  if (rest.length === 0) lines.push("", "Everything else is Warden's default.");
  return Object.freeze({
    to: READBACK_RECIPIENT,
    subject: "Warden: what was chosen at setup",
    lines: Object.freeze(lines),
  });
}

// ----: the drafts the push step sends ---------------------------------------------------------------------
//
// The mail gate (deliver.ts gateMail) reads lines of at most 80 characters of fixed words, with no double quote or
// backslash, and a framed mail of at most MAIL_LINES_MAX - 1 lines.

/** The readback's own lines at most, per mail: the frame (mark, seal, the no-findings line and the rule) fits in the rest. */
export const READBACK_DRAFT_LINES = 32;
/** The most parts one readback is sent in: 48 changes at their longest fit well inside it. */
export const READBACK_PARTS_MAX = 12;
const LINE_MAX = 80;

function wrapIndented(line: string): string[] {
  const indent = /^ */.exec(line)?.[0] ?? "";
  const words = line
    .slice(indent.length)
    .replace(/["\\]/g, "")
    .replace(/\b[0-9]{8}([0-9]{4})\b/g, "the account ending $1")
    .split(" ")
    .filter((w) => w !== "");
  if (words.length === 0) return [""];
  const out: string[] = [];
  let cur = indent;
  for (let w of words) {
    while (w.length > LINE_MAX - indent.length) {
      if (cur.trim() !== "") out.push(cur);
      out.push(indent + w.slice(0, LINE_MAX - indent.length));
      w = w.slice(LINE_MAX - indent.length);
      cur = indent;
    }
    if (w === "") continue;
    if (cur.trim() === "") cur = indent + w;
    else if (cur.length + 1 + w.length <= LINE_MAX) cur = `${cur} ${w}`;
    else {
      out.push(cur);
      cur = indent + w;
    }
  }
  if (cur.trim() !== "") out.push(cur);
  return out;
}

export interface ReadbackDraft {
  readonly subject: string;
  readonly lines: readonly string[];
}

/** The readback as the push step mails it: wrapped, unquoted, every line kept. */
export function readbackDrafts(mail: ReadbackMail): readonly ReadbackDraft[] {
  const lines = mail.lines.flatMap(wrapIndented);
  if (lines.length <= READBACK_DRAFT_LINES) return Object.freeze([Object.freeze({ subject: mail.subject, lines })]);
  // Each part keeps two lines for its "Part i of n." header and the blank after it.
  const room = READBACK_DRAFT_LINES - 2;
  const chunks: string[][] = [];
  let cur: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    // A choice line and its undo line stay together; a blank line never opens a part.
    const pairs = !line.startsWith("    ") && (lines[i + 1] ?? "").startsWith("    To undo:");
    const need = pairs ? 2 : 1;
    if (cur.length + need > room && cur.length > 0) {
      chunks.push(cur);
      cur = [];
    }
    if (cur.length === 0 && line === "") continue;
    cur.push(line);
  }
  if (cur.length > 0) chunks.push(cur);
  if (chunks.length > READBACK_PARTS_MAX) throw new RangeError("the readback is longer than its parts allow");
  const n = chunks.length;
  return Object.freeze(
    chunks.map((c, i) =>
      Object.freeze({ subject: `${mail.subject}, part ${i + 1} of ${n}`, lines: [`Part ${i + 1} of ${n}.`, "", ...c] }),
    ),
  );
}
