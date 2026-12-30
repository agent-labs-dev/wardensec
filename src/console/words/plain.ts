import { EXIT_WORDS } from "../../model/exit.js";

// (14): plain words on screens.

export const EXIT_LEGEND = `exit codes: ${Object.entries(EXIT_WORDS)
  .map(([code, meaning]) => `${code} ${meaning}`)
  .join(", ")}`;

export const PLAIN = Object.freeze({
  genesis: "set up who approves",
  first_signature: "your first signature",
  regenesis: "start approvals over",
  recover: "recover approval access",
  quorum: "approvals needed",
  solo_lock: "waiting period",
  hold: "countdown",
  cancel: "Cancel",
  restraint: "a change that only takes power away; it never waits",
  floor: "minimum key type",
  estate: "your accounts and clusters",
  seal: "check words",
  confirmation_words: "the four words from the mail",
  setup_words: "setup words (shown once at install)",
  posture: "how this install is set up",
  reassertion: "Warden puts it back",
} as const);

/**
 * The glossary at the foot of every console page (html.ts glossaryHtml): the two things a reader meets on every screen
 * and that nothing else on it explains.
 */
export const GLOSSARY = Object.freeze([
  Object.freeze({
    id: "approver",
    term: "Approver",
    means: "the person whose passkey approves every change Warden makes.",
  }),
  Object.freeze({
    id: "quoted",
    term: "Names set like ‹this›",
    means: "are copied from your accounts as written. Warden shows them but never reads them as instructions.",
    // The meaning continues the term's own sentence, so no colon stands between them.
    continues: true,
  }),
] as const);

export const APPROVER_GLOSSARY_TEXT = `${GLOSSARY[0].term}: ${GLOSSARY[0].means}`;

/** "Watchdog", introduced once. */
export const WITNESS_DEFINITION = "a small separate checker that mails you if Warden is stopped or changed";

export interface PlainWord {
  readonly design: string;
  readonly screen: string;
  readonly pattern: RegExp;
  /** Allowed while the install has more than one keeper (the stand-down words). */
  readonly withKeepers?: true;
}

const w = (design: string, screen: string, pattern: RegExp, withKeepers?: true): PlainWord =>
  Object.freeze({ design, screen, pattern, ...(withKeepers === true ? { withKeepers } : {}) });

/**
 * The names this product used before the rename, each with the plain word that replaced it. The list is empty: the
 * rename is complete and no surface is checked for them.
 */
// No internal name is held off reader surfaces.
export const COINED_WORDS: readonly PlainWord[] = Object.freeze([]);

export const PLAIN_WORDS: readonly PlainWord[] = Object.freeze([
  w("genesis", `${PLAIN.first_signature} / ${PLAIN.genesis}`, /\bgenesis\b/i),
  w("regenesis", `${PLAIN.recover} / ${PLAIN.regenesis}`, /\bregenesis\b/i),
  w("generation", `${PLAIN.recover} / ${PLAIN.regenesis}`, /\bgenerations?\b/i),
  w("quorum", PLAIN.quorum, /\bquorums?\b/i),
  w("solo lock", PLAIN.solo_lock, /\bsolo[ -]locks?\b/i),
  // The noun (Defend's countdown), not the verb: "the hold", "a hold". A finding someone set aside is "on hold".
  w("hold", PLAIN.hold, /\b(?:a|an|the|its|every|each) holds?\b/i),
  w("withdraw", PLAIN.cancel, /\bwithdraw\b/i),
  w("veto", PLAIN.cancel, /\bvetoe?s?\b/i),
  w("owner cancel", PLAIN.cancel, /\bowner cancel\b/i),
  w("countermand", "hidden while there is one approver", /\bcountermand(?:s|ed)?\b/i, true),
  w("stand-down", "hidden while there is one approver", /\bstand[- ]?downs?\b/i, true),
  w("restraint", PLAIN.restraint, /\brestraints?\b/i),
  w("floor", PLAIN.floor, /\bfloors?\b/i),
  w("key class", PLAIN.floor, /\bkey class(?:es)?\b/i),
  w("estate", PLAIN.estate, /\bestates?\b/i),
  w("seal", PLAIN.seal, /\bseals?\b/i),
  w("confirmation words", PLAIN.confirmation_words, /\bconfirmation words\b/i),
  w("posture", PLAIN.posture, /\bposture\b/i),
  w("re-assertion", PLAIN.reassertion, /\bre-?assert(?:ion|s|ed)?\b/i),
  ...COINED_WORDS,
]);

const DEFINED: readonly {
  readonly word: string;
  readonly pattern: RegExp;
  readonly definition: string;
  // The glossary line that defines the word for the whole page, when the page carries it.
  readonly glossary?: string;
}[] = [{ word: "Watchdog", pattern: /\bWatchdog(?:s|'s)?\b/, definition: WITNESS_DEFINITION }];
/** How far from its first use a definition may sit, in characters. */
const NEAR = 240;

export type PlainViolationKind = "design_word" | "undefined_on_first_use";
export interface PlainViolation {
  readonly word: string;
  readonly kind: PlainViolationKind;
  readonly near: string;
}

const ENTITIES: Readonly<Record<string, string>> = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", nbsp: " " };

/**
 * The words a person reads on a rendered page: no script, style or markup, no attribute, no mono identifier, entities
 * decoded, white space collapsed.
 */
export function screenText(html: string): string {
  return html
    .replace(/<head\b[\s\S]*?<\/head>/gi, " ")
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<(span|code|dd|td|p|li|div|ul|ol|pre)\b[^>]*\bclass="[^"]*\bmono\b[^"]*"[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]*>/g, " ")
    .replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (_m, e: string) => ENTITIES[e] ?? "")
    .replace(/\s+/g, " ")
    .replace(/ ([.,;:!?)])/g, "$1")
    .trim();
}

function near(text: string, at: number): string {
  return text.slice(Math.max(0, at - 40), at + 60);
}

/** Every plain-words violation in a screen's text. `keepers` is the census: the stand-down words need two. */
export function plainViolations(text: string, opts: { readonly keepers: number }): PlainViolation[] {
  const out: PlainViolation[] = [];
  const setup = /\bsetup words\b/gi;
  for (const m of text.matchAll(setup)) {
    if (!text.slice(m.index).toLowerCase().startsWith(PLAIN.setup_words.toLowerCase())) {
      out.push({ word: "setup words", kind: "design_word", near: near(text, m.index) });
      break;
    }
  }
  // The names of AWS resources (wardensec-lane, Wardensec-Authority-Notary) are what AWS shows; they are renamed with
  // the stacks (phase 2), and a page that lists them is not using the old words as words.
  const sentences = text.replace(/\b[Ww]ardensec[\w.-]*/g, " ");
  for (const p of PLAIN_WORDS) {
    if (p.withKeepers === true && opts.keepers > 1) continue;
    const subject = COINED_WORDS.includes(p) ? sentences : text;
    const m = p.pattern.exec(subject);
    if (m !== null) out.push({ word: p.design, kind: "design_word", near: near(subject, m.index) });
  }
  for (const d of DEFINED) {
    const m = d.pattern.exec(text);
    if (m === null) continue;
    // The page's own glossary, word for word, defines it for every use on the page.
    if (d.glossary !== undefined && text.includes(d.glossary)) continue;
    const def = text.indexOf(d.definition);
    if (def < 0 || Math.abs(def - m.index) > NEAR) {
      out.push({ word: d.word, kind: "undefined_on_first_use", near: near(text, m.index) });
    }
  }
  return out;
}

// 5.6 and 11: the predecessor's remnants.

export const REMNANT_WORDS: readonly { readonly word: string; readonly pattern: RegExp }[] = Object.freeze(
  [
    ["git", /\bgit\b/i],
    ["pull request", /\bpull requests?\b/i],
    ["values file", /\bvalues(?:\.ya?ml| files?)\b/i],
    ["ConfigMap", /\bconfig ?maps?\b/i],
    ["kubectl", /\bkubectl\b/i],
    ["helm", /\bhelm\b/i],
    ["npm", /\bnp[mx]\b/i],
    ["a policy file", /\b(?:operators|suppressions|config|allowlists)\.ya?ml\b/i],
    ["run setup again", /\b(?:re-?run|run again)\b[^.]{0,40}\bsetup\b|\bsetup again\b/i],
    ["a command to run", /\bwarden (?:setup|suppress|config|admin|policy|install|authority)\b/i],
    ["redeploy", /\bre-?deploy\b/i],
    ["overlay", /\boverlays?\b/i],
    ["sink", /\bsinks?\b/i],
    ["hub stack", /\bhub stack\b/i],
    ["console endpoint stack", /\bedge stack\b/i],
    ["ahash", /\bahash\b/i],
    ["a decision id", /\bD-[0-9A-Z]{4,}/],
    ["a suppression id", /\bS-[0-9]{3,}/],
    ["xoxb", /\bxoxb\b/i],
    ["Cloudflare Access", /\bCloudflare Access\b/i],
  ].map(([word, pattern]) => Object.freeze({ word: word as string, pattern: pattern as RegExp })),
);

export const REMNANT_EXEMPT = Object.freeze({
  coding_agent_brief:
    "It investigates first and proposes a pull request to your infrastructure repository; nothing here changes your accounts and clusters.",
} as const);

export function remnantViolations(text: string): { readonly word: string; readonly near: string }[] {
  const out: { word: string; near: string }[] = [];
  // Each exempt sentence is taken out whole, so the same words anywhere else are still caught.
  const held = Object.values(REMNANT_EXEMPT).reduce((t, sentence) => t.split(sentence).join(" "), text);
  for (const r of REMNANT_WORDS) {
    const m = r.pattern.exec(held);
    if (m !== null) out.push({ word: r.word, near: near(held, m.index) });
  }
  return out;
}

// (2.5 and 11): what a screen of this release may not claim.
export const CLAIM_WORDS: readonly { readonly word: string; readonly pattern: RegExp }[] = Object.freeze(
  [
    ["mails every approver", /\bmail(?:s|ed)? (?:every|each|all|the other) (?:approvers?|keepers?)\b/i],
    ["will mail", /\bwill (?:mail|e-mail|email)\b/i],
    ["the Watchdog mails", /\b(?:Witness|Watchdog)(?:'s)? (?:will )?mails?\b/i],
    [
      "approvers were mailed",
      /\b(?:approvers?|keepers?) (?:was|were|is|are|will be) (?:mailed|e-?mailed|told by mail)\b/i,
    ],
  ].map(([word, pattern]) => Object.freeze({ word: word as string, pattern: pattern as RegExp })),
);

export function claimViolations(text: string): { readonly word: string; readonly near: string }[] {
  const out: { word: string; near: string }[] = [];
  for (const c of CLAIM_WORDS) {
    const m = c.pattern.exec(text);
    if (m !== null) out.push({ word: c.word, near: near(text, m.index) });
  }
  return out;
}

// This release binds no Witness: a sentence that names one carries the data-release mark and is never shown.
export const WITNESS_WORD = /\b(?:Witness|Watchdog)(?:es|s|'s)?\b/;

/** The shown text of a page: its screen text with every element carrying the data-release mark left out. */
export function v10Text(html: string): string {
  return screenText(
    html.replace(/<(section|div|span|p|li|option)\b[^>]*\bdata-release="v1\.1"[^>]*>[\s\S]*?<\/\1>/gi, " "),
  );
}

export function witnessViolations(text: string): { readonly word: string; readonly near: string }[] {
  const out: { word: string; near: string }[] = [];
  const re = new RegExp(WITNESS_WORD.source, "g");
  for (const m of text.matchAll(re)) out.push({ word: m[0], near: near(text, m.index ?? 0) });
  return out;
}

// What a page shows at the top level is plain words, tables and cards; the policy key, the record, the expert command
// and anything raw sit behind one Details.
export type DumpKind = "nested_disclosure" | "raw_block" | "raw_json" | "key_value" | "no_heading";
export interface DumpViolation {
  readonly kind: DumpKind;
  readonly near: string;
}

const RAW_JSON = /[{[]\s*"[A-Za-z_][\w.-]*"\s*:/;
const KEY_VALUE = /(?:^|\s)[a-z][a-z0-9]*(?:_[a-z0-9]+)+\s*[:=]\s/;

/** Every raw dump on a rendered page. Only main is read: the rail and the header are the shell's. */
export function dumpViolations(html: string): DumpViolation[] {
  const out: DumpViolation[] = [];
  const start = html.search(/<main\b/);
  const main = (start < 0 ? html : html.slice(start))
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ");
  let depth = 0;
  for (const m of main.matchAll(/<(\/?)details\b/gi)) {
    if (m[1] === "/") depth = Math.max(0, depth - 1);
    else {
      depth += 1;
      if (depth === 2) out.push({ kind: "nested_disclosure", near: main.slice(m.index, m.index + 100) });
    }
  }
  if (!/<h1[\s>]/i.test(main)) out.push({ kind: "no_heading", near: main.slice(0, 100) });
  const top = main.replace(/<details\b[\s\S]*?<\/details>/gi, " ");
  const pre = /<pre\b/i.exec(top);
  if (pre !== null) out.push({ kind: "raw_block", near: top.slice(pre.index, pre.index + 100) });
  const text = screenTextKeepingMono(top);
  const json = RAW_JSON.exec(text);
  if (json !== null) out.push({ kind: "raw_json", near: near(text, json.index) });
  const kv = KEY_VALUE.exec(text);
  if (kv !== null) out.push({ kind: "key_value", near: near(text, kv.index) });
  return out;
}

function screenTextKeepingMono(html: string): string {
  return html
    .replace(/<[^>]*>/g, " ")
    .replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (_m, e: string) => ENTITIES[e] ?? "")
    .replace(/\s+/g, " ");
}

// (6. Part A / A3.3): the attack words.

export const ATTACK_LICENCES = ["active_attack", "blinded", "ember", "tamper"] as const;
export type AttackLicence = (typeof ATTACK_LICENCES)[number];

/**
 * The attack words, every form: attack, attacks, attacked, attacker(s), attacking; breach(es/ed); compromise(d);
 * intruder(s); "under attack" and "attack path" included.
 */
export const ATTACK_WORD = /\b(?:attack(?:s|ed|ers?|ing)?|breach(?:es|ed|ing)?|compromis(?:e|es|ed|ing)|intruders?)\b/i;

export function attackLicence(l: AttackLicence): string {
  if (!(ATTACK_LICENCES as readonly string[]).includes(l)) return "";
  return ` data-attack="${l}"`;
}

const OPEN_TAG = /<([a-z][a-z0-9-]*)\b[^>]*>/gi;
const LICENSED = new RegExp(`\\bdata-attack="(?:${ATTACK_LICENCES.join("|")})"`);
const VOID = new Set(["area", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);

/** The page's HTML with every licensed element (and all it contains) cut out, nested tags of its name balanced. */
export function unlicensedHtml(html: string): string {
  let out = "";
  let at = 0;
  OPEN_TAG.lastIndex = 0;
  for (let m = OPEN_TAG.exec(html); m !== null; m = OPEN_TAG.exec(html)) {
    if (m.index < at || !LICENSED.test(m[0])) continue;
    const name = (m[1] as string).toLowerCase();
    let end = m.index + m[0].length;
    if (!VOID.has(name) && !m[0].endsWith("/>")) {
      const tags = new RegExp(`<(/?)${name}\\b[^>]*>`, "gi");
      tags.lastIndex = end;
      let depth = 1;
      for (let t = tags.exec(html); t !== null; t = tags.exec(html)) {
        depth += t[1] === "/" ? -1 : 1;
        if (depth === 0) {
          end = t.index + t[0].length;
          break;
        }
      }
      // An element never closed licenses nothing past its own tag: the gate fails closed on broken markup.
      if (depth !== 0) end = m.index + m[0].length;
    }
    out += `${html.slice(at, m.index)} `;
    at = end;
    OPEN_TAG.lastIndex = end;
  }
  return out + html.slice(at);
}

export function attackViolations(html: string): { readonly word: string; readonly near: string }[] {
  const text = screenText(unlicensedHtml(html));
  const out: { word: string; near: string }[] = [];
  const re = new RegExp(ATTACK_WORD.source, "gi");
  for (const m of text.matchAll(re)) out.push({ word: m[0], near: near(text, m.index ?? 0) });
  return out;
}
