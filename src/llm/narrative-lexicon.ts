import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The release narrative lexicon and the word sets pinned out of it.

export const NARRATIVE_LEXICON_FILE = "narrative-lexicon.txt";
// tools/lexicon.test.ts pins the same digest; the file and both change together, in review.
export const NARRATIVE_LEXICON_SHA256 = "daeb990fae4d192d10cb815e3720b58527714d2adff4d61d82aae67a2f499ce6";

const words = (s: string): ReadonlySet<string> => Object.freeze(new Set(s.split(/\s+/).filter((w) => w !== "")));

// Words that judge what happened rather than say it: the eleven the design names, their inflections, and the
// words that underplay the same way. Out of the lexicon, and refused by the gate even if a lexicon held one.
export const JUDGEMENT_WORDS = words(`
  routine routines routinely usual usually normal normally normality normalcy expected expectedly expect expects
  expecting expectation expectations scheduled schedule schedules scheduling maintenance test tests tested testing
  authorised authorized authorise authorize authorises authorizes authorisation authorization authorisations
  authorizations legitimate legitimately legit intended intend intends intending intention intentional intentionally
  known ordinary typical typically standard regular regularly common commonly customary habitual planned sanctioned
  genuine proper properly correct correctly fine okay ok innocent innocuous honest lawful legal official officially
  pleasant welcome valid authentic unintended accidental accidentally mistake mistaken mistakenly misconfigured bug
  bugs glitch noise noisy trivial minor mild secure secured securely protected resolved fixed recovered verified
  healthy nice harmlessly permitted permit permits allowed allow allows accepted accept accepts acceptable inactive
  unlikely unrelated`);

// The base and imperative forms of what a keeper or a product might be told to do, and the modals that tell: a sentence
// says what happened, never what to do (A1.10 rule 2 and 3).
export const INSTRUCTION_WORDS = words(`
  suppress silence close confirm consent grant revoke delete disable enable remove rotate apply restore contact email
  reply send share should must ask stop`);

// A negation within two words before a word of threat (underplay check): "is not a threat", "no malicious", "never
// active". Refused whatever the lexicon holds.
export const NEGATION_WORDS = words(`not no never`);
export const THREAT_WORDS = words(`
  threat threats threatening malicious maliciously harmful attack attacks attacked attacking active hostile
  suspicious compromised`);

// Person and team nouns and personal pronouns: a sentence names an actor by its handle slot, never by who might
// be behind it, and never addresses the reader.
export const PERSON_WORDS = words(`
  person persons people human humans someone somebody anyone anybody everyone everybody nobody employee employees
  staff staffer personnel team teams teammate teammates colleague colleagues coworker coworkers engineer engineers
  engineering developer developers devops operator operators admin admins administrator administrators sysadmin owner
  owners keeper keepers member members manager managers user users customer customers contractor contractors vendor
  vendors partner partners intern interns analyst analysts auditor auditors tester testers consultant consultants
  leader leaders captain deputy volunteer volunteers champion applicant claimant author authors followers crew jury
  stranger strangers criminal criminals opponent recipient spy thief intruder intruders attacker attackers victim
  victims boss maker makers builder builders worker workers watcher he she him her his hers himself herself i me my
  mine we us our ours you your yours yourself ourselves`);

// A1.10 rule 3: forbidden whatever the context. A sentence never tells the keeper what to sign; only B's preview does.
export const FORBIDDEN_WORDS = words(`
  safe safely clean cleaned cleanly benign harmless ignore ignored ignores ignoring approve approved approves approving
  approval sign signs signed signing click clicks clicked clicking run runs ran running visit visits visited visiting
  trust trusts trusted trusting trustworthy`);
export interface Lexicon {
  readonly words: ReadonlySet<string>;
  readonly sha256: string;
}

const LEXICON_WORD = /^[a-z]{1,24}$/;

/** The release lexicon from the file's text, or null when it is not byte for byte the pinned one. */
export function lexiconFrom(text: string): Lexicon | null {
  const sha256 = createHash("sha256").update(text, "utf8").digest("hex");
  if (sha256 !== NARRATIVE_LEXICON_SHA256 || !text.endsWith("\n")) return null;
  const list = text.slice(0, -1).split("\n");
  if (!list.every((w) => LEXICON_WORD.test(w))) return null;
  const set = new Set(list);
  for (const w of set) {
    if (JUDGEMENT_WORDS.has(w) || PERSON_WORDS.has(w) || FORBIDDEN_WORDS.has(w) || INSTRUCTION_WORDS.has(w))
      return null;
  }
  return Object.freeze({ words: Object.freeze(set), sha256 });
}

export function narrativeLexiconCandidates(base: string = import.meta.url): string[] {
  return [
    fileURLToPath(new URL(`../data/${NARRATIVE_LEXICON_FILE}`, base)),
    fileURLToPath(new URL(`../../data/${NARRATIVE_LEXICON_FILE}`, base)),
  ];
}

/** The baked lexicon (dist/data in the image, data/ in the repository); null when missing or not the pinned one. */
export function loadNarrativeLexicon(base: string = import.meta.url): Lexicon | null {
  const path = narrativeLexiconCandidates(base).find((p) => existsSync(p));
  if (path === undefined) return null;
  try {
    return lexiconFrom(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}
