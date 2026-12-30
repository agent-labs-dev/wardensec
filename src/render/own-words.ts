import { type Finding, FindingState } from "../model/finding.js";
import { RunState } from "../model/manifest.js";
import { projectedScalars } from "../rules/evidence-view.js";
import { findingContextWords } from "../rules/finding-words.js";
import { keyPostureWords } from "./key-posture.js";
import { ATTCK_NAMES, CHECK_COPY, checkKey, copyFor, TEMPLATE_STEPS } from "./templates.js";

// The words a report is written in. An account may well hold a tag called "environment" or a cluster called "console":
// inside one of Warden's own sentences that is Warden's word, and refusing it would refuse the report. The lists are
// closed, and own-words.test.ts holds them equal to the sentences: a word that is not here is read as the account's.
// A word is judged alone. A longer name is Warden's only as a run of one fixed text: "environment.console" is two of
// its words and none of its phrases.

// layouts.ts headerFor: fixed sentences around counts and rule ids.
const HEADER_WORDS: ReadonlySet<string> = new Set(
  (
    "a an board but check checks complete critical did environment finding findings first for found from high info " +
    "look low medium need needs new not nothing of on part partial picture ran read run starts the this time today " +
    "unread warden was"
  ).split(" "),
);

// The same sentences whole, without their counts and rule ids, compared in lower case.
const HEADER_PHRASES: readonly string[] = [
  "Warden did not complete this run",
  "first run: the picture the environment starts from",
  "part of the environment was unread",
  "part of the environment unread",
  "partial read",
  "finding needs a look",
  "findings need a look",
  "a new check ran first time",
  "new checks ran first time",
  "a new check ran for the first time",
  "new checks ran for the first time",
  "a new check first run",
  "new checks first run",
  "new check",
  "findings on the board",
  "nothing new, but part of the environment was unread",
  "nothing new today",
].map((phrase) => phrase.toLowerCase());

// The fixed sentences under the header. Words under six letters are left out: the gate never judges one alone.
const SENTENCE_WORDS: ReadonlySet<string> = new Set(
  (
    "abandoned absent accept acceptable accepted access account account-wide accounts across action activity " +
    "address adjacent admins adopts advisory against agents alerts allowed allowlists allows almost already always " +
    "analysis answer anything applicable applied approval approver arrived attacker-controlled auditor awaiting " +
    "backlog baseline becomes before behavioral behind below-threshold blocked blocks bootstrap branch bucket " +
    "buckets budget bundle canary cannot capped carries ceiling change changed changes channel checked cluster " +
    "clusters coding collect collector collectors commit compact compared computed config configuration configured " +
    "console context continued contradicted control control-plane controls copied counted counts coverage creates " +
    "credential credentials credits crypto-signing current custom dashboard deadline decision decisions declared " +
    "declares deliberate deliver delivery demoted denied denies deny-all deployer design destination detail " +
    "detailed detector dialled digest direct discarded disputed divider during egress eks-audit emitted enabled " +
    "endpoint engagement enroll entered entries envelope events everyone everything evidence exceeds exception " +
    "exceptions excluded excludes exempt exists expected expires expiring failed failure fields finish finished " +
    "fixture folded follow footer freshness further global grants happen happened hard-coded header history " +
    "hub-only identities identity image-registry including incomplete independent infrastructure inside install " +
    "instead instructions intact intentionally-public invariant investigation issued itself kept-idle-by-design " +
    "known-external kube-apiserver kubernetes lapses learning ledger lifecycle likely limits listed listing " +
    "log-profile log-volume longer looked management marked measured median member message mismatch missed missing " +
    "models narrative network never-post nobody normal normally number observed oldest operator operators opinion " +
    "organization organization-wide output outside overflow overran parked part-way passed paused payload pinned " +
    "planned points policy positive positives posted prefix previous principal principals projected promised " +
    "promoted prompt provider quarantine quarantined quoted quotes rather re-appear re-check re-checked re-posted " +
    "re-registration re-render re-renders reachability reached read-only reader reason rebuilt receipt record " +
    "recorded records redeploy reduced refuse refused refuses region regional regions register registries registry " +
    "rejected release reminder reminders removal removed removing render rendered repair repeated replace report " +
    "reported reports request resident resolved resource result retained reused review reviewed reviews rotating " +
    "routable router rules-only runbook runbooks scanner scopes second secret secrets section self-check " +
    "self-checks served serves service service-linked sessions setting settings severity shadow should signature " +
    "signed signin sitting skipped smaller something speaks spending standing starting stated stopped stream " +
    "streams suggested suggests summary supported suppress suppressed suppressions suspect switch terraform thread " +
    "throttled tomorrow tripped unavailable unchanged unchecked unconfirmed undone unknown unmeasured unobserved " +
    "unreachable unreadable unresolved unsettled unverified usable usually values verdicts verification verified " +
    "verify version violation visited volume waiting watched watching weekly window withheld within without writes " +
    "written yourself"
  ).split(" "),
);

// A state is printed by its name.
const STATE_WORDS: ReadonlySet<string> = new Set(
  [...FindingState.options, ...RunState.options].map((state) => state.toLowerCase()),
);

/** Whether a word, or a run of words as it stands between two others, is Warden's. Lower case. */
type Own = (text: string) => boolean;

const TOKEN = /[a-z0-9]+(?:-[a-z0-9]+)*/g;
const ONE_WORD = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const WORD_CHAR = /[a-z0-9-]/i;

// `run` stands in `text` with no word cut at either end.
function holdsRun(text: string, run: string): boolean {
  for (let at = text.indexOf(run); at !== -1; at = text.indexOf(run, at + 1)) {
    if (!WORD_CHAR.test(text.charAt(at - 1)) && !WORD_CHAR.test(text.charAt(at + run.length))) return true;
  }
  return false;
}

export const headerWord: Own = (text) =>
  ONE_WORD.test(text) ? HEADER_WORDS.has(text) : HEADER_PHRASES.some((phrase) => holdsRun(phrase, text));

/** The words of a report's body: the sentences', and those of the fixed copy for the findings it shows. */
export function bodyWord(findings: readonly Finding[]): Own {
  let copy: { readonly texts: readonly string[]; readonly words: ReadonlySet<string> } | undefined;
  return (text) => {
    if (headerWord(text) || SENTENCE_WORDS.has(text) || STATE_WORDS.has(text)) return true;
    copy ??= fixedCopy(findings);
    return ONE_WORD.test(text) ? copy.words.has(text) : copy.texts.some((t) => holdsRun(t, text));
  };
}

function fixedCopy(findings: readonly Finding[]) {
  const texts = new Set<string>();
  for (const f of findings) {
    const { label, what, why, fix, next, agent, runbook } = copyFor(f);
    const step = TEMPLATE_STEPS[runbook];
    const facts = projectedScalars(f);
    const text = [
      label,
      what,
      why,
      fix,
      next,
      agent,
      step.step,
      step.short,
      ...f.attack.attck.map((id) => ATTCK_NAMES[id]),
      // Fixed sentences the finding's facts choose between.
      ...findingContextWords(f.rule_id, facts),
      ...keyPostureWords(facts),
    ];
    // A title is Warden's own only where its copy is on file; one made from a name is not.
    if (Object.hasOwn(CHECK_COPY, checkKey(f.rule_id, f.title))) text.push(f.title);
    for (const t of text) if (t) texts.add(t.toLowerCase());
  }
  return { texts: [...texts], words: new Set([...texts].flatMap((t) => t.match(TOKEN) ?? [])) };
}

const PLAIN = /^[a-z][a-z ,;:.-]*$/i;

/**
 * Whether `text` holds `name` anywhere but in Warden's own words. Each place is judged by the whole words around it:
 * "deploy" inside "deployer" is Warden's, "environment" inside "environment-billing" is the account's.
 */
export function namesTheAccount(text: string, name: string, own: Own): boolean {
  if (!PLAIN.test(name)) return text.includes(name);
  for (let at = text.indexOf(name); at !== -1; at = text.indexOf(name, at + 1)) {
    let from = at;
    let to = at + name.length;
    while (from > 0 && WORD_CHAR.test(text.charAt(from - 1))) from -= 1;
    while (to < text.length && WORD_CHAR.test(text.charAt(to))) to += 1;
    if (!own(text.slice(from, to).toLowerCase())) return true;
  }
  return false;
}
