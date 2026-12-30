import {
  MAX_ATTESTATION_OBJECT_BYTES,
  MAX_CREDENTIAL_ID_BYTES,
  MAX_RSA_BITS,
  MIN_RSA_BITS,
} from "../authority/kernel/attest.js";
import { COSE_ED25519, KEEPER_ALGS } from "../authority/kernel/cose-algs.js";
import {
  removalStackRow,
  WARRANT_DATA,
  WARRANT_IDENTIFIERS,
  WARRANT_LICENCE_TEXT,
} from "../authority/kernel/describe.js";
import { MANAGED_TEMPLATES } from "../authority/kernel/describe-templates.js";
import { CLAIM_FIELDS, MAX_SPKI_BYTES } from "../authority/kernel/enrol.js";
import { INVITE_MAX_MS } from "../authority/kernel/keepers.js";
import { decommissionWindow } from "../authority/kernel/kinds/install-decommission.js";
import { modelTargetContent, modelTargetReader } from "../authority/kernel/policykeys/model-target.js";
import { LARGE_RECORD_KINDS } from "../authority/kernel/record.js";
import { SEAL_WORDS } from "../authority/kernel/seal.js";
import { ED25519_SPKI_PREFIX, P256_SPKI_PREFIX } from "../authority/kernel/webauthn.js";
import { FIRST_SIGNATURE_WORDS } from "../authority/words/first-signature.js";
import { NOT_PROVEN, PASSKEY_NAME_PREFIX, SPARE_BUTTON, SPARE_TRAP } from "../authority/words/keyclass.js";
import { SEND_TEST_APPROVAL } from "../authority/words/run-request.js";
import { CONSOLE_CSS, FAVICON_LINK } from "../console/css.js";
import { THEME_TOGGLE_HTML, themeHead } from "../console/theme.js";
import { DISPLAY_SWAPS } from "../defend/display-words.js";
import { ADMIN_WORDS, CONSUMER_WORDS, IMPACT_WORDS, NOT_SELF_UNDONE, STOPS_IDENTITY } from "../defend/impact-words.js";
import {
  actionWords,
  HELD_HEADING,
  HELD_PREVIEW,
  KEEPER_TASK_TEMPLATES,
  PLAN_CAVEAT_WORDS,
  PLAN_REFUSAL_WORDS,
} from "../defend/plan-words.js";
import {
  ACTION_WORDS,
  BLAST_LABELS,
  CAVEAT_WORDS,
  INVERSE_RULE_WORDS,
  MANAGED_TARGET_WORDS,
  REFUSAL_WORDS,
  SESSION_CUTOFF_WORDS,
  STANDING_TARGET_WORDS,
  STEP_WORDS,
} from "../defend/words.js";
import { OPERATOR_LIMITS } from "../model/limits.js";
import { MEASURED_MODELS, measurementLabel, modelApprovalLines } from "../model/model-choice.js";
import { PROOF_RECORD_NOTE } from "../proof/wdp2/note.js";
import { escHtml } from "../render/html-escape.js";
import {
  CAVEATS,
  DEFEND_ACTIONS,
  ECS_TASK,
  INVERSE_RULES,
  LISTENER_ARN,
  LISTENER_POLICIES,
  SSL_POLICY,
  STEP_OP_IDS,
  TLS_CLIENT,
} from "../verifier/actions/table.js";
import {
  AWS_TARGET_TYPES,
  BLAST_KEYS,
  CLASSES,
  DEFEND_CTX,
  type DefendTarget,
  INTENTS,
  K8S_KINDS,
  MAX_BODY_BYTES,
  MAX_PLAN_BYTES,
  MAX_SPAN_S,
} from "../verifier/parse.js";
import {
  CAP_KEYS,
  CONSUMER_KINDS,
  DRY_RUN_METHODS,
  DRY_RUN_OUTCOMES,
  ENTRIES,
  EVIDENCE_STATES,
  FOLLOW_ACTS,
  KEEPER_TASK_CODES,
  KEEPER_TASK_TARGETED,
  MAX_FOLLOW_SPAN_S,
  MAX_FOLLOW_TARGETS,
  MAX_KEEPER_TASKS,
  MAX_PLAN_BODY_BYTES,
  MAX_PLAN_SPAN_S,
  MAX_PREVIEW_LINE_CHARS,
  MAX_PREVIEW_LINES,
  MAX_STEPS,
  PLAN_ACTION_IDS,
  PLAN_CAVEATS,
  PLAN_CTX,
  PLAN_KIND,
  PLAN_REFUSALS,
  STAGES,
  TRANCHES,
} from "../verifier/plan/records.js";
import { DEFEND_TARGET_JS } from "./defend-target.js";
import { SIGNER_FONT_MONO400, SIGNER_FONT_SANS400, SIGNER_FONT_SANS600 } from "./fontdata.js";
import { MAX_GENESIS_RECORD_BYTES, MAX_LINK, MAX_RECORD_BYTES, MAX_STATEMENT_CHARS } from "./limits.js";
import { STATEMENT_LINES_JS } from "./statement-lines.js";

// The signer's two pages, served by their own pod on console.signing_hostname. The page is the
// security boundary of a decision: WebAuthn shows a person the site, never the content, so this page — not the console
// — reads the decision from its own URL fragment, says in plain words what it does, computes the hash the passkey
// signs, and posts the assertion back. The server embeds only the console's origin and the instance id, both from
// config; everything else comes from the fragment, which never reaches a server. No request leaves the page but the one
// form post (CSP connect-src 'none', form-action the console), and every value is written with textContent.

// `sign` and `register` are the version 1 pages (decisions and operator passkeys); `warrant` and `enrol` are the
// version 2 pages (authority records and keeper passkeys).
export type SignerPage = "sign" | "register" | "warrant" | "enrol";

export interface SignerPageInput {
  page: SignerPage;
  nonce: string;
  // https://<console.hostname>: the only place the page may post to.
  consoleOrigin: string;
  instanceId: string;
  signingHostname: string;
  /**
   * the install's genesis hash from the signer's own deploy config (server.ts SignerConfig), when it has one. A response
   * plan's install check words are computed from it and not from the link; absent, they come from the link.
   */
  installSha256?: string;
  /**
   * the heartbeat warning in fixed words (src/verifier/heartbeat.ts heartbeatWarning),
   * read by the server from the verifier's heartbeat object; null or absent when Defend checked in within two minutes.
   * Shown only above a response plan.
   */
  defendHeartbeat?: string | null;
}

const TITLE: Readonly<Record<SignerPage, string>> = {
  sign: "Sign a decision",
  register: "Register a passkey",
  warrant: "Sign a record",
  enrol: "Make a passkey",
};

// The three faces, embedded: the signer serves no file, so each travels in the page as a data: URI under font-src data:
// (signer/server.ts). Inter 600 is the headings and the wordmark, Inter 400 the text, Plex Mono 400 the
// ids, seal words and labels. The names after each family in the console's stacks draw the text until a face decodes.
const FACE = (family: string, weight: number, b64: string): string =>
  `@font-face{font-family:"${family}";font-style:normal;font-weight:${weight};font-display:swap;src:url(data:font/woff2;base64,${b64}) format("woff2")}`;
export const SIGNER_FACES = [
  FACE("Inter", 600, SIGNER_FONT_SANS600),
  FACE("Inter", 400, SIGNER_FONT_SANS400),
  FACE("IBM Plex Mono", 400, SIGNER_FONT_MONO400),
].join("\n");

// The console's look, so an operator recognises the product, with larger type for what is being signed and a masthead
// that names this host, so an operator also recognises that this is not the console.
export const SIGNER_CSS = `${SIGNER_FACES}
${CONSOLE_CSS}
:root{--t-11:var(--t-13);--t-12:var(--t-13);--t-14:var(--t-15);--t-17:var(--t-20);--t-22:var(--t-20);--t-30:var(--t-28)}
header.top{border-bottom:var(--hairline) solid var(--line-3)}
header.top .brand{align-items:center;font-size:var(--t-22);letter-spacing:var(--ls-22);line-height:var(--lh-tight)}
header.top .brand svg{display:block;flex:none;fill:currentColor;fill-rule:evenodd}
header.top .install{font-size:var(--t-13);color:var(--fg-2);overflow-wrap:anywhere}
header.top .who{max-width:calc(100% - var(--h-button) - var(--s-3))}
body>main#signer{max-width:720px;padding:var(--s-8) var(--s-4) var(--s-12)}
/* The warrant. One page, one sentence, one button. The sentence, the class in words and the field values are Inter,
   as in the console; ids, seal words, fingerprints and labels are Plex Mono. A raised sheet on Ink with a hairline and
   no shadow. The only Paper block on it is the "Sign with your passkey" button. Brass marks the signed state
   and nothing else: everything unsigned is neutral, the check picture included. */
section.warrant,section.decision{background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);
padding:var(--s-6);margin:0 0 var(--s-4)}
section.warrant h2,section.decision h2{font:var(--w-semibold) var(--t-20)/1.3 var(--sans);letter-spacing:var(--ls-22);
color:var(--fg-1);margin:0 0 var(--s-3)}
section.warrant p.class-words{font:var(--w-regular) var(--t-17)/var(--lh-prose) var(--sans);letter-spacing:var(--ls-17);
color:var(--fg-2);margin:0 0 var(--s-5)}
section.warrant dl,section.decision dl{display:grid;grid-template-columns:fit-content(45%) minmax(0,1fr);
gap:var(--s-3) var(--s-5);margin:var(--s-4) 0;padding-top:var(--s-4);max-width:none;border-top:var(--hairline) solid var(--line-1)}
dt{font:var(--w-regular) var(--t-12)/var(--lh-row) var(--mono);color:var(--fg-3);padding-top:var(--s-05)}
main#signer dl:not([class])>dt{margin:0;font-weight:var(--w-regular);color:var(--fg-3)}
section.warrant dd,section.decision dd,dd{margin:0;font:var(--w-regular) var(--t-15)/var(--lh-row) var(--sans);
letter-spacing:var(--ls-15);color:var(--fg-1);overflow-wrap:anywhere}
.context,section.context p.context-text{font-style:italic}
p.context-label,p.seal-label,p.fingerprint-label{font:var(--w-regular) var(--t-11)/var(--lh-row) var(--mono);color:var(--fg-3);margin:0 0 var(--s-1)}
main button{margin:var(--s-2) 0;height:44px;padding:0 var(--s-6);font-size:var(--t-15)}
/* The new key's fingerprint is the largest element on the page, grouped in fours: comparing it with what the
   console shows is the one check a person can make that a key was not substituted between the two screens. */
p.fingerprint{font:var(--w-regular) 28px/1.3 var(--mono);letter-spacing:.04em;margin:var(--s-2) 0;user-select:all;overflow-wrap:anywhere;color:var(--fg-1)}
label input{margin-top:var(--s-1)}
main#signer input:not([type="checkbox"]):disabled{border-style:dashed;color:var(--fg-3);cursor:not-allowed}
/* The seals: the install's and the decision's, side by side, each a words block above its sigil. */
section.seals{display:flex;gap:var(--s-4);flex-wrap:wrap;margin:0 0 var(--s-4)}
div.seal{flex:1 1 220px;min-width:0;padding:var(--s-3) var(--s-4);background:var(--bg-0);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
.seal-words{font:var(--w-regular) var(--t-15)/var(--lh-row) var(--mono);color:var(--fg-1);margin:var(--s-1) 0 var(--s-3);overflow-wrap:anywhere}
.sigil{display:grid;grid-template-columns:repeat(8,7px);gap:3px;padding:6px;width:max-content;background:var(--bg-0);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
.sigil .cell{width:7px;height:7px;display:block}
.sigil .seal{background:var(--fg-1)}
.sigil .paper{background:var(--line-1);opacity:.55}
p.line,p.class-words{margin:var(--s-15) 0}
main#signer>h1+.flash{margin-top:var(--s-4)}
p.ash,section.context{color:var(--muted)}
/* A response plan: one block per step, the verb at 600 and the target in mono, the notes indented and muted. */
ol.sign-steps{list-style:none;margin:0 0 var(--s-4);padding:0;border-top:var(--hairline) solid var(--line-1);max-width:none}
ol.sign-steps>li{display:grid;grid-template-columns:28px minmax(0,1fr);gap:var(--s-3);padding:var(--s-3) var(--s-2);border-bottom:var(--hairline) solid var(--line-1)}
ol.sign-steps .n{font:var(--w-regular) var(--t-13)/var(--lh-row) var(--mono);color:var(--fg-3)}
ol.sign-steps p{margin:0;color:var(--fg-1);font-size:var(--t-15)}
ol.sign-steps .verb{font-weight:var(--w-semibold)}
ol.sign-steps p.step-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-2)}
ol.sign-steps .tag{font:var(--w-semibold) var(--t-11)/1 var(--mono);color:var(--fg-2);border:var(--hairline) solid var(--line-3);border-radius:var(--r);padding:var(--s-05) var(--s-15)}
ol.sign-steps .tag-critical{border-color:var(--wd-caution);color:var(--wd-caution);font-weight:var(--w-semibold)}
ol.sign-steps p.step-target{font:var(--w-regular) var(--t-13)/1.45 var(--mono);overflow-wrap:anywhere;margin:var(--s-05) 0 var(--s-1)}
ol.sign-steps p.note{margin:var(--s-05) 0 0 var(--s-3);color:var(--fg-3);font-size:var(--t-13)}
ol.sign-steps p.note.does{margin-left:0;color:var(--fg-2);font-size:var(--t-14)}
/* What breaks if this plan is signed: the console's card, in the same four rows. */
section.decision-card{margin:0 0 var(--s-4)}
main#signer dl.card{display:grid;grid-template-columns:minmax(0,1fr);gap:0;margin:0}
dl.card>div{display:grid;grid-template-columns:minmax(9.5rem,11rem) minmax(0,1fr);gap:var(--s-1) var(--s-4);padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
main#signer dl.card dt{margin:0;font:var(--w-semibold) var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-2)}
main#signer dl.card dd{margin:0;min-width:0}
dl.card p{margin:0;color:var(--fg-1);font-size:var(--t-15);max-width:var(--w-prose)}
dl.card ul.stops{list-style:none;margin:0;padding:0;display:grid;gap:var(--s-3);max-width:none}
dl.card li{margin:0}
dl.card b{font-weight:var(--w-semibold);overflow-wrap:anywhere}
dl.card p.more{margin-top:var(--s-3);color:var(--fg-3);font-size:var(--t-13)}
dl.card p.use,ol.sign-steps p.use{color:var(--fg-2);font-size:var(--t-13)}
dl.card p.use.amber,ol.sign-steps p.use.amber,p.admin.not_confirmed,dl.card p.admin.not_confirmed{color:var(--warn)}
dl.card p.use.muted,ol.sign-steps p.use.muted,dl.card p.admin.checked{color:var(--fg-3)}
section.decision-card>p.flash.admin.found{border-color:var(--sev-critical);border-left-width:3px}
ol.sign-steps p.note.ends{margin-left:0}
ol.sign-steps details.step-more{margin:var(--s-1) 0 0}
ol.sign-steps details.step-more>summary{color:var(--fg-2);font-size:var(--t-13);padding:var(--s-1) 0}
label.field{display:block;margin:var(--s-4) 0;font:var(--w-regular) var(--t-15)/1.3 var(--sans);color:var(--fg-1)}
label.field input{display:block;box-sizing:border-box;width:100%;max-width:360px;height:44px;margin:var(--s-2) 0 0}
p.undo-line{color:var(--fg-2)}
p.way-back{margin:var(--s-4) 0 0;font-size:var(--t-13)}
p.way-back a{display:inline-flex;align-items:center;min-height:44px}
section.plan-blocks .follow,section.plan-blocks .sign-tail{color:var(--fg-2)}
section.plan-blocks .tasks-head{margin:var(--s-3) 0 var(--s-1);color:var(--fg-1);font-weight:var(--w-semibold)}
section.plan-blocks ul{margin:0 0 var(--s-4);padding-left:var(--s-5);color:var(--fg-2)}
/* Two principals whose names are easy to confuse: the console's caution style, both full names one above the other. */
div.look-alike{border-left:3px solid var(--wd-caution);background:var(--bg-2);border-radius:var(--r);padding:var(--s-3) var(--s-4);margin:var(--s-2) 0}
ol.sign-steps div.look-alike p.look-head{font-weight:var(--w-semibold);margin:0 0 var(--s-2)}
div.look-alike p.look-head::before{content:"! ";color:var(--wd-caution)}
ol.sign-steps div.look-alike p.look-label{font-size:var(--t-13);color:var(--fg-2)}
ol.sign-steps div.look-alike p.look-name{font:var(--w-semibold) var(--t-17)/1.35 var(--mono);overflow-wrap:anywhere}
ol.sign-steps div.look-alike p.look-arn{font:var(--w-regular) var(--t-13)/1.45 var(--mono);color:var(--fg-2);overflow-wrap:anywhere;margin:0 0 var(--s-2)}
ol.sign-steps div.look-alike p.note{margin:0;color:var(--fg-1)}
/* A page that signs nothing: what to do next, and the way back. */
p.guide{margin:0 0 var(--s-4);color:var(--fg-2)}
p.back a.button{display:inline-flex;align-items:center}
section.decision details.exact-record{margin:var(--s-4) 0 0;border-top:var(--hairline) solid var(--line-1)}
section.decision details.exact-record>section.seals{margin:var(--s-3) 0 0}
details.exact-record>pre.exact-text{margin:var(--s-3) 0 0;padding:var(--s-3);background:var(--bg-0);border:var(--hairline) solid var(--line-1);border-radius:var(--r);font:var(--w-regular) var(--t-13)/1.5 var(--mono);color:var(--fg-2);white-space:pre-wrap;overflow-wrap:anywhere}
details.exact-record{margin:0 0 var(--s-4)}
details.exact-record>summary{color:var(--fg-2);padding:var(--s-2) 0}
details.exact-record .plan-line{margin:0 0 var(--s-1);font:var(--w-regular) var(--t-13)/1.5 var(--mono);color:var(--fg-1)}
details.exact-record .plan-line.sub{padding-left:var(--s-5);color:var(--fg-2)}
details.exact-record .plan-line.tranche{margin-top:var(--s-3);font-weight:var(--w-semibold)}
/* The sign bar: the six check words beside the one button, in a card of its own after everything it signs. It is in the
   flow and never pinned, so it cannot cover a field of the record. */
div.sign-bar{position:static;display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:var(--s-4) var(--s-5);margin:var(--s-5) 0 0;padding:var(--s-5);background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
.sign-bar-words{min-width:0}
.sign-bar-words:empty{display:none}
main#signer>p.status,main#signer>.sign-bar~p.flash{margin:var(--s-3) 0 0;scroll-margin:var(--s-3)}
p.sign-bar-label{margin:0 0 var(--s-2);font:var(--w-regular) var(--t-12)/1.3 var(--sans);color:var(--fg-3)}
div.sign-bar:has(.sign-gate){grid-template-columns:minmax(0,1fr)}
div.sign-bar:has(.sign-gate)>button.primary{justify-self:start}
ol.check-words,ol.seal-chips{list-style:none;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:var(--s-2);margin:var(--s-1) 0 0;padding:0;max-width:420px}
ol.check-words li,ol.seal-chips li{margin:0;padding:var(--s-15) var(--s-2);text-align:center;font:var(--w-regular) var(--t-15)/1.3 var(--mono);color:var(--fg-1);background:var(--bg-0);border:var(--hairline) solid var(--line-3);border-radius:var(--r);overflow-wrap:anywhere}
div.sign-bar button.primary{margin:0;height:44px;padding:0 var(--s-6);font-size:var(--t-15);white-space:nowrap}
/* The plan's id beside its six words, at the size and in the face the console draws them in. The typed gate sits under
   them: a plan's button waits for the first two words typed. */
p.plan-id{margin:0 0 var(--s-2);font:var(--w-regular) var(--t-17)/1.3 var(--mono);color:var(--fg-1)}
p.plan-id .plan-id-label{font-family:var(--sans);font-size:var(--t-12);color:var(--fg-3);margin-right:var(--s-2)}
.sign-gate{min-width:0}
.sign-gate label{display:block;margin:0 0 var(--s-1);font:var(--w-regular) var(--t-15)/1.3 var(--sans);color:var(--fg-1)}
.sign-gate input{display:block;width:100%;max-width:360px;height:44px;margin:0;padding:0 var(--s-3);font:var(--w-regular) var(--t-17)/1.3 var(--mono);color:var(--fg-1);background:var(--bg-0);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
.sign-gate p[hidden]{display:none}
.sign-gate input:focus-visible{outline:2px solid var(--fg-1);outline-offset:2px}
.sign-gate input[aria-invalid="true"]{border-color:var(--warn)}
.sign-gate p.sign-gate-error{margin:var(--s-1) 0 0;padding:var(--s-2) var(--s-3);font:var(--w-regular) var(--t-15)/1.3 var(--sans);color:var(--fg-1)}
/* A Defend act: its own layout, a 3 px neutral rule over the heading (an unsigned plan is neutral), and the target in
   full in the mono face at the largest size on the page, broken only after / and :. */
section.defend-act{border-top:3px solid var(--line-3);padding:var(--s-4) 0 0;margin:0 0 var(--s-4)}
/* The signed state: a brass border and label, and the kit's one-color mark drawn in brass beside it. */
main#signer .flash.ok{border-color:var(--signed);color:var(--signed)}
svg.seal-mark{display:block;flex:none;margin:0 0 var(--s-2);fill:var(--signed);fill-rule:evenodd}
svg.seal-mark[hidden]{display:none}
section.defend-act h2{font:var(--w-semibold) var(--t-20)/1.3 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-3)}
p.arn{font:var(--w-regular) 28px/1.3 var(--mono);letter-spacing:.02em;margin:var(--s-2) 0 var(--s-4);user-select:all;color:var(--fg-1);overflow-wrap:break-word}
section.context{padding:var(--s-3) var(--s-4);border-top:var(--hairline) solid var(--line-1);margin:0 0 var(--s-4)}
section.statement{padding:var(--s-3) var(--s-4);border-top:var(--hairline) solid var(--line-1);margin:0 0 var(--s-4)}
/* The first signature: what is signed at a glance, the detail folded by group. Rows keep the kernel's words. */
header.top .brand{white-space:nowrap}
section.warrant dl,section.decision dl{align-items:baseline}
section.enrol h2{font-size:var(--t-22);letter-spacing:var(--ls-22);line-height:1.25}
section.seals.enrol-seals div.seal{flex:1 1 100%;display:grid;grid-template-columns:auto minmax(0,1fr);grid-template-areas:"label label" "sigil chips";column-gap:var(--s-4);align-items:center}
section.seals.enrol-seals div.seal>p.seal-label{grid-area:label}
section.seals.enrol-seals ol.seal-chips{grid-area:chips}
svg.sigil-svg{grid-area:sigil;display:block;box-sizing:border-box;width:80px;height:80px;padding:4px;margin-top:var(--s-1);background:var(--bg-0);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
svg.sigil-svg path{fill:var(--fg-1)}
svg.sigil-svg path.sigil-off{fill:var(--line-1);opacity:.55}
section.warrant dl.glance{margin:0 0 var(--s-4);padding-top:var(--s-3)}
dl.glance dt.hash{font:var(--w-regular) var(--t-12)/var(--lh-row) var(--mono);color:var(--fg-3)}
/* A hash is always two lines of 32, so two hashes are compared line by line. The text is the hash, nothing added. */
.hash-pair{display:block;width:max-content;max-width:100%;font:var(--w-regular) var(--t-12)/1.5 var(--mono);color:var(--fg-2);user-select:all}
.hash-pair>span{display:block;white-space:nowrap}
/* The exact value a change signs: whole, in the open, never behind a scroll. */
section.warrant dd.exact-value,section.decision dd.exact-value{font:var(--w-regular) var(--t-13)/1.5 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere}
/* What the page cannot read in the signed text is under one label that says whose word it is. */
p.claim-label{margin:var(--s-4) 0 var(--s-1);font:var(--w-regular) var(--t-12)/var(--lh-row) var(--mono);color:var(--fg-3)}
section.template-does{margin:var(--s-4) 0;padding:var(--s-3) var(--s-4);background:var(--bg-0);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
section.template-does h3{margin:0 0 var(--s-2);font:var(--w-semibold) var(--t-15)/1.3 var(--sans);color:var(--fg-1)}
section.template-does p{margin:0 0 var(--s-2);color:var(--fg-1)}
section.template-does ul{margin:0;padding-left:var(--s-5);color:var(--fg-2)}
/* A page that will not sign: one framed card, its title, why, and the way back. */
section.decision.refusal-card{max-width:560px;margin:var(--s-8) auto;padding:var(--s-6)}
section.decision.refusal-card h1{margin:0 0 var(--s-4)}
section.decision.refusal-card p.back{margin:var(--s-4) 0 0}
section.decision.refusal-card p.guide:last-child{margin-bottom:0}
dd.setup-summary{overflow-wrap:anywhere}
dd.setup-summary ul{display:grid;gap:var(--s-1);list-style:none;margin:0;padding:0}
dd.setup-summary li{margin:0}
dd.setup-summary p{margin:var(--s-1) 0 0}
p.glance-off{margin:0 0 var(--s-4);color:var(--fg-2)}
.muted-value{color:var(--fg-3)}
details.rows-group{margin:0;border-top:var(--hairline) solid var(--line-1)}
details.rows-group>summary{display:flex;align-items:center;gap:var(--s-2);min-height:var(--h-row);color:var(--fg-1);cursor:pointer}
details.rows-group>summary .count{color:var(--fg-3)}
details.rows-group details.rows-group{margin-left:var(--s-3)}
details.rows-group>dl,details.rows-group>div.rows-body{margin:0 0 var(--s-3)}
section.warrant details.rows-group dl{border-top:0;padding-top:0}
/* As many columns as hold a whole line of a hash. */
section.warrant dl.setting{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,256px),1fr));gap:var(--s-1) var(--s-4);margin:0;padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
section.warrant dl.setting dt{font-size:var(--t-11);color:var(--fg-3)}
section.warrant dl.setting>div{min-width:0}
section.warrant dl.setting dt{padding-top:0}
pre.warrant{margin:var(--s-2) 0 var(--s-4);padding:var(--s-3);background:var(--bg-0);border:var(--hairline) solid var(--line-1);border-radius:var(--r);font:var(--w-regular) var(--t-12)/1.5 var(--mono);color:var(--fg-2);white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px;overflow:auto}
div.sign-bar .sign-bar-act{display:flex;flex-direction:column;align-items:flex-end;gap:var(--s-3)}
div.sign-bar .sign-bar-act label:not([hidden]){font:var(--w-regular) var(--t-13)/1.3 var(--sans);color:var(--fg-2);display:flex;align-items:center;gap:var(--s-2);min-height:44px;cursor:pointer}
div.enrol-made{margin:0}
@media (max-width:500px){
header.top .who{display:none}
header.top .install{flex:1 1 0;min-width:0}
header.top .theme-toggle{margin-left:auto}
}
@media (max-width:640px){
div.sign-bar{grid-template-columns:minmax(0,1fr);margin:var(--s-4) 0 0;padding:var(--s-4);gap:var(--s-3)}
div.sign-bar .sign-bar-act{align-items:stretch;width:100%}
div.sign-bar button.primary,div.sign-bar:has(.sign-gate)>button.primary{width:100%;justify-self:stretch}
}
@media (max-width:420px){
ol.check-words,ol.seal-chips{gap:var(--s-15);max-width:100%}
ol.check-words li,ol.seal-chips li{font-size:var(--t-13);padding:var(--s-15) var(--s-1)}
section.seals.enrol-seals div.seal{grid-template-columns:minmax(0,1fr);grid-template-areas:"label" "chips" "sigil";row-gap:var(--s-2)}
}
@media (max-width:560px){
body>main#signer{padding:var(--s-4) var(--s-3) var(--s-8)}
section.warrant,section.decision{padding:var(--s-4)}
dl.card>div{grid-template-columns:minmax(0,1fr)}
label.field input{max-width:none}
ol.sign-steps details.step-more>summary{min-height:44px;line-height:44px;padding:0}
details.rows-group>summary{min-height:44px}
section.warrant dl,section.warrant dl.setting,section.decision dl{grid-template-columns:minmax(0,1fr);gap:var(--s-05) 0}
p.arn{font-size:var(--t-17);overflow-wrap:anywhere}
main#signer dl:not([class])>dd,dd{margin-bottom:var(--s-3)}
main button{width:100%}
}
`;

const ONE_LINK_JS = `
  // One page reads one link. A link opened over it changes only the fragment, and a page the browser kept and shows
  // again still has its button off, so both start again from the link in the address.
  addEventListener('hashchange', function () { location.reload(); });
  addEventListener('pageshow', function (e) { if (e.persisted) location.reload(); });
`;

const DEADLINE_JS = `
  // Holds an open page to the first moment a signature comes too late. ended() is asked right before each passkey call,
  // with nothing awaited in between, and again before anything is handed over; the timer, and the look when a tab wakes
  // or is returned to, turn the page off with nobody pressing anything. Once ended it stays ended, whatever the clock
  // says next. done() is for a signature that went out in time.
  function deadline(end, stop) {
    var over = false;
    var out = false;
    function ended() {
      if (!over && !out && !(Date.now() < end)) {
        over = true;
        stop();
      }
      return over;
    }
    function wait() {
      if (!out && !ended()) setTimeout(wait, Math.min(end - Date.now(), 2147483647));
    }
    document.addEventListener('visibilitychange', ended);
    addEventListener('focus', ended);
    return { ended: ended, watch: wait, done: function () { out = true; } };
  }
  function endedWords(what) {
    return 'The time to ' + what + ' Go back to the console and start this step again. If you just started it, check the clock on this device. ';
  }
`;

const PASSKEY_FAILURES_JS = `
  // What a failed passkey call means for the person holding the device. The browser reports a DOMException name, and a
  // name is not a next step: NotAllowedError is a cancel, a timeout, or a device holding none of the passkeys asked
  // for, and InvalidStateError on registration is a device that already holds a passkey recorded for this operator.
  var FAILED = {
    get: {
      NotAllowedError: 'The passkey prompt was closed or timed out. Try again. If this device has no Warden passkey, sign on the device you registered.'
    },
    create: {
      NotAllowedError: 'The passkey prompt was closed or timed out. Try again.',
      InvalidStateError: 'This device already holds one of your recorded passkeys, so it can already sign decisions.',
      NotSupportedError: 'This device cannot make a key Warden can verify. Use one that supports ES256, Ed25519 or RS256.'
    }
  };
  // Every other name (SecurityError, AbortError, one a browser adds later) gets the step that works whatever the cause.
  var FAILED_OTHERWISE = {
    get: 'The passkey prompt did not complete. Try again on the device you registered, or register this device on Passkeys.',
    create: 'The passkey prompt did not complete. Try again, or register another device from Passkeys.'
  };
`;

// The page script. RFC 8785 here must equal the `canonicalize` package the console and the scanner use: keys sorted by
// UTF-16 code units, strings and numbers as JSON.stringify writes them, no lone surrogates, no non-finite numbers. The
// body shape checks mirror DecisionBody and RunRequestBody closely enough that every field either can carry is one this
// page renders: a field it does not know is a refusal, never a silent omission. The wording mirrors src/console/review.ts, and a test
// holds the two to the same text. OPERATOR_LIMITS.passkeys is the cap the page refuses a
// link above: quorumShortfall counts no operator listed with more, so the two must be one number, not two.
export const SIGNER_JS = String.raw`(function () {
  'use strict';
  var root = document.getElementById('signer');
  var lede = document.getElementById('signer-lede');
  if (!root || !lede) return;
${ONE_LINK_JS}
  var CONSOLE_ORIGIN = root.getAttribute('data-console-origin') || '';
  var INSTANCE = root.getAttribute('data-instance') || '';
  var PAGE = root.getAttribute('data-page') || '';

  // The console pages a signed reply may return to, one capture group each: the finding, the admin path, config, the
  // Runs page, and a decision. config/admin is listed before config so the longer path is the one that matches.
  var RETURN = /^\/(?:f\/([1-9A-HJ-NP-Za-km-z]{10})|(config\/admin)|(config)|(runs)|decisions\/(D-[0-9A-HJKMNP-TV-Z]{26}))\/decide$/;
  var ORIGIN = /^https:\/\/[a-z0-9.-]+$/;
  var B64URL = /^[A-Za-z0-9_-]+$/;
  var CREDENTIAL_ID = /^[A-Za-z0-9_-]{16,1024}$/;
  var INTENT = /^[0-9a-f]{8}\.[0-9]{13}\.[A-Za-z0-9_-]{43}$/;   // console/intent.ts: key id, expiry, MAC. Carried through untouched
  var HEX64 = /^[0-9a-f]{64}$/;
  var EMAIL = /^[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,63}$/;
  var DATETIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$/;
  var DATE_OR_DATETIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z)?$/;
  var WHEN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}/;
  var RULE = /^V-[0-9]{3}[a-z]?$/;
  var FINDING = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;
  var FACT_KEY = /^[a-z][a-z0-9_]{0,63}$/;
  var TOKEN = /^[A-Za-z0-9_.:\/*+=-]{1,128}$/;
  var INSTANCE_ID = /^[a-z0-9-]{1,32}$/;
  var NONCE = /^[A-Za-z0-9_-]{22,64}$/;
  // "cognito:" and the user pool's sub (src/console/alb.ts): the handle a passkey is made for, because an e-mail
  // that changes must not orphan the keys a person holds.
  var SUB = /^[a-z0-9:_-]{8,128}$/;
  // 32 bytes from the console, base64url. A challenge the page invented for itself would prove nothing to a server.
  var CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
  var ENROL_WANT = ['v', 'kind', 'intent', 'instance_id', 'created', 'actor', 'actor_sub', 'nonce', 'note'];
  var ENROL_MAY = ['challenge', 'first', 'exclude', 'credential_id', 'spki_fingerprint', 'label'];
  var ACCOUNT = /^[0-9]{12}$/;
  // Control and format characters: a bidi override or a zero-width character would make what a person reads differ
  // from what is signed.
  var HIDDEN = /[\p{Cc}\p{Cf}]/u;
  var SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
  var REASONS = { accepted_risk: 'accepted risk', false_positive: 'false positive', documented_exception: 'documented exception' };
  var CONFIDENCE = ['low', 'medium', 'high'];
  var OVERLAY = [
    ['deployer_principals', 'Deployer principal'],
    ['known_external_accounts', 'Known external account'],
    ['intentionally_public_buckets', 'Intentionally public bucket'],
    ['weak_imds_asgs', 'IMDSv1 allowed on'],
    ['image_registries', 'Image registry'],
    ['dormant_by_design', 'Kept idle by design'],
    ['cluster_admins', 'Cluster admin']
  ];
  // src/model/config.ts DormantByDesignEntry: an exact role or user ARN, one of four kinds in src/console/review.ts's
  // words, and dates without a time.
  var DORMANT_KIND = { break_glass: 'break glass', org_access: 'organization access', bootstrap: 'bootstrap', warden: 'Warden itself' };
  var IAM_IDENTITY = /^arn:aws:iam::[0-9]{12}:(?:role|user)\/[A-Za-z0-9+=,.@_\/-]{1,512}$/;
  var DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
  var COMMON = ['v', 'kind', 'instance_id', 'created', 'actor', 'nonce', 'note'];
  var WANT = {
    suppress: ['reason', 'expires', 'target'],
    accept_class: ['reason', 'expires', 'class'],
    overlay: ['overlay', 'expires'],
    setting: ['setting', 'expires'],
    secret_stage: ['secret'],
    approve: ['ref', 'target_body'],
    revoke: ['ref', 'target_body'],
    // A request that a scan start now (src/model/run-request.ts). It carries nothing but the common fields and its
    // own deadline, because it decides nothing: this page refuses any field it cannot show, so a request that ever
    // grew a target or an overlay would be refused here rather than signed unseen.
    run: ['not_after']
  };
  var MAY = {
    suppress: ['proposed_by_model', 'model_confidence'],
    accept_class: ['proposed_by_model', 'model_confidence'],
    overlay: [],
    setting: [],
    secret_stage: [],
    approve: [],
    revoke: [],
    // Send test names one channel by id; the words it sends are fixed.
    run: ['send_test']
  };
  // src/model/decision.ts SETTING_KEYS with src/console/review.ts SETTING_WORD: the closed set of settings an admin may
  // lay over the reviewed files, in the same words the console's review page prints. A key this page does not know is a
  // refusal, never a row it cannot render.
  var SETTING = {
    'digest.min_severity': 'Digest minimum severity',
    'llm.enabled': 'Model',
    'llm.chat.spend_cap_day_usd': 'Chat spend cap for a day'
  };
  var SETTING_SEVERITIES = ['medium', 'high', 'critical'];
  var MAX_SPEND_CAP_USD = 1000;
  // The value itself is never in the body and never on this page: a secret an admin sets is shown by its fingerprint.
  var SECRET = { model_key: 'the model key' };
  var VALUE_ID = /^[A-Za-z0-9_-]{43}$/;
  var FINGERPRINT = /^[0-9a-f]{8}$/;
  var ALG_NAME = { '-7': 'ES256 (P-256)', '-8': 'Ed25519', '-257': 'RS256' };

  // The console refuses a signed draft whose creation time is further than this from its clock (src/console/review.ts
  // FRESH_MS); the page states the deadline so an operator knows when signing stops being worth it.
  var FRESH_MS = 15 * 60 * 1000;

${PASSKEY_FAILURES_JS}${DEADLINE_JS}

  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function isObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function refusal(text) { var e = new Error(text); e.refusal = text; return e; }
  // Writes the sentence after a passkey call fails into line: a refusal this page made, or the browser's error in words.
  // The error's name is never the sentence; it follows only as a muted aside, for whoever reports the problem.
  function failed(line, prefix, e, call) {
    if (e && typeof e.refusal === 'string') {
      line.textContent = prefix + ': ' + e.refusal + '. You can try again.';
      return;
    }
    var name = e && typeof e.name === 'string' ? e.name : '';
    if (own(FAILED[call], name)) {
      line.textContent = prefix + '. ' + FAILED[call][name];
      return;
    }
    line.textContent = prefix + '. ' + FAILED_OTHERWISE[call];
    if (name !== '' && name !== 'Error') line.appendChild(el('span', 'muted', ' (' + name + ')'));
  }

  function exactKeys(o, required, optional, what) {
    if (!isObject(o)) throw refusal(what + ' is not an object');
    Object.keys(o).forEach(function (k) {
      if (required.indexOf(k) < 0 && optional.indexOf(k) < 0) throw refusal(what + ' carries a field this page cannot show (' + k + ')');
    });
    required.forEach(function (k) { if (!own(o, k)) throw refusal(what + ' has no ' + k); });
    return o;
  }
  function text(v, re, what, max) {
    if (typeof v !== 'string' || v.length === 0 || v.length > (max || 2048) || HIDDEN.test(v) || (re !== null && !re.test(v))) {
      throw refusal(what + ' is not well formed');
    }
    return v;
  }
  function oneOf(v, list, what) {
    if (typeof v !== 'string' || list.indexOf(v) < 0) throw refusal(what + ' is not well formed');
    return v;
  }
  // A date the console's own schema takes (src/model/primitives.ts IsoDateTime, IsoDate). Date reads 31 September as
  // 1 October, so every part must come back as it was written, before a passkey is asked for.
  function moment(v, re, what) {
    var n = text(v, re, what).split(/[^0-9]/).map(Number);
    var back = new Date(Date.UTC(n[0], n[1] - 1, n[2], n[3] || 0, n[4] || 0, n[5] || 0));
    var parts = [back.getUTCFullYear(), back.getUTCMonth() + 1, back.getUTCDate(), back.getUTCHours(), back.getUTCMinutes(), back.getUTCSeconds()];
    if (!parts.every(function (p, i) { return p === (n[i] || 0); })) throw refusal(what + ' is not well formed');
  }

  function checkOverlay(o) {
    if (!isObject(o)) throw refusal('the settings change is not an object');
    var keys = Object.keys(o);
    if (keys.length === 0) throw refusal('the settings change adds nothing');
    keys.forEach(function (k) {
      if (!OVERLAY.some(function (e) { return e[0] === k; })) throw refusal('the settings change carries a field this page cannot show (' + k + ')');
      var list = o[k];
      if (!Array.isArray(list) || list.length < 1 || list.length > 50) throw refusal('the settings change list ' + k + ' is not well formed');
      list.forEach(function (entry) {
        if (k === 'known_external_accounts') {
          exactKeys(entry, ['id', 'reason', 'expires'], [], 'an external account');
          text(entry.id, ACCOUNT, 'an account id');
          text(entry.reason, null, 'a reason', 200);
          moment(entry.expires, DATE_OR_DATETIME, 'an entry expiry');
        } else if (k === 'dormant_by_design') {
          exactKeys(entry, ['arn', 'kind', 'owner', 'reason', 'reviewed', 'expires'], [], 'an identity kept idle by design');
          text(entry.arn, IAM_IDENTITY, 'an identity ARN', 600);
          oneOf(entry.kind, Object.keys(DORMANT_KIND), 'a kind');
          text(entry.owner, TOKEN, 'an owner');
          text(entry.reason, null, 'a reason', 200);
          moment(entry.reviewed, DATE, 'a review date');
          moment(entry.expires, DATE, 'an entry expiry');
        } else if (k === 'cluster_admins') {
          exactKeys(entry, ['arn', 'owner', 'reason', 'reviewed', 'expires'], [], 'a cluster admin');
          text(entry.arn, IAM_IDENTITY, 'an identity ARN', 600);
          text(entry.owner, TOKEN, 'an owner');
          text(entry.reason, null, 'a reason', 200);
          moment(entry.reviewed, DATE, 'a review date');
          moment(entry.expires, DATE, 'an entry expiry');
        } else if (k === 'weak_imds_asgs') {
          exactKeys(entry, ['asg_or_lt_tag', 'max_count'], [], 'a weak-IMDS entry');
          text(entry.asg_or_lt_tag, null, 'a tag', 400);
          if (typeof entry.max_count !== 'number' || !(entry.max_count >= 0) || Math.floor(entry.max_count) !== entry.max_count) {
            throw refusal('a count is not well formed');
          }
        } else {
          text(entry, null, 'an allowlist entry');
        }
      });
    });
  }

  function checkBody(b, deciding) {
    if (!isObject(b) || typeof b.kind !== 'string' || !own(WANT, b.kind)) throw refusal('the decision has no kind this page knows');
    var kind = b.kind;
    if (deciding && (kind === 'approve' || kind === 'revoke')) throw refusal('an approval or a revoke acts on a decision, not on another approval');
    if (deciding && kind === 'run') throw refusal('an approval acts on a decision, not on a request to scan');
    exactKeys(b, COMMON.concat(WANT[kind]), MAY[kind], 'the decision');
    if (b.v !== 1) throw refusal('the decision is not version 1');
    text(b.instance_id, INSTANCE_ID, 'the instance');
    moment(b.created, DATETIME, 'the creation time');
    text(b.actor, EMAIL, 'the e-mail', 254);
    text(b.nonce, NONCE, 'the nonce');
    text(b.note, null, 'the note', 200);
    if (kind === 'suppress' || kind === 'accept_class') {
      oneOf(b.reason, Object.keys(REASONS), 'the reason');
      moment(b.expires, DATETIME, 'the expiry');
      if (own(b, 'proposed_by_model') && typeof b.proposed_by_model !== 'boolean') throw refusal('the model flag is not well formed');
      if (own(b, 'model_confidence')) oneOf(b.model_confidence, CONFIDENCE, 'the model confidence');
    }
    if (kind === 'run') {
      moment(b.not_after, DATETIME, 'the deadline');
      if (own(b, 'send_test')) text(b.send_test, /^C-[0-9a-f]{8}$/, 'the channel');
    } else if (kind === 'suppress') {
      var t = exactKeys(b.target, ['rule_id', 'fingerprint', 'ahash', 'max_severity', 'finding_id'], [], 'the finding');
      text(t.rule_id, RULE, 'the rule');
      text(t.fingerprint, HEX64, 'the fingerprint');
      text(t.ahash, HEX64, 'the evidence hash');
      oneOf(t.max_severity, SEVERITIES, 'the severity cap');
      text(t.finding_id, FINDING, 'the finding id');
    } else if (kind === 'accept_class') {
      var c = exactKeys(b.class, ['rule_id', 'facts', 'max_severity'], [], 'the class');
      text(c.rule_id, RULE, 'the rule');
      oneOf(c.max_severity, SEVERITIES, 'the severity cap');
      if (!isObject(c.facts)) throw refusal('the facts are not an object');
      var facts = Object.keys(c.facts);
      if (facts.length < 1 || facts.length > 24) throw refusal('a class names 1 to 24 facts');
      facts.forEach(function (k) {
        text(k, FACT_KEY, 'a fact name');
        var v = c.facts[k];
        var fine = typeof v === 'boolean' || (typeof v === 'number' && isFinite(v)) || (typeof v === 'string' && TOKEN.test(v));
        if (!fine) throw refusal('the fact ' + k + ' is not well formed');
      });
    } else if (kind === 'overlay') {
      moment(b.expires, DATETIME, 'the expiry');
      checkOverlay(b.overlay);
    } else if (kind === 'setting') {
      moment(b.expires, DATETIME, 'the expiry');
      var st = exactKeys(b.setting, ['key', 'value'], [], 'the setting');
      oneOf(st.key, Object.keys(SETTING), 'the setting');
      if (st.key === 'llm.enabled') {
        if (st.value !== false) throw refusal('the console turns the model off, and this asks for something else');
      } else if (st.key === 'digest.min_severity') {
        oneOf(st.value, SETTING_SEVERITIES, 'the severity');
      } else if (typeof st.value !== 'number' || !isFinite(st.value) || st.value < 0 || st.value > MAX_SPEND_CAP_USD) {
        throw refusal('the spend cap is not a number this page can state');
      }
    } else if (kind === 'secret_stage') {
      var sec = exactKeys(b.secret, ['secret', 'value_id', 'fingerprint'], [], 'the secret');
      oneOf(sec.secret, Object.keys(SECRET), 'the secret');
      text(sec.value_id, VALUE_ID, 'the draft handle');
      text(sec.fingerprint, FINGERPRINT, 'the fingerprint');
    } else {
      text(b.ref, HEX64, 'the reference');
      checkBody(b.target_body, true);
      if (b.target_body.instance_id !== b.instance_id) throw refusal('the decision acted on belongs to another instance');
    }
    return b;
  }

  function checkRequest(req) {
    exactKeys(req, ['v', 'return', 'intent', 'body', 'credentials', 'context'], [], 'the link');
    if (req.v !== 1) throw refusal('the link is not version 1');
    var m = typeof req.return === 'string' ? RETURN.exec(req.return) : null;
    if (m === null) throw refusal('the link does not return to a console decision');
    text(req.intent, INTENT, 'the console form token');
    if (!Array.isArray(req.credentials) || req.credentials.length === 0) throw refusal('no passkey is registered for you yet: register one on Passkeys first');
    if (req.credentials.length > ${OPERATOR_LIMITS.passkeys}) throw refusal('the link lists more passkeys than an operator can hold');
    req.credentials.forEach(function (id) { text(id, CREDENTIAL_ID, 'a passkey id', 1024); });
    exactKeys(req.context, ['title'], [], 'the console context');
    if (typeof req.context.title !== 'string' || req.context.title.length > 400 || HIDDEN.test(req.context.title)) {
      throw refusal('the console context is not well formed');
    }
    var body = checkBody(req.body, false);
    if (body.instance_id !== INSTANCE) throw refusal('the decision is for instance ' + body.instance_id + ', and this signer serves ' + INSTANCE);
    if (m[1] !== undefined) {
      if (body.kind !== 'suppress' && body.kind !== 'accept_class') throw refusal('the decision does not belong on the finding it returns to');
      if (body.kind === 'suppress' && body.target.finding_id !== 'f/' + m[1]) throw refusal('the decision names a different finding than the one it returns to');
    } else if (m[2] !== undefined) {
      if (body.kind !== 'setting' && body.kind !== 'secret_stage') throw refusal('only a setting or a staged secret returns to the admin path');
    } else if (m[3] !== undefined) {
      if (body.kind !== 'overlay') throw refusal('only a settings change returns to config');
    } else if (m[4] !== undefined) {
      if (body.kind !== 'run') throw refusal('only a request to scan returns to the runs page');
    } else if (body.kind !== 'approve' && body.kind !== 'revoke') {
      throw refusal('only an approval or a revoke returns to a decision');
    }
    return req;
  }

  function lone(s) {
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        var n = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
        if (n < 0xdc00 || n > 0xdfff) return true;
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return true;
      }
    }
    return false;
  }
  function canonical(v) {
    if (v === null || typeof v === 'boolean') return JSON.stringify(v);
    if (typeof v === 'number') {
      if (!isFinite(v)) throw refusal('the decision carries a number JSON cannot hold');
      return JSON.stringify(v);
    }
    if (typeof v === 'string') {
      if (lone(v)) throw refusal('the decision carries broken text');
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) return '[' + v.map(function (x) { return canonical(x); }).join(',') + ']';
    if (typeof v === 'object') {
      return '{' + Object.keys(v).sort().map(function (k) { return canonical(k) + ':' + canonical(v[k]); }).join(',') + '}';
    }
    throw refusal('the decision carries a value JSON cannot hold');
  }

  function bytesOf(buf) {
    return ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
  }
  function b64(buf) {
    var b = bytesOf(buf);
    var s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
  }
  function b64url(buf) { return b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64url(s) {
    var std = s.replace(/-/g, '+').replace(/_/g, '/');
    while (std.length % 4 !== 0) std += '=';
    var bin = atob(std);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function hex(buf) {
    var b = bytesOf(buf);
    var s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }
  function sha256(bytes) { return crypto.subtle.digest('SHA-256', bytes); }
  function utf8(s) { return new TextEncoder().encode(s); }

  function readFragment(max) {
    var raw = typeof location.hash === 'string' ? location.hash.replace(/^#/, '') : '';
    if (raw === '') throw refusal('the link carries nothing');
    if (raw.length > max || !B64URL.test(raw)) throw refusal('the link is not readable');
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(unb64url(raw)));
    } catch (e) {
      throw refusal('the link is not readable');
    }
  }

  function when(iso) { return WHEN.test(iso) ? iso.slice(0, 10) + ' ' + iso.slice(11, 16) + ' UTC' : iso; }
  // src/console/review.ts settingValueWords: a cap to two decimal places, so the characters a person compares on this
  // page are the characters the console showed them.
  function settingValue(v) {
    if (typeof v === 'boolean') return v ? 'on' : 'off';
    if (typeof v === 'number') return 'US$' + v.toFixed(2);
    return String(v).toUpperCase();
  }
  function decidingSection(b, by) {
    var rows = [];
    var heading = 'Add entries to the allowlists';
    if (b.kind === 'suppress') {
      heading = 'Stop reporting one finding';
      rows.push(['Finding', b.target.finding_id], ['Rule', b.target.rule_id], ['Severity cap', b.target.max_severity.toUpperCase()]);
    } else if (b.kind === 'accept_class') {
      heading = 'Accept a class of findings';
      rows.push(['Applies to', 'every current and future finding with exactly these facts'], ['Rule', b.class.rule_id]);
      Object.keys(b.class.facts).sort().forEach(function (k) { rows.push(['Fact ' + k, String(b.class.facts[k])]); });
      rows.push(['Severity cap', b.class.max_severity.toUpperCase()]);
    } else if (b.kind === 'setting') {
      heading = 'Change one setting until it lapses';
      rows.push(['Setting', SETTING[b.setting.key]], ['To', settingValue(b.setting.value)]);
    } else if (b.kind === 'secret_stage') {
      heading = 'Stage a secret value';
      rows.push(['Secret', SECRET[b.secret.secret]], ['Fingerprint', b.secret.fingerprint], ['Draft handle', b.secret.value_id]);
    } else {
      OVERLAY.forEach(function (e) {
        (own(b.overlay, e[0]) ? b.overlay[e[0]] : []).forEach(function (entry) {
          var value = entry;
          if (e[0] === 'known_external_accounts') value = entry.id + ': ' + entry.reason + ', until ' + when(entry.expires);
          else if (e[0] === 'weak_imds_asgs') value = entry.asg_or_lt_tag + ', at most ' + entry.max_count + ' instances';
          else if (e[0] === 'dormant_by_design') value = entry.arn + ': ' + DORMANT_KIND[entry.kind] + ', owner ' + entry.owner + '; ' + entry.reason + '; reviewed ' + entry.reviewed + ', until ' + when(entry.expires);
          else if (e[0] === 'cluster_admins') value = entry.arn + ': owner ' + entry.owner + '; ' + entry.reason + '; reviewed ' + entry.reviewed + ', until ' + when(entry.expires);
          rows.push([e[1], value]);
        });
      });
    }
    if (own(b, 'reason')) rows.push(['Reason', REASONS[b.reason]]);
    if (own(b, 'expires')) rows.push(['Until', when(b.expires)]);
    if (own(b, 'proposed_by_model') || own(b, 'model_confidence')) {
      rows.push(['Proposed by the model', (b.proposed_by_model === true ? 'yes' : 'no') + (own(b, 'model_confidence') ? ', ' + b.model_confidence + ' confidence' : '')]);
    }
    rows.push(['Note', b.note], [by, b.actor], ['Instance', b.instance_id], ['Created', when(b.created)]);
    return { heading: heading, rows: rows };
  }
  // The approval words are shared with the console. The body supplies the channel ID, not its type.
  function runSection(b) {
    var test = own(b, 'send_test');
    return {
      heading: test ? 'Ask Warden to send a test message' : 'Ask Warden to scan now',
      rows: [
        ['What this does', test
          ? ${scriptJson(SEND_TEST_APPROVAL)} + ' The request names channel ' + b.send_test + '.'
          : 'asks the scanner to start a run at its next check; it changes nothing else'],
        ['Note', b.note],
        ['Requested by', b.actor],
        ['Instance', b.instance_id],
        ['Created', when(b.created)],
        ['Valid until', when(b.not_after)]
      ]
    };
  }
  function describe(b) {
    if (b.kind === 'run') return [runSection(b)];
    if (b.kind !== 'approve' && b.kind !== 'revoke') return [decidingSection(b, 'Signed by')];
    return [
      {
        heading: b.kind === 'approve' ? "You are approving another operator's decision" : 'You are revoking this decision',
        rows: [['Note', b.note], ['Signed by', b.actor], ['Instance', b.instance_id], ['Created', when(b.created)]]
      },
      decidingSection(b.target_body, 'Decided by')
    ];
  }

  function el(tag, cls, content) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (content !== undefined) e.textContent = content;
    return e;
  }
  function list(parent, rows) {
    var dl = el('dl');
    rows.forEach(function (r) {
      dl.appendChild(el('dt', null, r[0]));
      dl.appendChild(el('dd', null, r[1]));
    });
    parent.appendChild(dl);
  }
  // A page that drew nothing says its way back (away), and its refusal is one card. Over a page already drawn there is
  // none, and the refusal is said at the top, where the page's own words were.
  function refuse(e, prefix, away) {
    var said = e && typeof e.refusal === 'string' ? e.refusal : 'the link is not readable';
    lede.textContent = said === 'the link is not readable'
      ? 'This link is empty or incomplete. ' + (PAGE === 'sign' ? 'Open the change in the console and choose Sign with passkey again.' : 'Open Passkeys in the console and start again.')
      : prefix + said + '.';
    lede.className = 'flash error';
    if (away === undefined) return;
    var card = el('section', 'decision refusal-card');
    var title = document.getElementById('signer-title');
    if (title) card.appendChild(title);
    card.appendChild(lede);
    root.appendChild(card);
    card.appendChild(backLinks(away[0], away[1]));
  }
  function canUsePasskeys(method) {
    return typeof navigator === 'object' && navigator !== null && navigator.credentials && typeof navigator.credentials[method] === 'function';
  }

  // The console page a sign link belongs to, from a return path this page matched itself, or the overview when the link
  // names none: a link never carries a path the fragment chose.
  function backOf(ret) {
    var m = typeof ret === 'string' ? RETURN.exec(ret) : null;
    if (m === null) return ['/', 'Back to the console'];
    if (m[1] !== undefined) return ['/f/' + m[1], 'Back to the finding'];
    if (m[2] !== undefined || m[3] !== undefined) return ['/config', 'Back to config'];
    if (m[4] !== undefined) return ['/runs', 'Back to runs'];
    return ['/decisions', 'Back to decisions'];
  }
  // A way back to the console after a refusal, a cancel or a registration, and to Passkeys, where a device that holds
  // none of an operator's passkeys is registered. Links are navigations on the configured origin, so connect-src 'none'
  // and form-action still hold.
  function backLinks(path, label) {
    var p = el('p', 'back');
    var back = el('a', null, label);
    back.setAttribute('href', CONSOLE_ORIGIN + path);
    p.appendChild(back);
    if (path !== '/passkeys') {
      p.appendChild(el('span', 'muted', ' · '));
      var keys = el('a', null, 'Passkeys');
      keys.setAttribute('href', CONSOLE_ORIGIN + '/passkeys');
      p.appendChild(keys);
    }
    root.appendChild(p);
    return p;
  }

  // The first moment the console refuses the reply: its form token's own end, and for a draft the moment it is more than
  // FRESH_MS old or its request to scan has lapsed. A test run is dated by its token alone.
  function endOf(req, draft) {
    var by = Number(req.intent.split('.')[1]);
    if (draft === null) return by;
    if (own(draft, 'not_after')) by = Math.min(by, Date.parse(draft.not_after));
    return Math.min(by, Date.parse(draft.created) + FRESH_MS + 1);
  }
  // Says so where the page's own words were, with the way back; every button and field is already off.
  function showEnded(what, status, way) {
    status.textContent = '';
    lede.setAttribute('role', 'alert');
    lede.className = 'flash error';
    lede.textContent = endedWords(what);
    var back = el('a', null, way[1]);
    back.setAttribute('href', CONSOLE_ORIGIN + way[0]);
    lede.appendChild(back);
    if (typeof lede.scrollIntoView === 'function') lede.scrollIntoView({ block: 'nearest' });
  }

  function submit(req, bodyText, credential) {
    var form = document.createElement('form');
    form.method = 'post';
    form.action = CONSOLE_ORIGIN + req.return;
    [
      ['intent', req.intent],
      ['body', bodyText],
      ['sig_credential_id', b64url(credential.rawId)],
      ['sig_authenticator_data', b64url(credential.response.authenticatorData)],
      ['sig_client_data_json', b64url(credential.response.clientDataJSON)],
      ['sig_signature', b64url(credential.response.signature)]
    ].forEach(function (f) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = f[0];
      input.value = f[1];
      form.appendChild(input);
    });
    document.body.appendChild(form);
    form.submit();
  }

  function testRunPage(req) {
    exactKeys(req, ['v', 'kind', 'body', 'intent', 'credentials'], [], 'the test run');
    if (req.v !== 1 || req.kind !== 'defend_test_run' || typeof req.body !== 'string' || req.body.length > 512 ||
        typeof req.intent !== 'string' || !INTENT.test(req.intent) ||
        !Array.isArray(req.credentials) || req.credentials.length === 0 || req.credentials.length > 64 ||
        !req.credentials.every(function (id) { return typeof id === 'string' && B64URL.test(id); }))
      throw refusal('the test run is not readable');
    var b = JSON.parse(req.body);
    if (!Array.isArray(b) || b.length !== 4 || b[0] !== 'warden.defend.test-run.v1' || b[1] !== INSTANCE ||
        typeof b[2] !== 'string' || typeof b[3] !== 'string' || !/^[0-9a-f]{32}$/.test(b[3]) || canonical(b) !== req.body)
      throw refusal('the test run names a different install or purpose');
    lede.textContent = 'Test your approval passkey. No protected resources will change.';
    var button = el('button', null, 'Sign test run');
    button.type = 'button';
    root.appendChild(button);
    var status = el('p', 'muted', '');
    status.setAttribute('role', 'status');
    root.appendChild(status);
    var way = ['/defend', 'Back to Defend'];
    backLinks(way[0], way[1]);
    var time = deadline(endOf(req, null), function () {
      button.disabled = true;
      showEnded('sign this test run ended. No signature was sent.', status, way);
    });
    button.addEventListener('click', function () {
      if (time.ended()) return;
      button.disabled = true;
      sha256(utf8(req.body)).then(function (digest) {
        return assertOver(bytesOf(digest), req.credentials, time);
      }).then(function (credential) {
        if (time.ended()) return;
        postTo('/defend/test-run/decide', req, req.body, { sig: credential });
        time.done();
      }).catch(function (e) {
        if (time.ended()) return;
        button.disabled = false;
        failed(status, 'The test run did not verify', e, 'get');
      });
    });
    time.watch();
  }

  function signPage() {
    var raw = null;
    var req;
    var bodyText;
    try {
      raw = readFragment(262144);
      if (isObject(raw) && raw.kind === "defend_test_run") return testRunPage(raw);
      req = checkRequest(raw);
      bodyText = canonical(req.body);
    } catch (e) {
      refuse(e, 'This link cannot be signed: ', backOf(isObject(raw) ? raw.return : null));
      return;
    }
    lede.textContent = 'Your passkey signs only the exact record below.';
    describe(req.body).forEach(function (s) {
      var card = el('section', 'card decision');
      card.appendChild(el('h2', null, s.heading));
      list(card, s.rows);
      root.appendChild(card);
    });
    if (req.context.title !== '') root.appendChild(el('p', 'muted context', 'As the console describes it: ' + req.context.title));
    root.appendChild(el('p', 'muted', 'The signature goes to ' + CONSOLE_ORIGIN.split('//').pop() + '.'));
    root.appendChild(el('p', 'muted', 'Sign before ' + when(new Date(Date.parse(req.body.created) + FRESH_MS).toISOString()) + ': the console refuses a draft more than 15 minutes old.'));
    var button = el('button', null, 'Sign with passkey');
    button.type = 'button';
    button.disabled = true;
    root.appendChild(button);
    var status = el('p', 'muted', 'Computing what your passkey signs...');
    status.setAttribute('role', 'status');
    root.appendChild(status);
    var way = backOf(req.return);
    backLinks(way[0], way[1]);

    var challenge = null;
    var busy = false;
    var asked = false;
    var time = deadline(endOf(req, req.body), function () {
      button.disabled = true;
      showEnded('sign this ended. ' + (asked ? 'No signature was sent.' : 'Nothing was signed.'), status, way);
    });
    time.watch();
    var digests = [sha256(utf8(bodyText))];
    if (req.body.kind === 'approve' || req.body.kind === 'revoke') digests.push(sha256(utf8(canonical(req.body.target_body))));
    Promise.all(digests).then(function (d) {
      // The page never takes a hash from the console, and an approval must carry the very decision it names.
      if (d.length > 1 && hex(d[1]) !== req.body.ref) throw refusal('the decision it acts on is not the one it names');
      if (!canUsePasskeys('get')) throw refusal('this browser cannot use passkeys');
      if (time.ended()) return;
      challenge = bytesOf(d[0]);
      button.disabled = false;
      status.textContent = 'Ready. Your device will ask for your fingerprint, face or PIN.';
    }).catch(function (e) {
      // The page signs nothing from here on, so its deadline has nothing to say over this.
      time.done();
      refuse(e, 'This link cannot be signed: ');
      status.textContent = 'Nothing was signed.';
    });

    button.addEventListener('click', function () {
      if (challenge === null || busy) return;
      busy = true;
      button.disabled = true;
      if (time.ended()) return;
      asked = true;
      status.textContent = 'Waiting for your passkey...';
      navigator.credentials.get({
        publicKey: {
          challenge: challenge,
          rpId: location.hostname,
          allowCredentials: req.credentials.map(function (id) { return { type: 'public-key', id: unb64url(id) }; }),
          userVerification: 'required',
          timeout: 120000
        }
      }).then(function (credential) {
        if (time.ended()) return;
        if (!credential || !credential.response || !credential.response.signature) throw refusal('the passkey returned no signature');
        status.textContent = 'Signed. Sending the signature to the console...';
        submit(req, bodyText, credential);
        time.done();
      }).catch(function (e) {
        asked = false;
        if (time.ended()) return;
        busy = false;
        button.disabled = false;
        failed(status, 'Nothing was signed', e, 'get');
      });
    });
  }

  // ---- registering and removing a passkey ---------------------------------------------------------------------------

  // The link the console's Passkeys page built. It carries no key material and no path to post to: the page runs the
  // ceremony itself and knows the one address a passkey record goes to, so a console that had been tampered with
  // could neither hand this page a key of its own to enrol nor send the result somewhere else.
  function checkEnrol(req) {
    exactKeys(req, ENROL_WANT, ENROL_MAY, 'the link');
    if (req.v !== 1) throw refusal('the link is not version 1');
    oneOf(req.kind, ['enroll_credential', 'revoke_credential'], 'the kind');
    text(req.intent, INTENT, 'the console form token');
    text(req.instance_id, INSTANCE_ID, 'the instance');
    if (req.instance_id !== INSTANCE) throw refusal('the link is for instance ' + req.instance_id + ', and this signer serves ' + INSTANCE);
    moment(req.created, DATETIME, 'the creation time');
    text(req.actor, EMAIL, 'the e-mail', 254);
    text(req.actor_sub, SUB, 'the sign-in');
    text(req.nonce, NONCE, 'the nonce');
    text(req.note, null, 'the note', 200);
    var ids = own(req, 'exclude') ? req.exclude : [];
    if (!Array.isArray(ids) || ids.length > ${OPERATOR_LIMITS.passkeys}) throw refusal('the link lists more passkeys than an operator can hold');
    ids.forEach(function (id) { text(id, CREDENTIAL_ID, 'a passkey id', 1024); });
    if (req.kind === 'enroll_credential') {
      text(req.challenge, CHALLENGE, 'the registration challenge', 64);
      if (typeof req.first !== 'boolean') throw refusal('the link does not say whether this is your first passkey');
      if (req.first && ids.length > 0) throw refusal('the link calls this your first passkey and lists others');
      if (!req.first && ids.length === 0) throw refusal('a further passkey has to be authorized by one you already hold, and the link lists none');
      ['credential_id', 'spki_fingerprint', 'label'].forEach(function (k) {
        if (own(req, k)) throw refusal('the link carries a field a registration does not use (' + k + ')');
      });
    } else {
      text(req.credential_id, CREDENTIAL_ID, 'the passkey id', 1024);
      text(req.spki_fingerprint, HEX64, 'the fingerprint');
      if (own(req, 'label')) text(req.label, null, 'the device name', 40);
      ['challenge', 'first'].forEach(function (k) {
        if (own(req, k)) throw refusal('the link carries a field a removal does not use (' + k + ')');
      });
      if (ids.indexOf(req.credential_id) < 0) throw refusal('the link removes a passkey it does not list as yours');
      // A passkey cannot sign its own removal: that would prove only that the device is present, which is exactly
      // what a stolen one is.
      if (ids.length < 2) throw refusal('this is your only passkey, so no other device of yours can sign its removal. Register another passkey first, then remove this one from it');
    }
    return req;
  }

  // Four groups of four, the way the console prints it, so a person can compare two screens without reading
  // sixty-four characters in a row.
  function grouped(fingerprint) {
    return fingerprint.slice(0, 16).replace(/(.{4})(?=.)/g, '$1 ');
  }

  function postTo(path, req, bodyText, sigs) {
    var form = document.createElement('form');
    form.method = 'post';
    form.action = CONSOLE_ORIGIN + path;
    var fields = [['intent', req.intent], ['body', bodyText]];
    Object.keys(sigs).forEach(function (prefix) {
      var c = sigs[prefix];
      fields.push(
        [prefix + '_credential_id', b64url(c.rawId)],
        [prefix + '_authenticator_data', b64url(c.response.authenticatorData)],
        [prefix + '_client_data_json', b64url(c.response.clientDataJSON)],
        [prefix + '_signature', b64url(c.response.signature)]
      );
    });
    fields.forEach(function (f) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = f[0];
      input.value = f[1];
      form.appendChild(input);
    });
    document.body.appendChild(form);
    form.submit();
  }

  // An assertion over the record's own hash, on this origin, with the person's fingerprint, face or PIN; null, with no
  // prompt, once the time is over.
  function assertOver(hash, allow, time) {
    if (time.ended()) return Promise.resolve(null);
    return navigator.credentials.get({
      publicKey: {
        challenge: hash,
        rpId: location.hostname,
        allowCredentials: allow.map(function (id) { return { type: 'public-key', id: unb64url(id) }; }),
        userVerification: 'required',
        timeout: 120000
      }
    }).then(function (credential) {
      if (!credential || !credential.response || !credential.response.signature) throw refusal('the passkey returned no signature');
      return credential;
    });
  }

  function registerPage() {
    var req = null;
    try {
      req = checkEnrol(readFragment(16384));
    } catch (e) {
      refuse(e, 'This link cannot register or remove a passkey: ', ['/passkeys', 'Back to Passkeys']);
      return;
    }
    if (req.kind === 'revoke_credential') return removePage(req);
    lede.textContent = 'Registering a passkey for ' + req.actor;
    var card = el('section', 'card decision');
    card.appendChild(el('h2', null, req.first ? 'Your first passkey' : 'A further passkey'));
    list(card, [
      ['E-mail', req.actor],
      ['Instance', req.instance_id],
      ['Note', req.note],
      ['Authorized by', req.first ? 'your signed sign-in, recorded and reported in the next digest' : 'a passkey you already hold, on this or another device'],
      ['Created', when(req.created)]
    ]);
    root.appendChild(card);
    root.appendChild(el('p', null, 'Your device keeps the private key for ' + location.hostname + '. The public key goes back to the console, which records it at once.'));
    var label = el('label', 'field', 'Name this device (optional, up to 40 characters)');
    var input = el('input');
    input.type = 'text';
    input.name = 'label';
    input.setAttribute('maxlength', '40');
    input.setAttribute('autocomplete', 'off');
    label.appendChild(input);
    root.appendChild(label);
    var button = el('button', null, 'Create passkey');
    button.type = 'button';
    root.appendChild(button);
    var usable = canUsePasskeys('create') && canUsePasskeys('get');
    var status = el('p', 'muted', usable ? 'Your device will ask for your fingerprint, face or PIN.' : 'This browser cannot use passkeys.');
    status.setAttribute('role', 'status');
    root.appendChild(status);
    var back = backLinks('/passkeys', 'Back to Passkeys');
    if (!usable) button.disabled = true;
    var busy = false;
    var signing = [];
    var time = deadline(endOf(req, req), function () {
      [input, button].concat(signing).forEach(function (control) { control.disabled = true; });
      showEnded('register this passkey ended. No passkey was added to Warden.', status, ['/passkeys', 'Back to Passkeys']);
    });
    time.watch();
    if (!usable) return;

    button.addEventListener('click', function () {
      if (busy) return;
      busy = true;
      button.disabled = true;
      var made = null;
      if (time.ended()) return;
      status.textContent = 'Waiting for your device...';
      navigator.credentials.create({
        publicKey: {
          rp: { id: location.hostname, name: 'Warden' },
          // The handle is the Cognito sub the console signed this person in with, not a hash of the e-mail: an
          // address that changes must not orphan the keys a person holds, and a platform authenticator replaces the
          // credential it holds for a handle, so the handle has to be the stable one.
          user: { id: utf8(req.actor_sub), name: req.actor, displayName: req.actor },
          challenge: unb64url(req.challenge),
          pubKeyCredParams: ${JSON.stringify(KEEPER_ALGS.map((alg) => ({ type: "public-key", alg })))},
          authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
          attestation: 'none',
          excludeCredentials: (own(req, 'exclude') ? req.exclude : []).map(function (id) { return { type: 'public-key', id: unb64url(id) }; }),
          timeout: 120000
        }
      }).then(function (credential) {
        if (time.ended()) return;
        var response = credential && credential.response;
        var alg = response && typeof response.getPublicKeyAlgorithm === 'function' ? response.getPublicKeyAlgorithm() : null;
        var spki = response && typeof response.getPublicKey === 'function' ? response.getPublicKey() : null;
        if (!spki || !response.attestationObject || !response.clientDataJSON || ${JSON.stringify(KEEPER_ALGS)}.indexOf(alg) < 0) {
          throw refusal('this device made a key Warden cannot verify; use one that supports ES256, Ed25519 or RS256');
        }
        var name = typeof input.value === 'string' ? input.value.trim() : '';
        var labeled = name !== '' && name.length <= 40 && !HIDDEN.test(name) && !/[<>]/.test(name);
        var entry = { id: b64url(credential.rawId), alg: alg, public_key: b64(spki), added: req.created };
        if (labeled) entry.label = name;
        made = {
          v: 1,
          kind: 'enroll_credential',
          instance_id: req.instance_id,
          created: req.created,
          actor: req.actor,
          actor_sub: req.actor_sub,
          nonce: req.nonce,
          note: req.note,
          first: req.first,
          credential: entry,
          attestation: {
            client_data_json: b64url(response.clientDataJSON),
            attestation_object: b64url(response.attestationObject)
          }
        };
        return sha256(bytesOf(spki));
      }).then(function (digest) {
        if (time.ended()) return;
        // The fingerprint is the largest thing on the page, and the console's Passkeys page prints the same sixteen
        // characters: two screens a person can hold against each other is the only check that catches a key
        // substituted between them.
        var shown = el('section', 'card decision');
        shown.appendChild(el('h2', null, 'Your new passkey'));
        shown.appendChild(el('p', 'muted', 'Check that this is what the console shows when the registration lands.'));
        shown.appendChild(el('p', 'fingerprint', grouped(hex(digest))));
        root.appendChild(shown);
        root.appendChild(back);
        var bodyText = canonical(made);
        return sha256(utf8(bodyText)).then(function (h) {
          if (time.ended()) return;
          button.hidden = true;
          var confirm = el('button', null, 'Confirm and record');
          confirm.type = 'button';
          shown.appendChild(confirm);
          status.textContent = 'Created. Confirm to record it: your device signs once for the new passkey' + (req.first ? '.' : ', and once with a passkey you already hold.');
          var challenge = bytesOf(h);
          // A browser may open one passkey prompt per click, so each signature has a button of its own and a failed
          // second one keeps the first.
          function signs(button, allow, then) {
            signing.push(button);
            button.addEventListener('click', function () {
              button.disabled = true;
              if (time.ended()) return;
              status.textContent = 'Waiting for your passkey...';
              assertOver(challenge, allow, time).then(function (credential) {
                if (!time.ended()) then(credential);
              }).catch(function (e) {
                if (time.ended()) return;
                button.disabled = false;
                failed(status, 'Nothing was recorded', e, 'get');
              });
            });
          }
          function send(sigs) {
            status.textContent = 'Signed. Sending it to the console...';
            postTo('/passkeys/register', req, bodyText, sigs);
            time.done();
          }
          signs(confirm, [made.credential.id], function (possession) {
            if (req.first) { send({ sig_credential: possession }); return; }
            confirm.hidden = true;
            var held = el('button', null, 'Sign with a passkey you already hold');
            held.type = 'button';
            shown.appendChild(held);
            status.textContent = 'Signed with the new passkey. Now sign with a passkey you already hold.';
            signs(held, req.exclude, function (existing) {
              send({ sig_credential: possession, sig_existing: existing });
            });
            if (typeof held.focus === 'function') held.focus();
          });
        });
      }).catch(function (e) {
        if (time.ended()) return;
        busy = false;
        button.disabled = false;
        failed(status, 'No passkey was created', e, 'create');
      });
    });
  }

  // Removing a passkey: one body, signed by another passkey of the same person. A removal only ever subtracts, and
  // only from the person who signs it, so no console action can take anybody else's key away.
  function removePage(req) {
    lede.textContent = 'Removing a passkey for ' + req.actor;
    var card = el('section', 'card decision');
    card.appendChild(el('h2', null, 'You are removing this passkey'));
    list(card, [
      ['Device', own(req, 'label') ? req.label : 'no label'],
      ['Fingerprint', grouped(req.spki_fingerprint)],
      ['E-mail', req.actor],
      ['Instance', req.instance_id],
      ['Note', req.note],
      ['Created', when(req.created)]
    ]);
    root.appendChild(card);
    root.appendChild(el('p', null, 'This is permanent: the same key cannot be enrolled again. Another passkey of yours signs the removal.'));
    var button = el('button', null, 'Remove this passkey');
    button.type = 'button';
    root.appendChild(button);
    var status = el('p', 'muted', canUsePasskeys('get') ? 'Your device will ask for your fingerprint, face or PIN.' : 'This browser cannot use passkeys.');
    status.setAttribute('role', 'status');
    root.appendChild(status);
    backLinks('/passkeys', 'Back to Passkeys');
    var time = deadline(endOf(req, req), function () {
      button.disabled = true;
      showEnded('remove this passkey ended. Nothing was removed.', status, ['/passkeys', 'Back to Passkeys']);
    });
    time.watch();
    if (!canUsePasskeys('get')) {
      button.disabled = true;
      return;
    }
    var body = {
      v: 1,
      kind: 'revoke_credential',
      instance_id: req.instance_id,
      created: req.created,
      actor: req.actor,
      actor_sub: req.actor_sub,
      nonce: req.nonce,
      note: req.note,
      credential_id: req.credential_id,
      spki_fingerprint: req.spki_fingerprint,
      scope: 'credential'
    };
    var others = req.exclude.filter(function (id) { return id !== req.credential_id; });
    var bodyText = canonical(body);
    var busy = false;
    button.addEventListener('click', function () {
      if (busy || time.ended()) return;
      busy = true;
      button.disabled = true;
      status.textContent = 'Waiting for your passkey...';
      sha256(utf8(bodyText)).then(function (h) {
        return assertOver(bytesOf(h), others, time);
      }).then(function (existing) {
        if (time.ended()) return;
        status.textContent = 'Signed. Sending it to the console...';
        postTo('/passkeys/revoke', req, bodyText, { sig_existing: existing });
        time.done();
      }).catch(function (e) {
        if (time.ended()) return;
        busy = false;
        button.disabled = false;
        failed(status, 'Nothing was removed', e, 'get');
      });
    });
  }

  if (!ORIGIN.test(CONSOLE_ORIGIN) || !INSTANCE_ID.test(INSTANCE)) {
    lede.textContent = 'This signer is not configured: it has no console origin or instance.';
    lede.className = 'flash error';
    return;
  }
  // Signing in on the way here drops the fragment once Cognito's own session has ended; the load balancer's redirects
  // keep it otherwise. An empty fragment is a person who has just signed in, not a broken link: the page says what
  // happened and what to do next, submits nothing and never asks for a passkey.
  function dropped() {
    return (typeof location.hash === 'string' ? location.hash.replace(/^#/, '') : '') === '';
  }
  function droppedPage() {
    lede.className = 'flash error';
    if (PAGE === 'sign') {
      lede.textContent = 'Signing in to the signing page dropped the decision it was carrying. Close this tab and choose Sign with passkey again on the review page. You are signed in now, so it will open straight away.';
      backLinks('/', 'Back to the console');
    } else {
      lede.textContent = 'Signing in to the signing page dropped what it was carrying. Choose Register this device, or Remove, again on Passkeys. You are signed in now, so it will open straight away.';
      backLinks('/passkeys', 'Back to Passkeys');
    }
  }

  if ((PAGE === 'sign' || PAGE === 'register') && dropped()) droppedPage();
  else if (PAGE === 'sign') signPage();
  else if (PAGE === 'register') registerPage();
})();`;

// ---------------------------------------------------------------------------------------------------------------
// The version 2 signer: authority records (step 3, 3.12, 3.15).
//
// `warrant` signs one authority body; `enrol` makes one to three passkeys for an enrolment pre-body. The link carries
// the body as its exact canonical text, with the facts the console worked out (class, approvals, census, waiting row,
// key class, whether the licence blocks) and the install's genesis hash. The page renders the warrant with a port of
// kernel/describe.ts fed the kernel's own words (WARRANT_DATA) and seal list, computes the body hash and both seals
// itself, and asks the passkey to sign exactly sha256 of the text it rendered. The record goes back to the console as
// one form post, or, when the link names no console page, the page offers it as a file for `authority submit` or the
// mailbox. A test holds the port equal to the kernel on every kind and the seal on 10,000 hashes.
//
// Enrolment derives its challenge itself: sha256("wardensec.enrol.v2\n" ‖ the pre-body), which is the kernel's
// enrolChallenge of the finished body. Enrolment requires user verification, discourages resident keys and excludes
// every previously enrolled credential. It requests direct attestation when the keeper names a hardware key or the
// console requires it.

export const SIGNER_V2_JS_TEMPLATE = String.raw`(function () {
  'use strict';
  var root = document.getElementById('signer');
  var lede = document.getElementById('signer-lede');
  if (!root || !lede) return;
${ONE_LINK_JS}
  var CONSOLE_ORIGIN = root.getAttribute('data-console-origin') || '';
  var INSTANCE = root.getAttribute('data-instance') || '';
  // the install's genesis hash from the signer's own deploy config, or '' when the deployment carries none.
  var INSTALL = root.getAttribute('data-install') || '';
  var PAGE = root.getAttribute('data-page') || '';
  var DATA = __WARRANT_DATA__;
  var decommissionWindow = (__DECOMMISSION_WINDOW__);
  // Browser port of the kernel's removal tuple reader and digest preimage.
  function readRemovalStacks(value) {
    if (!Array.isArray(value) || value.length === 0 || value.length > 84) return null;
    var namePattern = /^wardensec-(?:[a-z0-9-]{1,120}|defend-cluster-[A-Za-z0-9][A-Za-z0-9-]{0,99})$/;
    var regionPattern = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
    var arnPattern = /^arn:[a-z0-9-]+:cloudformation:([a-z0-9-]+):[0-9]{12}:stack\/(wardensec-[A-Za-z0-9-]+)\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
    var previous = '';
    for (var row of value) {
      if (!Array.isArray(row) || row.length !== 4) return null;
      var name = row[0], region = row[1], phase = row[2], arn = row[3];
      if (typeof name !== 'string' || !namePattern.test(name) || name <= previous ||
          typeof region !== 'string' || !regionPattern.test(region) ||
          (phase !== 'gate' && phase !== 'administrator')) return null;
      if (arn !== null) {
        var match = typeof arn === 'string' && arnPattern.exec(arn);
        if (!match || match[1] !== region || match[2] !== name) return null;
      }
      previous = name;
    }
    return value;
  }
  function removalStackPreimage(stacks, encode) {
    return encode(['wardensec/removal-stacks', 1, stacks]);
  }
  var removalStackRow = (__REMOVAL_STACK_ROW__);
  var modelApprovalLines = __MODEL_APPROVAL_LINES__;
  var measurementLabel = __MEASUREMENT_LABEL__;
  var measuredModels = __MEASURED_MODELS__;
  function showModelChoice(s, choice) {
    if (choice.target.kind !== 'off')
      s.appendChild(el('p', 'line', measurementLabel(choice.ref.lane, choice.target, measuredModels)));
    modelApprovalLines(choice).forEach(function (line) { s.appendChild(el('p', 'line', line)); });
  }
  // The managed order templates this release ships: what each does, by the digest an order signs.
  var MANAGED_TEMPLATES = __MANAGED_TEMPLATES__;
  var SEAL_WORDS = __SEAL_WORDS__;
  var WORDS = __ENROL_WORDS__;

  var HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}]/u;
  var B64URL = /^[A-Za-z0-9_-]+$/;
  var CREDENTIAL_ID = /^[A-Za-z0-9_-]{16,1366}$/;
  var INTENT = /^[0-9a-f]{8}\.[0-9]{13}\.[A-Za-z0-9_-]{43}$/;
  var HEX64 = /^[0-9a-f]{64}$/;
  var KEY_CLASSES = ['synced', 'device_bound', 'attested_hardware'];
  var ENROL_CTX = 'wardensec.enrol.v2';
  var MAX_LINK = ${MAX_LINK};
  var MAX_BODY = ${MAX_RECORD_BYTES};
  var MAX_GENESIS_BODY = ${MAX_GENESIS_RECORD_BYTES};
  var LINK_KEYS = ['v', 'body', 'kind', 'bodyz', 'body_sha256', 'facts', 'credentials', 'exclude', 'hardware', 'return', 'intent', 'context', 'door', 'aliases', 'statement', 'proofRecords', 'order'];
  // The records that act on a standing order name it by hash alone: the link carries the order's text, and this page
  // hashes it itself and shows what the order does.
  var ORDER_KINDS = ['defend.order_review', 'defend.order_end'];
  // How far ahead of this device's clock a record may be dated: what the ledger writer allows an authority record, and
  // what the verifier allows a Defend one.
  var MAX_AHEAD_MS = 60000;
  var DEFEND_AHEAD_MS = 300000;
  // The least time the ledger writer needs left before a record's sign-by.
  var SIGN_BY_LEFT_MS = 15000;
  // A test run's seal and publication sign a statement by its hash: the link carries the statement's text, and this
  // page hashes it itself and shows what it says above the button.
  var STATEMENT_KINDS = ['proof.seal', 'proof.publish'];
  var MAX_STATEMENT = ${MAX_STATEMENT_CHARS};
  // The console's names for the accounts a plan touches, drawn beside each id in the reading layer only: never in the
  // words signed, never in the hash. An id is 12 digits, a name plain text a person can compare.
  var ALIAS_ID = /^[0-9]{12}$/;
  var ALIAS_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
  // an invite's address, sealed by the console to the body's hash. Opaque here: carried back untouched, beside
  // the record, and never shown or signed.
  var DOOR = /^[A-Za-z0-9_-]{40,800}$/;
  var HEADER_KEYS = ['ctx', 'kind', 'instance_id', 'hub_account_id', 'generation', 'epoch', 'epoch_root', 'link', 'created', 'sign_by', 'actor', 'nonce', 'note'];
  var KINDS_ALL = ['genesis', 'keeper.invite', 'keeper.accept', 'keeper.confirm', 'keeper.remove', 'credential.add', 'credential.revoke', 'credential.freeze', 'quorum.set', 'trust.restrict', 'recovery.set', 'witness.bind', 'release.adopt', 'people.set', 'policy.change', 'suppress', 'accept_class', 'pass.extend', 'secret.stage', 'defend.enable', 'defend.disable', 'defend.pause', 'defend.resume', 'defend.settings', 'defend.order', 'defend.order_end', 'defend.order_review', 'license.install', 'approve', 'withdraw', 'veto', 'countermand', 'revoke', 'regenesis',
    'witness.change', 'witness.channels', 'witness.ack', 'witness.test', 'ember.drill', 'ember.except', 'cluster.enrol', 'cluster.rekey',
    'cluster.unenrol', 'chain.acknowledge', 'install.params', 'install.decommission', 'baseline.accept', 'case.close', 'case.downgrade',
    'proof.order', 'proof.seal', 'proof.publish', 'proof.end', 'proof.withdraw'];
  var PATTERNS = {
    hex: HEX64,
    id: /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/,
    keeper: /^k_[0-9A-HJKMNP-TV-Z]{26}$/,
    account: /^[0-9]{12}$/,
    aaguid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    role_arn: ${WARRANT_IDENTIFIERS.role_arn},
    cluster_arn: ${WARRANT_IDENTIFIERS.cluster_arn},
    time_zone: ${WARRANT_IDENTIFIERS.time_zone},
    licence: ${WARRANT_LICENCE_TEXT},
    token: /^\S{1,512}$/,
    fact: /^[a-z][a-z0-9_]{0,63}$/,
    fact_token: /^[A-Za-z0-9_.:/*+=-]{1,128}$/,
    host: /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/,
    origin: /^https:\/\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/,
    bucket: /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
    setup: /^(?:[A-Z2-7]{24}|v2_[A-Z2-7]{51}[AQ])$/
  };
  var MAX_LIST = 200;
  var ALG = { '-7': 'ES256 (P-256)', '-8': 'Ed25519', '-257': 'RS256' };
  var REFUSED = {
    not_canonical: 'the record is not in its one exact form',
    bad_body: 'the record is not one this page can read',
    not_rendered: 'this page does not show records of this kind',
    not_enrolling: 'this record does not make passkeys here',
    unknown_field: 'the record carries a field this page cannot show',
    missing_field: 'the record is missing a field',
    bad_field: 'the record carries a field out of shape',
    hidden_character: 'the record carries hidden characters',
    bad_facts: 'what the console says about the record does not fit it',
    ref_mismatch: 'the record it refers to is not the one it names',
    bad_ref_body: 'the record it refers to is not one this page can read',
    words_differ: 'the plan\'s words differ from the words Warden computes for it',
    wrong_instance: 'the plan belongs to another instance than the one this signer serves',
    wrong_install: 'the link names another install than the one this signer was set up for',
    unknown_template: 'the order names a template this release does not ship, so this page cannot say what the order would do'
  };

  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function isObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function refusal(text) { var e = new Error(text); e.refusal = text; return e; }
  function no(code, path) { var e = new Error(code); e.code = code; e.path = path; throw e; }

  // ---- canonical JSON, the kernel's subset (kernel/canon.ts): integers only, no lone surrogates.
  function lone(s) {
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        var n = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
        if (n < 0xdc00 || n > 0xdfff) return true;
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return true;
      }
    }
    return false;
  }
  function canonical(v, depth) {
    depth = depth || 0;
    if (depth > 16) no('not_canonical');
    if (v === null || typeof v === 'boolean') return JSON.stringify(v);
    if (typeof v === 'number') {
      if (!Number.isSafeInteger(v) || Object.is(v, -0)) no('not_canonical');
      return String(v);
    }
    if (typeof v === 'string') {
      if (lone(v)) no('not_canonical');
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) return '[' + v.map(function (x) { return canonical(x, depth + 1); }).join(',') + ']';
    if (typeof v === 'object') {
      return '{' + Object.keys(v).sort().map(function (k) { return canonical(k, depth) + ':' + canonical(v[k], depth + 1); }).join(',') + '}';
    }
    no('not_canonical');
  }
  function parseCanonical(text) {
    var v;
    try { v = JSON.parse(text); } catch (e) { no('not_canonical'); }
    if (canonical(v) !== text) no('not_canonical');
    return v;
  }

  // ---- bytes
  function bytesOf(buf) {
    return ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
  }
  function b64url(buf) {
    var b = bytesOf(buf);
    var s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function unb64url(s) {
    var std = s.replace(/-/g, '+').replace(/_/g, '/');
    while (std.length % 4 !== 0) std += '=';
    var bin = atob(std);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function hex(buf) {
    var b = bytesOf(buf);
    var s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }
  function sha256(bytes) { return crypto.subtle.digest('SHA-256', bytes); }
  function utf8(s) { return new TextEncoder().encode(s); }
  // The one challenge this page ever signs with an existing key: sha256 of the exact text it rendered.
  function bodyChallenge(rendered) { return sha256(utf8(rendered)).then(function (d) { return new Uint8Array(d); }); }
  // The one challenge this page ever makes a key for: the kernel's enrolChallenge of the pre-body it rendered.
  function enrolChallenge(rendered) { return sha256(utf8(ENROL_CTX + '\n' + rendered)).then(function (d) { return new Uint8Array(d); }); }

  // kernel/body.ts isBase64Url: the URL-safe alphabet, no padding, one spelling.
  var ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  function isBase64Url(s) {
    if (typeof s !== 'string' || !B64URL.test(s)) return false;
    var rest = s.length % 4;
    if (rest === 1) return false;
    if (rest === 0) return true;
    var last = ALPHABET.indexOf(s.charAt(s.length - 1));
    return (last & (rest === 2 ? 0x0f : 0x03)) === 0;
  }

  // ---- the seal (kernel/seal.ts)
  function seal(h) {
    if (typeof h !== 'string' || !HEX64.test(h)) return null;
    var bits = [];
    for (var i = 0; i < h.length; i++) {
      var n = parseInt(h.charAt(i), 16);
      for (var j = 3; j >= 0; j--) bits.push((n >> j) & 1);
    }
    var words = [];
    for (var w = 0; w < 6; w++) {
      var index = 0;
      for (var k = 0; k < 10; k++) index = (index << 1) | bits[w * 10 + k];
      words.push(SEAL_WORDS[index]);
    }
    var sigil = [];
    for (var r = 0; r < 8; r++) {
      var half = [];
      for (var c = 0; c < 4; c++) half.push(bits[60 + r * 4 + c] === 1 ? 'E' : 'B');
      sigil.push(half.join('') + half.slice().reverse().join(''));
    }
    return { words: words, sigil: sigil };
  }

  // ---- the warrant (kernel/describe.ts, line for line)
  var DIGESTS = {};
  function sha256Hex(s) { return own(DIGESTS, s) ? DIGESTS[s] : null; }

  var EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  function codePoints(s) { var n = 0; for (var _c of s) n++; return n; }
  function text(v, max) {
    if (typeof v !== 'string') no('bad_field');
    if (HIDDEN.test(v)) no('hidden_character');
    var n = codePoints(v);
    if (n < 1 || n > max) no('bad_field');
    return v;
  }
  var UTC = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;
  function utcMs(v) {
    var m = typeof v === 'string' ? UTC.exec(v) : null;
    if (m === null) return null;
    var y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]), h = Number(m[4]), mi = Number(m[5]), s = Number(m[6]);
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || s > 59) return null;
    var t = Date.UTC(y, mo - 1, d, h, mi, s);
    var back = new Date(t);
    if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d) return null;
    return t;
  }
  function dateParts(v) {
    if (utcMs(v) === null) no('bad_field');
    return UTC.exec(v);
  }
  function longDate(v) { var m = dateParts(v); return Number(m[3]) + ' ' + DATA.months[Number(m[2]) - 1] + ' ' + m[1]; }
  function dateTime(v) { var m = dateParts(v); return longDate(v) + ', ' + m[4] + ':' + m[5] + ' UTC'; }
  function words(spec, v) {
    var w = spec.words || {};
    if (typeof v !== 'string' || !own(w, v)) no('bad_field');
    return w[v];
  }
  function jsonStrings(v) {
    if (typeof v === 'string') { if (HIDDEN.test(v)) no('hidden_character'); }
    else if (Array.isArray(v)) v.forEach(jsonStrings);
    else if (isObject(v)) Object.keys(v).forEach(function (k) { jsonStrings(k); jsonStrings(v[k]); });
  }
  // ---- a setting in words (kernel/describe.ts, line for line): DATA.setting_words is the kernel's table.
  var SW = DATA.setting_words;
  var SW_MAX_ITEMS = 6;
  var SW_ARN_NAME = /^arn:[^:]+:eks:([^:]*):([0-9]*):cluster\/(.+)$/;
  var SW_UTC = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):[0-9]{2}Z$/;
  function swW(name) { var v = SW.words[name]; return typeof v === 'string' ? v : ''; }
  function swTpl(t, vars) { return t.replace(/\{([a-z_]+)\}/g, function (m, k) { return own(vars, k) ? vars[k] : m; }); }
  function swNum(v) { return typeof v === 'number' ? v : NaN; }
  function swStr(v) { return typeof v === 'string' ? v : ''; }
  function swFields(v) { return isObject(v) ? v : {}; }
  function swStrings(v) { return Array.isArray(v) ? v.filter(function (x) { return typeof x === 'string'; }) : []; }
  function swLookup(table, k) { return table !== undefined && table !== null && own(table, k) ? table[k] : null; }
  function swNumber(n) { return Number.isInteger(n) ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : String(n); }
  function swList(items, none, full) {
    if (items.length === 0) return none;
    if (!full && items.length > SW_MAX_ITEMS) return items.slice(0, SW_MAX_ITEMS).join(', ') + ' ' + swTpl(swW('more'), { n: String(items.length - SW_MAX_ITEMS) });
    if (items.length === 1) return items[0];
    return items.slice(0, -1).join(', ') + swW('and') + items[items.length - 1];
  }
  function swCapital(s) { return s === '' ? s : s.charAt(0).toUpperCase() + s.slice(1); }
  function swPlural(n, one, many) { return swNumber(n) + ' ' + (n === 1 ? one : many); }
  function swDuration(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return swW('none');
    var parts = [];
    var s = Math.floor(seconds);
    SW.words.durations.forEach(function (d) {
      if (s >= d[0]) { parts.push(swPlural(Math.floor(s / d[0]), d[1], d[2])); s %= d[0]; }
    });
    return parts.length === 0 ? swW('zero_minutes') : parts.slice(0, 2).join(' ');
  }
  function swEvery(seconds) {
    if (seconds === 86400) return swW('every_day');
    if (seconds === 3600) return swW('every_hour');
    if (seconds > 0 && seconds % 3600 === 0) return swTpl(swW('every_hours'), { n: String(seconds / 3600) });
    return swTpl(swW('every'), { d: swDuration(seconds) });
  }
  function swDollar(cents) {
    var whole = Math.floor(cents / 100);
    return '$' + swNumber(whole) + '.' + String(Math.abs(cents % 100)).padStart(2, '0');
  }
  function swPercent(permille) { return (permille % 10 === 0 ? String(permille / 10) : (permille / 10).toFixed(1)) + '%'; }
  function swScalar(v) {
    if (v === null) return swW('none');
    if (typeof v === 'boolean') return v ? swW('yes') : swW('no');
    if (typeof v === 'number') return swNumber(v);
    if (typeof v === 'string') return v;
    var n = Array.isArray(v) ? v.length : Object.keys(v).length;
    return n === 0 ? swW('none') : swPlural(n, swW('entry'), swW('entries'));
  }
  function swField(name) { var t = swLookup(SW.tables.field, name); return t !== null ? t : name.split('_').join(' '); }
  function swPlain(v, full) {
    if (Array.isArray(v)) {
      if (v.every(function (x) { return x === null || typeof x !== 'object'; })) return swList(v.map(swScalar), swW('none'), full);
      return swPlural(v.length, swW('entry'), swW('entries'));
    }
    if (typeof v === 'object' && v !== null) {
      var keys = Object.keys(v);
      if (keys.length === 0) return swW('none');
      var said = keys.map(function (k) {
        var x = v[k];
        var value = Array.isArray(x) ? swList(x.map(swScalar), swW('none'), full) : swScalar(x);
        return swTpl(swW('field_is'), { field: swField(k), value: value });
      });
      var max = full ? said.length : SW_MAX_ITEMS;
      var shownText = said.slice(0, max).join('; ');
      return swCapital(keys.length > max ? shownText + ' ' + swTpl(swW('more'), { n: String(keys.length - max) }) : shownText);
    }
    return swScalar(v);
  }
  function swWhen(iso) {
    var s = swStr(iso);
    var m = SW_UTC.exec(s);
    if (m === null || utcMs(s) === null) return null;
    var month = SW.words.months_short[Number(m[2]) - 1];
    var day = Number(m[3]) + ' ' + (month === undefined ? '' : month) + ' ' + m[1];
    return swTpl(swW('when'), { hm: m[4] + ':' + m[5], day: day });
  }
  function swGb(v, per) { return swTpl(swW('gb'), { n: swNumber(swNum(v)), per: per }); }
  function swOpt(fmt, k) { var v = fmt[k]; return typeof v === 'string' ? v : ''; }
  function swFormat(fmt, v, policy, full) {
    var T = SW.tables;
    var table = T[swOpt(fmt, 'table')];
    var none = typeof fmt.none === 'string' ? fmt.none : swW('none');
    var f, items, said, t, n;
    switch (fmt.f) {
      case 'lock_waits':
      case 'caps':
      case 'cognito_pool': {
        var entries = Object.keys(swFields(v)).map(function (subject) {
          var label = swLookup(table, subject) || subject;
          var item = v[subject];
          if (fmt.f === 'cognito_pool') {
            var pool = swFields(item);
            var fields = ['self_signup', 'auth_flows', 'tier_min'].filter(function (k) { return own(pool, k); }).map(function (k) {
              return swW(k) + ': ' + (k === 'auth_flows' ? swList(swStrings(pool[k]), swW('none'), full) : swScalar(pool[k]));
            });
            return label + ' (' + (fields.join(', ') || none) + ')';
          }
          var value = fmt.f === 'lock_waits' ? swDuration(swNum(item)) : swTpl(swW('cap_day'), { n: swNumber(swNum(item)) });
          return label + ': ' + value;
        });
        return swList(entries, none, full);
      }
      case 'on_off': return v === true ? swW('on') : swW('off');
      case 'yes_no': return v === true ? swW('yes') : swW('no');
      case 'words': t = swLookup(table, swStr(v)); return t !== null ? t : swScalar(v);
      case 'scope': {
        var list = swOpt(fmt, 'list');
        f = swFields(v);
        items = swStrings(f[list]).map(function (x) {
          var a = SW_ARN_NAME.exec(x);
          if (a === null) return x;
          return full ? a[3] + ' (' + a[2] + ', ' + a[1] + ')' : a[3];
        });
        said = swList(items, swW('none'), full);
        if (f.mode === 'only') return swTpl(swW('only_scope'), { items: said });
        if (f.mode === 'except') return swTpl(swW('except_scope'), { list: list, items: said });
        return swTpl(swW('all_scope'), { list: list });
      }
      case 'interval': {
        var key = swOpt(fmt, 'anchor');
        if (!own(policy, key)) return swEvery(swNum(v));
        var anchor = swStr(policy[key]) || '00:00';
        return swNum(v) === 86400 ? swTpl(swW('at_anchor'), { anchor: anchor }) : swTpl(swW('from_anchor'), { every: swEvery(swNum(v)), anchor: anchor });
      }
      case 'suffix': return swStr(v) + swOpt(fmt, 'post');
      case 'duration': return swDuration(swNum(v));
      case 'number': return swNumber(swNum(v)) + swOpt(fmt, 'post');
      case 'when': {
        var field = swOpt(fmt, 'field');
        t = swWhen(field === '' ? v : swFields(v)[field]);
        return t === null ? none : swTpl(swOpt(fmt, 'said'), { t: t });
      }
      case 'flowlogs': {
        f = swFields(v);
        if (f.on !== true) return swW('off');
        var regions = swStrings(f.regions);
        var where = regions.length === 0 ? '' : swTpl(swW('flowlogs_in'), { regions: swList(regions, none, full) });
        return swTpl(swW('flowlogs_on'), { where: where, gb: swGb(f.max_gb_per_run, swOpt(fmt, 'per')) });
      }
      case 'gb': return swOpt(fmt, 'pre') + swGb(v, swOpt(fmt, 'per'));
      case 'count': return swOpt(fmt, 'pre') + swPlural(swNum(v), swOpt(fmt, 'one'), swOpt(fmt, 'many')) + swOpt(fmt, 'post');
      case 'list': {
        items = swStrings(v).map(function (x) { var w = swLookup(table, x); return w !== null ? w : x; });
        said = swList(items, none, full);
        return fmt.capital === true ? swCapital(said) : said;
      }
      case 'rule_status': {
        f = swFields(v);
        var rules = Object.keys(f);
        if (rules.length === 0) return swW('rule_status_none');
        return swCapital(swList(rules.map(function (rule) { return swTpl(f[rule] === 'shadow' ? swW('rule_shadow') : swW('rule_on'), { rule: rule }); }), none, full));
      }
      case 'custom_rules': {
        f = swFields(v);
        var crs = Object.keys(f);
        if (crs.length === 0) return swW('custom_rules_none');
        return swCapital(swList(crs.map(function (rule) { var e = swFields(f[rule]); return swTpl(e.status === 'live' ? swW('custom_rule_live') : swW('custom_rule_shadow'), { rule: rule, severity: swStr(e.severity) }); }), none, full));
      }
      case 'models': {
        f = swFields(v);
        var roles = Object.keys(f);
        if (roles.length === 0) return swW('models_none');
        return swCapital(roles.map(function (role) {
          return f[role] === 'off' ? swTpl(swW('model_off'), { role: role }) : swTpl(swW('model_uses'), { role: role, model: swStr(f[role]) });
        }).join('; '));
      }
      case 'cents': return swDollar(swNum(v)) + ' ' + swOpt(fmt, 'per');
      case 'count_list': n = swStrings(v).length; return n === 0 ? none : swPlural(n, swOpt(fmt, 'one'), swOpt(fmt, 'many'));
      case 'obs_endpoint': {
        f = swFields(v);
        var families = swStrings(f.families);
        if (families.length === 0 && f.health_json !== true) return swW('off');
        var health = f.health_json === true ? swW('endpoint_health') : '';
        return swTpl(swW('endpoint_on'), { families: swList(families, swW('endpoint_none'), full), health: health });
      }
      case 'obs_labels': {
        f = swFields(v);
        var scopes = T.obs_scope;
        var by = (f.rules === true ? [swW('by_rule')] : []).concat(f.orders === true ? [swW('by_order')] : []);
        var sc = swLookup(scopes, swStr(f.scope));
        if (sc === null) sc = swLookup(scopes, 'none');
        return [sc === null ? '' : sc].concat(by).join(', ');
      }
      case 'capital': return swCapital(swStr(v));
      case 'otlp': {
        var signals = swStrings(swFields(v).signals);
        return signals.length === 0 ? swW('off') : swTpl(swW('otlp_on'), { signals: swList(signals, none, full) });
      }
      case 'empty_or_plain': {
        var empty = Array.isArray(v) ? v.length === 0 : Object.keys(swFields(v)).length === 0;
        return empty ? none : swPlain(v, full);
      }
      case 'export_targets':
        return Array.isArray(v) && v.length > 0
          ? swTpl(swW('export_to'), { targets: swList(v.map(function (x) { return swStr(swFields(x).id) || swW('export_unnamed'); }), none, full) })
          : swW('export_none');
      case 'present': return v === null ? none : swOpt(fmt, 'some');
      case 'percent': return typeof v === 'number' ? swPercent(v) : swPlain(v, full);
      case 'field': return swStr(swFields(v)[swOpt(fmt, 'field')]) || swPlain(v, full);
      default: return swPlain(v, full);
    }
  }
  function swFormatOf(key) { return own(SW.formats, key) ? SW.formats[key] : { f: 'plain' }; }
  function settingHeadline(key) { var h = swLookup(SW.headlines, key); return h !== null ? h : key; }
  function settingValueText(key, v, full) { return swFormat(swFormatOf(key), v, {}, full); }
  function settingItemText(key, x, full) {
    var fmt = swFormatOf(key);
    var item = fmt.item;
    if (typeof item === 'object' && item !== null && typeof item.f === 'string') return swFormat(item, x, {}, full);
    var t = swLookup(SW.tables[swOpt(fmt, 'table')], swStr(x));
    return t !== null ? t : swPlain(x, full);
  }
  function changeWords(body, before, item) {
    var c = body.change;
    if (!isObject(c) || typeof c.key !== 'string') no('bad_field');
    var key = c.key;
    if (!own(c, 'value')) no('missing_field');
    var v = c.value;
    if (item) return settingItemText(key, v, true);
    if (typeof c.subject === 'string') {
      var one = {};
      Object.defineProperty(one, c.subject, { value: v, enumerable: true, writable: true, configurable: true });
      return settingValueText(key, one, true);
    }
    var after = settingValueText(key, v, true);
    return before === null ? after : swTpl(swW('from_to'), { before: settingValueText(key, before.v, true), after: after });
  }
  function beforeOf(f) { return own(f, 'before') && f.before !== undefined ? { v: f.before } : null; }
  function clearWords(clear, before, n) {
    if (!Array.isArray(before.v) || n < 1 || n > before.v.length) no('bad_facts');
    var x = before.v[n - 1];
    if (x === null) return clear.none;
    if (typeof x !== 'string') no('bad_facts');
    if (x === '') return clear.empty;
    return text(x, 200);
  }
  function shown(spec, v) {
    if (v === null && spec.nullable === true) return 'None';
    switch (spec.as) {
      case 'bool': return typeof v === 'boolean' ? (v ? 'Yes' : 'No') : no('bad_field');
      case 'text': return text(v, own(spec, 'max') ? spec.max : 200);
      case 'token': return PATTERNS.token.test(text(v, 512)) ? v : no('bad_field');
      case 'date': return dateTime(v);
      case 'instant': return utcMs(v) === null ? no('bad_field') : v;
      case 'int': return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? String(v) : no('bad_field');
      case 'b64': return isBase64Url(v) && v.length <= 1400 ? v : no('bad_field');
      case 'alg': return typeof v === 'number' && own(ALG, String(v)) ? ALG[String(v)] : no('bad_field');
      case 'enum': return words(spec, v);
      case 'policykey': return typeof v === 'string' && DATA.policy_keys.indexOf(v) >= 0 ? settingHeadline(v) : no('bad_field');
      case 'ember-hashes':
        if (v !== 'all' &&
            (!Array.isArray(v) || v.length < 1 || v.length > DATA.max_ember_hashes ||
             !v.every(function (hash, i) { return typeof hash === 'string' && HEX64.test(hash) && v.indexOf(hash) === i; })))
          no('bad_field');
        return shown({ path: spec.path, label: spec.label, as: 'json', max: DATA.max_ember_hashes * 67 + 1 }, v);
      case 'channel-events':
        if (!Array.isArray(v) || v.length < 1 || v.length > DATA.channel_events.length ||
            !v.every(function (event, i) { return DATA.channel_events.indexOf(event) >= 0 && v.indexOf(event) === i; }))
          no('bad_field');
        return shown({ path: spec.path, label: spec.label, as: 'json' }, v);
      case 'policyvalue': return shown(Object.assign({}, spec, { as: 'json' }), v);
      case 'json': {
        jsonStrings(v);
        var c;
        try { c = canonical(v); } catch (e) { no('bad_field'); }
        return c.length <= (own(spec, 'max') ? spec.max : 2000) ? c : no('bad_field');
      }
      default: {
        var re = own(PATTERNS, spec.as) ? PATTERNS[spec.as] : null;
        return re !== null && typeof v === 'string' && re.test(v) ? v : no('bad_field');
      }
    }
  }
  function resolve(body, path, optional) {
    var found = [{ v: body, n: 0, path: '' }];
    var segs = path.split('.');
    for (var i = 0; i < segs.length; i++) {
      var seg = segs[i];
      var list = seg.slice(-2) === '[]';
      var key = list ? seg.slice(0, -2) : seg;
      var next = [];
      for (var f = 0; f < found.length; f++) {
        var at = found[f];
        if (!isObject(at.v) || !own(at.v, key)) {
          if (optional) continue;
          return null;
        }
        var v = at.v[key];
        var path = at.path === '' ? key : at.path + '.' + key;
        if (list && i < segs.length - 1) {
          if (!Array.isArray(v) || v.length > MAX_LIST) no('bad_field');
          v.forEach(function (x, j) { next.push({ v: x, n: j + 1, path: path + '.' + j }); });
        } else {
          next.push({ v: v, n: at.n, path: path });
        }
      }
      found = next;
    }
    return found;
  }
  function leaves(v, path, listed, out) {
    if (listed.indexOf(path) >= 0) { out.push(path); return; }
    if ((Array.isArray(v) || isObject(v)) && Object.keys(v).length === 0 &&
        !listed.some(function (p) { return p.indexOf(path + '.') === 0 || p.indexOf(path + '[]') === 0; })) {
      out.push(path);
      return;
    }
    if (Array.isArray(v)) {
      if (listed.indexOf(path + '[]') >= 0) { out.push(path + '[]'); return; }
      if (v.length > MAX_LIST) no('bad_field', path);
      v.forEach(function (x) { leaves(x, path + '[]', listed, out); });
      return;
    }
    if (isObject(v)) { Object.keys(v).forEach(function (k) { leaves(v[k], path + '.' + k, listed, out); }); return; }
    out.push(path);
  }
  function defendSetting(spec, v) {
    var configs = DATA.defend_settings;
    var breakglass = spec.path === 'breakglass';
    if (breakglass || spec.path === 'deploy_assumers') {
      var max = breakglass ? configs.max_breakglass : configs.max_deploy_assumers;
      if (!Array.isArray(v) || v.length > max || (breakglass && v.length === 0)) no('bad_field');
      var arns = new Set();
      var ids = new Set();
      var last = '';
      v.forEach(function (entry) {
        if (!isObject(entry) || Object.keys(entry).length !== 2 ||
            typeof entry.arn !== 'string' || entry.arn.length > 2048 ||
            !/^arn:aws:iam::\d{12}:(role|user)(\/[A-Za-z0-9+=,.@_-]{1,64})+$/.test(entry.arn) ||
            typeof entry.unique_id !== 'string' || !/^A(ROA|IDA)[A-Z0-9]{16,124}$/.test(entry.unique_id) ||
            (entry.arn.split(':')[5].indexOf('role/') === 0) !== (entry.unique_id.indexOf('AROA') === 0) ||
            (!breakglass && (entry.unique_id.indexOf('AROA') !== 0 || last > entry.unique_id)) ||
            arns.has(entry.arn) || ids.has(entry.unique_id)) no('bad_field');
        arns.add(entry.arn);
        ids.add(entry.unique_id);
        last = entry.unique_id;
      });
    }
    return shown(breakglass ? Object.assign({}, spec, { max: 8192 }) : spec, v);
  }
  function groupedCount(value) { return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function boundInWords(size, limit, unit) {
    return groupedCount(size) + ' of ' + groupedCount(limit) + ' ' + unit;
  }
  function defendSettingRows(spec, v) {
    var exact = defendSetting(spec, v);
    var limits = DATA.defend_settings;
    var breakglass = spec.path === 'breakglass';
    var measurements = [];
    if (breakglass || spec.path === 'deploy_assumers')
      measurements.push(boundInWords(v.length, breakglass ? limits.max_breakglass : limits.max_deploy_assumers, limits.identity_units));
    if (!breakglass) measurements.push(boundInWords(exact.length, limits.max_units, limits.json_units));
    return [
      { label: spec.label, value: exact },
      { label: spec.label + ' · ' + DATA.size_label, value: measurements.join(' · ') }
    ];
  }
  function rowsOf(spec, v, n) {
    var label = spec.label.replace('{n}', String(n));
    if (Array.isArray(v) && (spec.as === 'ember-hashes' || spec.as === 'channel-events')) {
      var hash = spec.as === 'ember-hashes';
      return [
        { label: label, value: shown(spec, v) },
        { label: label + ' · ' + DATA.size_label,
          value: boundInWords(v.length, hash ? DATA.max_ember_hashes : DATA.channel_events.length, hash ? 'hashes' : 'events') }
      ];
    }
    if (spec.path.slice(-2) === '[]') {
      if (!Array.isArray(v) || v.length > MAX_LIST) no('bad_field');
      if (v.length === 0) return spec.opt === true ? [{ label: label, value: 'None' }] : no('bad_field');
      return [{ label: label, value: v.map(function (x) { return shown(spec, x); }).join(', ') }];
    }
    if (spec.as === 'map') {
      if (!isObject(v)) no('bad_field');
      var keys = Object.keys(v);
      if (keys.length < 1 || keys.length > 24) no('bad_field');
      return keys.map(function (k) {
        if (!PATTERNS.fact.test(k)) no('bad_field');
        var x = v[k];
        var value = typeof x === 'boolean' || (typeof x === 'number' && Number.isSafeInteger(x)) ? String(x) :
          typeof x === 'string' && PATTERNS.fact_token.test(x) ? x : no('bad_field');
        return { label: label + ': ' + k, value: value };
      });
    }
    return [{ label: label, value: shown(spec, v) }];
  }
  // A blank field's "" is empty when the hash beside it is that of nothing, else not shown; a clear value only beside its hash.
  function blankRows(spec, blank, body, v, n) {
    var beside = null;
    var at = resolve(body, blank.hash);
    if (at !== null) at.forEach(function (x) { if (x.n === n) beside = x.v; });
    var label = spec.label.replace('{n}', String(n));
    if (v === '') return [{ label: label, value: beside === EMPTY_SHA256 ? blank.empty : blank.hidden }];
    var clear = rowsOf(spec, v, n);
    return typeof v === 'string' && beside !== null && sha256Hex(v) === beside ? clear : [{ label: label, value: blank.hidden }];
  }
  function inSentence(spec, v) {
    if (spec.as === 'date') return longDate(v);
    if (spec.path.slice(-2) === '[]' && Array.isArray(v)) return v.map(function (x) { return shown(spec, x); }).join(', ');
    return shown(spec, v);
  }
  function fill(template, body, specs, created, before) {
    return template.replace(/\{([^}]+)\}/g, function (_m, inner) {
      if (inner === '@value' || inner === '@item') return changeWords(body, before, inner === '@item');
      if (inner.charAt(0) === '#') {
        var parts = inner.slice(1).split(' ');
        var at = resolve(body, parts[0]);
        var list = at && at[0] ? at[0].v : undefined;
        if (!Array.isArray(list)) no('missing_field');
        var name = parts.slice(1).join(' ');
        return list.length + ' ' + name + (list.length === 1 ? '' : 's');
      }
      var bits = inner.split('|');
      var path = bits[0];
      var spec = null;
      specs.forEach(function (s) { if (spec === null && (s.path === path || s.path === path + '[]')) spec = s; });
      var found = spec === null ? null : resolve(body, spec.path);
      var v = found && found[0] ? found[0].v : undefined;
      if (spec === null || v === undefined) no('missing_field');
      if (bits[1] === 'days') {
        var t = utcMs(v);
        if (t === null) no('bad_field');
        var days = Math.ceil((t - created) / 86400000);
        if (days < 1) no('bad_field');
        return days + ' day' + (days === 1 ? '' : 's');
      }
      if (path === 'change.subject' && isObject(body.change) && typeof body.change.key === 'string') {
        var fmt = swFormatOf(body.change.key);
        if (fmt.f === 'lock_waits' || fmt.f === 'caps') return swLookup(SW.tables[fmt.f], swStr(v)) || inSentence(spec, v);
      }
      return inSentence(spec, v);
    });
  }
  function variantOf(w, body) {
    if (!own(w, 'variant')) return w;
    if (!own(body, w.variant.by)) {
      if (w.fields.length === 0) no('missing_field', w.variant.by);
      return w;
    }
    var value = body[w.variant.by];
    var key = w.variant.boolean && typeof value === 'boolean' ? String(value) : value;
    if (typeof key !== 'string' || !own(w.variant.cases, key)) no('bad_field', w.variant.by);
    return w.variant.cases[key];
  }
  function sentenceOf(w, cls, body, enrolling) {
    if (enrolling) return own(w, 'pre') ? w.pre : no('not_enrolling');
    var s = w.sentence;
    if (typeof s === 'string') return s;
    var key;
    if (s.by === '@class') key = cls !== null && (body.kind === 'install.params' || classOfBody(body) === cls) ? cls : '_';
    else {
      var found = resolve(body, s.by);
      var v = found && found[0] ? found[0].v : undefined;
      key = typeof v === 'string' ? v : '';
    }
    return own(s.cases, key) ? s.cases[key] : no('bad_field');
  }
  function linkOf(body) {
    if (!isObject(body.link)) return 'none';
    return own(body.link, 'anchor') ? 'anchor' : 'prev';
  }
  function linkKindFor(kind, cls) {
    if ((DATA.kind_classes[kind] || []).indexOf(cls) < 0) return null;
    if (kind === 'genesis') return 'none';
    return cls !== 'special' && DATA.floats.indexOf(cls) >= 0 ? 'anchor' : 'prev';
  }
  function paramClassOf(body) {
    var rank = -1;
    var changes = Array.isArray(body.changes) ? body.changes : [];
    for (var i = 0; i < changes.length; i++) {
      var effect = isObject(changes[i]) && typeof changes[i].effect === 'string' ? changes[i].effect : '';
      if (!own(DATA.param_classes, effect)) return null;
      rank = Math.max(rank, DATA.param_rank.indexOf(DATA.param_classes[effect]));
    }
    return rank < 0 ? null : DATA.param_rank[rank];
  }
  // The one class the signed body can have, or null when the body alone does not settle it.
  function classOfBody(body) {
    var kind = body.kind;
    if (isObject(body.effect)) return body.effect.class;
    if (kind === 'approve' && typeof body.ref_body_c14n === 'string') {
      var ref;
      try { ref = parseCanonical(body.ref_body_c14n); } catch (e) { return null; }
      return isObject(ref) ? classOfBody(ref) : null;
    }
    if (kind === 'install.params') return paramClassOf(body) === 'root' ? 'root' : null;
    var fits = (DATA.kind_classes[kind] || []).filter(function (c) { return linkKindFor(kind, c) === linkOf(body); });
    return fits.length === 1 ? fits[0] : null;
  }
  function headerRows(body) {
    var rows = [
      { label: 'Drafted', value: dateTime(body.created), field: 'created' },
      { label: 'Sign before', value: dateTime(body.sign_by), field: 'sign_by' },
      { label: 'Approver', value: String(body.actor), field: 'actor' },
      { label: 'Install', value: String(body.instance_id), field: 'instance_id' },
      { label: 'Account', value: String(body.hub_account_id), field: 'hub_account_id' }
    ];
    var labels = DATA.record_fields;
    ['ctx', 'kind', 'generation', 'epoch', 'epoch_root', 'nonce'].forEach(function (key) {
      rows.push({ label: labels[key], value: body[key] === null ? 'None' : String(body[key]), field: key });
    });
    var link = body.link;
    if (isObject(link)) {
      if (isObject(link.prev)) rows.push(
        { label: 'Follows record', value: String(link.prev.seq), field: 'link.prev.seq' },
        { label: labels.previous_hash, value: String(link.prev.hash), field: 'link.prev.hash' }
      );
      if (isObject(link.anchor)) rows.push(
        { label: 'Anchored at record', value: String(link.anchor.seq), field: 'link.anchor.seq' },
        { label: labels.anchor_hash, value: String(link.anchor.hash), field: 'link.anchor.hash' }
      );
    } else rows.push({ label: labels.link, value: 'None', field: 'link' });
    return rows;
  }
  function isIntIn(v, lo, hi) { return typeof v === 'number' && Number.isSafeInteger(v) && v >= lo && v <= hi; }
  function readTarget(v) {
    return isObject(v) && Object.keys(v).length === 2 && own(v, 'seq') && own(v, 'hash') && isIntIn(v.seq, 0, 999999999999) && typeof v.hash === 'string' && HEX64.test(v.hash);
  }
  // kernel/body.ts readBody: the header in shape.
  function badHeaderField(b) {
    if (!isObject(b)) return null;
    if (b.ctx !== 'wardensec.authority.v2') return 'ctx';
    if (typeof b.kind !== 'string' || KINDS_ALL.indexOf(b.kind) < 0) return 'kind';
    if (typeof b.instance_id !== 'string' || !/^[a-z0-9-]{1,16}$/.test(b.instance_id)) return 'instance_id';
    if (typeof b.hub_account_id !== 'string' || !/^\d{12}$/.test(b.hub_account_id)) return 'hub_account_id';
    if (!isIntIn(b.generation, 1, 99)) return 'generation';
    if (!isIntIn(b.epoch, 1, Number.MAX_SAFE_INTEGER)) return 'epoch';
    if (b.epoch_root !== null && (typeof b.epoch_root !== 'string' || !HEX64.test(b.epoch_root))) return 'epoch_root';
    if (!own(b, 'link')) return 'link';
    var link = b.link;
    if (link !== null) {
      if (!isObject(link) || Object.keys(link).length !== 1) return 'link';
      var k = Object.keys(link)[0];
      if (k !== 'prev' && k !== 'anchor') return 'link.' + k;
      if (!readTarget(link[k])) return 'link.' + k;
    }
    if (utcMs(b.created) === null) return 'created';
    if (utcMs(b.sign_by) === null) return 'sign_by';
    if (typeof b.actor !== 'string' || !PATTERNS.keeper.test(b.actor)) return 'actor';
    if (!isBase64Url(b.nonce) || b.nonce.length !== 22) return 'nonce';
    if (typeof b.note !== 'string' || HIDDEN.test(b.note)) return 'note';
    var n = codePoints(b.note);
    return n < 1 || n > 200 ? 'note' : null;
  }
  function claimRoot(path) {
    var segs = path.split('.');
    var at = -1;
    for (var i = 0; i < segs.length; i++) if (at < 0 && segs[i].slice(-2) === '[]') at = i;
    return at < 0 ? segs[0] : segs.slice(0, at + 1).join('.').slice(0, -2);
  }
  function memberDeploymentAdmitted(body) {
    if (!own(body, 'member_deployment')) return true;
    var v = body.member_deployment;
    var scopePolicy = body.kind === 'policy.change' && isObject(body.change) && body.change.key === 'scope.accounts';
    return isObject(v) && Object.keys(v).length === 3 &&
      typeof v.release_sha256 === 'string' && HEX64.test(v.release_sha256) &&
      (v.apply === null || (typeof v.apply === 'string' && HEX64.test(v.apply))) &&
      (v.expiry === null || (typeof v.expiry === 'string' && HEX64.test(v.expiry))) &&
      v.apply !== v.expiry &&
      (scopePolicy || body.kind === 'defend.enable' || body.kind === 'defend.disable') &&
      (v.expiry === null || (scopePolicy && typeof body.expires === 'string'));
  }
  function deploymentTuples(value, check) {
    return Array.isArray(value) && value.length > 0 && value.length <= DATA.deployment_tuple_limit &&
      value.every(function (row) { return isObject(row) && check(row); });
  }
  function stackPolicyDeploymentAdmitted(body) {
    if (!own(body, 'stack_deployment')) return true;
    var value = body.stack_deployment;
    return isObject(value) && Object.keys(value).length === 3 && value.v === 1 &&
      isObject(body.change) && (body.change.key === 'sensors.flowlogs' || body.change.key === 'scope.regions') &&
      deploymentTuples(value.apply, isObject) &&
      (value.expiry === null || (typeof body.expires === 'string' && deploymentTuples(value.expiry, isObject)));
  }
  function standDownAdmitted(value) {
    return value === undefined || deploymentTuples(value, function (row) {
      return row.v === 2 && typeof row.release_sha256 === 'string' && HEX64.test(row.release_sha256) &&
        isObject(row.target) && row.target.kind === 'stack' &&
        (row.target.name === 'wardensec-cluster' || row.target.name === 'wardensec-member-defend') &&
        isObject(row.parameters) && row.parameters.DefendEnabled === 'no';
    });
  }
  function releaseReferencesAdmitted(body) {
    var paths = body.trust_paths, from = body.from;
    if (paths === undefined && from === undefined) return true;
    if (!isObject(paths) || Object.keys(paths).length !== DATA.trust_path_files.length) return false;
    var nullable = DATA.trust_paths_absent_until_witness;
    if (!DATA.trust_path_files.every(function (file) {
      return own(paths, file) && (paths[file] === null ? nullable.indexOf(file) >= 0 :
        typeof paths[file] === 'string' && HEX64.test(paths[file]));
    })) return false;
    var absent = nullable.filter(function (file) { return paths[file] === null; }).length;
    return (absent === 0 || absent === nullable.length) &&
      (from === null || (isObject(from) && Object.keys(from).length === 3 &&
        typeof from.version === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,6}(-[a-z0-9.]{1,32})?$/.test(from.version) &&
        isIntIn(from.seq, 1, Number.MAX_SAFE_INTEGER) &&
        typeof from.release_sha256 === 'string' && HEX64.test(from.release_sha256)));
  }
  function checkPolicyValueOmission(change) {
    if (!isObject(change) || typeof change.key !== 'string' || own(change, 'value')) return;
    var key = change.key;
    var scalar = own(DATA.scalar_policy, key) ? DATA.scalar_policy[key] : null;
    var custom = key === DATA.custom_rule.key;
    var model = key === 'agents.models';
    var object = own(DATA.object_policy, key) ? DATA.object_policy[key] : null;
    if (!scalar && !custom && !model && !own(DATA.text_policy, key) && !own(DATA.scope_policy, key) &&
        !own(DATA.object_policy, key) && DATA.union_policy_keys.indexOf(key) < 0) return;
    if (change.op === 'unset' && (
        (scalar && scalar.ops.indexOf('unset') >= 0 && scalar.subjects && scalar.subjects.indexOf(change.subject) >= 0) ||
        (custom && typeof change.subject === 'string' && /^CR-[0-9]{3}$/.test(change.subject)) ||
        (model && DATA.policy_model_roles.indexOf(change.subject) >= 0) ||
        (key === 'rules.status' && statusSubjectAdmitted(change)) ||
        (object && object.ops.indexOf('unset') >= 0 && objectPolicySubjectAdmitted(change, object)))) return;
    no('bad_field', 'change.value');
  }
  function checkPolicyValue(change, rows) {
    if (!isObject(change) || !Object.keys(change).every(function (key) {
      return ['key', 'op', 'subject', 'value'].indexOf(key) >= 0;
    }) || typeof change.key !== 'string' || DATA.policy_keys.indexOf(change.key) < 0)
      no('bad_field', 'change.value');
    if (!own(change, 'value')) {
      checkPolicyValueOmission(change);
      return { isCustom: false, scope: null };
    }
    var custom = DATA.custom_rule;
    var isCustom = isObject(change) && change.key === custom.key;
    if (isObject(change) && own(DATA.scalar_policy, change.key))
      checkScalarPolicy(change, DATA.scalar_policy[change.key]);
    if (isObject(change) && own(DATA.text_policy, change.key)) {
      var limits = DATA.text_policy[change.key];
      var value = change.value;
      if (typeof value !== 'string' || value.length === 0 || value.length > limits.max ||
          HIDDEN.test(value) || !new RegExp(limits.pattern).test(value) ||
          own(change, 'subject') || limits.ops.indexOf(change.op) < 0)
        no('bad_field', 'change.value');
      rows.push({ label: swW('exact_label') + ' · ' + DATA.size_label,
        value: boundInWords(value.length, limits.max, 'UTF-16 code units') });
    }
    if (isCustom) rows.push({ label: custom.size_label, value: customRuleSize(change) });
    var observed = isObject(change) && own(DATA.object_policy, change.key) ?
      DATA.object_policy[change.key] : null;
    if (observed !== null) {
      checkObjectPolicy(change, observed);
      if (isObject(change.value)) {
        var measured = observed.field === null ? Object.keys(change.value) :
          observed.field.split('.').reduce(function (object, key) {
            return isObject(object) ? object[key] : undefined;
          }, change.value);
        if (Array.isArray(measured) || typeof measured === 'string')
          rows.push({ label: swW('exact_label') + ' · ' + DATA.size_label,
            value: boundInWords(measured.length, observed.max, observed.unit) });
      }
    }
    if (isObject(change) && DATA.union_policy_keys.indexOf(change.key) >= 0) {
      var measure = unionPolicyMeasure(change);
      if (measure !== null)
        rows.push({ label: swW('exact_label') + ' · ' + DATA.size_label, value: measure });
    }
    var scope = isObject(change) && own(DATA.scope_policy, change.key) ? DATA.scope_policy[change.key] : null;
    if (scope !== null) {
      var value = change.value;
      var items = isObject(value) ? value[scope.field] : null;
      var pattern = new RegExp(scope.item);
      if (change.op !== 'set' || own(change, 'subject') ||
          !isObject(value) || Object.keys(value).length !== 2 || scope.modes.indexOf(value.mode) < 0 ||
          !Array.isArray(items) || items.length > scope.count || new Set(items).size !== items.length ||
          (value.mode === 'all' && items.length > 0) || !items.every(function (item) {
            return typeof item === 'string' && item.length <= scope.width && !HIDDEN.test(item) && pattern.test(item);
          })) no('bad_field', 'change.value');
      rows.push({ label: swW('exact_label') + ' · ' + DATA.size_label,
        value: boundInWords(items.length, scope.count, scope.field) });
    }
    return { isCustom: isCustom, scope: scope };
  }
  function keysMatch(value, keys) {
    return isObject(value) && Object.keys(value).length === keys.length &&
      keys.every(function (key) { return own(value, key); });
  }
  function defendChoiceAdmitted(choice) {
    if (!keysMatch(choice, DATA.defend_settings.enable_fields)) return false;
    var max = DATA.defend_settings.max_scope;
    var classes = choice.classes, scope = choice.scope, hold = choice.hold;
    if (!Array.isArray(classes) || classes.length === 0 || new Set(classes).size !== classes.length ||
        !classes.every(function (name) { return ['identity', 'contain', 'exposure'].indexOf(name) >= 0; }) ||
        !keysMatch(scope, ['accounts', 'clusters'])) return false;
    var accounts = scope.accounts, clusters = scope.clusters;
    if (!Array.isArray(accounts) || accounts.length === 0 || accounts.length > max ||
        new Set(accounts).size !== accounts.length ||
        !accounts.every(function (account) { return typeof account === 'string' && /^\d{12}$/.test(account); }) ||
        !Array.isArray(clusters) || clusters.length > max || new Set(clusters).size !== clusters.length ||
        !clusters.every(function (cluster) {
          var arn = typeof cluster === 'string' && /^arn:aws:eks:[a-z]{2}(?:-[a-z]+)+-\d{1,2}:(\d{12}):cluster\/[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/.exec(cluster);
          return arn && accounts.indexOf(arn[1]) >= 0;
        }) || !Array.isArray(hold) || hold.length !== accounts.length) return false;
    var held = new Set();
    if (!hold.every(function (row) {
      if (!isObject(row) || accounts.indexOf(row.account_id) < 0 || held.has(row.account_id)) return false;
      held.add(row.account_id);
      if (row.mode === 'account') return keysMatch(row, ['mode', 'account_id']);
      return row.mode === 'organisation' && keysMatch(row, ['mode', 'account_id', 'policy_ids']) &&
        keysMatch(row.policy_ids, ['hold', 'hub', 'sts']) &&
        Object.values(row.policy_ids).every(function (id) {
          return typeof id === 'string' && /^p-[0-9a-z]{8,128}$/.test(id);
        });
    }) || typeof choice.release_keyset_sha256 !== 'string' || !HEX64.test(choice.release_keyset_sha256) ||
        !isObject(choice.settings)) return false;
    var specs = DATA.kinds['defend.settings'].fields;
    return Object.keys(choice.settings).every(function (key) {
      var spec = specs.find(function (row) { return row.path === key; });
      if (!spec) return false;
      defendSetting(spec, choice.settings[key]);
      return true;
    });
  }
  function genesisChannelsAdmitted(rows, founder) {
    if (!Array.isArray(rows) || rows.length < 2 || rows.length > DATA.genesis_channel_limit) return false;
    var ids = new Set(), hashes = new Set(), confirms = 0, alarm = false, notice = false;
    return rows.every(function (row) {
      if (!isObject(row) || !Object.keys(row).every(function (key) {
        return ['channel_id', 'role', 'kind', 'fp', 'format', 'events', 'keeper_id', 'confirm'].indexOf(key) >= 0;
      }) || typeof row.channel_id !== 'string' || !/^C-[0-9a-f]{8}$/.test(row.channel_id) ||
          typeof row.fp !== 'string' || !HEX64.test(row.fp) || ids.has(row.channel_id) || hashes.has(row.fp) ||
          ['alarm', 'notice', 'report'].indexOf(row.role) < 0 || ['email', 'webhook'].indexOf(row.kind) < 0 ||
          (row.format != null && (row.kind !== 'webhook' || ['chat', 'json'].indexOf(row.format) < 0))) return false;
      if (own(row, 'events') && (!Array.isArray(row.events) || row.events.length < 1 ||
          row.events.length > DATA.channel_events.length || new Set(row.events).size !== row.events.length ||
          !row.events.every(function (event) { return DATA.channel_events.indexOf(event) >= 0; }))) return false;
      if (row.role === 'notice') {
        if (row.kind !== 'email' || typeof founder !== 'string' || row.keeper_id !== founder ||
            !PATTERNS.keeper.test(founder)) return false;
        notice = true;
      } else if (row.keeper_id != null) return false;
      if (own(row, 'confirm') && (row.confirm !== true || row.role !== 'notice' || ++confirms > 1)) return false;
      if (row.role === 'alarm') alarm = true;
      ids.add(row.channel_id);
      hashes.add(row.fp);
      return true;
    }) && alarm && notice;
  }
  function genesisModelAdmitted(body) {
    var model = body.model;
    if (!keysMatch(model, ['planner_endpoint', 'llm_enabled']) || model.llm_enabled !== true) return false;
    var endpoint = model.planner_endpoint;
    if (!isObject(endpoint) || typeof endpoint.model_slug !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(endpoint.model_slug)) return false;
    function host(value) {
      return typeof value === 'string' && value.length <= DATA.planner_host_chars &&
        /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(value);
    }
    var external = endpoint.kind === 'host';
    var endpointAdmitted = external ? keysMatch(endpoint, ['kind', 'host', 'model_slug']) && host(endpoint.host)
      : endpoint.kind === 'aws_account' && keysMatch(endpoint, ['kind', 'region', 'model_slug']) &&
          typeof endpoint.region === 'string' && /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/.test(endpoint.region);
    if (!endpointAdmitted) return false;
    var hosts = [];
    if (own(body, 'egress')) {
      hosts = isObject(body.egress) ? body.egress.hosts : null;
      if (!keysMatch(body.egress, ['hosts']) || !Array.isArray(hosts) || hosts.length === 0 ||
        hosts.length > DATA.genesis_channel_limit + 1 || new Set(hosts).size !== hosts.length || !hosts.every(host)) return false;
    }
    var webhooks = Array.isArray(body.channels) ? body.channels.filter(function (c) {
      return isObject(c) && c.kind === 'webhook';
    }).length : 0;
    return hosts.length <= webhooks + (external ? 1 : 0) && (!external || hosts.indexOf(endpoint.host) >= 0);
  }
  function genesisClustersAdmitted(entries) {
    var limit = DATA.genesis_cluster_limits;
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > limit.count) return false;
    var ids = { arn: new Set(), uid: new Set(), spki: new Set() };
    var uid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    function kmsKey(value, prefix) {
      return typeof value === 'string' && value.indexOf(prefix) === 0 && uid.test(value.slice(prefix.length));
    }
    return entries.every(function (entry) {
      if (!keysMatch(entry, ['account', 'region', 'name', 'arn', 'uid', 'role_arn', 'sign_key_arn',
          'spki', 'mac_key_arn', 'max_age_minutes', 'field_policy_accept']) ||
          typeof entry.account !== 'string' || !/^\d{12}$/.test(entry.account) ||
          typeof entry.region !== 'string' || entry.region.length > 32 || !/^[a-z]{2}(-[a-z]+)+-\d{1,2}$/.test(entry.region) ||
          typeof entry.name !== 'string' || !/^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/.test(entry.name) ||
          typeof entry.uid !== 'string' || !uid.test(entry.uid) ||
          entry.arn !== 'arn:aws:eks:' + entry.region + ':' + entry.account + ':cluster/' + entry.name ||
          !isIntIn(entry.max_age_minutes, limit.max_age.min, limit.max_age.max)) return false;
      var role = 'arn:aws:iam::' + entry.account + ':role';
      var kms = 'arn:aws:kms:' + entry.region + ':' + entry.account + ':key/';
      if (typeof entry.role_arn !== 'string' || entry.role_arn.length > 2048 ||
          entry.role_arn.indexOf(role) !== 0 || !/^(\/[A-Za-z0-9+=,.@_-]{1,64})+$/.test(entry.role_arn.slice(role.length)) ||
          !kmsKey(entry.sign_key_arn, kms) || !kmsKey(entry.mac_key_arn, kms) ||
          entry.sign_key_arn === entry.mac_key_arn || !isBase64Url(entry.spki)) return false;
      var der = unb64url(entry.spki);
      if (der.length !== limit.spki_prefix.length + 64 ||
          !limit.spki_prefix.every(function (n, i) { return der[i] === n; })) return false;
      var list = entry.field_policy_accept;
      return Array.isArray(list) && list.length >= 1 && list.length <= limit.field_policies &&
        new Set(list).size === list.length &&
        list.every(function (hash) { return typeof hash === 'string' && HEX64.test(hash); }) &&
        Object.keys(ids).every(function (key) {
          if (ids[key].has(entry[key])) return false;
          ids[key].add(entry[key]);
          return true;
        });
    });
  }
  function checkCarriedPolicy(body) {
    var assurance = own(body, 'assurance'), policy = own(body, 'policy');
    if (!assurance && !policy) return;
    if (assurance && policy) no('bad_field', 'policy');
    var field = assurance ? 'assurance' : 'policy';
    var changes = body[field];
    if (!Array.isArray(changes) || changes.length < 1 || changes.length > DATA.carried_policy_limits[field])
      no('bad_field', field);
    changes.forEach(function (change) {
      if (assurance && (!isObject(change) || typeof change.key !== 'string' || change.key.indexOf('assurance.') !== 0))
        no('bad_field', field);
      try { checkPolicyValue(change, []); }
      catch (_) { no('bad_field', field); }
    });
  }
  function installIntentTexts(body) {
    if (isObject(body.deployment_intent)) return [canonical(body.deployment_intent)];
    if (Array.isArray(body.deployment_intents) && body.deployment_intents.every(isObject))
      return body.deployment_intents.map(function (intent) { return canonical(intent); });
    return [];
  }
  function installIntentAdmitted(body) {
    if (!own(body, 'deployment_intent') && !own(body, 'deployment_intents')) return true;
    if (own(body, 'deployment_intent') && own(body, 'deployment_intents')) return false;
    var texts = installIntentTexts(body);
    if (own(body, 'deployment_intent') && texts.length !== 1) return false;
    if (own(body, 'deployment_intents')) {
      var changes = body.changes;
      if (texts.length !== 2 || body.expires !== null || !Array.isArray(changes) || changes.length !== 1 ||
          !isObject(changes[0]) || changes[0].stack !== 'hub' || changes[0].name !== 'ReconEnabled' ||
          (changes[0].shown !== 'yes' && changes[0].shown !== 'no')) return false;
      var names = new Set();
      if (!body.deployment_intents.every(function (item) {
        if (!isObject(item.target) || item.v !== 2 || item.release_sha256 !== body.release_sha256 ||
            item.target.kind !== 'stack' ||
            (item.target.name !== 'wardensec-hub' && item.target.name !== 'wardensec-hub-global')) return false;
        names.add(item.target.name);
        return true;
      }) || names.size !== 2) return false;
    }
    if (!texts.every(function (text) { return text.length <= DATA.install_intent_chars; })) return false;
    var hashes = texts.map(sha256Hex);
    return hashes.every(function (h) { return h !== null; }) &&
      typeof body.deployment_intents_sha256 === 'string' &&
      sha256Hex(canonical(hashes.sort())) === body.deployment_intents_sha256;
  }
  function part(bodyText, cls, depth, enrolling, before) {
    var body;
    try { body = parseCanonical(bodyText); } catch (e) { no(depth === 0 ? 'not_canonical' : 'bad_ref_body'); }
    if (!isObject(body)) no(depth === 0 ? 'bad_body' : 'bad_ref_body');
    var invalid = badHeaderField(body);
    if (invalid !== null) no(depth === 0 ? 'bad_body' : 'bad_ref_body', invalid);
    var kind = body.kind;
    if (kind === 'release.adopt' && !releaseReferencesAdmitted(body)) no('bad_field', 'trust_paths');
    if (!memberDeploymentAdmitted(body)) no('bad_field', 'member_deployment');
    if (kind === 'policy.change' && !stackPolicyDeploymentAdmitted(body)) no('bad_field', 'stack_deployment');
    if (kind === 'defend.disable' && !standDownAdmitted(body.local_deployment)) no('bad_field', 'local_deployment');
    if (!own(DATA.kinds, kind)) no(depth === 0 ? 'not_rendered' : 'bad_ref_body');
    var w = variantOf(DATA.kinds[kind], body);
    var specs = enrolling ? w.fields.filter(function (f) { return f.claim !== true; }) : w.fields;
    if (enrolling) {
      var claimed = w.fields.filter(function (f) { return f.claim === true; });
      if (claimed.length === 0) no('not_enrolling');
      claimed.forEach(function (f) { if (resolve(body, claimRoot(f.path)) !== null) no('not_enrolling'); });
    }
    var listed = specs.map(function (s) { return s.path; });
    var found = [];
    Object.keys(body).forEach(function (k) { if (HEADER_KEYS.indexOf(k) < 0) leaves(body[k], k, listed, found); });
    found.forEach(function (p) { if (listed.indexOf(p) < 0) no('unknown_field', p); });
    if (kind === 'install.params' && !installIntentAdmitted(body)) no('bad_field', 'deployment_intent');
    if (kind === 'genesis' && own(body, 'clusters') && !genesisClustersAdmitted(body.clusters))
      no('bad_field', 'clusters');
    if (kind === 'genesis' && own(body, 'channels') &&
        !genesisChannelsAdmitted(body.channels, isObject(body.keeper) ? body.keeper.keeper_id : null))
      no('bad_field', 'channels');
    if (kind === 'genesis' && own(body, 'model') && !genesisModelAdmitted(body)) no('bad_field', 'model');
    if (kind === 'defend.enable' && (own(body, 'hold') || own(body, 'settings'))) {
      var choice = {};
      DATA.defend_settings.enable_fields.forEach(function (field) { choice[field] = body[field]; });
      if (!defendChoiceAdmitted(choice)) no('bad_field', 'settings');
    }
    if (kind === 'genesis' && own(body, 'defend') && !defendChoiceAdmitted(body.defend)) no('bad_field', 'defend');
    if (kind === 'genesis') checkCarriedPolicy(body);
    var policyRows = [];
    var policy = kind === 'policy.change' && own(body, 'change') ? checkPolicyValue(body.change, policyRows) : null;
    var created = utcMs(body.created);
    var rows = [{ label: 'Note', value: text(body.note, 200), field: 'note' }];
    var approving = null;
    specs.forEach(function (spec) {
      try {
        var at = resolve(body, spec.path, spec.opt === true);
        if (at !== null && at.length === 0 && own(spec, 'empty')) { rows.push({ label: spec.empty, value: 'None' }); return; }
        if (at === null || at.length === 0) {
          if (spec.opt === true || own(spec, 'empty')) return;
          no('missing_field');
        }
        if (spec.as === 'removalstacks') {
          var stacks = readRemovalStacks(at[0].v);
          if (stacks === null) no('bad_field');
          if (sha256Hex(removalStackPreimage(stacks, canonical)) !== body.stack_digest) no('bad_field', 'stack_digest');
          stacks.forEach(function (stack, i) { rows.push({ label: spec.label + ' ' + (i + 1), value: removalStackRow(stack), field: 'stack_targets.' + i }); });
          return;
        }
        if (kind === 'install.decommission' && spec.path === 'stack_digest' && !own(body, 'stack_targets'))
          no('missing_field', 'stack_targets');
        if (spec.as === 'body') {
          var first = at[0].v;
          if (typeof first !== 'string') no('bad_field');
          if (depth > 0) {
            rows.push({ label: DATA.record_fields.reference_body, value: first, field: at[0].path });
            return;
          }
          if (!isObject(body.ref) || sha256Hex(first) !== body.ref.body_sha256) no('ref_mismatch');
          var inner;
          try { inner = part(first, null, depth + 1, false, null); }
          catch (e) {
            if (e && typeof e.path === 'string') e.path = spec.path + '.' + e.path;
            throw e;
          }
          approving = { kind: inner.part.kind, heading: own(w, 'heading') ? w.heading : '', sentence: inner.part.sentence, rows: inner.part.rows, approving: inner.part.approving, body: inner.body };
          return;
        }
        if (spec.as === 'policyvalue') {
          // The words, then the exact canonical value: the words may fold a field, the exact row never does.
          policyRows.forEach(function (row) { rows.push(row); });
          var custom = DATA.custom_rule;
          var isCustom = policy.isCustom, scope = policy.scope;
          var displaySpec = isCustom ? Object.assign({}, spec, { max: custom.max_bytes * 2 + 512 })
            : scope !== null ? Object.assign({}, spec, { max: DATA.ordinary_record_bytes }) : spec;
          var exact = shown(displaySpec, at[0].v);
          var op = isObject(body.change) ? body.change.op : null;
          rows.push({ label: spec.label, value: changeWords(body, null, op === 'add' || op === 'remove') });
          rows.push({ label: swW('exact_label'), value: exact, field: at[0].path });
          return;
        }
        at.forEach(function (a) {
          (kind === 'defend.settings' ? defendSettingRows(spec, a.v) : own(spec, 'blank') ? blankRows(spec, spec.blank, body, a.v, a.n) : rowsOf(spec, a.v, a.n)).forEach(function (r, index) {
            if (spec.as === 'map') r.field = a.path + '.' + Object.keys(a.v)[index];
            else if (index === 0) r.field = a.path;
            rows.push(r);
          });
        });
        if (spec.path === 'member_deployment')
          rows.push({ label: spec.label + ' · ' + DATA.size_label, value: DATA.member_hash_size });
        if ((spec.path === 'stack_deployment.apply' || spec.path === 'stack_deployment.expiry' ||
            spec.path === 'local_deployment') && Array.isArray(at[0].v))
          rows.push({ label: spec.label + ' · ' + DATA.size_label,
            value: boundInWords(at[0].v.length, DATA.deployment_tuple_limit, 'stack changes') });
        if (kind === 'release.adopt' && spec.path === 'trust_paths')
          rows.push({ label: spec.label + ' · ' + DATA.size_label,
            value: boundInWords(Object.keys(body.trust_paths).length, DATA.trust_path_files.length, 'entries') });
        if (kind === 'release.adopt' && spec.path === 'from' && isObject(body.from))
          rows.push({ label: spec.label + ' · ' + DATA.release_version_size,
            value: boundInWords(body.from.version.length, DATA.release_version_chars, 'characters') });
        var choice = kind === 'genesis' && spec.path === 'defend' && isObject(body.defend) ? body.defend : body;
        if ((kind === 'defend.enable' && spec.path === 'hold') || choice !== body) {
          if (Array.isArray(choice.hold)) rows.push({ label: spec.label + ' · ' + DATA.hold_modes_size,
            value: boundInWords(choice.hold.length, DATA.defend_settings.max_scope, 'accounts') });
        }
        if (((kind === 'defend.enable' && spec.path === 'settings') || choice !== body) && isObject(choice.settings)) {
          DATA.kinds['defend.settings'].fields.forEach(function (setting) {
            if (own(choice.settings, setting.path)) {
              var measured = defendSettingRows(setting, choice.settings[setting.path])[1];
              if (choice !== body) measured.label = spec.label + ' · ' + measured.label;
              rows.push(measured);
            }
          });
        }
        var prefix = 'defend_deployment.facts.';
        if (kind === 'genesis' && spec.path.indexOf(prefix) === 0) {
          var key = spec.path.slice(prefix.length);
          var limit = own(DATA.genesis_deployment_limits, key) ? DATA.genesis_deployment_limits[key] : null;
          if (limit !== null && Array.isArray(at[0].v))
            rows.push({ label: spec.label + ' · ' + DATA.size_label,
              value: boundInWords(at[0].v.length, limit.count, limit.unit) });
        }
        if (kind === 'genesis' && spec.path === 'channels')
          rows.push({ label: spec.label + ' · ' + DATA.size_label,
            value: boundInWords(body.channels.length, DATA.genesis_channel_limit, 'channels') });
        if (kind === 'genesis' && spec.path === 'model') {
          var endpoint = body.model.planner_endpoint;
          if (typeof endpoint.host === 'string')
            rows.push({ label: spec.label + ' · ' + DATA.planner_host_size, value: boundInWords(endpoint.host.length, DATA.planner_host_chars, 'characters') });
          rows.push({ label: spec.label + ' · ' + DATA.planner_slug_size,
            value: boundInWords(endpoint.model_slug.length, DATA.planner_slug_chars, 'characters') });
        }
        if (kind === 'genesis' && spec.path === 'clusters')
          rows.push({ label: spec.label + ' · ' + DATA.size_label,
            value: boundInWords(body.clusters.length, DATA.genesis_cluster_limits.count, 'clusters') });
        if (kind === 'genesis' && (spec.path === 'assurance' || spec.path === 'policy'))
          rows.push({ label: spec.label + ' · ' + DATA.size_label,
            value: boundInWords(at[0].v.length, DATA.carried_policy_limits[spec.path], 'changes') });
        if (kind === 'install.params' && (spec.path === 'deployment_intent' || spec.path === 'deployment_intents')) {
          rows.push({ label: spec.label + ' · ' + DATA.size_label, value: installIntentTexts(body).map(function (text) {
            return boundInWords(text.length, DATA.install_intent_chars, 'UTF-16 code units');
          }).join(' · ') });
        }
        var clear = spec.clear;
        if (clear !== undefined && before !== null) {
          at.forEach(function (a) { rows.push({ label: clear.label.replace('{n}', String(a.n)), value: clearWords(clear, before, a.n) }); });
        }
        var notes = spec.notes;
        if (notes !== undefined) {
          at.forEach(function (a) {
            if (typeof a.v === 'string' && own(notes.by, a.v)) rows.push({ label: notes.label.replace('{n}', String(a.n)), value: notes.by[a.v] });
          });
        }
        if (spec.as === 'policykey' && before !== null && isObject(body.change)) {
          rows.push({ label: swW('before_label'), value: settingValueText(String(body.change.key), before.v, true) });
        }
      } catch (e) {
        if (e && typeof e.code === 'string' && e.path === undefined) e.path = spec.path;
        throw e;
      }
    });
    if (kind === 'install.decommission' && utcMs(body.expires) <= utcMs(body.not_before)) no('bad_field', 'expires');
    headerRows(body).forEach(function (r) { rows.push(r); });
    var sentence = fill(sentenceOf(w, cls, body, enrolling), body, specs, created, before);
    return { part: { kind: kind, heading: '', sentence: sentence, rows: rows, approving: approving }, body: body };
  }
  function checkFacts(part, body, f) {
    var kind = part.kind;
    if (!isObject(f)) no('bad_facts');
    var classes = DATA.kind_classes[kind] || [];
    if (typeof f.class !== 'string' || classes.indexOf(f.class) < 0) no('bad_facts');
    if (isObject(body.effect) && body.effect.class !== f.class) no('bad_facts');
    // The class is the console's word; the signed body can refute it (describe.ts checkFacts).
    if (linkKindFor(kind, f.class) !== linkOf(body)) no('bad_facts');
    var settled = classOfBody(body);
    if (settled !== null && settled !== f.class) no('bad_facts');
    var asked = kind === 'install.params' ? paramClassOf(body) : null;
    if (asked !== null && DATA.param_rank.indexOf(f.class) < DATA.param_rank.indexOf(asked)) no('bad_facts');
    var k = f.keepers;
    if (!isIntIn(k, 1, DATA.max_keepers)) no('bad_facts');
    var q = f.quorum;
    if (typeof q !== 'number' || !Number.isSafeInteger(q)) no('bad_facts');
    if (f.class === 'special' ? q !== 0 : q < 1 || q > k) no('bad_facts');
    var rows = (DATA.lock_rows[kind] || {})[f.class] || [];
    if (rows.indexOf(f.lock_row) < 0) no('bad_facts');
    if (typeof f.solo !== 'boolean' || (f.solo && (k !== 1 || f.class === 'special'))) no('bad_facts');
    var removal = kind === 'install.decommission' || (kind === 'approve' && part.approving && part.approving.kind === 'install.decommission');
    if (f.lock_s !== undefined && (!Number.isSafeInteger(f.lock_s) ||
        (!removal && (kind !== 'release.adopt' || own(body, 'seq') || f.lock_s <= 0)))) no('bad_facts');
    if (removal) {
      var pair = DATA.locks['install.decommission'];
      if (f.class !== 'root' || f.solo !== (k === 1) || q < Math.min(2, k)) no('bad_facts');
      var minimum = f.solo ? DATA.removal.solo_min_s : pair[0];
      if (f.lock_s !== undefined && (f.lock_s < minimum || (DATA.removal.lock_cap_s !== null && f.lock_s > DATA.removal.lock_cap_s))) no('bad_facts');
    }
    if (f.signer_key_class !== null && KEY_CLASSES.indexOf(f.signer_key_class) < 0) no('bad_facts');
    if (typeof f.license_blocks !== 'boolean') no('bad_facts');
    if (typeof f.install_sha256 !== 'string' || !HEX64.test(f.install_sha256)) no('bad_facts');
    var before = beforeOf(f);
    if (before !== null && kind === 'install.params') {
      var changes = body.changes;
      if (!Array.isArray(before.v) || !Array.isArray(changes) || before.v.length !== changes.length) no('bad_facts');
      before.v.forEach(function (x, i) {
        var c = changes[i];
        if (x === null) return;
        if (typeof x !== 'string' || !isObject(c) || sha256Hex(x) !== c.before_sha256) no('bad_facts');
      });
    } else if (before !== null) {
      if (kind !== 'policy.change' || !isObject(body.effect)) no('bad_facts');
      jsonStrings(before.v);
      var c;
      try { c = canonical(before.v); } catch (e) { no('bad_facts'); }
      if (sha256Hex(c) !== body.effect.before_sha256) no('bad_facts');
    }
  }
  function durationWords(seconds) {
    function plural(n, unit) { return n + ' ' + unit + (n === 1 ? '' : 's'); }
    if (seconds % 86400 === 0 && seconds >= 7 * 86400) return plural(seconds / 86400, 'day');
    if (seconds % 3600 === 0) return plural(seconds / 3600, 'hour');
    return plural(Math.ceil(seconds / 60), 'minute');
  }
  function lines(kind, f) {
    var L = DATA.lines;
    if (f.class === 'special') {
      if (!own(L.special_class, kind) || !own(L.special_quorum, kind) || !own(L.special_lock, kind)) no('not_rendered');
      return { class_words: L.special_class[kind], quorum_line: L.special_quorum[kind], lock_line: L.special_lock[kind] };
    }
    var cls = f.class;
    var class_words = own(DATA.kind_class_words, kind) ? DATA.kind_class_words[kind] : DATA.class_words[cls];
    if (cls === 'standdown' && f.keepers > 1) class_words = class_words + ' ' + L.standdown_undo;
    var q = f.quorum;
    var others = q - 1;
    var quorum_line = q === 1 ? 'Approvals needed: 1, yours.' : 'Approvals needed: ' + q + ', yours and ' + others + ' other approver' + (others === 1 ? "'s" : "s'") + '.';
    var pair = DATA.locks[f.lock_row] || [0, 0];
    var secs = f.lock_s === undefined ? (f.solo ? pair[1] : pair[0]) : f.lock_s;
    var lock_line;
    if (kind === 'install.decommission') lock_line = DATA.removal.unavailable;
    else if (secs === 0) lock_line = DATA.floats.indexOf(cls) >= 0 ? L.at_once : (kind === 'policy.change' ? L.on_approvals_cap : L.on_approvals);
    else lock_line = (kind === 'policy.change' && f.solo && f.lock_row === 'quiet' ? 'Its standard wait is ' + durationWords(secs) + ' after the last approval' + L.solo + L.policy_quiet_solo : 'It waits ' + (kind === 'policy.change' ? 'at least ' : '') + durationWords(secs) + ' after the last approval' + (f.solo ? L.solo : '') + (kind === 'policy.change' ? (f.solo ? (f.lock_row === 'assurance.away_end' ? L.policy_solo_away_end : L.policy_solo) : L.policy_more) : '')) + '. Every approver is told first' + (DATA.vetoable.indexOf(cls) >= 0 ? L.cancel : '') + '.';
    return { class_words: class_words, quorum_line: quorum_line, lock_line: lock_line };
  }
  function blastOf(kind, body, cls) {
    var effect = body.effect;
    var ref = body.ref;
    if (kind === 'pass.extend' && isObject(ref) && typeof ref.seq === 'number') {
      return 'Lets this one finding through the pass at record ' + ref.seq + ', while it is no louder than it is now.';
    }
    if (isObject(effect) && typeof effect.quiets_total === 'number') {
      var t = effect.quiets_total;
      var named = Array.isArray(effect.quiets) ? effect.quiets.length : t;
      if (kind === 'accept_class' && named < t) {
        return 'Quiets the ' + named + ' findings it names; the other ' + (t - named) + ' it matches today stay loud until an approver lets each one through.';
      }
      var most = typeof effect.ceiling === 'number' ? '; may quiet at most ' + effect.ceiling + ' in any run' : '';
      return 'Quiets ' + t + ' finding' + (t === 1 ? '' : 's') + ' today' + most + '.';
    }
    if (cls === 'quiet.narrow') return DATA.lines.narrow_blast;
    return policyWords(body, cls);
  }
  function policyWords(body, cls) {
    var change = body.change;
    if (!isObject(change) || typeof change.key !== 'string') return null;
    if (!Object.prototype.hasOwnProperty.call(DATA.policy_words, change.key)) return null;
    var pw = DATA.policy_words[change.key];
    var v = change.value;
    var token = pw.by === '' ? v : isObject(v) ? v[pw.by] : undefined;
    var exact = cls + ':' + (typeof token === 'string' ? token : '');
    if (typeof token === 'string' && Object.prototype.hasOwnProperty.call(pw.words, exact)) return pw.words[exact];
    return Object.prototype.hasOwnProperty.call(pw.words, cls) ? pw.words[cls] : null;
  }
  function exactInstant(ms) { return new Date(ms).toISOString().replace(/\.000Z$/, 'Z'); }
  function removalReview(part, body, projection, f) {
    var words = DATA.removal;
    part.sentence += ' ' + words.bounds;
    if (projection === undefined) { part.sentence += ' ' + words.unavailable; return; }
    if (!isObject(projection) || !Number.isSafeInteger(projection.computed_ms) || projection.computed_ms < 0 ||
        (projection.effective_ms !== null && (!Number.isSafeInteger(projection.effective_ms) ||
          projection.effective_ms < projection.computed_ms)) ||
        !Array.isArray(projection.conditions) || projection.conditions.some(function (v) {
          return words.conditions.indexOf(v) < 0;
        })) no('bad_facts');
    var minimumS = f.lock_s === undefined ? (f.solo ? words.solo_min_s : DATA.locks['install.decommission'][0]) : f.lock_s;
    if (projection.effective_ms !== null && projection.effective_ms < projection.computed_ms + minimumS * 1000) no('bad_facts');
    part.rows.push({ label: 'Computed at', value: exactInstant(projection.computed_ms) });
    projection.conditions.forEach(function (condition) { part.rows.push({ label: 'Timing condition', value: condition }); });
    if (projection.effective_ms === null) { part.sentence += ' ' + words.unavailable; return; }
    var bounds = { not_before_ms: utcMs(body.not_before), expires_ms: utcMs(body.expires) };
    var window = decommissionWindow(bounds, projection.effective_ms, words.effect_max_s);
    if (window.until_ms <= window.from_ms) { part.sentence += ' ' + words.empty; return; }
    part.sentence += ' ' + words.conditional;
    part.rows.push(
      { label: words.start, value: exactInstant(window.from_ms) },
      { label: words.end, value: exactInstant(window.until_ms) }
    );
  }
  // The warrant, or {refused: code}. DIGESTS holds sha256 of the body and of the body it refers to, computed first.
  function describe(bodyText, facts, enrolling) {
    try {
      if (typeof bodyText !== 'string') no('not_canonical');
      if (!isObject(facts)) no('bad_facts');
      var top = part(bodyText, facts.class, 0, enrolling, beforeOf(facts));
      checkFacts(top.part, top.body, facts);
      if (top.part.kind === 'install.decommission') removalReview(top.part, top.body, facts.removal_projection, facts);
      if (top.part.kind === 'approve' && top.part.approving && top.part.approving.kind === 'install.decommission') {
        removalReview(top.part.approving, parseCanonical(top.body.ref_body_c14n), facts.removal_projection, facts);
      }
      var body_sha256 = sha256Hex(bodyText);
      var decision = seal(body_sha256);
      var install = seal(facts.install_sha256);
      if (decision === null || install === null) no('bad_facts');
      var l = lines(top.part.kind, facts);
      return {
        kind: top.part.kind, heading: '', sentence: top.part.sentence, rows: top.part.rows, approving: top.part.approving,
        body: top.body, body_sha256: body_sha256, install_seal: install, decision_seal: decision,
        class_words: l.class_words, class_signed: classOfBody(top.body) === facts.class, quorum_line: l.quorum_line, lock_line: l.lock_line,
        blast_line: blastOf(top.part.kind, top.body, facts.class),
        license_line: facts.license_blocks ? DATA.lines.licence : null,
        key_class_line: facts.signer_key_class === null ? null : 'You sign with: ' + DATA.key_class_words[facts.signer_key_class] + '.',
        census_line: facts.lock_row === 'keeper.confirm.census_raise' ? DATA.lines.census : null,
        witness_line: DATA.lines.witness
      };
    } catch (e) {
      if (e && typeof e.code === 'string') return { refused: e.code, path: e.path };
      return { refused: 'bad_body' };
    }
  }

  // ---- the page
  function el(tag, cls, content) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (content !== undefined && content !== null) e.textContent = content;
    return e;
  }
${PASSKEY_FAILURES_JS}${DEADLINE_JS}
  // What the lede said before an error took its place, for the next attempt.
  var calm = null;
  function showError(message) {
    if (calm === null) calm = lede.textContent;
    lede.setAttribute('role', 'alert');
    lede.className = 'flash error';
    lede.textContent = message;
    if (typeof lede.scrollIntoView === 'function') lede.scrollIntoView({ block: 'nearest' });
  }
  // Taken down when a person tries again: the page no longer says that nothing was signed while it asks, and the same
  // error a second time is a change a screen reader reads out.
  function clearError() {
    if (calm === null) return;
    lede.setAttribute('role', 'status');
    lede.className = 'lede';
    lede.textContent = calm;
    calm = null;
  }
  // What a person can do about a refusal, in the page's own fixed words: nothing here comes from the link. The way back
  // is the console origin the server put on the page, so a refused link can never choose where it leads.
  var UNREADABLE = ['the link carries nothing', 'the link is not readable', 'the compressed record in this link is not readable'];
  var OLD_BROWSER = 'this browser cannot open this link';
  var guided = false;
  var planLink = false;
  // Set once a record is drawn: a refusal after that is said above the record, not in place of it.
  var drawn = false;
  function refuse(e) {
    var said = e && typeof e.refusal === 'string' ? e.refusal : 'the link is not readable';
    var again = PAGE === 'enrol' ? 'Go back to the console and start this step again.' : 'Open the change in the console and choose Review and sign again.';
    var whole = said === REFUSED.wrong_instance || said === REFUSED.wrong_install;
    if (said === OLD_BROWSER) showError('This browser cannot open this link. Update it or use another browser.');
    else if (UNREADABLE.indexOf(said) >= 0) showError('This link is empty or incomplete. ' + again);
    else if (whole) showError(planLink ? 'This plan belongs to a different Warden installation.' : 'This record belongs to a different Warden installation.');
    else showError('This page will not sign this: ' + said + '.');
    if (guided) return;
    guided = true;
    var host = root;
    if (!drawn) {
      host = el('section', 'decision refusal-card');
      var title = document.getElementById('signer-title');
      if (title) host.appendChild(title);
      host.appendChild(lede);
      root.appendChild(host);
    }
    if (whole) host.appendChild(el('p', 'guide', 'Nothing was signed: ' + said + '. Open the console of the install you mean and sign it from there.'));
    else if (said !== OLD_BROWSER && UNREADABLE.indexOf(said) < 0 && said.indexOf('draft the record again') < 0) host.appendChild(el('p', 'guide', again));
    if (CONSOLE_ORIGIN === '') return;
    var p = el('p', 'back');
    p.appendChild(backToConsole('button'));
    host.appendChild(p);
  }
  function backToConsole(cls) {
    var back = el('a', cls, 'Back to the console');
    back.setAttribute('href', CONSOLE_ORIGIN + '/');
    return back;
  }
  // Under the button: where the signature goes, and the way out of the page without signing. The addresses that take a
  // signature do not open by a link, so the way back is the plan's own page or the console's first page.
  function wayBack(req, path) {
    if (CONSOLE_ORIGIN === '') return;
    var p = el('p', 'back way-back');
    if (own(req, 'return')) p.appendChild(el('span', 'muted', 'The signature goes to ' + CONSOLE_ORIGIN.split('//').pop() + '. '));
    var back = backToConsole();
    if (path !== null) back.setAttribute('href', CONSOLE_ORIGIN + path);
    p.appendChild(back);
    root.appendChild(p);
  }
  // A failed passkey call is said beside the button that asked for it, where the next try is; a refusal of the record
  // itself is still said at the top.
  function passkeyFailed(e, call, say, spare) {
    if (e && e.refusal) { refuse(e); return; }
    var name = e && e.name;
    if (call === 'create' && name === 'InvalidStateError') {
      say(spare ? WORDS.spare_trap : 'This device already holds a passkey for this install. Try another device or password manager.', true);
      return;
    }
    if (call === 'get' && name === 'NotSupportedError') {
      say('This browser cannot use this passkey. Try another browser on the device you registered.', true);
      return;
    }
    var prefix = call === 'get' ? 'Nothing was signed. ' : 'No passkey was made. ';
    var known = own(FAILED[call], name);
    // The name is never the sentence; it follows as an aside, for whoever reports the problem.
    var aside = !known && typeof name === 'string' && name !== '' && name !== 'Error' ? ' (' + name + ')' : '';
    say(prefix + (known ? FAILED[call][name] : FAILED_OTHERWISE[call]), true, aside);
  }
  function refusedRecord(w) {
    var message = REFUSED[w.refused] || 'the record is not one this page can read';
    if (typeof w.path !== 'string') return refusal(message);
    // Print paths in the text node only. Escape hidden characters in unrecognized keys.
    var path = w.path.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, function (c) {
      return 'U+' + c.codePointAt(0).toString(16).toUpperCase();
    });
    return refusal(message + ' (' + path + '). Nothing was signed. Reload the console page and draft the record again. If the same field is refused again, tell your administrator this field name: the console and the signing page may not be from the same release (Install shows an upgrade in progress), or the record is not one this release drafts');
  }
  function canUsePasskeys(method) {
    return typeof navigator === 'object' && navigator !== null && navigator.credentials && typeof navigator.credentials[method] === 'function';
  }
  function readLink() {
    var raw = typeof location.hash === 'string' ? location.hash.replace(/^#/, '') : '';
    if (raw === '') throw refusal('the link carries nothing');
    if (raw.length > MAX_LINK || !B64URL.test(raw)) throw refusal('the link is not readable');
    var req;
    try { req = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(unb64url(raw))); } catch (e) { throw refusal('the link is not readable'); }
    if (!isObject(req) || (req.v !== 2 && req.v !== 3)) throw refusal('the link is not readable');
    Object.keys(req).forEach(function (k) { if (LINK_KEYS.indexOf(k) < 0) throw refusal('the link carries a field this page cannot show'); });
    if (req.v === 2) {
      if (typeof req.body !== 'string' || own(req, 'bodyz') || own(req, 'body_sha256') || own(req, 'kind')) throw refusal('the link carries no record');
    } else if (own(req, 'body') || typeof req.kind !== 'string' || KINDS_ALL.indexOf(req.kind) < 0 ||
        typeof req.bodyz !== 'string' || req.bodyz.length === 0 || !isBase64Url(req.bodyz) ||
        typeof req.body_sha256 !== 'string' || !HEX64.test(req.body_sha256)) {
      throw refusal('the compressed record in this link is not readable');
    }
    if (own(req, 'credentials')) {
      if (!Array.isArray(req.credentials) || req.credentials.length > 192) throw refusal('the link names passkeys out of shape');
      req.credentials.forEach(function (c) {
        if (!isObject(c) || Object.keys(c).length !== 2 || typeof c.id !== 'string' || !CREDENTIAL_ID.test(c.id) || KEY_CLASSES.indexOf(c.key_class) < 0) throw refusal('the link names passkeys out of shape');
      });
    }
    if (own(req, 'exclude')) {
      if (!Array.isArray(req.exclude) || req.exclude.length > 192) throw refusal('the link names passkeys out of shape');
      req.exclude.forEach(function (id) { if (typeof id !== 'string' || !CREDENTIAL_ID.test(id)) throw refusal('the link names passkeys out of shape'); });
    }
    if (own(req, 'hardware') && typeof req.hardware !== 'boolean') throw refusal('the link is not readable');
    if (own(req, 'return') !== own(req, 'intent')) throw refusal('the link names a console page without its token, or a token without its page');
    if (own(req, 'intent') && (typeof req.intent !== 'string' || !INTENT.test(req.intent))) throw refusal('the link carries a token out of shape');
    if (own(req, 'door') && (!own(req, 'return') || typeof req.door !== 'string' || !DOOR.test(req.door))) throw refusal('the link carries a token out of shape');
    if (own(req, 'context')) {
      if (typeof req.context !== 'string' || HIDDEN.test(req.context) || codePoints(req.context) < 1 || codePoints(req.context) > 500) throw refusal('the console’s own words are out of shape');
    }
    if (own(req, 'statement') && (typeof req.statement !== 'string' || req.statement.length < 1 || req.statement.length > MAX_STATEMENT || HIDDEN.test(req.statement))) {
      throw refusal('the statement the link carries is out of shape');
    }
    if (own(req, 'proofRecords') && (!Array.isArray(req.proofRecords) || req.proofRecords.length > 2 ||
        req.proofRecords.some(function (t) { return typeof t !== 'string'; }))) {
      throw refusal('the link carries a field this page cannot show');
    }
    if (own(req, 'order') && (typeof req.order !== 'string' || req.order.length < 1 || req.order.length > MAX_BODY)) {
      throw refusal('the order the link carries is out of shape');
    }
    if (own(req, 'aliases')) {
      if (!isObject(req.aliases) || Object.keys(req.aliases).length > 10) throw refusal('the console’s own words are out of shape');
      Object.keys(req.aliases).forEach(function (id) {
        var name = req.aliases[id];
        if (!ALIAS_ID.test(id) || typeof name !== 'string' || !ALIAS_NAME.test(name)) throw refusal('the console’s own words are out of shape');
      });
    }
    return req;
  }
  function zRefusal() { return refusal('the compressed record in this link is not readable'); }
  function inflateCapped(bytes, cap) {
    if (typeof DecompressionStream !== 'function' || typeof ReadableStream !== 'function') return Promise.reject(refusal(OLD_BROWSER));
    var reader;
    try {
      reader = new ReadableStream({ start: function (c) { c.enqueue(bytes); c.close(); } })
        .pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    } catch (e) { return Promise.reject(refusal(OLD_BROWSER)); }
    var chunks = [];
    var total = 0;
    function step() {
      return reader.read().then(function (r) {
        if (r.done) {
          var out = new Uint8Array(total);
          var off = 0;
          chunks.forEach(function (ch) { out.set(ch, off); off += ch.length; });
          return out;
        }
        total += r.value.length;
        if (total > cap) return reader.cancel().then(function () { throw zRefusal(); }, function () { throw zRefusal(); });
        chunks.push(r.value);
        return step();
      }, function () { throw zRefusal(); });
    }
    return step();
  }
  // A version 3 link carries the body as raw DEFLATE. It is inflated here, and only here, under the kernel's
  // envelope cap for the kind the link names; the inflated bytes must hash to the link's digest, carry no
  // trailing byte, and name that same kind. Only then do the ordinary checks run on them, exactly as for a
  // plain link: nothing is trusted because it inflated.
  function openLink(req) {
    if (req.v !== 3) return Promise.resolve(req);
    var cap = ${JSON.stringify(LARGE_RECORD_KINDS)}.indexOf(req.kind) >= 0 ? MAX_GENESIS_BODY : MAX_BODY;
    var bytes;
    try { bytes = unb64url(req.bodyz); } catch (e) { return Promise.reject(zRefusal()); }
    function finish(inflated) {
      var text;
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(inflated); } catch (e) { throw zRefusal(); }
      var parsed;
      try { parsed = JSON.parse(text); } catch (e) { throw zRefusal(); }
      if (!isObject(parsed) || parsed.kind !== req.kind) throw zRefusal();
      var opened = {};
      Object.keys(req).forEach(function (k) { if (k !== 'bodyz' && k !== 'body_sha256' && k !== 'kind') opened[k] = req[k]; });
      opened.v = 2;
      opened.body = text;
      return opened;
    }
    return inflateCapped(bytes, cap).then(function (inflated) {
      return sha256(inflated).then(function (digest) {
        if (hex(digest) !== req.body_sha256) throw zRefusal();
        // Without its last byte a whole stream cannot inflate to the same bytes; if it does, that byte was trailing.
        return inflateCapped(bytes.subarray(0, bytes.length - 1), cap).then(function (shorter) {
          return sha256(shorter).then(function (shortDigest) {
            if (hex(shortDigest) === req.body_sha256) throw zRefusal();
            return finish(inflated);
          }, function () { throw zRefusal(); });
        }, function () { return finish(inflated); });
      }, function () { throw zRefusal(); });
    });
  }
  function refBodyOf(text) {
    try {
      var b = JSON.parse(text);
      return isObject(b) && typeof b.ref_body_c14n === 'string' ? b.ref_body_c14n : null;
    } catch (e) { return null; }
  }
  // a policy change's value before, as canonical text, and an install change's values before, so their hashes are
  // ready for checkFacts.
  function beforeText(facts) {
    if (!isObject(facts) || beforeOf(facts) === null) return [];
    // an install change's clear values before, each hashed as its own UTF-8 text.
    var clear = Array.isArray(facts.before) ? facts.before.filter(function (x) { return typeof x === 'string'; }) : [];
    try { return [canonical(facts.before)].concat(clear); } catch (e) { return clear; }
  }
  // A first signature's install settings carry clear values, each shown only beside its own hash.
  function shownTexts(text) {
    try {
      var b = JSON.parse(text);
      var list = isObject(b) && isObject(b.install) && Array.isArray(b.install.params) ? b.install.params.slice(0, 200) : [];
      return list.filter(function (p) { return isObject(p) && typeof p.shown === 'string' && p.shown !== ''; }).map(function (p) { return p.shown; });
    } catch (e) { return []; }
  }
  function policyDay(value) {
    return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) ? utcMs(value + 'T00:00:00Z') : null;
  }
  function objectValueAdmitted(spec, value, bounds, path) {
    if (!spec) return (bounds.date_or_time || []).indexOf(path) >= 0 &&
      (policyDay(value) !== null || utcMs(value) !== null);
    if (spec.kind === 'bool') return typeof value === 'boolean';
    if (spec.kind === 'enum') return spec.values.indexOf(value) >= 0;
    if (spec.kind === 'int') return isIntIn(value, spec.min, spec.max);
    if (spec.kind === 'date') return policyDay(value) !== null;
    if (spec.kind === 'datetime') return utcMs(value) !== null;
    if (spec.kind === 'text') {
      return own(bounds.patterns, path) && typeof value === 'string' && value.length > 0 && value.length <= spec.max &&
        !HIDDEN.test(value) && new RegExp(bounds.patterns[path]).test(value);
    }
    if (spec.kind === 'array') {
      return Array.isArray(value) && value.length <= spec.max && new Set(value).size === value.length &&
        value.every(function (item) { return objectValueAdmitted(spec.item, item, bounds, path + '[]'); });
    }
    if (spec.kind !== 'object' || !isObject(value)) return false;
    var required = Object.keys(spec.required);
    var keys = Object.keys(value);
    return required.every(function (key) { return own(value, key); }) && keys.every(function (key) {
      var child = own(spec.required, key) ? spec.required[key] : own(spec.optional, key) ? spec.optional[key] : null;
      return (own(spec.required,key) || own(spec.optional,key)) &&
        objectValueAdmitted(child, value[key], bounds, path === '' ? key : path + '.' + key);
    });
  }
  function objectPolicySubjectAdmitted(change, bounds) {
    return bounds.subject_max === null ? !own(change, 'subject') :
      typeof change.subject === 'string' && change.subject.length <= bounds.subject_max &&
      !HIDDEN.test(change.subject) && new RegExp(bounds.subject).test(change.subject);
  }
  function checkObjectPolicy(change, bounds) {
    var value = change.value;
    if (!objectPolicySubjectAdmitted(change, bounds) || bounds.ops.indexOf(change.op) < 0 || change.op === 'unset')
      no('bad_field', 'change.value');
    if (value === null && bounds.nullable) return;
    if (!objectValueAdmitted(bounds.spec, value, bounds, '')) no('bad_field', 'change.value');
    if (bounds.rule === 'nonempty_match' && Object.keys(value.match).length === 0) no('bad_field', 'change.value');
    if (bounds.rule === 'nonempty_export' && (value.formats.length === 0 || value.content.length === 0)) no('bad_field', 'change.value');
    if (bounds.rule === 'review_window') {
      var starts = policyDay(value.reviewed), ends = policyDay(value.expires);
      if (ends <= starts || ends - starts > 90 * 86400000) no('bad_field', 'change.value');
    }
  }
  function cidrAdmitted(value) {
    if (typeof value !== 'string' || value.length > 43 || !/^[0-9a-f.:/]+$/.test(value)) return false;
    if (/^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\/(?:3[0-2]|[12]?[0-9])$/.test(value))
      return true;
    var match = /^([0-9a-f:]{2,39})\/(12[0-8]|1[01][0-9]|[1-9]?[0-9])$/.exec(value);
    if (match === null) return false;
    var halves = match[1].split('::');
    var groups = halves.flatMap(function (half) { return half === '' ? [] : half.split(':'); });
    return halves.length <= 2 && groups.every(function (group) { return /^[0-9a-f]{1,4}$/.test(group); }) &&
      (halves.length === 2 ? groups.length <= 7 : groups.length === 8);
  }
  function statusSubjectAdmitted(change) {
    return typeof change.subject === 'string' && /^V-[0-9]{3}[a-z]?$/.test(change.subject);
  }
  var readModelTarget = (__MODEL_TARGET_READER__)({
    canonical: canonical,
    content: (__MODEL_TARGET_CONTENT__),
    text: function (pattern, max = 2048) {
      return function (value) {
        return typeof value === 'string' && value.length > 0 && value.length <= max &&
          !HIDDEN.test(value) && pattern.test(value);
      };
    },
    obj: function (fields) {
      var keys = Object.keys(fields);
      return function (value) {
        return keysMatch(value, keys) && keys.every(function (key) { return fields[key](value[key]); });
      };
    },
    int: function (min, max) { return function (value) { return isIntIn(value, min, max); }; },
    oneOf: function (...values) { return function (value) { return values.includes(value); }; },
    bool: function (value) { return typeof value === 'boolean'; },
    lanes: DATA.policy_model_roles,
    resourceTypes: DATA.policy_model_target_resources
  });
  function checkModelTarget(change, matchesDigest) {
    return change.op === 'set' && readModelTarget(change.value, matchesDigest) && change.subject === change.value.ref.lane;
  }
  function unionPolicyMeasure(change) {
    var key = change.key, value = change.value;
    function bad() { no('bad_field', 'change.value'); }
    function validHash(h) { return typeof h === 'string' && HEX64.test(h); }
    function objectWith(o, fields) {
      return isObject(o) && Object.keys(o).length === fields.length &&
        fields.every(function (name) { return own(o, name); });
    }
    if (key === 'agents.models') {
      if (change.op !== 'set' || DATA.policy_model_roles.indexOf(change.subject) < 0 ||
          (value !== DATA.policy_model_off && (typeof value !== 'string' || value.length > 128 ||
            HIDDEN.test(value) || !/^\S+$/.test(value) || DATA.policy_model_ids.indexOf(value) < 0))) return bad();
      return boundInWords(value.length, 128, 'UTF-16 code units');
    }
    if (key === 'agents.model_target') {
      if (!checkModelTarget(change, function (text, expected) { return sha256Hex(text) === expected; })) return bad();
      return null;
    }
    if (key === 'rules.status') {
      if (change.op !== 'set' || !statusSubjectAdmitted(change) ||
          (value !== 'live' && value !== 'shadow')) return bad();
      return boundInWords(change.subject.length, 6, 'characters in the rule id');
    }
    if (key === 'allowlists.deployer_principals' || key === 'network.org_egress_cidrs') {
      if ((change.op !== 'add' && change.op !== 'remove') || own(change, 'subject')) return bad();
      if (key === 'network.org_egress_cidrs') {
        if (!cidrAdmitted(value)) return bad();
        return boundInWords(value.length, 43, 'characters');
      }
      if (typeof value !== 'string' || value.length > 2048 || HIDDEN.test(value) ||
          !/^arn:[a-z-]+:[a-z0-9-]*:[a-z0-9-]*:[0-9*]*:[^\s]{1,1024}$/.test(value) ||
          /[*?]/.test(value.slice(value.lastIndexOf(':') + 1))) return bad();
      return boundInWords(value.length, 2048, 'UTF-16 code units');
    }
    if (change.op !== 'set' || own(change, 'subject')) return bad();
    switch (key) {
      case 'intel.advisories.sbom_admin_account':
        if (typeof value !== 'string' || (value !== '' && !/^\d{12}$/.test(value))) return bad();
        return boundInWords(value.length, 12, 'digits');
      case 'assurance.away_until':
        if (value !== null && utcMs(value) === null) return bad();
        return null;
      case 'scan.paused':
        if (value !== null && (!objectWith(value, ['until']) || utcMs(value.until) === null)) return bad();
        return null;
      case 'observe.otlp':
        if (!objectWith(value, ['signals', 'endpoint_sha256']) || !Array.isArray(value.signals) ||
            (value.endpoint_sha256 !== null && !validHash(value.endpoint_sha256)) ||
            (value.signals.length > 0 && value.endpoint_sha256 === null) ||
            new Set(value.signals).size !== value.signals.length || !value.signals.every(function (signal) {
              return DATA.policy_otlp_signals.indexOf(signal) >= 0;
            })) return bad();
        return boundInWords(value.signals.length, DATA.policy_otlp_signals.length, 'signals');
      case 'assets.embers':
        if (value === null) return null;
        if (!objectWith(value, ['salt', 'embers', 'count']) || !validHash(value.salt) ||
            !Array.isArray(value.embers) || value.embers.length !== value.count ||
            !isIntIn(value.count, 1, DATA.policy_ember_limit)) return bad();
        var hashes = new Set();
        if (!value.embers.every(function (item) {
          if (!objectWith(item, ['kind', 'h', 'type_label']) || typeof item.kind !== 'string' ||
              !own(DATA.policy_ember_labels, item.kind) || DATA.policy_ember_labels[item.kind] !== item.type_label ||
              !validHash(item.h) || hashes.has(item.h)) return false;
          hashes.add(item.h);
          return true;
        })) return bad();
        return boundInWords(value.count, DATA.policy_ember_limit, 'decoys');
      default: return bad();
    }
  }
  function checkScalarPolicy(change, row) {
    var check = row.check;
    var v = change.value;
    var subject = row.subjects === null ? !own(change, 'subject') : row.subjects.indexOf(change.subject) >= 0;
    var admits = check.kind === 'int' ? isIntIn(v, check.min, check.max) :
      check.kind === 'bool' ? typeof v === 'boolean' : check.values.indexOf(v) >= 0;
    if (!subject || row.ops.indexOf(change.op) < 0 || change.op === 'unset' || !admits) no('bad_field', 'change.value');
  }
  function customRuleSize(change) {
    var entry = change.value;
    var max = DATA.custom_rule.max_bytes;
    var body = entry && entry.body;
    if (change.op !== 'set' || typeof change.subject !== 'string' || !/^CR-[0-9]{3}$/.test(change.subject) ||
        !isObject(entry) || Object.keys(entry).sort().join(',') !== 'body,body_sha256,preview_sha256,severity,status,version' ||
        !Number.isSafeInteger(entry.version) || entry.version < 1 || entry.version > 1000000 ||
        ['shadow', 'live'].indexOf(entry.status) < 0 || ['info', 'low', 'medium', 'high'].indexOf(entry.severity) < 0 ||
        typeof body !== 'string' || body.length > max || !/^[\x20-\x7e]+$/.test(body) ||
        typeof entry.preview_sha256 !== 'string' || !HEX64.test(entry.preview_sha256) ||
        sha256Hex(body) !== entry.body_sha256) no('bad_field', 'change.value');
    var doc;
    try { doc = JSON.parse(body); } catch (e) { no('bad_field', 'change.value'); }
    if (!isObject(doc) || doc.lang !== 'wdc1') no('bad_field', 'change.value');
    // JSON.parse checks the grammar. Walk the lexical tokens as well, since it discards duplicate keys.
    var tokens = body.match(/"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^ \t\r\n{}\[\]:,"]+/g);
    var cursor = 0;
    function strict(depth) {
      var token = tokens[cursor++];
      if (token === '{' || token === '[') {
        if (depth >= 16) no('bad_field', 'change.value');
        var close = token === '{' ? '}' : ']';
        var seen = Object.create(null);
        while (tokens[cursor] !== close) {
          if (token === '{') {
            var key = JSON.parse(tokens[cursor++]);
            if (own(seen, key) || lone(key)) no('bad_field', 'change.value');
            seen[key] = true;
            cursor++;
          }
          strict(depth + 1);
          if (tokens[cursor] === ',') cursor++;
        }
        cursor++;
      } else if (token.charAt(0) === '"' && lone(JSON.parse(token)) ||
                 /^[-0-9]/.test(token) && !Number.isFinite(Number(token))) {
        no('bad_field', 'change.value');
      }
    }
    strict(0);
    return boundInWords(body.length, max, 'bytes');
  }
  // Hashes first, so the warrant itself is synchronous, as the kernel's is.
  function digestAll(given) {
    var texts = given.slice();
    var intentSets = [];
    function collectModelTarget(change) {
      if (isObject(change) && change.key === 'agents.model_target')
        checkModelTarget(change, function (text) { texts.push(text); return true; });
    }
    given.forEach(function (t) {
      shownTexts(t).forEach(function (s) { texts.push(s); });
      var body;
      try { body = parseCanonical(t); } catch (e) { return; }
      if (!isObject(body)) return;
      if (body.kind === 'policy.change') collectModelTarget(body.change);
      if (body.kind === 'policy.change' && isObject(body.change) && body.change.key === DATA.custom_rule.key &&
          isObject(body.change.value) && typeof body.change.value.body === 'string') texts.push(body.change.value.body);
      if (body.kind === 'genesis' && Array.isArray(body.policy))
        body.policy.forEach(function (change) {
          collectModelTarget(change);
          if (isObject(change) && change.key === DATA.custom_rule.key && isObject(change.value) &&
              typeof change.value.body === 'string') texts.push(change.value.body);
        });
      if (body.kind === 'install.params') {
        var intents = installIntentTexts(body);
        if (intents.length > 0) {
          intentSets.push(intents);
          intents.forEach(function (text) { texts.push(text); });
        }
      }
      if (body.kind !== 'install.decommission') return;
      var stacks = readRemovalStacks(body.stack_targets);
      if (stacks !== null) texts.push(removalStackPreimage(stacks, canonical));
    });
    return Promise.all(texts.map(function (t) {
      return sha256(utf8(t)).then(function (d) { DIGESTS[t] = hex(d); });
    })).then(function () {
      return Promise.all(intentSets.map(function (intents) {
        var commitment = canonical(intents.map(sha256Hex).sort());
        return sha256(utf8(commitment)).then(function (digest) { DIGESTS[commitment] = hex(digest); });
      }));
    });
  }
  function sealBlock(parent, label, s) {
    var box = el('div', 'seal');
    box.appendChild(el('p', 'seal-label', label));
    if (s.words.length > 0) box.appendChild(el('p', 'seal-words', s.words.join(' ')));
    var grid = el('div', 'sigil');
    s.sigil.forEach(function (row) {
      for (var i = 0; i < row.length; i++) {
        var cell = el('span', row.charAt(i) === 'E' ? 'cell seal' : 'cell paper');
        cell.setAttribute('data-cell', row.charAt(i));
        grid.appendChild(cell);
      }
    });
    box.appendChild(grid);
    parent.appendChild(box);
  }
  // A value as text. A hash is drawn as two halves of 32, one above the other; its text is the hash and nothing else.
  function valueCell(value, cls) {
    if (!HEX64.test(value)) return el('dd', cls, value);
    var cell = el('dd', cls);
    var pair = el('span', 'hash-pair');
    pair.appendChild(el('span', null, value.slice(0, 32)));
    pair.appendChild(el('span', null, value.slice(32)));
    cell.appendChild(pair);
    return cell;
  }
  // Names from an attacker's reach are signed inside ‹ ›. The reading layer draws each as a chip and keeps the marks in
  // the text, for a copy and for a screen reader; the words signed are drawn as they are.
  function quotedText(parent, text) {
    var at = 0;
    text.replace(/‹([^›]+)›/g, function (whole, inner, start) {
      if (start > at) parent.appendChild(el('span', null, text.slice(at, start)));
      var chip = el('span', 'nm');
      chip.appendChild(el('span', 'nm-q', '‹'));
      chip.appendChild(el('span', null, inner));
      chip.appendChild(el('span', 'nm-q', '›'));
      parent.appendChild(chip);
      at = start + whole.length;
      return whole;
    });
    if (at === 0) parent.textContent = text;
    else if (at < text.length) parent.appendChild(el('span', null, text.slice(at)));
    return parent;
  }
  function rowsList(parent, rows, kind) {
    var dl = el('dl');
    rows.forEach(function (r) {
      dl.appendChild(el('dt', null, kind === 'defend.order' && r.label === 'Starts' ? 'Earliest start' : labelShown(r.label)));
      var value = valueCell(r.value, r.label === EXACT_LABEL ? 'exact-value' : null);
      if (r.field !== undefined) value.setAttribute('data-signed-field', r.field);
      dl.appendChild(value);
    });
    parent.appendChild(dl);
  }
  // The rows a person does not read a change by: formats, counters, and hashes of things the page shows or checks some
  // other way. They are drawn, every one, inside "Show the exact record". Each label is matched whole, and each hash is
  // listed by name, so a label this list does not name (a new field, or one that carries a name from the record) stays
  // in front of the reader. A hash that alone says which release, code, principal, person or record is meant is never
  // listed here, and neither is the exact value a change signs: its words may say less than it does.
  var EXACT_LABEL = DATA.setting_words.words.exact_label;
  var TECH_ROWS = [
    /^(Record format|Record kind|Record nonce|Install generation|Authority epoch|Follows record|Anchored at record|Previous record|Based on run|Approver|Install)$/,
    /^(Epoch root|Previous record|Anchor record|Policy before|Policy after|Run report|Recovery code|Case record seen) \(hash\)$/,
    /^(Hardware roots|License keys|Never-quiet list|Defaults|Floors|Watchdog duties|Capabilities|Defend capabilities|Detection|Parameters|What the install service derived|Source changes|Deployment plans) \(hash\)$/,
    /^(Trust-path files \(hashes\)|Removal stacks \(hash\)|Notice policy \(hash\)|Seed stack \(hash\))$/,
    /^(Script|Permissions of the run's role|Stack the run creates|Statement) \(hash\)$/,
    /^(Alert deployment release|Alert deployment plan|Prior alert deployment) \(hash\)$/,
    /^(Invitation record hash|Enrolment record hash|Statement record hash|Record hash|Asset hash|Report hash|Finding fingerprint)$/,
    /^(New a|First a|A)pprover's id$/,
    /^(New passkey|Passkey [0-9]+): (id|algorithm|public key|model id \(as the key reports\))$/,
    /^Channel [0-9]+: id$/,
    /^[A-Z][A-Za-z'’(), -]* · (Size|Version size|Hold modes)$/
  ];
  var LEAD_ROWS = ['What it may do that it could not', 'What it detects differently', 'Reason', 'Starts', 'Ends'];
  // A setting's hash is folded beside its value in clear. Where the value is not in the record, the hash is all there is
  // to compare, so it stays in front.
  var SETTING_HASH = /^(Setting [0-9]+: value(?: before| after)?) \(hash\)$/;
  function isTechRow(r, i, rows) {
    var setting = SETTING_HASH.exec(r.label);
    if (setting === null) return TECH_ROWS.some(function (t) { return t.test(r.label); });
    return rows.some(function (x) { return x.label === setting[1] && x.value !== 'Not shown' && x.value !== 'None'; });
  }
  function exactFold(rows, kind) {
    var d = el('details', 'exact-record');
    d.appendChild(el('summary', null, 'Show the exact record'));
    if (rows.length > 0) rowsList(d, rows, kind);
    return d;
  }
  // The rows in front of the reader, and the rest for the fold: each row lands in exactly one of the two.
  function splitRows(rows, kind) {
    // Why, then from when and until when, then the rest in the kernel's order. A release leads with what it changes,
    // and every hash it names is compared in the fold.
    var folds = function (r, i) { return isTechRow(r, i, rows) || (kind === 'release.adopt' && / \(hash\)$/.test(r.label)); };
    var shown = rows.filter(function (r, i) { return !folds(r, i); });
    var rest = shown.filter(function (r) { return LEAD_ROWS.indexOf(r.label) < 0; });
    var lead = [];
    LEAD_ROWS.forEach(function (label) { shown.forEach(function (r) { if (r.label === label) lead.push(r); }); });
    return { shown: lead.concat(rest), folded: rows.filter(folds) };
  }
  // One setting reads better as the act it is than as its name and two values. The kernel's own sentence stays in the
  // fold; every other record is headed by it.
  function headlineOf(w) {
    var c = w.kind === 'policy.change' ? w.body.change : null;
    if (!isObject(c) || c.key !== 'scan.paused' || c.op !== 'set') return w.sentence;
    if (c.value === null) return 'Resume scheduled scans.';
    return isObject(c.value) && typeof c.value.until === 'string' ? 'Pause scheduled scans until ' + swWhen(c.value.until) + '.' : w.sentence;
  }
  // The six check words are in the bar beside the button, once. The fold holds the install's words and the sigil.
  function sigilOnly(parent, label, s) {
    sealBlock(parent, label, { words: [], sigil: s.sigil });
  }
  // The lines about a record. What the signed text settles comes first; the class, approvals, wait, license and key
  // line the console worked out come after one label that says so.
  function consequence(s, w) {
    if (w.class_signed) s.appendChild(el('p', 'class-words', w.class_words));
    if (w.blast_line !== null) s.appendChild(el('p', 'line blast', w.blast_line));
    if (own(w, 'body') && w.fixed !== true) s.appendChild(el('p', 'claim-label', 'Worked out by your console, not signed'));
    if (!w.class_signed) s.appendChild(el('p', 'class-words', w.class_words));
    [['quorum', w.quorum_line], ['lock', w.lock_line], ['licence', w.license_line], ['key-class', w.key_class_line], ['census', w.census_line]].forEach(function (l) {
      if (l[1] !== null) s.appendChild(el('p', 'line ' + l[0], l[1]));
    });
  }
  // What a managed order does is its template's, so the page carries the release's own templates and reads the order by
  // the digest it signs. Null for any other record. An order whose digest names none of them is refused before it is
  // started, approved or let act; one that is only being ended or canceled is shown as an order this page cannot read.
  function templateOf(kind, body) {
    if (kind !== 'defend.order' || body.subtype !== 'managed' || !isObject(body.template)) return null;
    var t = MANAGED_TEMPLATES.filter(function (x) { return x.sha256 === body.template.sha256; })[0];
    return t !== undefined && t.id === body.template.id && t.version === body.template.version ? t : false;
  }
  // How to go back, under the sentence and not part of it. A kind that is not here says nothing.
  var UNDO_LINES = {
    'defend.enable': 'To undo: turn Defend off in Settings with a new signature.',
    'defend.disable': 'To turn it back on, an approver signs again.',
    'defend.settings': 'To undo: sign another change with the old values. Compare with the current limits in Settings before you sign.'
  };
  function templateDoes(parent, t) {
    if (t === null) return;
    var s = el('section', 'template-does');
    s.appendChild(el('h3', null, 'What this order does on its own'));
    if (t === false) s.appendChild(el('p', 'template-unknown', 'This page cannot say: the order names a template this release does not ship.'));
    else {
      s.appendChild(el('p', 'template-sentence', t.sentence));
      var ul = el('ul', 'template-actions');
      t.actions.forEach(function (a) { ul.appendChild(el('li', null, a.name + ': ' + a.does)); });
      s.appendChild(ul);
    }
    parent.appendChild(s);
  }
  // Draws the record and returns its fold, so the page can add the exact text to it.
  function render(w, req) {
    var s = el('section', 'decision warrant');
    var headline = headlineOf(w);
    s.appendChild(el('h2', null, headline));
    var order = own(w, 'order') && w.order !== null ? w.order.body : w.body;
    if (w.kind === 'defend.order' || w.kind === 'defend.order_review') {
      var managed = order.subtype === 'managed' || order === w.body && w.kind === 'defend.order_review';
      s.appendChild(el('p', 'flash warn', managed ? DEFEND.managed_recovery : DEFEND.standing_recovery));
    }
    if (ORDER_KINDS.indexOf(w.kind) >= 0 && order === w.body) {
      s.appendChild(el('p', 'flash warn order-missing', 'Your console did not send the order itself, so this page cannot show what ' + (w.kind === 'defend.order_end' ? 'stops' : 'would act without asking') + '. Before you sign, open record ' + w.body.ref.seq + ' in the console’s Ledger and compare its record hash with the one below.'));
    }
    if (own(UNDO_LINES, w.kind)) s.appendChild(el('p', 'line undo-line', UNDO_LINES[w.kind]));
    templateDoes(s, templateOf(w.kind, w.body));
    if (w.kind === 'policy.change' && isObject(w.body.change) && w.body.change.key === 'agents.model_target') {
      showModelChoice(s, w.body.change.value);
    } else if (w.kind === 'policy.change' && isObject(w.body.change) &&
        ['agents.models', 'agents.allow_global_profile'].includes(w.body.change.key)) {
      s.appendChild(el('p', 'line', 'This legacy setting grants no installed model access. Use signed investigation lanes in Settings.'));
    }
    var rows = splitRows(w.rows, w.kind);
    consequence(s, w);
    rowsList(s, rows.shown, w.kind);
    var fold = exactFold([], w.kind);
    if (headline !== w.sentence) fold.appendChild(el('p', 'line kernel-sentence', w.sentence));
    if (rows.folded.length > 0) rowsList(fold, rows.folded, w.kind);
    var seals = el('section', 'seals');
    // A genesis founds the install: there is no install seal yet, only this record's own.
    if (w.kind !== 'genesis') sealBlock(seals, 'Install check words', w.install_seal);
    sigilOnly(seals, 'Visual check for this record', w.decision_seal);
    fold.appendChild(seals);
    s.appendChild(fold);
    root.appendChild(s);
    drawn = true;
    var about = own(w, 'order') && w.order !== null ? w.order : w.approving;
    if (about !== null) {
      var a = el('section', 'decision approving');
      a.appendChild(el('h2', null, about.heading));
      a.appendChild(el('p', 'sentence', about.sentence));
      templateDoes(a, own(about, 'body') ? templateOf(about.kind, about.body) : null);
      var refRows = splitRows(about.rows, about.kind);
      rowsList(a, refRows.shown, about.kind);
      if (refRows.folded.length > 0) a.appendChild(exactFold(refRows.folded, about.kind));
      root.appendChild(a);
    }
    if (own(req, 'context')) {
      var c = el('section', 'context muted');
      c.appendChild(el('p', 'context-label', 'As the console describes it'));
      c.appendChild(el('p', 'context-text', req.context));
      root.appendChild(c);
    }
    return fold;
  }
  // The first signature, laid out so a person sees what they sign before the detail. Presentation only: every kernel
  // row is drawn once, with its own label and value, either in the glance block or under one disclosure. ROW_GROUP is
  // the one table that says where a label belongs; a label it does not name lands in "Other rows", never dropped.
  var ROW_GROUP = [
    ['Where this install lives', /^(Setup code|Setup commitment|Setup confirmation \(hash\)|Owner address \(fingerprint\)|Signing host|Signing origin|Console origin|Ledger bucket|Ledger rules in force|Hub account|Home Region|Warden's cluster|Install id)$/],
    ['Install settings', /^(Setting [0-9]+: (stack|name|value|value \(hash\))|Accepted gaps|Install settings)$/],
    ['Who approves', /^(First approver's id|First approver's email \(keyed hash\)|Reader [0-9]+: .+|People who may read|Co-founder.*|Approvals .+|ML-DSA keys .+|Recovery .+|Hold every notice for review)$/],
    ['Settings chosen at setup', /^(Defend, turned on now|Starting policy|Settings chosen at setup|Notice channels|How approval is set up|Model|Hosts it may reach|Clusters|Watchdog .+|Carried policy head \(hash\)|Policy carried from generation|Reason|Policy)$/],
    ['Defend deployment', /^(Roles that may use the deployment role|Measured deployment targets|Deployment path access \(account root always has access\)|Alarm destinations|Concurrency|Network deployment facts|Deployment facts \(hash\))$/],
    ['This record', /^(Note|Drafted|Sign before|Approver|Install|Account|Follows record|Anchored at record|Record format|Record kind|Install generation|Authority epoch|Epoch root \(hash\)|Record nonce|Previous record(?: \(hash\))?|Anchor record \(hash\))$/]
  ];
  var OTHER_ROWS = 'Other rows';
  var GLANCE_ROWS = ['First approver\'s name', 'License', 'Release', 'Release sequence', 'Release (hash)', 'Kernel (hash)', 'Ledger rules in force', 'Defend, turned on now'];
  var GLANCE_HASH = ['Release (hash)', 'Kernel (hash)'];
  var SETTING_ROW = /^Setting ([0-9]+): (stack|name|value|value \(hash\))$/;
  function groupOf(label) {
    for (var i = 0; i < ROW_GROUP.length; i++) if (ROW_GROUP[i][1].test(label.split(" · ")[0])) return ROW_GROUP[i][0];
    return OTHER_ROWS;
  }
  function isBlankValue(v) { return v === 'Empty' || v === 'Not shown'; }
  // A kernel label this page words otherwise. Rows are matched by the kernel's label; only what is drawn changes.
  function labelShown(label) { return label === 'Co-founder invited' ? 'Second approver invited' : label; }
  function rowPair(dl, r, cls) {
    dl.appendChild(el('dt', cls || null, labelShown(r.label)));
    var c = [cls, isBlankValue(r.value) ? 'muted-value' : null].filter(function (x) { return x; }).join(' ');
    var value = valueCell(r.value, c === '' ? null : c);
    if (r.field !== undefined) value.setAttribute('data-signed-field', r.field);
    dl.appendChild(value);
  }
  function groupDetails(title, countText) {
    var d = el('details', 'rows-group');
    var sum = el('summary', null, title);
    sum.appendChild(el('span', 'count', ' · ' + countText));
    d.appendChild(sum);
    return d;
  }
  function plainRows(parent, rows) {
    var dl = el('dl');
    rows.forEach(function (r) { rowPair(dl, r, null); });
    parent.appendChild(dl);
  }
  function settingsGroup(parent, rows) {
    var order = [];
    var byN = {};
    var rest = [];
    var gaps = [];
    rows.forEach(function (r) {
      var m = SETTING_ROW.exec(r.label);
      if (m === null) { (r.label === 'Accepted gaps' ? gaps : rest).push(r); return; }
      if (!own(byN, m[1])) { byN[m[1]] = {}; order.push(m[1]); }
      byN[m[1]][m[2]] = r;
    });
    var stacks = [];
    var perStack = [];
    var empty = 0;
    var uniform = true;
    order.forEach(function (n) {
      var s = byN[n];
      var name = own(s, 'stack') ? s.stack.value : '';
      var at = stacks.indexOf(name);
      if (at < 0) { stacks.push(name); perStack.push([]); at = stacks.length - 1; }
      perStack[at].push(n);
      if (own(s, 'value') && s.value.value === 'Empty') empty++;
      if (Object.keys(s).length !== 4) uniform = false;
    });
    var count = order.length === 0 ? String(rows.length) + ' rows' : order.length + (order.length === 1 ? ' setting' : ' settings') + ' in ' + stacks.length + (stacks.length === 1 ? ' stack' : ' stacks') + ' · ' + empty + ' empty' + (uniform ? ' · 4 rows each' : '');
    var g = groupDetails('Install settings', count);
    if (rest.length > 0) plainRows(g, rest);
    stacks.forEach(function (name, i) {
      var sd = groupDetails(name === '' ? 'No stack' : name, perStack[i].length + (perStack[i].length === 1 ? ' setting' : ' settings'));
      perStack[i].forEach(function (n) {
        var s = byN[n];
        var dl = el('dl', 'setting');
        ['stack', 'name', 'value', 'value (hash)'].forEach(function (k) {
          if (!own(s, k)) return;
          var cell = el('div');
          cell.appendChild(el('dt', null, s[k].label));
          var value = valueCell(s[k].value, isBlankValue(s[k].value) ? 'muted-value' : null);
          if (s[k].field !== undefined) value.setAttribute('data-signed-field', s[k].field);
          cell.appendChild(value);
          dl.appendChild(cell);
        });
        sd.appendChild(dl);
      });
      g.appendChild(sd);
    });
    if (gaps.length > 0) plainRows(g, gaps);
    parent.appendChild(g);
  }
  // The sigil as one picture: a path of the lit cells and one of the unlit, so the page counts two elements for it.
  function sigilSvg(sigil) {
    var NS = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'sigil-svg');
    svg.setAttribute('viewBox', '0 0 88 88');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Visual check');
    svg.setAttribute('data-sigil', sigil.join('/'));
    // A 7-unit cell with rounded corners at a pitch of 10, so the picture reads as dots and not as pixels.
    function cells(lit) {
      var d = '';
      sigil.forEach(function (row, y) {
        for (var x = 0; x < row.length; x++) {
          if ((row.charAt(x) === 'E') !== lit) continue;
          d += 'M' + (5.5 + x * 10) + ' ' + (4 + y * 10) + 'h4a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5h-4a1.5 1.5 0 0 1-1.5-1.5v-4a1.5 1.5 0 0 1 1.5-1.5z';
        }
      });
      return d;
    }
    [true, false].forEach(function (lit) {
      var path = document.createElementNS(NS, 'path');
      if (!lit) path.setAttribute('class', 'sigil-off');
      path.setAttribute('d', cells(lit));
      svg.appendChild(path);
    });
    return svg;
  }
  function sealChips(parent, label, s) {
    var box = el('div', 'seal');
    box.appendChild(el('p', 'seal-label', label));
    var chips = el('ol', 'seal-chips');
    s.words.forEach(function (x) { chips.appendChild(el('li', null, x)); });
    box.appendChild(chips);
    box.appendChild(sigilSvg(s.sigil));
    parent.appendChild(box);
  }
  // The first signature has no separate review, so what setup chose is said in words at the top. The words name every
  // setting that changes; the exact values are the kernel's own rows, under the fold the last line points to.
  var SETUP_VALUES = 5;
  var SETUP_CHARS = 160;
  function clipped(t) { return codePoints(t) <= SETUP_CHARS ? t : Array.from(t).slice(0, SETUP_CHARS).join('') + '…'; }
  function settingLine(c) {
    var head = settingHeadline(c.key);
    if (c.op === 'unset') return head + (typeof c.subject === 'string' ? ' (' + c.subject + ')' : '') + ': back to the default';
    if (c.op === 'add') return head + ': add ' + settingItemText(c.key, c.value, false);
    if (c.op === 'remove') return head + ': remove ' + settingItemText(c.key, c.value, false);
    var v = c.value;
    if (typeof c.subject === 'string') {
      v = {};
      Object.defineProperty(v, c.subject, { value: c.value, enumerable: true, writable: true, configurable: true });
    }
    return head + ': ' + settingValueText(c.key, v, false);
  }
  function policyLines(changes) {
    if (changes.length === 0) return ['The defaults'];
    var lines = changes.slice(0, SETUP_VALUES).map(function (c) { return clipped(settingLine(c)); });
    var rest = changes.slice(SETUP_VALUES).map(function (c) { return settingHeadline(c.key); })
      .filter(function (h, i, all) { return all.indexOf(h) === i; });
    if (rest.length > 0) lines.push('Also changed: ' + swList(rest, '', true));
    return lines;
  }
  function defendLines(d) {
    var kinds = DATA.kinds['defend.enable'].fields.filter(function (f) { return f.path === 'classes[]'; })[0].words;
    var lines = [
      'Kinds of action: ' + swList(d.classes.map(function (c) { return kinds[c]; }), '', true),
      (d.scope.accounts.length === 1 ? 'Account: ' : 'Accounts: ') + swList(d.scope.accounts, '', false)
    ];
    if (d.scope.clusters.length > 0) lines.push((d.scope.clusters.length === 1 ? 'Cluster: ' : 'Clusters: ') +
      swList(d.scope.clusters.map(function (c) { return c.slice(c.indexOf('/') + 1); }), '', false));
    var org = d.hold.filter(function (h) { return h.mode === 'organisation'; }).length;
    if (org > 0) lines.push('Held by organization policy: ' + swPlural(org, 'account', 'accounts'));
    var set = DATA.kinds['defend.settings'].fields.filter(function (f) { return own(d.settings, f.path); }).map(function (f) {
      var v = d.settings[f.path];
      return f.label + (Array.isArray(v) ? ' (' + v.length + ')' : '');
    });
    if (set.length > 0) lines.push('Also set: ' + swList(set, '', true));
    return lines.map(clipped);
  }
  var SETUP_WORDS = {
    'Settings chosen at setup': function (body) { return policyLines(body.policy); },
    'Defend, turned on now': function (body) { return defendLines(body.defend); }
  };
  function setupSummary(dl, label, body, last) {
    dl.appendChild(el('dt', null, label));
    var cell = el('dd', 'setup-summary');
    var list = el('ul');
    SETUP_WORDS[label](body).forEach(function (line) { list.appendChild(el('li', null, line)); });
    cell.appendChild(list);
    if (last) cell.appendChild(el('p', 'muted', 'Exact values are below, under “' + groupOf(label) + '”.'));
    dl.appendChild(cell);
  }
  var GLANCE_MAX = 240;
  function inGlance(r, kind) {
    if (kind === 'genesis' && own(SETUP_WORDS, r.label)) return false;
    if (kind === 'genesis' && r.label === 'Co-founder invited') return true;
    return GLANCE_ROWS.indexOf(r.label) >= 0 && r.value.length <= GLANCE_MAX;
  }
  function renderEnrol(w, req, paired) {
    var grouped = w.kind === 'genesis' || w.kind === 'regenesis';
    if (!grouped) return render(w, req);
    if (!paired) {
      var seals = el('section', 'seals enrol-seals');
      // A genesis founds the install: there is no install seal yet. A regenesis answers to the install it replaces.
      if (w.kind !== 'genesis') sealChips(seals, 'Install check words', w.install_seal);
      sealChips(seals, w.kind === 'genesis' ? WORDS.draft : 'Check words for this record', w.decision_seal);
      root.appendChild(seals);
    }
    var s = el('section', 'decision warrant enrol');
    s.appendChild(el('h2', null, w.sentence));
    if (w.kind === 'genesis' && Array.isArray(w.body.policy)) w.body.policy.forEach(function (change) {
      if (change.key === 'agents.model_target') showModelChoice(s, change.value);
    });
    var glance = [];
    var parts = {};
    w.rows.forEach(function (r) {
      if (inGlance(r, w.kind)) glance.push(r);
      else {
        var g = groupOf(r.label);
        if (!own(parts, g)) parts[g] = [];
        parts[g].push(r);
      }
    });
    var dl = el('dl', 'glance');
    glance.forEach(function (r) {
      rowPair(dl, r, GLANCE_HASH.indexOf(r.label) >= 0 ? 'hash' : null);
    });
    var chosen = w.kind === 'genesis' ? w.rows.filter(function (r) { return own(SETUP_WORDS, r.label); }) : [];
    chosen.forEach(function (r, i) { setupSummary(dl, r.label, w.body, i === chosen.length - 1); });
    s.appendChild(dl);
    if (w.kind === 'genesis' && !w.rows.some(function (r) { return r.label === 'Defend, turned on now'; })) {
      s.appendChild(el('p', 'glance-off', 'Defend is not turned on in this record.'));
    }
    consequence(s, w);
    ROW_GROUP.map(function (g) { return g[0]; }).concat([OTHER_ROWS]).forEach(function (name) {
      if (!own(parts, name)) return;
      if (name === 'Install settings') { settingsGroup(s, parts[name]); return; }
      var d = groupDetails(name, parts[name].length + (parts[name].length === 1 ? ' row' : ' rows'));
      if (name === 'Defend deployment') d.setAttribute('open', '');
      plainRows(d, parts[name]);
      s.appendChild(d);
    });
    root.appendChild(s);
    drawn = true;
    if (w.approving !== null) {
      var a = el('section', 'decision approving');
      a.appendChild(el('h2', null, w.approving.heading));
      a.appendChild(el('p', 'sentence', w.approving.sentence));
      rowsList(a, w.approving.rows, w.approving.kind);
      root.appendChild(a);
    }
    if (own(req, 'context')) {
      var c = el('section', 'context muted');
      c.appendChild(el('p', 'context-label', 'As the console describes it'));
      c.appendChild(el('p', 'context-text', req.context));
      root.appendChild(c);
    }
    return null;
  }
  function sigOf(credential) {
    return {
      credential_id: b64url(credential.rawId),
      authenticator_data: b64url(credential.response.authenticatorData),
      client_data_json: b64url(credential.response.clientDataJSON),
      signature: b64url(credential.response.signature)
    };
  }
  // Back to the console as one form post, or as a file for authority submit or the mailbox.
  function deliver(req, kind, hash, record) {
    var text = canonical(record);
    if (own(req, 'return')) {
      var form = document.createElement('form');
      form.method = 'post';
      form.action = CONSOLE_ORIGIN + req.return;
      [['intent', req.intent], ['record', text]].concat(own(req, 'door') ? [['door', req.door]] : []).forEach(function (f) {
        var input = document.createElement('input');
        input.type = 'hidden';
        input.name = f[0];
        input.value = f[1];
        form.appendChild(input);
      });
      document.body.appendChild(form);
      form.submit();
      return;
    }
    var a = el('a', 'file', 'Save the signed record');
    a.setAttribute('download', 'wardensec-' + kind + '-' + hash.slice(0, 12) + '.json');
    a.setAttribute('href', 'data:application/json;charset=utf-8,' + encodeURIComponent(text));
    var p = el('p', 'file-return');
    p.appendChild(a);
    p.appendChild(el('span', 'muted', ' Give this file to an approver to submit from their computer, or drop it in the mailbox.'));
    root.appendChild(p);
    lede.textContent = 'Signed. Save the record and hand it in; nothing was sent.';
    lede.className = 'flash ok';
    var mark = document.getElementById('signer-seal-mark');
    if (mark) mark.removeAttribute('hidden');
  }
  // A standing order and its end may also return to the Defend orders page (defend 3.20, RETURN).
  function checkReturn(req, kind) {
    var orders = (kind === 'defend.order' || kind === 'defend.order_end') && req.return === '/defend/orders/decide';
    if (own(req, 'return') && !orders && req.return !== '/authority/' + kind + '/decide') throw refusal('the link names a console page for another kind of record');
  }
  // The line under the button: what the page waits for, then what signed. It is drawn empty with the page, because a
  // screen reader reads what changes in a line it already knows.
  function statusLine() {
    var p = el('p', 'status', '');
    p.setAttribute('role', 'status');
    root.appendChild(p);
    return function (text, failed, aside) {
      p.setAttribute('role', failed ? 'alert' : 'status');
      p.className = failed ? 'flash error' : 'status';
      p.textContent = text;
      if (aside) p.appendChild(el('span', 'muted', aside));
      if (text !== '' && typeof p.scrollIntoView === 'function') p.scrollIntoView({ block: 'nearest' });
    };
  }
  var WAITING = 'Waiting for your passkey…';

  // ---- Defend's own bodies: a confirmation and a cancel. They are not authority records:
  // each is signed over its own domain tag, so a Defend signature never verifies as an authority record, nor the
  // reverse. The act itself is rendered in full below; a confirmation or a cancel names it by hash and seal.
  var DEFEND_CANCEL_KEYS = ['v', 'ctx', 'kind', 'instance_id', 'hub_account_id', 'created', 'not_after', 'nonce', 'note', 'act_hash'];
  var DEFEND_CONFIRM_KEYS = ['v', 'kind', 'hub_account', 'instance', 'act_hash', 'words', 'not_after'];
  function modeOf(text) {
    try {
      var b = JSON.parse(text);
      if (isObject(b) && b.v === 1 && b.kind === 'defend.confirm' && !own(b, 'ctx')) return 'confirm';
      if (isObject(b) && b.v === 1 && b.ctx === 'wardensec.defend.v1' && b.kind === 'defend.cancel') return 'cancel';
      if (isObject(b) && b.v === 1 && b.ctx === 'wardensec.defend.v1' && b.kind === 'defend.act') return 'act';
      if (isObject(b) && b.v === 1 && b.ctx === PLAN.ctx && b.kind === PLAN.kind) return 'plan';
    } catch (e) { return 'authority'; }
    return 'authority';
  }
  function defendChallenge(rendered, tag) {
    var t = utf8(tag);
    var body = utf8(rendered);
    var msg = new Uint8Array(t.length + 1 + body.length);
    msg.set(t, 0);
    msg[t.length] = 0;
    msg.set(body, t.length + 1);
    return sha256(msg).then(function (d) { return new Uint8Array(d); });
  }
  // The challenge for the text this page rendered, by what it is. Nothing else reaches credentials.get.
  function signedChallenge(mode, rendered) {
    if (mode === 'confirm') return defendChallenge(rendered, 'WDDC');
    if (mode === 'act' || mode === 'cancel') return defendChallenge(rendered, 'WDD1');
    if (mode === 'plan') return defendChallenge(rendered, 'WDR1');
    return bodyChallenge(rendered);
  }
  function exactly(o, keys) {
    var ks = Object.keys(o);
    if (ks.length !== keys.length) no('unknown_field');
    ks.forEach(function (k) { if (keys.indexOf(k) < 0) no('unknown_field'); });
  }
  function describeDefend(mode, bodyText, facts, digest) {
    try {
      var b = parseCanonical(bodyText);
      exactly(b, mode === 'confirm' ? DEFEND_CONFIRM_KEYS : DEFEND_CANCEL_KEYS);
      if (!isObject(facts) || Object.keys(facts).length !== 2 || typeof facts.install_sha256 !== 'string' || !HEX64.test(facts.install_sha256)) no('bad_facts');
      if (facts.signer_key_class !== null && KEY_CLASSES.indexOf(facts.signer_key_class) < 0) no('bad_facts');
      if (typeof b.act_hash !== 'string' || !HEX64.test(b.act_hash)) no('bad_field');
      var act = seal(b.act_hash);
      var act12 = b.act_hash.slice(0, 12);
      var rows = [];
      var sentence;
      if (mode === 'confirm') {
        if (!Array.isArray(b.words) || b.words.length !== 4) no('bad_field');
        b.words.forEach(function (x) { if (typeof x !== 'string' || SEAL_WORDS.indexOf(x) < 0) no('bad_field'); });
        if (typeof b.instance !== 'string' || !/^[a-z0-9-]{1,16}$/.test(b.instance)) no('bad_field');
        if (typeof b.hub_account !== 'string' || !PATTERNS.account.test(b.hub_account)) no('bad_field');
        sentence = 'Confirm the Defend act ' + act12 + ' with the four words from the mail.';
        rows.push({ label: 'Act (hash)', value: b.act_hash });
        rows.push({ label: 'Check words of the act', value: act.words.join(' ') });
        rows.push({ label: 'Words you typed', value: b.words.join(' ') });
        rows.push({ label: 'Valid until', value: dateTime(b.not_after) });
        rows.push({ label: 'Install', value: b.instance });
        rows.push({ label: 'Account', value: b.hub_account });
      } else {
        if (typeof b.instance_id !== 'string' || !/^[a-z0-9-]{1,16}$/.test(b.instance_id)) no('bad_field');
        if (typeof b.hub_account_id !== 'string' || !PATTERNS.account.test(b.hub_account_id)) no('bad_field');
        if (!isBase64Url(b.nonce) || b.nonce.length < 22 || b.nonce.length > 64) no('bad_field');
        sentence = 'Cancel the held Defend act ' + act12 + ' before it runs.';
        rows.push({ label: 'Note', value: text(b.note, 200) });
        rows.push({ label: 'Act (hash)', value: b.act_hash });
        rows.push({ label: 'Check words of the act', value: act.words.join(' ') });
        rows.push({ label: 'Drafted', value: dateTime(b.created) });
        rows.push({ label: 'Valid until', value: dateTime(b.not_after) });
        rows.push({ label: 'Install', value: b.instance_id });
        rows.push({ label: 'Account', value: b.hub_account_id });
      }
      return {
        kind: b.kind, heading: '', sentence: sentence, rows: rows, approving: null, body: b,
        body_sha256: digest, install_seal: seal(facts.install_sha256), decision_seal: seal(digest),
        fixed: true, class_signed: true,
        class_words: mode === 'confirm' ? 'This confirms one Defend act, as its second reading. Sign only if these four words came from the Warden email that describes the act you meant; if you did not just sign an act, sign nothing.' : DATA.class_words.restraint,
        quorum_line: 'Approvals needed: 1, yours.',
        lock_line: DATA.lines.at_once,
        blast_line: null, license_line: null,
        key_class_line: facts.signer_key_class === null ? null : 'You sign with: ' + DATA.key_class_words[facts.signer_key_class] + '.',
        census_line: null,
        witness_line: DATA.lines.witness
      };
    } catch (e) {
      if (e && typeof e.code === 'string') return { refused: e.code };
      return { refused: 'bad_body' };
    }
  }
  var RETURN_OF = { act: '/defend/decide', confirm: '/defend/confirm/decide', cancel: '/defend/cancel/decide' };

  // ---- A Defend act body. The verifier's strict reader (verifier/parse.ts readActBody)
  // ported field for field, so a body the verifier refuses is never shown as signable here, then rendered in the
  // words every renderer shares (src/defend/words.ts). Any field this page cannot show, and any action it has no words
  // for, is a refusal; every ARN, name and id is ASCII by its pattern. The act is signed over its own domain tag,
  // SHA-256("WDD1" 0x00 ‖ canonical(body)): the challenge the verifier computes, never an authority record's.
  var DEFEND = __DEFEND_DATA__;
  var DP = {
    account: /^[0-9]{12}$/,
    region: /^[a-z]{2}(-[a-z]+)+-[0-9]$/,
    instance: /^[a-z0-9-]{1,16}$/,
    ulid: /^[0-9A-HJKMNP-TV-Z]{26}$/,
    arn: /^arn:aws(-[a-z]+)*:[a-z0-9-]{2,20}:([a-z]{2}(-[a-z]+)+-[0-9])?:([0-9]{12}|aws)?:[A-Za-z0-9_+=.@/:-]{1,200}$/,
    uniqueId: /^(AROA|AIDA)[A-Z0-9]{12,28}$/,
    keyId: /^AKIA[A-Z0-9]{16}$/,
    instanceId: /^i-[0-9a-f]{8,17}$/,
    bucket: /^(?!xn--)(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
    cluster: /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/,
    dnsLabel: /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/,
    dnsSubdomain: /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/,
    uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    code: /^[a-z][a-z0-9_]{0,47}$/,
    action: /^(aws|k8s)(\.[a-z0-9_]{1,32}){2,3}$/,
    findingId: /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/,
    ruleId: /^V-[0-9]{3}[a-z]?$/,
    eid: /^(e\/[1-9A-HJ-NP-Za-km-z]{12}|t\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/,
    subject: /^[A-Za-z0-9_+=.@/:-]{1,256}$/,
    dataKey: /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/
  };
${DEFEND_TARGET_JS}
  var ACT_KEYS = ['v', 'ctx', 'kind', 'instance_id', 'hub_account_id', 'created', 'not_after', 'nonce', 'note', 'intent', 'drill', 'plan', 'evidence', 'class'];
  var PLAN_KEYS = ['v', 'plan_id', 'request_sha256', 'at', 'verifier_build', 'intent', 'evidence_check', 'class', 'quorum', 'terminal_required', 'items'];
  var EVIDENCE_KEYS = ['kind', 'run_id', 'chain_hash', 'checkpoint', 'finding_id', 'rule_id', 'title', 'fingerprint', 'subjects', 'citations', 'trail_events'];

  function dObj(v, required, optional) {
    if (!isObject(v)) no('bad_field');
    Object.keys(v).forEach(function (k) { if (required.indexOf(k) < 0 && optional.indexOf(k) < 0) no('unknown_field'); });
    required.forEach(function (k) { if (!own(v, k)) no('missing_field'); });
    return v;
  }
  function dStr(v, re) { if (typeof v !== 'string' || !re.test(v)) no('bad_field'); return v; }
  function dOne(v, list) { if (typeof v !== 'string' || list.indexOf(v) < 0) no('bad_field'); return v; }
  function dInt(v, lo, hi) { if (!isIntIn(v, lo, hi)) no('bad_field'); return v; }
  function dTime(v) { var t = utcMs(v); if (t === null) no('bad_field'); return t; }
  function dText(v, max) { text(v, max); if (v.trim() !== v) no('bad_field'); return v; }
  function dList(v, lo, hi, each) {
    if (!Array.isArray(v) || v.length < lo || v.length > hi) no('bad_field');
    return v.map(each);
  }
  // Bounded open data (step params, prior state), as the verifier bounds it.
  function dData(v, depth) {
    if (depth > 4) no('bad_field');
    if (v === null || typeof v === 'boolean') return;
    if (typeof v === 'number') { if (!Number.isSafeInteger(v)) no('bad_field'); return; }
    if (typeof v === 'string') { if (v.length > 2048) no('bad_field'); if (HIDDEN.test(v)) no('hidden_character'); return; }
    if (Array.isArray(v)) { dList(v, 0, 64, function (x) { dData(x, depth + 1); }); return; }
    var keys = Object.keys(v);
    if (keys.length > 32) no('bad_field');
    keys.forEach(function (k) { if (!DP.dataKey.test(k)) no('bad_field'); dData(v[k], depth + 1); });
  }
  function dStep(v, withTarget) {
    dObj(v, withTarget ? ['i', 'op', 'account', 'region', 'resource_arn', 'params'] : ['i', 'op', 'params'], []);
    dInt(v.i, 0, 23);
    dOne(v.op, DEFEND.step_ops);
    if (withTarget) {
      dStr(v.account, DP.account);
      if (v.region !== 'global') dStr(v.region, DP.region);
      dStr(v.resource_arn, DP.arn);
    }
    if (!isObject(v.params)) no('bad_field');
    dData(v.params, 0);
    return v;
  }
  function dItem(v) {
    dObj(v, ['action', 'target', 'time_box_s', 'binding', 'info', 'effective'], []);
    dStr(v.action, DP.action);
    dTarget(v.target);
    dInt(v.time_box_s, 60, 72 * 3600);
    var b = dObj(v.binding, ['target_identity', 'forward', 'inverse_rule', 'class_inputs_sha256'], []);
    dStr(b.target_identity, DP.subject);
    dList(b.forward, 1, 24, function (s, i) { dStep(s, true); if (s.i !== i) no('bad_field'); });
    dOne(b.inverse_rule, DEFEND.inverse_rules);
    dStr(b.class_inputs_sha256, HEX64);
    var info = dObj(v.info, ['prior', 'inverse_preview', 'blast', 'caveats'], []);
    dData(info.prior, 0);
    dList(info.inverse_preview, 0, 24, function (s) { dStep(s, false); });
    var blast = dObj(info.blast, [], DEFEND.blast_keys);
    Object.keys(blast).forEach(function (k) { dInt(blast[k], -100000, 1000000); });
    var seen = [];
    dList(info.caveats, 0, DEFEND.caveats.length, function (c) {
      dOne(c, DEFEND.caveats);
      if (seen.indexOf(c) >= 0) no('bad_field');
      seen.push(c);
    });
    dOne(v.effective, ['complete', 'partial']);
    // Stricter than the shape check: an action this page has no words for is not shown as signable.
    if (!own(DEFEND.action, v.action)) no('not_rendered');
    dTargetBinding(v, v.action);
    return v;
  }
  function dEvidence(v) {
    if (isObject(v) && v.kind === 'keeper_statement') {
      dObj(v, ['kind', 'statement'], []);
      dText(v.statement, 200);
      return v;
    }
    dObj(v, EVIDENCE_KEYS, []);
    if (v.kind !== 'finding') no('bad_field');
    dStr(v.run_id, DP.ulid);
    dStr(v.chain_hash, HEX64);
    dOne(v.checkpoint, ['manifest', 'rules']);
    dStr(v.finding_id, DP.findingId);
    dStr(v.rule_id, DP.ruleId);
    dText(v.title, 200);
    dStr(v.fingerprint, HEX64);
    dList(v.subjects, 1, 16, function (x) { dStr(x, DP.subject); });
    dList(v.citations, 1, 16, function (c) { dObj(c, ['ref', 'ahash'], []); dStr(c.ref, DP.eid); dStr(c.ahash, HEX64); });
    dList(v.trail_events, 0, 8, function (e) {
      dObj(e, ['account', 'region', 'event_id'], []);
      dStr(e.account, DP.account);
      dStr(e.region, DP.region);
      dStr(e.event_id, DP.uuid);
    });
    return v;
  }
  function checkAct(b) {
    if (utf8(canonical(b)).length > DEFEND.max_body_bytes) no('bad_field');
    dObj(b, ACT_KEYS, ['act_ref']);
    if (b.v !== 1 || b.ctx !== DEFEND.ctx || b.kind !== 'defend.act') no('bad_field');
    dStr(b.instance_id, DP.instance);
    dStr(b.hub_account_id, DP.account);
    var created = dTime(b.created);
    var notAfter = dTime(b.not_after);
    if (notAfter <= created) no('bad_field');
    if (!isBase64Url(b.nonce) || b.nonce.length < 22 || b.nonce.length > 64) no('bad_field');
    dText(b.note, 200);
    dOne(b.intent, DEFEND.intents);
    if ((b.intent === 'apply') === own(b, 'act_ref')) no('bad_field');
    if (own(b, 'act_ref')) dStr(b.act_ref, HEX64);
    if (typeof b.drill !== 'boolean') no('bad_field');
    var cls = dOne(b.class, DEFEND.classes);
    if ((notAfter - created) / 1000 > DEFEND.max_span[cls]) no('bad_field');
    var p = dObj(b.plan, PLAN_KEYS, ['refusal']);
    if (p.v !== 1) no('bad_field');
    dStr(p.plan_id, DP.ulid);
    dStr(p.request_sha256, HEX64);
    dTime(p.at);
    dStr(p.verifier_build, HEX64);
    dOne(p.intent, DEFEND.intents);
    dStr(p.evidence_check, DP.code);
    dOne(p.class, DEFEND.classes);
    dInt(p.quorum, 1, 2);
    if (typeof p.terminal_required !== 'boolean') no('bad_field');
    // A plan the verifier refused is never an act; nor is a plan of another intent or, stricter, another class.
    if (own(p, 'refusal')) no('bad_field');
    dList(p.items, 1, 3, dItem);
    if (utf8(canonical(p)).length > DEFEND.max_plan_bytes) no('bad_field');
    if (p.intent !== b.intent || p.class !== b.class) no('bad_field');
    dEvidence(b.evidence);
    return b;
  }

  // What the act's words need beyond the warrant's: a time in the keeper's own clock, ids grouped, JSON in ASCII.
  function two(n) { return (n < 10 ? '0' : '') + n; }
  function utcWords(ms) {
    var d = new Date(ms);
    return d.getUTCDate() + ' ' + DATA.months[d.getUTCMonth()] + ' ' + d.getUTCFullYear() + ', ' + two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ' UTC';
  }
  function localWords(ms) {
    var d = new Date(ms);
    return d.getDate() + ' ' + DATA.months[d.getMonth()] + ' ' + d.getFullYear() + ', ' + two(d.getHours()) + ':' + two(d.getMinutes()) + ' your time';
  }
  function bothTimes(ms) { return utcWords(ms) + ' (' + localWords(ms) + ')'; }
  function groupedAccount(a) { return a.replace(/([0-9]{4})(?=[0-9])/g, '$1 '); }
  function asciiJson(v) {
    return canonical(v).replace(/[^\x20-\x7e]/g, function (c) { return '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4); });
  }
  function regionWords(r) { return r === 'global' ? 'global' : r; }
  function stepWords(s, n) {
    var t = n + '. ' + DEFEND.step[s.op];
    if (own(s, 'resource_arn')) t += ' On ' + s.resource_arn + ', account ' + groupedAccount(s.account) + ', ' + regionWords(s.region) + '.';
    if (Object.keys(s.params).length > 0) t += ' With ' + asciiJson(s.params) + '.';
    return t;
  }
  function objectPath(t) {
    return t.kind.toLowerCase() + 's/' + (own(t, 'namespace') ? t.namespace + '/' : '') + t.name;
  }
  var INTENT_LINE = {
    renew: 'This renews the live act ‹act›: it stays in effect for a new time box.',
    revert: 'This undoes the live act ‹act› before its time runs out.'
  };
  function describeAct(bodyText, facts, digest) {
    try {
      var b = parseCanonical(bodyText);
      checkAct(b);
      if (!isObject(facts) || Object.keys(facts).length !== 2 || typeof facts.install_sha256 !== 'string' || !HEX64.test(facts.install_sha256)) no('bad_facts');
      if (facts.signer_key_class !== null && KEY_CLASSES.indexOf(facts.signer_key_class) < 0) no('bad_facts');
      var p = b.plan;
      var notAfter = utcMs(b.not_after);
      var lead = [];
      if (b.drill) lead.push('A test run checks authorization and changes nothing.');
      if (b.intent !== 'apply') lead.push(INTENT_LINE[b.intent].replace('‹act›', b.act_ref.slice(0, 12)));
      var items = p.items.map(function (it, n) {
        var t = it.target;
        var rows = [];
        var path;
        if (t.cloud === 'aws') {
          path = t.arn;
          rows.push({ label: 'Account', value: groupedAccount(t.account) });
          rows.push({ label: 'Region', value: regionWords(t.region) });
          PIN_KEYS.forEach(function (k) { if (own(t, k)) rows.push({ label: PIN_LABELS[k], value: t[k] }); });
        } else {
          path = objectPath(t);
          rows.push({ label: 'Cluster', value: t.cluster_arn });
          if (own(t, 'namespace')) rows.push({ label: 'Namespace', value: t.namespace });
          rows.push({ label: 'Kind', value: t.kind });
          rows.push({ label: 'Name', value: t.name });
          rows.push({ label: 'Unique id', value: t.uid });
        }
        rows.push({ label: 'Identity read by the verifier', value: it.binding.target_identity });
        rows.push({
          label: 'Ends by itself',
          value: durationWords(it.time_box_s) + ' after it takes effect, by ' + bothTimes(notAfter + it.time_box_s * 1000) + ' at the latest, or later by any hold.'
        });
        it.binding.forward.forEach(function (s, i) { rows.push({ label: 'Step ' + (i + 1), value: stepWords(s, i + 1) }); });
        rows.push({ label: 'How it is undone', value: DEFEND.inverse[it.binding.inverse_rule] });
        it.info.inverse_preview.forEach(function (s, i) { rows.push({ label: 'Undo step ' + (i + 1) + ', as of ' + dateTime(p.at), value: stepWords(s, i + 1) }); });
        rows.push({ label: 'Recorded before the act, as of ' + dateTime(p.at), value: asciiJson(it.info.prior) });
        rows.push({ label: 'Classification inputs (SHA-256)', value: it.binding.class_inputs_sha256 });
        return {
          heading: 'Item ' + (n + 1) + ' of ' + p.items.length + ': ' + shownWords(DEFEND.action[it.action].name),
          does: shownWords(DEFEND.action[it.action].does),
          path: path,
          rows: rows,
          blast: DEFEND.blast_keys.filter(function (k) { return own(it.info.blast, k); }).map(function (k) { return DEFEND.blast[k] + ': ' + it.info.blast[k]; }),
          caveats: it.info.caveats.map(function (c) { return DEFEND.caveat[c]; }),
          effective: it.effective === 'complete' ? 'It takes full effect.' : 'It takes only part of its effect; the plan says which part.'
        };
      });
      var ev = b.evidence;
      var rests = ev.kind === 'keeper_statement'
        ? [{ label: 'An approver’s statement', value: ev.statement }]
        : [
            { label: 'Finding', value: ev.finding_id },
            { label: 'Rule', value: ev.rule_id },
            { label: 'Run', value: ev.run_id },
            { label: 'Read from', value: ev.checkpoint === 'rules' ? 'Rules snapshot' : 'Scan record' },
            { label: 'Chain (hash)', value: ev.chain_hash },
            { label: 'Fingerprint', value: ev.fingerprint },
            { label: 'Subjects', value: ev.subjects.join(' ') },
            { label: 'Citations', value: ev.citations.map(function (c) { return c.ref + ' ' + c.ahash.slice(0, 12); }).join(' ') },
            { label: 'Cloud events', value: ev.trail_events.length === 0 ? 'none' : ev.trail_events.map(function (e) { return e.event_id + ' (' + groupedAccount(e.account) + ', ' + e.region + ')'; }).join(' ') }
          ];
      rests.push({ label: 'Plan', value: p.plan_id });
      rests.push({ label: 'Planned by the verifier at', value: dateTime(p.at) });
      rests.push({ label: 'Verifier build', value: p.verifier_build });
      rests.push({ label: 'Plan request (hash)', value: p.request_sha256 });
      rests.push({ label: 'Evidence check', value: p.evidence_check });
      var critical = b.class === 'critical';
      // A drill exercises the second reading the policy names and skips the hold.
      var needs = b.drill
        ? 'A test run uses ' + (p.terminal_required ? 'a signature from the terminal' : 'the four words from the Warden email') + ' and skips the hold.'
        : critical
          ? 'Critical: it also needs a second reading before it runs: ' + (p.terminal_required ? 'a signature from the terminal.' : 'another approver’s signature, or the four words from the Warden email.')
          : 'Standard: one approver’s signature decides it.';
      var terms = [
        { label: 'Class', value: critical ? 'Critical' : 'Standard' },
        { label: 'Signatures needed', value: p.quorum === 1 ? '1' : '2 approvers' },
        { label: 'This request expires at', value: bothTimes(notAfter) },
        { label: 'Drafted', value: dateTime(b.created) },
        { label: 'Note', value: b.note },
        { label: 'Install', value: b.instance_id },
        { label: 'Warden account', value: groupedAccount(b.hub_account_id) },
        { label: 'Act (hash)', value: digest }
      ];
      return {
        act: true, kind: 'defend.act', body: b, body_sha256: digest, lead: lead, items: items, rests: rests,
        needs: needs, terms: terms, title: ev.kind === 'finding' ? ev.title : null,
        install_seal: seal(facts.install_sha256), decision_seal: seal(digest),
        key_class_line: facts.signer_key_class === null ? null : 'You sign with: ' + DATA.key_class_words[facts.signer_key_class] + '.',
        witness_line: DATA.lines.witness
      };
    } catch (e) {
      if (e && typeof e.code === 'string') return { refused: e.code };
      return { refused: 'bad_body' };
    }
  }
  function arnBlock(parent, path) {
    // The target in full, in the mono face at the largest size, with a break allowed after every / and :.
    var p = el('p', 'arn');
    var part = '';
    for (var i = 0; i < path.length; i++) {
      part += path.charAt(i);
      if (path.charAt(i) === '/' || path.charAt(i) === ':') {
        p.appendChild(el('span', null, part));
        p.appendChild(el('wbr'));
        part = '';
      }
    }
    if (part !== '') p.appendChild(el('span', null, part));
    parent.appendChild(p);
  }
  // Whether somebody can still administer the account once these actions run. The record does not say, so neither does
  // this line; a key's line says only what the key itself takes away. Every other action draws nothing.
  function actAdmin(parent, items) {
    var accounts = [];
    items.forEach(function (it) {
      var id = String(it.target.account);
      if (DEFEND.stops_identity.indexOf(it.action) >= 0 && accounts.indexOf(id) < 0) accounts.push(id);
    });
    if (accounts.length > 0) {
      parent.appendChild(el('p', 'line admin not_confirmed', DEFEND.admin_action.split('{accounts}').join('account ' + accounts.join(' and '))));
    } else if (items.some(function (it) { return it.action === 'aws.iam.access_key.deactivate'; })) {
      parent.appendChild(el('p', 'line admin', DEFEND.admin_action_key));
    }
  }
  function renderAct(w, req) {
    drawn = true;
    var head = el('section', 'defend-act');
    head.appendChild(el('h2', null, 'Runtime defense: this changes your environment'));
    w.lead.forEach(function (l) { head.appendChild(el('p', 'line lead', l)); });
    if (w.body.intent !== 'revert' && !w.body.drill) actAdmin(head, w.body.plan.items);
    head.appendChild(el('p', 'line needs', w.needs));
    root.appendChild(head);
    w.items.forEach(function (it) {
      var s = el('section', 'decision defend-item');
      s.appendChild(el('h2', null, it.heading));
      s.appendChild(el('p', 'sentence', it.does));
      arnBlock(s, it.path);
      rowsList(s, it.rows);
      it.blast.forEach(function (l) { s.appendChild(el('p', 'line blast', l)); });
      it.caveats.forEach(function (l) { s.appendChild(el('p', 'line caveat', l)); });
      s.appendChild(el('p', 'line effective', it.effective));
      root.appendChild(s);
    });
    var r = el('section', 'decision defend-rests');
    r.appendChild(el('h2', null, 'What it rests on'));
    rowsList(r, w.rests);
    root.appendChild(r);
    var t = el('section', 'decision defend-terms');
    t.appendChild(el('h2', null, 'The terms you sign'));
    var terms = splitRows(w.terms);
    rowsList(t, terms.shown);
    if (w.key_class_line !== null) t.appendChild(el('p', 'line key-class', w.key_class_line));
    var fold = exactFold(terms.folded, w.kind);
    var seals = el('section', 'seals');
    sealBlock(seals, 'Install check words', w.install_seal);
    sigilOnly(seals, 'Visual check for this act', w.decision_seal);
    fold.appendChild(seals);
    t.appendChild(fold);
    root.appendChild(t);
    if (w.title !== null || own(req, 'context')) {
      var c = el('section', 'context muted');
      c.appendChild(el('p', 'context-label', 'As the console describes it'));
      if (w.title !== null) c.appendChild(el('p', 'context-text', w.title));
      if (own(req, 'context')) c.appendChild(el('p', 'context-text', req.context));
      root.appendChild(c);
    }
  }

  // ---- A response plan. The verifier's strict reader (verifier/plan/records.ts
  // readResponsePlan) ported field for field, then the plan rendered by this page's own port of planWords()
  // (src/defend/plan-words.ts): every step, tranche, linked step, keeper task and the follow clause. The page refuses a
  // plan whose preview, undo previews or keeper task words are not exactly the words it computes, so nothing it shows
  // can differ from what the verifier's judge accepts. It signs SHA-256("WDR1" 0x00 ‖ canonical(plan)), the plan_hash
  // it computes itself, and returns the plan's id and that hash, never the body: the console files the verifier's bytes.
  var PLAN = __PLAN_DATA__;
  var PP = {
    roleArn: /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/[A-Za-z0-9_+=.@/-]{1,192}$/,
    keyId: /^(AKIA|ASIA)[A-Z0-9]{16}$/,
    actorId: /^a\/[A-Za-z0-9_-]{1,64}$/,
    statementId: /^s\/[A-Za-z0-9_-]{1,64}$/
  };
  var PLAN_TOP_KEYS = ['v', 'ctx', 'kind', 'plan_id', 'case_id', 'case_sha256', 'instance_id', 'hub_account_id', 'created', 'expires_at', 'steps', 'follow', 'keeper_tasks', 'caps', 'class', 'preview', 'drill', 'nonce', 'verifier_build'];
  var STEP_KEYS = ['n', 'stage', 'tranche', 'entry', 'evidence', 'actor_ids', 'act', 'target', 'facts', 'binding', 'time_box_s', 'class', 'dry_run', 'undo', 'caveats', 'effective', 'because'];
  function pDistinct(xs) {
    var seen = {};
    xs.forEach(function (x) { if (own(seen, x)) no('bad_field'); seen[x] = true; });
  }
  function pLine(v, max) {
    if (typeof v !== 'string' || HIDDEN.test(v) || /[\n\r\t]/.test(v)) no('bad_field');
    var n = codePoints(v);
    if (n < 1 || n > max || v.trim() !== v) no('bad_field');
    return v;
  }
  function pArn(v, re) { dStr(v, re); if (v.length > 256) no('bad_field'); return v; }
  function pFacts(v, target, created) {
    var f = dObj(v, [], ['created', 'look_alike_of', 'consumers', 'outside_use']);
    if (own(f, 'created')) {
      var c = dObj(f.created, ['at', 'by'], []);
      if (dTime(c.at) > created) no('bad_field');
      dStr(c.by, PP.actorId);
    }
    if (own(f, 'look_alike_of')) {
      if (pArn(f.look_alike_of, DP.arn) === target.arn) no('bad_field');
    }
    if (own(f, 'consumers')) {
      if (target.type !== 'iam.role') no('bad_field');
      var k = dObj(f.consumers, ['kinds', 'refresh_h'], []);
      pDistinct(dList(k.kinds, 1, PLAN.consumer_kinds.length, function (x) { return dOne(x, PLAN.consumer_kinds); }));
      dInt(k.refresh_h, 1, 36);
    }
    if (own(f, 'outside_use')) {
      if (target.type !== 'iam.role') no('bad_field');
      var o = dObj(f.outside_use, ['addresses', 'last_at'], []);
      dInt(o.addresses, 1, 10000);
      if (dTime(o.last_at) > created) no('bad_field');
    }
    return f;
  }
  function pBinding(v) {
    var b = dObj(v, ['target_identity', 'forward', 'inverse_rule', 'class_inputs_sha256'], []);
    dStr(b.target_identity, DP.subject);
    dList(b.forward, 1, 24, function (s, i) {
      dObj(s, ['i', 'op', 'account', 'region', 'resource_arn', 'params'], []);
      dInt(s.i, 0, 23);
      if (s.i !== i) no('bad_field');
      dStr(s.op, DP.code);
      dStr(s.account, DP.account);
      if (s.region !== 'global') dStr(s.region, DP.region);
      dStr(s.resource_arn, DP.arn);
      if (!isObject(s.params)) no('bad_field');
      dData(s.params, 0);
    });
    dStr(b.inverse_rule, DP.code);
    dStr(b.class_inputs_sha256, HEX64);
    return b;
  }
  function pStep(s, created) {
    dObj(s, STEP_KEYS, []);
    dInt(s.n, 1, PLAN.max_steps);
    var stage = dOne(s.stage, PLAN.stages);
    var tranche = dOne(s.tranche, PLAN.tranches);
    var entry = dOne(s.entry, PLAN.entries);
    var evidence = dOne(s.evidence, PLAN.evidence_states);
    var actors = dList(s.actor_ids, 0, 40, function (x) { return dStr(x, PP.actorId); });
    pDistinct(actors);
    if ((stage === 'secure') !== (entry === 'secure')) no('bad_field');
    if ((stage === 'secure') !== (actors.length === 0)) no('bad_field');
    dOne(s.act, PLAN.acts);
    var t = dTarget(s.target);
    var facts = pFacts(s.facts, t, created);
    var binding = pBinding(s.binding);
    dTargetBinding(s, s.act);
    dInt(s.time_box_s, 60, 72 * 3600);
    var cls = dOne(s['class'], ['standard', 'critical']);
    var d = dObj(s.dry_run, ['method', 'outcome', 'at'], ['code']);
    dOne(d.method, PLAN.dry_methods);
    var outcome = dOne(d.outcome, PLAN.dry_outcomes);
    if ((outcome === 'would_fail') !== own(d, 'code')) no('bad_field');
    if (own(d, 'code')) dOne(d.code, PLAN.refusals);
    if (dTime(d.at) > created) no('bad_field');
    var u = dObj(s.undo, ['inverse_rule', 'preview'], []);
    if (dStr(u.inverse_rule, DP.code) !== binding.inverse_rule) no('bad_field');
    pLine(u.preview, 300);
    var caveats = dList(s.caveats, 0, PLAN.caveats.length, function (x) { return dOne(x, PLAN.caveats); });
    pDistinct(caveats);
    dOne(s.effective, ['complete', 'partial']);
    var b = dObj(s.because, ['statement_ids', 'events'], []);
    var st = dList(b.statement_ids, 0, 32, function (x) { return dStr(x, PP.statementId); });
    pDistinct(st);
    var ev = dList(b.events, 0, 32, function (e) {
      dObj(e, ['account', 'region', 'event_id'], []);
      dStr(e.account, DP.account);
      dStr(e.region, DP.region);
      return dStr(e.event_id, DP.uuid);
    });
    pDistinct(ev);
    if (st.length + ev.length === 0) no('bad_field');
    if (cls === 'critical' && tranche !== 'held') no('bad_field');
    if (entry === 'linked' && tranche !== 'held') no('bad_field');
    if (evidence === 'unconfirmed' && tranche !== 'held') no('bad_field');
    if ((evidence === 'unconfirmed') !== (caveats.indexOf('evidence_unconfirmed') >= 0)) no('bad_field');
    if (s.act === 'aws.iam.role.fence' && own(facts, 'consumers') && cls !== 'critical') no('bad_field');
    if (own(facts, 'outside_use') && (s.act !== 'aws.iam.role.perimeter' || cls !== 'critical')) no('bad_field');
    return s;
  }
  function pTask(v) {
    var t = dObj(v, ['code', 'words'], ['target']);
    var code = dOne(t.code, PLAN.keeper_codes);
    pLine(t.words, 300);
    if (own(t, 'target')) dTarget(t.target);
    else if (PLAN.keeper_targeted.indexOf(code) >= 0) no('bad_field');
    return t;
  }
  function pFollow(v, created) {
    if (v === null) return null;
    var f = dObj(v, ['until', 'max_targets', 'sources', 'acts'], []);
    var until = dTime(f.until);
    if (until <= created || until - created > PLAN.max_follow_span_s * 1000) no('bad_field');
    dInt(f.max_targets, 1, PLAN.max_follow_targets);
    var s = dObj(f.sources, ['access_key_ids', 'principal_arns', 'issuer_role_arns'], []);
    var keys = dList(s.access_key_ids, 0, 60, function (x) { return dStr(x, PP.keyId); });
    var arns = dList(s.principal_arns, 0, 60, function (x) { return pArn(x, DP.arn); });
    var roles = dList(s.issuer_role_arns, 0, 60, function (x) { return pArn(x, PP.roleArn); });
    pDistinct(keys); pDistinct(arns); pDistinct(roles);
    if (keys.length + arns.length + roles.length === 0) no('bad_field');
    pDistinct(dList(f.acts, 1, PLAN.follow_acts.length, function (x) { return dOne(x, PLAN.follow_acts); }));
    return f;
  }
  var CONTAINS_PRINCIPAL = ['aws.iam.role.quarantine', 'aws.iam.user.quarantine', 'aws.iam.role.fence', 'aws.iam.user.fence', 'aws.iam.role.perimeter'];
  function accountOfTarget(t) { return t.cloud === 'aws' ? String(t.account) : (String(t.cluster_arn).split(':')[4] || ''); }
  function pCaps(steps, follow) {
    var accts = {};
    steps.forEach(function (s) { accts[accountOfTarget(s.target)] = true; });
    var count = function (f) { return steps.filter(f).length; };
    return {
      steps: steps.length,
      principals_contained: count(function (s) { return CONTAINS_PRINCIPAL.indexOf(s.act) >= 0; }),
      isolations: count(function (s) { return s.act === 'aws.ec2.instance.isolate' || s.act === 'aws.ecs.task.isolate' || s.act === 'k8s.pod.isolate'; }),
      addresses_blocked: count(function (s) { return s.act === 'aws.wafv2.ipset.block'; }),
      critical_steps: count(function (s) { return s['class'] === 'critical'; }),
      accounts_touched: Object.keys(accts).length,
      unheld_steps: count(function (s) { return s.tranche === 'now' && !own(s.facts, 'created'); }),
      follow_targets: follow === null ? 0 : follow.max_targets
    };
  }
  function checkPlan(o) {
    if (!isObject(o) || o.ctx !== PLAN.ctx) no('bad_field');
    if (utf8(canonical(o)).length > PLAN.max_body_bytes) no('bad_field');
    dObj(o, PLAN_TOP_KEYS, []);
    if (o.v !== 1 || o.kind !== PLAN.kind) no('bad_field');
    dStr(o.plan_id, DP.ulid);
    dStr(o.case_id, HEX64);
    dStr(o.case_sha256, HEX64);
    dStr(o.instance_id, DP.instance);
    dStr(o.hub_account_id, DP.account);
    var created = dTime(o.created);
    var expires = dTime(o.expires_at);
    if (expires <= created || expires - created > PLAN.max_span_s * 1000) no('bad_field');
    var steps = dList(o.steps, 1, PLAN.max_steps, function (s) { return pStep(s, created); });
    steps.forEach(function (s, i) {
      if (s.n !== i + 1) no('bad_field');
      if (i > 0 && s.stage === 'contain' && steps[i - 1].stage === 'secure') no('bad_field');
    });
    var follow = pFollow(o.follow, created);
    var tasks = dList(o.keeper_tasks, 0, PLAN.max_keeper_tasks, pTask);
    steps.forEach(function (s) {
      if (s.act !== 'aws.iam.role.fence' || !own(s.facts, 'consumers')) return;
      var want = canonical(s.target);
      if (!tasks.some(function (t) { return t.code === 'restart_workloads' && own(t, 'target') && canonical(t.target) === want; })) no('bad_field');
    });
    var caps = dObj(o.caps, PLAN.cap_keys, []);
    var want = pCaps(steps, follow);
    PLAN.cap_keys.forEach(function (k) { if (dInt(caps[k], 0, 1000) !== want[k]) no('bad_field'); });
    var cls = dOne(o['class'], ['standard', 'critical']);
    if ((cls === 'critical') !== steps.some(function (s) { return s.tranche === 'held'; })) no('bad_field');
    dList(o.preview, 1, PLAN.max_preview_lines, function (x) { return pLine(x, PLAN.max_preview_line_chars); });
    if (typeof o.drill !== 'boolean') no('bad_field');
    if (!isBase64Url(o.nonce) || o.nonce.length < 22 || o.nonce.length > 64) no('bad_field');
    dStr(o.verifier_build, HEX64);
    return o;
  }

__PLAN_WORDS_JS__
  function describePlan(bodyText, facts, digest, aliases) {
    try {
      var b = parseCanonical(bodyText);
      checkPlan(b);
      if (!isObject(facts) || Object.keys(facts).length !== 2 || typeof facts.install_sha256 !== 'string' || !HEX64.test(facts.install_sha256)) no('bad_facts');
      if (facts.signer_key_class !== null && KEY_CLASSES.indexOf(facts.signer_key_class) < 0) no('bad_facts');
      // The plan is for the instance this signer serves (the version 1 page checks the same), and the install check words
      // are the signer's own when its deployment carries the install's hash: a link that names any other is refused.
      if (b.instance_id !== INSTANCE) no('wrong_instance');
      if (INSTALL !== '' && facts.install_sha256 !== INSTALL) no('wrong_install');
      var words = planWordsOf(b);
      // The judge's words check (planWordsMismatch): proof or silence.
      if (words.length !== b.preview.length || words.some(function (l, i) { return l !== b.preview[i]; })) no('words_differ');
      if (b.steps.some(function (s) { return s.undo.preview !== PLAN.action[s.act].undo; })) no('words_differ');
      if (b.keeper_tasks.some(function (t) { return t.words !== taskWordsOf(t); })) no('words_differ');
      var linked = [];
      b.steps.forEach(function (s) {
        if (s.entry !== 'linked') return;
        s.actor_ids.forEach(function (a) { var h = actorHandleOf(b.steps, a); if (linked.indexOf(h) < 0) linked.push(h); });
      });
      var held = b.steps.filter(function (s) { return s.tranche === 'held'; }).length;
      return {
        plan: true, kind: 'defend.plan', body: b, body_sha256: digest, words: words, linked: linked, blocks: planBlocksOf(b, aliases),
        needs: held > 0
          ? 'The waiting steps need another approver’s signature, or your confirmation by mail and a waiting period. You can cancel them until they run.'
          : 'One signature covers the whole plan.',
        terms: [
          { label: 'Class', value: b['class'] === 'critical' ? 'Critical' : 'Standard' },
          { label: 'Sign by', value: bothTimes(utcMs(b.expires_at)) },
          { label: 'Built', value: dateTime(b.created) },
          { label: 'Case', value: b.case_id },
          { label: 'Case version', value: b.case_sha256 },
          { label: 'Plan', value: b.plan_id },
          { label: 'Install', value: b.instance_id },
          { label: 'Warden account', value: groupedAccount(b.hub_account_id) },
          { label: 'Verifier build', value: b.verifier_build },
          { label: 'Plan (hash)', value: digest }
        ],
        install_seal: seal(INSTALL !== '' ? INSTALL : facts.install_sha256), decision_seal: seal(digest),
        key_class_line: facts.signer_key_class === null ? null : 'You sign with: ' + DATA.key_class_words[facts.signer_key_class] + '.'
      };
    } catch (e) {
      if (e && typeof e.code === 'string') return { refused: e.code };
      return { refused: 'bad_body' };
    }
  }
  var planSealHost = null;
  // A principal whose name is easy to mistake for another's: both full names, one above the other in one face, so a
  // changed letter shows as a break between two aligned lines.
  function lookAlike(step, note) {
    var box = el('div', 'look-alike');
    box.setAttribute('role', 'note');
    box.appendChild(el('p', 'look-head', 'Check this name: another principal looks almost the same'));
    [['This step acts on', step.target.arn], ['It looks like', step.facts.look_alike_of]].forEach(function (x) {
      box.appendChild(el('p', 'look-label', x[0]));
      box.appendChild(el('p', 'look-name', lastSeg(x[1])));
      box.appendChild(el('p', 'look-arn', x[1]));
    });
    box.appendChild(quotedText(el('p', 'note look-note'), note));
    return box;
  }
  // One heading, the card, the steps as blocks, then the exact record behind one disclosure. The typed gate and the button sit in
  // the bar warrantPage adds after them, so a person reaches it having passed every step; the six check words are not on
  // the page until the first two are typed.
  function renderPlan(w) {
    drawn = true;
    var title = document.getElementById('signer-title');
    if (title) title.textContent = 'Sign the response';
    var head = el('section', 'defend-act defend-plan');
    // What breaks if this is signed comes first. A test run changes nothing, so it has only the line that counts steps.
    if (w.body.drill) head.appendChild(el('p', 'line counts', w.blocks.counts));
    else head.appendChild(decisionCard(w.blocks.decision, quotedText));
    head.appendChild(el('p', 'line needs', w.needs));
    // the server read the verifier's heartbeat; over two minutes old (or unread) it says so, as text.
    var heartbeat = root.getAttribute('data-defend-heartbeat') || '';
    if (heartbeat !== '') head.appendChild(el('p', 'flash warn line heartbeat', heartbeat));
    // A name beside an account is the console's own word for it. The ids are what the signature names.
    if (w.blocks.named.length > 0) {
      head.appendChild(el('p', 'line aliases', 'Names from your console, not signed: ' + w.blocks.named.map(function (n) { return n.name + ' (' + n.id + ')'; }).join(', ') + '. The 12-digit ids are what you sign.'));
    }
    if (w.linked.length > 0) head.appendChild(quotedText(el('p', 'line linked'), 'You add actors linked by behavior, not by lineage: ' + w.linked.join(', ') + '. Their steps are held.'));
    root.appendChild(head);
    var steps = el('section', 'plan-blocks');
    steps.setAttribute('data-tour', 'plan');
    var ol = el('ol', 'sign-steps');
    w.blocks.steps.forEach(function (b) {
      var li = el('li', b.held ? 'held' : null);
      li.appendChild(el('span', 'n', String(b.n)));
      var body = el('div', 'block');
      var head1 = el('p', 'step-head');
      head1.appendChild(el('b', 'verb', b.verb));
      if (b.secure) head1.appendChild(el('span', 'tag', 'closes the way in'));
      if (b.held) head1.appendChild(el('span', 'tag', 'waits for one more check'));
      if (b.critical) head1.appendChild(el('span', 'tag tag-critical', 'critical'));
      body.appendChild(head1);
      body.appendChild(quotedText(el('p', 'step-target'), b.target));
      stepCost(body, b, quotedText);
      var step = w.body.steps.filter(function (x) { return x.n === b.n; })[0];
      b.notes.forEach(function (n) {
        if (step !== undefined && own(step.facts, 'look_alike_of') && n.indexOf('Its name looks like ') === 0) body.appendChild(lookAlike(step, n));
        else body.appendChild(quotedText(el('p', 'note'), n));
      });
      body.appendChild(stepHow(b));
      li.appendChild(body);
      ol.appendChild(li);
    });
    steps.appendChild(ol);
    if (w.blocks.follow !== null) steps.appendChild(quotedText(el('p', 'line follow'), w.blocks.follow + (w.blocks.follow_from === null ? '' : ' ' + w.blocks.follow_from)));
    if (w.blocks.tasks.length > 0) {
      var tasks = el('div', 'sign-tail');
      tasks.appendChild(el('p', 'tasks-head', 'You do these yourself'));
      var ul = el('ul', null);
      w.blocks.tasks.forEach(function (t) { ul.appendChild(quotedText(el('li'), t)); });
      tasks.appendChild(ul);
      steps.appendChild(tasks);
    }
    root.appendChild(steps);
    // The exact record: the words you sign, line for line, the terms, the install's check words and the plan's own sigil.
    var exact = exactFold([], w.kind);
    var s = el('section', 'decision plan-words');
    w.words.forEach(function (l) {
      var cls = /^\([0-9]{1,2}\) /.test(l) ? (l.indexOf('Linked by behaviour') >= 0 ? 'plan-line sub linked' : 'plan-line sub') : (/:$/.test(l) ? 'plan-line tranche' : 'plan-line');
      s.appendChild(el('p', cls, l === PLAN.held_preview ? PLAN.held_heading : l === 'Drill: nothing will be changed.' ? shownWords(l) : l));
    });
    exact.appendChild(s);
    var t = el('section', 'decision defend-terms');
    t.appendChild(el('h2', null, 'The terms you sign'));
    rowsList(t, w.terms);
    if (w.key_class_line !== null) t.appendChild(el('p', 'line key-class', w.key_class_line));
    exact.appendChild(t);
    // The plan's own seal is not drawn here: it appears with the six words once the first two typed match (signBar).
    var seals = el('section', 'seals');
    sealBlock(seals, 'Install check words', w.install_seal);
    exact.appendChild(seals);
    planSealHost = el('section', 'seals');
    exact.appendChild(planSealHost);
    root.appendChild(exact);
  }

  // The bar at the foot of the page: the one button that signs, and for a response plan the gate in front of it. The
  // plan's id and its six check words are NOT drawn until the person has typed the first two as their console shows
  // them, so the page itself offers nothing to copy: a person who never looked at the console cannot pass. Once the two
  // typed match this page's own plan, all six words and the plan id appear so the other four can be compared with the
  // console, and the button turns on. What the gate covers: a link that reaches the person from outside the console
  // (pasted into chat or mail, or stale) and a script that swaps only the link, since the console still shows the real
  // plan's words. It does not cover a script on the console's own origin that swaps the link and also redraws the
  // console's id and words as the other plan's: only the person reading this page's own step blocks, with whole account
  // ids, catches that. The words are compared here with this page's own plan's, case and spacing aside; nothing is sent.
  function signBar(w, gated) {
    var bar = el('div', 'sign-bar');
    bar.setAttribute('data-tour', 'words');
    var words = el('div', 'sign-bar-words');
    bar.appendChild(words);
    var button = el('button', 'primary', 'Sign with your passkey');
    // busy from the click until the attempt fails: while the passkey prompt is open nothing turns Sign back on.
    var gate = { button: button, ready: function () { return true; }, busy: false, input: null };
    if (!gated) {
      words.appendChild(el('p', 'sign-bar-label', 'Check words: the console shows the same six'));
      var chips = el('ol', 'check-words');
      w.decision_seal.words.forEach(function (x) { chips.appendChild(el('li', null, x)); });
      words.appendChild(chips);
    } else {
      var want = w.decision_seal.words.slice(0, 2).join(' ');
      var field = el('div', 'sign-gate');
      var label = el('label', null, 'Type the first two words shown on your console.');
      label.setAttribute('for', 'sign-gate-input');
      var input = gate.input = el('input', null);
      input.id = 'sign-gate-input';
      input.type = 'text';
      input.setAttribute('autocomplete', 'off');
      input.setAttribute('autocapitalize', 'none');
      input.setAttribute('autocorrect', 'off');
      input.setAttribute('spellcheck', 'false');
      input.setAttribute('aria-describedby', 'sign-gate-error');
      input.setAttribute('aria-invalid', 'false');
      var error = el('p', 'flash error sign-gate-error', "These are not this plan's words. Go back to your console.");
      error.id = 'sign-gate-error';
      error.setAttribute('role', 'alert');
      error.hidden = true;
      field.appendChild(label);
      field.appendChild(input);
      field.appendChild(error);
      bar.appendChild(field);
      var typed = function () { return input.value.trim().toLowerCase().split(/\s+/).join(' '); };
      gate.ready = function () { return typed() === want; };
      button.disabled = true;
      // The six words and the plan id exist in the page only while the two typed match: they are built here, on the
      // match, and taken out again when it stops.
      var shown = false;
      var reveal = function (on) {
        if (on === shown) return;
        shown = on;
        words.textContent = '';
        if (planSealHost !== null) planSealHost.textContent = '';
        if (!on) return;
        words.appendChild(el('p', 'sign-bar-label', 'Compare the other four words with your console, then sign'));
        var id = el('p', 'plan-id');
        id.appendChild(el('span', 'plan-id-label', 'Plan'));
        id.appendChild(el('span', 'plan-id-value', 'p-' + w.body_sha256.slice(0, 12)));
        words.appendChild(id);
        var six = el('ol', 'check-words');
        w.decision_seal.words.forEach(function (x) { six.appendChild(el('li', null, x)); });
        words.appendChild(six);
        if (planSealHost !== null) sigilOnly(planSealHost, 'Visual check for this plan', w.decision_seal);
      };
      var judge = function () {
        // wrong once what is typed can no longer become the two words; empty or still on the way is not an error yet.
        var wrong = typed() !== '' && want.indexOf(typed()) !== 0;
        error.hidden = !wrong;
        input.setAttribute('aria-invalid', wrong ? 'true' : 'false');
        reveal(gate.ready());
        button.disabled = gate.busy || !gate.ready();
      };
      ['input', 'change', 'keyup'].forEach(function (t) { input.addEventListener(t, judge); });
      input.addEventListener('keydown', function (e) { if (e && e.key === 'Enter' && gate.ready()) button.click(); });
    }
    bar.appendChild(button);
    root.appendChild(bar);
    return gate;
  }

  // The statement a seal or a publication signs by its hash, read by this page: refused unless its hash, computed
  // here, is the body's, and a rehearsal's is never offered for publishing. Null for every other kind.
  function statementShown(w, req) {
    if (w.kind.indexOf('proof.') === 0 && w.kind !== 'proof.end' && w.body.note !== __PROOF_RECORD_NOTE__)
      throw refusal('the record does not have the test run note');
    var needs = STATEMENT_KINDS.indexOf(w.kind) >= 0;
    if (!needs) {
      if (own(req, 'statement') || own(req, 'proofRecords')) throw refusal('the link carries a field this page cannot show');
      return null;
    }
    if (!own(req, 'statement')) throw refusal('the link carries no statement for this record');
    if (DIGESTS[req.statement] !== w.body.statement_sha256) throw refusal('the statement the link carries is not the one this record signs');
    var st;
    try { st = parseCanonical(req.statement); } catch (e) { st = null; }
    if (!checkStatement(st, PROOF_RULES, utcMs).ok) throw refusal('the statement is not one this page can read');
    var rehearsal = st.schema === PROOF_RULES.scratchSchema;
    if (rehearsal && w.kind === 'proof.publish') throw refusal('a rehearsal’s statement is never published');
    if (!proofRecordsMatch(w, st, req.proofRecords, rehearsal))
      throw refusal('the statement is not one this page can read');
    return { rehearsal: rehearsal, lines: statementResultLines(st) };
  }
  function proofRecordsMatch(w, st, records, rehearsal) {
    var publish = w.kind === 'proof.publish';
    if (!Array.isArray(records) || records.length !== (publish ? 2 : 1)) return false;
    var order, seal;
    try {
      order = part(records[0], null, 1, false, null).body;
      seal = publish ? part(records[1], null, 1, false, null).body : w.body;
    } catch (e) { return false; }
    var orderHash = sha256Hex(records[0]);
    var created = utcMs(order.created), from = utcMs(order.not_before), until = utcMs(order.expires);
    var bounds = PROOF_ORDER_BOUNDS;
    return order.kind === 'proof.order' && seal.kind === 'proof.seal' &&
      order.note === __PROOF_RECORD_NOTE__ && seal.note === __PROOF_RECORD_NOTE__ &&
      order.link !== null && own(order.link, 'prev') && seal.link !== null && own(seal.link, 'prev') &&
      isObject(order.scope) && Array.isArray(order.scope.accounts) && order.scope.accounts.length === 1 &&
      Array.isArray(order.scope.regions) && order.scope.regions.length === 1 &&
      Array.isArray(order.scope.clusters) && order.scope.clusters.length === 0 &&
      isIntIn(order.ceiling_usd_cents, 1, bounds.max_ceiling_usd_cents) &&
      isIntIn(order.lake_line_cents, 0, order.anchor === 'trail' ? 0 : order.ceiling_usd_cents) &&
      isIntIn(order.scan_interval_s, bounds.min_scan_interval_s, bounds.max_scan_interval_s) &&
      ['instance_id', 'hub_account_id', 'generation'].every(function (key) { return order[key] === seal[key]; }) &&
      (!publish || (sha256Hex(records[1]) === w.body.ref.body_sha256 && seal.statement_sha256 === w.body.statement_sha256)) &&
      seal.ref.body_sha256 === orderHash && st.order.record_sha256 === orderHash &&
      order.run_id === st.id && order.pack_sha256 === st.drill.sha256 &&
      order.not_before === st.order.not_before && order.expires === st.order.expires &&
      from >= created && from - created <= bounds.max_lead_s * 1000 &&
      until - from <= bounds.max_window_s * 1000 &&
      (rehearsal || utcMs(st.window.first_move) - utcMs(order.created) >= PROOF_RULES.minOrderLeadS * 1000) &&
      utcMs(st.validity.issued) <= utcMs(seal.created) && utcMs(w.body.created) < utcMs(st.validity.expires);
  }
  function renderStatement(shown) {
    var s = el('section', 'statement');
    s.appendChild(el('h2', null, 'What the statement says'));
    s.appendChild(el('p', 'line timing', shown.rehearsal
      ? 'Timing: a rehearsal with shortened waits, so it can never be published.'
      : 'Timing: production, with the install’s own waits.'));
    shown.lines.forEach(function (l) { s.appendChild(el('p', 'line result', l)); });
    root.appendChild(s);
  }
__STATEMENT_LINES_JS__
  // A record dated ahead of now is refused. Nothing honest drafts one, and a signature over it, handed in after a later
  // one, would read as a copy of the passkey.
  function checkDated(body, mode) {
    var defend = mode !== undefined && mode !== 'authority';
    // A confirmation carries only its act's deadline, and no act outlives the longest span from its own date.
    var dated = mode === 'confirm' ? utcMs(body.not_after) - DEFEND.max_span.critical * 1000 : utcMs(body.created);
    if (dated > Date.now() + (defend ? DEFEND_AHEAD_MS : MAX_AHEAD_MS))
      throw refusal('the record is dated in the future. Nothing was signed. Check this device’s clock; if it is right, go back to the console and draft the record again');
  }
  // The first moment a signature comes too late, as whoever takes it counts: the console's token (its second field) and
  // a Defend record end on their second, and the ledger writer still takes an authority record with exactly its least
  // time left. No allowance for this device's clock: past any of these the signature is refused.
  function endOf(mode, body, req) {
    var by = utcMs(mode === 'authority' ? body.sign_by : mode === 'plan' ? body.expires_at : body.not_after);
    if (by === null) return 0;
    if (mode === 'authority') by = by - SIGN_BY_LEFT_MS + 1;
    return own(req, 'intent') ? Math.min(by, Number(req.intent.split('.')[1])) : by;
  }
  function showEnded(what) {
    showError(endedWords(what));
    if (CONSOLE_ORIGIN !== '') lede.appendChild(backToConsole());
  }
  // The order a review or an end acts on, read from the link by the hash this record signs, or null when the console
  // sent none.
  function orderShown(w, req) {
    if (ORDER_KINDS.indexOf(w.kind) < 0) {
      if (own(req, 'order')) throw refusal('the link carries a field this page cannot show');
      return null;
    }
    if (!own(req, 'order')) return null;
    if (DIGESTS[req.order] !== w.body.ref.body_sha256) throw refusal('the order the link carries is not the one this record names');
    var read;
    try { read = part(req.order, null, 1, false, null); } catch (e) { throw refusal(REFUSED.bad_ref_body); }
    if (read.part.kind !== 'defend.order') throw refusal('the record this names is not a standing order');
    return {
      kind: read.part.kind, heading: w.kind === 'defend.order_end' ? 'The order this ends' : 'The order this lets act',
      sentence: read.part.sentence, rows: read.part.rows, body: read.body
    };
  }
  // An order may start, be approved or be let act only when this page can say what it does.
  function checkTemplates(w) {
    var starts = w.kind === 'defend.order' ? w : w.kind === 'approve' ? w.approving : w.kind === 'defend.order_review' ? w.order : null;
    if (starts !== null && templateOf(starts.kind, starts.body) === false) throw refusal(REFUSED.unknown_template);
  }
  // Which of the passkeys the link names can sign this. A cancel never counts from the approver being removed, nor from
  // a passkey the record revokes (kernel/locks.ts vetoCounts), so the page says so instead of taking the signature.
  function credentialsFor(w, req) {
    if (w.kind !== 'veto' || w.approving === null) return req.credentials;
    var target = w.approving.body;
    if (target.kind === 'keeper.remove' && target.keeper_id === w.body.actor)
      throw refusal('it cancels your own removal, and a cancel by the approver being removed does not count. Nothing was signed. Ask another approver to cancel record ' + w.body.ref.seq + ' before it takes effect');
    if (target.kind !== 'credential.revoke') return req.credentials;
    var able = req.credentials.filter(function (c) { return c.id !== target.credential_id; });
    if (able.length === 0)
      throw refusal('it cancels the revoking of the one passkey this link names, and a cancel signed with that passkey does not count. Nothing was signed. Use another of your passkeys, or ask another approver to cancel record ' + w.body.ref.seq + ' before it takes effect');
    return able;
  }
  function warrantPage(req) {
    var mode = modeOf(req.body);
    planLink = mode === 'plan';
    var ref = mode === 'authority' ? refBodyOf(req.body) : null;
    var prepared = mode === 'authority'
      ? digestAll((ref === null ? [req.body] : [req.body, ref]).concat(beforeText(req.facts), own(req, 'statement') ? [req.statement] : [], req.proofRecords || [], own(req, 'order') ? [req.order] : [])).then(function () { return describe(req.body, req.facts, false); })
      : signedChallenge(mode, req.body).then(function (c) {
        if (mode === 'plan') return describePlan(req.body, req.facts, hex(c), own(req, 'aliases') ? req.aliases : null);
        return mode === 'act' ? describeAct(req.body, req.facts, hex(c)) : describeDefend(mode, req.body, req.facts, hex(c));
      });
    prepared.then(function (w) {
      if (own(w, 'refused')) throw refusedRecord(w);
      if (mode === 'authority') checkReturn(req, w.kind);
      else if (mode === 'plan') { if (own(req, 'return') && req.return !== '/defend/plans/' + w.body.plan_id + '/sign') throw refusal('the link names a console page for another kind of record'); }
      else if (own(req, 'return') && req.return !== RETURN_OF[mode]) throw refusal('the link names a console page for another kind of record');
      if (!own(req, 'credentials') || req.credentials.length === 0) throw refusal('the link names no passkey to sign with');
      if (mode !== 'authority' && own(req, 'order')) throw refusal('the link carries a field this page cannot show');
      var shown = mode === 'authority' ? statementShown(w, req) : null;
      var credentials = req.credentials;
      checkDated(w.body, mode);
      if (mode === 'authority') {
        w.order = orderShown(w, req);
        checkTemplates(w);
        credentials = credentialsFor(w, req);
      }
      if (mode === 'act') renderAct(w, req);
      else if (mode === 'plan') renderPlan(w);
      // the exact record under the words, in full on request: the text this page signs, byte for byte.
      else render(w, req).appendChild(el('pre', 'exact-text', req.body));
      if (shown !== null) renderStatement(shown);
      lede.textContent = 'Read this. If it is what you mean, sign with your passkey.';
      var gate = signBar(w, mode === 'plan');
      var button = gate.button;
      // v1.0 has no Witness: the warrant's witness_line (now the ledger line) is not shown here.
      var say = statusLine();
      wayBack(req, mode === 'plan' ? '/defend/plans/' + w.body.plan_id : null);
      var asked = false;
      var time = deadline(endOf(mode, w.body, req), function () {
        gate.busy = true;
        button.disabled = true;
        if (gate.input !== null) gate.input.disabled = true;
        say('');
        showEnded('sign this ended. ' + (asked ? 'No signature was sent.' : 'Nothing was signed.'));
      });
      button.addEventListener('click', function () {
        if (gate.busy || !gate.ready() || time.ended()) return;
        clearError();
        if (!canUsePasskeys('get')) { say('This browser cannot use passkeys. Try another browser or device.', true); return; }
        gate.busy = true;
        button.disabled = true;
        say(WAITING);
        var rendered = req.body;
        signedChallenge(mode, rendered).then(function (challenge) {
          if (time.ended()) return;
          asked = true;
          return navigator.credentials.get({
            publicKey: {
              challenge: challenge,
              rpId: location.hostname,
              allowCredentials: credentials.map(function (c) { return { type: 'public-key', id: unb64url(c.id) }; }),
              userVerification: 'required',
              timeout: 120000
            }
          });
        }).then(function (credential) {
          if (time.ended()) return;
          var sig = sigOf(credential);
          var used = credentials.filter(function (c) { return c.id === sig.credential_id; })[0];
          if (used === undefined) throw refusal('a passkey the link did not name answered');
          say('Signed with: ' + DATA.key_class_words[used.key_class] + '.');
          var one = { kind: 'webauthn', credential_id: sig.credential_id, authenticator_data: sig.authenticator_data, client_data_json: sig.client_data_json, signature: sig.signature };
          // A plan returns its id and the hash this page computed, never the body: the console files the verifier's bytes.
          if (mode === 'plan') { deliver(req, w.kind, w.body_sha256, { v: 1, plan_id: w.body.plan_id, plan_hash: w.body_sha256, sigs: [one] }); time.done(); return; }
          var record = mode === 'authority'
            ? { v: 2, body_c14n: rendered, sig: sig }
            : { v: 1, body_c14n: rendered, sigs: [{ kind: 'webauthn', credential_id: sig.credential_id, authenticator_data: sig.authenticator_data, client_data_json: sig.client_data_json, signature: sig.signature }] };
          deliver(req, w.kind, w.body_sha256, record);
          time.done();
        }).catch(function (e) {
          asked = false;
          if (time.ended()) return;
          gate.busy = false;
          button.disabled = !gate.ready();
          say('');
          passkeyFailed(e, 'get', say);
        });
      });
      time.watch();
    }).catch(function (e) { refuse(e); });
  }

  // Read the same bounded, definite-length CBOR subset as the enrolment verifier.
  function cborMap(bytes, start, extensions) {
    var pos = start;
    function bad() { throw refusal(WORDS.passkey_shape); }
    function read(depth) {
      if (depth > 4 || pos >= bytes.length) bad();
      var h = bytes[pos++], type = h >> 5, n = h & 31;
      if (n >= 24) {
        if (n > 26) bad();
        var size = 1 << (n - 24);
        if (pos + size > bytes.length) bad();
        n = 0;
        for (var i = 0; i < size; i++) n = n * 256 + bytes[pos++];
        if (n < (size === 1 ? 24 : size === 2 ? 256 : 65536)) bad();
      }
      if (type === 0) return n;
      if (type === 1) return -1 - n;
      if (type === 2 || type === 3) {
        if (pos + n > bytes.length || (type === 3 && n > 64)) bad();
        var b = bytes.subarray(pos, pos + n);
        pos += n;
        return type === 2 ? b : new TextDecoder('utf-8', {fatal: true}).decode(b);
      }
      if (n > 16 || (type !== 4 && type !== 5)) bad();
      var out = type === 4 ? [] : new Map();
      for (var j = 0; j < n; j++) {
        var k = read(depth + 1);
        if (type === 4) out.push(k);
        else {
          if ((typeof k !== 'number' && typeof k !== 'string') || out.has(k)) bad();
          out.set(k, read(depth + 1));
        }
      }
      return out;
    }
    var map = read(1);
    if (!(map instanceof Map) || (extensions && !(read(1) instanceof Map)) || pos !== bytes.length) bad();
    return map;
  }

  var ED_PREFIX = ${JSON.stringify(ED25519_SPKI_PREFIX)};
  async function attestedSpki(cose, alg, algorithm) {
    var kind = cose.get(1), curve = cose.get(-1), x = cose.get(-2), y = cose.get(-3);
    if (cose.size !== (alg === -7 ? 5 : 4) || !(x instanceof Uint8Array)) throw refusal(WORDS.passkey_shape);
    if (alg === -257) {
      var n = curve;
      if (kind !== 3 || !(n instanceof Uint8Array) || !n[0] || n.length * 8 > ${MAX_RSA_BITS} ||
          n.length * 8 - Math.clz32(n[0]) + 24 < ${MIN_RSA_BITS} || b64url(x) !== 'AQAB')
        throw refusal(WORDS.passkey_uncheckable);
      var rsa = await crypto.subtle.importKey('jwk', {kty: 'RSA', n: b64url(n), e: 'AQAB'}, algorithm, true, ['verify']);
      return bytesOf(await crypto.subtle.exportKey('spki', rsa));
    }
    if (alg === -8 && kind === 1 && curve === 6 && x.length === 32)
      return new Uint8Array([...ED_PREFIX, ...x]);
    if (alg === -7 && kind === 2 && curve === 1 && x.length === 32 && y instanceof Uint8Array && y.length === 32)
      return new Uint8Array([...${JSON.stringify(P256_SPKI_PREFIX)}, ...x, ...y]);
    throw refusal(WORDS.passkey_uncheckable);
  }

  var CLAIM_KEYS = ${JSON.stringify(CLAIM_FIELDS.filter((field) => field !== "label"))};
  async function readCreatedPasskey(credential) {
    var r = credential.response;
    var object = bytesOf(r.attestationObject);
    if (!object.length || object.length > ${MAX_ATTESTATION_OBJECT_BYTES}) throw refusal(WORDS.passkey_shape);
    var attestation = cborMap(object, 0, false);
    var authData = attestation.get('authData');
    var idBytes = bytesOf(credential.rawId).slice();
    if (credential.type !== 'public-key' || !idBytes.length || idBytes.length > ${MAX_CREDENTIAL_ID_BYTES} ||
        !(authData instanceof Uint8Array) || authData.length < 55 || !(authData[32] & 64) ||
        !bytesOf(r.clientDataJSON).length) throw refusal(WORDS.passkey_shape);
    var id = b64url(idBytes);
    var idLength = (authData[53] << 8) | authData[54];
    if (idLength !== idBytes.length || b64url(authData.subarray(55, 55 + idLength)) !== id)
      throw refusal(WORDS.passkey_shape);
    var cose = cborMap(authData, 55 + idLength, authData[32] & 128);
    var alg = cose.get(3);
    var algorithm = alg === -7 ? { name: 'ECDSA', namedCurve: 'P-256' } :
      alg === -8 ? { name: 'Ed25519' } :
      alg === -257 ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } : null;
    var reported = typeof r.getPublicKeyAlgorithm === 'function' ? r.getPublicKeyAlgorithm() : null;
    if (!algorithm || (reported != null && reported !== alg)) throw refusal(WORDS.passkey_uncheckable);
    // The browser's convenience methods may be missing or return null for a supported authenticator.
    var data = typeof r.getAuthenticatorData === 'function' ? r.getAuthenticatorData() : null;
    var spki = typeof r.getPublicKey === 'function' ? r.getPublicKey() : null;
    if (data != null && b64url(data) !== b64url(authData)) throw refusal(WORDS.passkey_shape);
    try {
      var keyBytes = await attestedSpki(cose, alg, algorithm);
      if (keyBytes.length > ${MAX_SPKI_BYTES} || (spki != null && b64url(spki) !== b64url(keyBytes))) throw new Error();
      var key;
      try {
        key = await crypto.subtle.importKey('spki', keyBytes, algorithm, true, ['verify']);
      } catch (e) {
        // WebAuthn may support Ed25519 before Web Crypto does. Only its single canonical encoding is admissible.
        if (alg !== -8 || e.name !== 'NotSupportedError' || keyBytes.length !== 44 ||
            !ED_PREFIX.every(function (b, i) { return keyBytes[i] === b; })) throw e;
      }
      if (key && b64url(await crypto.subtle.exportKey('spki', key)) !== b64url(keyBytes)) throw new Error();
    } catch (_) {
      throw refusal(WORDS.passkey_uncheckable);
    }
    var statement = attestation.get('attStmt');
    var chain = statement instanceof Map && statement.get('x5c');
    return {
      claim: { credential_id: id, alg: alg, spki: b64url(keyBytes), aaguid: aaguidOf(authData) },
      packed: attestation.get('fmt') === 'packed' && Array.isArray(chain) && chain.length > 0
    };
  }

  function aaguidOf(authData) {
    var b = bytesOf(authData);
    if (b.length < 53) throw refusal(WORDS.passkey_shape);
    var h = hex(b.subarray(37, 53));
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }
  function grouped(fingerprint) { return fingerprint.replace(/(.{4})(?=.)/g, '$1 '); }

  async function checkFoundingDeployment(body) {
    if (!own(body, 'defend') && !own(body, 'defend_deployment')) return;
    var d = body.defend_deployment;
    var f = isObject(d) && d.facts;
    var fail = function () { throw refusal('the Defend deployment facts do not match the enrolment terms'); };
    if (!isObject(body.defend) || !isObject(d) || Object.keys(d).length !== 2 || !isObject(f) ||
        Object.keys(f).sort().join(',') !== 'alarm_targets,concurrency,deploy_assumers,network,path_access,path_targets' ||
        (f.concurrency !== 'shared' && f.concurrency !== 'reserved')) fail();
    function strings(list, min) {
      return Array.isArray(list) && list.length >= min && list.length <= 32 && new Set(list).size === list.length &&
        list.every(function (s) { return typeof s === 'string' && s.length > 0 && s.length <= 320 && s === s.trim() && !HIDDEN.test(s); });
    }
    if (!Array.isArray(f.path_targets) || !f.path_targets.length || f.path_targets.length > 2048 || !f.path_targets.every(function (arn,i) {
      return typeof arn === 'string' && arn.length <= 2048 && /^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[0-9]{12}:[!-~]+$/.test(arn) && !/[*?]/.test(arn) && (!i || f.path_targets[i-1] < arn);
    })) fail();
    var measured = new Set(f.path_targets);
    if (!Array.isArray(f.path_access) || f.path_access.length > 2048 || !f.path_access.every(function (row, i) {
      return typeof row === 'string' && row.length <= 3072 && !HIDDEN.test(row) && measured.has(row.split(' ')[2]) &&
        /^arn:aws[a-z-]*:iam::[0-9]{12}:(user|role)\/[^\s]+ A(IDA|ROA)[A-Z0-9]+ \S+ [\w:]+(,[\w:]+)*$/.test(row) && (!i || f.path_access[i-1] < row);
    })) fail();
    if (!strings(f.alarm_targets, 0) || !strings(f.network, 1) || !Array.isArray(f.deploy_assumers) ||
        f.deploy_assumers.length > 64 || !isObject(body.defend.settings) || !Array.isArray(body.defend.settings.deploy_assumers)) fail();
    var arns = new Set();
    f.deploy_assumers.forEach(function (role, index) {
      if (!isObject(role) || Object.keys(role).length !== 2 || typeof role.arn !== 'string' || role.arn.length > 2048 ||
          !/^arn:aws:iam::[0-9]{12}:role(\/[A-Za-z0-9+=,.@_-]{1,64})+$/.test(role.arn) || arns.has(role.arn) ||
          typeof role.unique_id !== 'string' || !/^AROA[A-Z0-9]{16,124}$/.test(role.unique_id) ||
          (index && role.unique_id <= f.deploy_assumers[index - 1].unique_id)) fail();
      arns.add(role.arn);
    });
    if (canonical(body.defend.settings.deploy_assumers) !== canonical(f.deploy_assumers) ||
        hex(await sha256(utf8(canonical(f)))) !== d.sha256) fail();
  }

  function enrolPage(req) {
    var ref = refBodyOf(req.body);
    digestAll(ref === null ? [req.body] : [req.body, ref]).then(async function () {
      var w = describe(req.body, req.facts, true);
      if (own(w, 'refused')) throw refusedRecord(w);
      if (own(req, 'order')) throw refusal('the link carries a field this page cannot show');
      checkDated(w.body);
      // An acceptance answers one invitation: the one in this link, naming this person, still in force when the
      // acceptance was drafted. Anything else makes no passkeys here, however the link was made.
      if (w.kind === 'keeper.accept') {
        var invitation = null;
        try { invitation = ref === null ? null : JSON.parse(ref); } catch (e) { invitation = null; }
        var founding = isObject(invitation) && invitation.kind === 'genesis';
        if (!isObject(invitation) || (!founding && invitation.kind !== 'keeper.invite') ||
            !isObject(w.body.ref) || (founding && w.body.ref.seq !== 0) ||
            sha256Hex(ref) !== w.body.ref.body_sha256) {
          throw refusal('this link does not name the invitation it answers');
        }
        var person = founding ? invitation.invite : invitation.person;
        if (!isObject(person) || person.keeper_id !== w.body.actor) {
          throw refusal('this invitation names someone else');
        }
        var made = utcMs(invitation.created);
        var expires = founding ? (made === null ? null : made + ${INVITE_MAX_MS}) : utcMs(invitation.expires);
        if (expires === null || expires <= utcMs(w.body.created)) {
          throw refusal('this invitation has expired');
        }
      }
      checkReturn(req, w.kind);
      var first = w.kind === 'genesis';
      var paired = first && own(w.body.setup, 'commitment') && !own(w.body.setup, 'code');
      if (first && own(w.body, 'clusters')) {
        try {
          await Promise.all(w.body.clusters.map(function (entry) {
            return crypto.subtle.importKey('spki', unb64url(entry.spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
          }));
        } catch (_) {
          throw refusedRecord({ refused: 'bad_field', path: 'clusters' });
        }
      }
      if (paired || own(w.body, 'defend_deployment')) await checkFoundingDeployment(w.body);
      var single = w.kind === 'credential.add';
      if (single && (!own(req, 'credentials') || req.credentials.length === 0)) throw refusal('the link names no passkey of yours to approve the new one');
      var fold = renderEnrol(w, req, paired);
      // The invitation this answers, by its check words, before any passkey is made: the console's panel showed
      // the invited person the same six words, so a link answering another invitation is seen here.
      if (w.kind === 'keeper.accept') {
        var inviteSeals = el('section', 'seals');
        sealBlock(inviteSeals, 'Invitation check words', seal(w.body.ref.body_sha256));
        root.appendChild(inviteSeals);
      }
      lede.textContent = paired
        ? 'Make a passkey. Your setup terminal shows the terms and the passkey being enrolled before they take effect. Add a spare passkey on a separate device. If every approver passkey is lost, ask the account administrator to remove Warden and reinstall it.'
        : first ? WORDS.first_lede : 'Read this. Then make a passkey for it.';
      // The exact record: the canonical text the passkey is made for, as the warrant page shows its own.
      var exact = fold === null ? root.appendChild(exactFold([], w.kind)) : fold;
      exact.appendChild(el('pre', 'warrant', req.body));
      var made = el('div', 'enrol-made');
      root.appendChild(made);
      var hardware = el('input', 'hardware');
      hardware.type = 'checkbox';
      hardware.id = 'hardware';
      var label = el('label');
      label.appendChild(hardware);
      label.appendChild(el('span', null, 'I am using a hardware security key'));
      var bar = el('div', 'sign-bar enrol-bar');
      bar.setAttribute('data-tour', 'words');
      var barWords = el('div', 'sign-bar-words');
      var barChips = el('ol', 'check-words');
      if (!paired) {
        barWords.appendChild(el('p', first ? 'sign-bar-label draft-label' : 'sign-bar-label',
          first ? WORDS.draft : 'Check words: the console shows the same six'));
        w.decision_seal.words.forEach(function (x) { barChips.appendChild(el('li', null, x)); });
        barWords.appendChild(barChips);
      }
      bar.appendChild(barWords);
      var barAct = el('div', 'sign-bar-act');
      if (req.hardware !== true) barAct.appendChild(label);
      var make = el('button', 'primary', first && !paired ? WORDS.first_action : 'Make a passkey');
      barAct.appendChild(make);
      bar.appendChild(barAct);
      root.appendChild(bar);
      // v1.0 has no Witness: the warrant's witness_line (now the ledger line) is not shown here.
      var say = statusLine();
      wayBack(req, null);
      var claims = [];
      var ceremonies = [];
      var seen = (own(req, 'exclude') ? req.exclude : []).slice();
      var finish = null;
      var review = null;
      var trap = null;
      var time = deadline(endOf('authority', w.body, req), function () {
        make.disabled = true;
        hardware.disabled = true;
        if (finish !== null) finish.disabled = true;
        say('');
        showEnded('make this passkey ended. No passkey was added to Warden.');
      });
      function once() {
        if (time.ended()) return;
        clearError();
        if (!canUsePasskeys('create')) { say('This browser cannot use passkeys. Try another browser or device.', true); return; }
        // One at a time: finishing while a spare is being made would send the record without it.
        make.disabled = true;
        if (finish !== null) finish.disabled = true;
        say(WAITING);
        var rendered = req.body;
        enrolChallenge(rendered).then(function (challenge) {
          if (time.ended()) return;
          return navigator.credentials.create({
            publicKey: {
              challenge: challenge,
              rp: { id: location.hostname, name: 'Warden' },
              user: { id: utf8(w.body.actor), name: WORDS.name + INSTANCE, displayName: WORDS.name + INSTANCE },
              pubKeyCredParams: ${JSON.stringify([...KEEPER_ALGS].sort((a, b) => Number(b === COSE_ED25519) - Number(a === COSE_ED25519)).map((alg) => ({ type: "public-key", alg })))},
              authenticatorSelection: { residentKey: 'discouraged', userVerification: 'required' },
              attestation: req.hardware === true || hardware.checked === true ? 'direct' : 'none',
              excludeCredentials: seen.map(function (id) { return { type: 'public-key', id: unb64url(id) }; }),
              timeout: 120000
            }
          });
        }).then(async function (credential) {
          if (time.ended()) return;
          say('');
          var r = credential.response;
          var created = await readCreatedPasskey(credential);
          if (time.ended()) return;
          var claim = created.claim;
          var id = claim.credential_id;
          if (seen.indexOf(id) >= 0) throw refusal('this passkey is already known to this install');
          seen.push(id);
          claims.push(claim);
          ceremonies.push({ credential_id: id, client_data_json: b64url(r.clientDataJSON), attestation_object: b64url(r.attestationObject) });
          // A key the keeper called hardware that carries no packed statement cannot prove its model; the kernel
          // records it at its flag class, and the page says so now rather than leave the keeper to believe otherwise.
          var unproven = (req.hardware === true || hardware.checked === true) && !created.packed;
          if (unproven) made.appendChild(el('p', 'not-proven', WORDS.not_proven));
          if (first) {
            make.hidden = true;
            label.hidden = true;
            // The keeper asked for a hardware key and this one did not prove it: they read that before anything is sent.
            if (unproven) {
              finish = el('button', 'primary', WORDS.sign_unproven);
              finish.addEventListener('click', done);
              made.appendChild(finish);
              return;
            }
            lede.textContent = paired ? 'Sending your registration to setup…' : 'Submitting your first signature…';
            done();
            return;
          }
          return sha256(unb64url(claim.spki)).then(showPasskey);
        }).catch(function (e) {
          if (time.ended()) return;
          make.disabled = false;
          if (finish !== null) finish.disabled = false;
          say('');
          passkeyFailed(e, 'create', say, single || w.kind === 'keeper.accept' || claims.length > 0);
        });
      }
      function showPasskey(digest) {
        if (time.ended()) return;
        var p = el('p', 'fingerprint', grouped(hex(digest)));
        made.appendChild(el('p', 'fingerprint-label', 'Passkey ' + claims.length + ' fingerprint'));
        made.appendChild(p);
        make.textContent = WORDS.spare_button;
        make.className = 'secondary';
        make.disabled = single || claims.length >= 3;
        if (single || claims.length >= 3) make.hidden = true;
        else if (trap === null) trap = made.appendChild(el('p', 'spare-trap', WORDS.spare_trap));
        if (finish === null) {
          finish = el('button', 'primary', single ? 'Approve with a passkey you already have' : 'Finish');
          finish.addEventListener('click', done);
          made.appendChild(finish);
          if (typeof finish.scrollIntoView === 'function') finish.scrollIntoView({ block: 'center' });
        }
        finish.disabled = false;
      }
      function done() {
        if (time.ended()) return;
        clearError();
        say('');
        make.disabled = true;
        if (finish !== null) finish.disabled = true;
        var b = w.body;
        var full = {};
        Object.keys(b).forEach(function (k) { full[k] = b[k]; });
        if (single) full.credential = claims[0];
        else if (own(b, 'keeper')) {
          // genesis and regenesis carry their claims inside keeper.
          var keeper = {};
          Object.keys(b.keeper).forEach(function (k) { keeper[k] = b.keeper[k]; });
          keeper.credentials = claims;
          full.keeper = keeper;
        } else full.credentials = claims;
        if (claims.some(function (claim) {
          return Object.keys(claim).length !== CLAIM_KEYS.length ||
            CLAIM_KEYS.some(function (field) { return !own(claim, field); });
        })) {
          refuse(refusal(WORDS.passkey_shape));
          return;
        }
        var finalText = canonical(full);
        if (!single) {
          var candidate = { v: 2, body_c14n: finalText, ceremonies: ceremonies };
          if (paired) {
            sha256(utf8('wardensec.founding.v1\n' + canonical(candidate))).then(function (digest) {
              if (time.ended()) return;
              var check = seal(hex(digest));
              barWords.appendChild(el('p', 'sign-bar-label', 'Check words for your setup terminal'));
              barWords.appendChild(barChips);
              bar.className = 'sign-bar enrol-bar';
              barChips.textContent = '';
              check.words.forEach(function (word) { barChips.appendChild(el('li', null, word)); });
              lede.textContent = 'Read the terms and passkey in your setup terminal, then approve there.';
              if (own(req, 'return')) {
                var receipt = el('a', 'file-return', 'View the first signature after confirming');
                receipt.setAttribute('href', CONSOLE_ORIGIN + '/genesis');
                made.appendChild(receipt);
              }
              deliver(req, w.kind, w.body_sha256, candidate);
              time.done();
            }).catch(function () { showError('The first signature could not be sent. Return to setup and try again.'); });
            return;
          }
          deliver(req, w.kind, w.body_sha256, candidate);
          time.done();
          return;
        }
        // A credential.add is signed by a key the keeper already holds, over the finished body, shown first.
        digestAll([finalText]).then(function () {
          if (time.ended()) return;
          var fw = describe(finalText, req.facts, false);
          if (own(fw, 'refused')) throw refusedRecord(fw);
          if (review === null) review = root.appendChild(el('section', 'decision finished'));
          review.textContent = '';
          review.appendChild(el('h2', null, fw.sentence));
          rowsList(review, fw.rows);
          var rendered = finalText;
          say(WAITING);
          return bodyChallenge(rendered).then(function (challenge) {
            if (time.ended()) return;
            return navigator.credentials.get({
              publicKey: {
                challenge: challenge,
                rpId: location.hostname,
                allowCredentials: req.credentials.map(function (c) { return { type: 'public-key', id: unb64url(c.id) }; }),
                userVerification: 'required',
                timeout: 120000
              }
            });
          }).then(function (credential) {
            if (time.ended()) return;
            var sig = sigOf(credential);
            if (req.credentials.filter(function (c) { return c.id === sig.credential_id; }).length === 0) throw refusal('a passkey the link did not name answered');
            say('');
            deliver(req, fw.kind, fw.body_sha256, { v: 2, body_c14n: rendered, sig: sig, ceremonies: ceremonies });
            time.done();
          });
        }).catch(function (e) {
          if (time.ended()) return;
          finish.disabled = false;
          say('');
          passkeyFailed(e, 'get', say);
        });
      }
      make.addEventListener('click', once);
      time.watch();
    }).catch(function (e) { refuse(e); });
  }

  var req;
  try { req = readLink(); } catch (e) { refuse(e); return; }
  openLink(req).then(function (opened) {
    if (PAGE === 'warrant') warrantPage(opened);
    else if (PAGE === 'enrol') enrolPage(opened);
  }).catch(function (e) { refuse(e); });
})();`;

// JSON inside an inline script: nothing in it may close the script or open a comment the parser honours.
function scriptJson(v: unknown): string {
  return JSON.stringify(v)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

// the act reader's closed lists and caps, and Defend's words, as the verifier and src/defend/words.ts hold them.
const DEFEND_DATA = {
  stops_identity: STOPS_IDENTITY,
  admin_action: ADMIN_WORDS.action,
  admin_action_key: ADMIN_WORDS.action_key,
  standing_recovery: STANDING_TARGET_WORDS,
  managed_recovery: MANAGED_TARGET_WORDS,
  ctx: DEFEND_CTX,
  max_span: MAX_SPAN_S,
  max_plan_bytes: MAX_PLAN_BYTES,
  max_body_bytes: MAX_BODY_BYTES,
  intents: INTENTS,
  classes: CLASSES,
  blast_keys: BLAST_KEYS,
  aws_types: AWS_TARGET_TYPES,
  task_arn: ECS_TASK.source,
  bindings: Object.fromEntries(
    DEFEND_ACTIONS.map(({ id, target, apply }) => [id, { target, steps: apply.steps, inverse: apply.inverse_rule }]),
  ),
  listener_arn: LISTENER_ARN.source,
  listener_policies: LISTENER_POLICIES,
  ssl_policy: SSL_POLICY.source,
  tls_client: TLS_CLIENT.source,
  k8s_kinds: K8S_KINDS,
  step_ops: STEP_OP_IDS,
  inverse_rules: INVERSE_RULES,
  caveats: CAVEATS,
  action: ACTION_WORDS,
  caveat: CAVEAT_WORDS,
  step: STEP_WORDS,
  inverse: INVERSE_RULE_WORDS,
  blast: BLAST_LABELS,
};

// the plan reader's closed lists and caps, and the plan's words, as records.ts and plan-words.ts hold them. A
// keeper task's words are its template with a slot for the target, filled by the page's own targetWords port.
const SLOT = "\u0000";
export const PLAN_DATA = {
  ctx: PLAN_CTX,
  kind: PLAN_KIND,
  max_body_bytes: MAX_PLAN_BODY_BYTES,
  max_span_s: MAX_PLAN_SPAN_S,
  max_follow_span_s: MAX_FOLLOW_SPAN_S,
  max_steps: MAX_STEPS,
  max_keeper_tasks: MAX_KEEPER_TASKS,
  max_follow_targets: MAX_FOLLOW_TARGETS,
  max_preview_lines: MAX_PREVIEW_LINES,
  max_preview_line_chars: MAX_PREVIEW_LINE_CHARS,
  acts: PLAN_ACTION_IDS,
  held_preview: HELD_PREVIEW,
  held_heading: HELD_HEADING,
  follow_acts: FOLLOW_ACTS,
  caveats: PLAN_CAVEATS,
  refusals: PLAN_REFUSALS,
  keeper_codes: KEEPER_TASK_CODES,
  keeper_targeted: [...KEEPER_TASK_TARGETED],
  consumer_kinds: CONSUMER_KINDS,
  stages: STAGES,
  tranches: TRANCHES,
  entries: ENTRIES,
  evidence_states: EVIDENCE_STATES,
  dry_methods: DRY_RUN_METHODS,
  dry_outcomes: DRY_RUN_OUTCOMES,
  cap_keys: CAP_KEYS,
  slot: SLOT,
  swaps: DISPLAY_SWAPS,
  cutoff_workload: SESSION_CUTOFF_WORDS.workload,
  cutoff_policy: SESSION_CUTOFF_WORDS.policy(SLOT),
  action: Object.fromEntries(PLAN_ACTION_IDS.map((a) => [a, actionWords(a)])),
  impact: IMPACT_WORDS,
  consumers: CONSUMER_WORDS,
  stops_identity: STOPS_IDENTITY,
  not_self_undone: NOT_SELF_UNDONE,
  admin: ADMIN_WORDS,
  card: {
    when: "When you sign",
    stops: "What stops working",
    more: " more in the steps below.",
    admin: "Administrator access",
    ends: "How it ends",
    stays: "Does not undo itself.",
    technical: "Technical details",
  },
  caveat: Object.fromEntries(
    PLAN_CAVEATS.filter((c) => c !== "last_admin_path").map((c) => [
      c,
      (CAVEAT_WORDS as Readonly<Record<string, string>>)[c] ??
        (PLAN_CAVEAT_WORDS as Readonly<Record<string, string>>)[c],
    ]),
  ),
  last_admin: `This plan affects every verified administrator in account ${SLOT}.`,
  refusal: Object.fromEntries(
    PLAN_REFUSALS.map((r) => [
      r,
      (REFUSAL_WORDS as Readonly<Record<string, string>>)[r] ??
        (PLAN_REFUSAL_WORDS as Readonly<Record<string, string>>)[r],
    ]),
  ),
  keeper: Object.fromEntries(
    KEEPER_TASK_CODES.map((c) => [
      c,
      {
        with: KEEPER_TASK_TEMPLATES[c](SLOT),
        without: KEEPER_TASK_TEMPLATES[c](null),
      },
    ]),
  ),
};

// Each managed order template with its actions in Defend's words.
const TEMPLATE_WORDS = MANAGED_TEMPLATES.map((t) => ({
  ...t,
  actions: t.actions.map((a) => {
    const { name, does } = actionWords(a as (typeof PLAN_ACTION_IDS)[number]);
    return { name, does };
  }),
}));

/** The version 2 page script with the kernel's words and seal list in it. */
// the enrolment page's own words, from the key-class words table.
const ENROL_WORDS = {
  passkey_shape: FIRST_SIGNATURE_WORDS.passkey_shape,
  passkey_uncheckable: FIRST_SIGNATURE_WORDS.passkey_uncheckable,
  passkey_missing_key: FIRST_SIGNATURE_WORDS.passkey_missing_key,
  first_action: FIRST_SIGNATURE_WORDS.action,
  first_lede: FIRST_SIGNATURE_WORDS.lede,
  sign_unproven: FIRST_SIGNATURE_WORDS.sign_unproven,
  draft: FIRST_SIGNATURE_WORDS.draft,
  spare_button: SPARE_BUTTON,
  spare_trap: SPARE_TRAP,
  not_proven: NOT_PROVEN,
  name: PASSKEY_NAME_PREFIX,
};

// Embedded as a self-contained function in the standalone page. Its own renderer must cover the
// reader's entire vocabulary, including short names for linked actors.
function signerTarget(
  kind: (typeof AWS_TARGET_TYPES)[number] | (typeof K8S_KINDS)[number],
  t: DefendTarget,
  account: string | null,
  quote: (s: string) => string,
  last: (s: string) => string,
): string {
  const where = account === null || account === "" ? "" : ` in ${account}`;
  const region = account === null ? "" : `${where} (${String(t.region)})`;
  switch (kind) {
    case "Node":
    case "Pod":
    case "CronJob": {
      const cluster = account === null ? "" : ` on cluster ${quote(last(String(t.cluster_arn)))}${where}`;
      const name = quote(String(t.name));
      if (kind === "Node") return `node ${name}${cluster}`;
      return `${kind === "Pod" ? "pod" : "cron job"} ${quote(String(t.namespace))}/${name}${cluster}`;
    }
    case "iam.role":
      return `role ${quote(last(String(t.arn)))}${where}`;
    case "iam.user":
      return `user ${quote(last(String(t.arn)))}${where}`;
    case "iam.access_key": {
      const key = `key ending ${String(t.key_id).slice(-4)}`;
      return account === null ? key : `access ${key} of user ${quote(last(String(t.arn)))}${where}`;
    }
    case "ec2.instance":
      return `instance ${String(t.instance_id)}${region}`;
    case "s3.bucket":
      return `bucket ${quote(String(t.bucket))}${where}`;
    case "eks.access_entry": {
      const entry = `access entry of ${quote(last(String(t.principal_arn)))}`;
      return account === null ? entry : `${entry} on cluster ${quote(String(t.cluster))}${region}`;
    }
    case "ecs.task": {
      const task = `ECS task ${last(String(t.arn))}`;
      return account === null ? task : `${task} on cluster ${quote(String(t.arn).split("/")[1] ?? "")}${region}`;
    }
    case "wafv2.ipset": {
      const address = `address ${String(t.address)}`;
      return account === null ? address : `${address} in WAF IP set ${String(t.ipset_id)}${region}`;
    }
    case "ec2.snapshot":
      return `EBS snapshot ${String(t.snapshot_id)}${region}`;
    case "ec2.image":
      return `AMI ${String(t.image_id)}${region}`;
    case "elbv2.listener": {
      const listener = `listener ${last(String(t.arn))}`;
      return account === null
        ? listener
        : `${listener} on load balancer ${quote(String(t.arn).split("/")[2] ?? "")}${region}`;
    }
    default:
      throw new Error(`Unknown Defend target: ${kind satisfies never}`);
  }
}

/**
 * The plan's two renderers in the page's own JavaScript: planWords() line for line (the words signed) and planBlocks()
 * (the reading layer drawn beside them). It runs where `PLAN`, `el`, `own`, `utcMs` and `accountOfTarget` are in scope: in
 * the signer's v2 script, and in the demo's warrant page, which reads the same plan the same way.
 */
export const PLAN_WORDS_JS = String.raw`  // planWords(), line for line (src/defend/plan-words.ts). plan-page.test.ts holds the two renderers equal.
  function qName(raw) {
    var points = Array.from(raw);
    var long = points.length > 48;
    var shown = (long ? points.slice(0, 47) : points).map(function (ch) {
      var cp = ch.codePointAt(0);
      if (cp >= 0x21 && cp <= 0x7e) return ch;
      var h = cp.toString(16).toUpperCase();
      while (h.length < 4) h = '0' + h;
      return '⟦U+' + h + '⟧';
    }).join('');
    if (/[A-Za-z0-9-]\.[A-Za-z]{2,}/.test(shown)) shown = shown.split('.').join('[.]');
    return long ? '‹' + shown + '…›(' + points.length + ' chars)' : '‹' + shown + '›';
  }
  function lastSeg(s) { return s.slice(s.lastIndexOf('/') + 1); }
  function arnAcct(a) { return a.split(':')[4] || ''; }
  // accountWords() (src/console/plan/words.ts), with one difference: the console draws a name it chose as "alias
  // (4444…6666)", and this page draws it with the whole 12-digit id, the one thing the signature names. A name is the
  // console's, never signed, and the console is what a hostile script would write it in.
  function aliasOf(id, aliases) {
    var a = aliases && Object.prototype.hasOwnProperty.call(aliases, id) ? aliases[id] : '';
    return typeof a === 'string' ? a : '';
  }
  function accountWordsOf(id, aliases) {
    var a = aliasOf(id, aliases);
    return a !== '' ? a + ' (' + id + ')' : id;
  }
  // The words signed name each account by its id; the reading layer passes shown, the account as it reads it.
  var renderTarget = (${signerTarget.toString()});
  function targetWordsOf(t, shown) {
    return renderTarget(t.cloud === 'k8s' ? t.kind : t.type, t, shown === undefined ? accountOfTarget(t) : shown, qName, lastSeg);
  }
  function slot(tpl, v) { return tpl.split(PLAN.slot).join(v); }
  function taskWordsOf(t) {
    var w = PLAN.keeper[t.code];
    return own(t, 'target') ? slot(w['with'], targetWordsOf(t.target)) : w.without;
  }
  function caveatWordsOf(c, t, shown) {
    return c === 'last_admin_path' ? slot(PLAN.last_admin, shown === undefined ? accountOfTarget(t) : shown) : PLAN.caveat[c];
  }
  function pluralOf(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
  function clockOf(iso) { return iso.slice(11, 16) + ' UTC'; }
  function boxOf(s) {
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    if (h > 0 && m > 0) return h + ' h ' + m + ' min';
    return h > 0 ? h + ' h' : m + ' min';
  }
  function cutoffPolicy(s) {
    var step = s.binding.forward.find(function (f) { return f.op === 'write_role_fence' || f.op === 'write_user_fence'; });
    return step && typeof step.params.PolicyArn === 'string' ? slot(PLAN.cutoff_policy, step.params.PolicyArn) : null;
  }
  function stepLinesOf(s, planCreated) {
    var w = PLAN.action[s.act];
    var why = s.stage === 'secure' ? ' (closes a path they used)' : '';
    var cls = s['class'] === 'critical' ? ', critical' : '';
    var out = [s.n + '. ' + w.name + why + ': ' + targetWordsOf(s.target) + ', for ' + boxOf(s.time_box_s) + cls + '. ' + w.does];
    var sub = function (t) { out.push('(' + s.n + ') ' + t); };
    var policy = cutoffPolicy(s);
    if (policy !== null) sub(policy);
    var f = s.facts;
    if (own(f, 'created')) {
      var mins = Math.floor((utcMs(planCreated) - utcMs(f.created.at)) / 60000);
      sub('Created ' + (mins < 1 ? 'under a minute' : mins + ' min') + ' ago by ' + f.created.by + '.');
    }
    if (own(f, 'look_alike_of')) sub('Its name looks like ' + qName(lastSeg(f.look_alike_of)) + ' in ' + arnAcct(f.look_alike_of) + ': compare the full name before you sign.');
    if (s.entry === 'linked') sub('Linked by behaviour, not by lineage: confirm.');
    if (s.act === 'aws.iam.role.fence' && own(f, 'consumers')) {
      sub(PLAN.cutoff_workload);
    }
    if (s.act === 'aws.iam.role.perimeter' && own(f, 'outside_use')) {
      sub('This role was used from ' + pluralOf(f.outside_use.addresses, 'address', 'addresses') + ' outside your network in the last 30 days, most recently at ' + f.outside_use.last_at + '; whoever calls from there, such as a CI runner or a partner, loses AWS access while the perimeter lasts.');
    }
    s.caveats.forEach(function (c) { sub(caveatWordsOf(c, s.target)); });
    if (s.effective === 'partial') sub('This step takes effect only in part.');
    if (s.dry_run.outcome === 'already') sub('The dry run found it already in place.');
    if (own(s.dry_run, 'code')) sub('The dry run says it would fail: ' + PLAN.refusal[s.dry_run.code]);
    sub('Undo: ' + w.undo);
    return out;
  }
  function planWordsOf(b) {
    var now = b.steps.filter(function (s) { return s.tranche === 'now'; });
    var held = b.steps.filter(function (s) { return s.tranche === 'held'; });
    var lines = function (xs) { var o = []; xs.forEach(function (s) { o = o.concat(stepLinesOf(s, b.created)); }); return o; };
    var out = ['Response plan for case ' + b.case_id.slice(0, 12) + ': ' + pluralOf(b.steps.length, 'step', 'steps') + ', ' + now.length + ' now and ' + held.length + ' held.'];
    if (b.drill) out.push('Drill: nothing will be changed.');
    out.push('Sign by ' + clockOf(b.expires_at) + ' on ' + b.expires_at.slice(0, 10) + '.');
    if (now.length > 0) out = out.concat(['Now, when you sign:'], lines(now));
    if (held.length > 0) out = out.concat([PLAN.held_preview], lines(held));
    var f = b.follow;
    if (f !== null) {
      var acts = f.acts.map(function (a) { return PLAN.action[a].name; }).join(', ');
      var src = f.sources;
      out.push('Follow until ' + clockOf(f.until) + ': up to ' + pluralOf(f.max_targets, 'new thing', 'new things') + ' these sources create ' + (f.max_targets === 1 ? 'is' : 'are') + ' contained as they appear (' + acts + '), from ' + pluralOf(src.access_key_ids.length, 'access key', 'access keys') + ', ' + pluralOf(src.principal_arns.length, 'principal', 'principals') + ' and ' + pluralOf(src.issuer_role_arns.length, 'issuer role', 'issuer roles') + '.');
    }
    if (b.keeper_tasks.length > 0) out = out.concat(['You do these yourself:'], b.keeper_tasks.map(function (t) { return '- ' + taskWordsOf(t); }));
    return out;
  }
  // planBlocks() (src/console/plan/words.ts), field for field: the reading layer drawn beside the exact words. Each
  // actor is named by a handle resolved from the plan's own steps, never by its id; plan-page.test.ts holds the two equal.
  function shownWords(t) { PLAN.swaps.forEach(function (p) { t = t.split(p[0]).join(p[1]); }); return t; }
  var HANDLE_ORDER = ['iam.access_key', 'iam.user', 'iam.role', 'ec2.instance'];
  function handleRank(t) { var i = t.cloud === 'aws' ? HANDLE_ORDER.indexOf(String(t.type)) : -1; return i < 0 ? HANDLE_ORDER.length : i; }
  function isKeyTarget(t) { return t.cloud === 'aws' && t.type === 'iam.access_key'; }
  function targetHandleOf(t) {
    return renderTarget(t.cloud === 'k8s' ? t.kind : t.type, t, null, qName, lastSeg);
  }
  function isOrigin(s) { return isKeyTarget(s.target) && !own(s.facts, 'created') && s.entry === 'lineage'; }
  function actorHandleOf(steps, id) {
    var mine = steps.filter(function (s) { return s.actor_ids.indexOf(id) >= 0; });
    var best = mine.slice().sort(function (a, b) { return handleRank(a.target) - handleRank(b.target); })[0];
    if (best === undefined) return 'an actor outside this plan';
    if (isOrigin(best)) return 'the leaked key';
    return targetHandleOf(best.target);
  }
  function listed(xs) { return xs.length < 2 ? (xs[0] || '') : xs.slice(0, -1).join(', ') + ' and ' + xs[xs.length - 1]; }
  function onceEach(xs) { return xs.filter(function (x, i) { return xs.indexOf(x) === i; }); }
  function useOf(b, s) {
    var f = s.facts;
    var use = function (text, tone, from) { return { line: { text: text, tone: tone }, from: from }; };
    if (own(f, 'created')) {
      var mins = Math.floor((utcMs(b.created) - utcMs(f.created.at)) / 60000);
      return use('Made ' + (mins < 1 ? 'under a minute' : mins + ' min') + ' ago by ' + actorHandleOf(b.steps, f.created.by), 'plain', 'created');
    }
    if (own(f, 'consumers')) {
      return use('In use by ' + listed(onceEach(f.consumers.kinds.map(function (k) { return PLAN.consumers[k]; }))) + '. After release they need a restart', 'amber', 'consumers');
    }
    if (own(f, 'outside_use')) {
      var last = f.outside_use.last_at;
      return use('Used from ' + pluralOf(f.outside_use.addresses, 'address', 'addresses') + ' outside your network in the last 30 days, last at ' + last.slice(0, 10) + ' ' + clockOf(last), 'amber', 'outside_use');
    }
    if (s.caveats.indexOf('role_used_last_hour') >= 0) return use('Used in the last hour', 'amber', 'role_used_last_hour');
    if (s.caveats.indexOf('workload_sessions_fail') >= 0) return use('Workloads use this target', 'amber', 'workload_sessions_fail');
    return use('Recent use not read', 'muted', null);
  }
  function stepBlockOf(b, s, aliases) {
    var w = PLAN.action[s.act];
    var notes = [];
    var use = useOf(b, s);
    var policy = cutoffPolicy(s);
    if (policy !== null) notes.push(policy);
    var f = s.facts;
    var shown = accountWordsOf(accountOfTarget(s.target), aliases);
    if (own(f, 'look_alike_of')) notes.push('Its name looks like ' + qName(lastSeg(f.look_alike_of)) + ' in ' + accountWordsOf(arnAcct(f.look_alike_of), aliases) + ': compare the full name before you sign.');
    if (s.entry === 'linked') notes.push(shownWords('Linked by behaviour, not by lineage: confirm.'));
    if (s.act === 'aws.iam.role.fence' && own(f, 'consumers') && use.from !== 'consumers') {
      notes.push(PLAN.cutoff_workload);
    }
    s.caveats.forEach(function (c) { if (c !== use.from) notes.push(shownWords(caveatWordsOf(c, s.target, shown))); });
    if (s.effective === 'partial') notes.push('This step takes effect only in part.');
    if (s.dry_run.outcome === 'already') notes.push('The dry run found it already in place.');
    if (own(s.dry_run, 'code')) notes.push(shownWords('The dry run says it would fail: ' + PLAN.refusal[s.dry_run.code]));
    return {
      n: s.n, verb: shownWords(w.name), secure: s.stage === 'secure', target: targetWordsOf(s.target, shown), held: s.tranche === 'held',
      critical: s['class'] === 'critical', does: shownWords(w.does), impact: PLAN.impact[s.act], use: use.line,
      self_undo: PLAN.not_self_undone.indexOf(s.act) < 0, notes: notes, box: boxOf(s.time_box_s), undo: shownWords(w.undo)
    };
  }
  function endsOf(steps) {
    var back = steps.filter(function (s) { return PLAN.not_self_undone.indexOf(s.act) < 0; }).map(function (s) { return s.time_box_s; });
    if (back.length === 0) return '';
    var first = boxOf(Math.min.apply(null, back));
    var last = boxOf(Math.max.apply(null, back));
    var what = back.length === steps.length
      ? (steps.length === 1 ? 'It' : 'Each step')
      : (back.length === 1 ? 'The other step' : 'Every other step');
    return first === last ? what + ' undoes itself after ' + first + '.' : what + ' undoes itself: the first after ' + first + ', the last after ' + last + '.';
  }
  function notUndoneWords(ns) { return 'Not undone automatically: ' + (ns.length === 1 ? 'step' : 'steps') + ' ' + listed(ns.map(String)) + '.'; }
  // decisionOf() (src/console/plan/words.ts) without the one paragraph only the case page draws.
  function decisionOf(b, blocks, aliases) {
    var steps = b.steps;
    var idsOf = function (xs) { return onceEach(xs.map(function (s) { return accountOfTarget(s.target); })); };
    var named = function (xs) { return listed(idsOf(xs).map(function (id) { return accountWordsOf(id, aliases); })); };
    var now = steps.filter(function (s) { return s.tranche === 'now'; });
    var held = steps.length - now.length;
    var waits = (held === 1 ? 'waits' : 'wait') + ' for one more check.';
    var when = now.length === 0
      ? 'Nothing runs at once. ' + pluralOf(held, 'step', 'steps') + ' ' + waits
      : pluralOf(now.length, 'step runs', 'steps run') + ' at once in ' + named(now) + '.' + (held === 0 ? '' : ' ' + held + ' more ' + waits);
    var shared = idsOf(steps);
    var rank = function (x) { return x.critical ? 0 : (x.use.tone === 'muted' ? 2 : 1); };
    var stops = blocks.slice().sort(function (x, y) { return rank(x) - rank(y) || x.n - y.n; }).slice(0, 4).map(function (x) {
      var s = steps.filter(function (y) { return y.n === x.n; })[0];
      // One account is named once, in the row above; with more than one, each target names its own.
      return { n: x.n, target: shared.length === 1 ? targetWordsOf(s.target, '') : x.target, impact: x.impact, use: x.use };
    });
    var last = steps.filter(function (s) { return s.caveats.indexOf('last_admin_path') >= 0; });
    var stopped = steps.filter(function (s) { return PLAN.stops_identity.indexOf(s.act) >= 0; });
    var fill = function (text, xs) { return text.split('{accounts}').join(named(xs)); };
    var keys = steps.some(function (s) { return s.act === 'aws.iam.access_key.deactivate'; });
    var admin = last.length > 0
      ? { state: 'found', text: fill(PLAN.admin.found, last) }
      : (stopped.length > 0
        ? { state: 'not_confirmed', text: fill(PLAN.admin.not_confirmed, stopped) }
        : { state: 'checked', text: PLAN.admin.checked + (keys ? ' ' + PLAN.admin.keys : '') });
    return {
      when: when, stops: stops, more: steps.length - stops.length, admin: admin, ends: endsOf(steps),
      not_self_undone: steps.filter(function (s) { return PLAN.not_self_undone.indexOf(s.act) >= 0; }).map(function (s) { return s.n; })
    };
  }
  // The console's decision card (src/console/pages/plan.ts decisionHtml), drawn from this plan's own body.
  // el makes an element; write puts a text with quoted names into one. Each page that carries this has its own.
  function decisionCard(d, write) {
    var card = el('section', 'decision-card');
    var dl = el('dl', 'card');
    var row = function (term) {
      var pair = el('div', null);
      pair.appendChild(el('dt', null, term));
      var dd = el('dd', null);
      pair.appendChild(dd);
      dl.appendChild(pair);
      return dd;
    };
    if (d.admin.state === 'found') card.appendChild(write(el('p', 'flash error admin found'), d.admin.text));
    row(PLAN.card.when).appendChild(write(el('p', null), d.when));
    var stops = row(PLAN.card.stops);
    var ul = el('ul', 'stops');
    d.stops.forEach(function (x) {
      var li = el('li', null);
      li.appendChild(write(el('b', null), x.target));
      li.appendChild(el('p', 'impact', x.impact));
      li.appendChild(write(el('p', 'use ' + x.use.tone), x.use.text));
      ul.appendChild(li);
    });
    stops.appendChild(ul);
    if (d.more > 0) stops.appendChild(el('p', 'more', d.more + PLAN.card.more));
    if (d.admin.state !== 'found') row(PLAN.card.admin).appendChild(write(el('p', 'admin ' + d.admin.state), d.admin.text));
    var ends = [d.ends, d.not_self_undone.length === 0 ? '' : notUndoneWords(d.not_self_undone)].filter(function (x) { return x !== ''; });
    row(PLAN.card.ends).appendChild(el('p', null, ends.join(' ')));
    card.appendChild(dl);
    return card;
  }
  // What a step costs, how its target was used and when it ends, then how it works behind one fold.
  function stepCost(body, b, write) {
    body.appendChild(el('p', 'impact', b.impact));
    body.appendChild(write(el('p', 'use ' + b.use.tone), b.use.text));
    body.appendChild(el('p', 'note ends', b.self_undo ? 'Undoes itself after ' + b.box + '.' : PLAN.card.stays));
  }
  function stepHow(b) {
    var how = el('details', 'step-more');
    how.appendChild(el('summary', null, PLAN.card.technical));
    how.appendChild(el('p', 'note does', b.does));
    how.appendChild(el('p', 'note undo', 'Undo: ' + b.undo));
    return how;
  }
  function followFromOf(src) {
    var users = src.principal_arns.filter(function (a) { return a.indexOf(':user/') >= 0; }).length;
    var parts = [
      [src.access_key_ids.length, 'key', 'keys'],
      [users, 'user', 'users'],
      [src.principal_arns.length - users, 'role', 'roles'],
      [src.issuer_role_arns.length, 'role that created others', 'roles that created others']
    ];
    var said = parts.filter(function (p) { return p[0] > 0; }).map(function (p) { return pluralOf(p[0], p[1], p[2]); });
    if (said.length === 0) return null;
    return 'It follows ' + listed(said) + '.';
  }
  function planBlocksOf(b, aliases) {
    var now = b.steps.filter(function (s) { return s.tranche === 'now'; });
    var held = b.steps.filter(function (s) { return s.tranche === 'held'; });
    // What the one signature does, plainly: every step it starts, now, each with its own undo (planBlocks' counts).
    var total = b.steps.length;
    var counts = held.length === 0
      ? (total === 1
        ? 'Signing runs this plan\'s one step now; it can be undone.'
        : 'Signing runs all ' + total + ' steps of this plan now, each one undoable.')
      : 'Signing runs ' + now.length + ' of this plan\'s ' + total + ' steps now, each one undoable; ' + held.length + ' ' + (held.length === 1 ? 'waits' : 'wait') + ' for one more check.';
    var f = b.follow;
    var origin = b.steps.some(isOrigin) ? 'the leaked key' : 'the attacker';
    // every account the blocks name by a console-chosen name, once, with its id, for the line that says they are not signed.
    var named = [];
    var nameAccount = function (id) {
      var a = aliasOf(id, aliases);
      if (a !== '' && !named.some(function (n) { return n.id === id; })) named.push({ name: a, id: id });
    };
    now.concat(held).forEach(function (s) {
      nameAccount(accountOfTarget(s.target));
      if (own(s.facts, 'look_alike_of')) nameAccount(arnAcct(s.facts.look_alike_of));
    });
    var blocks = now.concat(held).map(function (s) { return stepBlockOf(b, s, aliases); });
    return {
      decision: decisionOf(b, blocks, aliases),
      counts: counts,
      named: named,
      steps: blocks,
      follow: f === null ? null : 'After you sign, anything new ' + origin + ' or what it created makes is contained as it appears (up to ' + pluralOf(f.max_targets, 'thing', 'things') + ', until ' + clockOf(f.until) + ').',
      follow_from: f === null ? null : followFromOf(f.sources),
      tasks: b.keeper_tasks.map(function (t) { return shownWords(taskWordsOf(t)); })
    };
  }
`;

export { STATEMENT_LINES_JS };

export const SIGNER_V2_JS = SIGNER_V2_JS_TEMPLATE.replace("__PLAN_WORDS_JS__", () => PLAN_WORDS_JS)
  .replace("__STATEMENT_LINES_JS__", () => STATEMENT_LINES_JS)
  .replaceAll("__PROOF_RECORD_NOTE__", () => scriptJson(PROOF_RECORD_NOTE))
  .replace("__WARRANT_DATA__", () => scriptJson(WARRANT_DATA))
  .replace("__DECOMMISSION_WINDOW__", () => decommissionWindow.toString())
  .replace("__REMOVAL_STACK_ROW__", () => removalStackRow.toString())
  .replace("__MEASURED_MODELS__", () => scriptJson(MEASURED_MODELS))
  .replace("__MEASUREMENT_LABEL__", () => measurementLabel.toString())
  .replace("__MODEL_APPROVAL_LINES__", () => modelApprovalLines.toString())
  .replace("__MODEL_TARGET_READER__", () => modelTargetReader.toString())
  .replace("__MODEL_TARGET_CONTENT__", () => modelTargetContent.toString())
  .replace("__MANAGED_TEMPLATES__", () => scriptJson(TEMPLATE_WORDS))
  .replace("__SEAL_WORDS__", () => scriptJson(SEAL_WORDS))
  .replace("__ENROL_WORDS__", () => scriptJson(ENROL_WORDS))
  .replace("__DEFEND_DATA__", () => scriptJson(DEFEND_DATA))
  .replace("__PLAN_DATA__", () => scriptJson(PLAN_DATA));

// The kit's one-colour mark: in the masthead in the text's own colour, and beside a signed record in brass (CSS colours
// it; the markup carries no colour).
const MARK =
  '<path d="M2.335 44A32 32 0 1 1 61.665 44H59.495A30 30 0 1 0 4.505 44Z M3.733 47A32 32 0 0 0 60.267 47H57.981A30 30 0 0 1 6.019 47Z M6.702 44A28 28 0 1 1 57.298 44Z M21 44V21A14.6 14.6 0 0 1 43 21V44Z M8.357 47A28 28 0 0 0 55.643 47Z"/>';
const SEAL_MARK = `<svg class="seal-mark" id="signer-seal-mark" viewBox="0 0 64 64" width="32" height="32" aria-hidden="true" focusable="false" hidden>${MARK}</svg>`;

// The one shell every signer page is drawn in: the console's look under this page's nonce, and a masthead that names
// this host, so a person can tell the two apart.
function signerShell(
  input: { nonce: string; title: string; signingHostname: string; instanceId?: string },
  main: string,
): string {
  const install =
    input.instanceId === undefined ? "" : `<span class="install">Install ${escHtml(input.instanceId)}</span>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="dark">${themeHead(input.nonce)}<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="strict-origin"><title>${escHtml(input.title)} · Warden AI signer</title>${FAVICON_LINK}<style nonce="${input.nonce}">${SIGNER_CSS}</style></head><body><header class="top"><span class="brand"><svg viewBox="0 0 64 64" width="24" height="24" aria-hidden="true" focusable="false">${MARK}</svg>Warden signer</span>${install}<span class="who">${escHtml(input.signingHostname)}</span>${THEME_TOGGLE_HTML}</header>${main}</body></html>`;
}

/** An address on the signing host that signs nothing: the signer's own shell, no form, and no script but the theme. */
export function signerNotFoundPage(input: { nonce: string; consoleOrigin: string; signingHostname: string }): string {
  const title = "Nothing to sign here";
  return signerShell(
    { nonce: input.nonce, title, signingHostname: input.signingHostname },
    `<main id="signer"><section class="decision"><h1>${title}</h1><p class="guide">This address does not open a signing page. Open the change in the console and choose Review and sign.</p><p class="back"><a class="button" href="${escHtml(input.consoleOrigin)}/">Back to the console</a></p></section></main>`,
  );
}

export function signerPage(input: SignerPageInput): string {
  const title = TITLE[input.page];
  return signerShell(
    { nonce: input.nonce, title, signingHostname: input.signingHostname, instanceId: input.instanceId },
    `<main id="signer" data-page="${input.page}" data-console-origin="${escHtml(input.consoleOrigin)}" data-instance="${escHtml(input.instanceId)}"${input.installSha256 === undefined ? "" : ` data-install="${escHtml(input.installSha256)}"`}${input.defendHeartbeat === null || input.defendHeartbeat === undefined ? "" : ` data-defend-heartbeat="${escHtml(input.defendHeartbeat)}"`}><h1 id="signer-title">${escHtml(title)}</h1><p class="lede" id="signer-lede" role="status">This page needs JavaScript: it reads the decision from its own link and asks your passkey to sign it.</p>${SEAL_MARK}</main><script nonce="${input.nonce}">${input.page === "warrant" || input.page === "enrol" ? SIGNER_V2_JS : SIGNER_JS}</script>`,
  );
}
