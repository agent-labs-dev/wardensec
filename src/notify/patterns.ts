// The never-post pattern lists, in one place. Nothing here is built from a record, a config value or a model's output:
// these are the shapes our code refuses to send, and the shapes are ours.

const BASE58 = "[1-9A-HJ-NP-Za-km-z]";

// A command that changes an estate. A notification is a doorbell; it never carries a door's key, and a reader who
// pastes a command from a message must never be able to paste one that writes.
export const MUTATING: readonly RegExp[] = Object.freeze([
  /\baws\s+[a-z0-9-]+\s+(?:delete|put|update|create|attach|detach|modify|remove|revoke|terminate|stop|disable|enable)[a-z0-9-]*/i,
  /\bkubectl\s+(?:delete|apply|patch|edit|exec|replace|scale|cp)\b/i,
  /\bterraform\s+(?:apply|destroy)\b/i,
  /\bcurl\b[^\n]*-X\s*(?:POST|PUT|DELETE|PATCH)/i,
  /\brm\s+-rf\b/i,
  /\bhelm\s+(?:install|upgrade|uninstall|delete)\b/i,
]);

// A model's reasoning leaking into a sentence a person reads as ours.
export const MODEL_REASONING_PATTERNS: readonly RegExp[] = Object.freeze([
  /<\/?think(?:ing)?>/i,
  /&lt;\/?think(?:ing)?&gt;/i,
  /\b(?:chain of thought|reasoning:|thought:|let me think)/i,
]);

// A finding or suppression id cut short: an id that names nothing whole invites a reader to guess the rest. Global, so
// read them with matchAll (which copies the regex) and never with test().
export const TRUNCATED_FINDING_ID = new RegExp(`(?<![A-Za-z0-9/])f/${BASE58}{1,9}(?!${BASE58})`, "g");
export const TRUNCATED_SUPPRESSION_ID = /(?<![A-Za-z0-9-])S-[0-9]{1,3}(?![0-9])/g;
export const TRUNCATED_IDS: readonly RegExp[] = Object.freeze([TRUNCATED_FINDING_ID, TRUNCATED_SUPPRESSION_ID]);

// Any URL in free text. Each one must be a link the sender itself admitted (FOREIGN_LINK otherwise).
export const URL_IN_TEXT = /https?:\/\/[^\s<>)"'|\\]+/g;

// eid = "e/" + 12 base58 (model/evidence.ts). Whole or truncated, it is evidence in a message.
export const EVIDENCE_REF = /(?<![A-Za-z0-9/])e\/[1-9A-HJ-NP-Za-km-z]{4,}/g;

// A keyed hash or any long hex run: what a fingerprint, a digest of a secret or a smuggled key looks like.
export const HEX_RUN = /(?<![0-9a-f])[0-9a-f]{32,}(?![0-9a-f])/i;

// Twelve digits in a row: an account number until proven otherwise.
export const ACCOUNT_NUMBER = /[0-9]{12}/g;

// A chat tool's control sequence (a user, channel or broadcast reference), raw or entity-escaped.
export const CHAT_CONTROL = /<[@!#]|&lt;[@!#]/;

// A mention that pages people: a message from this product never addresses anybody by handle.
export const MENTION = /(?<![\w.:/])@(?:channel|here|everyone|[A-Za-z][\w.-]*)/;

// ---- Mail (the narrowed mail rule) ----

// A mail that asks its reader to act: follow a link, reply, approve or hand over a secret. Warden's own mail never
// asks for anything (the fixed rule at its foot says so), so a body that does is not ours to send. The rule's own
// sentence ("never asks you to approve anything") matches none of these.
export const MAIL_ASKS: readonly RegExp[] = Object.freeze([
  /\b(?:click|tap|follow|open)\s+(?:here|the link|this link|the button|below)\b/i,
  /\b(?:reply|respond)\s+(?:to this|with)\b/i,
  /\b(?:approve|authori[sz]e)\s+(?:this|it|the request|now)\b/i,
  /\benter\s+your\s+(?:password|passkey|pin|code|credentials)\b/i,
  /\b(?:verify|confirm|update)\s+your\s+(?:account|password|identity|details|payment)\b/i,
]);

// Words to type: only the confirmation mail, sent right after a keeper signs a critical act, may ask for them.
export const CONFIRM_WORDS_ASK = /\btype:\s+[a-z]{1,12}(?:\s+[a-z]{1,12}){3}\b/;
