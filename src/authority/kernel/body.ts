// The signed body's header, its link and its window.
//
// Every authority body opens with the same header. It says what domain the text belongs to (`ctx`), what it does
// (`kind`), where it is valid (instance, hub account, generation, epoch and epoch root), how it joins the accepted
// chain (`link`), when it was drafted (`created`, `sign_by`), who drafted it (`actor`), a nonce, and a note for people.
// Because all of that is inside the signed text, a signature is valid for one kind, in one install, generation and
// epoch, at one place in the chain, inside one window of time.
//
// The link has three forms:
// - `prev` names the exact last accepted record. Every kind whose class can add power links this way, so what the
//   keeper read is exactly what applies.
// - `anchor` names any accepted record the signer saw. Only restraint, stand-down and countermand classes float: they
//   only remove power or restore what a quorum already granted, so landing late or reordered is safe, and a veto
//   cannot be starved by losing a race.
// - `null` is genesis alone.
//
// The checks here are the start of the per-record order in 3.3: strict body, `ctx`, the header schema,
// `foreign_instance`, `foreign_account`, `wrong_generation`, `wrong_epoch`, the link (`bad_prev`, `bad_anchor`,
// `link_kind_mismatch`), `outside_window`. The fold (kernel/fold.ts) runs them in that order and goes on to the rest.
// Each refusal is a fixed word. A schema refusal also names the header field, which is a name from our own list,
// never input text.

import { hasHiddenChar, parseCanonical } from "./canon.js";
import { type AwsInstant, parseUtcSeconds } from "./clock.js";
import type { Json } from "./strictjson.js";

export const AUTHORITY_CTX = "wardensec.authority.v2";

// The closed list of kinds.
export const AUTHORITY_KINDS = Object.freeze([
  "genesis",
  "keeper.invite",
  "keeper.accept",
  "keeper.confirm",
  "keeper.remove",
  "credential.add",
  "credential.revoke",
  "credential.freeze",
  "quorum.set",
  "trust.restrict",
  "recovery.set",
  "witness.bind",
  "release.adopt",
  "people.set",
  "policy.change",
  "suppress",
  "accept_class",
  "pass.extend",
  "secret.stage",
  "defend.enable",
  "defend.disable",
  "defend.pause",
  "defend.resume",
  "defend.settings",
  "defend.order",
  "defend.order_end",
  "defend.order_review",
  "license.install",
  "approve",
  "withdraw",
  "veto",
  "countermand",
  "revoke",
  "regenesis",
  // Resilience: the Witness, Embers, clusters and the run chain.
  "witness.change",
  "witness.channels",
  "witness.ack",
  "witness.test",
  "ember.drill",
  "ember.except",
  "cluster.enrol",
  "cluster.rekey",
  "cluster.unenrol",
  "chain.acknowledge",
  // Distribution: signed install parameters and the signed uninstall.
  "install.params",
  "install.decommission",
  // Intelligence: a keeper teaches the baseline one value it kept from learning.
  "baseline.accept",
  // Cases: the only ways a keeper ends or lowers an attack case.
  "case.close",
  "case.downgrade",
  // Proof: a run's order, its seal and publication, and the two ways to take them back (kinds/proof.ts).
  "proof.order",
  "proof.seal",
  "proof.publish",
  "proof.end",
  "proof.withdraw",
] as const);

export type AuthorityKind = (typeof AUTHORITY_KINDS)[number];

const KIND_SET: ReadonlySet<string> = new Set(AUTHORITY_KINDS);

export function isAuthorityKind(v: unknown): v is AuthorityKind {
  return typeof v === "string" && KIND_SET.has(v);
}

// The classes. Floors, locks and quorum live in kernel/classes.ts; this file needs only which classes float.
export const AUTHORITY_CLASSES = Object.freeze([
  "restraint",
  "standdown",
  "loud",
  "quiet.narrow",
  "quiet",
  "access",
  "root",
  "defend",
  "countermand",
] as const);

export type AuthorityClass = (typeof AUTHORITY_CLASSES)[number];

// Genesis, regenesis and keeper.accept follow their own rules and have no class.
export type KindClass = AuthorityClass | "special";

// The "Floats" column of the class table.
export const FLOATING_CLASSES: ReadonlySet<AuthorityClass> = new Set<AuthorityClass>([
  "restraint",
  "standdown",
  "countermand",
]);

const EXACT_DERIVED: readonly AuthorityClass[] = ["restraint", "loud", "quiet", "access", "root"];

// Every class each kind can take. Most kinds have one. Where the class depends on the body or its target (an own key
// or another's, a role of `viewer` or `none`, a change toward less action or more, the class of the target or of its
// inverse, a policy key's row), every class it can take is listed, and the fold supplies the one it computed. The
// link a kind must carry follows from its class; see linkKindFor.
export const KIND_CLASSES: Readonly<Record<AuthorityKind, readonly KindClass[]>> = Object.freeze({
  genesis: ["special"],
  "keeper.invite": ["root"],
  "keeper.accept": ["special"],
  "keeper.confirm": ["root"],
  "keeper.remove": ["root"],
  "credential.add": ["root"],
  "credential.revoke": ["restraint", "root"],
  "credential.freeze": ["restraint", "standdown"],
  "quorum.set": ["root"],
  "trust.restrict": ["root"],
  "recovery.set": ["root"],
  "witness.bind": ["root"],
  // Restraint only for an adoption of the release already adopted whose sole change is added fold rules (fold.ts).
  "release.adopt": ["root", "restraint"],
  "people.set": ["access", "restraint"],
  // From POLICY_KEY_TABLE: a row is restraint, loud, quiet, access or root.
  "policy.change": EXACT_DERIVED,
  suppress: ["quiet.narrow", "quiet"],
  accept_class: ["quiet"],
  "pass.extend": ["quiet.narrow", "quiet"],
  "secret.stage": ["access"],
  "defend.enable": ["defend"],
  "defend.disable": ["defend"],
  "defend.pause": ["standdown"],
  "defend.resume": ["defend"],
  // Every change is class defend: for a defender, "less action" is the attacker's direction.
  "defend.settings": ["defend"],
  "defend.order": ["defend"],
  "defend.order_end": ["standdown"],
  // A keeper opened a night watch order's rehearsal report. It grants nothing the order did not, so it waits nothing:
  // it lifts the gate the order's own rehearsal set.
  "defend.order_review": ["loud"],
  "license.install": ["restraint"],
  // The target's class. Only classes with a quorum above one keeper are ever approved.
  approve: ["quiet", "access", "root", "defend"],
  withdraw: ["restraint"],
  veto: ["standdown", "restraint"],
  countermand: ["countermand"],
  // The class of the target's inverse. Stand-downs and countermands have their own reversal (countermand), and a
  // one-finding pass is ended with a restraint revoke.
  revoke: [...EXACT_DERIVED, "defend"],
  regenesis: ["special"],
  "witness.change": ["root"],
  // Loud when the new set keeps every channel and adds only alarm or report channels; root otherwise.
  "witness.channels": ["loud", "root"],
  "witness.ack": ["loud"],
  "witness.test": ["loud"],
  "ember.drill": ["quiet"],
  "ember.except": ["quiet"],
  "cluster.enrol": ["root"],
  "cluster.rekey": ["root"],
  "cluster.unenrol": ["standdown"],
  "chain.acknowledge": ["quiet"],
  // The strongest change's effect, from the named release's params.json: narrows is restraint, louder and neutral loud,
  // quiets quiet, widens root.
  "install.params": ["restraint", "loud", "quiet", "root"],
  "install.decommission": ["root"],
  "baseline.accept": ["quiet"],
  // Quiet: closing or lowering an attack case lowers an alarm.
  "case.close": ["quiet"],
  "case.downgrade": ["quiet"],
  // A run changes what Warden may do in the accounts (it creates what it owns, its attackers act there): defend.
  // A seal grants nothing; a publication lets more people read; ending a run or withdrawing a Proof only takes away.
  "proof.order": ["defend"],
  "proof.seal": ["loud"],
  "proof.publish": ["access"],
  "proof.end": ["restraint"],
  "proof.withdraw": ["restraint"],
});

export type LinkKind = "prev" | "anchor" | "none";

export function linkKindForClass(cls: AuthorityClass): "prev" | "anchor" {
  return FLOATING_CLASSES.has(cls) ? "anchor" : "prev";
}

// The link a body of this kind and class must carry, or null when the kind cannot take that class.
export function linkKindFor(kind: AuthorityKind, cls: KindClass): LinkKind | null {
  if (!isAuthorityKind(kind) || !KIND_CLASSES[kind].includes(cls)) return null;
  if (kind === "genesis") return "none";
  if (cls === "special") return "prev";
  return linkKindForClass(cls);
}

// Every link a body of this kind could carry, whatever its class turns out to be.
export function linkKindsOf(kind: AuthorityKind): readonly LinkKind[] {
  const kinds = new Set<LinkKind>();
  for (const cls of KIND_CLASSES[kind]) {
    const k = linkKindFor(kind, cls);
    if (k !== null) kinds.add(k);
  }
  return [...kinds];
}

// ---------------------------------------------------------------------------------------------------------------
// The header.

export interface LinkTarget {
  readonly seq: number;
  readonly hash: string;
}

export type Link = { readonly prev: LinkTarget } | { readonly anchor: LinkTarget } | null;

export interface BodyHeader {
  readonly ctx: typeof AUTHORITY_CTX;
  readonly kind: AuthorityKind;
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly generation: number;
  readonly epoch: number;
  readonly epoch_root: string | null;
  readonly link: Link;
  readonly created: string;
  readonly sign_by: string;
  readonly actor: string;
  readonly nonce: string;
  readonly note: string;
}

export const HEADER_FIELDS = Object.freeze([
  "ctx",
  "kind",
  "instance_id",
  "hub_account_id",
  "generation",
  "epoch",
  "epoch_root",
  "link",
  "created",
  "sign_by",
  "actor",
  "nonce",
  "note",
] as const satisfies readonly (keyof BodyHeader)[]);

export type HeaderField = (typeof HEADER_FIELDS)[number];

// The largest position a twelve-digit key can name.
export const MAX_SEQ = 999_999_999_999;

export const MAX_GENERATION = 99;
export const MAX_NOTE_CHARS = 200;

const INSTANCE_ID = /^[a-z0-9-]{1,16}$/;
const ACCOUNT_ID = /^\d{12}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
export const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// Unpadded base64url in its one canonical spelling: only the URL-safe alphabet, no `=`, a length a whole number of
// bytes can have, and zero in the bits the last character carries past the last byte. So a value has exactly one
// spelling, and an identifier cannot be respelled into a second one that decodes the same.
export function isBase64Url(s: unknown): s is string {
  if (typeof s !== "string" || !BASE64URL.test(s)) return false;
  const rest = s.length % 4;
  if (rest === 1) return false;
  if (rest === 0) return true;
  const last = ALPHABET.indexOf(s.charAt(s.length - 1));
  return (last & (rest === 2 ? 0x0f : 0x03)) === 0;
}

// Free text: 1 to 200 characters as a person counts them (code points), with no control, format or bidi character
// (hasHiddenChar, the signer's HIDDEN class).
function isNote(v: unknown): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  let chars = 0;
  for (const _ of v) {
    chars += 1;
    if (chars > MAX_NOTE_CHARS) return false;
  }
  return chars >= 1;
}

function isIntIn(v: unknown, lo: number, hi: number): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
}

type JsonObject = { readonly [key: string]: Json };

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function readTarget(v: Json | undefined): LinkTarget | null {
  if (!isObject(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 2 || !Object.hasOwn(v, "seq") || !Object.hasOwn(v, "hash")) return null;
  const { seq, hash } = v;
  if (!isIntIn(seq, 0, MAX_SEQ) || typeof hash !== "string" || !SHA256_HEX.test(hash)) return null;
  return Object.freeze({ seq, hash });
}

// `undefined` when the value is not a link.
function readLink(v: Json | undefined): Link | undefined {
  if (v === null) return null;
  if (!isObject(v)) return undefined;
  const keys = Object.keys(v);
  if (keys.length !== 1) return undefined;
  if (keys[0] === "prev") {
    const prev = readTarget(v.prev);
    return prev === null ? undefined : Object.freeze({ prev });
  }
  if (keys[0] === "anchor") {
    const anchor = readTarget(v.anchor);
    return anchor === null ? undefined : Object.freeze({ anchor });
  }
  return undefined;
}

export type BodyRefusal =
  | "bad_body"
  | "wrong_ctx"
  | "foreign_instance"
  | "foreign_account"
  | "wrong_generation"
  | "wrong_epoch"
  | "bad_prev"
  | "bad_anchor"
  | "link_kind_mismatch"
  | "outside_window";

export type ReadBodyResult =
  | { readonly ok: true; readonly header: BodyHeader; readonly body: JsonObject }
  | { readonly ok: false; readonly reason: "bad_body" | "wrong_ctx"; readonly field?: HeaderField };

function refuse(reason: "bad_body" | "wrong_ctx", field?: HeaderField): ReadBodyResult {
  return field === undefined ? { ok: false, reason } : { ok: false, reason, field };
}

// Reads a stored `body_c14n`: strict and canonical (parseCanonical), an object, the authority `ctx`, then every header
// field in shape. The kind's own fields are left to the kind's rules; the whole body comes back for them, frozen and
// with no prototype.
//
// `ctx` is checked before the other header fields, so a body signed for another domain (a run request, a Defend act)
// is named `wrong_ctx` whatever else it holds.
export function readBody(bodyC14n: string): ReadBodyResult {
  if (typeof bodyC14n !== "string") return refuse("bad_body");
  const parsed = parseCanonical(bodyC14n);
  if (!parsed.ok || !isObject(parsed.value)) return refuse("bad_body");
  const b = parsed.value;
  if (b.ctx !== AUTHORITY_CTX) return refuse("wrong_ctx");
  const { kind, instance_id, hub_account_id, generation, epoch, epoch_root, created, sign_by, actor, nonce, note } = b;
  if (!isAuthorityKind(kind)) return refuse("bad_body", "kind");
  if (typeof instance_id !== "string" || !INSTANCE_ID.test(instance_id)) return refuse("bad_body", "instance_id");
  if (typeof hub_account_id !== "string" || !ACCOUNT_ID.test(hub_account_id)) {
    return refuse("bad_body", "hub_account_id");
  }
  if (!isIntIn(generation, 1, MAX_GENERATION)) return refuse("bad_body", "generation");
  if (!isIntIn(epoch, 1, Number.MAX_SAFE_INTEGER)) return refuse("bad_body", "epoch");
  if (epoch_root !== null && (typeof epoch_root !== "string" || !SHA256_HEX.test(epoch_root))) {
    return refuse("bad_body", "epoch_root");
  }
  const link = Object.hasOwn(b, "link") ? readLink(b.link) : undefined;
  if (link === undefined) return refuse("bad_body", "link");
  if (typeof created !== "string" || parseUtcSeconds(created) === null) return refuse("bad_body", "created");
  if (typeof sign_by !== "string" || parseUtcSeconds(sign_by) === null) return refuse("bad_body", "sign_by");
  if (typeof actor !== "string" || !KEEPER_ID.test(actor)) return refuse("bad_body", "actor");
  // 16 random bytes: 22 characters.
  if (!isBase64Url(nonce) || nonce.length !== 22) return refuse("bad_body", "nonce");
  if (!isNote(note)) return refuse("bad_body", "note");
  const header: BodyHeader = Object.freeze({
    ctx: AUTHORITY_CTX,
    kind,
    instance_id,
    hub_account_id,
    generation,
    epoch,
    epoch_root,
    link,
    created,
    sign_by,
    actor,
    nonce,
    note,
  });
  return { ok: true, header, body: b };
}

// ---------------------------------------------------------------------------------------------------------------
// Where a body is valid.

// What the fold expects at this position: the install facts from genesis and the current epoch. For genesis itself,
// the reader's install facts with epoch 1 and no epoch root.
export interface Placement {
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly generation: number;
  readonly epoch: number;
  readonly epoch_root: string | null;
}

export function checkPlacement(
  header: BodyHeader,
  expect: Placement,
): "foreign_instance" | "foreign_account" | "wrong_generation" | "wrong_epoch" | null {
  if (header.instance_id !== expect.instance_id) return "foreign_instance";
  if (header.hub_account_id !== expect.hub_account_id) return "foreign_account";
  if (header.generation !== expect.generation) return "wrong_generation";
  if (header.epoch !== expect.epoch || header.epoch_root !== expect.epoch_root) return "wrong_epoch";
  return null;
}

// The accepted chain as it stands just before the record being checked: the last accepted record, and the hash of
// any accepted record by position. Strays and refused records are never in it.
export interface ChainView {
  readonly last: LinkTarget | null;
  accepted(seq: number): string | undefined;
}

export function linkKindOf(header: BodyHeader): LinkKind {
  if (header.link === null) return "none";
  return "prev" in header.link ? "prev" : "anchor";
}

// The link rules of 3.3. An exact link must name the last accepted record. A floating link must name an accepted
// record at or before the last one. Then the link must be the kind the record's class asks for; a class the kind
// cannot take is a mismatch too, never a pass.
export function checkLink(
  header: BodyHeader,
  cls: KindClass,
  chain: ChainView,
): "bad_prev" | "bad_anchor" | "link_kind_mismatch" | null {
  const link = header.link;
  if (link !== null && "prev" in link) {
    const last = chain.last;
    if (last === null || link.prev.seq !== last.seq || link.prev.hash !== last.hash) return "bad_prev";
  } else if (link !== null) {
    const last = chain.last;
    const { seq, hash } = link.anchor;
    if (last === null || seq > last.seq || chain.accepted(seq) !== hash) return "bad_anchor";
  }
  if (linkKindFor(header.kind, cls) !== linkKindOf(header)) return "link_kind_mismatch";
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Freshness from AWS. The kernel refuses a record unless
//   created - 300 s <= LastModified <= sign_by and sign_by - created <= 900 s.
// `LastModified` is the time S3 set on the stored object (or on the mailbox object), never a clock in the folder.
// The 300 s allows for S3 setting `LastModified` a little before the drafter's trusted time; it is the assumption
// marked "verify in the first cloud run" in 7.4.

export const WINDOW_BEFORE_CREATED_MS = 300_000;
export const MAX_SIGN_SPAN_MS = 900_000;

export function checkWindow(header: BodyHeader, lastModified: AwsInstant): "outside_window" | null {
  const created = parseUtcSeconds(header.created);
  const signBy = parseUtcSeconds(header.sign_by);
  if (created === null || signBy === null || !Number.isSafeInteger(lastModified) || lastModified < 0) {
    return "outside_window";
  }
  if (signBy < created || signBy - created > MAX_SIGN_SPAN_MS) return "outside_window";
  if (lastModified < created - WINDOW_BEFORE_CREATED_MS || lastModified > signBy) return "outside_window";
  return null;
}
