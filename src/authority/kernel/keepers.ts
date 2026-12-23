// The keeper lifecycle.
//
// The roster is who the keepers are, which keys each holds and what the kernel derived about each key when it was
// made. It changes only through the kinds below, each read from its signed body and judged against the roster as it
// stood before the record:
//
//   genesis            founds the roster with one confirmed keeper and one to three credentials
//   keeper.invite      names a new keeper id, a person and an expiry at most 7 days after `created`
//   keeper.accept      the invitee enrols one to three credentials; they are `pending_confirm` and hold no power
//   keeper.confirm     a live keeper compares the exact fingerprints, in order; the keeper is confirmed here
//   keeper.remove      every credential of the keeper is revoked and tombstoned
//   credential.add     one more credential for the signer's own keeper, at most three held
//   credential.revoke  one credential, named by id and fingerprint, revoked and tombstoned for ever
//   trust.restrict     narrows the install's AAGUID list; credentials of a now-denied VERIFIED model are distrusted
//
// The class, quorum, lock, veto and stand-down rules are not here (classes.ts, quorum.ts, locks.ts, standdown.ts):
// these functions are the "kind rules" step of 3.3. The fold calls an apply function when a record takes effect (an
// invite, a remove and a restrict after their lock; an accept, a confirm and a revoke at their position), and may
// call it earlier on the roster before the record to learn its subject and class: every function is pure.
//
// Enrolment (genesis, keeper.accept, credential.add). Each claim is paired with its ceremony and checked by attest.ts
// against the challenge the kernel derives from the body itself (enrol.ts `enrolChallenge`), never one a caller
// supplies. The estate's `assurance.enrol_min` is an input the fold takes from the effective policy. A credential id or
// a key (SPKI) that any keeper holds, pending or confirmed, is refused as `credential_in_use`; one that was ever
// revoked or removed as `credential_tombstoned`: one passkey is never two keepers (integrate note against count-twice
// guard). An enrolment refusal is a word from attest.ts's closed list (ENROLMENT_REFUSALS) and nothing else. What the
// ceremony proved is stored per credential: class, BE and BS, AAGUID and whether it was proven, the attestation, the
// algorithm and the counter.
//
// `trust.restrict` binds verified models only: enrolment passes the list to attest.ts, which refuses a restricted model
// only when its chain verified, and a credential already held is distrusted only when its stored attestation verified
// that model. A key that merely claims a restricted AAGUID keeps its flag class.
//
// The input is attacker-controlled. Nothing here throws for any record, no result carries record text, and a
// refusal is one word from KEEPER_REFUSALS, ENROL_REFUSALS (enrol.ts) or ENROLMENT_REFUSALS (attest.ts). The roster
// given is never changed; every roster returned is frozen.
//
// This file imports only sibling kernel files.

import {
  type Attestation,
  type EnrolmentAlg,
  type EnrolmentRefusal,
  type HardwareModel,
  type KeyClass,
  verifyKeeperEnrolment,
} from "./attest.js";
import { type BodyHeader, HEADER_FIELDS, isBase64Url, readBody } from "./body.js";
import { hasHiddenChar } from "./canon.js";
import { type AwsInstant, parseUtcSeconds } from "./clock.js";
import {
  type CredentialClaim,
  claimFingerprint,
  type EnrolRefusal,
  enrolChallenge,
  MAX_CLAIMS,
  pairCeremonies,
  readClaims,
} from "./enrol.js";
import { sha256, utf8 } from "./intrinsics.js";
import { type CredentialState, census, type KeeperState, type KeeperView, type Signer } from "./quorum.js";
import type { Ceremony } from "./record.js";
import type { Json } from "./strictjson.js";
import type { CounterMark, SigningParty } from "./webauthn.js";

const DAY_MS = 86_400_000;
/** An invite expires at most this long after its `created`; a confirm must land this soon after the accept. */
export const INVITE_MAX_MS = 7 * DAY_MS;
export const CONFIRM_WINDOW_MS = 7 * DAY_MS;
/** The most credentials one keeper holds live (one to three). */
export const MAX_KEEPER_CREDENTIALS = MAX_CLAIMS;
/** A `trust.restrict` names at most this many AAGUIDs. */
export const MAX_DENY_AAGUIDS = 64;
export const MAX_DISPLAY_CHARS = 64;
export const MAX_REASON_CHARS = 200;

export const REMOVE_REASONS = Object.freeze(["left", "lost_keys", "compromised"] as const);
export type RemoveReason = (typeof REMOVE_REASONS)[number];

// The closed list of lifecycle refusals. Enrolment refusals are attest.ts's and claim-shape refusals enrol.ts's.
export const KEEPER_REFUSALS = Object.freeze([
  // The body is not an authority body, or not this kind's closed shape.
  "bad_body",
  // The body is of another kind than the function judges.
  "wrong_kind",
  // keeper.invite
  "keeper_id_in_use",
  "bad_expiry",
  // keeper.accept
  "unknown_invite",
  "invite_used",
  "invite_expired",
  "not_invitee",
  // keeper.confirm
  "unknown_accept",
  "not_pending",
  "confirm_late",
  "fingerprint_mismatch",
  // keeper.remove
  "unknown_keeper",
  "keeper_removed",
  // credential.add
  "signer_not_owner",
  "credential_cap",
  // credential.revoke
  "unknown_credential",
  "credential_revoked",
  // credential.revoke and trust.restrict: the record would leave no confirmed keeper with a live credential.
  "last_credential",
  // trust.restrict
  "restrict_no_change",
] as const);
export type KeeperRefusal = (typeof KEEPER_REFUSALS)[number];
export type LifecycleRefusal = KeeperRefusal | EnrolRefusal | EnrolmentRefusal;

// ---------------------------------------------------------------------------------------------------------------
// The roster.

/** A credential's state in the roster. Frozen is not stored: a freeze lapses with time (freeze.ts). */
export type StoredCredentialState = Exclude<CredentialState, "frozen">;

export interface KeeperCredential {
  readonly credential_id: string;
  readonly alg: EnrolmentAlg;
  /** DER SubjectPublicKeyInfo, unpadded base64url, and its lower-case hex sha256 as people compare it. */
  readonly spki: string;
  readonly spki_sha256: string;
  readonly label: string | null;
  /** The authenticator data's AAGUID: proven only when the attestation verified. */
  readonly aaguid: string;
  readonly aaguid_proven: boolean;
  readonly key_class: KeyClass;
  /** BE and BS in the creation ceremony. */
  readonly backup_eligible: boolean;
  readonly backed_up: boolean;
  /** The LastModified of the first record that showed BS set, or null. */
  readonly backed_up_since: number | null;
  readonly attestation: Attestation;
  /** The signature counter at creation, and the mark the counter rule moves (webauthn.ts). */
  readonly counter: number;
  readonly mark: CounterMark;
  readonly synced_copy_seen: boolean;
  /**
   * The LastModified of the latest record this passkey signed that the fold verified, or null when it has never
   * signed. Display only: "never used" on a spare is how a keeper finds a swapped enrolment.
   */
  readonly last_used_at: number | null;
  readonly state: StoredCredentialState;
  readonly enrolled_seq: number;
}

export interface AcceptRef {
  readonly seq: number;
  readonly body_sha256: string;
  readonly lm: number;
  /** The accept's claim fingerprints, in order: what a confirm must name. */
  readonly fingerprints: readonly string[];
}

export interface Keeper {
  readonly keeper_id: string;
  readonly email_hmac: string;
  readonly display: string;
  readonly state: KeeperState;
  readonly credentials: readonly KeeperCredential[];
  /** The accept that made this keeper; null for the founder. */
  readonly accept: AcceptRef | null;
  readonly confirmed_seq: number | null;
  readonly removed_seq: number | null;
}

export interface Invite {
  readonly seq: number;
  readonly body_sha256: string;
  readonly keeper_id: string;
  readonly email_hmac: string;
  readonly display: string;
  readonly expires_ms: number;
  readonly used: boolean;
}

export interface Roster {
  readonly keepers: readonly Keeper[];
  readonly invites: readonly Invite[];
  /** Credential ids and keys that were revoked or removed: never enrolled again. */
  readonly tombstoned_ids: readonly string[];
  readonly tombstoned_spkis: readonly string[];
  /** The install's `trust.restrict` list, in the order it grew. */
  readonly deny_aaguids: readonly string[];
}

/** One record as the fold read it. `signer` is the author's verified signature; null where the kind has none. */
export interface LifecycleRecord {
  readonly seq: number;
  readonly lm: AwsInstant;
  readonly body_c14n: string;
  readonly ceremonies?: readonly Ceremony[];
  readonly signer: Signer | null;
}

/** What enrolment needs beyond the record: the signing party from genesis, the effective trust data, and the
 * estate's `assurance.enrol_min` from the effective policy (`synced` admits every passkey). */
export interface EnrolEnv {
  readonly party: SigningParty;
  readonly models: readonly HardwareModel[];
  readonly enrol_min: KeyClass;
  /** attest.ts `cap_unattested`: passed only for records whose position's adopted release declared the rule. */
  readonly cap_unattested?: boolean;
}

export type KeeperResult =
  | {
      readonly ok: true;
      readonly roster: Roster;
      /** The keeper the record acts on, for the quorum's subject exclusion; null when it acts on none. */
      readonly subject: string | null;
      /** credential.revoke: restraint on the signer's own key, root on another's. */
      readonly cls?: "restraint" | "root";
      /** keeper.remove with reason `compromised`: every quieting decision and order the subject authored or
       * approved ends (the fold applies it). */
      readonly compromised?: boolean;
      /** trust.restrict: the credentials it distrusted. */
      readonly distrusted?: readonly string[];
    }
  | { readonly ok: false; readonly reason: LifecycleRefusal };

// ---------------------------------------------------------------------------------------------------------------
// Small readers.

type JsonObject = { readonly [key: string]: Json };

const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const AAGUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEADER: ReadonlySet<string> = new Set(HEADER_FIELDS);
const HEX = "0123456789abcdef";

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasExactly(o: JsonObject, fields: readonly string[]): boolean {
  const keys = Object.keys(o);
  if (keys.length !== fields.length) return false;
  for (const f of fields) if (!Object.hasOwn(o, f)) return false;
  return true;
}

// The body's own fields are exactly `fields` beside the header.
function kindFieldsExactly(body: JsonObject, fields: readonly string[]): boolean {
  let own = 0;
  for (const k of Object.keys(body)) if (!HEADER.has(k)) own += 1;
  if (own !== fields.length) return false;
  for (const f of fields) if (!Object.hasOwn(body, f)) return false;
  return true;
}

function isText(v: unknown, max: number): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  let chars = 0;
  for (const _ of v) {
    chars += 1;
    if (chars > max) return false;
  }
  return chars >= 1;
}

function sha256Hex(text: string): string {
  let out = "";
  for (const b of sha256(utf8(text))) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}

interface Person {
  readonly keeper_id: string;
  readonly email_hmac: string;
  readonly display: string;
}

function readPerson(v: Json | undefined, extra: readonly string[] = []): Person | null {
  if (!isObject(v) || !hasExactly(v, ["keeper_id", "email_hmac", "display", ...extra])) return null;
  const { keeper_id, email_hmac, display } = v;
  if (typeof keeper_id !== "string" || !KEEPER_ID.test(keeper_id)) return null;
  if (typeof email_hmac !== "string" || !SHA256_HEX.test(email_hmac)) return null;
  if (!isText(display, MAX_DISPLAY_CHARS)) return null;
  return { keeper_id, email_hmac, display };
}

interface Ref {
  readonly seq: number;
  readonly body_sha256: string;
}

// RefFields: `ref {seq, body_sha256}` and `ref_body_c14n`, whose hash must be the one named.
function readRef(body: JsonObject): Ref | null {
  const { ref, ref_body_c14n } = body;
  if (!isObject(ref) || !hasExactly(ref, ["seq", "body_sha256"]) || typeof ref_body_c14n !== "string") return null;
  const { seq, body_sha256 } = ref;
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 0) return null;
  if (typeof body_sha256 !== "string" || !SHA256_HEX.test(body_sha256)) return null;
  if (sha256Hex(ref_body_c14n) !== body_sha256) return null;
  return { seq, body_sha256 };
}

type Read = { readonly ok: true; readonly header: BodyHeader; readonly body: JsonObject } | KeeperFail;
export type KeeperFail = { readonly ok: false; readonly reason: LifecycleRefusal };

function fail(reason: LifecycleRefusal): KeeperFail {
  return Object.freeze({ ok: false, reason });
}

function readKind(rec: LifecycleRecord, kind: BodyHeader["kind"], fields: readonly string[] | null): Read {
  const r = readBody(rec.body_c14n);
  if (!r.ok) return fail("bad_body");
  if (r.header.kind !== kind) return fail("wrong_kind");
  if (fields !== null && !kindFieldsExactly(r.body, fields)) return fail("bad_body");
  return { ok: true, header: r.header, body: r.body };
}

// ---------------------------------------------------------------------------------------------------------------
// Roster building.

function freezeCredential(c: KeeperCredential): KeeperCredential {
  return Object.freeze({ ...c, mark: Object.freeze({ ...c.mark }) });
}

function freezeKeeper(k: Keeper): Keeper {
  return Object.freeze({ ...k, credentials: Object.freeze(k.credentials.map(freezeCredential)) });
}

function freezeRoster(r: Roster): Roster {
  return Object.freeze({
    keepers: Object.freeze(r.keepers.map(freezeKeeper)),
    invites: Object.freeze(r.invites.map((i) => Object.freeze({ ...i }))),
    tombstoned_ids: Object.freeze([...r.tombstoned_ids]),
    tombstoned_spkis: Object.freeze([...r.tombstoned_spkis]),
    deny_aaguids: Object.freeze([...r.deny_aaguids]),
  });
}

function done(roster: Roster, extra: Omit<Extract<KeeperResult, { ok: true }>, "ok" | "roster"> = { subject: null }) {
  return Object.freeze({ ok: true as const, roster: freezeRoster(roster), ...extra });
}

function replaceKeeper(r: Roster, next: Keeper): readonly Keeper[] {
  return r.keepers.map((k) => (k.keeper_id === next.keeper_id ? next : k));
}

function findCredential(r: Roster, credentialId: string): { keeper: Keeper; credential: KeeperCredential } | null {
  for (const keeper of r.keepers) {
    for (const credential of keeper.credentials) {
      if (credential.credential_id === credentialId) return { keeper, credential };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Enrolment.

export type Enrolled = { readonly ok: true; readonly credentials: readonly KeeperCredential[] } | KeeperFail;

// Every claim of the body paired with its ceremony and checked against the challenge derived from the body, the
// roster's held and tombstoned ids and keys, the restricted models and `enrol_min`. Exported for regenesis.ts, whose
// new keeper enrols against the roster it replaces.
export function enrolAll(
  roster: Roster,
  rec: LifecycleRecord,
  body: JsonObject,
  claims: readonly CredentialClaim[],
  env: EnrolEnv,
): Enrolled {
  const challenge = enrolChallenge(body);
  if (challenge === null) return fail("bad_body");
  const pairs = pairCeremonies(claims, rec.ceremonies);
  // A claim without its own ceremony matches no ceremony: the closed list's claim-match check.
  if (pairs === "ceremony_mismatch") return fail("claim_mismatch");
  const heldIds = new Set<string>();
  const heldSpkis = new Set<string>();
  for (const k of roster.keepers) {
    for (const c of k.credentials) {
      if (c.state === "revoked") continue;
      heldIds.add(c.credential_id);
      heldSpkis.add(c.spki);
    }
  }
  const tombIds = new Set(roster.tombstoned_ids);
  const tombSpkis = new Set(roster.tombstoned_spkis);
  const out: KeeperCredential[] = [];
  for (const { claim, ceremony } of pairs) {
    const result = verifyKeeperEnrolment({
      ceremony,
      challenge,
      claim,
      last_modified_ms: rec.lm,
      party: env.party,
      models: env.models,
      restricted_aaguids: roster.deny_aaguids,
      known_credential_ids: heldIds,
      tombstoned_credential_ids: tombIds,
      enrol_min: env.enrol_min,
      ...(env.cap_unattested === true ? { cap_unattested: true } : {}),
    });
    // The key's own history comes after the id's and before the estate's minimum, as the closed list orders them.
    // A refusal before `below_enrol_min` means the claim was never matched to the ceremony's key.
    if (!result.ok && result.reason !== "below_enrol_min") return fail(result.reason);
    if (tombSpkis.has(claim.spki)) return fail("credential_tombstoned");
    if (heldSpkis.has(claim.spki)) return fail("credential_in_use");
    if (!result.ok) return fail(result.reason);
    out.push({
      credential_id: result.credential_id,
      alg: result.alg,
      spki: result.spki,
      spki_sha256: claimFingerprint(claim),
      label: claim.label ?? null,
      aaguid: result.aaguid,
      aaguid_proven: result.aaguid_proven,
      key_class: result.key_class,
      backup_eligible: result.backup_eligible,
      backed_up: result.backed_up,
      backed_up_since: result.backed_up ? rec.lm : null,
      attestation: result.attestation,
      counter: result.counter,
      mark: { last_counter: result.counter, last_counter_at: rec.lm },
      synced_copy_seen: false,
      last_used_at: null,
      state: "live",
      enrolled_seq: rec.seq,
    });
  }
  return { ok: true, credentials: out };
}

// ---------------------------------------------------------------------------------------------------------------
// The kinds.

/** Genesis: the founder, confirmed at position 0, with one to three credentials. */
export function foundRoster(rec: LifecycleRecord, env: EnrolEnv): KeeperResult {
  const r = readKind(rec, "genesis", null);
  if (!r.ok) return r;
  const person = readPerson(r.body.keeper, ["credentials"]);
  if (person === null) return fail("bad_body");
  const claims = readClaims(r.body);
  if (!claims.ok) return fail(claims.reason);
  const empty: Roster = { keepers: [], invites: [], tombstoned_ids: [], tombstoned_spkis: [], deny_aaguids: [] };
  const enrolled = enrolAll(empty, rec, r.body, claims.claims, env);
  if (!enrolled.ok) return enrolled;
  const founder: Keeper = {
    ...person,
    state: "confirmed",
    credentials: enrolled.credentials,
    accept: null,
    confirmed_seq: rec.seq,
    removed_seq: null,
  };
  return done({ ...empty, keepers: [founder] }, { subject: null });
}

/** keeper.invite, when it takes effect: `person {keeper_id, email_hmac, display}` and `expires`. */
export function applyInvite(roster: Roster, rec: LifecycleRecord): KeeperResult {
  const r = readKind(rec, "keeper.invite", ["person", "expires"]);
  if (!r.ok) return r;
  const person = readPerson(r.body.person);
  const expires = typeof r.body.expires === "string" ? parseUtcSeconds(r.body.expires) : null;
  const created = parseUtcSeconds(r.header.created);
  if (person === null || expires === null || created === null) return fail("bad_body");
  if (expires <= created || expires - created > INVITE_MAX_MS) return fail("bad_expiry");
  const id = person.keeper_id;
  if (roster.keepers.some((k) => k.keeper_id === id) || roster.invites.some((i) => i.keeper_id === id)) {
    return fail("keeper_id_in_use");
  }
  const invite: Invite = {
    seq: rec.seq,
    body_sha256: sha256Hex(rec.body_c14n),
    ...person,
    expires_ms: expires,
    used: false,
  };
  return done({ ...roster, invites: [...roster.invites, invite] }, { subject: null });
}

/** keeper.accept: RefFields of an effective invite, the invitee as actor, and one to three credentials. */
export function applyAccept(roster: Roster, rec: LifecycleRecord, env: EnrolEnv): KeeperResult {
  const r = readKind(rec, "keeper.accept", ["ref", "ref_body_c14n", "credentials"]);
  if (!r.ok) return r;
  const ref = readRef(r.body);
  if (ref === null) return fail("bad_body");
  const claims = readClaims(r.body);
  if (!claims.ok) return fail(claims.reason);
  const invite = roster.invites.find((i) => i.body_sha256 === ref.body_sha256 && i.seq === ref.seq);
  if (invite === undefined) return fail("unknown_invite");
  if (invite.used) return fail("invite_used");
  if (rec.lm >= invite.expires_ms) return fail("invite_expired");
  if (r.header.actor !== invite.keeper_id) return fail("not_invitee");
  const enrolled = enrolAll(roster, rec, r.body, claims.claims, env);
  if (!enrolled.ok) return enrolled;
  const keeper: Keeper = {
    keeper_id: invite.keeper_id,
    email_hmac: invite.email_hmac,
    display: invite.display,
    state: "pending_confirm",
    credentials: enrolled.credentials,
    accept: {
      seq: rec.seq,
      body_sha256: sha256Hex(rec.body_c14n),
      lm: rec.lm,
      fingerprints: enrolled.credentials.map((c) => c.spki_sha256),
    },
    confirmed_seq: null,
    removed_seq: null,
  };
  return done(
    {
      ...roster,
      keepers: [...roster.keepers, keeper],
      invites: roster.invites.map((i) => (i === invite ? { ...i, used: true } : i)),
    },
    { subject: keeper.keeper_id },
  );
}

/** keeper.confirm: RefFields of the accept and `spki_sha256`, equal to the accept's claims in order, within 7 days. */
export function applyConfirm(roster: Roster, rec: LifecycleRecord): KeeperResult {
  const r = readKind(rec, "keeper.confirm", ["ref", "ref_body_c14n", "spki_sha256"]);
  if (!r.ok) return r;
  const ref = readRef(r.body);
  const list = r.body.spki_sha256;
  if (ref === null || !Array.isArray(list) || list.length < 1 || list.length > MAX_CLAIMS) return fail("bad_body");
  const fps = list as readonly Json[];
  for (const fp of fps) if (typeof fp !== "string" || !SHA256_HEX.test(fp)) return fail("bad_body");
  const keeper = roster.keepers.find(
    (k) => k.accept !== null && k.accept.body_sha256 === ref.body_sha256 && k.accept.seq === ref.seq,
  );
  if (keeper === undefined || keeper.accept === null) return fail("unknown_accept");
  if (keeper.state !== "pending_confirm") return fail("not_pending");
  if (rec.lm - keeper.accept.lm >= CONFIRM_WINDOW_MS) return fail("confirm_late");
  const want = keeper.accept.fingerprints;
  if (fps.length !== want.length || fps.some((fp, i) => fp !== want[i])) return fail("fingerprint_mismatch");
  const next: Keeper = { ...keeper, state: "confirmed", confirmed_seq: rec.seq };
  return done({ ...roster, keepers: replaceKeeper(roster, next) }, { subject: keeper.keeper_id });
}

function revokeAll(roster: Roster, keeper: Keeper, ids: ReadonlySet<string>): Roster {
  const ended = keeper.credentials.filter((c) => ids.has(c.credential_id) && c.state !== "revoked");
  const next: Keeper = {
    ...keeper,
    credentials: keeper.credentials.map((c) => (ids.has(c.credential_id) ? { ...c, state: "revoked" } : c)),
  };
  return {
    ...roster,
    keepers: replaceKeeper(roster, next),
    tombstoned_ids: [...roster.tombstoned_ids, ...ended.map((c) => c.credential_id)],
    tombstoned_spkis: [...roster.tombstoned_spkis, ...ended.map((c) => c.spki)],
  };
}

/** keeper.remove: `keeper_id` and `reason`. Every credential of the keeper is revoked and tombstoned. */
export function applyRemove(roster: Roster, rec: LifecycleRecord, guardFloor: KeyClass = "synced"): KeeperResult {
  const r = readKind(rec, "keeper.remove", ["keeper_id", "reason"]);
  if (!r.ok) return r;
  const { keeper_id, reason } = r.body;
  if (typeof keeper_id !== "string" || !KEEPER_ID.test(keeper_id)) return fail("bad_body");
  if (typeof reason !== "string" || !(REMOVE_REASONS as readonly string[]).includes(reason)) return fail("bad_body");
  const keeper = roster.keepers.find((k) => k.keeper_id === keeper_id);
  if (keeper === undefined) return fail("unknown_keeper");
  if (keeper.state === "removed") return fail("keeper_removed");
  const revoked = revokeAll(roster, keeper, new Set(keeper.credentials.map((c) => c.credential_id)));
  const removed: Keeper = {
    ...(revoked.keepers.find((k) => k.keeper_id === keeper_id) as Keeper),
    state: "removed",
    removed_seq: rec.seq,
  };
  const after = { ...revoked, keepers: replaceKeeper(revoked, removed) };
  if (!after.keepers.some((k) => k.state === "confirmed") || leavesNoneLiveAtFloor(roster, after, guardFloor)) {
    return fail("last_credential");
  }
  return done(after, { subject: keeper_id, compromised: reason === "compromised" });
}

/** credential.add: one credential for the signer's own confirmed keeper, signed by a live key of that keeper. */
export function applyCredentialAdd(roster: Roster, rec: LifecycleRecord, env: EnrolEnv): KeeperResult {
  const r = readKind(rec, "credential.add", ["credential"]);
  if (!r.ok) return r;
  const claims = readClaims(r.body);
  if (!claims.ok) return fail(claims.reason);
  const signer = rec.signer;
  const keeper = roster.keepers.find((k) => k.keeper_id === r.header.actor);
  const own =
    signer === null || signer.keeper_id !== r.header.actor || keeper === undefined || keeper.state !== "confirmed"
      ? undefined
      : keeper.credentials.find((c) => c.credential_id === signer.credential_id && c.state === "live");
  if (keeper === undefined || own === undefined) return fail("signer_not_owner");
  if (keeper.credentials.filter((c) => c.state === "live").length >= MAX_KEEPER_CREDENTIALS) {
    return fail("credential_cap");
  }
  const enrolled = enrolAll(roster, rec, r.body, claims.claims, env);
  if (!enrolled.ok) return enrolled;
  const next: Keeper = { ...keeper, credentials: [...keeper.credentials, ...enrolled.credentials] };
  return done({ ...roster, keepers: replaceKeeper(roster, next) }, { subject: null });
}

/**
 * Whether the change from `before` to `after` removes the last confirmed keeper with a live credential at
 * `floor`. Only the step from some to none counts: an estate already below its floor keeps what restraint it has.
 */
function leavesNoneLiveAtFloor(before: Roster, after: Roster, floor: KeyClass): boolean {
  return census(keeperViews(before), null, floor) > 0 && census(keeperViews(after), null, floor) === 0;
}

/**
 * credential.revoke: `credential_id`, `spki_sha256` and a display-only `reason`. A permanent tombstone. When
 * `guardFloor` is given (the fold passes it only where the adopted release declared `last_credential`), a
 * revoke that would leave no confirmed keeper with a live credential at that floor is refused.
 */
export function applyCredentialRevoke(roster: Roster, rec: LifecycleRecord, guardFloor?: KeyClass): KeeperResult {
  const r = readKind(rec, "credential.revoke", ["credential_id", "spki_sha256", "reason"]);
  if (!r.ok) return r;
  const { credential_id, spki_sha256, reason } = r.body;
  if (!isBase64Url(credential_id) || typeof spki_sha256 !== "string" || !SHA256_HEX.test(spki_sha256)) {
    return fail("bad_body");
  }
  if (!isText(reason, MAX_REASON_CHARS) || rec.signer === null) return fail("bad_body");
  const found = findCredential(roster, credential_id);
  if (found === null) return fail("unknown_credential");
  if (found.credential.state === "revoked") return fail("credential_revoked");
  if (found.credential.spki_sha256 !== spki_sha256) return fail("fingerprint_mismatch");
  const cls = rec.signer.keeper_id === found.keeper.keeper_id ? "restraint" : "root";
  const after = revokeAll(roster, found.keeper, new Set([credential_id]));
  if (guardFloor !== undefined && leavesNoneLiveAtFloor(roster, after, guardFloor)) return fail("last_credential");
  return done(after, { subject: found.keeper.keeper_id, cls });
}

/** trust.restrict: `deny_aaguids`, narrowing only. Credentials whose attestation VERIFIED a now-denied model are
 * distrusted; a key that only claimed such an AAGUID is left as it is. `guardFloor` is the last-credential guard
 * of applyCredentialRevoke: a distrust counts the same way. */
export function applyTrustRestrict(roster: Roster, rec: LifecycleRecord, guardFloor?: KeyClass): KeeperResult {
  const r = readKind(rec, "trust.restrict", ["deny_aaguids"]);
  if (!r.ok) return r;
  const list = r.body.deny_aaguids;
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_DENY_AAGUIDS) return fail("bad_body");
  const named = new Set<string>();
  for (const a of list as readonly Json[]) {
    if (typeof a !== "string" || !AAGUID.test(a) || named.has(a)) return fail("bad_body");
    named.add(a);
  }
  const fresh = [...named].filter((a) => !roster.deny_aaguids.includes(a));
  if (fresh.length === 0) return fail("restrict_no_change");
  const deny = new Set([...roster.deny_aaguids, ...fresh]);
  const distrusted: string[] = [];
  const keepers = roster.keepers.map((k) => ({
    ...k,
    credentials: k.credentials.map((c) => {
      if (c.state !== "live" || c.attestation.status !== "verified" || !deny.has(c.attestation.model)) return c;
      distrusted.push(c.credential_id);
      return { ...c, state: "distrusted" as const };
    }),
  }));
  const after: Roster = { ...roster, keepers, deny_aaguids: [...roster.deny_aaguids, ...fresh] };
  if (guardFloor !== undefined && leavesNoneLiveAtFloor(roster, after, guardFloor)) return fail("last_credential");
  return done(after, { subject: null, distrusted: Object.freeze(distrusted) });
}

// ---------------------------------------------------------------------------------------------------------------
// Views and facts.

/** The roster as quorum.ts reads it. `frozen` names credentials a freeze holds now (freeze.ts decides). */
export function keeperViews(roster: Roster, frozen: ReadonlySet<string> = new Set()): readonly KeeperView[] {
  return roster.keepers.map((k) => ({
    keeper_id: k.keeper_id,
    state: k.state,
    credentials: k.credentials.map((c) => ({
      credential_id: c.credential_id,
      state: c.state === "live" && frozen.has(c.credential_id) ? ("frozen" as const) : c.state,
      key_class: c.key_class,
    })),
  }));
}

/** The lock facts a lifecycle record carries (kinds/index.ts): a confirm that raises the census from one to two, a
 * record that drops it from two or more to one. Judged by dry-running the record on the roster before it, at the
 * decision's effective key floor (the same floor its quorum and solo path are counted at). */
export function censusFacts(
  before: Roster,
  after: Roster,
  floor: KeyClass,
): { readonly census_raise: boolean; readonly census_drop: boolean } {
  const k0 = census(keeperViews(before), null, floor);
  const k1 = census(keeperViews(after), null, floor);
  return { census_raise: k0 === 1 && k1 === 2, census_drop: k0 >= 2 && k1 === 1 };
}
