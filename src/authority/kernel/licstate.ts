// License state, selection and safe time.
//
// The license lives only in the authority ledger: in genesis or in a `license.install` record. The fold hands this
// file every license it has accepted, each with its position, plus the effective key list, the genesis hub account
// and `Now {early, late}`. This file answers one question: what state is the license in, and so what does it enable.
//
// The rules, in the design's words:
//   - Selection, per feature. A feature is on when any installed
//     license that carries it is `valid` or `expiring` at `now.early`. The status shown is the best license among the
//     valid or expiring ones that carry the most distinct features; best is the higher state, then the latest
//     `expires_at`, then the higher position. With none valid or expiring, the best of the rest is shown and nothing
//     is on. Installing a license never removes a feature: `license.install` is restraint any key may sign, frozen or
//     not, so a later free license must not switch off what an earlier one grants. The kernel reads `features` only,
//     never the plan id.
//   - Safe time. Every license answer is read from `now.early`. A clock forged forward cannot expire a license, and a
//     license does not start before `early` reaches its `not_before`. Nothing that moves the license is read from
//     `late`. When the two readings would answer "has it started" or "has it expired" differently, the answer says
//     so, and the fold raises CLOCK_SKEW_DECISIVE naming the question.
//   - Binding. A license bound to no account is accepted. A bound license is `invalid(wrong_hub_account)` unless it
//     names the genesis hub account and, when the run knows it, the STS account.
//   - Keys. Every built-in key carries a horizon, a non-null `not_after`. A key list that does not parse, is empty, or
//     holds a key with no horizon is unusable, and every license is then `invalid(keys_unusable)`.
//   - A license is a gate, never a lever. Whatever the state, the watch is on. A state only switches write features
//     off, and restraint, stand-downs, keeper and key management, `license.install`, `release.adopt` and
//     `witness.bind` work in every state, as do adopting a vendor rule pack and turning off or removing one's own
//     customer rule (`policyChangeLicenseExempt`).
//
// The status this file returns carries the license's id, key, plan, binding, times and features. It never carries
// `licensee` or `estate`: those never leave the console, which decodes the text at the status's position itself.
// Nothing from a license that did not verify reaches the status, only the failure's name and the position.
//
// This file imports only sibling kernel files and its own data.

import { type AwsInstant, askClock, earlyOf, isNow, type Now, type NowQuestion } from "./clock.js";
import keyFile from "./data/license-keys.json" with { type: "json" };
import {
  DEFEND_FEATURE,
  type LicenseFailure,
  type LicenseKey,
  type LicenseKeyListResult,
  type LicensePayload,
  PROOF_FEATURE,
  parseLicenseKeys,
  parseUtcTimestamp,
  verifyLicense,
} from "./license.js";

export type LicenseState = "valid" | "expiring" | "expired" | "unlicensed" | "invalid";

/** A license with this many days or fewer left at `now.early` is `expiring`. */
export const EXPIRING_DAYS = 30;
const EXPIRING_MS = EXPIRING_DAYS * 86_400_000;

/** LICENSE_KEYS_HORIZON (low) appears this many days before the key horizon. */
export const KEYS_HORIZON_NOTICE_DAYS = 90;

/**
 * The order states are compared in. Higher is more licensed. `expired` sits above `invalid` and `unlicensed` because a
 * live containment may still be renewed for RENEWAL_GRACE_HOURS under it; `invalid` sits above `unlicensed` so that
 * installing any license, even one that fails, never reads as a step down. Among `valid` and `expiring` the features
 * decide first: a license carrying more is shown even when it is the one expiring, so the reader sees what stops and
 * when.
 */
export const LICENSE_STATE_RANK: Readonly<Record<LicenseState, number>> = Object.freeze({
  valid: 4,
  expiring: 3,
  expired: 2,
  invalid: 1,
  unlicensed: 0,
});

/** What the status shows of a license. No `licensee`, no `estate`, no `account_id`. */
export interface LicenseSummary {
  readonly license_id: string;
  readonly kid: string;
  readonly plan: string;
  readonly hub_account_id: string | null;
  readonly issued_at: string;
  readonly not_before: string;
  readonly expires_at: string;
}

/**
 * The license state. `position` names the license it was decided by, absent when there is none. `reason` is set only
 * for `invalid`. `license` and `features` are set only when the signature and fields verified: `valid`, `expiring`
 * and `expired`. With `valid` or `expiring`, `features` is every feature that is on: the shown license's, in its
 * order, then any other valid or expiring license's, each once. With `expired` it is the shown license's, and none is
 * on.
 */
export interface LicenseStatus {
  readonly state: LicenseState;
  readonly reason?: LicenseFailure;
  readonly position?: number;
  readonly license?: LicenseSummary;
  readonly features?: readonly string[];
  /**
   * The latest `expires_at` among expired licences carrying `defend`, when any has expired. It is carried
   * whatever licence is shown, so the renewal grace in `licenseAdmitsRenewal` survives a valid or
   * later-expiring Watch licence installed beside the expired Defend licence.
   */
  readonly defend_expired_at?: string;
}

export interface Entitlements {
  watch: true;
  policy_writes: boolean;
  defend: boolean;
  /** Publishing a Warden Proof. A private Proof run needs only `policy_writes`. */
  proof: boolean;
}

/**
 * The design's table. The watch is on in every state. Features read: `defend` and `proof`. `proof` is derived: a
 * license carrying `defend` grants it, so licenses issued before the feature existed (`["watch","defend"]`) publish
 * with no reissue; a license may also carry `proof` by name.
 */
export function entitlementsOf(s: LicenseStatus): Entitlements {
  const good = s.state === "valid" || s.state === "expiring";
  const features = s.features ?? [];
  const defend = good && features.includes(DEFEND_FEATURE);
  return { watch: true, policy_writes: good, defend, proof: defend || (good && features.includes(PROOF_FEATURE)) };
}

/**
 * What a record kind needs from the license. "none": restraint, stand-downs, countermands, keeper and key management,
 * `license.install`, `release.adopt`, `witness.bind`, ending a Proof run or withdrawing a Proof. "license": loud,
 * quiet, access, the licensed root kinds and a Proof run's order. "defend": the Defend kinds that act. "proof":
 * sealing and publishing a Proof.
 */
export type LicenseNeed = "none" | "license" | "defend" | "proof";

export type LicenseGate = { readonly ok: true } | { readonly ok: false; readonly reason: "unlicensed" };

const ADMITTED: LicenseGate = Object.freeze({ ok: true });
const REFUSED: LicenseGate = Object.freeze({ ok: false, reason: "unlicensed" });

/** The kernel's license gate, evaluated with the status at each record's LastModified. */
export function licenseAdmits(need: LicenseNeed, status: LicenseStatus): LicenseGate {
  const e = entitlementsOf(status);
  if (need === "none") return ADMITTED;
  if (need === "license") return e.policy_writes ? ADMITTED : REFUSED;
  if (need === "defend") return e.defend ? ADMITTED : REFUSED;
  if (need === "proof") return e.proof ? ADMITTED : REFUSED;
  throw new RangeError("not a license need");
}

/**
 * Policy keys every change to which needs no license, as `release.adopt`: adopting a vendor rule pack keeps
 * detection current, and keeping detection current keeps the install safe in every state.
 */
export const LICENSE_EXEMPT_POLICY_KEYS: readonly string[] = Object.freeze(["rules.vendor_pack"]);

/** One `policy.change` as the license exemptions see it: the key, the op, the subject and the value either side. */
export interface PolicyStep {
  readonly key: string;
  readonly op: string;
  readonly subject?: string;
  readonly before: unknown;
  readonly after: unknown;
}

function entryOf(map: unknown, subject: string | undefined): Readonly<Record<string, unknown>> | null {
  if (subject === undefined || typeof map !== "object" || map === null || Array.isArray(map)) return null;
  if (!Object.hasOwn(map, subject)) return null;
  const v = (map as Readonly<Record<string, unknown>>)[subject];
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Readonly<Record<string, unknown>>) : null;
}

/**
 * Whether a `policy.change` is admitted in every license state, whatever its class: any change to
 * `rules.vendor_pack`, and on `rules.custom` removing a customer rule or turning it off (live to shadow, nothing else
 * changed). A keeper must always be able to stop their own noise; nothing here can add a rule, make one live, raise
 * one or edit one without a license.
 */
export function policyChangeLicenseExempt(step: PolicyStep): boolean {
  if (LICENSE_EXEMPT_POLICY_KEYS.includes(step.key)) return true;
  if (step.key !== "rules.custom") return false;
  const was = entryOf(step.before, step.subject);
  if (was === null) return false;
  if (step.op === "unset") return true;
  const after = entryOf(step.after, step.subject);
  if (step.op !== "set" || after === null || was.status !== "live" || after.status !== "shadow") return false;
  const keys = new Set([...Object.keys(was), ...Object.keys(after)]);
  for (const k of keys) if (k !== "status" && was[k] !== after[k]) return false;
  return true;
}

/**
 * Renewals after a license expires. New acts and orders are refused at once (`licenseAdmits("defend")`), but renewing
 * a live containment stays possible for this many hours after `expires_at`, so a billing lapse cannot free an intruder
 * mid-incident. Reverts, expiry, pause and disable never consult the license (`"none"`).
 */
export const RENEWAL_GRACE_HOURS = 72;
const RENEWAL_GRACE_MS = RENEWAL_GRACE_HOURS * 3_600_000;

/**
 * Whether a renewal of a live Defend containment is admitted. With `valid` or `expiring` it is when `defend` is on.
 * Otherwise it is when an expired licence carrying `defend` is inside its grace: `now.early` before the latest
 * such licence's `expires_at` plus the grace, carried on the status as `defend_expired_at` whatever licence is
 * shown (and, for a status built before that field existed, the shown `expired` licence's own `expires_at`).
 * The grace reads the early clock only, so a clock forged forward on `late` cannot end it early; the boundary
 * itself is refused. A malformed carried time, and `unlicensed` or `invalid` with no such licence, fail closed.
 */
export function licenseAdmitsRenewal(status: LicenseStatus, now: Now): LicenseGate {
  const early = earlyOf(now);
  if ((status.state === "valid" || status.state === "expiring") && entitlementsOf(status).defend) return ADMITTED;
  if (status.defend_expired_at !== undefined) {
    const expiredMs = parseUtcTimestamp(status.defend_expired_at);
    if (expiredMs === null) return REFUSED;
    return early < expiredMs + RENEWAL_GRACE_MS ? ADMITTED : REFUSED;
  }
  if (status.state !== "expired" || !(status.features ?? []).includes(DEFEND_FEATURE)) return REFUSED;
  const expiresMs = parseUtcTimestamp(status.license?.expires_at);
  if (expiresMs === null) return REFUSED;
  return early < expiresMs + RENEWAL_GRACE_MS ? ADMITTED : REFUSED;
}

// ---------------------------------------------------------------------------------------------------------------
// Keys

// The compiled-in list, parsed once. Not trusted on its own: boot passes only the effective (adopted) key set.
const BUILT_IN: LicenseKeyListResult = Object.freeze(parseLicenseKeys(keyFile));

/** The built-in key list as this release ships it: data/license-keys.json, parsed whole or refused whole. */
export function builtInLicenseKeys(): LicenseKeyListResult {
  return BUILT_IN;
}

/**
 * The keys a license may be verified against, or null when the list is unusable: it did not parse, it is empty, or
 * a key has no horizon. A key without a horizon would let a leaked key forge licenses for ever on an install that
 * never upgrades, so such a list is refused whole rather than trusted.
 */
export function usableLicenseKeys(list: LicenseKeyListResult): readonly LicenseKey[] | null {
  if (!list.ok || list.keys.length === 0) return null;
  for (const k of list.keys) if (k.notAfterMs === null) return null;
  return list.keys;
}

/**
 * The latest `issued_at` any key in the list can still vouch for: the console's "This release can verify licenses
 * issued until ‹date›". Null when a key has no horizon, or the list is empty.
 */
export function licenseKeysHorizon(keys: readonly LicenseKey[]): number | null {
  let latest: number | null = null;
  for (const k of keys) {
    if (k.notAfterMs === null) return null;
    latest = latest === null ? k.notAfterMs : Math.max(latest, k.notAfterMs);
  }
  return latest;
}

// ---------------------------------------------------------------------------------------------------------------
// Inputs

/** A license the fold has accepted: its original signed text and the record's position. */
export interface InstalledLicense {
  readonly text: string;
  readonly position: number;
}

/** The accounts a bound license must name. `sts_account_id` is null where the reader has not asked STS. */
export interface LicenseBinding {
  readonly genesis_hub_account_id: string;
  readonly sts_account_id: string | null;
}

const ACCOUNT_RE = /^\d{12}$/;

function checkInputs(installed: readonly InstalledLicense[], binding: LicenseBinding): void {
  if (!Array.isArray(installed)) throw new RangeError("installed licenses must be a list");
  for (const l of installed) {
    if (typeof l !== "object" || l === null || typeof l.text !== "string") {
      throw new RangeError("an installed license is its text and its position");
    }
    if (!Number.isSafeInteger(l.position) || l.position < 0) {
      throw new RangeError("a position is a whole number from 0");
    }
  }
  if (typeof binding !== "object" || binding === null || !ACCOUNT_RE.test(binding.genesis_hub_account_id)) {
    throw new RangeError("the first signature hub account is 12 digits");
  }
  if (binding.sts_account_id !== null && !ACCOUNT_RE.test(binding.sts_account_id)) {
    throw new RangeError("the STS account is 12 digits or null");
  }
}

function boundElsewhere(payload: LicensePayload, binding: LicenseBinding): boolean {
  const hub = payload.hub_account_id;
  if (hub === null) return false;
  if (hub !== binding.genesis_hub_account_id) return true;
  return binding.sts_account_id !== null && hub !== binding.sts_account_id;
}

function summaryOf(p: LicensePayload): LicenseSummary {
  return Object.freeze({
    license_id: p.license_id,
    kid: p.kid,
    plan: p.plan,
    hub_account_id: p.hub_account_id,
    issued_at: p.issued_at,
    not_before: p.not_before,
    expires_at: p.expires_at,
  });
}

function timeOf(text: string): number {
  // The verifier has already checked every time field; this never falls back in practice.
  return parseUtcTimestamp(text) ?? 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Judging one license, and choosing among them

interface Judged {
  readonly state: Exclude<LicenseState, "unlicensed">;
  readonly position: number;
  readonly reason?: LicenseFailure;
  // Set for valid, expiring and expired: the verified payload the status shows.
  readonly payload?: LicensePayload;
  // Set when the license's own window decided its state (valid, expiring, expired, not_yet_valid): its start and
  // end, for the clock questions.
  readonly window?: { readonly startMs: number; readonly endMs: number };
  readonly expiresMs: number;
}

function judge(
  l: InstalledLicense,
  keys: readonly LicenseKey[] | null,
  binding: LicenseBinding,
  atMs: AwsInstant,
): Judged {
  const none = { position: l.position, expiresMs: Number.NEGATIVE_INFINITY };
  if (keys === null) return { ...none, state: "invalid", reason: "keys_unusable" };
  const r = verifyLicense(l.text, keys, atMs);
  // A payload comes back only once the signature and every field have passed: with ok, key_retired, not_yet_valid
  // and expired. Before that nothing in the text is trusted, so nothing from it is kept.
  const p = r.payload;
  if (p === undefined) return { ...none, state: "invalid", reason: r.ok ? "malformed" : r.reason };
  if (boundElsewhere(p, binding)) return { ...none, state: "invalid", reason: "wrong_hub_account" };
  if (!r.ok && r.reason === "key_retired") return { ...none, state: "invalid", reason: r.reason };
  const window = { startMs: timeOf(p.not_before), endMs: timeOf(p.expires_at) };
  if (r.ok) {
    const state = window.endMs - atMs <= EXPIRING_MS ? "expiring" : "valid";
    return { state, position: l.position, payload: p, window, expiresMs: window.endMs };
  }
  if (r.reason === "expired") {
    return { state: "expired", position: l.position, payload: p, window, expiresMs: window.endMs };
  }
  return { ...none, state: "invalid", reason: r.reason, window };
}

// True when a is the better choice. Higher state first; then the latest expires_at; then the higher position. An
// invalid license has no trusted expiry, so among invalid ones the higher position wins.
function better(a: Judged, b: Judged): boolean {
  const ra = LICENSE_STATE_RANK[a.state];
  const rb = LICENSE_STATE_RANK[b.state];
  if (ra !== rb) return ra > rb;
  if (a.expiresMs !== b.expiresMs) return a.expiresMs > b.expiresMs;
  return a.position > b.position;
}

function isGood(j: Judged): boolean {
  return j.payload !== undefined && (j.state === "valid" || j.state === "expiring");
}

// The number of distinct features a judged license carries; a name listed twice counts once.
function width(j: Judged): number {
  return new Set(j.payload?.features ?? []).size;
}

/** The latest `expires_at` among expired licences carrying `defend`, or undefined when none has expired. */
function defendExpiredAt(judged: readonly Judged[]): string | undefined {
  let latest: Judged | null = null;
  for (const j of judged) {
    if (j.state !== "expired" || j.payload === undefined) continue;
    if (!(j.payload.features ?? []).includes(DEFEND_FEATURE)) continue;
    if (latest === null || j.expiresMs > latest.expiresMs) latest = j;
  }
  return latest?.payload?.expires_at;
}

function statusOf(best: Judged | null, features: readonly string[], defendExpired?: string): LicenseStatus {
  if (best === null) return Object.freeze({ state: "unlicensed" });
  const grace = defendExpired === undefined ? {} : { defend_expired_at: defendExpired };
  if (best.payload === undefined) {
    return Object.freeze({ state: best.state, reason: best.reason ?? "malformed", position: best.position, ...grace });
  }
  return Object.freeze({
    state: best.state,
    position: best.position,
    license: summaryOf(best.payload),
    features: Object.freeze([...features]),
    ...grace,
  });
}

// Per feature. Among the valid or expiring licenses, the shown one carries the most distinct features, ties to
// `better`; the features on are the union of theirs, the shown license's first. With none valid or expiring, `better`
// alone picks the license shown, and its features are shown but turn nothing on.
function choose(judged: readonly Judged[]): LicenseStatus {
  const grace = defendExpiredAt(judged);
  const good = judged.filter(isGood);
  if (good.length === 0) {
    let best: Judged | null = null;
    for (const j of judged) if (best === null || better(j, best)) best = j;
    return statusOf(best, best?.payload?.features ?? [], grace);
  }
  let best: Judged | null = null;
  for (const j of good) {
    if (best === null) best = j;
    else if (width(j) !== width(best)) best = width(j) > width(best) ? j : best;
    else if (better(j, best)) best = j;
  }
  const shown = best as Judged;
  const on = new Set(shown.payload?.features ?? []);
  const rest = new Set<string>();
  for (const j of good) for (const f of j.payload?.features ?? []) if (!on.has(f)) rest.add(f);
  return statusOf(shown, [...on, ...[...rest].sort()], grace);
}

function select(
  installed: readonly InstalledLicense[],
  keys: LicenseKeyListResult,
  binding: LicenseBinding,
  atMs: AwsInstant,
): { status: LicenseStatus; judged: readonly Judged[] } {
  checkInputs(installed, binding);
  const usable = usableLicenseKeys(keys);
  const judged = installed.map((l) => judge(l, usable, binding, atMs));
  return { status: choose(judged), judged };
}

export interface LicenseEvaluation {
  readonly status: LicenseStatus;
  /** The license questions on which `early` and `late` disagreed, for CLOCK_SKEW_DECISIVE. Never used to decide. */
  readonly decisive: readonly NowQuestion[];
}

/**
 * The license state at `now`, judged at `now.early`. `keys` is the effective key list; boot passes only the adopted
 * set. A malformed `now`, installed list or binding is a caller's mistake and throws RangeError.
 */
export function licenseStatus(
  installed: readonly InstalledLicense[],
  keys: LicenseKeyListResult,
  binding: LicenseBinding,
  now: Now,
): LicenseEvaluation {
  if (!isNow(now)) throw new RangeError("not a well-formed Now");
  const { status, judged } = select(installed, keys, binding, earlyOf(now));
  // Ask the clock the two license questions for every license whose window decided its state, so the fold can name a
  // question that a skewed clock would have answered the other way. The answers agree with the verifier's: both
  // questions read `early`, which is the instant every license was judged at.
  const ask = askClock(now);
  for (const j of judged) {
    if (j.window === undefined) continue;
    ask.passed("license_started", j.window.startMs);
    ask.passed("license_expired", j.window.endMs);
  }
  return Object.freeze({ status, decisive: ask.decisive() });
}

/**
 * The license state at a record's S3 LastModified, the time AWS set. This is the state the kernel's gate uses for
 * that record: a decision accepted while licensed stays in force to its own expiry.
 */
export function licenseStatusAtRecord(
  installed: readonly InstalledLicense[],
  keys: LicenseKeyListResult,
  binding: LicenseBinding,
  lastModified: AwsInstant,
): LicenseStatus {
  if (!Number.isSafeInteger(lastModified) || lastModified < 0) {
    throw new RangeError("a LastModified is a whole number of milliseconds from 1970");
  }
  return select(installed, keys, binding, lastModified).status;
}

// ---------------------------------------------------------------------------------------------------------------
// license.install

export type LicenseInstallVerdict =
  | { readonly ok: true; readonly license: LicenseSummary }
  | { readonly ok: false; readonly reason: LicenseFailure };

/**
 * Whether a `license.install` may be accepted: the text verifies against the effective keys at the record's
 * LastModified (`valid` or `expiring`), and a bound license names the genesis hub account.
 */
export function checkLicenseInstall(
  text: string,
  keys: LicenseKeyListResult,
  genesisHubAccountId: string,
  lastModified: AwsInstant,
): LicenseInstallVerdict {
  const binding: LicenseBinding = { genesis_hub_account_id: genesisHubAccountId, sts_account_id: null };
  const status = licenseStatusAtRecord([{ text, position: 0 }], keys, binding, lastModified);
  if ((status.state === "valid" || status.state === "expiring") && status.license !== undefined) {
    return Object.freeze({ ok: true, license: status.license });
  }
  return Object.freeze({ ok: false, reason: status.state === "expired" ? "expired" : (status.reason ?? "malformed") });
}

// ---------------------------------------------------------------------------------------------------------------
// Degraded folds

/**
 * The licenses a fold judges. A clean fold uses its own. A degraded fold (the bucket unread, flooded, a record
 * unfetchable, the genesis not verifying) uses this folder's last known good licenses, with any license install it
 * could still read applied on top (`license.install` is restraint, and restraint always applies). So an integrity
 * alarm changes nothing about the license; only a signed record can. The result is ordered by position, each
 * license once.
 */
export function licensesForFold(
  fold: { readonly degraded: boolean; readonly installed: readonly InstalledLicense[] },
  lastKnownGood: readonly InstalledLicense[] | null,
): readonly InstalledLicense[] {
  if (!fold.degraded) return fold.installed;
  const out: InstalledLicense[] = [];
  const seen = new Set<string>();
  for (const l of [...(lastKnownGood ?? []), ...fold.installed]) {
    const id = `${l.position}\n${l.text}`;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(l);
  }
  return Object.freeze(out.sort((a, b) => a.position - b.position));
}
