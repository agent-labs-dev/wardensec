// `defend.order` of subtypes `night_watch` and `managed`, and `defend.order_end`. A defend.order names one of the
// subtypes this kernel judges; `readOrder` is the one reading the fold, the console and the verifier share.
//
// A night watch order names no rule, binder or action: the triggers are fixed (V-004's key minted on another user,
// and LR-04's mint fan-out once its clause can be re-proved), and the targets are offspring only, named from AWS's
// response fields. What the order does say, each field bounded here so the fold, the console and the verifier read the
// same order:
//
//   window `always`, or nightly from `start` to `end` ("HH:MM", end may be past midnight) in the keeper's
//                   `time_zone`. The kernel checks the zone's shape only (it may not read the host's zone data); the
//                   verifier and the console resolve it, and a zone they cannot resolve never fires.
//   scope the accounts and regions it watches (the Defend scope in effect narrows it again at the verifier).
//   may_contain the roles and users, by unique id, that a firing may freeze when they are the origin: without a
//                   listing the principal that made the offspring is never acted on, only offered as a held plan.
//   automation principal ARNs signed with the order (CI, rotation) whose creations never freeze.
//   max_per_night firings a night, 1 to 10 (default 3); max_targets targets a firing, 1 to 10.
//   class standard or critical, as a standing order's.
//   not_before, rehearse_until, expires whole-second UTC; it expires within 30 days of not_before and rehearses for
//                   at least 7 days from it (the verifier counts the 7 days again from when it took effect).
//
// A managed order names a template the signed release ships (verifier/standing/templates.ts) and nothing that decides
// on its own: no predicate, binder, action or free text. Its closed fields:
//
//   template        id, version, sha256 (of the template's canonical JSON) and the release that carries it. The
//                   verifier fires the order only on its own bundled template of exactly that digest.
//   scope           accounts (1 to 50) and regions (1 to 20), narrowed again by Defend's scope at the verifier.
//   exclude         principals by ARN whose calls never fire (at most 20); IAM path prefixes never acted on (10).
//   protect         unique ids protected for this order beside defend.settings' list (at most 50); it only adds.
//   origin          `never`, or `listed` roles and users by unique id the order may act on as the origin.
//   caps            per_hour activations, per_activation targets, live acts at once, within the bounds below; the
//                   template's own ceilings are the verifier's and the console's to hold.
//   class           standard or critical; box_s each act's time box; undo `box_end`, fixed: every act reverts at its
//                   box end, and an early undo is the signed undo.
//   not_before, rehearse_until, expires   whole-second UTC; at most 30 days from not_before to expires.
//
// What the template reaches is the kernel's own reading of its id (MANAGED_OFFSPRING), never a field the signer sets.
// A template that acts only on what the attacker made minutes ago may act at once (rehearse_until equal to
// not_before), standard or critical, origin `never`. Any other reaches an existing caller: critical, at most 6
// activations an hour, and a rehearsal of at least 24 hours. The rehearsal starts at signing: not_before is never
// before the record was drafted, so it runs during the order's lock. An order that rehearses goes live only with a
// `defend.order_review` signed after its rehearsal ended (the verifier's to hold, as night watch's).
//
// This file imports only kernel files.

import { NIGHT_WATCH_REHEARSAL_S } from "../release-timings.js";
import type { Json } from "../strictjson.js";
import { isReleaseVersion } from "../trust.js";
import { exactly, instantOf, isInt, isObject, isSha256, type JsonObject, ownFields } from "./read.js";

export const NIGHT_WATCH = "night_watch";

/** The fixed bounds of a night watch order. */
export const NIGHT_WATCH_BOUNDS = Object.freeze({
  /** Offspring created at most this long before the firing. */
  creation_bound_s: 15 * 60,
  min_rehearsal_s: NIGHT_WATCH_REHEARSAL_S,
  max_life_s: 30 * 24 * 3600,
  /** The time box: until this long after the window's end ... */
  after_window_s: 2 * 3600,
  /** ... and never longer than this. */
  max_box_s: 12 * 3600,
  max_per_night: 10,
  default_per_night: 3,
  max_targets: 10,
  max_listed: 20,
});

export type NightWindow =
  | { readonly mode: "always" }
  | { readonly mode: "nightly"; readonly start: string; readonly end: string; readonly time_zone: string };

export interface OrderPrincipal {
  readonly arn: string;
  readonly unique_id: string;
}

/** An order's three times, whole-second UTC as signed and as epoch milliseconds. */
export interface OrderTimes {
  readonly not_before: string;
  readonly rehearse_until: string;
  readonly expires: string;
  readonly not_before_ms: number;
  readonly rehearse_until_ms: number;
  readonly expires_ms: number;
}

export interface NightWatchOrder extends OrderTimes {
  readonly subtype: typeof NIGHT_WATCH;
  readonly name: string;
  readonly window: NightWindow;
  readonly scope: { readonly accounts: readonly string[]; readonly regions: readonly string[] };
  readonly may_contain: { readonly roles: readonly OrderPrincipal[]; readonly users: readonly OrderPrincipal[] };
  readonly automation: readonly string[];
  readonly max_per_night: number;
  readonly max_targets: number;
  readonly class: "standard" | "critical";
}

const NIGHT_FIELDS = [
  "subtype",
  "name",
  "window",
  "scope",
  "may_contain",
  "automation",
  "max_per_night",
  "max_targets",
  "class",
  "not_before",
  "rehearse_until",
  "expires",
] as const;

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
const HHMM = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
/** An IANA zone name's shape, or UTC. Whether the zone exists is the verifier's and the console's to resolve. */
const ZONE = /^(UTC|[A-Z][A-Za-z_-]{1,30}(\/[A-Za-z0-9][A-Za-z0-9_+-]{0,30}){1,2})$/;
const ACCOUNT = /^[0-9]{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ROLE_ARN = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/[\x21-\x7e]{1,575}$/;
const USER_ARN = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:user\/[\x21-\x7e]{1,575}$/;
const ROLE_ID = /^AROA[A-Z0-9]{12,124}$/;
const USER_ID = /^AIDA[A-Z0-9]{12,124}$/;
const PRINCIPAL_ARN = /^arn:aws(-[a-z]+)*:(iam|sts)::[0-9]{12}:(role|user|assumed-role)\/[\x21-\x7e]{1,575}$/;
/** What no order may list to stop: Warden's own, and AWS's reserved roles, which the act role's IAM never touches. */
const NEVER = /:(?:role|user)\/(?:(?:aws-reserved|aws-service-role|wardensec)\/|(?:.*\/)?[Ww]ardensec-)/;

function list(v: Json | undefined, lo: number, hi: number, re: RegExp): string[] | null {
  if (!Array.isArray(v) || v.length < lo || v.length > hi) return null;
  const out: string[] = [];
  for (const s of v) {
    if (typeof s !== "string" || !re.test(s) || out.includes(s)) return null;
    out.push(s);
  }
  return out;
}

function principals(v: Json | undefined, arn: RegExp, id: RegExp): OrderPrincipal[] | null {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > NIGHT_WATCH_BOUNDS.max_listed) return null;
  const out: OrderPrincipal[] = [];
  for (const p of v) {
    if (!isObject(p) || !exactly(p, ["arn", "unique_id"])) return null;
    if (typeof p.arn !== "string" || !arn.test(p.arn)) return null;
    if (typeof p.unique_id !== "string" || !id.test(p.unique_id)) return null;
    if (out.some((x) => x.unique_id === p.unique_id)) return null;
    out.push({ arn: p.arn, unique_id: p.unique_id });
  }
  return out;
}

function windowOf(v: Json | undefined): NightWindow | null {
  if (!isObject(v)) return null;
  if (v.mode === "always") return exactly(v, ["mode"]) ? { mode: "always" } : null;
  if (v.mode !== "nightly" || !exactly(v, ["mode", "start", "end", "time_zone"])) return null;
  const { start, end, time_zone } = v;
  if (typeof start !== "string" || !HHMM.test(start) || typeof end !== "string" || !HHMM.test(end)) return null;
  if (start === end || typeof time_zone !== "string" || !ZONE.test(time_zone)) return null;
  return { mode: "nightly", start, end, time_zone };
}

function scopeOf(v: Json | undefined): NightWatchOrder["scope"] | null {
  if (!isObject(v) || !exactly(v, ["accounts", "regions"])) return null;
  const accounts = list(v.accounts, 1, 50, ACCOUNT);
  const regions = list(v.regions, 1, 20, REGION);
  if (accounts === null || regions === null) return null;
  return Object.freeze({ accounts: Object.freeze(accounts), regions: Object.freeze(regions) });
}

/**
 * The times of an order: not_before no earlier than `from`, expires at most 30 days after it, and rehearse_until at
 * least `rehearsal_ms` after not_before and before expires.
 */
function timesOf(body: JsonObject, rehearsal_ms: number, from: number): OrderTimes | null {
  const nb = instantOf(body.not_before);
  const ru = instantOf(body.rehearse_until);
  const ex = instantOf(body.expires);
  if (nb === null || ru === null || ex === null || nb < from) return null;
  if (ex - nb > NIGHT_WATCH_BOUNDS.max_life_s * 1000 || ru < nb + rehearsal_ms || ru >= ex) return null;
  const signed = { not_before: body.not_before as string, rehearse_until: body.rehearse_until as string };
  return { ...signed, expires: body.expires as string, not_before_ms: nb, rehearse_until_ms: ru, expires_ms: ex };
}

/** Whether a `defend.order` body names a subtype at all: one without is not an order this kernel judges. */
export function orderSubtype(body: JsonObject): string | null {
  return typeof body.subtype === "string" ? body.subtype : null;
}

/** A `night_watch` order body's own fields (the header aside), each within its bounds; null otherwise. */
export function readNightWatchOrder(body: JsonObject): NightWatchOrder | null {
  if (!ownFields(body, NIGHT_FIELDS) || body.subtype !== NIGHT_WATCH) return null;
  if (typeof body.name !== "string" || !NAME.test(body.name)) return null;
  const window = windowOf(body.window);
  if (window === null) return null;
  const scope = scopeOf(body.scope);
  if (scope === null) return null;
  const m = body.may_contain;
  if (!isObject(m) || !exactly(m, [], ["roles", "users"])) return null;
  const roles = principals(m.roles, ROLE_ARN, ROLE_ID);
  const users = principals(m.users, USER_ARN, USER_ID);
  if (roles === null || users === null) return null;
  const automation = list(body.automation, 0, NIGHT_WATCH_BOUNDS.max_listed, PRINCIPAL_ARN);
  if (automation === null) return null;
  if (!isInt(body.max_per_night, 1, NIGHT_WATCH_BOUNDS.max_per_night)) return null;
  if (!isInt(body.max_targets, 1, NIGHT_WATCH_BOUNDS.max_targets)) return null;
  if (body.class !== "standard" && body.class !== "critical") return null;
  const times = timesOf(body, NIGHT_WATCH_BOUNDS.min_rehearsal_s * 1000, Number.MIN_SAFE_INTEGER);
  if (times === null) return null;
  return Object.freeze({
    subtype: NIGHT_WATCH,
    name: body.name,
    window: Object.freeze(window),
    scope,
    may_contain: Object.freeze({ roles: Object.freeze(roles), users: Object.freeze(users) }),
    automation: Object.freeze(automation),
    max_per_night: body.max_per_night,
    max_targets: body.max_targets,
    class: body.class,
    ...times,
  });
}

export const MANAGED = "managed";

/**
 * The managed templates that act only on what the attacker made minutes ago (T1 and T2). A template id names its reach
 * for every version; any id not listed is read as reaching an existing caller. A test holds this list equal to the
 * bundled templates' own reach (verifier/standing/managed-order.test.ts).
 */
export const MANAGED_OFFSPRING: readonly string[] = Object.freeze(["T1-fresh-key", "T2-fresh-identity"]);

/** The kernel's bounds of a managed order, and what each reach demands (judge/limits.ts rows, held equal by a test). */
export const MANAGED_BOUNDS = Object.freeze({
  box_s: { min: 60, max: 24 * 3600 },
  per_activation: 25,
  live: 100,
  exclude: { principals: 20, paths: 10 },
  protect: 50,
  reach: Object.freeze({
    offspring: Object.freeze({ rehearsal_min_s: 0, per_hour: 60, critical: false, listed: false }),
    caller: Object.freeze({ rehearsal_min_s: 24 * 3600, per_hour: 6, critical: true, listed: true }),
  }),
});

export type ManagedReach = keyof typeof MANAGED_BOUNDS.reach;

export interface ManagedOrder extends OrderTimes {
  readonly subtype: typeof MANAGED;
  readonly template: {
    readonly id: string;
    readonly version: number;
    readonly sha256: string;
    readonly release: string;
  };
  /** The kernel's reading of the template id: never a field of the body. */
  readonly reach: ManagedReach;
  readonly scope: NightWatchOrder["scope"];
  readonly exclude: { readonly principals: readonly string[]; readonly paths: readonly string[] };
  readonly protect: readonly string[];
  readonly origin:
    | { readonly mode: "never" }
    | { readonly mode: "listed"; readonly roles: readonly OrderPrincipal[]; readonly users: readonly OrderPrincipal[] };
  readonly caps: { readonly per_hour: number; readonly per_activation: number; readonly live: number };
  readonly class: "standard" | "critical";
  readonly box_s: number;
  readonly undo: "box_end";
}

export type StandingOrder = NightWatchOrder | ManagedOrder;

const MANAGED_FIELDS =
  "subtype template scope exclude protect origin caps class box_s undo not_before rehearse_until expires";

const TEMPLATE_ID = /^(?=.{1,40}$)T[1-9][0-9]?-[a-z]+(?:-[a-z]+){0,4}$/;
const PATH_PREFIX = /^(?=.{2,512}$)\/(?:[A-Za-z0-9+=,.@_-]+\/)+$/;
const UNIQUE_ID = /^(AIDA|AROA|AKIA)[A-Z0-9]{12,124}$/;

function originOf(v: Json | undefined, listed: boolean): ManagedOrder["origin"] | null {
  if (!isObject(v)) return null;
  if (v.mode === "never") return exactly(v, ["mode"]) ? { mode: "never" } : null;
  if (!listed || v.mode !== "listed" || !exactly(v, ["mode", "roles", "users"])) return null;
  const roles = principals(v.roles, ROLE_ARN, ROLE_ID);
  const users = principals(v.users, USER_ARN, USER_ID);
  if (roles === null || users === null || roles.length + users.length === 0) return null;
  if ([...roles, ...users].some((p) => NEVER.test(p.arn))) return null;
  return { mode: "listed", roles: Object.freeze(roles), users: Object.freeze(users) };
}

/**
 * A `managed` order body's own fields (the header aside), each within its bounds and the bounds of its template's
 * reach; null otherwise. `created_ms` is the record's own drafting time (its header's `created`): the order starts no
 * earlier, so its rehearsal runs from signing.
 */
export function readManagedOrder(body: JsonObject, created_ms: number): ManagedOrder | null {
  if (!ownFields(body, MANAGED_FIELDS.split(" ")) || body.subtype !== MANAGED) return null;
  const t = body.template;
  if (!isObject(t) || !exactly(t, ["id", "version", "sha256", "release"])) return null;
  const { id, version, sha256, release } = t;
  if (typeof id !== "string" || !TEMPLATE_ID.test(id) || !isInt(version, 1, 9999)) return null;
  if (!isSha256(sha256) || !isReleaseVersion(release)) return null;
  const reach: ManagedReach = MANAGED_OFFSPRING.includes(id) ? "offspring" : "caller";
  const B = MANAGED_BOUNDS;
  const R = B.reach[reach];
  const scope = scopeOf(body.scope);
  const x = body.exclude;
  if (scope === null || !isObject(x) || !exactly(x, ["principals", "paths"])) return null;
  const excluded = list(x.principals, 0, B.exclude.principals, PRINCIPAL_ARN);
  const paths = list(x.paths, 0, B.exclude.paths, PATH_PREFIX);
  const protect = list(body.protect, 0, B.protect, UNIQUE_ID);
  const origin = originOf(body.origin, R.listed);
  if (excluded === null || paths === null || protect === null || origin === null) return null;
  const c = body.caps;
  if (!isObject(c) || !exactly(c, ["per_hour", "per_activation", "live"])) return null;
  const { per_hour, per_activation, live } = c;
  if (!isInt(per_hour, 1, R.per_hour) || !isInt(per_activation, 1, B.per_activation) || !isInt(live, 1, B.live)) {
    return null;
  }
  if (body.class !== "critical" && (body.class !== "standard" || R.critical)) return null;
  if (!isInt(body.box_s, B.box_s.min, B.box_s.max) || body.undo !== "box_end") return null;
  const times = timesOf(body, R.rehearsal_min_s * 1000, created_ms);
  if (times === null) return null;
  return Object.freeze({
    subtype: MANAGED,
    template: Object.freeze({ id, version, sha256, release }),
    reach,
    scope,
    exclude: Object.freeze({ principals: Object.freeze(excluded), paths: Object.freeze(paths) }),
    protect: Object.freeze(protect),
    origin: Object.freeze(origin),
    caps: Object.freeze({ per_hour, per_activation, live }),
    class: body.class,
    box_s: body.box_s,
    undo: body.undo,
    ...times,
  });
}

/** A `defend.order` body of either subtype; null when it is neither or out of bounds. */
export function readOrder(body: JsonObject, created_ms: number): StandingOrder | null {
  return body.subtype === MANAGED ? readManagedOrder(body, created_ms) : readNightWatchOrder(body);
}

/** A `defend.order_end` body: `ref` naming the order by position and hash, and nothing else. */
export function readOrderEnd(body: JsonObject): { readonly seq: number; readonly body_sha256: string } | null {
  if (!ownFields(body, ["ref"]) || !isObject(body.ref) || !exactly(body.ref, ["seq", "body_sha256"])) return null;
  const { seq, body_sha256 } = body.ref;
  if (!isInt(seq, 0, Number.MAX_SAFE_INTEGER) || !isSha256(body_sha256)) return null;
  return { seq, body_sha256 };
}

/** The most would-have-fired events one rehearsal report may count (a report beyond it is refused, not truncated). */
export const MAX_REPORT_EVENTS = 100_000;

export interface OrderReview {
  readonly seq: number;
  readonly body_sha256: string;
  /** What the keeper opened: the report's would-have-fired count and the SHA-256 of its canonical rows. */
  readonly report: { readonly would_fire: number; readonly sha256: string };
}

/**
 * A `defend.order_review` body ("Rehearsal"): a keeper opened the rehearsal report of the `defend.order` that `ref`
 * names. It adds no authority: the order goes live only with one, signed after its rehearsal ended
 * (verifier/standing/night-watch.ts `rehearsing`).
 */
export function readOrderReview(body: JsonObject): OrderReview | null {
  if (!ownFields(body, ["ref", "report"]) || !isObject(body.ref) || !exactly(body.ref, ["seq", "body_sha256"])) {
    return null;
  }
  if (!isObject(body.report) || !exactly(body.report, ["would_fire", "sha256"])) return null;
  const { seq, body_sha256 } = body.ref;
  const { would_fire, sha256 } = body.report;
  if (!isInt(seq, 0, Number.MAX_SAFE_INTEGER) || !isSha256(body_sha256)) return null;
  if (!isInt(would_fire, 0, MAX_REPORT_EVENTS) || !isSha256(sha256)) return null;
  return { seq, body_sha256, report: { would_fire, sha256 } };
}
