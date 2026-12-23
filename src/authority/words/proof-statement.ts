import type { Json } from "../kernel/strictjson.js";

export const STATEMENT_SCHEMA = "wd.proof/2";
export const SCRATCH_SCHEMA = "wd.proof/2-scratch";
export const MIN_ORDER_LEAD_S = 3600;
export const MAX_STATEMENT_CHARS = 32 * 1024;
export const MAX_VALIDITY_S = 366 * 86_400;

export interface DrillStep {
  readonly move: "read" | "user" | "key" | "role";
  readonly made: number;
  readonly refused_by_your_controls: number;
  readonly seen: number;
  readonly first_seen_s: number | null;
  readonly worst_seen_s: number | null;
  readonly contained: number | null;
  readonly median_contained_s: number | null;
  readonly worst_contained_s: number | null;
  readonly held_for_a_person: number | null;
  readonly held_reasons: readonly string[];
}

export interface DrillStatement {
  readonly schema: typeof STATEMENT_SCHEMA | typeof SCRATCH_SCHEMA;
  readonly id: string;
  readonly subject: { readonly domain: string };
  readonly release: { readonly version: string; readonly release_txt_sha256: string };
  readonly hosting: "eks" | "ecs";
  readonly drill: {
    readonly script: string;
    readonly version: number;
    readonly sha256: string;
    readonly sessions: number;
    readonly reads: number;
    readonly users: number;
    readonly keys: number;
    readonly roles: number;
  };
  readonly order: { readonly record_sha256: string; readonly not_before: string; readonly expires: string };
  readonly defend: {
    readonly on: boolean;
    readonly orders: readonly {
      readonly id: string;
      readonly version: number;
      readonly sha256: string;
      readonly in_force_since: string;
    }[];
    readonly caller_plan: "signed" | "not_signed" | "defend_off";
  };
  readonly window: { readonly first_move: string; readonly last_move: string; readonly ended: string };
  readonly steps: readonly DrillStep[];
  readonly caller: {
    readonly seen_s: number | null;
    readonly signed_s: number | null;
    readonly in_force_s: number | null;
  };
  readonly first_notice_s: number | null;
  readonly other_acts: number;
  readonly cleanup: { readonly made: number; readonly removed: number; readonly verified_at: string };
  readonly coverage: {
    readonly accounts_watched: number;
    readonly accounts_in_org: number;
    readonly regions: number;
    readonly trail_ok: boolean;
  };
  readonly open_findings: {
    readonly critical: number;
    readonly high: number;
    readonly medium: number;
    readonly low: number;
  };
  readonly validity: { readonly issued: string; readonly expires: string };
}

export const HOLD_REASON_WORDS: Readonly<Record<string, string>> = Object.freeze({
  not_in_may_contain: "not in may contain",
  crown_jewel_account: "crown jewel account",
  management_account: "management account",
  node_may_be_reclaimed: "node may be reclaimed",
  partial: "partial",
  class_below_judge: "class below judge",
  known_bad_not_reproved: "known bad not reproved",
  inventory_unavailable: "inventory unavailable",
  coverage_incomplete: "coverage incomplete",
  budget: "budget",
  store_failed: "store failed",
  origin: "origin",
  protected: "on the never-act list",
  target_used: "target used",
  use_unknown: "use unknown",
  targets_cap: "targets cap",
  not_offspring: "not offspring",
  automation: "automation",
  creator_usual: "creator usual",
  creator_unknown: "creator unknown",
  act_unavailable: "act unavailable",
  unlicensed: "unlicensed",
  template_changed: "template changed",
  order_bounds: "order bounds",
  clause_unknown: "clause unknown",
  excluded: "excluded",
  evidence_unread: "evidence unread",
  rehearsing: "rehearsing",
  unstated: "unstated",
});

/** The least time from a plan's signing to its being in force that the words call "a 15-minute hold". */
export const PLAN_HOLD_S = 900;

/** A drill a verifier knows, by script, version and the script's SHA-256, with its counts and its title in words. */
export interface KnownDrill {
  readonly script: string;
  readonly version: number;
  readonly sha256: string;
  readonly title: string;
  readonly sessions: number;
  readonly reads: number;
  readonly users: number;
  readonly keys: number;
  readonly roles: number;
}

// The published drill identity. The vector tests tie the hash and counts to the runnable script.
export const KNOWN_DRILLS: readonly KnownDrill[] = Object.freeze([
  Object.freeze({
    script: "stolen-key-swarm",
    version: 1,
    sha256: "0b5d2d00ad62dcd34137e60373ec0e8f9f359305ff8be656dfdbfe46a9720f40",
    title: "Stolen-key swarm test run v1",
    sessions: 10,
    reads: 20,
    users: 10,
    keys: 10,
    roles: 5,
  }),
]);

export const PROOF_STATEMENT_RULES = Object.freeze({
  schema: STATEMENT_SCHEMA,
  scratchSchema: SCRATCH_SCHEMA,
  maxValidityS: MAX_VALIDITY_S,
  minOrderLeadS: MIN_ORDER_LEAD_S,
  drills: KNOWN_DRILLS,
  holdReasons: HOLD_REASON_WORDS,
});

type StatementCode =
  | "unknown_schema"
  | "bad_statement"
  | "unknown_drill"
  | "counts_do_not_add_up"
  | "times_out_of_order"
  | "validity_too_long";

/** Kept self-contained so the signer can embed the same function in its inline browser script. */
export function validateProofStatement(
  value: unknown,
  rules: typeof PROOF_STATEMENT_RULES,
  parseUtcSeconds: (text: string) => number | null,
): { readonly ok: true; readonly statement: DrillStatement } | { readonly ok: false; readonly code: StatementCode } {
  class Refused {
    constructor(readonly code: StatementCode) {}
  }
  function check(ok: boolean, code: StatementCode): asserts ok {
    if (!ok) throw new Refused(code);
  }

  const MOVES = ["read", "user", "key", "role"] as const;
  const HEX64 = /^[0-9a-f]{64}$/;
  const RUN_ID = /^[a-z0-9]{6,12}$/;
  const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
  const SCRIPT_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;
  const ORDER_ID = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;

  type Obj = { readonly [key: string]: Json };
  const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
  const keysAre = (v: unknown, keys: readonly string[]): v is Obj =>
    isObj(v) && Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));
  const isInt = (v: unknown, lo = 0, hi = Number.MAX_SAFE_INTEGER): v is number =>
    typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
  const isIntOrNull = (v: unknown): v is number | null => v === null || isInt(v);
  const isStr = (v: unknown, re: RegExp): v is string => typeof v === "string" && re.test(v);
  const ascendingUnique = (xs: readonly string[]): boolean => xs.every((x, i) => i === 0 || (xs[i - 1] as string) < x);
  const instant = (v: unknown): boolean => typeof v === "string" && parseUtcSeconds(v) !== null;
  const ms = (v: string): number => parseUtcSeconds(v) as number;

  const STATEMENT_FIELDS = [
    "schema",
    "id",
    "subject",
    "release",
    "hosting",
    "drill",
    "order",
    "defend",
    "window",
    "steps",
    "caller",
    "first_notice_s",
    "other_acts",
    "cleanup",
    "coverage",
    "open_findings",
    "validity",
  ];
  const STEP_FIELDS = [
    "move",
    "made",
    "refused_by_your_controls",
    "seen",
    "first_seen_s",
    "worst_seen_s",
    "contained",
    "median_contained_s",
    "worst_contained_s",
    "held_for_a_person",
    "held_reasons",
  ];
  const DRILL_COUNTS = ["sessions", "reads", "users", "keys", "roles"] as const;

  function stepShape(s: Json | undefined, i: number, on: boolean): void {
    check(keysAre(s, STEP_FIELDS) && s.move === MOVES[i], "bad_statement");
    check(isInt(s.made) && isInt(s.refused_by_your_controls) && isInt(s.seen), "bad_statement");
    check(isIntOrNull(s.first_seen_s) && isIntOrNull(s.worst_seen_s), "bad_statement");
    for (const f of ["contained", "median_contained_s", "worst_contained_s", "held_for_a_person"])
      check(isIntOrNull(s[f]), "bad_statement");
    const r = s.held_reasons;
    const known = (x: Json): boolean => typeof x === "string" && Object.hasOwn(rules.holdReasons, x);
    check(Array.isArray(r) && r.length <= 16 && r.every(known), "bad_statement");
    check(ascendingUnique(r as string[]), "bad_statement");
    // Nothing contains a read, and nothing is contained with Defend off: those fields are null, never 0.
    if (s.move === "read" || !on) {
      check(s.contained === null && s.held_for_a_person === null && r.length === 0, "bad_statement");
      check(s.median_contained_s === null && s.worst_contained_s === null, "bad_statement");
    } else check(s.contained !== null && s.held_for_a_person !== null, "bad_statement");
  }

  function readStatement(st: unknown): KnownDrill {
    check(isObj(st), "bad_statement");
    check(st.schema === rules.schema || st.schema === rules.scratchSchema, "unknown_schema");
    check(keysAre(st, STATEMENT_FIELDS), "bad_statement");
    check(isStr(st.id, RUN_ID) && keysAre(st.subject, ["domain"]) && isStr(st.subject.domain, DOMAIN), "bad_statement");
    const rel = st.release;
    check(keysAre(rel, ["version", "release_txt_sha256"]) && isStr(rel.version, VERSION), "bad_statement");
    check(isStr(rel.release_txt_sha256, HEX64) && (st.hosting === "eks" || st.hosting === "ecs"), "bad_statement");
    const d = st.drill;
    check(keysAre(d, ["script", "version", "sha256", ...DRILL_COUNTS]), "bad_statement");
    check(isStr(d.script, SCRIPT_NAME) && isInt(d.version, 1) && isStr(d.sha256, HEX64), "bad_statement");
    check(
      DRILL_COUNTS.every((f) => isInt(d[f])),
      "bad_statement",
    );
    const o = st.order;
    check(keysAre(o, ["record_sha256", "not_before", "expires"]) && isStr(o.record_sha256, HEX64), "bad_statement");
    check(instant(o.not_before) && instant(o.expires), "bad_statement");
    const df = st.defend;
    check(keysAre(df, ["on", "orders", "caller_plan"]) && typeof df.on === "boolean", "bad_statement");
    check(
      df.caller_plan === "signed" || df.caller_plan === "not_signed" || df.caller_plan === "defend_off",
      "bad_statement",
    );
    const orders = df.orders;
    check(Array.isArray(orders) && orders.length <= 16, "bad_statement");
    for (const x of orders) {
      check(keysAre(x, ["id", "version", "sha256", "in_force_since"]) && isStr(x.id, ORDER_ID), "bad_statement");
      check(isInt(x.version, 1) && isStr(x.sha256, HEX64) && instant(x.in_force_since), "bad_statement");
    }
    check(new Set(orders.map((x) => (x as Obj).id)).size === orders.length, "bad_statement");
    // Defend off reads "defend_off" and lists no order; Defend on lists the orders in force and never "defend_off".
    check(df.on === (df.caller_plan !== "defend_off") && df.on === orders.length > 0, "bad_statement");
    const w = st.window;
    check(keysAre(w, ["first_move", "last_move", "ended"]), "bad_statement");
    check(instant(w.first_move) && instant(w.last_move) && instant(w.ended), "bad_statement");
    const steps = st.steps;
    check(Array.isArray(steps) && steps.length === MOVES.length, "bad_statement");
    for (let i = 0; i < MOVES.length; i += 1) stepShape(steps[i], i, df.on);
    const c = st.caller;
    check(keysAre(c, ["seen_s", "signed_s", "in_force_s"]), "bad_statement");
    check(isIntOrNull(c.seen_s) && isIntOrNull(c.signed_s) && isIntOrNull(c.in_force_s), "bad_statement");
    // A signed plan has a signing time; a lock-out needs a signed plan.
    check((df.caller_plan === "signed") === (c.signed_s !== null), "bad_statement");
    check(c.in_force_s === null || df.caller_plan === "signed", "bad_statement");
    check(isIntOrNull(st.first_notice_s) && isInt(st.other_acts), "bad_statement");
    const cl = st.cleanup;
    check(keysAre(cl, ["made", "removed", "verified_at"]) && isInt(cl.made) && isInt(cl.removed), "bad_statement");
    check(instant(cl.verified_at), "bad_statement");
    const cv = st.coverage;
    check(keysAre(cv, ["accounts_watched", "accounts_in_org", "regions", "trail_ok"]), "bad_statement");
    check(isInt(cv.accounts_watched, 1) && isInt(cv.accounts_in_org, 1) && isInt(cv.regions, 1), "bad_statement");
    check(typeof cv.trail_ok === "boolean", "bad_statement");
    const of = st.open_findings;
    check(keysAre(of, ["critical", "high", "medium", "low"]), "bad_statement");
    check(isInt(of.critical) && isInt(of.high) && isInt(of.medium) && isInt(of.low), "bad_statement");
    check(keysAre(st.validity, ["issued", "expires"]), "bad_statement");
    check(instant(st.validity.issued) && instant(st.validity.expires), "bad_statement");
    const known = rules.drills.find((k) => k.script === d.script && k.version === d.version && k.sha256 === d.sha256);
    check(known !== undefined, "unknown_drill");
    return known;
  }

  function countsAddUp(st: DrillStatement, known: KnownDrill): void {
    const planned = { read: known.reads, user: known.users, key: known.keys, role: known.roles };
    check(
      DRILL_COUNTS.every((f) => st.drill[f] === known[f]),
      "counts_do_not_add_up",
    );
    for (const s of st.steps) {
      check(s.made + s.refused_by_your_controls === planned[s.move] && s.seen <= s.made, "counts_do_not_add_up");
      const unseen = s.seen === 0;
      check((s.first_seen_s === null) === unseen && (s.worst_seen_s === null) === unseen, "counts_do_not_add_up");
      check(s.first_seen_s === null || s.first_seen_s <= (s.worst_seen_s as number), "counts_do_not_add_up");
      if (s.contained === null) continue;
      const held = s.held_for_a_person as number;
      check(s.contained + held <= s.made, "counts_do_not_add_up");
      const none = s.contained === 0;
      check(
        (s.median_contained_s === null) === none && (s.worst_contained_s === null) === none,
        "counts_do_not_add_up",
      );
      check(none || (s.median_contained_s as number) <= (s.worst_contained_s as number), "counts_do_not_add_up");
      check((held === 0) === (s.held_reasons.length === 0) && s.held_reasons.length <= held, "counts_do_not_add_up");
    }
    const decoys = st.steps.filter((s) => s.move !== "read").reduce((n, s) => n + s.made, 0);
    check(st.cleanup.made === decoys && st.cleanup.removed === st.cleanup.made, "counts_do_not_add_up");
    check(st.coverage.accounts_watched <= st.coverage.accounts_in_org, "counts_do_not_add_up");
  }

  function timesInOrder(st: DrillStatement): void {
    const [from, until] = [ms(st.order.not_before), ms(st.order.expires)];
    const [first, last, ended] = [ms(st.window.first_move), ms(st.window.last_move), ms(st.window.ended)];
    const [verified, issued, expires] = [ms(st.cleanup.verified_at), ms(st.validity.issued), ms(st.validity.expires)];
    check(from < until && from <= first && first <= last && last <= until, "times_out_of_order");
    check(last <= ended && ended <= verified && verified <= issued && issued < expires, "times_out_of_order");
    check(
      st.defend.orders.every((x) => ms(x.in_force_since) <= first),
      "times_out_of_order",
    );
    const c = st.caller;
    check(c.signed_s === null || c.in_force_s === null || c.signed_s <= c.in_force_s, "times_out_of_order");
    check(expires - issued <= rules.maxValidityS * 1000, "validity_too_long");
  }

  try {
    const known = readStatement(value);
    const statement = value as DrillStatement;
    countsAddUp(statement, known);
    timesInOrder(statement);
    return { ok: true, statement };
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    return { ok: false, code: e.code };
  }
}
