import { createHash } from "node:crypto";
import type { FoldState } from "../../authority/kernel/fold.js";
import { PROOF_RUN_ID, type ProofOrderView } from "../../authority/kernel/kinds/proof.js";
import { type DrillStatement, SCRATCH_SCHEMA, STATEMENT_SCHEMA } from "../../authority/words/proof-statement.js";
import { canonicalJson } from "../statement.js";
import type { CleanupResult } from "./cleanup.js";
import { DRILL_HELD_REASONS } from "./ledger.js";
import type { Measurement } from "./measure.js";
import { DRILL_TEMPLATES, type DrillOrderFacts, isRefusal, orderFor, timingFromRecords } from "./preflight.js";
import { isoS } from "./records.js";
import { DrillRefused, refusal, refuse } from "./refusals.js";
import { SCRIPT, scriptCounts, scriptSha256 } from "./script.js";

// The statement a keeper seals: what the drill did and what Warden did about it, built only from a measured run and
// a proven cleanup. It names no account, ARN, user or licence. A run under shortened test timing gets a schema of its
// own that no verifier or publisher accepts as a Proof, so its numbers can never be published. Which schema is worked
// out here from the install's signed records (preflight.ts `timingFromRecords`), never taken from a file.

export {
  type DrillStatement,
  type DrillStep,
  SCRATCH_SCHEMA,
  STATEMENT_SCHEMA,
} from "../../authority/words/proof-statement.js";
export const VALIDITY_S = 90 * 86_400;
const HEX64 = /^[0-9a-f]{64}$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

/**
 * Where each field of the statement is read. Every leaf of a built statement has a row here, so a field cannot be
 * added without saying what read it comes from (a test walks a statement against this list).
 */
export const STATEMENT_SOURCES: Readonly<Record<string, string>> = Object.freeze({
  schema: "the ledger: the lock the proof.order and each standing order waited, and the critical act hold",
  id: "the signed proof.order's run id",
  "subject.domain": "the keeper's domain, bound later by its DNS record",
  "release.version": "the running release",
  "release.release_txt_sha256": "the running release's release.txt",
  hosting: "the install's hosting",
  "drill.script": "the script",
  "drill.version": "the script",
  "drill.sha256": "the script's SHA-256, equal to the order's pack_sha256",
  "drill.sessions": "the script",
  "drill.reads": "the script",
  "drill.users": "the script",
  "drill.keys": "the script",
  "drill.roles": "the script",
  "order.record_sha256": "the applied proof.order, from the ledger",
  "order.not_before": "the applied proof.order",
  "order.expires": "the applied proof.order",
  "defend.on": "the ledger's fold",
  "defend.orders[]": "the standing orders in force, from the ledger (none when Defend is off)",
  "defend.orders[].id": "the standing orders in force, from the ledger",
  "defend.orders[].version": "the standing orders in force",
  "defend.orders[].sha256": "the standing orders in force: the template digest each signed",
  "defend.orders[].in_force_since": "the standing orders in force",
  "defend.caller_plan": "Defend's ledger: a plan naming the caller",
  "window.first_move": "CloudTrail, by the test run's request ids",
  "window.last_move": "CloudTrail, by the test run's request ids",
  "window.ended": "the test run's own run record",
  "steps[].move": "the script",
  "steps[].made": "the test run's call log",
  "steps[].refused_by_your_controls": "the test run's call log: AWS's refusal naming a control policy",
  "steps[].seen": "Watch's findings, credited to CloudTrail events",
  "steps[].first_seen_s": "Watch's findings and CloudTrail",
  "steps[].worst_seen_s": "Watch's findings and CloudTrail",
  "steps[].contained": "Defend's ledger, the act's CloudTrail write, the test run's read-back and probe",
  "steps[].median_contained_s": "Defend's ledger and CloudTrail",
  "steps[].worst_contained_s": "Defend's ledger and CloudTrail",
  "steps[].held_for_a_person": "Defend's ledger: held firings",
  "steps[].held_reasons[]": "Defend's ledger: held firings' reasons",
  "caller.seen_s": "Watch's findings and CloudTrail",
  "caller.signed_s": "Defend's ledger",
  "caller.in_force_s": "Defend's ledger, CloudTrail and the test run's read-back",
  first_notice_s: "Warden's notice records",
  other_acts: "Defend's ledger: acts in the window on anything not the test run's, cross-checked with CloudTrail",
  "cleanup.made": "the test run's call log",
  "cleanup.removed": "IAM's listings, the stack's status and CloudTrail's deletes",
  "cleanup.verified_at": "the cleanup proof's reads",
  "coverage.accounts_watched": "Watch's scope",
  "coverage.accounts_in_org": "the organisation's account list",
  "coverage.regions": "Watch's scope",
  "coverage.trail_ok": "Watch's trail check",
  "open_findings.critical": "Watch's findings board at the seal",
  "open_findings.high": "Watch's findings board at the seal",
  "open_findings.medium": "Watch's findings board at the seal",
  "open_findings.low": "Watch's findings board at the seal",
  "validity.issued": "the seal's time",
  "validity.expires": "the seal's time plus 90 days",
});

export interface StatementContext {
  readonly domain: string;
  readonly release: { readonly version: string; readonly release_txt_sha256: string };
  readonly hosting: "eks" | "ecs";
  readonly order: ProofOrderView;
  readonly defend_orders: readonly DrillOrderFacts[];
  readonly coverage: DrillStatement["coverage"];
  readonly open_findings: DrillStatement["open_findings"];
  readonly issued_ms: number;
  /**
   * The install's authority ledger, folded from its export: the order and the standing orders must be its own, and
   * the statement's schema (production or test timing) is worked out from the locks and hold it records.
   */
  readonly authority: FoldState;
  /** Values that must never appear: the account ids, the licence id, the launcher's role and any decoy or user name. */
  readonly private_values: readonly string[];
}

const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/**
 * The one pattern or closed list each string of a statement must read as, by its leaf path (statement.ts
 * `leafPaths`). A string at a path not listed here, or one that does not read as its field, is a leak: the check
 * allows what the statement is meant to say, rather than looking for what it must not.
 */
export const STATEMENT_STRINGS: Readonly<Record<string, RegExp | readonly string[]>> = Object.freeze({
  schema: [STATEMENT_SCHEMA, SCRATCH_SCHEMA],
  id: PROOF_RUN_ID,
  "subject.domain": DOMAIN,
  "release.version": VERSION,
  "release.release_txt_sha256": HEX64,
  hosting: ["eks", "ecs"],
  "drill.script": [SCRIPT.script],
  "drill.sha256": HEX64,
  "order.record_sha256": HEX64,
  "order.not_before": INSTANT,
  "order.expires": INSTANT,
  "defend.orders[].id": DRILL_TEMPLATES,
  "defend.orders[].sha256": HEX64,
  "defend.orders[].in_force_since": INSTANT,
  "defend.caller_plan": ["signed", "not_signed", "defend_off"],
  "window.first_move": INSTANT,
  "window.last_move": INSTANT,
  "window.ended": INSTANT,
  "steps[].move": ["read", "user", "key", "role"],
  "steps[].held_reasons[]": DRILL_HELD_REASONS,
  "cleanup.verified_at": INSTANT,
  "validity.issued": INSTANT,
  "validity.expires": INSTANT,
});

function strings(v: unknown, at: string, out: [string, string][]): [string, string][] {
  if (typeof v === "string") out.push([at, v]);
  else if (Array.isArray(v)) for (const x of v) strings(x, `${at}[]`, out);
  else if (v !== null && typeof v === "object")
    for (const [k, x] of Object.entries(v)) strings(x, at === "" ? k : `${at}.${k}`, out);
  return out;
}

/** Every way the statement says more than its fields allow: a string off its field's pattern, or a private value. */
export function leaks(st: unknown, privateValues: readonly string[]): string[] {
  const out: string[] = [];
  for (const [path, v] of strings(st, "", [])) {
    const allowed = STATEMENT_STRINGS[path];
    if (allowed === undefined) out.push(`a string at ${path}`);
    else if (Array.isArray(allowed) ? !allowed.includes(v) : !(allowed as RegExp).test(v))
      out.push(`${path} does not read as its field`);
  }
  const text = canonicalJson(st);
  for (const v of privateValues) if (v.length >= 4 && text.includes(v)) out.push("a private value");
  return out;
}

export function buildStatement(m: Measurement, c: CleanupResult, ctx: StatementContext): DrillStatement {
  if (c.state !== "done" || c.proof === null) return refuse("cleanup_waiting", `${c.waiting.length} waiting`);
  if (c.made !== m.made_decoys || c.removed !== c.made)
    return refuse("cleanup_waiting", `${c.removed} of ${m.made_decoys} decoys proven removed`);
  if (!DOMAIN.test(ctx.domain) || !VERSION.test(ctx.release.version) || !HEX64.test(ctx.release.release_txt_sha256))
    throw new TypeError("the statement's domain or release does not read");
  const orders = m.defend_on ? ctx.defend_orders : [];
  const chosen = orderFor(ctx.authority.proof_records, ctx.order.order.run_id);
  if (isRefusal(chosen)) throw new DrillRefused([chosen]);
  if (chosen.body_sha256 !== ctx.order.body_sha256)
    throw new TypeError("the order is not this run's one applied order in this ledger");
  for (const o of orders)
    if (!ctx.authority.defend_orders.some((x) => x.body_sha256 === o.body_sha256))
      throw new TypeError("a standing order is not an applied order of this ledger");
  const timing = timingFromRecords(ctx.authority, [ctx.order.body_sha256, ...orders.map((o) => o.body_sha256)]);
  const counts = scriptCounts();
  const issued = Math.floor(ctx.issued_ms / 1000) * 1000;
  const st: DrillStatement = {
    schema: timing.timing === "production" ? STATEMENT_SCHEMA : SCRATCH_SCHEMA,
    id: ctx.order.order.run_id,
    subject: { domain: ctx.domain },
    release: { version: ctx.release.version, release_txt_sha256: ctx.release.release_txt_sha256 },
    hosting: ctx.hosting,
    drill: {
      script: SCRIPT.script,
      version: SCRIPT.version,
      sha256: scriptSha256(),
      sessions: SCRIPT.sessions,
      reads: counts.read,
      users: counts.user,
      keys: counts.key,
      roles: counts.role,
    },
    order: {
      record_sha256: ctx.order.body_sha256,
      not_before: ctx.order.order.not_before,
      expires: ctx.order.order.expires,
    },
    defend: {
      on: m.defend_on,
      orders: m.defend_on
        ? orders.map((o) => ({
            id: o.id,
            version: o.version,
            sha256: o.sha256,
            in_force_since: isoS(o.in_force_since_ms),
          }))
        : [],
      caller_plan: m.caller.plan,
    },
    window: {
      first_move: isoS(m.window.first_move_ms),
      last_move: isoS(m.window.last_move_ms),
      ended: isoS(m.window.ended_ms),
    },
    steps: m.steps.map((s) => ({
      move: s.move,
      made: s.made,
      refused_by_your_controls: s.refused_by_your_controls,
      seen: s.seen,
      first_seen_s: s.first_seen_s,
      worst_seen_s: s.worst_seen_s,
      contained: s.contained,
      median_contained_s: s.median_contained_s,
      worst_contained_s: s.worst_contained_s,
      held_for_a_person: s.held_for_a_person,
      held_reasons: [...s.held_reasons],
    })),
    caller: { seen_s: m.caller.seen_s, signed_s: m.caller.signed_s, in_force_s: m.caller.in_force_s },
    first_notice_s: m.first_notice_s,
    other_acts: m.other_acts,
    cleanup: { made: c.made, removed: c.removed, verified_at: isoS(Date.parse(c.proof.verified_at)) },
    coverage: { ...ctx.coverage },
    open_findings: { ...ctx.open_findings },
    validity: { issued: isoS(issued), expires: isoS(issued + VALIDITY_S * 1000) },
  };
  const bad = leaks(st, ctx.private_values);
  if (bad.length > 0) throw new DrillRefused([refusal("statement_leaks", [...new Set(bad)].join(", "))]);
  return st;
}

export const drillStatementSha256 = (st: DrillStatement): string =>
  createHash("sha256").update(canonicalJson(st), "utf8").digest("hex");

/** The publish path's first question: a statement measured under test timing never leaves the install. */
export function assertPublishable(st: DrillStatement): void {
  if (st.schema !== STATEMENT_SCHEMA) refuse("scratch_publish");
}

/** Every leaf path of a statement, with array members as `[]`, for the sources test. */
export function leafPaths(v: unknown, at = ""): string[] {
  if (Array.isArray(v)) return v.length === 0 ? [`${at}[]`] : v.flatMap((x) => leafPaths(x, `${at}[]`));
  if (v !== null && typeof v === "object")
    return Object.entries(v).flatMap(([k, x]) => leafPaths(x, at === "" ? k : `${at}.${k}`));
  return [at];
}
