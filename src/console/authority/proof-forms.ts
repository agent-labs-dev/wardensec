import { readBody } from "../../authority/kernel/body.js";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { lockRow } from "../../authority/kernel/classes.js";
import { parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { DecisionView, FoldState } from "../../authority/kernel/fold.js";
import {
  PROOF_BOUNDS,
  PROOF_LEVELS,
  PROOF_WITHDRAW_REASONS,
  type ProofOrderView,
  readProofOrder,
  readProofSeal,
} from "../../authority/kernel/kinds/proof.js";
import { isObject, type JsonObject } from "../../authority/kernel/kinds/read.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import {
  MIN_ORDER_LEAD_S,
  PROOF_STATEMENT_RULES,
  type SCRATCH_SCHEMA,
  STATEMENT_SCHEMA,
  validateProofStatement,
} from "../../authority/words/proof-statement.js";
import { sha256Hex } from "../../model/primitives.js";
import { PROOF_RECORD_NOTE } from "../../proof/wdp2/note.js";
import { MAX_STATEMENT_CHARS } from "../../signer/limits.js";
import type { ProofFormRefusal } from "../words/proof.js";

// The stolen-key test's four signed records, drafted the way Settings › Defend drafts a standing order: the form names
// what a person or the run's own plan chose, the console reads everything else from the ledger, and the class is the
// kernel's for the kind. Nothing here signs or writes: draft.ts builds the body, the signer page shows the kernel's
// words, and the kernel in every folder decides.
//
//   proof.order     the run's id, the three hashes the run's plan rendered (its script, its role's permissions, the
//                   stack it makes), one account, one Region and the window. The rest is fixed to what a test run is:
//                   no cluster, no CloudTrail Lake, the trail as its record, the longest scan interval the kernel takes
//                   (an order in force never makes Watch scan faster than the install's own timing) and a ceiling of
//                   one dollar the run's free calls never reach.
//   proof.seal      the order's record and the statement the run built. The statement must name that order: its run
//                   id, the script's hash, the order record's hash and the window (`proof_seal_mismatch`).
//   proof.publish   the signed statement's record, the statement itself and the level. The statement must be the one
//                   signed there and must come from production timing (`proof_rig_statement`).
//
// A seal and a publication hand the signer page the statement's text beside the body: the page hashes it itself,
// refuses it unless the hash is the body's `statement_sha256`, and shows the domain, the timing and the result lines.
//   proof.withdraw  the publication's record and a closed reason.
//
// The hashes a statement and its records carry, as the drill Proof's design (section 3) fixes them: the statement's
// hash is SHA-256 over its canonical JSON (RFC 8785, the kernel's canon); the seal's `ref.body_sha256` is the order
// record's body hash; the order's `run_id` and `pack_sha256` equal the statement's `id` and `drill.sha256`.
//
// `publishReady` is the gate any hand-off of a publication to the public log passes (`proof_publish_early`): only an
// applied publication that waited the access row's lock leaves the install, and it rechecks the statement as the form
// did. `differsFromTestRun` is what `authority submit` and offline signing refuse.

export const PROOF_FORM_KINDS = Object.freeze([
  "proof.order",
  "proof.seal",
  "proof.publish",
  "proof.withdraw",
] as const);
export type ProofFormKind = (typeof PROOF_FORM_KINDS)[number];

/** The field every test run form carries, so the draft route knows the form is one of these. */
export const PROOF_FORM_FIELD = "proof_form";

/** The statement schemas a run builds: production timing, and the scratch one a build with shortened waits gets. */
export { SCRATCH_SCHEMA, STATEMENT_SCHEMA } from "../../authority/words/proof-statement.js";

/** What a test run's order fixes, whatever the form says. */
export const TEST_RUN_ORDER = Object.freeze({
  ceiling_usd_cents: 100,
  lake_line_cents: 0,
  scan_interval_s: PROOF_BOUNDS.max_scan_interval_s,
  anchor: "trail",
});

/**
 * Whether a test run record differs from what the console drafts: any of the four kinds with another note, or an order
 * with other fixed values (more than one account or Region, a cluster, or a value of TEST_RUN_ORDER changed). Read from
 * the body's exact text; anything unreadable differs. `authority submit` and offline signing refuse such a record
 * (`proof_not_test_run`), so the same sentences never sign a record the console would not draft.
 */
export function differsFromTestRun(kind: string, bodyText: string): boolean {
  if (!(PROOF_FORM_KINDS as readonly string[]).includes(kind)) return false;
  const parsed = parseCanonical(bodyText);
  if (!parsed.ok || !isObject(parsed.value)) return true;
  const b = parsed.value;
  if (b.note !== PROOF_RECORD_NOTE) return true;
  if (kind !== "proof.order") return false;
  const scope = b.scope;
  const many = (v: Json | undefined, n: number): boolean => Array.isArray(v) && v.length === n;
  const fixed = Object.entries(TEST_RUN_ORDER).every(([k, v]) => b[k] === v);
  return !(isObject(scope) && many(scope.accounts, 1) && many(scope.regions, 1) && many(scope.clusters, 0) && fixed);
}

export type ProofFormOutcome =
  | {
      readonly ok: true;
      readonly kind: ProofFormKind;
      readonly cls: "defend" | "loud" | "access" | "restraint";
      readonly fields: string;
      /** The statement's exact text, for a seal or a publication: the signer page hashes it and shows what it says. */
      readonly statement?: string;
      readonly proofRecords?: readonly string[];
    }
  | { readonly ok: false; readonly refusal: ProofFormRefusal };

const no = (refusal: ProofFormRefusal): ProofFormOutcome => ({ ok: false, refusal });

/** Whether this posted form is a test run form for one of its kinds. */
export function isProofForm(kind: string, form: URLSearchParams | null): form is URLSearchParams {
  return form?.has(PROOF_FORM_FIELD) === true && (PROOF_FORM_KINDS as readonly string[]).includes(kind);
}

/** One value the form posted exactly once, trimmed; null when it is missing, repeated or longer than `max`. */
function one(form: URLSearchParams, name: string, max = 256): string | null {
  const all = form.getAll(name);
  if (all.length !== 1) return null;
  const v = (all[0] ?? "").trim();
  return v.length > max ? null : v;
}

const SEQ = /^[1-9][0-9]{0,15}$/;
function seqOf(form: URLSearchParams, name: string): number | null {
  const v = one(form, name, 16);
  return v !== null && SEQ.test(v) ? Number(v) : null;
}

/** The facts of a statement the signing path checks, read from its exact canonical text; null when it is not one. */
export interface StatementFacts {
  readonly sha256: string;
  readonly schema: typeof STATEMENT_SCHEMA | typeof SCRATCH_SCHEMA;
  readonly id: string;
  readonly issued: string;
  readonly first_move: string;
  readonly expires: string;
  readonly script_sha256: string;
  readonly order: { readonly record_sha256: string; readonly not_before: string; readonly expires: string };
}

export function readStatement(text: string): StatementFacts | null {
  if (text.length === 0 || text.length > MAX_STATEMENT_CHARS) return null;
  const parsed = parseCanonical(text);
  if (!parsed.ok) return null;
  const checked = validateProofStatement(parsed.value, PROOF_STATEMENT_RULES, parseUtcSeconds);
  if (!checked.ok) return null;
  const s = checked.statement;
  return {
    sha256: sha256Hex(text),
    schema: s.schema,
    id: s.id,
    issued: s.validity.issued,
    first_move: s.window.first_move,
    expires: s.validity.expires,
    script_sha256: s.drill.sha256,
    order: s.order,
  };
}

/** Whether a statement names exactly this order: its run, its script, its record and its window. */
export function statementMatchesOrder(st: StatementFacts, o: ProofOrderView): boolean {
  return (
    st.id === o.order.run_id &&
    st.script_sha256 === o.order.pack_sha256 &&
    st.order.record_sha256 === o.body_sha256 &&
    st.order.not_before === o.order.not_before &&
    st.order.expires === o.order.expires
  );
}

const decisionAt = (state: FoldState, kind: string, seq: number): DecisionView | undefined =>
  state.decisions.find((d) => d.kind === kind && d.seq === seq);

/**
 * Whether the order a statement came from waited its own production lock: the pair lock with two approvers, the solo
 * lock with one. A build with shortened test waits applies every lock in minutes, below either.
 */
function productionTiming(state: FoldState, orderBody: string): boolean {
  const d = state.decisions.find((x) => x.kind === "proof.order" && x.body_sha256 === orderBody);
  if (d === undefined) return false;
  const row = lockRow("defend.order");
  return d.lock_s >= (d.solo ? row.solo_lock_s : row.lock_s);
}

function orderFields(form: URLSearchParams, nowMs: number): ProofFormOutcome {
  const run_id = one(form, "run_id", 32);
  const account = one(form, "account", 12);
  const region = one(form, "region", 32);
  const hashes = ["pack_sha256", "boundary_sha256", "change_set_sha256"].map((k) => one(form, k, 64));
  const not_before = one(form, "not_before", 20);
  const expires = one(form, "expires", 20);
  const [pack_sha256, boundary_sha256, change_set_sha256] = hashes;
  if (run_id === null || account === null || region === null || not_before === null || expires === null)
    return no("bad_form");
  const fields: Record<string, Json> = {
    run_id,
    pack_sha256: pack_sha256 ?? "",
    boundary_sha256: boundary_sha256 ?? "",
    change_set_sha256: change_set_sha256 ?? "",
    scope: { accounts: [account], regions: [region], clusters: [] },
    ...TEST_RUN_ORDER,
    not_before,
    expires,
  };
  // The kernel's own reader, against the second the draft will stamp as `created`.
  if (readProofOrder(fields as JsonObject, Math.floor(nowMs / 1000) * 1000) === null) return no("bad_form");
  return { ok: true, kind: "proof.order", cls: "defend", fields: canon(fields) };
}

async function proofRecord(
  body: (sha: string) => Promise<string | null>,
  sha: string,
  kind: "proof.order" | "proof.seal",
) {
  try {
    const text = await body(sha);
    if (text === null || sha256Hex(text) !== sha) return null;
    const r = readBody(text);
    if (
      !r.ok ||
      r.header.kind !== kind ||
      r.header.note !== PROOF_RECORD_NOTE ||
      r.header.link === null ||
      !("prev" in r.header.link)
    )
      return null;
    return { ...r, text };
  } catch {
    return null;
  }
}

function orderLead(st: StatementFacts, created: number): boolean {
  return (
    st.schema !== STATEMENT_SCHEMA || (parseUtcSeconds(st.first_move) as number) - created >= MIN_ORDER_LEAD_S * 1000
  );
}

async function sealFields(
  form: URLSearchParams,
  state: FoldState,
  nowMs: number,
  body: (sha: string) => Promise<string | null>,
): Promise<ProofFormOutcome> {
  const seq = seqOf(form, "order");
  const text = one(form, "statement", MAX_STATEMENT_CHARS) ?? "";
  const st = readStatement(text);
  if (
    seq === null ||
    st === null ||
    (parseUtcSeconds(st.issued) as number) > nowMs ||
    (parseUtcSeconds(st.expires) as number) <= nowMs
  )
    return no("bad_form");
  const o = state.proof_records.orders.find((x) => x.seq === seq);
  if (o === undefined || (o.ended_at !== null && o.ended_at <= nowMs)) return no("no_order");
  if (o.sealed !== null) return no("already_signed");
  if (!statementMatchesOrder(st, o)) return no("proof_seal_mismatch");
  const order = await proofRecord(body, o.body_sha256, "proof.order");
  if (order === null) return no("unread");
  if (!orderLead(st, parseUtcSeconds(order.header.created) as number)) return no("proof_rig_statement");
  const fields = { ref: { seq, body_sha256: o.body_sha256 }, statement_sha256: st.sha256 };
  return {
    ok: true,
    kind: "proof.seal",
    cls: "loud",
    fields: canon(fields),
    statement: text,
    proofRecords: [order.text],
  };
}

async function publishFields(
  form: URLSearchParams,
  state: FoldState,
  nowMs: number,
  body: (sha: string) => Promise<string | null>,
): Promise<ProofFormOutcome> {
  const seq = seqOf(form, "statement_record");
  const statement = one(form, "statement", MAX_STATEMENT_CHARS) ?? "";
  const st = readStatement(statement);
  const level = one(form, "level", 16);
  if (
    seq === null ||
    st === null ||
    (parseUtcSeconds(st.expires) as number) <= nowMs ||
    level === null ||
    !(PROOF_LEVELS as readonly string[]).includes(level)
  )
    return no("bad_form");
  const d = decisionAt(state, "proof.seal", seq);
  if (d === undefined || d.status !== "applied") return no("no_statement");
  const record = await proofRecord(body, d.body_sha256, "proof.seal");
  const seal = record === null ? null : readProofSeal(record.body);
  if (seal === null || record === null) return no("unread");
  if (seal.statement_sha256 !== st.sha256) return no("statement_differs");
  // A statement measured under shortened waits never leaves the install, whatever its own schema says: the order it
  // came from must have waited a production lock too.
  if (st.schema !== STATEMENT_SCHEMA || !productionTiming(state, seal.ref.body_sha256)) {
    return no("proof_rig_statement");
  }
  const o = state.proof_records.orders.find((x) => x.body_sha256 === seal.ref.body_sha256);
  if (
    o === undefined ||
    !statementMatchesOrder(st, o) ||
    (parseUtcSeconds(st.issued) as number) > (parseUtcSeconds(record.header.created) as number)
  )
    return no("proof_seal_mismatch");
  const order = await proofRecord(body, o.body_sha256, "proof.order");
  if (order === null) return no("unread");
  if (!orderLead(st, parseUtcSeconds(order.header.created) as number)) return no("proof_rig_statement");
  const fields = { ref: { seq, body_sha256: d.body_sha256 }, statement_sha256: st.sha256, level };
  return {
    ok: true,
    kind: "proof.publish",
    cls: "access",
    fields: canon(fields),
    statement,
    proofRecords: [order.text, record.text],
  };
}

function withdrawFields(form: URLSearchParams, state: FoldState): ProofFormOutcome {
  const seq = seqOf(form, "publication");
  const reason = one(form, "reason", 32);
  if (seq === null || reason === null || !(PROOF_WITHDRAW_REASONS as readonly string[]).includes(reason))
    return no("bad_form");
  const d = decisionAt(state, "proof.publish", seq);
  if (d === undefined || !(d.status === "pending" || d.status === "locked" || d.status === "applied"))
    return no("no_publication");
  const taken = state.proof_records.publishes.find((p) => p.body_sha256 === d.body_sha256);
  if (taken !== undefined && taken.withdrawn_at !== null) return no("taken_back");
  const fields = { ref: { seq, body_sha256: d.body_sha256 }, reason };
  return { ok: true, kind: "proof.withdraw", cls: "restraint", fields: canon(fields) };
}

/** The body fields a test run form drafts, or the refusal that says why not. */
export function proofForm(
  kind: string,
  form: URLSearchParams,
  state: FoldState,
  nowMs: number,
  body: (sha: string) => Promise<string | null>,
): Promise<ProofFormOutcome> {
  switch (kind) {
    case "proof.order":
      return Promise.resolve(orderFields(form, nowMs));
    case "proof.seal":
      return sealFields(form, state, nowMs, body);
    case "proof.publish":
      return publishFields(form, state, nowMs, body);
    case "proof.withdraw":
      return Promise.resolve(withdrawFields(form, state));
    default:
      return Promise.resolve(no("bad_form"));
  }
}

/**
 * The gate a publication passes before it is handed to the public log, with the statement it hands on: it took effect,
 * it is not taken back, and it waited the access row's lock (at once with two approvers, 1 hour with one), so it
 * could be cancelled while it waited. It rechecks what the console form checked, since a publication signed through
 * `authority submit` or offline signing never passed the form: the statement is the one the publication names, it has
 * the production schema and its order waited a production lock (`proof_rig_statement`), and it names that order
 * (`proof_seal_mismatch`).
 */
export function publishReady(
  state: FoldState,
  seq: number,
  nowMs: number,
  statement: string,
): { readonly ok: true; readonly body_sha256: string } | { readonly ok: false; readonly refusal: ProofFormRefusal } {
  const d = decisionAt(state, "proof.publish", seq);
  if (d === undefined || !(d.status === "pending" || d.status === "locked" || d.status === "applied"))
    return { ok: false, refusal: "no_publication" };
  const p = state.proof_records.publishes.find((x) => x.body_sha256 === d.body_sha256);
  if (p !== undefined && p.withdrawn_at !== null && p.withdrawn_at <= nowMs)
    return { ok: false, refusal: "taken_back" };
  const access = lockRow("access");
  if (
    d.status !== "applied" ||
    p === undefined ||
    p.effective_at > nowMs ||
    d.lock_s < (d.solo ? access.solo_lock_s : access.lock_s)
  )
    return { ok: false, refusal: "proof_publish_early" };
  const st = readStatement(statement);
  if (st === null || st.sha256 !== p.statement_sha256 || (parseUtcSeconds(st.expires) as number) <= nowMs)
    return { ok: false, refusal: "statement_differs" };
  if (st.schema !== STATEMENT_SCHEMA || !productionTiming(state, p.order))
    return { ok: false, refusal: "proof_rig_statement" };
  const o = state.proof_records.orders.find((x) => x.body_sha256 === p.order);
  if (o === undefined || !statementMatchesOrder(st, o)) return { ok: false, refusal: "proof_seal_mismatch" };
  return { ok: true, body_sha256: d.body_sha256 };
}
