import { createHash } from "node:crypto";
import type { JsonValue } from "../model/index.js";
import { canonicalJson } from "../normalise/canonical.js";
import { type AuditEvent, joinCalls } from "./join.js";
import { checkAccount, checkRun, PROOF_PATH } from "./names.js";
import { isProofPrincipal, principalMatch } from "./principal-match.js";
import { type ScoreResult, score } from "./score.js";
import type { AttackCall, Pack, ProofRecord } from "./types.js";

// The referee: joins the executor's call log to the AWS-recorded rows one to one by requestID, holding each row to the
// same principal match the sentinel and the Lake query use, then runs the scorer. A row's principal must be the call's
// own caller, its account must be in scope, and its outcome must agree with the call log; every attack row must be
// claimed by exactly one call. Anything else is a named problem, never a guess.

export interface RefereeScope {
  readonly run: string;
  readonly accounts: readonly string[];
  readonly partition?: string;
}

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

/** The principal ARN a row's caller is named by: the session or user ARN, as the call log's `caller_arn` holds it. */
export const rowCaller = (row: unknown): string | null => str(obj(obj(row).userIdentity).arn);

/** The run's own working principals (`Proof-*` under the proof path): the run's machinery, not an attack. */
export function isMachinery(row: unknown): boolean {
  const ui = obj(obj(row).userIdentity);
  const issuer = str(obj(obj(ui.sessionContext).sessionIssuer).arn);
  return [issuer, str(ui.arn)].some((a) => a?.includes(`${PROOF_PATH}Proof-`) === true);
}

export interface RefereeJoin {
  readonly calls: AttackCall[];
  readonly joined: number;
  readonly unjoined: { scenario: string; at: string; op: string; why: string }[];
  /** Attack rows by a proof principal that no call-log line claims. */
  readonly orphans: string[];
  readonly problems: string[];
  readonly ok: boolean;
}

/** Joins every AWS call of the log to its row, and every cluster call to its audit event (join.ts). */
export function refereeJoin(
  calls: readonly AttackCall[],
  rows: readonly unknown[],
  audit: readonly AuditEvent[],
  scope: RefereeScope,
): RefereeJoin {
  const m = principalMatch(checkRun(scope.run), scope.partition ?? "aws");
  const inScope = new Set(scope.accounts.map(checkAccount));
  const problems: string[] = [];
  const attack = new Map<string, Obj>();
  const other = new Set<string>();
  for (const raw of rows) {
    const r = obj(raw);
    const id = str(r.eventID) ?? "(no eventID)";
    const acct = str(r.recipientAccountId);
    if (acct === null || !inScope.has(acct))
      problems.push(`row ${id} is in account ${acct ?? "(none)"}, outside scope`);
    const req = str(r.requestID);
    if (req === null) continue;
    if (!isProofPrincipal(r, m)) other.add(req);
    else if (isMachinery(r)) continue;
    else if (attack.has(req)) problems.push(`request ${req} has more than one attack row`);
    else attack.set(req, r);
  }

  const claimed = new Set<string>();
  const out: AttackCall[] = [];
  const unjoined: RefereeJoin["unjoined"] = [];
  let joined = 0;
  for (const c of calls) {
    if (c.audit_id !== null) {
      const k = joinCalls([{ ...c, event_tid: null, event_time: null }], [], audit);
      out.push(...k.calls);
      unjoined.push(...k.unjoined);
      joined += k.joined;
      continue;
    }
    const x: AttackCall = { ...c, event_tid: null, event_time: null };
    out.push(x);
    const req = c.request_id;
    if (req === null) {
      if (c.status !== "error")
        unjoined.push({ scenario: c.scenario, at: c.at, op: c.op, why: "no request id was read from the response" });
      continue;
    }
    const row = attack.get(req);
    if (row === undefined) {
      if (other.has(req)) problems.push(`request ${req} was made by a principal outside the proof match`);
      else if (c.mutating && c.status !== "error") problems.push(`request ${req}: no row records this ${c.op}`);
      else unjoined.push({ scenario: c.scenario, at: c.at, op: c.op, why: "a read the trail may not record" });
      continue;
    }
    if (claimed.has(req)) {
      problems.push(`request ${req} is claimed by more than one call`);
      continue;
    }
    claimed.add(req);
    const who = rowCaller(row);
    const failed = str(row.errorCode);
    if (who !== c.caller_arn)
      problems.push(`request ${req}: the row's caller ${who} is not the call's ${c.caller_arn}`);
    else if (str(row.recipientAccountId) !== c.account)
      problems.push(`request ${req}: the call's account ${c.account} is not the row's`);
    else if ((failed === null) !== (c.status === "ok"))
      problems.push(`request ${req}: the call log says ${c.status}, AWS recorded ${failed ?? "success"}`);
    else {
      x.event_tid = `t/${String(row.eventID)}`;
      x.event_time = str(row.eventTime);
      joined++;
    }
  }

  const orphans = [...attack.keys()].filter((r) => !claimed.has(r)).sort();
  for (const r of orphans) problems.push(`request ${r} by a proof principal has no call-log line`);
  return { calls: out, joined, unjoined, orphans, problems, ok: problems.length === 0 };
}

/** The scorer's output as canonical JSON, and its sha256: the statement's `anchors.scorer_sha256`. */
export function scorerDigest(result: ScoreResult): { canonical: string; sha256: string } {
  const canonical = canonicalJson(structuredClone(result) as unknown as JsonValue);
  return { canonical, sha256: createHash("sha256").update(canonical, "utf8").digest("hex") };
}

export interface RefereeResult {
  readonly join: RefereeJoin;
  readonly record: ProofRecord;
  readonly score: ScoreResult;
  readonly scorer_sha256: string;
}

/** Re-joins every chain's calls from the rows given, then scores: the same function at run end and in the deep verifier. */
export function referee(
  pack: Pack,
  record: ProofRecord,
  rows: readonly unknown[],
  audit: readonly AuditEvent[],
  scope: RefereeScope,
): RefereeResult {
  if (record.run !== scope.run) throw new Error(`the record is run ${record.run}, the scope is run ${scope.run}`);
  const ids = Object.keys(record.attacks).sort();
  const all = ids.flatMap((id) => record.attacks[id] ?? []);
  const join = refereeJoin(all, rows, audit, scope);
  const attacks: Record<string, AttackCall[]> = {};
  for (const c of join.calls) attacks[c.scenario] = [...(attacks[c.scenario] ?? []), c];
  const rec: ProofRecord = { ...record, attacks };
  const result = score(pack, rec);
  return { join, record: rec, score: result, scorer_sha256: scorerDigest(result).sha256 };
}
