import { createHash } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { type CaseForDefend, parseCaseForDefend } from "../defend/case-input.js";
import type { CasePlanRequest, NotSuggestedReason } from "../intel/planreq.js";
import type { IsoDateTime } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { canonicalJson } from "../state/chain.js";

// A case's plan request as the `case_plan` proposal the verifier reads under proposals/defend/.

export const CASE_PLAN_KIND = "case_plan" as const;

const iso = (n: number): IsoDateTime => new Date(n).toISOString() as IsoDateTime;

export interface ProposalAt {
  /** The state store's own prefix: `wardensec/` and the install's instance id. */
  readonly prefix: string;
  readonly instance_id: string;
  readonly run_id: string;
  readonly created_ms: number;
  /** Ten random bytes for the ULID; drawn when absent. */
  readonly random?: Uint8Array;
}

export function casePlanProposalKey(prefix: string, ms: number, id: string): string {
  const hour = iso(ms).slice(0, 13).replace(/[-T]/g, "");
  return `${prefix}/proposals/defend/${hour}/${id}.json`;
}

export function casePlanProposalBody(request: CasePlanRequest, at: ProposalAt) {
  const created = iso(Math.floor(at.created_ms / 1000) * 1000);
  return { v: 1, kind: CASE_PLAN_KIND, instance_id: at.instance_id, run_id: at.run_id, created, request };
}

/** A plan request as the `case_plan` proposal (no authority): its key and canonical bytes. */
export function casePlanProposal(r: CasePlanRequest, at: ProposalAt): { key: string; bytes: Uint8Array } {
  const id = at.random === undefined ? ulid(at.created_ms) : ulid(at.created_ms, at.random);
  return {
    key: casePlanProposalKey(at.prefix, at.created_ms, id),
    bytes: new TextEncoder().encode(canonicalJson(casePlanProposalBody(r, at))),
  };
}

/** The writer `writeCasePlans` needs: the state store's write-once put. */
export interface ProposalWriter {
  putBytesOnce(key: string, bytes: Uint8Array, contentType: string): Promise<unknown>;
}

// Skips that rule out the scanner's own item and leave the verifier an act: it plans from the case and its own live
// reads, never from the items, and fences a role where the shared-role test did not pass.
const VERIFIER_DECIDES: ReadonlySet<NotSuggestedReason> = new Set<NotSuggestedReason>([
  "shared_role",
  "shared_role_unverified",
  "pod_by_keeper",
]);

/** Whether a request asks Defend for a plan: it has an item, or an actor only the verifier can decide an act for. */
export function asksForPlan(r: CasePlanRequest): boolean {
  return r.requests.length > 0 || r.not_suggested.some((n) => VERIFIER_DECIDES.has(n.reason));
}

/** Writes every request that asks for a plan, once each. A failed write is counted, never thrown. */
export async function writeCasePlans(
  store: ProposalWriter,
  requests: readonly (CasePlanRequest | null)[],
  at: ProposalAt,
): Promise<{ written: number; failed: number }> {
  let written = 0;
  let failed = 0;
  for (const r of requests) {
    if (r === null || !asksForPlan(r)) continue;
    // The ULID's random part is the request's own digest under this run: the same run writing the same request names
    // the same key, so a retried write is refused rather than doubled, and two runs that saw the same estate write the
    // same objects whatever the agents did.
    const random =
      at.random ??
      new Uint8Array(
        createHash("sha256")
          .update(`${at.run_id}\n${canonicalJson(r as never)}`)
          .digest()
          .subarray(0, 10),
      );
    const p = casePlanProposal(r, { ...at, random });
    try {
      await store.putBytesOnce(p.key, p.bytes, "application/json");
      written += 1;
    } catch {
      failed += 1;
    }
  }
  return { written, failed };
}

/** At most this many case versions one run hands Defend: the open cases, most urgent first. */
export const DEFEND_CASES_MAX = 50;

/**
 * The open cases as Defend reads them (src/defend/case-input.ts), one write-once object per case version:
 * `proposals/cases/<case_sha256>.json`, the bytes the verifier's own strict reader accepts.
 */
export async function writeDefendCases(
  store: ProposalWriter,
  prefix: string,
  cases: readonly CaseForDefend[],
): Promise<{ written: number; failed: number }> {
  let written = 0;
  let failed = 0;
  for (const c of cases.slice(0, DEFEND_CASES_MAX)) {
    const text = canon(c as unknown as Json);
    const back = parseCaseForDefend(text);
    if (!back.ok) {
      failed += 1;
      continue;
    }
    try {
      await store.putBytesOnce(
        `${prefix}/proposals/cases/${c.case_sha256}.json`,
        new TextEncoder().encode(text),
        "application/json",
      );
      written += 1;
    } catch {
      failed += 1;
    }
  }
  return { written, failed };
}
