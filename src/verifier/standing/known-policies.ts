import { parseUnknown } from "../../json/parse.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { IntakeScope } from "../intake/authentic.js";
import {
  entryRequiresProof,
  type IndexEntry,
  type IntakeStore,
  readBodies,
  readIndex,
  refOf,
} from "../intake/event-index.js";
import type { KnownPolicies } from "./caller-clauses.js";
import type { Delivered } from "./firing.js";
import { refOfRaw, WITNESS_LATE_MS } from "./rewitness.js";
import { FRESH_MAX_S } from "./template-binders.js";
import { BURST_MAX_RECORDS, provedBodies } from "./trigger.js";

/** The customer-managed policy writes the intake must keep for knownPolicies to read them. */
const POLICY_WRITES: ReadonlySet<string> = new Set([
  "CreatePolicy",
  "CreatePolicyVersion",
  "SetDefaultPolicyVersion",
  "DeletePolicy",
]);
export const keepsPolicyWrite = (source: string, name: string): boolean =>
  source === "iam.amazonaws.com" && POLICY_WRITES.has(name);

// ---- the customer policies grant_admin_equivalent may judge (clauses.ts KnownPolicies) ------------------------------

/**
 * The default document of each customer-managed policy, as the policy writes the index proves in `trigger`'s account
 * up to it set it: CreatePolicy and a CreatePolicyVersion made the default name the document; a SetDefaultPolicyVersion,
 * or two writes of one policy in one second, make it unknown. A policy no write names is unknown.
 */
export function knownPolicies(
  trigger: Delivered,
  bodies: readonly string[],
  index: ReadonlyMap<string, IndexEntry>,
  scope: IntakeScope,
): KnownPolicies | null {
  const ref = refOfRaw(trigger.raw);
  const at = Date.parse(String(own(trigger.raw, "eventTime") ?? ""));
  if (ref === null || Number.isNaN(at) || bodies.length > BURST_MAX_RECORDS) return null;
  const proved = provedBodies(bodies, index, scope);
  for (const e of index.values()) {
    // Only a successful IAM policy write can set a document: a failed write, or another service's CreatePolicy,
    // never holds this read up for a body the intake rightly never kept.
    if (
      e.account === ref.account &&
      POLICY_WRITES.has(e.event_name) &&
      entryRequiresProof(e, "iam.amazonaws.com") &&
      !proved.has(refOf(e))
    )
      return null;
  }
  const rows = [...proved.values()]
    .map((r) => ({ d: r.detail, at: Date.parse(String(own(r.detail, "eventTime") ?? "")), account: r.account }))
    .filter(
      (r) =>
        r.account === ref.account && r.at <= at && at - r.at <= FRESH_MAX_S * 1000 && own(r.d, "errorCode") == null,
    )
    .filter((r) => keepsPolicyWrite(String(own(r.d, "eventSource")), String(own(r.d, "eventName"))))
    .sort((a, b) => a.at - b.at);
  const docs = new Map<string, { doc: string | null; at: number }>();
  for (const r of rows) {
    const name = own(r.d, "eventName");
    const request = own(r.d, "requestParameters");
    const arn =
      name === "CreatePolicy" ? own(own(own(r.d, "responseElements"), "policy"), "arn") : own(request, "policyArn");
    const def = own(request, "setAsDefault");
    if (typeof arn !== "string" || arn.split(":")[4] !== ref.account) return null;
    if (name === "CreatePolicyVersion" && (def === undefined || def === false || def === "false")) continue;
    const doc = own(request, "policyDocument");
    const fixed =
      (name === "CreatePolicy" || (name === "CreatePolicyVersion" && (def === true || def === "true"))) &&
      r.at < at &&
      typeof doc === "string" &&
      docs.get(arn)?.at !== r.at;
    docs.set(arn, { doc: fixed ? (doc as string) : null, at: r.at });
  }
  return { document: (arn) => docs.get(arn)?.doc ?? null };
}

/**
 * The policies for `trigger`, from the intake's own objects over the 15 minutes before it; null when unread, and
 * null while a write up to the trigger could still be in delivery: until the late margin after the trigger has
 * passed, a narrowing (or widening) of the policy just before the attach may not be indexed yet, and the document
 * the index proves may not be the one the attach granted. Within that window the clause cannot say, and holds.
 */
export async function readKnownPolicies(
  store: IntakeStore,
  trigger: Delivered,
  scope: IntakeScope,
  nowMs: number,
): Promise<KnownPolicies | null> {
  const at = Date.parse(String(own(trigger.raw, "eventTime") ?? ""));
  if (Number.isNaN(at) || !Number.isSafeInteger(nowMs) || nowMs < at + WITNESS_LATE_MS) return null;
  const from = at - FRESH_MAX_S * 1000;
  const to = Math.min(nowMs, at + WITNESS_LATE_MS);
  const index = await readIndex(store, from, to);
  if (!index.complete) return null;
  const keep = (body: string): boolean => {
    let detail: unknown;
    try {
      detail = own(parseUnknown(body), "detail");
    } catch {
      return false;
    }
    return keepsPolicyWrite(String(own(detail, "eventSource")), String(own(detail, "eventName")));
  };
  const bodies = await readBodies(store, from, to, keep);
  return bodies.complete ? knownPolicies(trigger, bodies.bodies, index.entries, scope) : null;
}
