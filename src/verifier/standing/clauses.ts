// The closed registry of code clauses a managed template may name in `trigger.clause`: facts WDP1 refuses to read,
// each a tested function in the signed release. A clause reads only the AWS-delivered record and the verifier's own
// inventory; it never reads a user agent, the scanner's words or a narrative. Each answers holds, or why not. A why in
// `CLAUSE_UNKNOWN` means the clause cannot say: the trigger holds the match for a person (never silent, never acting).
// Every request field read here is in the decision digest (accept.ts).
//
//   minted_on_another       V-004's clause: a successful CreateAccessKey on someone else's user (rules/clauses/V-004).
//   Caller clauses use the verified policy documents and installation bindings supplied by step 9.

import type { Inventory } from "../../rules/clauses/trail-view.js";
import { trailViewOfRaw } from "../../rules/clauses/trail-view.js";
import { mintedOnAnother } from "../../rules/clauses/V-004.js";
import {
  doorOnAnotherUser,
  grantAdminEquivalent,
  type InstallFacts,
  type KnownPolicies,
  trailTamper,
} from "./caller-clauses.js";

export type ClauseWhy =
  | "not_applicable"
  | "unreadable"
  | "own_key"
  | "owner_unknown"
  | "not_admin"
  | "needs_read"
  | "grant_unknown"
  | "own_user"
  | "not_warden_rule"
  | "not_warden_trail"
  | "warden_role"
  | "via_stack"
  | "install_unknown";

/** The whys that mean "cannot say": the trigger holds the match for a person instead of staying silent. */
export const CLAUSE_UNKNOWN: ReadonlySet<ClauseWhy> = new Set<ClauseWhy>([
  "unreadable",
  "needs_read",
  "grant_unknown",
  "via_stack",
  "install_unknown",
]);

export type ClauseVerdict = { readonly holds: true } | { readonly holds: false; readonly why: ClauseWhy };

/** What a clause reads beside the record. */
export interface ClauseContext {
  readonly inventory: Inventory;
  readonly policies?: KnownPolicies | null;
  readonly install?: InstallFacts | null;
}

export type Clause = (raw: unknown, ctx: ClauseContext) => ClauseVerdict;

const IDENTITY = { id: (v: string) => v, name: (v: string) => v };

function mintedOnAnotherClause(raw: unknown, ctx: ClauseContext): ClauseVerdict {
  const view = trailViewOfRaw(raw, IDENTITY);
  if (view === null) return { holds: false, why: "unreadable" };
  const v = mintedOnAnother(view, ctx.inventory);
  if (v.holds) return { holds: true };
  return { holds: false, why: v.why === "not_a_mint" ? "not_applicable" : v.why };
}

const REGISTRY = {
  minted_on_another: mintedOnAnotherClause,
  grant_admin_equivalent: grantAdminEquivalent,
  door_on_another_user: doorOnAnotherUser,
  trail_tamper: trailTamper,
} as const satisfies Record<string, Clause>;
export type ClauseName = keyof typeof REGISTRY;
export const CLAUSE_NAMES: readonly ClauseName[] = Object.freeze(Object.keys(REGISTRY) as ClauseName[]);

export const isClauseName = (v: unknown): v is ClauseName => typeof v === "string" && Object.hasOwn(REGISTRY, v);

/** Run a registry clause by name. An unknown name never holds. Never throws. */
export function runClause(name: string, raw: unknown, ctx: ClauseContext): ClauseVerdict {
  if (!isClauseName(name)) return { holds: false, why: "not_applicable" };
  try {
    return REGISTRY[name](raw, ctx);
  } catch {
    return { holds: false, why: "unreadable" };
  }
}
