import type { LEAD_KINDS } from "../model/agents-result.js";
import { type IsoDateTime, type KeyedHash, sha256Hex, type Tid } from "../model/primitives.js";
import type { CaseStatement } from "./casefile.js";
import type { CaseSeed } from "./cases.js";
import type { OddityKind } from "./oddities.js";
import type { EvidenceStore } from "./store.js";

// HUNT's leads ("Leads"), L1 and pure.

export { LEAD_KINDS } from "../model/agents-result.js";
export type LeadKind = (typeof LEAD_KINDS)[number];

export const LEAD_MIN_STATEMENTS = 2;
export const LEAD_MIN_KINDS = 2;
export const LEADS_MAX = 30;
export const LEAD_REFS_MAX = 16;

// Claim kinds that say only where a call came from: a lead resting on them alone is a network coincidence.
export const NETWORK_ONLY_CLAIMS: ReadonlySet<string> = new Set([
  "same_source",
  "same_origin_asn",
  "overlapping_sessions",
  "from_outside",
]);

// The closed map from what was confirmed to a lead's kind, most specific first.
const BY_CLAIM: readonly (readonly [string, LeadKind])[] = [
  ["replicates", "replication"],
  ["fanout", "swarm"],
  ["lockstep", "swarm"],
  ["workload_child", "swarm"],
  ["followed_by_tamper", "defense_evasion"],
  ["escalates", "privilege_escalation"],
  ["denied_then_allowed", "privilege_escalation"],
  ["minted", "persistence"],
  ["session_of", "lateral_movement"],
  ["same_actor", "lateral_movement"],
  ["revoked_then_used", "credential_misuse"],
  ["first_use", "credential_misuse"],
  ["broad_enumeration", "enumeration"],
  ["agent_pace", "enumeration"],
  ["machine_pace", "enumeration"],
];
const BY_ODDITY: Readonly<Partial<Record<OddityKind, LeadKind>>> = {
  mint_fanout: "swarm",
  session_fanout: "lateral_movement",
  cross_account: "lateral_movement",
  denied_retry: "privilege_escalation",
  breadth_burst: "enumeration",
  agent_pace: "enumeration",
  machine_pace: "enumeration",
  first_use: "credential_misuse",
};

export interface LeadInput {
  // The lineage the oddity row names (oddities.ts OddityRow.lineage): the lead's stable key.
  readonly lineage: string;
  readonly oddity_kinds: readonly OddityKind[];
  // The statements a checker confirmed in the hunt item (the run's own claims, with their cites).
  readonly statements: readonly CaseStatement[];
  // The counters the refuter proposed that a checker confirmed (their claim kinds).
  readonly confirmed_counters: readonly string[];
}

export type LeadBarResult =
  | { readonly passed: true }
  | { readonly passed: false; readonly why: "too_few" | "one_kind" | "network_only" | "refuted" };

/** The lead bar (A1.8) over the statements a checker confirmed, and the refuter's confirmed counters. */
export function leadBar(input: Pick<LeadInput, "statements" | "confirmed_counters">): LeadBarResult {
  const confirmed = input.statements.filter((s) => s.status === "confirmed");
  if (confirmed.length < LEAD_MIN_STATEMENTS) return { passed: false, why: "too_few" };
  const kinds = new Set(confirmed.map((s) => s.claim.t));
  if (kinds.size < LEAD_MIN_KINDS) return { passed: false, why: "one_kind" };
  if ([...kinds].every((k) => NETWORK_ONLY_CLAIMS.has(k))) return { passed: false, why: "network_only" };
  if (input.confirmed_counters.length > 0) return { passed: false, why: "refuted" };
  return { passed: true };
}

/** The lead's kind: the first confirmed claim kind the closed map names, else the oddity's, else misuse. */
export function leadKindOf(claimKinds: readonly string[], oddityKinds: readonly OddityKind[]): LeadKind {
  const have = new Set(claimKinds);
  for (const [claim, kind] of BY_CLAIM) if (have.has(claim)) return kind;
  for (const o of oddityKinds) {
    const k = BY_ODDITY[o];
    if (k !== undefined) return k;
  }
  return "credential_misuse";
}

// An earlier case as memory keeps it (model/agent-memory.ts CaseSummary).
export interface EarlierCase {
  readonly case_id: string;
  readonly lineage_keys: readonly string[];
  readonly tooling: readonly string[];
  readonly outcome: string;
}

/** Earlier closed cases a lead's actors match, by lineage key or tooling fingerprint hash; sorted, unique. */
export function linkEarlier(
  lead: { readonly lineage_keys: readonly string[]; readonly tooling: readonly string[] },
  earlier: readonly EarlierCase[],
): string[] {
  const keys = new Set(lead.lineage_keys);
  const tools = new Set(lead.tooling);
  const out = new Set<string>();
  for (const c of earlier) {
    if (c.outcome !== "closed") continue;
    if (c.lineage_keys.some((k) => keys.has(k)) || c.tooling.some((t) => tools.has(t))) out.add(c.case_id);
  }
  return [...out].sort();
}

// A lead as the agents' record keeps it for the next run: stable ids only, never a run handle.
export interface Lead {
  readonly key: string;
  readonly kind: LeadKind;
  readonly lineage_keys: readonly string[];
  readonly principals: readonly KeyedHash[];
  readonly refs: readonly Tid[];
  readonly claim_kinds: readonly string[];
  readonly statements: number;
  readonly linked: readonly string[];
  readonly last_at: IsoDateTime;
}

/** The lead's stable key, and the id of the case it seeds: the lineage it names, hashed in its own domain. */
export function leadKey(lineage: string): string {
  return sha256Hex(`hunt_lead|${lineage}`);
}

/**
 * The next run's case seed for a lead: trigger `hunt`, its refs the lead's event ids that this run's store holds, its
 * handles the store's handles for the lead's principals. Null when the store holds none of its events: a lead is never
 * a case on nothing.
 */
export function leadSeed(lead: Lead, store: EvidenceStore): CaseSeed | null {
  const refs = lead.refs.filter((t) => store.events.has(t)).slice(0, LEAD_REFS_MAX);
  if (refs.length === 0) return null;
  const handles = new Set<string>();
  for (const t of refs) {
    const e = store.events.get(t);
    if (e !== undefined) handles.add(e.principal.handle);
  }
  return {
    case_id: sha256Hex(`model-found|${lead.key}`) as CaseSeed["case_id"],
    seed_findings: [],
    seeds_elided: 0,
    seed_refs: refs,
    seed_handles: [...handles].sort() as CaseSeed["seed_handles"],
    lineage_keys: [...lead.lineage_keys].sort(),
    trigger: "hunt",
    self: false,
    planner_eligible: false,
    shape: {
      ember: false,
      lineage_depth: 0,
      mint_events: 0,
      jewel_reach: 0,
      max_severity: "medium",
      has_new: true,
      lineage_keys: lead.lineage_keys.length,
    },
    last_seed_at: lead.last_at,
  };
}
