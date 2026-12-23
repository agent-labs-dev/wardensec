// The frozen class. Every action starts standard; facts the target cannot change during the incident raise it to
// critical, never lower it:
//
//   the action table          which raises an action's row admits
//   signed authority facts    crown-jewel accounts, classes raised by `defend.settings`
//   the cited inventory       the manifest inventory the evidence names, collected before the act was proposed
//   the verifier's own count  live acts once this one is accepted, against `live_acts − 2`
//   the evidence              a keeper statement, or a target outside the finding's subjects
//
// Live reads (login profile now, keys now, blast lines, tags) are not an input: they add caveats and blast lines on
// the renderers and never raise the class, so a target flipping its own state cannot make its containment harder.
// An absent inventory raises every inventory fact the row admits (the side that needs more keepers).
// `class_inputs_sha256` is the digest of exactly what decided the class; check 14 recomputes it before effect.

import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { ClassRaise, DefendAction } from "../actions/table.js";
import type { DefendClass, DefendTarget } from "../parse.js";
import { subjectIdsOf, targetIsSubject } from "./evidence.js";
import { DEFEND_HARD_LIMITS } from "./limits.js";

type Obj = { readonly [key: string]: Json };

export interface CitedInventory {
  readonly cluster_node: boolean;
  readonly node_may_be_reclaimed: boolean;
  readonly console_signin: boolean;
  /** Distinct access keys the user used in the 24 hours before the run. */
  readonly keys_used_24h: number;
  readonly workload_consumer: boolean;
  /** The role was used from an address outside the estate's egress in the last 30 days. Absent: raised. */
  readonly used_outside_estate?: boolean;
}

export interface SignedClassFacts {
  readonly crown_jewel_accounts: readonly string[];
  /** Action ids `defend.settings` raised to critical. */
  readonly raise_class: readonly string[];
}

export interface ClassInput {
  readonly action: DefendAction;
  readonly target: DefendTarget;
  /** The parsed evidence. */
  readonly evidence: Obj;
  readonly signed: SignedClassFacts;
  readonly inventory: CitedInventory | null;
  /** Live acts once this one is accepted. */
  readonly live_after: number;
  readonly max_live: number;
}

export interface FrozenClass {
  readonly cls: DefendClass;
  /** The raises that hold, in the table's order. */
  readonly raises: readonly ClassRaise[];
  readonly raised_by_settings: boolean;
  readonly class_inputs_sha256: string;
}

function accountOf(t: DefendTarget): string {
  return t.cloud === "k8s" ? (String(t.cluster_arn).split(":")[4] ?? "") : String(t.account);
}

export function frozenClass(x: ClassInput): FrozenClass {
  const inv = x.inventory;
  const keeperStatement = x.evidence.kind === "keeper_statement";
  const holds: Readonly<Record<ClassRaise, boolean>> = {
    raised_by_settings: x.signed.raise_class.includes(x.action.id),
    crown_jewel_account: x.signed.crown_jewel_accounts.includes(accountOf(x.target)),
    not_a_subject: !keeperStatement && !targetIsSubject(x.target, x.evidence),
    keeper_statement: keeperStatement,
    live_cap: x.live_after > x.max_live - DEFEND_HARD_LIMITS.live_cap_margin,
    cluster_node: inv?.cluster_node ?? true,
    node_may_be_reclaimed: inv?.node_may_be_reclaimed ?? true,
    console_signin: inv?.console_signin ?? true,
    multi_key_24h: inv === null || inv.keys_used_24h > 1,
    workload_consumer: inv?.workload_consumer ?? true,
    used_outside_estate: inv?.used_outside_estate ?? true,
  };
  const raises = x.action.class.raises.filter((r) => holds[r]);
  const raised_by_settings = holds.raised_by_settings;
  // What decided the class, and nothing else: the action, the target's identifiers, and each fact the row admits.
  const decided: Json = {
    action: x.action.id,
    target: [...subjectIdsOf(x.target)],
    facts: Object.fromEntries(x.action.class.raises.map((r) => [r, holds[r]])),
    raised_by_settings,
  };
  return Object.freeze({
    cls: raises.length > 0 || raised_by_settings ? "critical" : "standard",
    raises: Object.freeze(raises),
    raised_by_settings,
    class_inputs_sha256: createHash("sha256").update(canon(decided)).digest("hex"),
  });
}
