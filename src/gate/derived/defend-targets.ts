import type { Json } from "../../authority/kernel/strictjson.js";
import { includes, targetsOf } from "./accounts.js";

// Defend's member StackSet targets. The accounts where `wardensec-member-defend` runs with
// DefendEnabled "yes" are the Defend scope the keepers signed (`defend.enable`, narrowed by `defend.settings`; the
// kernel's one Defend reading) intersected with the effective `scope.accounts` at the gate's own `now`. Widening watch
// scope therefore never widens Defend beyond what was signed, and a lapsed widening of watch scope takes Defend back
// with it at the next scheduled reconcile.
//
// Narrowing never deletes: an account that leaves the targets keeps its instance with DefendEnabled "no", which drops
// the act role and keeps the containment policies, so nothing acts and every hold stays. Every instance is given its
// value explicitly, never a previous one, so no update keeps an old "yes" (as the setup's planMembers does).
//
// A `scope.accounts` value the gate cannot read includes no account here: Defend acting where nobody signed it is the
// failure that matters, so an unreadable watch scope turns Defend's targets off rather than guessing them.

export type DefendEnabled = "yes" | "no";

export interface DefendInstance {
  readonly account: string;
  readonly enabled: DefendEnabled;
}

/** The accounts Defend's member stacks are on in: the signed Defend scope within the effective watch scope. */
export function defendTargets(signed: readonly string[] | null, scopeAccounts: Json | undefined): readonly string[] {
  if (signed === null) return [];
  const watch = targetsOf(scopeAccounts);
  if (watch === null) return [];
  return [...new Set(signed.filter((a) => includes(watch, a)))].sort();
}

/**
 * Every instance the member-defend StackSet should hold: each target with "yes", then each account that holds an
 * instance today and is not a target, with "no". No instance is ever left out, so none is ever removed.
 */
export function defendInstances(targets: readonly string[], deployed: readonly string[]): readonly DefendInstance[] {
  const on = new Set(targets);
  const out: DefendInstance[] = [...on].sort().map((account) => ({ account, enabled: "yes" }));
  for (const account of [...new Set(deployed)].sort()) if (!on.has(account)) out.push({ account, enabled: "no" });
  return out;
}
