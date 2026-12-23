import type { FoldState } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { Read } from "../../model/estate-read.js";
import { type DeriveRefusal, type Deriver, type EffectiveParam, everInEffect } from "../effective.js";

// The member StackSet's deployment targets ("Narrowing never deletes"). The read role and forwarder
// (`wardensec-member`, the spoke of the organisation stack) go to every account `scope.accounts` has ever included:
// targets only grow. Narrowing is read at use, where the scanner reads its scope; the role stays, so an attacker in a
// narrowed account cannot take its fixed name, Defend members and live holds keep the role that undoes them, and
// widening again is instant. Removing Warden from an account is `install.decommission`, never this.
//
// "Ever included" is the union of every value the row has had in effect (DeriveContext.ever): each applied change's
// value, lapsed or not, and the release's default wherever it may have stood. A union of scope values is again one:
//   all ∪ x = all;  only A ∪ only B = only A∪B;  only A ∪ except E = except E∖A;  except E ∪ except F = except E∩F.
// The organisation stack carries it as two parameters its StackInstancesGroup reads (wardensec-org.yaml):
//   all       → DIFFERENCE, no account listed (the template always takes the hub away);
//   except E  → DIFFERENCE, E without the hub;
//   only A    → INTERSECTION, A without the hub; NONE when that leaves no account, so no instance group at all.
// The hub's own read role and forwarder are the hub stack's, never the StackSet's, so the hub is never a target.

export type AccountTargets =
  | { readonly mode: "all" }
  | { readonly mode: "only"; readonly accounts: readonly string[] }
  | { readonly mode: "except"; readonly accounts: readonly string[] };

export type MemberAccountFilter = "DIFFERENCE" | "INTERSECTION" | "NONE";

const ACCOUNT = /^\d{12}$/;
const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();

/** One `scope.accounts` value as targets; null when it is not one the row admits (the caller refuses, never guesses). */
export function targetsOf(v: Json | undefined): AccountTargets | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as { readonly [k: string]: Json };
  if (o.mode === "all") return { mode: "all" };
  if (o.mode !== "only" && o.mode !== "except") return null;
  const list = o.accounts;
  if (!Array.isArray(list) || !list.every((a) => typeof a === "string" && ACCOUNT.test(a))) return null;
  const accounts = sorted(list as string[]);
  if (o.mode === "except" && accounts.length === 0) return { mode: "all" };
  return { mode: o.mode, accounts };
}

/** The accounts either of two targets includes, as one targets value. */
export function unionTargets(a: AccountTargets, b: AccountTargets): AccountTargets {
  if (a.mode === "all" || b.mode === "all") return { mode: "all" };
  if (a.mode === "only" && b.mode === "only") return { mode: "only", accounts: sorted([...a.accounts, ...b.accounts]) };
  if (a.mode === "except" && b.mode === "except") {
    const f = new Set(b.accounts);
    const both = a.accounts.filter((x) => f.has(x));
    return both.length === 0 ? { mode: "all" } : { mode: "except", accounts: both };
  }
  const only = (a.mode === "only" ? a : b).accounts;
  const except = (a.mode === "except" ? a : b).accounts;
  const left = except.filter((x) => !only.includes(x));
  return left.length === 0 ? { mode: "all" } : { mode: "except", accounts: left };
}

/** Every account any of these values includes; null when one of them cannot be read. */
export function everIncluded(values: readonly Json[]): AccountTargets | null {
  let out: AccountTargets | null = null;
  for (const v of values) {
    const t = targetsOf(v);
    if (t === null) return null;
    out = out === null ? t : unionTargets(out, t);
  }
  return out;
}

/** Whether targets include one account. */
export function includes(t: AccountTargets, account: string): boolean {
  if (t.mode === "all") return true;
  return t.mode === "only" ? t.accounts.includes(account) : !t.accounts.includes(account);
}

/**
 * The accounts the install names (their S3 Control hosts are listed): the hub, and every account an `only` scope ever
 * listed. The gate cannot list an organization, so no other member is named. Null when a value cannot be read.
 */
export function namedAccounts(ever: readonly Json[], hubAccountId: string): string[] | null {
  const named = [hubAccountId];
  for (const v of ever) {
    const t = targetsOf(v);
    if (t === null) return null;
    if (t.mode === "only") named.push(...t.accounts);
  }
  return sorted(named);
}

/** The named accounts as the gate's value read; before genesis nothing is signed and the hub is the one account. */
export function namedAccountsRead(state: FoldState | null, hubAccountId: string, nowMs: number): Read<string[]> {
  const named =
    state === null ? [hubAccountId] : namedAccounts(everInEffect(state, "scope.accounts", nowMs), hubAccountId);
  return named === null
    ? { ok: false, notRead: "not read: a scope.accounts value the install service cannot read" }
    : { ok: true, value: named };
}

/** The organisation stack's two parameters for these targets; the hub is never listed (the template excludes it). */
export function memberTargetParams(
  t: AccountTargets,
  hubAccountId: string,
): { readonly filter: MemberAccountFilter; readonly accounts: readonly string[] } {
  if (t.mode === "all") return { filter: "DIFFERENCE", accounts: [] };
  const accounts = t.accounts.filter((a) => a !== hubAccountId);
  if (t.mode === "except") return { filter: "DIFFERENCE", accounts };
  return accounts.length === 0 ? { filter: "NONE", accounts: [] } : { filter: "INTERSECTION", accounts };
}

const refuse = (detail: string): DeriveRefusal => ({ refusal: "GATE_PARAM_NOT_READ", detail });

export const MEMBER_TARGETS: Deriver = {
  rows: ["scope.accounts"],
  derive(_rows, ctx) {
    if (ctx.hub_account_id === null) return refuse("not read: the hub account");
    const ever = everIncluded(ctx.ever.get("scope.accounts") ?? []);
    if (ever === null) return refuse("not read: a scope.accounts value the install service cannot read");
    const p = memberTargetParams(ever, ctx.hub_account_id);
    const out: EffectiveParam[] = [
      { stack: "org", name: "MemberAccountFilter", value: p.filter, rows: ["scope.accounts"] },
      { stack: "org", name: "MemberAccounts", value: p.accounts.join(","), rows: ["scope.accounts"] },
    ];
    return out;
  },
};
