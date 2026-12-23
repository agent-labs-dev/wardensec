import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import { isObject } from "../authority/kernel/kinds/read.js";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import type { DeploymentIntent } from "./deployment-intent.js";

/** Create the global role before its regional function. Remove them in reverse order. */
export function memberRegionRank(region: string, enabled: boolean): number {
  return (region === "us-east-1") === enabled ? 0 : 1;
}

/** The signed review is in digest order. Only the member slots change order for execution. */
export function memberExecutionOrder(intents: readonly DeploymentIntent[]): DeploymentIntent[] {
  const rank = ({ target, parameters, region }: DeploymentIntent) =>
    target.kind === "member-instances"
      ? memberRegionRank(target.instance_region ?? region, parameters.DefendEnabled === "yes")
      : 0;
  const members = intents.filter(({ target }) => target.kind === "member-instances").sort((a, b) => rank(a) - rank(b));
  let next = 0;
  return intents.map((intent) =>
    intent.target.kind === "member-instances" ? (members[next++] as DeploymentIntent) : intent,
  );
}

/** The independent ledger's current Defend scope, narrowed by the effective Watch scope. */
export function approvedMemberScope(state: Pick<FoldState, "defend" | "policy">): ReadonlySet<string> {
  const signed = state.defend?.on?.signed_scope.accounts ?? [];
  return memberScope(signed, state.policy["scope.accounts"] ?? POLICY_DEFAULTS["scope.accounts"]);
}

export function memberScope(
  signed: readonly string[],
  watch: import("../authority/kernel/strictjson.js").Json | undefined,
): ReadonlySet<string> {
  if (!isObject(watch)) return new Set();
  if (watch.mode === "all") return new Set(signed);
  const accounts = watch.accounts;
  if (!Array.isArray(accounts)) return new Set();
  if (watch.mode === "only") return new Set(signed.filter((account) => accounts.includes(account)));
  if (watch.mode === "except") return new Set(signed.filter((account) => !accounts.includes(account)));
  return new Set();
}

function order(d: DecisionView): number {
  return d.effective_at ?? d.apply_at ?? d.lm;
}

export function precedesMemberScope(a: DecisionView, b: DecisionView): boolean {
  return order(a) < order(b) || (order(a) === order(b) && (a.seq ?? -1) < (b.seq ?? -1));
}

/** A later applied scope record supersedes earlier member warrants, even if it lacks a deployment commitment. */
export function latestMemberScopeDecision(state: FoldState): DecisionView | undefined {
  const policy = new Set(state.policy_by["scope.accounts"] ?? []);
  return state.decisions.reduce<DecisionView | undefined>((latest, d) => {
    if (
      d.seq === null ||
      d.effective_at === undefined ||
      d.notice_held === true ||
      !(d.status === "applied" || d.status === "lapsed") ||
      !(policy.has(d.body_sha256) || d.body_sha256 === state.defend?.on?.by || d.body_sha256 === state.defend?.off_by)
    )
      return latest;
    return latest === undefined || precedesMemberScope(latest, d) ? d : latest;
  }, undefined);
}
