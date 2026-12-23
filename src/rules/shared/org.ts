import { ACCOUNT_RE, type Membership, type OrgRole, type OrgSet, type OrgSource } from "../facts/ownership.js";
import type { RuleCtx } from "../types.js";

export { ACCOUNT_RE, type Membership, type OrgRole, type OrgSet, type OrgSource };

// What orgSetOf reads, for every rule that classifies an account: an hourly run that holds a full run's state holds
// these with it, or its membership would read as unknown where the full run read it.
export const ORG_MEMBERSHIP_KINDS = ["orgs.organization", "orgs.account"] as const;

export function orgSetOf(ctx: RuleCtx): OrgSet {
  return ctx.facts.ownership.orgSet();
}
