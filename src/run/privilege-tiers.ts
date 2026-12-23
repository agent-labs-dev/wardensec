import { buildRuleCtx, type RuleCtxData } from "../rules/ctx.js";
import { buildIamIndex, type PrivilegeTier, privilegeOf } from "../rules/iam/privilege.js";

// Each IAM principal's privilege tier, computed once by the rules' own code
// (src/rules/iam/privilege.ts, the tiers V-010 and V-034 judge by) over the exact input the rules read, and handed to
// the cases step by the record's AWS-written `Arn_h`.

export type PrincipalTiers = ReadonlyMap<string, PrivilegeTier>;

/** The tier of every iam.role and iam.user record the rules read, by the record's keyed `Arn_h`. Pure. */
export function principalTiersOf(data: RuleCtxData): Map<string, PrivilegeTier> {
  const ctx = buildRuleCtx(data);
  const index = buildIamIndex(ctx);
  const out = new Map<string, PrivilegeTier>();
  for (const kind of ["iam.role", "iam.user"] as const) {
    for (const r of ctx.snapshot.byKind(kind)) {
      const h = r.material.Arn_h;
      if (typeof h === "string") out.set(h, privilegeOf(ctx, index, r).tier);
    }
  }
  return out;
}
