// Who claims to be Defend in a CloudTrail record: the AWS-written session issuer's role name, or the `wd-defend-*`
// source identity anyone allowed sts:SetSourceIdentity can wear.

/** The roles whose sessions are Defend's; created at the root path in each Defend account. */
export const DEFEND_ISSUER_ROLES = ["Wardensec-Defend-Act", "Wardensec-Defend-K8s"] as const;

/** The source identity every Defend session sets. */
export const DEFEND_SOURCE_IDENTITY = /^wd-defend-/i;

interface IssuerView {
  readonly userIdentity?:
    | {
        readonly sessionContext?:
          | {
              readonly sessionIssuer?: { readonly userName?: string | undefined } | undefined;
              readonly sourceIdentity?: string | undefined;
            }
          | undefined;
      }
    | undefined;
  readonly sourceIdentity?: string | undefined;
}

/** Whether a record claims to be Defend's: a Defend issuer role name, or the Defend source identity. */
export function claimsDefend(r: IssuerView | null | undefined): boolean {
  if (r === null || r === undefined) return false;
  const ctx = r.userIdentity?.sessionContext;
  const name = ctx?.sessionIssuer?.userName;
  if (typeof name === "string" && (DEFEND_ISSUER_ROLES as readonly string[]).includes(name)) return true;
  const worn = ctx?.sourceIdentity ?? r.sourceIdentity;
  return typeof worn === "string" && DEFEND_SOURCE_IDENTITY.test(worn);
}
