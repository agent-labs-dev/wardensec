import {
  type Context,
  type Decision,
  evaluate,
  list,
  type PolicyDoc,
  type Request,
  type Statement,
  statementApplies,
} from "../policy-eval.js";

// Who a module role's trust admits, asked the way the offline escape tests ask an identity policy (policy-eval.ts): a
// trust statement applies when its Principal names the caller and its action and conditions hold for the request. An
// explicit Deny wins; without an Allow nothing is admitted. Principals are matched exactly: an `AWS` principal by the
// caller's role or user ARN (or the account root, which names every principal of that account), a `Service` principal
// by the calling service. A wildcard principal is refused outright: no module trust may carry one.

export interface Caller {
  /** A role or user ARN for `AWS` principals, or a service principal such as `lambda.amazonaws.com`. */
  readonly principal: string;
  readonly kind: "AWS" | "Service";
}

export class TrustShapeError extends Error {
  override readonly name = "TrustShapeError";
}

const accountOf = (arn: string): string | null => /^arn:aws:iam::(\d{12}):/.exec(arn)?.[1] ?? null;

function names(s: Statement, c: Caller): boolean {
  const p = s.Principal;
  if (p === "*" || p === undefined || typeof p !== "object" || p === null) {
    throw new TrustShapeError(`statement ${s.Sid ?? "(no sid)"} has no exact principal`);
  }
  const block = (p as Record<string, unknown>)[c.kind];
  const values = list(block as string | readonly string[] | undefined);
  if (values.includes("*")) throw new TrustShapeError(`statement ${s.Sid ?? "(no sid)"} trusts any principal`);
  if (values.includes(c.principal)) return true;
  if (c.kind !== "AWS") return false;
  const account = accountOf(c.principal);
  return account !== null && values.includes(`arn:aws:iam::${account}:root`);
}

/** Whether the trust admits `caller` making `action` with `context`. */
export function trustAdmits(trust: PolicyDoc, caller: Caller, action: string, context: Context = {}): boolean {
  let allow = false;
  for (const s of trust.Statement) {
    if (s.Resource !== undefined || s.NotResource !== undefined) {
      throw new TrustShapeError(`statement ${s.Sid ?? "(no sid)"} names a resource; a trust policy has none`);
    }
    if (!names(s, caller)) continue;
    // A trust statement's resource is the role itself; ask it with a resource that every statement matches.
    if (!statementApplies({ ...s, Resource: "*" }, { action, resource: "*", context })) continue;
    if (s.Effect === "Deny") return false;
    allow = true;
  }
  return allow;
}

/** A principal calling KMS: its ARN and the identity policies it holds. */
export interface KeyCaller {
  readonly arn: string;
  readonly identity: readonly PolicyDoc[];
}

function keyPolicyNames(s: Statement, arn: string): "exact" | "account" | "any" | null {
  const p = s.Principal;
  if (p === "*") return "any";
  if (p === undefined || typeof p !== "object" || p === null) return null;
  const values = list((p as Record<string, unknown>).AWS as string | readonly string[] | undefined);
  if (values.includes("*")) return "any";
  if (values.includes(arn)) return "exact";
  const account = accountOf(arn);
  return account !== null && values.includes(`arn:aws:iam::${account}:root`) ? "account" : null;
}

/**
 * Whether a KMS key policy, with the caller's identity policies, lets the caller make `request` on the key. As KMS
 * decides: an explicit Deny in either wins; a key-policy Allow naming the caller's own ARN allows; one naming the
 * account root allows only what the caller's identity policies also allow. The caller's ARN is aws:PrincipalArn.
 */
export function keyPolicyDecision(key: PolicyDoc, caller: KeyCaller, request: Request): Decision {
  const r: Request = { ...request, context: { ...request.context, "aws:PrincipalArn": caller.arn } };
  const identity = evaluate({ identity: caller.identity, boundary: null }, r);
  let allow = false;
  for (const s of key.Statement) {
    const named = keyPolicyNames(s, caller.arn);
    if (named === null || !statementApplies({ ...s, Resource: "*" }, { ...r, resource: "*" })) continue;
    if (s.Effect === "Deny") return "explicit_deny";
    if (named !== "account" || identity === "allow") allow = true;
  }
  if (identity === "explicit_deny") return "explicit_deny";
  return allow ? "allow" : "implicit_deny";
}
