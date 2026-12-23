import { coversAction, type PolicyStatement } from "../install/aws.js";

const SESSION_ACTION = {
  AWS: "sts:AssumeRole",
  saml: "sts:AssumeRoleWithSAML",
  oidc: "sts:AssumeRoleWithWebIdentity",
} as const;

export const admissionAction = (kind: string, principal: string): string =>
  kind === "AWS"
    ? SESSION_ACTION.AWS
    : principal.includes(":saml-provider/")
      ? SESSION_ACTION.saml
      : SESSION_ACTION.oidc;

function listed(principal: unknown, kind: string): readonly unknown[] {
  if (principal === "*") return ["*"];
  if (typeof principal !== "object" || principal === null) return [];
  const values = (principal as Record<string, unknown>)[kind];
  return Array.isArray(values) ? values : [values];
}

function coversPrincipal(denied: unknown, allowed: string, kind: string, partition: string): boolean {
  if (denied === "*" || denied === allowed) return true;
  if (kind !== "AWS" || typeof denied !== "string") return false;
  const root = /^(?:arn:([^:]+):iam::([0-9]{12}):root|([0-9]{12}))$/.exec(denied);
  if (root === null || (root[1] !== undefined && root[1] !== partition)) return false;
  const account = root[2] ?? root[3];
  if (allowed === account) return true;
  const arn = /^arn:([^:]+):(?:iam|sts)::([0-9]{12}):/.exec(allowed);
  return arn?.[1] === partition && arn[2] === account;
}

function coversConditions(deny: PolicyStatement, allow: PolicyStatement): boolean {
  return Object.entries(deny.condition).every(([operator, keys]) => {
    const predicates = Object.entries(keys);
    return (
      predicates.length > 0 &&
      predicates.every(([key, values]) => {
        const permitted = new Set(allow.condition[operator]?.[key]);
        const denied = new Set(values);
        return denied.size > 0 && denied.size === permitted.size && [...denied].every((value) => permitted.has(value));
      })
    );
  });
}

/** Identify an admission covered by an explicit deny for every request the allow can match. */
export function blocksAdmission(
  trust: readonly PolicyStatement[],
  allow: PolicyStatement,
  kind: string,
  principal: string,
  action: string,
  partition: string,
): boolean {
  return trust.some((deny) => {
    if (deny.effect !== "Deny") return false;
    const denied = deny.notActions.length
      ? !coversAction({ ...deny, actions: deny.notActions }, action)
      : coversAction(deny, action);
    if (!denied || !listed(deny.principal, kind).some((name) => coversPrincipal(name, principal, kind, partition))) {
      return false;
    }
    return coversConditions(deny, allow);
  });
}
