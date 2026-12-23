// A small, strict evaluator for one S3 request against a bucket policy and the caller's own identity policy, one
// request through a VPC endpoint's policy, and the statement-family check. It models
// exactly the condition operators the bucket policies use.

export type Values = string | readonly string[];
export type Block = Readonly<Record<string, Values>>;

export interface Statement {
  Sid?: string;
  Effect: "Allow" | "Deny";
  Principal?: "*" | { AWS: Values };
  Action?: Values;
  NotAction?: Values;
  Resource?: Values;
  NotResource?: Values;
  Condition?: Readonly<Record<string, Block>>;
}

export interface Policy {
  Version: string;
  Statement: readonly Statement[];
}

export interface Request {
  principal: string;
  action: string;
  resource: string;
  /** A multivalued key (aws:TagKeys) is a list, which only ForAllValues and ForAnyValue may compare. */
  context?: Readonly<Record<string, string | readonly string[]>>;
}

type Context = Readonly<Record<string, string | readonly string[]>>;

export type Verdict = "allow" | "deny" | "implicit deny";

export interface Decision {
  verdict: Verdict;
  deniedBy: string[];
}

const OPERATORS = [
  "ArnEquals",
  "ArnNotEquals",
  "ArnLike",
  "ArnNotLike",
  "Null",
  "StringEquals",
  "StringNotEquals",
  "StringLike",
  "StringNotLike",
  "Bool",
  "NumericEquals",
  "DateEquals",
  "DateNotEquals",
  "DateLessThan",
  "DateLessThanEquals",
  "DateGreaterThan",
  "DateGreaterThanEquals",
] as const;

// The one condition key that says who is calling rather than what the request carries.
const PRINCIPAL_KEY = "aws:PrincipalArn";

export const asList = (v: Values | undefined): string[] =>
  v === undefined ? [] : typeof v === "string" ? [v] : [...v];

export const accountOf = (arn: string): string => arn.split(":")[4] ?? "";

// IAM's two wildcards, anchored. Actions compare without case; ARNs and condition values with it.
function globRegex(pattern: string, ignoreCase: boolean): RegExp {
  const body = [...pattern]
    .map((c) => (c === "*" ? ".*" : c === "?" ? "." : c.replace(/[.+^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${body}$`, ignoreCase ? "i" : "");
}

export function glob(pattern: string, value: string, ignoreCase: boolean): boolean {
  return globRegex(pattern, ignoreCase).test(value);
}

/** The six colon-separated parts of an ARN, the resource part taking any remaining colons; null when not an ARN. */
function arnParts(s: string): string[] | null {
  const parts = s.split(":");
  if (parts.length < 6) return null;
  return [...parts.slice(0, 5), parts.slice(5).join(":")];
}

/** AWS IAM ARN comparison: checks each of the six colon-separated components independently with wildcards. */
function arnMatch(pattern: string, value: string): boolean {
  const p = arnParts(pattern);
  const v = arnParts(value);
  return p !== null && v !== null && v[0] === "arn" && p.every((part, i) => glob(part, v[i] as string, false));
}

function operatorHolds(operator: string, want: readonly string[], have: string | undefined): boolean {
  const ifExists = operator.endsWith("IfExists");
  const base = ifExists ? operator.slice(0, -"IfExists".length) : operator;
  if (!(OPERATORS as readonly string[]).includes(base)) {
    throw new Error(`the evaluator does not model the condition operator ${operator}`);
  }
  if (base === "Null") {
    if (ifExists) throw new Error("NullIfExists is not an operator");
    // "true" holds when the key is absent; "false" when it is present.
    return want.some((w) => (w === "true" ? have === undefined : have !== undefined));
  }
  if (have === undefined) {
    // IfExists makes an absent key pass. Without it, a positive operator fails and a negated one holds.
    if (ifExists) return true;
    return base.includes("Not");
  }
  switch (base) {
    case "ArnEquals":
    case "ArnLike":
      return want.some((w) => arnMatch(w, have));
    case "ArnNotEquals":
    case "ArnNotLike":
      return !want.some((w) => arnMatch(w, have));
    case "StringEquals":
    case "Bool":
      return want.includes(have);
    case "StringNotEquals":
      return !want.includes(have);
    case "StringLike":
      return want.some((w) => glob(w, have, false));
    case "StringNotLike":
      return !want.some((w) => glob(w, have, false));
    case "NumericEquals":
      return want.some((w) => Number(w) === Number(have));
    case "DateEquals":
      return want.some((w) => Date.parse(w) === Date.parse(have));
    case "DateNotEquals":
      return !want.some((w) => Date.parse(w) === Date.parse(have));
    case "DateLessThan":
      return want.some((w) => Date.parse(have) < Date.parse(w));
    case "DateLessThanEquals":
      return want.some((w) => Date.parse(have) <= Date.parse(w));
    case "DateGreaterThan":
      return want.some((w) => Date.parse(have) > Date.parse(w));
    case "DateGreaterThanEquals":
      return want.some((w) => Date.parse(have) >= Date.parse(w));
    default:
      throw new Error(`unreachable operator ${operator}`);
  }
}

// A set operator over a multivalued key: ForAllValues holds when every value the request carries meets the operator
// (and when it carries none); ForAnyValue when at least one does. A single-valued operator never meets a list.
function keyHolds(operator: string, want: readonly string[], have: string | readonly string[] | undefined): boolean {
  const set = /^(ForAllValues|ForAnyValue):(.+)$/.exec(operator);
  if (set === null) {
    // Null asks only whether the request carries the key; a list with no value is a key the request does not carry.
    if (operator === "Null" && Array.isArray(have))
      return operatorHolds(operator, want, have.length > 0 ? "" : undefined);
    if (Array.isArray(have)) throw new Error(`${operator} compares a single value, and this key carries a list`);
    return operatorHolds(operator, want, have as string | undefined);
  }
  const [, quantifier, inner = ""] = set;
  if (inner.endsWith("IfExists") || inner === "Null") throw new Error(`the evaluator does not model ${operator}`);
  const values = have === undefined ? [] : typeof have === "string" ? [have] : [...have];
  return quantifier === "ForAllValues"
    ? values.every((v) => operatorHolds(inner, want, v))
    : values.some((v) => operatorHolds(inner, want, v));
}

function conditionHolds(s: Statement, context: Context, only?: (key: string) => boolean): boolean {
  for (const [operator, keys] of Object.entries(s.Condition ?? {})) {
    for (const [key, want] of Object.entries(keys)) {
      if (only !== undefined && !only(key)) continue;
      if (!keyHolds(operator, asList(want), context[key])) return false;
    }
  }
  return true;
}

// How a statement's Principal meets the caller. "exact" names the caller (or everyone); "account" names the caller's
// account root.
function principalMatch(s: Statement, caller: string): "exact" | "account" | "none" {
  if (s.Principal === undefined || s.Principal === "*") return "exact";
  const named = asList(s.Principal.AWS);
  if (named.includes("*") || named.includes(caller)) return "exact";
  if (named.some((n) => n.endsWith(":root") && accountOf(n) === accountOf(caller))) return "account";
  return "none";
}

function actionMatches(s: Statement, action: string): boolean {
  return s.NotAction !== undefined
    ? !asList(s.NotAction).some((p) => glob(p, action, true))
    : asList(s.Action).some((p) => glob(p, action, true));
}

function resourceMatches(s: Statement, resource: string, context: Context): boolean {
  const matches = (pattern: string): boolean => {
    const resolved = pattern.replace(/\$\{([^}]+)\}/g, (variable, key: string) => {
      const value = context[key];
      return typeof value === "string" ? value : variable;
    });
    return !resolved.includes("${") && glob(resolved, resource, false);
  };
  return s.NotResource !== undefined ? !asList(s.NotResource).some(matches) : asList(s.Resource).some(matches);
}

function statementApplies(s: Statement, req: Request, context: Context): boolean {
  return actionMatches(s, req.action) && resourceMatches(s, req.resource, context) && conditionHolds(s, context);
}

// One request against the bucket policy (owned by `owner`, an account id) and the caller's own identity policy.
export function evaluate(bucket: Policy, identity: Policy, req: Request, owner: string): Decision {
  const context = { [PRINCIPAL_KEY]: req.principal, ...(req.context ?? {}) };
  const deniedBy: string[] = [];
  let identityAllows = false;
  let bucketAllows = false;
  for (const s of identity.Statement) {
    if (!statementApplies(s, req, context)) continue;
    if (s.Effect === "Deny") deniedBy.push(`identity ${s.Sid ?? "statement"}`);
    else identityAllows = true;
  }
  const crossAccount = accountOf(req.principal) !== owner;
  for (const s of bucket.Statement) {
    const who = principalMatch(s, req.principal);
    if (who === "none" || !statementApplies(s, req, context)) continue;
    if (s.Effect === "Deny") deniedBy.push(s.Sid ?? "statement");
    else if (who === "exact" || crossAccount) bucketAllows = true;
  }
  const allowed = crossAccount ? identityAllows && bucketAllows : identityAllows || bucketAllows;
  return { verdict: deniedBy.length > 0 ? "deny" : allowed ? "allow" : "implicit deny", deniedBy };
}

// One request through a VPC endpoint.
export function evaluateEndpoint(endpoint: Policy, req: Request): Decision {
  const context = { [PRINCIPAL_KEY]: req.principal, ...(req.context ?? {}) };
  const deniedBy: string[] = [];
  let allowed = false;
  for (const s of endpoint.Statement) {
    if (principalMatch(s, req.principal) !== "exact" || !statementApplies(s, req, context)) continue;
    if (s.Effect === "Deny") deniedBy.push(s.Sid ?? "statement");
    else allowed = true;
  }
  return { verdict: deniedBy.length > 0 ? "deny" : allowed ? "allow" : "implicit deny", deniedBy };
}

// ---- the statement family ------------------------------------------------------------------

// Whether some string matches both IAM patterns. `?` matches one character, `*` any run of them.
export function globsOverlap(a: string, b: string, ignoreCase = false): boolean {
  const x = ignoreCase ? a.toLowerCase() : a;
  const y = ignoreCase ? b.toLowerCase() : b;
  const memo = new Map<number, boolean>();
  const go = (i: number, j: number): boolean => {
    const k = i * (y.length + 1) + j;
    const known = memo.get(k);
    if (known !== undefined) return known;
    let r: boolean;
    if (i === x.length && j === y.length) r = true;
    else if (x[i] === "*") r = go(i + 1, j) || (j < y.length && go(i, j + 1));
    else if (y[j] === "*") r = go(i, j + 1) || (i < x.length && go(i + 1, j));
    else if (i === x.length || j === y.length) r = false;
    else r = (x[i] === y[j] || x[i] === "?" || y[j] === "?") && go(i + 1, j + 1);
    memo.set(k, r);
    return r;
  };
  return go(0, 0);
}

const actionsOf = (s: Statement): string[] => (s.NotAction !== undefined ? ["*"] : asList(s.Action));
const resourcesOf = (s: Statement): string[] => (s.NotResource !== undefined ? ["*"] : asList(s.Resource));

// One key a resource pattern names, each wildcard read as a single path segment: `wardensec/*/runs/*` names
// `wardensec/x/runs/x`.
const sampleOf = (pattern: string): string => pattern.replace(/[*?]/g, "x");

function actionsOverlap(a: readonly string[], b: readonly string[]): boolean {
  return a.some((p) => b.some((q) => globsOverlap(p, q, true)));
}

// Whether the two statements name a key in common: one of the layout's keys, or the key either pattern names.
function resourcesOverlap(a: readonly RegExp[], b: readonly RegExp[], candidates: readonly string[]): boolean {
  const hits = (patterns: readonly RegExp[], key: string) => patterns.some((p) => p.test(key));
  return candidates.some((key) => hits(a, key) && hits(b, key));
}

// The keys a statement reads from the request itself: every condition key but the caller's ARN.
function requestKeys(s: Statement): string[] {
  const keys = new Set<string>();
  for (const block of Object.values(s.Condition ?? {})) {
    for (const key of Object.keys(block)) if (key !== PRINCIPAL_KEY) keys.add(key);
  }
  return [...keys].sort();
}

// Whether a statement binds this caller at all: its Principal names the caller, everyone or the caller's account, and
// every condition on the caller's ARN holds for it.
export function bindsPrincipal(s: Statement, principal: string): boolean {
  if (principalMatch(s, principal) === "none") return false;
  return conditionHolds(s, { [PRINCIPAL_KEY]: principal }, (key) => key === PRINCIPAL_KEY);
}

// Two statements that say the same thing twice, judged one principal at a time: two Allows that grant one
// caller a shared action on a common key, or two Denies that test the same request keys for a shared action on a common
// key.
export function parallelStatements(
  policy: Policy,
  principals: readonly string[],
  keys: readonly string[] = [],
): string[] {
  const issues = new Set<string>();
  const patterns = new Map<string, RegExp>();
  const statements = policy.Statement.map((statement, index) => {
    const resources = resourcesOf(statement);
    const conditionKeys = requestKeys(statement);
    return {
      statement,
      index,
      actions: actionsOf(statement),
      hasConditionKeys: conditionKeys.length > 0,
      conditionKeys: conditionKeys.join(" "),
      samples: resources.map(sampleOf),
      matches: resources.map((pattern) => {
        let regex = patterns.get(pattern);
        if (regex === undefined) {
          regex = globRegex(pattern, false);
          patterns.set(pattern, regex);
        }
        return regex;
      }),
    };
  });
  // Resource and action overlap depends on the pair. Only the binding varies by principal.
  const pairOverlaps = new Map<number, boolean>();
  for (const principal of principals) {
    const bound = statements.filter(({ statement }) => bindsPrincipal(statement, principal));
    for (const [offset, a] of bound.entries()) {
      for (const b of bound.slice(offset + 1)) {
        if (a.statement.Effect !== b.statement.Effect) continue;
        if (a.statement.Effect === "Deny" && (!a.hasConditionKeys || a.conditionKeys !== b.conditionKeys)) continue;
        const pair = a.index * statements.length + b.index;
        let overlap = pairOverlaps.get(pair);
        if (overlap === undefined) {
          overlap =
            actionsOverlap(a.actions, b.actions) &&
            resourcesOverlap(a.matches, b.matches, [...a.samples, ...b.samples, ...keys]);
          pairOverlaps.set(pair, overlap);
        }
        if (overlap)
          issues.add(
            `${principal}: ${a.statement.Sid ?? "statement"} and ${b.statement.Sid ?? "statement"} are one rule written twice`,
          );
      }
    }
  }
  return [...issues];
}
