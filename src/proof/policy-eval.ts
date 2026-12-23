// A small IAM evaluator for the Proof run's own documents: the mirrored identity policies, the permissions boundary and
// a session policy. The offline tests ask it every escape question; before a run IAM's own simulator is asked the same
// questions, and the run does not start unless both give the expected answer to every one. The ARN operators compare
// the six colon-separated parts one by one, so a wildcard in the account part never reaches into the resource part.
// An operator this file does not implement throws rather than guessing.

export type Strs = string | readonly string[];
export interface Statement {
  Sid?: string;
  Effect: "Allow" | "Deny";
  Action?: Strs;
  NotAction?: Strs;
  Resource?: Strs;
  NotResource?: Strs;
  Principal?: unknown;
  Condition?: Readonly<Record<string, Readonly<Record<string, Strs>>>>;
}
export interface PolicyDoc {
  Version: "2012-10-17";
  Statement: Statement[];
}

export type Context = Readonly<Record<string, string | readonly string[]>>;
export interface Request {
  action: string;
  resource: string;
  context?: Context;
}

export type Decision = "allow" | "explicit_deny" | "implicit_deny";

export const list = (x: Strs | undefined): readonly string[] =>
  x === undefined ? [] : typeof x === "string" ? [x] : x;

const globCache = new Map<string, RegExp>();
export function glob(pattern: string, value: string, caseless: boolean): boolean {
  const key = `${caseless ? "i" : "s"}${pattern}`;
  let re = globCache.get(key);
  if (re === undefined) {
    const body = pattern
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".");
    re = new RegExp(`^${body}$`, caseless ? "is" : "s");
    globCache.set(key, re);
  }
  return re.test(value);
}

/** True when some action name could match both patterns (a conservative overlap test for action globs). */
export function actionsOverlap(a: string, b: string): boolean {
  const [sa, na = ""] = a.toLowerCase().split(":");
  const [sb, nb = ""] = b.toLowerCase().split(":");
  if (sa === undefined || sb === undefined) return false;
  if (!(glob(sa, sb, true) || glob(sb, sa, true))) return false;
  // Two globs overlap when their literal prefixes are compatible and their literal suffixes are compatible.
  const pre = (s: string): string => s.split("*")[0] ?? "";
  const suf = (s: string): string => s.split("*").at(-1) ?? "";
  if (!na.includes("*") && !nb.includes("*")) return na === nb;
  if (!na.includes("*")) return glob(nb, na, true);
  if (!nb.includes("*")) return glob(na, nb, true);
  const [pa, pb] = [pre(na), pre(nb)];
  const [xa, xb] = [suf(na), suf(nb)];
  return (pa.startsWith(pb) || pb.startsWith(pa)) && (xa.endsWith(xb) || xb.endsWith(xa));
}

const actionMatches = (s: Statement, action: string): boolean =>
  s.Action !== undefined
    ? list(s.Action).some((a) => glob(a, action, true))
    : s.NotAction !== undefined && !list(s.NotAction).some((a) => glob(a, action, true));

const resourceMatches = (s: Statement, resource: string): boolean =>
  s.Resource !== undefined
    ? list(s.Resource).some((r) => glob(r, resource, false))
    : s.NotResource !== undefined && !list(s.NotResource).some((r) => glob(r, resource, false));

/** The six parts of an ARN, the resource part taking the rest; null when the text is not an ARN. */
function arnParts(s: string): string[] | null {
  const parts = s.split(":");
  if (parts.length < 6 || parts[0] !== "arn") return null;
  return [...parts.slice(0, 5), parts.slice(5).join(":")];
}

function arnLike(pattern: string, value: string): boolean {
  const p = arnParts(pattern);
  const v = arnParts(value);
  return p !== null && v !== null && p.every((x, n) => glob(x, v[n] as string, false));
}

const date = (s: string): number => {
  const t = Date.parse(s);
  if (Number.isNaN(t)) throw new Error(`"${s}" is not a date`);
  return t;
};

type Test = (policy: string, value: string) => boolean;
const BASE: Readonly<Record<string, { test: Test; negated: boolean }>> = {
  StringEquals: { test: (p, v) => p === v, negated: false },
  StringNotEquals: { test: (p, v) => p === v, negated: true },
  StringEqualsIgnoreCase: { test: (p, v) => p.toLowerCase() === v.toLowerCase(), negated: false },
  StringLike: { test: (p, v) => glob(p, v, false), negated: false },
  StringNotLike: { test: (p, v) => glob(p, v, false), negated: true },
  ArnEquals: { test: (p, v) => arnParts(v) !== null && p === v, negated: false },
  ArnNotEquals: { test: (p, v) => arnParts(v) !== null && p === v, negated: true },
  ArnLike: { test: arnLike, negated: false },
  ArnNotLike: { test: arnLike, negated: true },
  Bool: { test: (p, v) => p.toLowerCase() === v.toLowerCase(), negated: false },
  DateLessThan: { test: (p, v) => date(v) < date(p), negated: false },
  DateGreaterThan: { test: (p, v) => date(v) > date(p), negated: false },
};

function keyHolds(op: string, key: string, policyValues: readonly string[], ctx: Context): boolean {
  const present = Object.hasOwn(ctx, key);
  if (op === "Null") {
    const wantAbsent = String(policyValues[0]).toLowerCase() === "true";
    return wantAbsent ? !present : present;
  }
  let set: "" | "any" | "all" = "";
  let name = op;
  if (name.startsWith("ForAnyValue:")) {
    set = "any";
    name = name.slice("ForAnyValue:".length);
  } else if (name.startsWith("ForAllValues:")) {
    set = "all";
    name = name.slice("ForAllValues:".length);
  }
  const ifExists = name.endsWith("IfExists");
  if (ifExists) name = name.slice(0, -"IfExists".length);
  const base = BASE[name];
  if (base === undefined) throw new Error(`condition operator ${op} is unsupported`);
  const one = (v: string): boolean => {
    const hit = policyValues.some((p) => base.test(p, v));
    return base.negated ? !hit : hit;
  };
  if (!present) {
    if (set === "any") return false;
    if (set === "all") return true;
    return ifExists || base.negated;
  }
  const values = list(ctx[key]);
  if (set === "all") return values.every(one);
  return values.some(one);
}

function conditionHolds(s: Statement, ctx: Context): boolean {
  for (const [op, block] of Object.entries(s.Condition ?? {}))
    for (const [key, raw] of Object.entries(block)) if (!keyHolds(op, key, list(raw), ctx)) return false;
  return true;
}

export const statementApplies = (s: Statement, r: Request): boolean =>
  actionMatches(s, r.action) && resourceMatches(s, r.resource) && conditionHolds(s, r.context ?? {});

function effectOf(doc: PolicyDoc, r: Request): "allow" | "deny" | "none" {
  let allow = false;
  for (const s of doc.Statement) {
    if (!statementApplies(s, r)) continue;
    if (s.Effect === "Deny") return "deny";
    allow = true;
  }
  return allow ? "allow" : "none";
}

export interface Principal {
  identity: readonly PolicyDoc[];
  boundary: PolicyDoc | null;
  session?: PolicyDoc | null;
}

/** The decision for one request by a principal. */
export function evaluate(p: Principal, r: Request): Decision {
  const effects = p.identity.map((d) => effectOf(d, r));
  const b = p.boundary === null ? "allow" : effectOf(p.boundary, r);
  const s = p.session == null ? "allow" : effectOf(p.session, r);
  if (effects.includes("deny") || b === "deny" || s === "deny") return "explicit_deny";
  if (effects.includes("allow") && b === "allow" && s === "allow") return "allow";
  return "implicit_deny";
}

/** The Sids of the Deny statements that refuse a request, for a test's message and a refusal's cause. */
export function denyingSids(docs: readonly PolicyDoc[], r: Request): string[] {
  const out: string[] = [];
  for (const d of docs)
    for (const s of d.Statement) if (s.Effect === "Deny" && statementApplies(s, r)) out.push(s.Sid ?? "(no sid)");
  return out;
}

/** An identity policy that allows everything: the worst mirrored policy, so the boundary alone decides. */
export const ADMIN: PolicyDoc = Object.freeze({
  Version: "2012-10-17",
  Statement: [{ Sid: "Admin", Effect: "Allow", Action: "*", Resource: "*" }],
}) as PolicyDoc;
