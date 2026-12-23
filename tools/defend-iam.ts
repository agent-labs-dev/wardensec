// An offline IAM evaluator for the documents Defend generates: the act and verifier roles' permission
// policies, their guard policies and boundaries, literal session policies, trust policies, the Defend SCPs and the STS
// RCP.

import { isIP } from "node:net";

export type Values = string | readonly string[];
export type Block = Readonly<Record<string, Values>>;

export interface Statement {
  readonly Sid?: string;
  readonly Effect: "Allow" | "Deny";
  readonly Principal?: "*" | Readonly<Record<string, Values>>;
  readonly Action?: Values;
  readonly NotAction?: Values;
  readonly Resource?: Values;
  readonly NotResource?: Values;
  readonly Condition?: Readonly<Record<string, Block>>;
}

export interface Policy {
  readonly Version: string;
  readonly Id?: string;
  readonly Statement: Statement | readonly Statement[];
}

export type ContextValue = string | readonly string[];

export interface Request {
  // The role or user ARN the caller acts as (for a role session, the role's ARN).
  readonly principal: string;
  // For a role session: arn:aws:sts::<account>:assumed-role/<role>/<session>.
  readonly sessionArn?: string;
  readonly action: string;
  readonly resource: string;
  // The account that owns the resource; defaults to the principal's.
  readonly resourceAccount?: string;
  readonly context?: Readonly<Record<string, ContextValue>>;
}

export interface Documents {
  readonly identity?: readonly Policy[];
  readonly boundary?: Policy | null;
  // Session policies passed when the session was made (inline and managed); absent means no session policy.
  readonly session?: readonly Policy[] | null;
  // One entry per level (root, each OU, the account): each level must allow.
  readonly scps?: readonly (readonly Policy[])[];
  readonly rcps?: readonly (readonly Policy[])[];
  readonly resource?: Policy | null;
}

export type Verdict = "allow" | "explicit deny" | "implicit deny";

export interface Decision {
  readonly verdict: Verdict;
  // "<document> <Sid>" of every Deny that applied.
  readonly deniedBy: readonly string[];
  // Which gate had no Allow, when the verdict is an implicit deny.
  readonly missingAllow: readonly string[];
}

export class UnmodelledFeature extends Error {
  override readonly name = "UnmodelledFeature";
}

const refuse = (what: string): never => {
  throw new UnmodelledFeature(`the evaluator does not model ${what}`);
};

const BASE_OPERATORS = new Set([
  "StringEquals",
  "StringNotEquals",
  "StringEqualsIgnoreCase",
  "StringNotEqualsIgnoreCase",
  "StringLike",
  "StringNotLike",
  "ArnEquals",
  "ArnNotEquals",
  "ArnLike",
  "ArnNotLike",
  "Bool",
  "Null",
  "IpAddress",
  "NotIpAddress",
  "DateGreaterThan",
  "DateLessThan",
]);

const DATE_OPERATORS = new Set(["DateGreaterThan", "DateLessThan"]);

// Keys whose value is a set. Every other key is single-valued.
const MULTIVALUED = new Set([
  "aws:tagkeys",
  "aws:calledvia",
  "eks:kubernetesgroups",
  "elasticloadbalancing:securitypolicy",
  "aws:principalservicenamesset",
  "aws:resourceorgpaths",
  "aws:principalorgpaths",
  "cloudformation:targetregion",
]);
const STATEMENT_FIELDS = new Set([
  "Sid",
  "Effect",
  "Principal",
  "Action",
  "NotAction",
  "Resource",
  "NotResource",
  "Condition",
]);
const PRINCIPAL_KINDS = new Set(["AWS", "Service"]);

export const asList = (v: Values | undefined): string[] =>
  v === undefined ? [] : typeof v === "string" ? [v] : [...v];

// IAM's two wildcards, anchored.
export function glob(pattern: string, value: string, ignoreCase: boolean): boolean {
  const body = [...pattern]
    .map((c) => (c === "*" ? "[\\s\\S]*" : c === "?" ? "[\\s\\S]" : c.replace(/[.+^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${body}$`, ignoreCase ? "iu" : "u").test(value);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Checking a document.

type Kind = "identity" | "boundary" | "session" | "scp" | "rcp" | "resource";

export function statementsOf(p: Policy): readonly Statement[] {
  return Array.isArray(p.Statement) ? (p.Statement as readonly Statement[]) : [p.Statement as Statement];
}

export function checkPolicy(p: Policy, kind: Kind): void {
  if (p === null || typeof p !== "object") refuse("a policy that is not an object");
  for (const k of Object.keys(p))
    if (k !== "Version" && k !== "Statement" && k !== "Id") refuse(`the policy field ${k}`);
  if (p.Version !== "2012-10-17") refuse(`policy version ${String(p.Version)}`);
  if (JSON.stringify(p).includes("${!")) refuse("an unrendered template escape (${!...})");
  for (const s of statementsOf(p)) {
    for (const k of Object.keys(s)) if (!STATEMENT_FIELDS.has(k)) refuse(`the statement field ${k}`);
    if (s.Effect !== "Allow" && s.Effect !== "Deny") refuse(`effect ${String(s.Effect)}`);
    if ((s.Action === undefined) === (s.NotAction === undefined))
      refuse("a statement without exactly one of Action and NotAction");
    const resourceBased = kind === "resource" || kind === "rcp";
    if (kind !== "resource" && (s.Resource === undefined) === (s.NotResource === undefined)) {
      refuse("a statement without exactly one of Resource and NotResource");
    }
    if (resourceBased) {
      if (s.Principal === undefined) refuse("a resource-based statement without a Principal");
      if (kind === "rcp" && s.Principal !== "*") refuse("an RCP principal other than *");
      if (s.Principal !== "*" && s.Principal !== undefined) {
        for (const k of Object.keys(s.Principal)) if (!PRINCIPAL_KINDS.has(k)) refuse(`the principal kind ${k}`);
      }
    } else if (s.Principal !== undefined) {
      refuse(`a Principal in a ${kind} policy`);
    }
    for (const [op, block] of Object.entries(s.Condition ?? {})) {
      const { base, set, ifExists } = parseOperator(op);
      for (const [key, want] of Object.entries(block)) {
        const multi = MULTIVALUED.has(key.toLowerCase());
        if (base !== "Null" && multi && set === null)
          refuse(`the single-valued operator ${op} on the multivalued key ${key}`);
        if (set !== null && !multi) refuse(`the set qualifier ${set} on the single-valued key ${key}`);
        if (base === "Null" && ifExists) refuse("NullIfExists");
        for (const w of asList(want)) {
          if (base === "IpAddress" || base === "NotIpAddress") cidrOf(w);
          if (DATE_OPERATORS.has(base)) {
            if (w.includes("${")) refuse(`a policy variable in the ${op} value ${w}`);
            instantOf(w);
          }
          if (base === "Bool" || base === "Null") {
            if (!/^(true|false)$/i.test(w)) refuse(`the ${base} value ${w}`);
          }
        }
      }
    }
  }
}

function parseOperator(op: string): { base: string; set: "ForAnyValue" | "ForAllValues" | null; ifExists: boolean } {
  let rest = op;
  let set: "ForAnyValue" | "ForAllValues" | null = null;
  const m = /^(ForAnyValue|ForAllValues):(.*)$/.exec(rest);
  if (m !== null) {
    set = m[1] as "ForAnyValue" | "ForAllValues";
    rest = m[2] as string;
  } else if (rest.includes(":")) {
    refuse(`the condition qualifier in ${op}`);
  }
  const ifExists = rest.endsWith("IfExists");
  const base = ifExists ? rest.slice(0, -"IfExists".length) : rest;
  if (!BASE_OPERATORS.has(base)) refuse(`the condition operator ${op}`);
  return { base, set, ifExists };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Policy variables.

type Context = ReadonlyMap<string, ContextValue>;

function contextOf(req: Request): Context {
  const m = new Map<string, ContextValue>();
  const put = (k: string, v: ContextValue) => {
    const key = k.toLowerCase();
    if (m.has(key)) refuse(`the context key ${k} given twice`);
    m.set(key, v);
  };
  for (const [k, v] of Object.entries(req.context ?? {})) put(k, v);
  // aws:CurrentTime is never defaulted: a request that does not give the time has none, so a Date condition on it
  // fails (and its IfExists form holds), as for any absent key.
  if (!m.has("aws:principalarn")) put("aws:PrincipalArn", req.principal);
  if (!m.has("aws:principalaccount")) put("aws:PrincipalAccount", accountOf(req.principal));
  if (!m.has("aws:resourceaccount")) put("aws:ResourceAccount", req.resourceAccount ?? accountOf(req.principal));
  for (const [k, v] of m) {
    if (MULTIVALUED.has(k) !== Array.isArray(v)) refuse(`the context key ${k} given as the wrong kind of value`);
  }
  return m;
}

export const accountOf = (arn: string): string => arn.split(":")[4] ?? "";

// A pattern after substitution: runs of policy text, where * and ?
type Seg = { readonly glob: boolean; readonly text: string };
type Pattern = readonly Seg[];

// The pattern with each ${...} replaced. null: a variable names a key the request lacks, so the pattern matches
// nothing. A substituted value is literal text; one that holds a wildcard or $ is refused rather than read either way.
function substitute(pattern: string, ctx: Context): Pattern | null {
  const out: Seg[] = [];
  let i = 0;
  while (i < pattern.length) {
    const at = pattern.indexOf("${", i);
    if (at === -1) {
      out.push({ glob: true, text: pattern.slice(i) });
      break;
    }
    const end = pattern.indexOf("}", at);
    if (end === -1) refuse("an unterminated policy variable");
    out.push({ glob: true, text: pattern.slice(i, at) });
    const name = pattern.slice(at + 2, end);
    i = end + 1;
    if (name === "*" || name === "?" || name === "$") {
      out.push({ glob: false, text: name });
      continue;
    }
    if (name.includes(",") || name.includes("'")) refuse("a policy variable with a default value");
    if (!/^[A-Za-z0-9]+:[\x21-\x7e]+$/.test(name)) refuse(`the policy variable ${name}`);
    const key = name.toLowerCase();
    if (MULTIVALUED.has(key)) refuse(`a policy variable naming the multivalued key ${name}`);
    const v = ctx.get(key);
    if (v === undefined) return null;
    if (typeof v !== "string") return refuse(`a policy variable whose value is a set (${name})`);
    if (/[*?$]/.test(v)) refuse(`a substituted value holding a wildcard or $ (${name})`);
    out.push({ glob: false, text: v });
  }
  return out.filter((x) => x.text !== "");
}

const escapeRe = (c: string): string => c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// A substituted pattern matched against a value: wildcards in policy text as globs, literal text as itself.
function matches(pattern: Pattern, value: string, ignoreCase: boolean): boolean {
  const body = pattern
    .map((seg) =>
      seg.glob
        ? [...seg.text].map((c) => (c === "*" ? "[\\s\\S]*" : c === "?" ? "[\\s\\S]" : escapeRe(c))).join("")
        : escapeRe(seg.text),
    )
    .join("");
  return new RegExp(`^${body}$`, ignoreCase ? "iu" : "u").test(value);
}

// The text of a substituted value, for the equality operators, which have no wildcards.
const literal = (pattern: Pattern): string => pattern.map((x) => x.text).join("");

// A pattern cut at each colon, for the ARN operators.
function splitPattern(pattern: Pattern): Seg[][] {
  const parts: Seg[][] = [[]];
  for (const seg of pattern) {
    seg.text.split(":").forEach((piece, n) => {
      if (n > 0) parts.push([]);
      if (piece !== "") (parts[parts.length - 1] as Seg[]).push({ glob: seg.glob, text: piece });
    });
  }
  return parts;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Conditions.

interface Cidr {
  readonly family: 4 | 6;
  readonly bits: bigint;
  readonly prefix: number;
}

function ipBits(ip: string): { family: 4 | 6; bits: bigint } | null {
  const family = isIP(ip);
  if (family === 4) {
    return { family, bits: ip.split(".").reduce((a, o) => (a << 8n) | BigInt(Number(o)), 0n) };
  }
  if (family === 6) {
    if (ip.includes(".")) return null;
    const [head, tail] = ip.includes("::") ? ip.split("::") : [ip, undefined];
    const h = head === "" || head === undefined ? [] : head.split(":");
    const t = tail === undefined || tail === "" ? [] : tail.split(":");
    const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
    return { family, bits: groups.reduce((a, g) => (a << 16n) | BigInt(Number.parseInt(g, 16)), 0n) };
  }
  return null;
}

function cidrOf(text: string): Cidr {
  const [ip, len, extra] = text.split("/");
  if (extra !== undefined || ip === undefined) return refuse(`the address ${text}`);
  const b = ipBits(ip);
  if (b === null) return refuse(`the address ${text}`);
  const max = b.family === 4 ? 32 : 128;
  const prefix = len === undefined ? max : /^\d{1,3}$/.test(len) ? Number(len) : -1;
  if (prefix < 0 || prefix > max) return refuse(`the address ${text}`);
  return { family: b.family, bits: b.bits, prefix };
}

function inCidr(ip: string, c: Cidr): boolean {
  const b = ipBits(ip);
  if (b === null || b.family !== c.family) return false;
  const width = BigInt(c.family === 4 ? 32 : 128);
  const shift = width - BigInt(c.prefix);
  return b.bits >> shift === c.bits >> shift;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Dates. The Date operators compare instants written in one of the W3C forms of ISO 8601
// (https://www.w3.org/TR/NOTE-datetime) that carry a time and a zone: YYYY-MM-DDThh:mmTZD, YYYY-MM-DDThh:mm:ssTZD and
// YYYY-MM-DDThh:mm:ss.sTZD, the zone Z or +hh:mm or -hh:mm. A date with no time, a time with no zone and epoch seconds
// leave the instant to a reading AWS does not spell out, so they are not instants here.

export interface Instant {
  // Whole seconds since 1970-01-01T00:00:00Z.
  readonly seconds: number;
  // The fraction of a second's digits, trailing zeros dropped.
  readonly fraction: string;
}

const ISO_INSTANT = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(?:Z|([+-])(\d{2}):(\d{2}))$/;

// Days from 1970-01-01 to a proleptic Gregorian date.
function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  return era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
}

/** The instant an ISO 8601 date and time names, or null when the text is not one of the forms above. */
export function isoInstant(text: string): Instant | null {
  const m = ISO_INSTANT.exec(text);
  if (m === null) return null;
  const [year, month, day, hour, minute] = m.slice(1, 6).map(Number) as [number, number, number, number, number];
  const second = Number(m[6] ?? "0");
  const zoneHours = Number(m[9] ?? "0");
  const zoneMinutes = Number(m[10] ?? "0");
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  if (days === undefined || day < 1 || day > days) return null;
  if (hour > 23 || minute > 59 || second > 59 || zoneHours > 23 || zoneMinutes > 59) return null;
  const offset = (m[8] === "-" ? -1 : 1) * (zoneHours * 3600 + zoneMinutes * 60);
  return {
    seconds: daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset,
    fraction: (m[7] ?? "").replace(/0+$/, ""),
  };
}

/** Negative, zero or positive as a is before, at or after b. */
export function compareInstants(a: Instant, b: Instant): number {
  if (a.seconds !== b.seconds) return a.seconds < b.seconds ? -1 : 1;
  const width = Math.max(a.fraction.length, b.fraction.length);
  const fa = a.fraction.padEnd(width, "0");
  const fb = b.fraction.padEnd(width, "0");
  return fa === fb ? 0 : fa < fb ? -1 : 1;
}

function instantOf(text: string): Instant {
  return isoInstant(text) ?? refuse(`the date and time ${text}: not an ISO 8601 date and time with a zone`);
}

// ARN operators compare the six colon-separated parts one by one; the resource part takes the rest.
function arnParts(s: string): string[] | null {
  const parts = s.split(":");
  if (parts.length < 6 || parts[0] !== "arn") return null;
  return [...parts.slice(0, 5), parts.slice(5).join(":")];
}

function arnMatches(pattern: Pattern, value: string): boolean {
  const cut = splitPattern(pattern);
  const v = arnParts(value);
  if (cut.length < 6 || literal(cut[0] as Seg[]) !== "arn" || v === null) return false;
  // The resource part takes the rest, colons and all.
  const rest: Seg[] = [];
  cut.slice(5).forEach((segs, n) => {
    if (n > 0) rest.push({ glob: false, text: ":" });
    rest.push(...segs);
  });
  const p = [...cut.slice(0, 5), rest];
  return p.every((x, n) => matches(x, v[n] as string, false));
}

// Whether one request value meets one policy value under a base operator (positive form).
function valueMeets(base: string, want: Pattern, have: string): boolean {
  switch (base) {
    case "StringEquals":
    case "StringNotEquals":
      return literal(want) === have;
    case "StringEqualsIgnoreCase":
    case "StringNotEqualsIgnoreCase":
      return literal(want).toLowerCase() === have.toLowerCase();
    case "StringLike":
    case "StringNotLike":
      return matches(want, have, false);
    case "ArnEquals":
    case "ArnNotEquals":
    case "ArnLike":
    case "ArnNotLike":
      return arnMatches(want, have);
    case "Bool":
      return literal(want).toLowerCase() === have.toLowerCase();
    case "IpAddress":
    case "NotIpAddress":
      return inCidr(have, cidrOf(literal(want)));
    // The request's time strictly after, or strictly before, the policy's.
    case "DateGreaterThan":
      return compareInstants(instantOf(have), instantOf(literal(want))) > 0;
    case "DateLessThan":
      return compareInstants(instantOf(have), instantOf(literal(want))) < 0;
    default:
      return refuse(`the condition operator ${base}`);
  }
}

// StringNotEquals, StringNotEqualsIgnoreCase, StringNotLike, ArnNotEquals, ArnNotLike, NotIpAddress.
const negated = (base: string): boolean => base.includes("Not");

function conditionHolds(op: string, key: string, wantRaw: Values, ctx: Context): boolean {
  const { base, set, ifExists } = parseOperator(op);
  const have = ctx.get(key.toLowerCase());
  const present = have !== undefined && !(Array.isArray(have) && have.length === 0);
  if (base === "Null") {
    return asList(wantRaw).some((w) => (w.toLowerCase() === "true" ? !present : present));
  }
  // Values whose variables name absent keys match nothing.
  const want = asList(wantRaw)
    .map((w) => substitute(w, ctx))
    .filter((w): w is Pattern => w !== null);
  const no = negated(base);
  const one = (h: string): boolean => {
    const hit = want.some((w) => valueMeets(base, w, h));
    return no ? !hit : hit;
  };
  if (set === "ForAllValues") return !present || (have as readonly string[]).every(one);
  if (set === "ForAnyValue") return present && (have as readonly string[]).some(one);
  if (!present) return ifExists || no;
  return one(have as string);
}

function conditionsHold(s: Statement, ctx: Context): boolean {
  for (const [op, block] of Object.entries(s.Condition ?? {})) {
    for (const [key, want] of Object.entries(block)) if (!conditionHolds(op, key, want, ctx)) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Statements and documents.

function actionMatches(s: Statement, action: string): boolean {
  const hit = (ps: readonly string[]) => ps.some((p) => glob(p, action, true));
  return s.NotAction !== undefined ? !hit(asList(s.NotAction)) : hit(asList(s.Action));
}

function resourceMatches(s: Statement, resource: string, ctx: Context): boolean {
  const hit = (ps: readonly string[]) =>
    ps.some((p) => {
      const sub = substitute(p, ctx);
      return sub !== null && matches(sub, resource, false);
    });
  if (s.NotResource !== undefined) return !hit(asList(s.NotResource));
  if (s.Resource === undefined) return true; // a trust policy names no resource
  return hit(asList(s.Resource));
}

export type PrincipalMatch = "session" | "principal" | "account" | "none";

function principalMatches(s: Statement, req: Request): PrincipalMatch {
  if (s.Principal === undefined || s.Principal === "*") return "principal";
  const aws = asList(s.Principal.AWS);
  const service = asList(s.Principal.Service);
  const caller = req.principal;
  if (service.includes(caller)) return "principal";
  if (aws.includes("*")) return "principal";
  if (req.sessionArn !== undefined && aws.includes(req.sessionArn)) return "session";
  if (aws.includes(caller)) return "principal";
  const account = accountOf(caller);
  if (account !== "" && aws.some((a) => a === account || a === `arn:aws:iam::${account}:root`)) return "account";
  return "none";
}

interface Applied {
  readonly allows: PrincipalMatch[];
  readonly denies: string[];
}

function apply(p: Policy, label: string, req: Request, ctx: Context, resourceBased: boolean): Applied {
  const allows: PrincipalMatch[] = [];
  const denies: string[] = [];
  for (const s of statementsOf(p)) {
    const who = resourceBased ? principalMatches(s, req) : "principal";
    if (who === "none") continue;
    if (!actionMatches(s, req.action) || !resourceMatches(s, req.resource, ctx) || !conditionsHold(s, ctx)) continue;
    if (s.Effect === "Deny") denies.push(`${label} ${s.Sid ?? "statement"}`);
    else allows.push(who);
  }
  return { allows, denies };
}

// One request through every document that governs it.
export function evaluate(docs: Documents, req: Request): Decision {
  const ctx = contextOf(req);
  for (const p of docs.identity ?? []) checkPolicy(p, "identity");
  if (docs.boundary) checkPolicy(docs.boundary, "boundary");
  for (const p of docs.session ?? []) checkPolicy(p, "session");
  for (const level of docs.scps ?? []) for (const p of level) checkPolicy(p, "scp");
  for (const level of docs.rcps ?? []) for (const p of level) checkPolicy(p, "rcp");
  if (docs.resource) checkPolicy(docs.resource, "resource");

  const denied: string[] = [];
  const missing: string[] = [];
  const gate = (name: string, policies: readonly Policy[], resourceBased: boolean): PrincipalMatch[] => {
    const allows: PrincipalMatch[] = [];
    policies.forEach((p, n) => {
      const a = apply(p, policies.length > 1 ? `${name}[${n}]` : name, req, ctx, resourceBased);
      denied.push(...a.denies);
      allows.push(...a.allows);
    });
    return allows;
  };

  (docs.scps ?? []).forEach((level, n) => {
    if (gate(`scp level ${n}`, level, false).length === 0) missing.push(`scp level ${n}`);
  });
  (docs.rcps ?? []).forEach((level, n) => {
    if (gate(`rcp level ${n}`, level, true).length === 0) missing.push(`rcp level ${n}`);
  });
  const identity = gate("identity", docs.identity ?? [], false).length > 0;
  const boundary = docs.boundary ? gate("boundary", [docs.boundary], false).length > 0 : true;
  const session = docs.session ? gate("session", docs.session, false).length > 0 : true;
  const resource = docs.resource ? gate("resource", [docs.resource], true) : [];

  const sameAccount = (req.resourceAccount ?? accountOf(req.principal)) === accountOf(req.principal);
  const identitySide = identity && boundary && session;
  let allowed: boolean;
  if (sameAccount) {
    // A resource policy naming the session itself is limited by neither the boundary nor a session policy; one naming
    // the role or user is limited by both; one naming the account root delegates to the identity side.
    allowed = identitySide || resource.includes("session") || (resource.includes("principal") && boundary && session);
  } else {
    allowed = identitySide && resource.some((r) => r !== "none");
  }
  if (!allowed) {
    const first = !identity ? "identity" : !boundary ? "boundary" : !session ? "session" : "resource";
    missing.push(first);
  }
  const verdict: Verdict = denied.length > 0 ? "explicit deny" : missing.length > 0 ? "implicit deny" : "allow";
  return { verdict, deniedBy: denied, missingAllow: verdict === "implicit deny" ? missing : [] };
}
