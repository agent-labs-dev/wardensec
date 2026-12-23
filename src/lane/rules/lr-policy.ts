// The lane's policy evaluator (LR-05). Conditions do not exempt a statement: the lane cannot evaluate them without the
// request, and a vacuous condition is the cheapest way to step around a rule that trusts them.

import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { accountOfPrincipal } from "./lr-shared.js";

type Obj = { readonly [k: string]: Json };

const DANGEROUS = Object.freeze([
  "iam:PutUserPolicy",
  "iam:PutRolePolicy",
  "iam:PutGroupPolicy",
  "iam:AttachUserPolicy",
  "iam:AttachRolePolicy",
  "iam:AttachGroupPolicy",
  "iam:PassRole",
  "sts:AssumeRole",
]);

function isObj(v: Json | undefined): v is Obj {
  return v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);
}

function own(o: Obj, k: string): Json | undefined {
  return Object.hasOwn(o, k) ? o[k] : undefined;
}

function list(v: Json | undefined): readonly Json[] {
  if (v === undefined) return [];
  return Array.isArray(v) ? (v as readonly Json[]) : [v as Json];
}

function strings(v: Json | undefined): string[] | null {
  const out: string[] = [];
  for (const x of list(v)) {
    if (typeof x !== "string") return null;
    out.push(x);
  }
  return out;
}

/** A document as recorded: a JSON object, or a string holding one (URL-encoded or not). null when unreadable. */
export function readDocument(v: Json | undefined): Obj | null {
  if (isObj(v)) return v;
  if (typeof v !== "string") return null;
  let r = parseStrict(v);
  if (!r.ok && v.includes("%")) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(v);
    } catch {
      return null;
    }
    r = parseStrict(decoded);
  }
  return r.ok && isObj(r.value) ? r.value : null;
}

/**
 * Wildcard match without a regular expression (`*` any run, `?` one character), case-insensitive. Greedy with one
 * backtrack point, so an attacker's pattern costs at most pattern × text steps, never exponential time.
 */
export function globMatch(pattern: string, text: string): boolean {
  const p = pattern.toLowerCase();
  const s = text.toLowerCase();
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < s.length) {
    if (i < p.length && (p[i] === "?" || p[i] === s[j])) {
      i++;
      j++;
    } else if (i < p.length && p[i] === "*") {
      star = i++;
      mark = j;
    } else if (star !== -1) {
      i = star + 1;
      j = ++mark;
    } else {
      return false;
    }
  }
  while (i < p.length && p[i] === "*") i++;
  return i === p.length;
}

/** IAM action patterns match case-insensitively, with `*` and `?` as the only wildcards. */
export function covers(patterns: readonly string[], action: string): boolean {
  return patterns.some((p) => globMatch(p, action));
}

const WILD_ONLY = /^[*?]+$/;
const TYPE_WILD = /^[A-Za-z0-9-]+\/[*?]+$/;

/** A resource entry that names every resource of its kind: `*`, or an ARN whose resource part is only wildcards. */
export function everyResource(r: string): boolean {
  if (WILD_ONLY.test(r)) return true;
  const parts = r.split(":");
  if (parts.length < 6) return false;
  const res = parts.slice(5).join(":");
  return WILD_ONLY.test(res) || TYPE_WILD.test(res);
}

function allows(s: Obj): boolean {
  return own(s, "Effect") !== "Deny";
}

function onEverything(s: Obj): boolean {
  if (own(s, "NotResource") !== undefined) return true;
  const rs = strings(own(s, "Resource"));
  return rs?.some(everyResource) === true;
}

export type PolicyVerdict = "admin" | "not_admin" | "unread";

/** Whether a permissions document is admin-equivalent (see the header). */
export function adminVerdict(v: Json | undefined): PolicyVerdict {
  const doc = readDocument(v);
  if (doc === null) return "unread";
  const stmts = list(own(doc, "Statement"));
  for (const raw of stmts) {
    if (!isObj(raw)) return "unread";
    if (!allows(raw) || !onEverything(raw)) continue;
    const notAction = own(raw, "NotAction");
    if (notAction !== undefined) {
      const ex = strings(notAction);
      if (ex === null) return "unread";
      if (DANGEROUS.some((a) => !covers(ex, a))) return "admin";
      continue;
    }
    const acts = strings(own(raw, "Action"));
    if (acts === null) return "unread";
    if (acts.some((a) => WILD_ONLY.test(a)) || DANGEROUS.some((a) => covers(acts, a))) return "admin";
  }
  return "not_admin";
}

export type TrustVerdict = "outside" | "inside" | "unread";

/** Whether a permissions document is readable and every statement in it denies: a document that can grant nothing. */
export function denyOnly(v: Json | undefined): boolean {
  const doc = readDocument(v);
  if (doc === null) return false;
  const stmts = list(own(doc, "Statement"));
  return stmts.length > 0 && stmts.every((raw) => isObj(raw) && own(raw, "Effect") === "Deny");
}

/** Whether a trust document lets a principal outside `estate` (or anyone) assume the role. */
export function trustVerdict(v: Json | undefined, estate: ReadonlySet<string>): TrustVerdict {
  const doc = readDocument(v);
  if (doc === null) return "unread";
  for (const raw of list(own(doc, "Statement"))) {
    if (!isObj(raw)) return "unread";
    if (!allows(raw)) continue;
    if (own(raw, "NotPrincipal") !== undefined) return "outside";
    const p = own(raw, "Principal");
    if (p === "*") return "outside";
    if (!isObj(p)) continue;
    const aws = strings(own(p, "AWS"));
    if (aws === null) return "unread";
    for (const entry of aws) {
      if (WILD_ONLY.test(entry)) return "outside";
      const acct = accountOfPrincipal(entry);
      if (acct !== null && !estate.has(acct)) return "outside";
    }
  }
  return "inside";
}

// A bucket policy can restrict "*" to an organization. That is a scope to verify, not proof that anyone can
// read the bucket. Other conditions and grants to specific external accounts also need effective access checked.
function fixedOrg(condition: Obj): boolean {
  for (const operator of ["StringEquals", "StringLike"]) {
    const terms = own(condition, operator);
    if (!isObj(terms)) continue;
    for (const [key, value] of Object.entries(terms)) {
      if (key.toLowerCase() !== "aws:principalorgid") continue;
      const ids = strings(value);
      if (ids !== null && ids.length > 0 && ids.every((id) => /^o-[a-z0-9]{10,32}$/.test(id))) return true;
    }
  }
  return false;
}

export function bucketVerdict(
  v: Json | undefined,
  estate: ReadonlySet<string>,
): "inside" | "public" | "scoped" | "verify" {
  const doc = readDocument(v);
  if (doc === null) return "verify";
  const statements = list(own(doc, "Statement"));
  if (statements.length === 0) return "verify";
  let verify = false;
  let scoped = false;
  for (const statement of statements) {
    if (isObj(statement) && !allows(statement)) continue;
    if (!isObj(statement) || own(statement, "Effect") !== "Allow") {
      verify = true;
      continue;
    }
    const principal = own(statement, "Principal");
    const aws = isObj(principal) ? own(principal, "AWS") : principal;
    const entries = strings(aws);
    if (entries === null || entries.length === 0) {
      if (!isObj(principal) || own(principal, "Service") === undefined) verify = true;
      continue;
    }
    if (entries.every((entry) => estate.has(accountOfPrincipal(entry) ?? ""))) continue;
    const condition = own(statement, "Condition");
    if (isObj(condition) && fixedOrg(condition)) {
      scoped = true;
      continue;
    }
    verify = true;
    if (
      condition === undefined &&
      entries.includes("*") &&
      own(statement, "Action") !== undefined &&
      own(statement, "Resource") !== undefined
    )
      return "public";
  }
  return verify ? "verify" : scoped ? "scoped" : "inside";
}
