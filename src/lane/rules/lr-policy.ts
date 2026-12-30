// The lane's policy evaluator (LR-05). Conditions do not exempt a statement: the lane cannot evaluate them without the
// request, and a vacuous condition is the cheapest way to step around a rule that trusts them. The one condition read is
// an identity provider's subject, whose absence opens a role to everyone that provider signs in.

import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { EKS_ISSUER } from "../../normalise/oidc.js";
import { accountOfPrincipal } from "./lr-shared.js";

type Obj = { readonly [k: string]: Json };

const DANGEROUS = Object.freeze([
  "iam:PutUserPolicy",
  "iam:PutRolePolicy",
  "iam:PutGroupPolicy",
  "iam:AttachUserPolicy",
  "iam:AttachRolePolicy",
  "iam:AttachGroupPolicy",
  "iam:CreatePolicyVersion",
  "iam:SetDefaultPolicyVersion",
  "iam:UpdateAssumeRolePolicy",
  "iam:AddUserToGroup",
  "iam:PassRole",
  "sts:AssumeRole",
]);

/** What a permissions document is written on: an identity by its name, or a managed policy by its own ARN. */
export type PolicyHolder =
  | { readonly kind: "user" | "role" | "group"; readonly account: string; readonly name: string }
  | { readonly kind: "policy"; readonly arn: string };

// The writes that let a holder rewrite its own permissions. A user's own keys, password and MFA are not here: managing
// those is what every self-service policy grants.
const OWN_WRITES: Readonly<Record<PolicyHolder["kind"], readonly string[]>> = Object.freeze({
  user: ["iam:PutUserPolicy", "iam:AttachUserPolicy"],
  role: ["iam:PutRolePolicy", "iam:AttachRolePolicy"],
  group: ["iam:PutGroupPolicy", "iam:AttachGroupPolicy"],
  policy: ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
});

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
// `role/*`, and `role/*/*` or `*/*`: nothing past the type is fixed. A path with a literal in it is a scope.
const TYPE_WILD = /^(?:[A-Za-z0-9-]+|[*?]+)(?:\/[*?]+)+$/;
// An IAM wildcard crosses `/`, so `role*`, `r*/*` and `*role/*` name every role too. An entry does when it matches a
// name and path it cannot have spelled out; `role/workers/*` and `*-ci*` do not.
const UNSPELLED = `${"\0/".repeat(32)}\0`;
const IAM_NAMES = ["role", "user", "group", "policy"].map((type) => `${type}/${UNSPELLED}`);

// In an identity policy AWS reads an ARN that stops short of its six parts as one with `*` for each that is missing.
// A part that is written and empty is not missing.
const ARN_PARTS = 6;
function partsOf(r: string): readonly string[] {
  const parts = r.split(":");
  const missing = r.startsWith("arn:") ? Math.max(0, ARN_PARTS - parts.length) : 0;
  return [...parts, ...Array<string>(missing).fill("*")];
}

/** A resource entry that names every resource of its kind: `*`, or an ARN whose resource part is only wildcards. */
export function everyResource(r: string): boolean {
  if (WILD_ONLY.test(r)) return true;
  if (!r.startsWith("arn:")) return false;
  const parts = partsOf(r);
  if (parts.length < ARN_PARTS) return false;
  const res = parts.slice(5).join(":");
  if (WILD_ONLY.test(res) || TYPE_WILD.test(res)) return true;
  return globMatch(parts[2] ?? "", "iam") && IAM_NAMES.some((name) => globMatch(res, name));
}

function allows(s: Obj): boolean {
  return own(s, "Effect") !== "Deny";
}

const CALLER = /\$\{aws:username\s*(?:,\s*'[^']*'\s*)?\}/gi;
const DEFAULTED = /\$\{[^{}']*,\s*'([^']*)'\s*\}/g;

const withDefaults = (r: string): string => r.replace(DEFAULTED, (_all, value: string) => value);

// The entry with the caller's name in it, for a holder whose callers always have one: a user, or a group's member.
function withCaller(r: string, holder: PolicyHolder | undefined): string {
  if (holder?.kind !== "user" && holder?.kind !== "group") return r;
  return r.replace(CALLER, () => (holder.kind === "user" ? holder.name : "caller"));
}

function onEverything(s: Obj, holder: PolicyHolder | undefined): boolean {
  if (own(s, "NotResource") !== undefined) return true;
  const rs = strings(own(s, "Resource")) ?? [];
  return rs.some((r) => everyResource(r) || everyResource(withDefaults(withCaller(r, holder))));
}

// The longest path IAM gives an identity. A longer one names nothing, and is not worth matching.
const MAX_PATH = 512;

// Whether a resource entry names the holder. A request gives an identity's name and never its path, so an entry with a
// path names it when its last part does; one that ends in only wildcards under a path may be about others, and does not.
function namesHolder(entry: string, holder: PolicyHolder): boolean {
  const r = entry.replace(/\*+/g, "*");
  if (holder.kind === "policy") return globMatch(r, holder.arn);
  const partition = /^arn:(aws(?:-[a-z]+)*):/i.exec(r)?.[1] ?? "aws";
  const base = `arn:${partition}:iam::${holder.account}:${holder.kind}/`;
  if (globMatch(r, base + holder.name)) return true;
  const first = r.indexOf("/") + 1;
  const last = r.lastIndexOf("/") + 1;
  // Each `*` may stand for nothing, so only the rest takes up length.
  if (last <= first || r.slice(first, last).replaceAll("*", "").length > MAX_PATH) return false;
  const name = r.slice(last);
  return (
    !WILD_ONLY.test(name) && globMatch(name, holder.name) && globMatch(r, base + r.slice(first, last) + holder.name)
  );
}

// `user/${aws:username}`: whichever user calls, so every user the document reaches may do it to itself. Another variable
// beside it may stand at its default.
function namesCaller(r: string, holder: PolicyHolder | undefined): boolean {
  const name = holder?.kind === "user" ? holder.name : "caller";
  const named = r.replace(CALLER, () => name);
  if (named === r) return false;
  const account = holder?.kind === "policy" ? holder.arn.split(":")[4] : holder?.account;
  // With no holder to give the account, each reading of the entry gives its own.
  return [named, withDefaults(named)].some((entry) =>
    namesHolder(entry, { kind: "user", account: account ?? entry.split(":")[4] ?? "", name }),
  );
}

// `role/${aws:PrincipalTag/team, 'app'}`: IAM reads the default when the caller has no such key.
function namesDefault(r: string, holder: PolicyHolder): boolean {
  const named = withCaller(r, holder);
  const filled = withDefaults(named);
  return filled !== named && namesHolder(filled, holder);
}

// The actions that make a statement admin-equivalent on the resources it names.
function dangerousOn(s: Obj, holder: PolicyHolder | undefined): readonly string[] {
  if (onEverything(s, holder)) return DANGEROUS;
  const rs = strings(own(s, "Resource")) ?? [];
  return [
    ...(holder?.kind !== "role" && rs.some((r) => namesCaller(r, holder)) ? OWN_WRITES.user : []),
    ...(holder !== undefined && rs.some((r) => namesHolder(r, holder) || namesDefault(r, holder))
      ? OWN_WRITES[holder.kind]
      : []),
  ];
}

export type PolicyVerdict = "admin" | "not_admin" | "unread";

/** Whether a permissions document is admin-equivalent (see the header), or lets `holder` make itself so. */
export function adminVerdict(v: Json | undefined, holder?: PolicyHolder): PolicyVerdict {
  const doc = readDocument(v);
  if (doc === null) return "unread";
  const stmts = list(own(doc, "Statement"));
  for (const raw of stmts) {
    if (!isObj(raw)) return "unread";
    if (!allows(raw)) continue;
    const dangerous = dangerousOn(raw, holder);
    if (dangerous.length === 0) continue;
    const notAction = own(raw, "NotAction");
    if (notAction !== undefined) {
      const ex = strings(notAction);
      if (ex === null) return "unread";
      if (dangerous.some((a) => !covers(ex, a))) return "admin";
      continue;
    }
    const acts = strings(own(raw, "Action"));
    if (acts === null) return "unread";
    if (acts.some((a) => WILD_ONLY.test(a)) || dangerous.some((a) => covers(acts, a))) return "admin";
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

const OIDC_PROVIDER = ":oidc-provider/";
const POSITIVE_STRING = /^(?:ForAnyValue:)?String(?:Equals|EqualsIgnoreCase|Like)$/i;
// Issuers that sign tokens for all of their customers under one host. Their subjects read `<claim>:<customer>/...` or
// `<claim>:<customer>:...`, and a pattern that is not fixed past the customer admits other customers.
const GITHUB = "token.actions.githubusercontent.com";
const SHARED_ISSUERS: ReadonlySet<string> = new Set([
  GITHUB,
  "gitlab.com",
  "app.terraform.io",
  "agent.buildkite.com",
  "oidc.codefresh.io",
  "scalr.io",
  "vstoken.actions.githubusercontent.com",
  "oidc-configuration.audit-log.githubusercontent.com",
  "proidc.upbound.io",
  "tokens.cloud.shisho.dev",
  "studio.datachain.ai/api",
  "oidc.vercel.com",
]);
const ONE_CUSTOMER = /^[^:*?]+:[^/:*?]+[/:]/;
const EXACT = /^[^*?]+$/;
// Shared issuers whose subjects name the customer elsewhere. Where a sandboxes.cloud subject names it is not known, so
// only one with no wildcard is taken as one customer's.
const CUSTOMER_SUBJECT: ReadonlyMap<string, RegExp> = new Map([
  ["api.pulumi.com/oidc", /^pulumi:[^:*?]+:(?:org|pulumi\.organization\.login):[^/:*?]+[/:]/],
  ["api.pulumi.com/oidc/v2", /^pulumi:org:[^/:*?]+[/:]/],
  ["sandboxes.cloud", EXACT],
]);
// A GitHub repository may choose which claims its subject is made of, so a subject is one customer's only when a claim
// that names an owner is fixed in it: any repository can present `environment:production`.
const GITHUB_OWNER =
  /^(?:[^:*?]+:[^:*?]+:)*(?:repo|repository|repository_id|repository_owner|repository_owner_id|job_workflow_ref|workflow_ref|enterprise|enterprise_id):[^/:*?]+(?:[/:]|$)/;
// A cluster signs for every pod in it, so a pattern is held only when it fixes the namespace.
const EKS_NAMESPACE = /^system:serviceaccount:[^:*?]+:/;
// A variable in a condition is filled in from the request, so a subject held to one may be held to itself. A quoted
// default may hold a brace.
const VARIABLE = /\$\{(?![*?$]\})(?:[^{}']*(?:'[^']*'[^{}']*)*|[^{}]*)\}/g;

// The shared issuers whose customer AWS reads from another claim than the subject, and what a value that fixes it holds.
const CUSTOMER_CLAIM: ReadonlyMap<string, { readonly claim: string; readonly fixed: RegExp }> = new Map([
  [GITHUB, { claim: "job_workflow_ref", fixed: /^[^/*?]+\// }],
  ["api.pulumi.com/oidc", { claim: "aud", fixed: EXACT }],
  ["oidc.vercel.com", { claim: "aud", fixed: EXACT }],
  ["sandboxes.cloud", { claim: "aud", fixed: EXACT }],
]);

function openSubject(raw: string, host: string): boolean {
  const value = raw.replace(VARIABLE, "*");
  if (host === GITHUB && !GITHUB_OWNER.test(value)) return true;
  if (!/[*?]/.test(value)) return false;
  if (EKS_ISSUER.test(host)) return !EKS_NAMESPACE.test(value);
  const customer = CUSTOMER_SUBJECT.get(host) ?? (SHARED_ISSUERS.has(host) ? ONE_CUSTOMER : /[A-Za-z0-9]/);
  return !customer.test(value);
}

// Whether a statement holds one of a provider's claims: a condition on that key, under an operator an absent key fails,
// whose every value passes.
function holds(s: Obj, key: string, fixed: (value: string) => boolean): boolean {
  const condition = own(s, "Condition");
  if (!isObj(condition)) return false;
  return Object.entries(condition).some(
    ([operator, terms]) =>
      POSITIVE_STRING.test(operator) &&
      isObj(terms) &&
      Object.entries(terms).some(([name, value]) => {
        const values = strings(value);
        return name.toLowerCase() === key && values !== null && values.length > 0 && values.every(fixed);
      }),
  );
}

const matches =
  (fixed: RegExp) =>
  (value: string): boolean =>
    fixed.test(value.replace(VARIABLE, "*"));

// Whether a statement holds an OIDC provider to subjects it names: its own `:sub`, or the claim that names its customer.
function subjectFixed(s: Obj, provider: string): boolean {
  const host = provider.slice(provider.indexOf(OIDC_PROVIDER) + OIDC_PROVIDER.length).toLowerCase();
  const customer = CUSTOMER_CLAIM.get(host);
  return (
    holds(s, `${host}:sub`, (x) => !openSubject(x, host)) ||
    (customer !== undefined && holds(s, `${host}:${customer.claim}`, matches(customer.fixed)))
  );
}

// Cognito signs for every identity pool in AWS. A role is one pool's when its trust names the pool (`aud`) and how its
// identities signed in (`amr`): the two conditions the scan's trust rule asks for (rules/core/V-009.ts). An
// unauthenticated identity is a guest, which anyone can be.
const COGNITO = "cognito-identity.amazonaws.com";
const SIGNED_IN = /^(?!unauthenticated$)[^*?]+$/i;
const poolFixed = (s: Obj): boolean =>
  holds(s, `${COGNITO}:aud`, matches(EXACT)) && holds(s, `${COGNITO}:amr`, matches(SIGNED_IN));

// A federated principal is outside when it is a public sign-in service (named by host, not by ARN) other than one
// identity pool, a provider another account holds, or the estate's own OIDC provider with its subject left open.
function federatedOutside(s: Obj, provider: string, estate: ReadonlySet<string>): boolean {
  if (provider === COGNITO) return !poolFixed(s);
  const account = accountOfPrincipal(provider);
  if (account === null || !estate.has(account)) return true;
  return provider.includes(OIDC_PROVIDER) && !subjectFixed(s, provider);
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
    const federated = strings(own(p, "Federated"));
    if (federated === null) return "unread";
    if (federated.some((entry) => federatedOutside(raw, entry, estate))) return "outside";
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
