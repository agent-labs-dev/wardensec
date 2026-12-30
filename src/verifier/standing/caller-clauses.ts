// Only a proved full grant, a door on a different user or an exact installation resource can match.
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { creatorOf } from "../../rules/clauses/creator.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { ClauseContext, ClauseVerdict, ClauseWhy } from "./clauses.js";
import { USER_ARN } from "./derive.js";
import { deriveNamed } from "./template-binders.js";

/** Customer-managed policy documents the verifier's own intake index proves, by policy ARN. */
export interface KnownPolicies {
  /** The policy's default version document as AWS accepted it; null when the verifier does not hold it. */
  document(arn: string): string | null;
}

/** The signed installation bindings corroborated by the verified full scan. */
export interface InstallFacts {
  /** Exact rule ARNs, including the bus when it is not the default. */
  readonly rules: readonly string[];
  readonly trails: readonly string[];
  /** Warden's own deploy and stack-set roles, by ARN: their calls on Warden's trails and rules are Warden's own. */
  readonly roles: readonly string[];
}

const IAM = "iam.amazonaws.com";
const HOLDS: ClauseVerdict = Object.freeze({ holds: true });
const no = (why: ClauseWhy): ClauseVerdict => ({ holds: false, why });

function failed(raw: unknown): boolean {
  const e = own(raw, "errorCode");
  return e !== undefined && e !== null;
}

// ---- grant_admin_equivalent -------------------------------------------------------------------------------------

/** AWS's managed policies that grant everything, or all of IAM. */
const ADMIN_MANAGED = /^arn:aws(?:-[a-z]+)*:iam::aws:policy\/(?:AdministratorAccess|IAMFullAccess)$/;
/** Any other AWS-managed policy: its document is AWS's, and none of them grants all of IAM. */
const AWS_MANAGED = /^arn:aws(?:-[a-z]+)*:iam::aws:policy\/[\x21-\x7e]{1,512}$/;
const CUSTOMER_POLICY = /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:policy\/[\x21-\x7e]{1,512}$/;
const ATTACH: ReadonlySet<string> = new Set(["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"]);
const PUT: ReadonlySet<string> = new Set(["PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"]);
/** Grants the record alone cannot judge: what they give is in a policy or group the record does not carry. */
const NEEDS_READ: ReadonlySet<string> = new Set([
  "AddUserToGroup",
  "SetDefaultPolicyVersion",
  "UpdateAssumeRolePolicy",
]);
/** The longest policy document read, in characters: IAM's largest (10,240 without white space) with room for it. */
export const MAX_POLICY_CHARS = 65_536;
const MAX_STATEMENTS = 64;
const MAX_LIST = 256;
const MAX_PATTERN = 512;
/**
 * Probes screen out unrelated statements. Matching samples alone cannot prove a universal grant.
 */
const IAM_PROBES = Object.freeze([
  "iam:attachrolepolicy",
  "iam:attachuserpolicy",
  "iam:putrolepolicy",
  "iam:putuserpolicy",
  "iam:createpolicyversion",
  "iam:createaccesskey",
  "iam:updateassumerolepolicy",
  "iam:passrole",
]);
/** The account and partition a grant is judged in: the event's own, never a fixed stand-in. */
export interface GrantScope {
  readonly account: string;
  readonly partition: string;
}
const PARTITION = /^aws(?:-[a-z0-9]+)*$/;
const ACCOUNT_ID = /^[0-9]{12}$/;
const UNIVERSAL_IAM = /^arn:(aws(?:-[a-z0-9]+)*):iam::(\*|[0-9]{12}):\*$/i;

/**
 * Resources that stand for every IAM resource (a role, a user, a policy, a group) in the scope judged. Without a
 * scope they stand in a fixed account, so a grant scoped to a real account matches none of them: such a grant is
 * then unknown (see `plainlyOutsideIam`), never a plain no.
 */
function resourceProbes(scope?: GrantScope): readonly string[] {
  const partition = scope?.partition ?? "aws";
  const account = scope?.account ?? "000000000000";
  return ["role", "user", "policy", "group"].map((kind) => `arn:${partition}:iam::${account}:${kind}/wd-probe`);
}

/** The partition an ARN names, or null when it does not. */
function partitionOf(arn: unknown): string | null {
  if (typeof arn !== "string") return null;
  const parts = arn.split(":");
  return parts[0] === "arn" && parts[1] !== undefined && parts[1].length <= 32 && PARTITION.test(parts[1])
    ? parts[1]
    : null;
}

const hasWildcard = (s: string): boolean => s.includes("*") || s.includes("?");

/**
 * Whether a resource pattern plainly cannot name an IAM resource: an exact string that is not an IAM ARN, or a
 * full-shape ARN (at least six colon-separated segments) with literal `arn`, a non-empty wildcard-free partition,
 * and a non-empty wildcard-free service other than IAM. A policy variable, a wildcard in or before the service
 * segment (which can span colons), a short wildcard pattern, or an IAM-shaped pattern the probes did not match
 * might still name an IAM resource, so it is never plainly outside.
 */
function plainlyOutsideIam(pattern: string): boolean {
  if (pattern.includes("${")) return false;
  const seg = pattern.split(":");
  if (!hasWildcard(pattern))
    return !(seg.length >= 3 && seg[0]?.toLowerCase() === "arn" && seg[2]?.toLowerCase() === "iam");
  if (
    seg.length >= 6 &&
    seg[0]?.toLowerCase() === "arn" &&
    seg[1] !== undefined &&
    seg[1].length > 0 &&
    !hasWildcard(seg[1]) &&
    seg[2] !== undefined &&
    seg[2].length > 0 &&
    !hasWildcard(seg[2])
  )
    return seg[2].toLowerCase() !== "iam";
  return false;
}

/** Whether a resource pattern is every IAM resource there is to grant on, in the scope judged. */
function universalIam(pattern: string, scope?: GrantScope): boolean {
  if (pattern === "*") return true;
  const m = UNIVERSAL_IAM.exec(pattern);
  if (m === null || m[1] === undefined || m[2] === undefined) return false;
  return scope === undefined
    ? m[2] === "*"
    : m[1].toLowerCase() === scope.partition && (m[2] === "*" || m[2] === scope.account);
}

function strings(v: unknown): readonly string[] | null {
  if (typeof v === "string") return v.length && v.length <= MAX_PATTERN ? [v] : null;
  if (!Array.isArray(v) || v.length === 0 || v.length > MAX_LIST) return null;
  return v.every((x) => typeof x === "string" && x.length > 0 && x.length <= MAX_PATTERN) ? (v as string[]) : null;
}

/** IAM's wildcard match (`*` any run, `?` one character), case-insensitive, in time linear in both lengths. */
function glob(pattern: string, value: string): boolean {
  const p = pattern.toLowerCase();
  const v = value.toLowerCase();
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < v.length) {
    if (i < p.length && (p[i] === "?" || p[i] === v[j])) {
      i++;
      j++;
    } else if (i < p.length && p[i] === "*") {
      star = i++;
      mark = j;
    } else if (star >= 0) {
      i = star + 1;
      j = ++mark;
    } else return false;
  }
  while (i < p.length && p[i] === "*") i++;
  return i === p.length;
}

/** How many of `probes` some pattern in `patterns` matches: none, some or all. */
function reach(patterns: readonly string[], probes: readonly string[]): "none" | "some" | "all" {
  const n = probes.filter((p) => patterns.some((x) => glob(x, p))).length;
  return n === 0 ? "none" : n === probes.length ? "all" : "some";
}

/** One Allow statement: grants all of IAM on every resource (`holds`), cannot say (`unknown`), or does not (`no`). */
function statementGrants(s: object, scope?: GrantScope): "holds" | "unknown" | "no" | null {
  const act = own(s, "Action");
  const notAct = own(s, "NotAction");
  if ((act === undefined) === (notAct === undefined)) return null;
  if (own(s, "Resource") === undefined && own(s, "NotResource") === undefined) return null;
  const patterns = strings(act ?? notAct);
  if (patterns === null) return null;
  // A service exclusion is safe only when it cannot exclude an IAM operation.
  const named = reach(patterns, IAM_PROBES);
  const actions = act !== undefined ? named : named === "none" ? "all" : named === "all" ? "none" : "some";
  const universal = patterns.some((p) => p.endsWith("*") && glob(p, "iam:"));
  if (notAct !== undefined && !universal && patterns.some((p) => glob(p.split(":")[0] ?? "", "iam"))) return "unknown";
  if (actions === "none") return "no";
  if (own(s, "NotResource") !== undefined) return "unknown";
  const resources = strings(own(s, "Resource"));
  if (resources === null) return null;
  const where = reach(resources, resourceProbes(scope));
  // Matching no probe proves nothing on its own: the grant does not hold only when every pattern is plainly
  // outside IAM. Anything IAM-shaped the probes did not match is a person to read, never a silent no.
  if (where === "none") return resources.every(plainlyOutsideIam) ? "no" : "unknown";
  if (
    (act !== undefined && !universal) ||
    !resources.some((x) => universalIam(x, scope)) ||
    actions === "some" ||
    where === "some" ||
    own(s, "Condition") !== undefined
  )
    return "unknown";
  return "holds";
}

/**
 * Whether a policy document grants all of IAM (or everything) on every resource: true; false when it plainly does
 * not; null when it cannot say (unreadable, conditional, NotAction or NotResource on part of IAM, part of IAM, or a
 * Deny beside such an Allow).
 */
export function grantsEverything(document: unknown, scope?: GrantScope): boolean | null {
  if (typeof document !== "string" || document.length > MAX_POLICY_CHARS) return null;
  const parsed = parseStrict(document);
  if (!parsed.ok) return null;
  const st = own(parsed.value, "Statement");
  const statements = Array.isArray(st) ? st : st === undefined ? null : [st];
  if (statements === null || statements.length === 0 || statements.length > MAX_STATEMENTS) return null;
  let holds = false;
  let unknown = false;
  let deny = false;
  for (const s of statements) {
    if (typeof s !== "object" || s === null || Array.isArray(s)) return null;
    const effect = own(s, "Effect");
    if (effect === "Deny") {
      deny = true;
      continue;
    }
    if (effect !== "Allow") return null;
    const g = statementGrants(s, scope);
    if (g === null) return null;
    if (g === "holds") holds = true;
    else if (g === "unknown") unknown = true;
  }
  // A Deny may narrow the Allow beside it; only a person can read that.
  if (holds && !deny) return true;
  return holds || unknown ? null : false;
}

const judged = (g: boolean | null): ClauseVerdict => (g === null ? no("grant_unknown") : g ? HOLDS : no("not_admin"));

export function grantAdminEquivalent(raw: unknown, ctx: ClauseContext): ClauseVerdict {
  const name = own(raw, "eventName");
  if (own(raw, "eventSource") !== IAM || typeof name !== "string") return no("not_applicable");
  if (failed(raw)) return no("not_applicable");
  const request = own(raw, "requestParameters");
  // A grant is judged in the event's own account and partition: its recipient account, and the partition its
  // policy or its caller names. Without either, an account-scoped grant reads unknown, never not admin.
  const account = own(raw, "recipientAccountId");
  const partition = partitionOf(own(request, "policyArn")) ?? partitionOf(creatorOf(raw).principal);
  const scope: GrantScope | undefined =
    typeof account === "string" && ACCOUNT_ID.test(account) && partition !== null ? { account, partition } : undefined;
  if (ATTACH.has(name)) {
    const arn = own(request, "policyArn");
    if (typeof arn !== "string") return no("grant_unknown");
    if (ADMIN_MANAGED.test(arn)) return HOLDS;
    if (AWS_MANAGED.test(arn)) return no("not_admin");
    if (!CUSTOMER_POLICY.test(arn) || arn.split(":")[4] !== own(raw, "recipientAccountId") || ctx.policies == null)
      return no("grant_unknown");
    let document: string | null;
    try {
      document = ctx.policies.document(arn);
    } catch {
      document = null;
    }
    return document === null ? no("grant_unknown") : judged(grantsEverything(document, scope));
  }
  if (PUT.has(name) || name === "CreatePolicyVersion") {
    if (name === "CreatePolicyVersion") {
      const d = own(request, "setAsDefault");
      if (d !== true && d !== "true") return no("not_admin");
    }
    return judged(grantsEverything(own(request, "policyDocument"), scope));
  }
  if (NEEDS_READ.has(name)) return no("needs_read");
  return no("not_applicable");
}

// ---- door_on_another_user ---------------------------------------------------------------------------------------

const DOORS: ReadonlySet<string> = new Set(["CreateLoginProfile", "UpdateLoginProfile", "EnableMFADevice"]);

export function doorOnAnotherUser(raw: unknown): ClauseVerdict {
  const name = own(raw, "eventName");
  if (own(raw, "eventSource") !== IAM || typeof name !== "string" || !DOORS.has(name)) return no("not_applicable");
  if (failed(raw)) return no("not_applicable");
  const named = deriveNamed("event.named_user", raw);
  if (!named.ok) return no("unreadable");
  const identity = own(raw, "userIdentity");
  // A role, a federated session or root opening a user's door always opens another's.
  if (own(identity, "type") !== "IAMUser") return creatorOf(raw).principal ? HOLDS : no("unreadable");
  const arn = own(identity, "arn");
  const m = typeof arn === "string" ? USER_ARN.exec(arn) : null;
  if (m === null) return no("unreadable");
  if (m[1] !== named.named.account) return no("unreadable");
  return m[2]?.toLowerCase() === named.named.name.toLowerCase() ? no("own_user") : HOLDS;
}

// ---- trail_tamper -----------------------------------------------------------------------------------------------

/** The trail calls that stop or change what a trail records, and the request field that names the trail. */
const TRAIL_CALLS: Readonly<Record<string, string>> = Object.freeze({
  StopLogging: "name",
  DeleteTrail: "name",
  UpdateTrail: "name",
  PutEventSelectors: "trailName",
});
/** The rule calls that change, re-target, stop or remove a rule, and the request field that names the rule. */
const RULE_CALLS: Readonly<Record<string, string>> = Object.freeze({
  PutRule: "name",
  PutTargets: "rule",
  RemoveTargets: "rule",
  DisableRule: "name",
  DeleteRule: "name",
});
/** Warden's own rules: the prefix the member stack's integrity rule watches. */
export const WARDEN_RULE = /^wardensec-[\w.-]{1,54}$/;
/** The buses they sit on, by name or ARN: each account's default bus, and Warden's own (the hub's `wardensec-trail`). */
const WARDEN_BUS =
  /^(?:arn:aws(?:-[a-z]+)*:events:[a-z0-9-]{1,32}:[0-9]{12}:event-bus\/)?(?:default|wardensec-[\w.-]{1,246})$/;
const TRAIL_ARN = /^arn:aws(?:-[a-z]+)*:cloudtrail:([a-z0-9-]{1,32}):([0-9]{12}):trail\/([\w.-]{3,128})$/;
export const STACK = "cloudformation.amazonaws.com";

/** Whether the trail a call names (by ARN, or by name in the call's own account and region) is one of `trails`. */
function installTrail(named: string, raw: unknown, trails: readonly string[]): boolean {
  return trails.some((t) => {
    const m = TRAIL_ARN.exec(t);
    if (m === null) return false;
    if (named === t) return m[2] === own(raw, "recipientAccountId") && m[1] === own(raw, "awsRegion");
    return named === m[3] && m[1] === own(raw, "awsRegion") && m[2] === own(raw, "recipientAccountId");
  });
}

export function trailTamper(raw: unknown, ctx: ClauseContext): ClauseVerdict {
  const source = own(raw, "eventSource");
  const name = own(raw, "eventName");
  if (typeof name !== "string" || failed(raw)) return no("not_applicable");
  const request = own(raw, "requestParameters");
  if (source === "cloudtrail.amazonaws.com" && Object.hasOwn(TRAIL_CALLS, name)) {
    const trail = own(request, TRAIL_CALLS[name] as string);
    if (typeof trail !== "string") return no("unreadable");
    if (!ctx.install?.trails?.length) return no("install_unknown");
    if (!installTrail(trail, raw, ctx.install.trails)) return no("not_warden_trail");
  } else if (source === "events.amazonaws.com" && Object.hasOwn(RULE_CALLS, name)) {
    const rule = own(request, RULE_CALLS[name] as string);
    if (typeof rule !== "string") return no("unreadable");
    const bus = own(request, "eventBusName");
    const wardenBus = bus === undefined || bus === null || (typeof bus === "string" && WARDEN_BUS.test(bus));
    if (!wardenBus || !WARDEN_RULE.test(rule)) return no("not_warden_rule");
    if (!ctx.install?.rules?.length) return no("install_unknown");
    const account = own(raw, "recipientAccountId");
    const region = own(raw, "awsRegion");
    const localBus = typeof bus === "string" ? bus.split("/").at(-1) : "default";
    const resource = localBus === "default" ? rule : `${localBus}/${rule}`;
    if (
      !ctx.install.rules.some((arn) => {
        const prefix = arn.split(":events:")[0];
        const service = `${prefix}:events:${region}:${account}`;
        return (
          arn === `${service}:rule/${resource}` &&
          (bus == null || bus === localBus || bus === `${service}:event-bus/${localBus}`)
        );
      })
    )
      // A Warden-named rule the verified install does not name: the clause cannot say whose it is, so a person
      // reads it. Only a rule that is not Warden-named, or not on a Warden bus, is a plain no.
      return no("install_unknown");
  } else return no("not_applicable");
  // Warden's own deploy and stack-set roles keep its trails and rules: recognised by the role behind the session.
  const principal = creatorOf(raw).principal;
  if (principal === null || !ctx.install.roles.length) return no("install_unknown");
  // The shared stack-set execution role serves the customer's own stack sets too, so its name alone never makes
  // a call Warden's own: through a stack it holds for a person like any stack change, and directly it is judged
  // like any other caller, whatever an install list claims.
  const sharedStackRole = principal.split("/").at(-1) === "AWSCloudFormationStackSetExecutionRole";
  if (!sharedStackRole && ctx.install.roles.includes(principal)) return no("warden_role");
  // A stack's own create, update or delete by anyone else: a person reads it (an operator's uninstall, or not).
  if (own(own(raw, "userIdentity"), "invokedBy") === STACK) return no("via_stack");
  return HOLDS;
}
