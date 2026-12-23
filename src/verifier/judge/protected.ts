// **Who may use the deploy role** (read at A17 and every run), from IAM's own documents: a role the deploy role's
// trust policy names (by ARN or unique id); a role in an account the trust policy admits (its root, its bare id, or
// `*`) whose identity policies allow `sts:AssumeRole` on the deploy role; and a role whose identity policies allow
// `iam:PassRole` on it, since the deploy role is the CloudFormation service role a person runs stacks under.
//
// Only a statement that **names** the deploy role confers protection: its Action lists the action itself (no wildcard,
// no NotAction) and its Resource lists the deploy role's exact ARN (no wildcard, no NotResource). Protection is a
// refusal to contain, read from live, unsigned IAM state, so a wildcard reading would hand it to every administrator
// role, including one a thief creates or steals. Conditions are not evaluated and Deny statements do not
// subtract. The live reading can still be planted by a policy that names the deploy ARN, so it never protects by
// itself: `deployAssumerSnapshot` is what genesis (and any later signed `defend.settings`) carries as
// `deploy_assumers`, and only that signed list protects (kinds/defend.ts `signedDeployAssumers`). A role the live
// reading adds afterwards is `unsignedDeployAssumers`: contained like any other, and reported (plan/churn.ts
// `deploy_assumer_unsigned`).

import type { Json } from "../../authority/kernel/strictjson.js";
import { parseUnknown } from "../../json/parse.js";

export { type NeverFought, neverFought, type Undoer } from "./never-fought.js";

type Obj = { readonly [key: string]: Json };

/** One IAM role as the authorization details read it: its identity policy documents, inline and attached. */
export interface RoleView {
  readonly arn: string;
  readonly unique_id: string;
  /** Policy documents, as JSON or as IAM's URL-encoded text. */
  readonly policies: readonly Json[];
}

export interface DeployRoleView {
  readonly arn: string;
  /** Its trust policy, as JSON or URL-encoded text. */
  readonly trust: Json;
}

const ROOT = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:root$/;
const ACCOUNT_OF = /^arn:aws(-[a-z]+)*:[a-z0-9-]+::([0-9]{12}):/;

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const asList = (v: Json | undefined): readonly Json[] => (Array.isArray(v) ? v : v === undefined ? [] : [v as Json]);
const strings = (v: Json | undefined): string[] => asList(v).filter((x): x is string => typeof x === "string");

function parseDocument(doc: Json): Obj | null {
  let v: Json = doc;
  if (typeof doc === "string") {
    try {
      v = parseUnknown(doc.trimStart().startsWith("%") ? decodeURIComponent(doc) : doc) as Json;
    } catch {
      return null;
    }
  }
  return isObj(v) ? v : null;
}

const escapeRe = (s: string) => s.replace(/[.+^${}()|[\]\\]/g, "\\$&");
/** IAM's `*` and `?` wildcards; actions compare without case, resources with it. */
function wild(pattern: string, value: string, caseless: boolean): boolean {
  const re = new RegExp(`^${escapeRe(pattern).replace(/\*/g, ".*").replace(/\?/g, ".")}$`, caseless ? "is" : "s");
  return re.test(value);
}

/** Whether a policy document has an Allow statement admitting `action` on `resource` (conditions ignored). */
export function allows(doc: Json, action: string, resource: string): boolean {
  const p = parseDocument(doc);
  if (p === null) return false;
  return asList(p.Statement).some((s) => {
    if (!isObj(s) || s.Effect !== "Allow") return false;
    const actionOk =
      "NotAction" in s
        ? !strings(s.NotAction).some((a) => wild(a, action, true))
        : strings(s.Action).some((a) => wild(a, action, true));
    const resourceOk =
      "NotResource" in s
        ? !strings(s.NotResource).some((r) => wild(r, resource, false))
        : strings(s.Resource).some((r) => wild(r, resource, false));
    return actionOk && resourceOk;
  });
}

/** Whether a policy document has an Allow statement that names `action` and the exact `resource`, no wildcards. */
export function names(doc: Json, action: string, resource: string): boolean {
  const p = parseDocument(doc);
  if (p === null) return false;
  const want = action.toLowerCase();
  return asList(p.Statement).some(
    (s) =>
      isObj(s) &&
      s.Effect === "Allow" &&
      !("NotAction" in s) &&
      !("NotResource" in s) &&
      strings(s.Action).some((a) => a.toLowerCase() === want) &&
      strings(s.Resource).includes(resource),
  );
}

/** The AWS principals the deploy role's trust policy admits through an Allow statement. */
function trustedPrincipals(trust: Json): string[] {
  const p = parseDocument(trust);
  if (p === null) return [];
  const out: string[] = [];
  for (const s of asList(p.Statement)) {
    if (!isObj(s) || s.Effect !== "Allow") continue;
    if (s.Principal === "*") out.push("*");
    else if (isObj(s.Principal)) out.push(...strings(s.Principal.AWS));
  }
  return out;
}

/** The unique ids of every role that may use the deploy role, sorted. */
export function deployAssumers(deploy: DeployRoleView, roles: readonly RoleView[]): string[] {
  const trusted = trustedPrincipals(deploy.trust);
  const out = new Set<string>();
  for (const r of roles) {
    const account = ACCOUNT_OF.exec(r.arn)?.[2];
    const named = trusted.includes(r.arn) || trusted.includes(r.unique_id);
    const accountTrusted =
      account !== undefined &&
      trusted.some((t) => t === "*" || t === account || (ROOT.test(t) && ACCOUNT_OF.exec(t)?.[2] === account));
    const assumes = accountTrusted && r.policies.some((d) => names(d, "sts:AssumeRole", deploy.arn));
    const passes = r.policies.some((d) => names(d, "iam:PassRole", deploy.arn));
    if (named || assumes || passes) out.add(r.unique_id);
  }
  return [...out].sort();
}

/** One role of the signed deploy-assumer snapshot, as genesiscarry.ts `readDeployAssumers` reads it. */
export interface DeployAssumer {
  readonly arn: string;
  readonly unique_id: string;
}

/** The snapshot a signature carries as `deploy_assumers`: every role that may use the deploy role now, sorted by id. */
export function deployAssumerSnapshot(deploy: DeployRoleView, roles: readonly RoleView[]): DeployAssumer[] {
  const ids = new Set(deployAssumers(deploy, roles));
  const out = new Map<string, DeployAssumer>();
  for (const r of roles) {
    if (ids.has(r.unique_id) && r.unique_id.startsWith("AROA") && !out.has(r.unique_id)) {
      out.set(r.unique_id, Object.freeze({ arn: r.arn, unique_id: r.unique_id }));
    }
  }
  return [...out.values()].sort((a, b) => (a.unique_id < b.unique_id ? -1 : a.unique_id > b.unique_id ? 1 : 0));
}

/**
 * The roles the live reading names as deploy assumers that no signed snapshot holds, sorted. None of them is
 * protected; with no snapshot signed, every live assumer is unsigned.
 */
export function unsignedDeployAssumers(
  deploy: DeployRoleView,
  roles: readonly RoleView[],
  signed: readonly DeployAssumer[] | null,
): string[] {
  const held = new Set((signed ?? []).map((a) => a.unique_id));
  return deployAssumers(deploy, roles).filter((id) => !held.has(id));
}
