import canonicalize from "canonicalize";
import type { CapabilityAwsRole } from "../../model/capabilities.js";
import { sha256Hex } from "../../model/primitives.js";

// The capability derivation's template half, moved from
// tools/capabilities/index.ts so the vendor build and the gate run the same code: the roles each released template
// creates, with their managed policies, the hash of their inline policies and the actions those allow.

export class CapabilitiesError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CapabilitiesError";
  }
}

// ---- small readers over parsed YAML and JSON ----

export type Dict = Record<string, unknown>;
export const dict = (v: unknown): Dict => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Dict) : {});
export const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
export const text = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
export const sorted = (xs: readonly string[]): string[] =>
  [...new Set(xs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

// A CloudFormation name, with the variables this build knows substituted and every other left as <Name>, so a value a
// customer supplies is visible as a placeholder instead of being guessed.
export function cfnName(value: unknown, vars: Readonly<Record<string, string>>): string | undefined {
  const direct = text(value);
  if (direct !== undefined) return direct;
  const node = dict(value);
  const sub = node["Fn::Sub"];
  if (sub !== undefined) {
    const template = text(Array.isArray(sub) ? sub[0] : sub);
    if (template === undefined) return undefined;
    return template.replace(/\$\{([^}]+)\}/g, (_m, name: string) => vars[name] ?? `<${name}>`);
  }
  const ref = text(node.Ref);
  if (ref !== undefined) return vars[ref] ?? `<${ref}>`;
  return undefined;
}

// ---- the templates ----

// The install path's templates.
export const CAPABILITY_TEMPLATES = [
  { name: "hub", file: "infra/cloudformation/wardensec-hub.yaml", accounts: "hub" },
  { name: "hub-global", file: "infra/cloudformation/wardensec-hub-global.yaml", accounts: "hub" },
  { name: "member", file: "infra/cloudformation/wardensec-member.yaml", accounts: "onboarded" },
  { name: "address", file: "infra/cloudformation/wardensec-address.yaml", accounts: "hub" },
  { name: "cluster", file: "infra/cloudformation/wardensec-cluster.yaml", accounts: "hub" },
  { name: "edge", file: "infra/cloudformation/wardensec-edge.yaml", accounts: "hub" },
] as const;

// Defend's stacks.
export const DEFEND_TEMPLATES = [
  { name: "defend", file: "infra/cloudformation/wardensec-defend.yaml", accounts: "hub" },
  { name: "member-defend", file: "infra/cloudformation/wardensec-member-defend.yaml", accounts: "onboarded" },
  { name: "defend-cluster", file: "infra/cloudformation/wardensec-defend-cluster.yaml", accounts: "hub" },
] as const;

export type CapabilityTemplate = (typeof CAPABILITY_TEMPLATES)[number] | (typeof DEFEND_TEMPLATES)[number];
export const DEFEND_TEMPLATE_NAMES: ReadonlySet<string> = new Set(DEFEND_TEMPLATES.map((t) => t.name));

// One install per estate: every role and managed policy the templates create has a fixed name, so the
// manifest names them the same for every estate.
export interface TemplateContext {
  instance: string;
  consoleEnabled: boolean;
  provider: "alb-cognito" | "cloudflare-access" | null;
}

// Whether a resource's Condition holds for this build. Only the conditions that change what Warden may do are
// decided; anything else is taken as present, so a capability is never hidden by a condition this tool does not know.
export function conditionHolds(condition: string | undefined, ctx: TemplateContext): boolean {
  if (condition === undefined) return true;
  switch (condition) {
    case "CreateConsole":
      return ctx.consoleEnabled;
    case "CreateConsoleSecret":
      return ctx.consoleEnabled && ctx.provider === "cloudflare-access";
    default:
      return true;
  }
}

export function statementsOf(document: unknown): Dict[] {
  return list(dict(document).Statement).map(dict);
}

const STATEMENT_KEYS = new Set([
  "Sid",
  "Effect",
  "Action",
  "NotAction",
  "Resource",
  "NotResource",
  "Principal",
  "NotPrincipal",
  "Condition",
]);

const NO_VALUE = (v: unknown): boolean => dict(v).Ref === "AWS::NoValue" && Object.keys(dict(v)).length === 1;

// Both literal branches contribute to the capability set. The original document hash binds
// the condition and resource restrictions independently. Every other computed action stays unmodelled.
function literalActions(raw: unknown): string[] | null {
  const result: string[] = [];
  if (raw === undefined) return null;
  for (const item of list(raw)) {
    if (typeof item === "string") {
      result.push(item);
      continue;
    }
    const obj = dict(item),
      branch = obj["Fn::If"];
    if (Object.keys(obj).length !== 1 || !Array.isArray(branch) || branch.length !== 3 || typeof branch[0] !== "string")
      return null;
    for (const choice of branch.slice(1)) {
      if (typeof choice === "string") result.push(choice);
      else if (!NO_VALUE(choice)) return null;
    }
  }
  return result;
}

/**
 * A policy document's statements, modelled: a `Fn::Sub` string document is read as the JSON it is, and a `Fn::If`
 * statement as both of its branches (either may be in force; `AWS::NoValue` is none).
 */
export function modelDocument(document: unknown): { statements: Dict[] } | { unmodelled: string } {
  let doc: unknown = document;
  const sub = dict(document)["Fn::Sub"];
  if (sub !== undefined && Object.keys(dict(document)).length === 1) {
    const body = text(Array.isArray(sub) ? sub[0] : sub);
    if (body === undefined) return { unmodelled: "document" };
    try {
      doc = JSON.parse(body) as unknown;
    } catch {
      return { unmodelled: "document" };
    }
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc) || dict(doc).Statement === undefined) {
    return { unmodelled: "document" };
  }
  const statements: Dict[] = [];
  const visit = (raw: unknown, depth: number): string | null => {
    if (NO_VALUE(raw)) return null;
    const st = dict(raw);
    const branch = st["Fn::If"];
    if (branch !== undefined && Object.keys(st).length === 1) {
      const parts = list(branch);
      if (parts.length !== 3 || depth > 4) return "statement";
      return visit(parts[1], depth + 1) ?? visit(parts[2], depth + 1);
    }
    if (raw !== st || Object.keys(st).some((k) => !STATEMENT_KEYS.has(k))) return "statement";
    if (st.Effect !== "Allow" && st.Effect !== "Deny") return "statement";
    if (st.Effect === "Allow") {
      if (st.NotAction !== undefined || st.NotResource !== undefined || st.NotPrincipal !== undefined) return "not";
      const actions = literalActions(st.Action);
      if (actions === null) return "action";
      statements.push({ ...st, Action: actions });
      return null;
    }
    statements.push(st);
    return null;
  };
  for (const raw of list(dict(doc).Statement)) {
    const why = visit(raw, 0);
    if (why !== null) return { unmodelled: why };
  }
  return { statements };
}

export function allowedActions(documents: readonly unknown[]): string[] {
  const actions: string[] = [];
  for (const document of documents) {
    const modelled = modelDocument(document);
    for (const statement of "statements" in modelled ? modelled.statements : statementsOf(document)) {
      if (statement.Effect !== "Allow") continue;
      for (const action of list(statement.Action)) {
        const name = text(action);
        if (name !== undefined) actions.push(name);
      }
    }
  }
  return sorted(actions);
}

function managedPolicyNames(template: Dict, arns: readonly unknown[], vars: Record<string, string>): string[] {
  const resources = dict(template.Resources);
  const names: string[] = [];
  for (const arn of arns) {
    const ref = text(dict(arn).Ref);
    if (ref !== undefined) {
      const own = dict(dict(resources[ref]).Properties);
      names.push(cfnName(own.ManagedPolicyName, vars) ?? ref);
      continue;
    }
    const rendered = cfnName(arn, vars);
    if (rendered !== undefined) names.push(rendered.slice(rendered.lastIndexOf("/") + 1));
  }
  return sorted(names);
}

/**
 * Policy documents carried by a role's `Policies` list, unwrapping any `Fn::If` around an inline policy entry
 * (both branches contribute; `AWS::NoValue` is none; any other unmodelled item stays as-is so `modelDocument` flags it).
 */
export function rolePolicyDocuments(policies: unknown): unknown[] {
  const docs: unknown[] = [];
  const visit = (raw: unknown, depth: number): void => {
    if (NO_VALUE(raw)) return;
    const obj = dict(raw);
    const branch = obj["Fn::If"];
    if (branch !== undefined && Object.keys(obj).length === 1) {
      const parts = list(branch);
      if (parts.length !== 3 || depth > 4) {
        docs.push(raw);
        return;
      }
      visit(parts[1], depth + 1);
      visit(parts[2], depth + 1);
      return;
    }
    docs.push(obj.PolicyDocument);
  };
  for (const p of list(policies)) visit(p, 0);
  return docs;
}

export function rolesOfTemplate(template: Dict, spec: CapabilityTemplate, ctx: TemplateContext): CapabilityAwsRole[] {
  // A parameter's default stands for what the operator would leave alone; the install's own two are known.
  const vars: Record<string, string> = {};
  for (const [name, raw] of Object.entries(dict(template.Parameters))) {
    const fallback = text(dict(raw).Default);
    if (fallback !== undefined && fallback !== "") vars[name] = fallback;
  }
  Object.assign(vars, {
    "AWS::Partition": "aws",
    "AWS::Region": "<region>",
    "AWS::AccountId": "<account>",
    "AWS::StackName": `wardensec-${spec.name}`,
  });
  const resources = dict(template.Resources);
  const roles = new Map<string, { role: CapabilityAwsRole; documents: unknown[] }>();
  for (const [logicalId, raw] of Object.entries(resources)) {
    const resource = dict(raw);
    if (resource.Type !== "AWS::IAM::Role") continue;
    if (!conditionHolds(text(resource.Condition), ctx)) continue;
    const properties = dict(resource.Properties);
    const documents = rolePolicyDocuments(properties.Policies);
    const entry: CapabilityAwsRole = { role: cfnName(properties.RoleName, vars) ?? logicalId };
    if (spec.accounts === "hub") entry.accounts = "hub";
    const managed = managedPolicyNames(template, list(properties.ManagedPolicyArns), vars);
    if (managed.length > 0) entry.managed = managed;
    if (text(resource.Condition) === "SetupOn") entry.until = "finish-setup";
    roles.set(logicalId, { role: entry, documents });
  }
  // An inline policy attached to a role by its own resource (the edge helper's setup-only writes).
  for (const raw of Object.values(resources)) {
    const resource = dict(raw);
    if (resource.Type !== "AWS::IAM::RolePolicy") continue;
    if (!conditionHolds(text(resource.Condition), ctx)) continue;
    const properties = dict(resource.Properties);
    const target = text(dict(properties.RoleName).Ref);
    const found = target === undefined ? undefined : roles.get(target);
    if (found === undefined) continue;
    found.documents.push(properties.PolicyDocument);
  }
  const out: CapabilityAwsRole[] = [];
  for (const { role, documents } of roles.values()) {
    const present = documents.filter((d) => d !== undefined);
    if (present.length > 0) {
      const canonical = canonicalize(present);
      if (canonical === undefined) throw new CapabilitiesError(`${role.role}: its policies have no canonical form`);
      role.inline_sha256 = sha256Hex(canonical);
      const actions = allowedActions(present);
      if (actions.length > 500) {
        throw new CapabilitiesError(`${role.role} allows ${actions.length} actions: the manifest holds at most 500`);
      }
      if (actions.length > 0) role.actions = actions;
    }
    out.push(role);
  }
  return out.sort((a, b) => (a.role < b.role ? -1 : 1));
}
