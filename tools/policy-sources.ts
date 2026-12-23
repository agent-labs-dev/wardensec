import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { concreteMap } from "./aws-constraints.js";
import { CfnError, type CfnObject, type CfnValue, type NormaliseMap, normalise, parseTemplate } from "./cfn.js";
import { longestMap } from "./param-longest.js";
import {
  conditionCombinations,
  documentConditions,
  GATE_PARTITIONS,
  INSTALL_VALUES,
  inPartition,
  ORG_TEMPLATE_FILE,
  ORG_TEMPLATE_MAP,
  ROOT,
  TEMPLATES,
  type Template,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";
import { assignmentReachable } from "./template-rules.js";

// Every template the repo ships, rendered at its largest; the size gate, the ARN gate and the harness read through here.

export type Obj = CfnObject;
export const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
export const json = (v: unknown): string => (typeof v === "string" ? v : JSON.stringify(v));
// A document CloudFormation hands over as a string is sent as written; one written as YAML is sent as compact JSON.
export const docSize = (v: unknown): number => {
  if (typeof v !== "string") return JSON.stringify(v).length;
  try {
    return JSON.stringify(JSON.parse(v)).length;
  } catch {
    return v.length;
  }
};
export const bytes = (s: string): number => Buffer.byteLength(s, "utf8");

/** The directories whose templates ship: the product's own, and the vendor feed account's. */
export const TEMPLATE_DIRS: readonly string[] = ["infra/cloudformation", "infra/vendor"];

export interface Source {
  name: string;
  template: Obj;
  maps: NormaliseMap[];
  // The account the stack runs in: the hub's, or a member's.
  where: "hub" | "member" | "org";
}

const MEMBER = new Set(["wardensec-member.yaml", "wardensec-member-defend.yaml", "wardensec-spoke.yaml"]);
const EMPTY: NormaliseMap = { refs: {}, getAtts: {}, conditions: {} };

function sourceOf(name: string, template: Obj, given?: Template): Source {
  const known = given ?? { name, file: name, map: EMPTY };
  const stood = concreteMap(known, template);
  // An endpoint's DnsEntries is a list of "<hosted zone id>:<name>", the longest name an interface endpoint gets.
  const dns = "Z1HUB23UULQXV:vpce-0123456789abcdef0-abcdefgh.sts.ap-southeast-2.vpce.amazonaws.com";
  const getAtts = Object.fromEntries(
    Object.entries(stood.getAtts).map(([k, v]) => [k, k.endsWith(".DnsEntries") && !Array.isArray(v) ? [dns, dns] : v]),
  );
  const concrete = { ...stood, getAtts };
  return {
    name,
    template,
    maps: [concrete, longestMap(concrete, template)],
    where: name === "wardensec-org.yaml" ? "org" : MEMBER.has(name) ? "member" : "hub",
  };
}

function knownTemplate(path: string): Template | undefined {
  if (path === ORG_TEMPLATE_FILE) return { name: "org", file: path, map: ORG_TEMPLATE_MAP };
  return TEMPLATES.find((t) => t.file === path);
}

/** The templates in `dirs` (repo-relative), each a Source, and a StackSet's TemplateBody as a Source of its own. */
export function loadSources(dirs: readonly string[]): Source[] {
  const sources: Source[] = [];
  for (const dir of dirs) {
    const abs = resolve(ROOT, dir);
    for (const f of readdirSync(abs)
      .filter((n) => n.endsWith(".yaml"))
      .sort()) {
      sources.push(sourceOf(f, parseTemplate(readFileSync(resolve(abs, f), "utf8")), knownTemplate(`${dir}/${f}`)));
    }
  }
  // A StackSet's TemplateBody is a template of its own, deployed in the accounts it targets.
  for (const s of [...sources]) {
    for (const [id, r] of Object.entries((s.template.Resources ?? {}) as Record<string, Obj>)) {
      const body = isObj(r.Properties) ? r.Properties.TemplateBody : undefined;
      if (r.Type !== "AWS::CloudFormation::StackSet" || body === undefined) continue;
      const text = renderings(s, body as CfnValue).values.find((v) => typeof v === "string");
      if (typeof text === "string")
        sources.push({ ...sourceOf(`${s.name}#${id}`, parseTemplate(text)), where: "member" });
    }
  }
  return sources;
}

const owners = new WeakMap<Obj, Map<unknown, string>>();

/** The Condition of the resource whose properties hold `value` (by identity), which the document exists under. */
function resourceCondition(template: Obj, value: CfnValue): string | undefined {
  let owned = owners.get(template);
  if (owned === undefined) {
    const map = new Map<unknown, string>();
    for (const r of Object.values((template.Resources ?? {}) as Record<string, Obj>)) {
      if (!isObj(r) || typeof r.Condition !== "string") continue;
      const condition = r.Condition;
      const mark = (v: unknown): void => {
        if (v === null || typeof v !== "object") return;
        map.set(v, condition);
        for (const child of Object.values(v)) mark(child);
      };
      mark(r.Properties);
    }
    owners.set(template, map);
    owned = map;
  }
  return owned.get(value);
}

/**
 * Every rendering of `value`: each map, each assignment of the conditions it reads that some parameter set allows
 * under the template's Rules (tools/template-rules.ts), each partition.
 */
export function renderings(s: Source, value: CfnValue): { values: unknown[]; unread: string | null } {
  const values: unknown[] = [];
  let unread: string | null = null;
  let names: string[];
  try {
    names = documentConditions(value);
    if (names.length > 8) names = [];
  } catch {
    names = [];
  }
  const when = names.length === 0 ? undefined : resourceCondition(s.template, value);
  for (const map of s.maps) {
    for (const m of conditionCombinations(map, names)) {
      // An assignment the template's Rules refuse for every parameter set is one no stack can hold.
      const assigned = Object.fromEntries(names.map((name) => [name, m.conditions?.[name] === true]));
      if (names.length > 0 && !assignmentReachable(s.template, assigned, when)) continue;
      let n: CfnValue;
      try {
        n = normalise(value, m);
      } catch (e) {
        if (!(e instanceof CfnError)) throw e;
        unread = e.message;
        continue;
      }
      for (const p of GATE_PARTITIONS) values.push(renderJson(n, inPartition(INSTALL_VALUES, p), { strict: false }));
    }
  }
  return { values, unread: values.length > 0 ? null : unread };
}

export type DocumentKind =
  | { type: "IDENTITY_POLICY" }
  | { type: "RESOURCE_POLICY"; resource?: string }
  | { type: "TRUST"; resource: "AWS::IAM::AssumeRolePolicyDocument" }
  | { type: "SERVICE_CONTROL_POLICY" }
  | { type: "RESOURCE_CONTROL_POLICY" };

const IDENTITY: DocumentKind = { type: "IDENTITY_POLICY" };
const trust: DocumentKind = { type: "TRUST", resource: "AWS::IAM::AssumeRolePolicyDocument" };
const resource = (r?: string): DocumentKind => ({
  type: "RESOURCE_POLICY",
  ...(r === undefined ? {} : { resource: r }),
});

// Property paths that carry a policy document, with the kind Access Analyzer validates it as.
const DOCUMENT_PROPERTIES: Readonly<Record<string, readonly (readonly [string, DocumentKind])[]>> = {
  "AWS::IAM::ManagedPolicy": [["PolicyDocument", IDENTITY]],
  "AWS::IAM::Policy": [["PolicyDocument", IDENTITY]],
  "AWS::IAM::Role": [
    ["AssumeRolePolicyDocument", trust],
    ["Policies[].PolicyDocument", IDENTITY],
  ],
  "AWS::S3::BucketPolicy": [["PolicyDocument", resource("AWS::S3::Bucket")]],
  "AWS::KMS::Key": [["KeyPolicy", resource()]],
  "AWS::Logs::ResourcePolicy": [["PolicyDocument", resource()]],
  "AWS::SQS::QueuePolicy": [["PolicyDocument", resource()]],
  "AWS::SNS::TopicPolicy": [["PolicyDocument", resource()]],
  "AWS::SecretsManager::ResourcePolicy": [["ResourcePolicy", resource()]],
  "AWS::EC2::VPCEndpoint": [["PolicyDocument", resource()]],
  "AWS::ECR::Repository": [["RepositoryPolicyText", resource()]],
  "AWS::Events::EventBus": [["Policy", resource()]],
  "AWS::Organizations::ResourcePolicy": [["Content", resource()]],
};

export interface PolicyDocument {
  where: string;
  kind: DocumentKind;
  raw: CfnValue;
}

function valuesAt(props: Obj, path: string): CfnValue[] {
  let cur: CfnValue[] = [props];
  for (const part of path.split(".")) {
    const each = part.endsWith("[]");
    const key = each ? part.slice(0, -2) : part;
    cur = cur.flatMap((v) => {
      const next = isObj(v) ? v[key] : undefined;
      if (next === undefined) return [];
      return each ? (Array.isArray(next) ? next : []) : [next];
    });
  }
  return cur;
}

/** Every policy document of `s`, unrendered. An Organizations policy's kind follows its Type. */
export function policyDocuments(s: Source): PolicyDocument[] {
  const out: PolicyDocument[] = [];
  for (const [id, r] of Object.entries((s.template.Resources ?? {}) as Record<string, Obj>)) {
    const props = isObj(r.Properties) ? r.Properties : {};
    const type = String(r.Type);
    let table = DOCUMENT_PROPERTIES[type] ?? [];
    if (type === "AWS::Organizations::Policy") {
      const kind = renderings(s, props.Type as CfnValue).values[0];
      table = [
        [
          "Content",
          { type: kind === "RESOURCE_CONTROL_POLICY" ? "RESOURCE_CONTROL_POLICY" : "SERVICE_CONTROL_POLICY" },
        ],
      ];
    }
    for (const [path, kind] of table) {
      for (const raw of valuesAt(props, path)) out.push({ where: `${s.name} ${id} ${path}`, kind, raw });
    }
  }
  return out;
}

/** Every property of `s` whose name says it carries a policy and which DOCUMENT_PROPERTIES does not list. */
export function unlistedPolicyProperties(s: Source): string[] {
  const out: string[] = [];
  // The property names that hold a document; SslPolicy, FilterPolicy, BlockPublicPolicy and the like are settings.
  const named =
    /^(Policy|PolicyDocument|AssumeRolePolicyDocument|KeyPolicy|ResourcePolicy|RepositoryPolicyText|PolicyText)$/;
  for (const [id, r] of Object.entries((s.template.Resources ?? {}) as Record<string, Obj>)) {
    const type = String(r.Type);
    if (type === "AWS::Organizations::Policy") continue;
    const listed = new Set((DOCUMENT_PROPERTIES[type] ?? []).map(([p]) => p.split(".")[0]?.replace("[]", "")));
    for (const k of Object.keys(isObj(r.Properties) ? r.Properties : {})) {
      if (named.test(k) && !listed.has(k)) out.push(`${s.name} ${id} ${type} ${k}`);
    }
  }
  return out;
}

/**
 * A rendered document as an object: a template may hand it over as JSON text. An empty string is a property a condition
 * left out (AWS::NoValue), so no document; text that is not JSON is an error, never a skipped document.
 */
export function asDocument(rendered: unknown): Obj | null {
  if (rendered === "" || rendered === undefined) return null;
  if (typeof rendered === "string") {
    const v: unknown = JSON.parse(rendered);
    if (!isObj(v)) throw new Error(`a policy document is not a JSON object: ${rendered.slice(0, 80)}`);
    return v;
  }
  if (!isObj(rendered))
    throw new Error(`a policy document is neither text nor an object: ${String(rendered).slice(0, 80)}`);
  return rendered;
}

/** The JSON files in `dirs` that are policy documents of their own: the service control policies, named scp-*.json. */
export function policyFiles(dirs: readonly string[]): { name: string; kind: DocumentKind; doc: Obj }[] {
  const out: { name: string; kind: DocumentKind; doc: Obj }[] = [];
  for (const dir of dirs) {
    const abs = resolve(ROOT, dir);
    for (const f of readdirSync(abs)
      .filter((n) => n.endsWith(".json"))
      .sort()) {
      const doc: unknown = JSON.parse(readFileSync(resolve(abs, f), "utf8"));
      if (!isObj(doc) || doc.Statement === undefined) continue;
      if (!f.startsWith("scp-")) throw new Error(`${dir}/${f} is a policy document of a kind not known by its name`);
      out.push({ name: `${dir}/${f}`, kind: { type: "SERVICE_CONTROL_POLICY" }, doc });
    }
  }
  return out;
}
