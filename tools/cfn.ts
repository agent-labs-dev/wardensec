import { isMap, isScalar, isSeq, type Node, type Pair, parseDocument } from "yaml";

// Reads CloudFormation YAML (short-form intrinsics kept as tags by the yaml library) into the canonical JSON form,
// extracts the IAM-shaped documents, and resolves intrinsics back to the placeholders so CI can assert that a template
// carries the design's JSON verbatim (tools/policy-docs.test.ts).

import { CfnError, type CfnObject, type CfnValue } from "../src/release/cfn-values.js";

export * from "../src/release/cfn-values.js";

function tagToIntrinsic(tag: string, value: CfnValue): CfnValue {
  const name = tag.replace(/^!/, "");
  if (name === "Ref") return { Ref: value };
  if (name === "GetAtt") {
    if (typeof value === "string") return { "Fn::GetAtt": value.split(".") };
    return { "Fn::GetAtt": value };
  }
  return { [`Fn::${name}`]: value };
}

function nodeToJs(node: Node | null): CfnValue {
  if (node === null) return null;
  let value: CfnValue;
  if (isScalar(node)) value = node.value as CfnValue;
  else if (isSeq(node)) value = node.items.map((i) => nodeToJs(i as Node));
  else if (isMap(node)) {
    const out: CfnObject = {};
    for (const p of node.items as Pair<Node, Node>[]) {
      const k = nodeToJs(p.key);
      if (typeof k !== "string") throw new CfnError(`non-string mapping key: ${JSON.stringify(k)}`);
      out[k] = nodeToJs(p.value);
    }
    value = out;
  } else throw new CfnError(`unsupported node: ${String(node)}`);
  const tag = node.tag;
  return tag?.startsWith("!") ? tagToIntrinsic(tag, value) : value;
}

// A whole setup walk parses the same shipped templates dozens of times (the plan, each change set, every read
// back), at tens of milliseconds a parse. The parsed form of a text never changes, so keep the last few dozen and
// hand each caller a clone: a caller's edits never reach another's template, and a hit costs a clone, not a parse.
const PARSED_CACHE_MAX = 64;
const parsedByText = new Map<string, CfnObject>();

export function parseTemplate(text: string): CfnObject {
  const known = parsedByText.get(text);
  if (known !== undefined) {
    parsedByText.delete(text);
    parsedByText.set(text, known);
    return structuredClone(known);
  }
  const parsed = parseTemplateUncached(text);
  if (parsedByText.size >= PARSED_CACHE_MAX) {
    const oldest = parsedByText.keys().next().value;
    if (oldest !== undefined) parsedByText.delete(oldest);
  }
  parsedByText.set(text, parsed);
  return structuredClone(parsed);
}

function parseTemplateUncached(text: string): CfnObject {
  const doc = parseDocument(text, { logLevel: "silent", uniqueKeys: true });
  const fatal = doc.errors.filter((e) => e.code !== "TAG_RESOLVE_FAILED");
  if (fatal.length > 0) throw new CfnError(`template does not parse: ${fatal.map((e) => e.message).join("; ")}`);
  const out = nodeToJs(doc.contents as Node);
  if (out === null || typeof out !== "object" || Array.isArray(out)) throw new CfnError("template is not a mapping");
  return out;
}

export const POLICY_PROPERTIES = new Set([
  "PolicyDocument",
  "AssumeRolePolicyDocument",
  "KeyPolicy",
  "ResourcePolicy",
  "RepositoryPolicyText",
  "EventPattern",
]);

export interface PolicyDoc {
  logicalId: string;
  type: string;
  path: string;
  doc: CfnValue;
}

function isObject(v: CfnValue | undefined): v is CfnObject {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// Every IAM-shaped document under Resources.*.Properties, including Role.Policies[].PolicyDocument.
export function extractPolicyDocuments(template: CfnObject): PolicyDoc[] {
  const out: PolicyDoc[] = [];
  const resources = template.Resources;
  if (!isObject(resources)) return out;
  for (const [logicalId, res] of Object.entries(resources)) {
    if (!isObject(res) || !isObject(res.Properties)) continue;
    const type = typeof res.Type === "string" ? res.Type : "";
    const props = res.Properties;
    for (const [k, v] of Object.entries(props)) {
      if (POLICY_PROPERTIES.has(k)) out.push({ logicalId, type, path: k, doc: v });
      if (k === "Policies" && Array.isArray(v)) {
        const pushPolicy = (item: CfnValue, path: string, depth: number): void => {
          if (!isObject(item)) return;
          if (item.Ref === "AWS::NoValue" && Object.keys(item).length === 1) return;
          const branch = item["Fn::If"];
          if (Array.isArray(branch) && branch.length === 3 && Object.keys(item).length === 1 && depth <= 4) {
            pushPolicy(branch[1] as CfnValue, `${path}.Then`, depth + 1);
            pushPolicy(branch[2] as CfnValue, `${path}.Else`, depth + 1);
            return;
          }
          if (item.PolicyDocument !== undefined) {
            out.push({ logicalId, type, path: `${path}.PolicyDocument`, doc: item.PolicyDocument });
          }
        };
        v.forEach((p, i) => {
          pushPolicy(p, `Policies[${i}]`, 0);
        });
      }
    }
  }
  return out;
}

export function findResource(template: CfnObject, logicalId: string): CfnObject {
  const resources = template.Resources;
  const r = isObject(resources) ? resources[logicalId] : undefined;
  if (r === undefined || !isObject(r)) throw new CfnError(`resource ${logicalId} not found`);
  return r;
}

export function findPolicyDoc(docs: readonly PolicyDoc[], logicalId: string, path = "PolicyDocument"): CfnValue {
  const d = docs.find((x) => x.logicalId === logicalId && x.path === path);
  if (d === undefined) throw new CfnError(`no ${path} on ${logicalId}`);
  return d.doc;
}

export function minified(doc: unknown): string {
  return JSON.stringify(doc);
}

// IAM counts characters excluding whitespace outside strings; Organizations counts bytes of the stored document, which
// the CLI stores as given (CI attaches the minified form).
export function iamSize(doc: unknown): number {
  return minified(doc).length;
}

export function orgSizeBytes(doc: unknown): number {
  return Buffer.byteLength(minified(doc), "utf8");
}
