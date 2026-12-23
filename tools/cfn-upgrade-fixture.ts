import { readdirSync } from "node:fs";
import { canonicalJson, type Json, parseTemplateStrict } from "../src/release/canon.js";
import spec from "./__fixtures__/cfn-update-types.json" with { type: "json" };
import { type CfnObject, parseTemplate } from "./cfn.js";
import { git } from "./release/tree.js";
import { legacyDeploymentResources } from "./stack-render.js";

const templates = "infra/cloudformation";
type UpdateType = "Mutable" | "Immutable" | "Conditional";

type ResourceChange = {
  id: string;
  type: string;
  properties: { name: string; update: UpdateType }[];
} & ({ action: "Add" | "Remove" } | { action: "Modify"; replacesIdentity: boolean });

const types: Readonly<Record<string, Readonly<Record<string, string>>>> = spec.types;

// AWS documents that changing any of these four properties fails the update regardless of UpdateReplacePolicy.
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kms-key.html
const serviceOverrides: Readonly<Record<string, Readonly<Record<string, UpdateType>>>> = {
  "AWS::KMS::Key": {
    KeySpec: "Immutable",
    KeyUsage: "Immutable",
    Origin: "Immutable",
    MultiRegion: "Immutable",
  },
};

export const cloudFormationTemplates = () => readdirSync(templates).filter((name) => name.endsWith(".yaml"));

function gitRead(args: string[]): string {
  const result = git(process.cwd(), args);
  if (result.status !== 0) throw new Error(`Could not read CloudFormation history: git ${args.join(" ")}`);
  return result.out;
}

export function templatesAt(ref: string): Set<string> {
  return new Set(
    gitRead(["ls-tree", "--name-only", `${ref}:${templates}`])
      .trim()
      .split("\n"),
  );
}

export function historicalTemplate(ref: string, name: string): Buffer {
  return Buffer.from(gitRead(["show", `${ref}:${templates}/${name}`]), "latin1");
}

export function legacyUpgradeTemplate(bytes: Uint8Array): Buffer {
  const source: CfnObject = parseTemplate(Buffer.from(bytes).toString("utf8"));
  return Buffer.from(JSON.stringify({ Resources: legacyDeploymentResources(source) }));
}

function mapping(value: Json | undefined): Record<string, Json> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}

export function templateResourceChanges(previous: Uint8Array, next: Uint8Array) {
  const before = mapping(mapping(parseTemplateStrict(previous)).Resources);
  const after = mapping(mapping(parseTemplateStrict(next)).Resources);
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].sort().flatMap<ResourceChange>((id) => {
    const old = mapping(before[id]);
    const current = mapping(after[id]);
    if (canonicalJson(old) === canonicalJson(current)) return [];
    const type = String(current.Type ?? old.Type);
    if (before[id] === undefined) return [{ id, type, action: "Add", properties: [] }];
    if (after[id] === undefined) return [{ id, type, action: "Remove", properties: [] }];
    const a = mapping(old.Properties);
    const b = mapping(current.Properties);
    const properties = [...new Set([...Object.keys(a), ...Object.keys(b)])]
      .sort()
      .filter((name) => canonicalJson(a[name] ?? null) !== canonicalJson(b[name] ?? null))
      .map((name) => {
        const update = serviceOverrides[type]?.[name] ?? types[type]?.[name];
        if (update !== "Mutable" && update !== "Immutable" && update !== "Conditional")
          throw new Error(`${id}: AWS update behavior for ${type}.${name} is missing from the specification subset`);
        return { name, update: update as UpdateType };
      });
    return [
      {
        id,
        type,
        action: "Modify",
        properties,
        replacesIdentity: old.Type !== current.Type || old.Condition !== current.Condition,
      },
    ];
  });
}
