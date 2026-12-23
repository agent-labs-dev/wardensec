import { createHash } from "node:crypto";
import { type CfnObject, type CfnValue, evaluateConditions } from "./cfn.js";

// What a stack would hold for one set of parameter values: the resources and outputs whose Condition holds, with every
// Fn::If taken and every AWS::NoValue gone. Every other intrinsic is left as written, so two templates render alike
// exactly when a stack of either, given the same values, would be made of the same things.

const NO_VALUE = Symbol("AWS::NoValue");
type Taken = CfnValue | typeof NO_VALUE;

const isObject = (v: CfnValue): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);

function take(value: CfnValue, conditions: Readonly<Record<string, boolean>>, partial = false): Taken {
  if (Array.isArray(value)) {
    const out: CfnValue[] = [];
    for (const element of value) {
      const r = take(element, conditions, partial);
      if (r !== NO_VALUE) out.push(r);
    }
    return out;
  }
  if (!isObject(value)) return value;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === "Ref" && value.Ref === "AWS::NoValue") return NO_VALUE;
  if (keys.length === 1 && keys[0] === "Fn::If") {
    const arg = value["Fn::If"];
    if (!Array.isArray(arg) || arg.length !== 3) throw new Error("malformed Fn::If");
    const holds = conditions[String(arg[0])];
    if (holds !== undefined) return take((holds ? arg[1] : arg[2]) as CfnValue, conditions, partial);
    if (!partial) throw new Error(`no value for condition ${String(arg[0])}`);
    const alternatives = arg.slice(1).map((branch) => {
      const r = take(branch, conditions, true);
      return r === NO_VALUE ? { Ref: "AWS::NoValue" } : r;
    });
    return { "Fn::If": [arg[0] as CfnValue, ...alternatives] };
  }
  const out: CfnObject = {};
  for (const [k, v] of Object.entries(value)) {
    const r = take(v, conditions, partial);
    if (r !== NO_VALUE) out[k] = r;
  }
  return out;
}

function section(
  entries: unknown,
  conditions: Readonly<Record<string, boolean>>,
  partial = false,
): Record<string, CfnValue> {
  const out: Record<string, CfnValue> = {};
  if (entries === undefined || entries === null || typeof entries !== "object") return out;
  for (const [id, raw] of Object.entries(entries as Record<string, CfnValue>)) {
    if (!isObject(raw)) continue;
    const { Condition: condition, ...rest } = raw;
    if (typeof condition === "string") {
      const holds = conditions[condition];
      if (holds === undefined) {
        if (!partial) throw new Error(`no value for condition ${condition}`);
        rest.Condition = condition;
      } else if (!holds) continue;
    }
    const r = take(rest, conditions, partial);
    if (r !== NO_VALUE) out[id] = r;
  }
  return out;
}

export interface StackRender {
  resources: Record<string, CfnValue>;
  outputs: Record<string, CfnValue>;
}

/** The template as a stack holds it for these parameter values (lists as arrays) and pseudo parameters. */
export function renderStack(
  template: CfnObject,
  values: Readonly<Record<string, string | readonly string[]>>,
  pseudo: Readonly<Record<string, string>>,
): StackRender {
  const declared = isObject(template.Parameters ?? null) ? (template.Parameters as Record<string, CfnObject>) : {};
  const refs: Record<string, string | readonly string[]> = {};
  for (const [name, p] of Object.entries(declared)) {
    if (p.Default === undefined) continue;
    refs[name] =
      p.Type === "CommaDelimitedList" || String(p.Type).startsWith("List<")
        ? String(p.Default)
            .split(",")
            .filter((s) => s !== "")
        : String(p.Default);
  }
  Object.assign(refs, values);
  const conditions = evaluateConditions(template, { pseudo, refs, getAtts: {} });
  return { resources: section(template.Resources, conditions), outputs: section(template.Outputs, conditions) };
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v !== null && typeof v === "object")
    return `{${Object.keys(v as Record<string, unknown>)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  return JSON.stringify(v);
}

/** Resolves the new role selector for comparisons with the frozen legacy resource graph. */
export function legacyDeployArns(template: CfnObject): CfnObject {
  const parameter = (template.Parameters as CfnObject | undefined)?.DeployRoleSuffix as CfnObject | undefined;
  if (parameter === undefined) return template;
  if (parameter.Default !== "" || JSON.stringify(parameter.AllowedValues) !== '["","V2"]')
    throw new Error("The release template's legacy deploy generation changed.");
  return JSON.parse(
    JSON.stringify(template).replaceAll("Wardensec-Deploy${DeployRoleSuffix}", "Wardensec-Deploy"),
  ) as CfnObject;
}

/** Installed bases pin their original export key and deployment generation across upgrades. */
export function legacyDeploymentResources(template: CfnObject): Record<string, CfnValue> {
  const legacy = legacyDeployArns(template);
  const conditions = isObject(legacy.Conditions ?? null) ? (legacy.Conditions as CfnObject) : {};
  const selected = Object.fromEntries(
    ["SerialDeployRole", "SerialDeploy", "OwnsReleaseBucket", "HasExport", "HasExportKey"].flatMap((key) =>
      conditions[key] === undefined ? [] : [[key, conditions[key]]],
    ),
  );
  if (Object.hasOwn(selected, "SerialDeployRole")) {
    const version = (template.Parameters as CfnObject | undefined)?.DeployJournalVersion as CfnObject | undefined;
    if (version?.Default !== "") throw new Error("The release template's initial journal version changed.");
  }
  const values = evaluateConditions(
    { Conditions: selected },
    {
      refs: {
        DeployJournalVersion: "",
        DeployRoleSuffix: "",
        SbomSourceAccount: "111111111111",
        SbomKeyArn: "arn:aws:kms:us-east-1:111111111111:key/00000000-0000-4000-8000-000000000003",
      },
      getAtts: {},
    },
  );
  return section(legacy.Resources, values, true);
}

/** SHA-256 of the render's canonical JSON (keys sorted): equal digests are equal stacks. */
export function renderDigest(render: StackRender): string {
  return createHash("sha256").update(canonical(render)).digest("hex");
}
