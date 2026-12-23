import type { Json } from "../release/canon.js";
import { evaluateConditions } from "../release/cfn-values.js";

function object(value: Json | undefined): value is Record<string, Json> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Signed deployments submit an explicit value for every declared parameter, including defaults. */
export function validDeploymentParameters(template: Json, values: Readonly<Record<string, string>>): boolean {
  if (!object(template)) return false;
  const declarations = template.Parameters ?? {};
  if (!object(declarations) || Object.keys(declarations).length !== Object.keys(values).length) return false;
  return Object.entries(declarations).every(([name, spec]) => {
    const value = values[name];
    if (!Object.hasOwn(values, name) || typeof value !== "string" || value.includes("{{resolve:")) return false;
    if (!object(spec) || typeof spec.Type !== "string" || spec.Type.startsWith("AWS::SSM::Parameter::Value"))
      return false;
    const items = spec.Type === "CommaDelimitedList" ? value.split(",").map((item) => item.trim()) : [value];
    if (spec.AllowedValues !== undefined) {
      const allowed = spec.AllowedValues;
      if (!Array.isArray(allowed) || !items.every((item) => allowed.some((choice) => String(choice) === item)))
        return false;
    }
    if (spec.AllowedPattern !== undefined) {
      if (typeof spec.AllowedPattern !== "string") return false;
      try {
        const pattern = new RegExp(`^(?:${spec.AllowedPattern})(?![\\s\\S])`, "u");
        if (!items.every((item) => pattern.test(item))) return false;
      } catch {
        return false;
      }
    }
    if (typeof spec.MinLength === "number" && value.length < spec.MinLength) return false;
    if (typeof spec.MaxLength === "number" && value.length > spec.MaxLength) return false;
    if (spec.Type !== "Number") return true;
    if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(value)) return false;
    const number = Number(value);
    return (
      Number.isFinite(number) &&
      (typeof spec.MinValue !== "number" || number >= spec.MinValue) &&
      (typeof spec.MaxValue !== "number" || number <= spec.MaxValue)
    );
  });
}

/** Verify the runtime template's parameter rules before an adopted deployment can reach CloudFormation. */
export function deploymentRulesHold(template: Json, values: Readonly<Record<string, string>>): boolean {
  if (!object(template)) return false;
  if (template.Rules === undefined) return true;
  if (!object(template.Rules)) return false;
  const conditions: Record<string, Json> = {};
  for (const [name, rule] of Object.entries(template.Rules)) {
    if (!object(rule) || !Array.isArray(rule.Assertions) || rule.Assertions.length === 0) return false;
    const assertions: Json[] = [];
    for (const row of rule.Assertions) {
      if (!object(row) || row.Assert === undefined) return false;
      assertions.push(row.Assert);
    }
    const all: Json = { "Fn::And": assertions };
    conditions[name] =
      rule.RuleCondition === undefined ? all : { "Fn::Or": [{ "Fn::Not": [rule.RuleCondition] }, all] };
  }
  try {
    return Object.values(evaluateConditions({ Conditions: conditions }, { refs: values, getAtts: {} })).every(Boolean);
  } catch {
    return false;
  }
}
