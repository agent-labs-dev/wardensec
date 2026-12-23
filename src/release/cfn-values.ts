export type CfnValue = string | number | boolean | null | CfnValue[] | { [k: string]: CfnValue };
export type CfnObject = { [k: string]: CfnValue };

export class CfnError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CfnError";
  }
}

function isObject(v: CfnValue | undefined): v is CfnObject {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// How a template's parameters, resources and conditions read as design placeholders.
export interface NormaliseMap {
  // Overrides for pseudo parameters (a spoke template's AWS::AccountId is not the hub account).
  pseudo?: Readonly<Record<string, string>>;
  // Ref targets (parameters and resources): a scalar placeholder or a list placeholder (spliced in arrays).
  refs: Readonly<Record<string, string | readonly string[]>>;
  // "Logical.Attr" -> rendered string, or a list for a list attribute (a hosted zone's NameServers).
  getAtts: Readonly<Record<string, string | readonly string[]>>;
  conditions: Readonly<Record<string, boolean>>;
  // A template's Mappings for Fn::FindInMap; a miss reads mappingDefaults[name] (a placeholder), else throws.
  mappings?: Readonly<Record<string, Readonly<Record<string, Readonly<Record<string, CfnValue>>>>>>;
  mappingDefaults?: Readonly<Record<string, string>>;
}

export function templateMappings(template: CfnObject): NonNullable<NormaliseMap["mappings"]> {
  const declared = isObject(template.Mappings) ? template.Mappings : {};
  return Object.fromEntries(
    Object.entries(declared).flatMap(([name, groups]) =>
      isObject(groups)
        ? [
            [
              name,
              Object.fromEntries(
                Object.entries(groups).filter((entry): entry is [string, CfnObject] => isObject(entry[1])),
              ),
            ],
          ]
        : [],
    ),
  );
}

// A template's Conditions evaluated for one set of parameter values, the way a stack would: tests render a template
// with fixture values and need the conditions its Fn::If branches read.
export function evaluateConditions(
  template: CfnObject,
  map: Omit<NormaliseMap, "conditions">,
): Record<string, boolean> {
  const defs = isObject(template.Conditions) ? template.Conditions : {};
  const out: Record<string, boolean> = {};
  const visiting = new Set<string>();
  const inputs = { mappings: templateMappings(template), ...map, conditions: {} };
  const byName = (name: string): boolean => {
    const known = out[name];
    if (known !== undefined) return known;
    if (visiting.has(name)) throw new CfnError(`condition ${name} refers to itself`);
    const def = defs[name];
    if (def === undefined) throw new CfnError(`unknown condition ${name}`);
    visiting.add(name);
    const value = expression(def);
    visiting.delete(name);
    out[name] = value;
    return value;
  };
  const expression = (v: CfnValue): boolean => {
    if (isObject(v) && Object.keys(v).length === 1) {
      const k = Object.keys(v)[0] as string;
      const a = v[k] as CfnValue;
      const list = Array.isArray(a) ? a : [a];
      switch (k) {
        case "Condition":
        case "Fn::Condition":
          return byName(String(a));
        case "Fn::Not":
          return !expression(list[0] as CfnValue);
        case "Fn::And":
          return list.every(expression);
        case "Fn::Or":
          return list.some(expression);
        case "Fn::Contains": {
          const [values, value] = list.map((e) => normalise(e, inputs));
          if (!Array.isArray(values)) throw new CfnError("Fn::Contains first argument must resolve to a list");
          return values.includes(value as string);
        }
        case "Fn::Equals": {
          const [x, y] = list.map((e) => JSON.stringify(normalise(e, inputs)));
          return x === y;
        }
        default:
          break;
      }
    }
    throw new CfnError(`unsupported condition expression ${JSON.stringify(v).slice(0, 80)}`);
  };
  for (const name of Object.keys(defs)) byName(name);
  return out;
}

// What one condition READS, followed through the conditions it names.
export interface ConditionReads {
  // Every Ref target, parameters and pseudo parameters alike ("SetupOpen", "AWS::Region"). Fn::Sub's ${Name} is a Ref
  // spelled differently and is collected here too, so a condition cannot read a parameter past this unseen.
  refs: ReadonlySet<string>;
  // Whether Fn::FindInMap appears anywhere in it.
  readsMapping: boolean;
}

export function conditionReads(template: CfnObject, name: string): ConditionReads {
  const defs = isObject(template.Conditions) ? template.Conditions : {};
  const refs = new Set<string>();
  const seen = new Set<string>();
  let readsMapping = false;
  const walk = (v: CfnValue): void => {
    if (Array.isArray(v)) {
      for (const element of v) walk(element);
      return;
    }
    if (!isObject(v)) return;
    for (const [key, argument] of Object.entries(v)) {
      if (key === "Ref") {
        refs.add(String(argument));
        continue;
      }
      if (key === "Condition" || key === "Fn::Condition") {
        named(String(argument));
        continue;
      }
      if (key === "Fn::FindInMap") readsMapping = true;
      if (key === "Fn::Sub") {
        const body = Array.isArray(argument) ? argument[0] : argument;
        if (typeof body === "string") {
          // ${Logical.Attribute} reads an attribute of a resource rather than a parameter; the name before the dot is
          // what the condition depends on either way, and a caller that cannot decide a resource's attribute cannot
          // decide the condition.
          for (const [, variable] of body.matchAll(/\$\{(?!!)([^}]+)\}/g))
            refs.add(String(variable).split(".")[0] ?? "");
        }
      }
      walk(argument);
    }
  };
  const named = (which: string): void => {
    if (seen.has(which)) return;
    seen.add(which);
    const def = defs[which];
    if (def === undefined) throw new CfnError(`unknown condition ${which}`);
    walk(def);
  };
  named(name);
  return { refs, readsMapping };
}

// AWS::NoValue removes the list element or the property it stands for, which is how a template makes a statement or a
// principal conditional.
const NO_VALUE = "\u0000AWS::NoValue";

const PSEUDO: Readonly<Record<string, string>> = {
  "AWS::Partition": "<P>",
  "AWS::Region": "<REGION>",
  "AWS::AccountId": "<HUB_ACCT>",
  "AWS::NoValue": NO_VALUE,
};

function resolveRef(name: string, map: NormaliseMap): CfnValue {
  const pseudo = map.pseudo?.[name] ?? PSEUDO[name];
  if (pseudo !== undefined) return pseudo;
  const v = map.refs[name];
  if (v === undefined) throw new CfnError(`unmapped Ref ${name}`);
  return Array.isArray(v) ? [...v] : (v as string);
}

function subString(template: string, vars: Readonly<Record<string, string>>, map: NormaliseMap): string {
  return template.replace(/\$\{(!?)([^}]+)\}/g, (_, bang: string, name: string) => {
    if (bang === "!") return `\${${name}}`;
    const local = vars[name];
    if (local !== undefined) return local;
    // ${Logical.Attribute} reads an attribute, as Fn::GetAtt does; pseudo parameters are spelled AWS::Name.
    if (name.includes(".") && !name.includes("::")) {
      const attribute = map.getAtts[name];
      if (typeof attribute !== "string") throw new CfnError(`unmapped GetAtt ${name}`);
      return attribute;
    }
    const v = resolveRef(name, map);
    if (typeof v !== "string" || v === NO_VALUE) throw new CfnError(`Sub variable ${name} is not a string`);
    return v;
  });
}

// Resolves intrinsics to design placeholders.
export function normalise(value: CfnValue, map: NormaliseMap): CfnValue {
  const out = normaliseNode(value, map);
  return out === NO_VALUE ? "" : out;
}

function normaliseNode(value: CfnValue, map: NormaliseMap): CfnValue {
  if (Array.isArray(value)) {
    const out: CfnValue[] = [];
    for (const el of value) {
      const r = normaliseNode(el, map);
      if (r === NO_VALUE) continue;
      if (Array.isArray(r) && isObject(el) && ("Ref" in el || "Fn::If" in el)) out.push(...r);
      else out.push(r);
    }
    return out;
  }
  if (!isObject(value)) return value;
  const keys = Object.keys(value);
  if (keys.length === 1) {
    const k = keys[0] as string;
    const arg = value[k] as CfnValue;
    switch (k) {
      case "Ref":
        return resolveRef(String(arg), map);
      case "Fn::Sub": {
        if (typeof arg === "string") return subString(arg, {}, map);
        if (Array.isArray(arg) && typeof arg[0] === "string") {
          const vars: Record<string, string> = {};
          const rawVars = arg[1];
          if (isObject(rawVars)) {
            for (const [n, v] of Object.entries(rawVars)) {
              const r = normaliseNode(v, map);
              if (typeof r !== "string" || r === NO_VALUE) throw new CfnError(`Sub variable ${n} is not a string`);
              vars[n] = r;
            }
          }
          return subString(arg[0], vars, map);
        }
        throw new CfnError("malformed Fn::Sub");
      }
      case "Fn::GetAtt": {
        const key = Array.isArray(arg) ? arg.map(String).join(".") : String(arg);
        const v = map.getAtts[key];
        if (v === undefined) throw new CfnError(`unmapped GetAtt ${key}`);
        return Array.isArray(v) ? [...v] : (v as string);
      }
      case "Fn::If": {
        if (!Array.isArray(arg) || arg.length !== 3) throw new CfnError("malformed Fn::If");
        const cond = map.conditions[String(arg[0])];
        if (cond === undefined) throw new CfnError(`unmapped condition ${String(arg[0])}`);
        return normaliseNode((cond ? arg[1] : arg[2]) as CfnValue, map);
      }
      case "Fn::Join": {
        if (!Array.isArray(arg) || arg.length !== 2) throw new CfnError("malformed Fn::Join");
        const list = normaliseNode(arg[1] as CfnValue, map);
        if (!Array.isArray(list)) throw new CfnError("Fn::Join list did not resolve to an array");
        return list.map(String).join(String(arg[0]));
      }
      case "Fn::Select": {
        if (!Array.isArray(arg) || arg.length !== 2) throw new CfnError("malformed Fn::Select");
        const index = Number(normaliseNode(arg[0] as CfnValue, map));
        const list = normaliseNode(arg[1] as CfnValue, map);
        if (!Array.isArray(list) || !Number.isInteger(index) || index < 0 || index >= list.length) {
          throw new CfnError("Fn::Select index is outside its list");
        }
        return list[index] as CfnValue;
      }
      case "Fn::Split": {
        if (!Array.isArray(arg) || arg.length !== 2) throw new CfnError("malformed Fn::Split");
        const source = normaliseNode(arg[1] as CfnValue, map);
        if (typeof source !== "string") throw new CfnError("Fn::Split source did not resolve to a string");
        return source.split(String(arg[0]));
      }
      case "Fn::FindInMap": {
        if (!Array.isArray(arg) || arg.length !== 3) throw new CfnError("malformed Fn::FindInMap");
        const [name, top, second] = arg.map((a) => String(normaliseNode(a as CfnValue, map)));
        const found = map.mappings?.[name as string]?.[top as string]?.[second as string];
        if (found !== undefined) return found;
        const fallback = map.mappingDefaults?.[name as string];
        if (fallback !== undefined) return fallback;
        throw new CfnError(`unmapped FindInMap ${name}.${top}.${second}`);
      }
      case "Fn::ImportValue":
      case "Fn::Base64":
        throw new CfnError(`${k} is not supported inside a policy document`);
      default:
        break;
    }
  }
  const out: CfnObject = {};
  for (const [k, v] of Object.entries(value)) {
    const r = normaliseNode(v, map);
    if (r !== NO_VALUE) out[k] = r;
  }
  return out;
}
