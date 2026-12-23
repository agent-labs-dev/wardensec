import { CfnError, type CfnObject, type CfnValue, conditionReads, evaluateConditions } from "./cfn.js";

// A template's Rules refuse some parameter sets at change-set creation, so no stack ever holds them. The policy
// renderer walks every assignment of the conditions a document reads; an assignment only a refused parameter set
// gives is skipped there. Only a provable impossibility is skipped: an expression this cannot evaluate, a parameter
// it cannot enumerate or a search past MAX_CASES answers "reachable", so the renderer then renders the assignment.

const MAX_CASES = 1 << 14;
const isObj = (v: unknown): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * The literals each parameter is compared with, where every reference is a direct comparison: Fn::Equals with a
 * literal, or the value Fn::Contains looks for in a literal list. Any other use makes its equivalence classes unknown
 * here, so the parameter is marked and the search gives up.
 */
function comparisons(value: CfnValue, into: Map<string, Set<string>>, other: Set<string>): void {
  if (Array.isArray(value)) {
    for (const v of value) comparisons(v, into, other);
    return;
  }
  if (!isObj(value)) return;
  const ref = (v: CfnValue | undefined) =>
    isObj(v) && typeof v.Ref === "string" && Object.keys(v).length === 1 ? v.Ref : null;
  const add = (name: string, literal: string): void => {
    into.set(name, (into.get(name) ?? new Set()).add(literal));
  };
  const equals = value["Fn::Equals"];
  if (Array.isArray(equals) && equals.length === 2) {
    const [a, b] = equals;
    const left = ref(a);
    const right = ref(b);
    if (left !== null && typeof b === "string") {
      add(left, b);
      return;
    }
    if (right !== null && typeof a === "string") {
      add(right, a);
      return;
    }
  }
  const contains = value["Fn::Contains"];
  if (Array.isArray(contains) && contains.length === 2) {
    const [list, item] = contains;
    const name = ref(item);
    if (name !== null && Array.isArray(list) && list.every((v) => typeof v === "string")) {
      for (const v of list) add(name, v as string);
      return;
    }
  }
  for (const [key, child] of Object.entries(value)) {
    if (key === "Ref" && typeof child === "string") other.add(child);
    else if (key === "Fn::Sub") other.add("Fn::Sub");
    else comparisons(child as CfnValue, into, other);
  }
}

/** The conditions an expression names, followed through the conditions they name. */
function namedConditions(value: CfnValue, defs: CfnObject, into: Set<string>): void {
  if (Array.isArray(value)) for (const v of value) namedConditions(v, defs, into);
  if (!isObj(value)) return;
  for (const [key, argument] of Object.entries(value)) {
    if ((key === "Condition" || key === "Fn::Condition") && typeof argument === "string") {
      if (into.has(argument)) continue;
      into.add(argument);
      namedConditions((defs[argument] ?? null) as CfnValue, defs, into);
    } else namedConditions(argument as CfnValue, defs, into);
  }
}

/** The values a parameter is tried with: each literal it is compared with, its default, its allowed values, and two
 * values it is never compared with ("" and another), which together meet every outcome of a direct comparison. */
function candidates(name: string, parameter: CfnObject | undefined, compared: ReadonlySet<string>): string[] {
  // A pseudo parameter is resolved by the evaluator itself, never by these values: it is undecided here.
  if (name.startsWith("AWS::")) throw new CfnError(`pseudo parameter ${name}`);
  if (parameter === undefined) throw new CfnError(`unknown reference ${name}`);
  if (/List/.test(String(parameter.Type))) throw new CfnError(`list parameter ${name}`);
  // One value outside every literal it is compared with, whatever those literals are.
  let other = "wd-other";
  for (let n = 0; compared.has(other) || other === parameter.Default; n++) other = `wd-other-${n}`;
  const strings = new Set<string>(["", other, ...compared]);
  if (typeof parameter?.Default === "string") strings.add(parameter.Default);
  if (Array.isArray(parameter?.AllowedValues))
    for (const v of parameter.AllowedValues) if (typeof v === "string") strings.add(v);
  return [...strings];
}

const memo = new WeakMap<CfnObject, Map<string, boolean>>();

/**
 * Whether some parameter values give every `assigned` condition its value and make `when` (the resource's own
 * Condition) true while every Rule of the template that applies holds.
 */
export function assignmentReachable(
  template: CfnObject,
  assigned: Readonly<Record<string, boolean>>,
  when?: string,
): boolean {
  const key = JSON.stringify([Object.entries(assigned).sort(), when ?? null]);
  const seen = memo.get(template) ?? new Map<string, boolean>();
  memo.set(template, seen);
  const known = seen.get(key);
  if (known !== undefined) return known;
  let answer = true;
  try {
    answer = search(template, assigned, when);
  } catch (error) {
    if (!(error instanceof CfnError)) throw error;
  }
  seen.set(key, answer);
  return answer;
}

function search(template: CfnObject, assigned: Readonly<Record<string, boolean>>, when?: string): boolean {
  const defs = isObj(template.Conditions) ? template.Conditions : {};
  const rules = Object.values(isObj(template.Rules) ? template.Rules : {}).filter(isObj);
  const wanted: Record<string, boolean> = { ...assigned, ...(when === undefined ? {} : { [when]: true }) };
  const synthetic: CfnObject = {};
  const checks: { applies: string; asserts: string[] }[] = [];
  rules.forEach((rule, n) => {
    const applies = `wd-rule-${n}`;
    synthetic[applies] = (rule.RuleCondition ?? { "Fn::Equals": ["a", "a"] }) as CfnValue;
    const asserts = (Array.isArray(rule.Assertions) ? rule.Assertions : []).filter(isObj).map((a, k) => {
      const name = `wd-rule-${n}-${k}`;
      synthetic[name] = (a.Assert ?? null) as CfnValue;
      return name;
    });
    checks.push({ applies, asserts });
  });
  const needed = new Set<string>(Object.keys(wanted));
  for (const name of Object.keys(wanted)) namedConditions((defs[name] ?? null) as CfnValue, defs, needed);
  for (const value of Object.values(synthetic)) namedConditions(value, defs, needed);
  const conditions: CfnObject = { ...synthetic };
  for (const name of needed) {
    if (defs[name] === undefined) throw new CfnError(`unknown condition ${name}`);
    conditions[name] = defs[name] as CfnValue;
  }
  const scope: CfnObject = {
    Conditions: conditions,
    ...(isObj(template.Mappings) ? { Mappings: template.Mappings } : {}),
  };
  const reads = (name: string) => conditionReads(scope, name);
  // The parameters the assignment reads, and every rule that shares one with them, transitively: a rule over other
  // parameters is met by its own values whatever the assignment is.
  const vars = new Set<string>(Object.keys(wanted).flatMap((n) => [...reads(n).refs]));
  const applied = new Set<number>();
  for (let grew = true; grew; ) {
    grew = false;
    checks.forEach((check, n) => {
      if (applied.has(n)) return;
      const refs = [check.applies, ...check.asserts].flatMap((c) => [...reads(c).refs]);
      if (!refs.some((r) => vars.has(r))) return;
      applied.add(n);
      for (const r of refs) vars.add(r);
      grew = true;
    });
  }
  const compared = new Map<string, Set<string>>();
  const otherwise = new Set<string>();
  const relevant = new Set<string>(Object.keys(wanted));
  for (const n of applied) {
    const check = checks[n] as (typeof checks)[number];
    for (const c of [check.applies, ...check.asserts]) relevant.add(c);
  }
  for (const name of [...relevant]) namedConditions((conditions[name] ?? null) as CfnValue, conditions, relevant);
  for (const name of relevant) comparisons((conditions[name] ?? null) as CfnValue, compared, otherwise);
  if ([...vars].some((name) => otherwise.has(name) || name.startsWith("AWS::")) || otherwise.has("Fn::Sub"))
    return true;
  const parameters = isObj(template.Parameters) ? template.Parameters : {};
  const names = [...vars].sort();
  const choices = names.map((name) =>
    candidates(name, parameters[name] as CfnObject | undefined, compared.get(name) ?? new Set()),
  );
  if (choices.reduce((n, c) => n * c.length, 1) > MAX_CASES) return true;
  const only: CfnObject = {
    ...scope,
    Conditions: Object.fromEntries([...relevant].map((name) => [name, conditions[name] as CfnValue])),
  };
  const refs: Record<string, string> = {};
  const tryFrom = (i: number): boolean => {
    if (i === names.length) {
      const held = evaluateConditions(only, { refs: refs as never, getAtts: {} });
      if (Object.entries(wanted).some(([name, value]) => held[name] !== value)) return false;
      return [...applied].every((n) => {
        const check = checks[n] as (typeof checks)[number];
        return !held[check.applies] || check.asserts.every((a) => held[a]);
      });
    }
    for (const value of choices[i] as string[]) {
      refs[names[i] as string] = value;
      if (tryFrom(i + 1)) return true;
    }
    return false;
  };
  return tryFrom(0);
}
