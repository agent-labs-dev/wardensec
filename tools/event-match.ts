// The EventBridge matchers the templates' rules use: literal lists, prefix, suffix (either also as equals-ignore-case),
// wildcard, exists, anything-but (a scalar, a list of scalars, or a prefix or suffix), and $or. An event field that is an array matches when any element
// does; a pattern object over an array of objects is modelled for one leaf only, because EventBridge flattens arrays of
// objects and a pattern naming two leaves there could match them in different elements. An empty array of objects holds
// no leaf, so it reads as an absent field. Anything else throws, so a rule that grows a matcher this does not model
// fails its test rather than passing unread.
// https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html

export type EventPattern = { [k: string]: unknown };

const isScalar = (v: unknown): boolean => v === null || typeof v !== "object";

function wildcard(arg: string, have: string): boolean {
  const body = arg
    .split("*")
    .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${body}$`).test(have);
}

/** prefix, suffix and wildcard on one string; null for an operator these do not cover. */
function stringOp(op: string, arg: unknown, have: unknown): boolean | null {
  if (op !== "prefix" && op !== "suffix" && op !== "wildcard") return null;
  const blind = op !== "wildcard" && !isScalar(arg) && Object.keys(arg as object).join() === "equals-ignore-case";
  const text = blind ? (arg as Record<string, unknown>)["equals-ignore-case"] : arg;
  if (typeof text !== "string") throw new Error(`the matcher ${op} takes a string`);
  if (typeof have !== "string") return false;
  const [h, t] = blind ? [have.toLowerCase(), text.toLowerCase()] : [have, text];
  if (op === "prefix") return h.startsWith(t);
  if (op === "suffix") return h.endsWith(t);
  return wildcard(text, have);
}

function anythingBut(arg: unknown, have: unknown): boolean {
  if (!isScalar(have)) return false;
  if (Array.isArray(arg)) {
    if (!arg.every(isScalar)) throw new Error("the matcher anything-but takes scalars in a list");
    return !arg.includes(have);
  }
  if (isScalar(arg)) return have !== arg;
  const [op, inner] = Object.entries(arg as object)[0] as [string, unknown];
  const hit = typeof inner === "string" ? stringOp(op, inner, have) : null;
  if (hit === null || op === "wildcard") throw new Error(`the matcher anything-but ${op} is not modeled`);
  return typeof have === "string" && !hit;
}

function matchOne(want: unknown, have: unknown): boolean {
  if (isScalar(want)) return isScalar(have) && have === want;
  const [op, arg] = Object.entries(want as object)[0] as [string, unknown];
  if (op === "anything-but") return anythingBut(arg, have);
  const hit = stringOp(op, arg, have);
  if (hit === null) throw new Error(`the matcher ${op} is not modeled`);
  return hit;
}

function matchValue(want: unknown, have: unknown, present: boolean): boolean {
  if (!isScalar(want) && Object.hasOwn(want as object, "exists"))
    return present === (want as { exists: unknown }).exists;
  if (!present) return false;
  return Array.isArray(have) ? have.some((h) => matchOne(want, h)) : matchOne(want, have);
}

/** Whether an event matches a pattern, as EventBridge would answer for the operators above. */
export function matchesEvent(pattern: EventPattern, event: unknown): boolean {
  for (const [k, want] of Object.entries(pattern)) {
    if (k === "$or") {
      if (!(want as EventPattern[]).some((alt) => matchesEvent(alt, event))) return false;
      continue;
    }
    const obj = (event ?? {}) as Record<string, unknown>;
    const present = Object.hasOwn(obj, k);
    if (Array.isArray(want)) {
      if (!want.some((w) => matchValue(w, obj[k], present))) return false;
      continue;
    }
    const inner = present ? obj[k] : {};
    if (Array.isArray(inner)) {
      if (Object.keys(want as object).length !== 1) throw new Error(`a pattern over the array ${k} names one leaf`);
      const ok =
        inner.length === 0
          ? matchesEvent(want as EventPattern, {})
          : inner.some((el) => matchesEvent(want as EventPattern, el));
      if (!ok) return false;
    } else if (!matchesEvent(want as EventPattern, inner)) return false;
  }
  return true;
}

/** One `$.a.b` path of an input transformer read from an event; undefined when the path is not there. */
function pathValue(event: unknown, path: string): unknown {
  if (!path.startsWith("$.")) throw new Error(`the input path ${path} is not modeled`);
  let at: unknown = event;
  for (const part of path.slice(2).split(".")) {
    if (typeof at !== "object" || at === null || Array.isArray(at) || !Object.hasOwn(at, part)) return undefined;
    at = (at as Record<string, unknown>)[part];
  }
  return at;
}

export interface InputTransformer {
  readonly InputPathsMap: Readonly<Record<string, string>>;
  readonly InputTemplate: string;
}

/**
 * The text an input transformer whose template is one quoted string sends for an event. A path the event lacks
 * creates no variable (https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html), so
 * its placeholder is rendered empty here; the rules' words are written to read correctly either way.
 */
export function renderInput(t: InputTransformer, event: unknown): string {
  const raw = t.InputTemplate.trim();
  if (!raw.startsWith('"') || !raw.endsWith('"')) throw new Error("only a quoted string template is modeled");
  const text = raw.replace(/<([A-Za-z0-9_.-]+)>/g, (_, name: string) => {
    const path = t.InputPathsMap[name];
    if (path === undefined) throw new Error(`the template names <${name}>, which the paths do not define`);
    const v = pathValue(event, path);
    return v === undefined || v === null ? "" : typeof v === "string" ? v : JSON.stringify(v);
  });
  return JSON.parse(text) as string;
}
