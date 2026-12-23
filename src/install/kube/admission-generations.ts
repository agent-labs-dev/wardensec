import { isObject, type KubeObject } from "./address.js";

export interface ImageGeneration {
  sha256: string;
  image: string;
}

const digest = /^[0-9a-f]{64}$/;
const image = /^[a-z0-9.-]+(:[0-9]+)?\/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$/;
export const admissionAccounts = ["wardensec", "wardensec-console", "wardensec-egress"] as const;

// Read the signed JSON constant from the outer singleton CEL comprehension. All its
// occurrences must agree. The rest of the validation remains part of the signed render.
type Literal = "wdGenerations" | "wdConsoleTargetPrefix";

function literalRules(spec: unknown, name: Literal) {
  if (!isObject(spec) || Object.hasOwn(spec, "variables") || !Array.isArray(spec.validations)) return [];
  const end = "].all(" + name + ",";
  return spec.validations.flatMap((rule: unknown) => {
    if (!isObject(rule) || typeof rule.expression !== "string" || !rule.expression.startsWith("[")) return [];
    const index = rule.expression.indexOf(end);
    if (index < 0) return [];
    return [{ rule, literal: rule.expression.slice(1, index), tail: rule.expression.slice(index) }];
  });
}

export function admissionLiteral(spec: unknown, name: Literal): unknown {
  const rules = literalRules(spec, name);
  const first = rules[0];
  if (!first || rules.some((r) => r.literal !== first.literal)) return null;
  try {
    return JSON.parse(first.literal);
  } catch {
    return null;
  }
}

export function setGenerationLiteral(spec: unknown, value: unknown): void {
  if (admissionLiteral(spec, "wdGenerations") === null) throw new Error("release lacks generation selection");
  for (const { rule, tail } of literalRules(spec, "wdGenerations"))
    rule.expression = "[" + JSON.stringify(value) + tail;
}

type GenerationRow = Record<(typeof admissionAccounts)[number], [string]>;
function generationTable(spec: unknown): Record<string, GenerationRow> | null {
  const table = admissionLiteral(spec, "wdGenerations");
  if (!isObject(table) || Object.keys(table).length < 1 || Object.keys(table).length > 2) return null;
  for (const [sha, row] of Object.entries(table)) {
    if (!digest.test(sha) || !isObject(row) || Object.keys(row).length !== admissionAccounts.length) return null;
    for (const sa of admissionAccounts) {
      const pins = row[sa];
      if (!Array.isArray(pins) || pins.length !== 1 || typeof pins[0] !== "string" || !image.test(pins[0])) return null;
    }
  }
  return table as Record<string, GenerationRow>;
}

export function declaredImages(spec: unknown): Record<string, string[]> | null {
  const table = generationTable(spec);
  if (!table) return null;
  return Object.fromEntries(
    admissionAccounts.map((sa) => [sa, [...new Set(Object.values(table).flatMap((row) => row[sa]))].sort()]),
  );
}

export function declaresPolicyVariables(o: KubeObject): boolean {
  return o.kind === "ValidatingAdmissionPolicy" && isObject(o.spec) && Object.hasOwn(o.spec, "variables");
}

/** Include only the independently verified predecessor in the target release's immutable CEL table. */
export function listOutgoingGeneration(object: KubeObject, previous?: ImageGeneration): KubeObject {
  if (declaresPolicyVariables(object)) throw new Error("the release declares unsupported admission policy variables");
  if (
    !previous ||
    object.kind !== "ValidatingAdmissionPolicy" ||
    !isObject(object.metadata) ||
    !["wardensec-images", "wardensec-guard", "wardensec-namespace"].includes(String(object.metadata.name))
  )
    return object;
  if (!digest.test(previous.sha256) || !image.test(previous.image)) throw new Error("invalid outgoing generation");
  const copy = structuredClone(object);
  if (object.metadata.name === "wardensec-namespace") {
    const list = admissionLiteral(copy.spec, "wdGenerations");
    if (!Array.isArray(list) || list.length !== 1 || !digest.test(list[0]) || list[0] === previous.sha256)
      throw new Error("invalid namespace generation list");
    setGenerationLiteral(copy.spec, [list[0], previous.sha256].sort());
  } else {
    const table = generationTable(copy.spec);
    if (!table || Object.keys(table).length !== 1 || Object.hasOwn(table, previous.sha256))
      throw new Error("invalid release generation table");
    table[previous.sha256] = {
      wardensec: [previous.image],
      "wardensec-console": [previous.image],
      "wardensec-egress": [previous.image],
    };
    setGenerationLiteral(copy.spec, Object.fromEntries(Object.entries(table).sort(([a], [b]) => (a < b ? -1 : 1))));
  }
  return copy;
}

/** Effective admission for the three service accounts, as selected by the namespace. */
export function selectedImages(spec: unknown, annotations: unknown): Record<string, string[]> | null {
  const table = generationTable(spec);
  if (!table || !isObject(annotations)) return null;
  const current = annotations["wardensec.ai/current-generation"];
  const leaving = annotations["wardensec.ai/leaving-generation"];
  const scanner = annotations["wardensec.ai/scanner-generation"];
  if (
    typeof current !== "string" ||
    !Object.hasOwn(table, current) ||
    typeof leaving !== "string" ||
    (leaving !== "" && (leaving === current || !Object.hasOwn(table, leaving))) ||
    typeof scanner !== "string" ||
    !(scanner === "closed" || scanner === current || (leaving !== "" && scanner === leaving))
  )
    return null;
  const out: Record<string, string[]> = {};
  for (const sa of admissionAccounts) {
    const states =
      sa === "wardensec" ? (scanner === "closed" ? [] : [scanner]) : leaving ? [current, leaving] : [current];
    out[sa] = [];
    for (const state of states) {
      const row = table[state];
      if (!row) return null;
      const pin = row[sa][0];
      if (!out[sa].includes(pin)) out[sa].push(pin);
    }
  }
  return out;
}

export function policyChecked(live: KubeObject): boolean {
  if (live.kind !== "ValidatingAdmissionPolicy") return true;
  const { metadata, status } = live;
  if (
    declaresPolicyVariables(live) ||
    !isObject(metadata) ||
    !Number.isSafeInteger(metadata.generation) ||
    !isObject(status) ||
    status.observedGeneration !== metadata.generation ||
    !isObject(status.typeChecking)
  )
    return false;
  const warnings = status.typeChecking.expressionWarnings;
  return (
    (warnings === undefined || (Array.isArray(warnings) && warnings.length === 0)) &&
    (status.conditions === undefined || (Array.isArray(status.conditions) && status.conditions.length === 0))
  );
}
