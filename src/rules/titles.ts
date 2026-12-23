import { RULES } from "./index.js";
import { LEGEND_TEXTS } from "./legend.js";
import { SELF_CODES } from "./selfcodes.js";

// The static title vocabulary: a model payload string is a handle, an id, a token, a time bucket or one of these. Built
// from the rule registry so a title a rule never declared cannot reach a model; the fact legend's sentences
// (rules/legend.ts) are static in the same sense and admitted the same way.
export const RULE_TITLES: ReadonlySet<string> = new Set([
  ...RULES.flatMap((r) => [r.title, ...(r.titles ?? [])]),
  ...Object.values(SELF_CODES).map((s) => s.title),
  ...LEGEND_TEXTS,
]);
