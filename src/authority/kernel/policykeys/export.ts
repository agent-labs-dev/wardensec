// The export area: what leaves for another sink. Off by default: no targets.
//
// Adding a target to the `files` sink is `loud`: the analyst role already reads the spool. A target to Security Hub
// or EventBridge is `access`, because it makes findings readable by someone new. A target that carries estate text
// escaped (`text_mode: escaped`) is `root`, and ends within 24 hours. Removing a target is `quiet`, with an expiry of
// at most 365 days: a thief who holds one key would cut the SIEM feed first. Narrowing a target is a remove and an add.
//
// Narrowing an `export.*` row needs no license, so the license is never a lever over what leaves the estate.
//
// This file imports only sibling kernel files.

import { FORWARDING_SENTENCE, OBS_QUIET } from "./observe.js";
import { and, arr, bounded, cls, obj, oneOf, type PolicyRowSpec, type RowVerdict, type Transition } from "./row.js";

const DAY_S = 86_400;

export const EXPORT_IDS: readonly string[] = Object.freeze(
  Array.from({ length: 16 }, (_, i) => `x-${String(i + 1).padStart(2, "0")}`),
);
export const EXPORT_SINKS = Object.freeze(["files", "securityhub", "eventbridge"] as const);
export const EXPORT_FORMATS = Object.freeze(["ocsf", "asff", "csv", "jsonl"] as const);
export const EXPORT_CONTENT = Object.freeze(["findings", "transitions", "runs", "health", "defend"] as const);
export const EXPORT_TEXT_MODES = Object.freeze(["ids_only", "escaped"] as const);
const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

export const EXPORT_TARGET = and(
  obj({
    id: oneOf(...EXPORT_IDS),
    sink: oneOf(...EXPORT_SINKS),
    formats: arr(oneOf(...EXPORT_FORMATS), EXPORT_FORMATS.length),
    content: arr(oneOf(...EXPORT_CONTENT), EXPORT_CONTENT.length),
    min_severity: oneOf(...SEVERITIES),
    text_mode: oneOf(...EXPORT_TEXT_MODES),
  }),
  (item) =>
    Array.isArray(item.formats) && item.formats.length > 0 && Array.isArray(item.content) && item.content.length > 0,
);

function classifyTarget(t: Transition): RowVerdict {
  if (t.op === "remove") return bounded("quiet", OBS_QUIET);
  const item = t.item as { readonly sink?: unknown; readonly text_mode?: unknown };
  if (item.text_mode === "escaped") return bounded("root", { required: true, max_s: DAY_S });
  return item.sink === "files" ? cls("loud") : cls("access");
}

export const EXPORT_ROWS: readonly PolicyRowSpec[] = [
  {
    key: "export.targets",
    shape: "list",
    check: EXPORT_TARGET,
    max_items: EXPORT_IDS.length,
    unique_by: "id",
    license_exempt_narrowing: true,
    classify: classifyTarget,
    word_by: "sink",
    words: {
      "loud:files": "This writes an export as files to the spool bucket, which the analyst role already reads.",
      "access:securityhub": `This sends findings to Security Hub in the hub account. Every import also raises an event on the hub's default bus, which existing rules may forward, and the Security Hub administrator account sees the findings. ${FORWARDING_SENTENCE}`,
      "access:eventbridge": `This sends events to an EventBridge bus, where your own rules may send them anywhere. ${FORWARDING_SENTENCE}`,
      root: `This lets environment text such as names and tags leave in an export, escaped, for at most 24 hours. ${FORWARDING_SENTENCE}`,
      quiet: "This stops an export. It comes back by itself when this ends.",
    },
  },
];
