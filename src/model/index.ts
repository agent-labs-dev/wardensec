// Shared data model. Every module imports from here and never redefines a schema.
export * from "./aggregates.js";
export * from "./change.js";
export * from "./checkpoint.js";
export * from "./config.js";
export * from "./control.js";
export * from "./decision.js";
export * from "./errors.js";
export * from "./event.js";
export * from "./evidence.js";
export * from "./exit.js";
export * from "./finding.js";
export * from "./group.js";
export * from "./guardduty.js";
export * from "./knowledge.js";
export * from "./ledger.js";
export * from "./manifest.js";
export * from "./primitives.js";
export * from "./profile.js";
export * from "./receipt.js";
export * from "./resolved.js";
export * from "./rule-summary.js";
export * from "./run-request.js";
export * from "./suppression.js";

export const AREA_INDEX = {
  area: "The shared data model: every schema, defined once.",
  short: "Shared data model",
} as const;
