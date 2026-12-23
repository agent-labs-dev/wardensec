import type { AssuranceRow } from "./assurance.js";

// Old records with no evidence either way stay unread. Only a successful lookup can establish absence.
export const uncheckedRow = (r: Pick<AssuranceRow, "id" | "value" | "unread">): boolean =>
  r.id === "defend_code" && r.unread === true && r.value === "no_baseline";
