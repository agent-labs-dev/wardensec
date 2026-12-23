import { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST } from "../model/recovery-words.js";
import type { AssuranceRow } from "./assurance.js";

// Preserve the stored facts and the selected action. Both readers use the current recovery instructions.
export function displayAssuranceRow(row: AssuranceRow): AssuranceRow {
  if (row.id !== "keys" || !row.step_up?.text.startsWith("Add a spare passkey")) return row;
  return {
    ...row,
    step_up: { ...row.step_up, text: `${ADD_SPARE_PASSKEY} ${ALL_KEEPER_KEYS_LOST}` },
  };
}
