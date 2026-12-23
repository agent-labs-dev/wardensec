import { createHash } from "node:crypto";

const MARKER = "withheld-sha256:";
export const isWithheldId = (value: string): boolean => /^withheld-sha256:[a-f0-9]{64}$/.test(value);

const queryAddress = /\b[a-z][a-z0-9+.-]*:\/\/[^#\s]*\?/i;
export const isStoredPhysicalId = (id: string): boolean =>
  id.length <= 1024 && !queryAddress.test(id) && (!id.startsWith(MARKER) || isWithheldId(id));

/** Normalize a wire ID once. Reserve the marker so a literal ID cannot impersonate a withheld one. */
export function physicalId(value: string): string {
  if (!value.startsWith(MARKER) && isStoredPhysicalId(value)) return value;
  return MARKER + createHash("sha256").update(value).digest("hex");
}
