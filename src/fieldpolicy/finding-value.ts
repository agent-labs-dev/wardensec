import { AsyncLocalStorage } from "node:async_hooks";
import { CREDENTIAL_DETECTOR_IDS, detect } from "./detectors.js";

declare const admitted: unique symbol;
export type AdmittedText = string & { readonly [admitted]: true };

export type WithheldReason = "secret" | "instruction" | "literal";
export type WithheldValue = `wd-withheld-${WithheldReason}-${string}-0`;
const marker = /^wd([-_])withheld\1(secret|instruction|literal)\1[a-p]{32}\1[0]$/;
type Hasher = (text: string) => string;
const hashers = new AsyncLocalStorage<Hasher>();

export function withFindingHasher<T>(hash: Hasher, work: () => T): T {
  return hashers.run(hash, work);
}

export function markerReason(value: string): WithheldReason | undefined {
  return marker.exec(value)?.[2] as WithheldReason | undefined;
}

export function withholdingReason(value: string, field?: string): WithheldReason | undefined {
  if (marker.test(value)) return "literal";
  const hit = detect(value, field === undefined ? {} : { hint: field });
  if (hit?.detector === "instruction_bait") return "instruction";
  if (hit !== undefined && CREDENTIAL_DETECTOR_IDS.has(hit.detector)) return "secret";
  return undefined;
}

// The marker fits a finding fact, field path, cluster name and signed class token. Hash the
// entire input in its own domain so distinct withheld values remain distinct class members.
export function admitValue(value: string, field?: string, keyed = hashers.getStore()): AdmittedText {
  const reason = withholdingReason(value, field);
  if (reason === undefined) return value as AdmittedText;
  if (keyed === undefined) throw new Error("Finding admission needs the install fingerprint key");
  const hash = keyed(`finding-value\0${JSON.stringify(value)}`);
  if (!/^[0-9a-f]{32}$/.test(hash)) throw new Error("Invalid finding commitment");
  // A region permits only letters between its hyphens. Encode every nibble, including leading zeros.
  const letters = Array.from(hash, (digit) => String.fromCharCode(97 + Number.parseInt(digit, 16))).join("");
  const out: WithheldValue = `wd-withheld-${reason}-${letters}-0`;
  return out as AdmittedText;
}

export function sameScope(raw: string | undefined, stored: string | undefined): boolean {
  if (stored === undefined || raw === undefined || markerReason(stored) === undefined) return raw === stored;
  return admitValue(raw) === stored;
}
