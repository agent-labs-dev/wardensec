import { createHash } from "node:crypto";
import type { Sha256Hex } from "../model/primitives.js";

// Hex for the objects list, base64 for the ChecksumSHA256 header.
export function sha256Of(bytes: Uint8Array): { hex: Sha256Hex; b64: string } {
  const digest = createHash("sha256").update(bytes).digest();
  return { hex: digest.toString("hex"), b64: digest.toString("base64") };
}

// A full-object ChecksumSHA256 to hex; a composite ("<b64>-<parts>") or other shape is null and never matches.
export function checksumHex(b64: string | undefined): Sha256Hex | null {
  if (b64 === undefined || !/^[A-Za-z0-9+/]{43}=$/.test(b64)) return null;
  return Buffer.from(b64, "base64").toString("hex");
}
