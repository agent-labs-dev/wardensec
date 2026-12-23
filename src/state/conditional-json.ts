import { randomBytes } from "node:crypto";

/** The bytes jsonWriteVersion adds: a writer sizing an object against its reader's limit counts them. */
export const JSON_WRITE_VERSION_BYTES = 128;

/** Metadata is outside the ETag. Distinguish writes even when only the metadata changes. */
export function jsonWriteVersion(bytes: Uint8Array): Uint8Array {
  const suffix = Buffer.alloc(JSON_WRITE_VERSION_BYTES);
  for (const [index, value] of randomBytes(suffix.length / 8).entries()) {
    for (let bit = 0; bit < 8; bit++) suffix[index * 8 + bit] = value & (1 << bit) ? 0x09 : 0x20;
  }
  return Buffer.concat([bytes, suffix]);
}
