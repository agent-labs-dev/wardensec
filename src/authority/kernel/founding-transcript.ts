import { readBody } from "./body.js";
import { canon } from "./canon.js";
import { sha256, utf8 } from "./intrinsics.js";
import type { AuthorityRecord } from "./record.js";

export const FOUNDING_DOMAIN = "wardensec.founding.v1\n";

/** Rebuild the public transcript from either the creation response or the opened position-zero record. */
export function foundingTranscript(record: AuthorityRecord): { digest: string; confirmation: unknown } | null {
  const read = readBody(record.body_c14n);
  if (!read.ok || read.header.kind !== "genesis") return null;
  const setup = read.body.setup;
  if (!setup || typeof setup !== "object" || !("commitment" in setup) || typeof setup.commitment !== "string")
    return null;
  const body = canon({ ...read.body, setup: { commitment: setup.commitment } });
  const bytes = utf8(FOUNDING_DOMAIN + canon({ v: record.v, body_c14n: body, ceremonies: record.ceremonies ?? [] }));
  return {
    digest: Array.from(sha256(bytes), (b) => b.toString(16).padStart(2, "0")).join(""),
    confirmation: setup.confirmed,
  };
}
