import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import licenceKeys from "../../src/authority/kernel/data/license-keys.json" with { type: "json" };
import * as timings from "../../src/authority/kernel/release-timings.js";
import { RELEASE_ORIGIN } from "../../src/awslite/publication-origin.js";
import { PROFILE_FILE } from "../../src/release/files.js";
import { BUILT_IN_ROOT_SHA256 } from "../../src/release/root-pin.js";

const hash = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
export const SHIPPED_PROFILE = Buffer.from(
  `${JSON.stringify({
    version: 1,
    kind: "shipped",
    origin: RELEASE_ORIGIN,
    root_sha256: BUILT_IN_ROOT_SHA256,
    licence_keys_sha256: hash(JSON.stringify(licenceKeys)),
    timings: { ...timings },
  })}\n`,
);
export const SHIPPED_PROFILE_SHA256 = hash(SHIPPED_PROFILE);

export function assertShippedProfile(out: string): void {
  const got = createHash("sha256")
    .update(readFileSync(join(out, PROFILE_FILE)))
    .digest("hex");
  if (got !== SHIPPED_PROFILE_SHA256) throw new Error("Production release requires the shipped build profile digest");
}
