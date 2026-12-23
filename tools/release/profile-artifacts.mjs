import { writeFileSync } from "node:fs";

// The artifact stage receives only generated data from the verified rig build entry.
export function writeProfileArtifacts(encoded, app = "/app") {
  const files = JSON.parse(Buffer.from(encoded, "base64").toString("utf8"));
  for (const path of [
    "release/data/root-1.js",
    "release/root-pin.js",
    "awslite/build-kind.js",
    "awslite/publication-origin.js",
    "authority/kernel/data/license-keys.json",
    "authority/kernel/release-timings.js",
  ]) {
    if (typeof files[path] !== "string") throw new Error("Incomplete profile artifact input");
    for (const root of [`${app}/dist`, `${app}/setup-dist`]) writeFileSync(`${root}/${path}`, files[path]);
  }
}

const encoded = process.env.WD_BUILD_PROFILE;
if (encoded) writeProfileArtifacts(encoded);
