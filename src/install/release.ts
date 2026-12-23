import { z } from "zod";
import { addIssue, IsoDateTime, Region, Sha256Hex } from "../model/primitives.js";
import { RELEASE_FILES, RELEASE_PATTERN, type ReleaseFile, S3_OBJECT_VERSION_PATTERN } from "./contract.js";

// release.json: what one release published under releases/<Release>/, built from a tag on protected main.

export const RELEASE_MANIFEST_FILES: readonly ReleaseFile[] = RELEASE_FILES.filter(
  (f) => f !== "release.json" && f !== "SHA256SUMS",
);

export const ReleaseFileEntry = z.strictObject({
  sha256: Sha256Hex,
  bytes: z.number().int().positive().max(1_073_741_824),
  s3_version_id: z.string().regex(S3_OBJECT_VERSION_PATTERN, "expected an S3 object version id").nullable(),
});
export type ReleaseFileEntry = z.infer<typeof ReleaseFileEntry>;

export const ReleaseManifest = z
  .strictObject({
    v: z.literal(1),
    release: z.string().regex(RELEASE_PATTERN, "expected a release name"),
    commit: z.string().regex(/^[0-9a-f]{40}$/, "expected a full git commit sha"),
    created: IsoDateTime,
    region: Region,
    files: z.record(z.string(), ReleaseFileEntry),
    // The capability manifest's own hash (src/model/capabilities.ts), which launch links carry as ReviewedCapabilities.
    capabilities_sha256: Sha256Hex,
  })
  .check((ctx) => {
    const names = Object.keys(ctx.value.files);
    for (const name of names) {
      if (!RELEASE_MANIFEST_FILES.includes(name as ReleaseFile)) {
        addIssue(ctx, ["files", name], `${name} is not a file release.json lists`);
      }
    }
    for (const name of RELEASE_MANIFEST_FILES) {
      if (!names.includes(name)) addIssue(ctx, ["files"], `release.json does not list ${name}`);
    }
  });
export type ReleaseManifest = z.infer<typeof ReleaseManifest>;
