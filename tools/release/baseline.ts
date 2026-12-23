import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { verifyDelegation } from "../../src/advisories/delegation.js";
import { BOUNDS, Manifest as ManifestSchema } from "../../src/advisories/format.js";
import { fileMatches } from "../../src/advisories/verify.js";
import { BASELINE_DELEGATION, BASELINE_MANIFEST, BASELINE_SHARDS, baselineShardName } from "../../src/release/files.js";
import type { RootState } from "../../src/release/root.js";
import {
  ADVISORIES_DIR,
  DELEGATION_FILE,
  MANIFEST_FILE,
  MIN_DELEGATION_RUNWAY_MS,
  parseReadmeRow,
  shardFileName,
} from "./advisory-snapshot-shared.js";

// The advisory baseline in a checkout: data/advisories/ as tools/refresh-advisories.ts wrote it, checked the way a
// release is built from it. Absent is fine (no snapshot has been taken: a release lists none and the scanner's baseline
// is absent, which its record says).

export const baselineDir = (root: string): string => join(root, "data", ADVISORIES_DIR);

const read = (dir: string, name: string): Buffer | null =>
  existsSync(join(dir, name)) ? readFileSync(join(dir, name)) : null;

/** Everything wrong with the baseline in `dir`, sorted by check; empty when there is none or it is sound. */
export function baselineIssues(dir: string, rootOf: () => RootState, buildAt: Date, readmePath?: string): string[] {
  const out: string[] = [];
  const manifestBytes = read(dir, MANIFEST_FILE);
  const delegation = read(dir, DELEGATION_FILE);
  if (
    manifestBytes === null &&
    delegation === null &&
    !BASELINE_SHARDS.some((s) => existsSync(join(dir, shardFileName(s))))
  ) {
    if (readmePath !== undefined && parseReadmeRow(readFileSync(readmePath, "utf8")) !== null) {
      out.push("data/README.md holds a row for a baseline that is not there");
    }
    return out;
  }
  if (manifestBytes === null) return ["the manifest is missing"];
  if (delegation === null) return ["the delegation is missing"];
  let raw: unknown;
  try {
    raw = JSON.parse(manifestBytes.toString("latin1"));
  } catch {
    return ["the manifest is not JSON"];
  }
  const parsed = ManifestSchema.safeParse(raw);
  if (!parsed.success) return ["the manifest does not read"];
  const manifest = parsed.data;
  const planned = new Set<string>(BASELINE_SHARDS);
  for (const s of manifest.shards) if (!planned.has(s.name)) out.push(`shard ${s.name} is not in the plan`);
  for (const s of BASELINE_SHARDS) {
    const line = manifest.shards.find((x) => x.name === s);
    if (line === undefined) {
      out.push(`shard ${s} is not in the manifest`);
      continue;
    }
    const bytes = read(dir, shardFileName(s));
    if (bytes === null) out.push(`shard ${s} is missing`);
    else if (bytes.length > BOUNDS.shard || !fileMatches("shard", bytes, line).ok)
      out.push(`shard ${s} does not match the manifest`);
  }
  const d = verifyDelegation(delegation, rootOf(), null);
  if (!d.ok) out.push(`the delegation does not verify (${d.check})`);
  else if (Date.parse(d.delegation.notAfter) - buildAt.getTime() < MIN_DELEGATION_RUNWAY_MS) {
    out.push(`the delegation lapses ${d.delegation.notAfter}, within 7 days of the build`);
  }
  if (readmePath !== undefined) {
    const row = parseReadmeRow(readFileSync(readmePath, "utf8"));
    if (row === null) out.push("data/README.md holds no row for the baseline");
    else {
      const sum = (f: (s: (typeof manifest.shards)[number]) => number) => manifest.shards.reduce((n, s) => n + f(s), 0);
      if (row.serial !== manifest.serial) out.push("README: serial differs from the manifest");
      if (row.issued !== manifest.issued) out.push("README: issued differs from the manifest");
      if (row.records !== sum((s) => s.records)) out.push("README: record count differs from the manifest");
      if (row.bytes !== sum((s) => s.bytes)) out.push("README: shard bytes differ from the manifest");
      if (d.ok && row.delegation_serial !== d.delegation.serial)
        out.push("README: delegation serial differs from the file");
      if (d.ok && row.delegation_not_after !== d.delegation.notAfter)
        out.push("README: delegation not_after differs from the file");
      if (row.sha256 !== sha(manifestBytes)) out.push("README: manifest sha256 differs from the file");
    }
  }
  return out.sort();
}

const sha = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

/**
 * The release files the baseline gives a tree, by their flat release names, or null when the checkout holds none. Any
 * issue refuses the build, naming each.
 */
export function baselineTreeFiles(dir: string, rootOf: () => RootState, buildAt: Date): Map<string, Buffer> | null {
  const issues = baselineIssues(dir, rootOf, buildAt);
  if (issues.length > 0) throw new Error(`data/advisories: ${issues.join("; ")}`);
  const manifest = read(dir, MANIFEST_FILE);
  if (manifest === null) return null;
  const files = new Map<string, Buffer>();
  files.set(BASELINE_MANIFEST, manifest);
  files.set(BASELINE_DELEGATION, read(dir, DELEGATION_FILE) as Buffer);
  for (const s of BASELINE_SHARDS) files.set(baselineShardName(s), read(dir, shardFileName(s)) as Buffer);
  return files;
}
