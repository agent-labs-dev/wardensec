import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import type { UpgradeStatus } from "./upgrade.js";

// H14's estate binding. Only a post-genesis status with a
// binding adoption is recorded; before genesis there is no adopted release and the bootstrap tree runs the installer's
// choice.

export const ADOPTED_FILE = "adopted";
export const ADOPTED_HEADER = "wardensec-adopted 1";

const RELEASE_NAME = /^v[0-9]+\.[0-9]+\.[0-9]+[0-9a-z.-]{0,30}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export interface AdoptedIo {
  mkdir(dir: string): void;
  write(file: string, text: string): void;
  rename(from: string, to: string): void;
}

export const nodeAdoptedIo = (): AdoptedIo => ({
  mkdir: (dir) => void mkdirSync(dir, { recursive: true, mode: 0o700 }),
  write: (file, text) => writeFileSync(file, text, { encoding: "utf8", mode: 0o600 }),
  rename: (from, to) => renameSync(from, to),
});

/** The record's text, or null when the status names no binding adoption this can record. */
export function adoptedRecord(status: UpgradeStatus, now_ms: number): { install: string; text: string } | null {
  const install = status.install_id ?? "";
  const a = status.adopted;
  if (status.mode !== "post_genesis" || a === null || !INSTALL_ID_PATTERN.test(install)) return null;
  if (!RELEASE_NAME.test(a.version) || a.version.includes("..") || !SHA256_HEX.test(a.release_sha256)) return null;
  const recorded = new Date(now_ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const text = [
    ADOPTED_HEADER,
    `install ${install}`,
    `release ${a.version}`,
    `sha256 ${a.release_sha256}`,
    `recorded ${recorded}`,
    "end",
    "",
  ].join("\n");
  return { install, text };
}

/**
 * Re-reads the gate's status and records the binding adoption. Never throws: a status that cannot be read, or a write
 * that fails, leaves the last record as it was.
 */
export async function recordAdoption(
  status: () => Promise<UpgradeStatus>,
  estateDir: string,
  now_ms: number,
  io: AdoptedIo = nodeAdoptedIo(),
): Promise<boolean> {
  try {
    const record = adoptedRecord(await status(), now_ms);
    if (record === null) return false;
    const dir = join(estateDir, record.install);
    io.mkdir(dir);
    const file = join(dir, ADOPTED_FILE);
    io.write(`${file}.tmp`, record.text);
    io.rename(`${file}.tmp`, file);
    return true;
  } catch {
    return false;
  }
}
