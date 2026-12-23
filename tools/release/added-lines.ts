import type { IndexRecord } from "../../src/release/index.js";
import { sha256Hex } from "../../src/release/root.js";
import { parseReleaseText } from "../../src/release/text.js";
import { launcherRefusal } from "./assemble.js";

// The rules for a release line an index adds; the publisher and the upload both judge with this one function.

/** The release lines an index adds: those not among `carried`, the lines of the index it succeeds. */
export function addedLines(
  index: Pick<IndexRecord, "releases">,
  carried: ReadonlySet<string>,
): IndexRecord["releases"] {
  return index.releases.filter((r) => !carried.has(r.line));
}

/**
 * Why `index` may not add the lines not among `carried`, or null. Setup verifies a root 2+ index only with the root
 * chain a launcher 2 stores, so an added release must name one; installs age a release from the issued time of the
 * index that adds it, so an added line carries that date.
 */
export function addedLineRefusal(
  index: Pick<IndexRecord, "serial" | "root" | "issued" | "releases">,
  carried: ReadonlySet<string>,
  releaseText: (name: string) => Buffer | null,
): string | null {
  for (const r of addedLines(index, carried)) {
    const bytes = releaseText(r.name);
    if (bytes === null || sha256Hex(bytes) !== r.sha256) {
      return `${r.name}: not published with the hash the index names`;
    }
    const text = parseReleaseText(bytes);
    if (!text.ok) return `${r.name}: release.txt: not a release record`;
    const why = launcherRefusal(index.root, text.text.min_launcher);
    if (why !== null) return `${r.name}: index ${index.serial} is under root ${index.root}; ${why}`;
    if (r.date !== index.issued) {
      return `${r.name}: index ${index.serial} adds its line dated ${r.date}, not at its issued time ${index.issued}; build the index again with tools/release/ceremony.sh index append`;
    }
  }
  return null;
}
