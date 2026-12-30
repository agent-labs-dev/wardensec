import { closeSync, openSync, readdirSync, readSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseUtcSeconds } from "../authority/kernel/clock.js";
import { ownStdout } from "../obs/stdio-guard.js";
import { MAX_WDPROOF2_BYTES } from "../proof/wdp2/format.js";
import { verifyWdproof2 } from "../proof/wdp2/verify.js";
import { MAX_RECORD_BYTES } from "../release/root.js";
import { type ProofReleaseEvidence, proofReleaseMember } from "./proof-release-evidence.js";
import { PROOF_RELEASE_WORDS } from "./words.js";

const USAGE = PROOF_RELEASE_WORDS.usage;
const SIGNATURE_TAIL = /^\.wdr-[0-9a-f]{16}\.sig$/;
const ROTATION = /^(?:[2-9]|[1-9][0-9]{1,5})\.txt$/;

function boundedRead(path: string, max: number): Buffer {
  const file = openSync(path, "r");
  try {
    const buffer = Buffer.alloc(max + 1);
    let size = 0;
    while (size < buffer.length) {
      const read = readSync(file, buffer, size, buffer.length - size, null);
      if (!read) return buffer.subarray(0, size);
      size += read;
    }
    throw new RangeError("file exceeds its size limit");
  } finally {
    closeSync(file);
  }
}

export function readProofReleaseEvidence(directory: string): ProofReleaseEvidence {
  const files = readdirSync(directory);
  const signed = (name: string) => ({
    bytes: boundedRead(join(directory, name), MAX_RECORD_BYTES),
    sigs: files
      .filter((file) => file.startsWith(name) && SIGNATURE_TAIL.test(file.slice(name.length)))
      .map((file) => boundedRead(join(directory, file), 4096)),
  });
  return {
    root1: boundedRead(join(directory, "root-1.txt"), MAX_RECORD_BYTES),
    rotations: files
      .filter((name) => ROTATION.test(name))
      .sort((a, b) => parseInt(a, 10) - parseInt(b, 10))
      .map(signed),
    index: signed("index.txt"),
  };
}

export function proofReleaseCommand(args: readonly string[], now: number) {
  const rest = [...args];
  const json = rest.includes("--json");
  if (json) rest.splice(rest.indexOf("--json"), 1);
  let at = now;
  const atFlag = rest.indexOf("--at");
  if (atFlag !== -1) {
    const supplied = parseUtcSeconds(rest[atFlag + 1] ?? "");
    if (supplied === null) return { code: 2, out: USAGE };
    at = supplied;
    rest.splice(atFlag, 2);
  }
  let directory: string | undefined;
  const indexFlag = rest.indexOf("--release-index");
  if (indexFlag !== -1) {
    directory = rest[indexFlag + 1];
    if (!directory || directory.startsWith("--")) return { code: 2, out: USAGE };
    rest.splice(indexFlag, 2);
  }
  const file = rest[0];
  if (!file || file.startsWith("--") || rest.length !== 1) return { code: 2, out: USAGE };
  try {
    const evidence = directory ? readProofReleaseEvidence(directory) : undefined;
    const result = verifyWdproof2(
      boundedRead(file, MAX_WDPROOF2_BYTES),
      at,
      evidence && ((release) => proofReleaseMember(release, at, evidence)),
    );
    const headline =
      result.outcome === "verified"
        ? PROOF_RELEASE_WORDS.verified
        : result.outcome === "partial"
          ? result.sentence
          : `Not verified: ${result.sentence}`;
    const out = [
      headline,
      ...result.checked,
      ...(result.outcome === "not_verified"
        ? []
        : [result.shows, ...result.online.map(({ sentence }) => sentence), ...result.words]),
    ].join("\n");
    return { code: result.ok ? 0 : result.outcome === "partial" ? 3 : 1, out: json ? JSON.stringify(result) : out };
  } catch {
    return { code: 2, out: PROOF_RELEASE_WORDS.unread };
  }
}

// Node says whether it was started on this module, however it was asked to treat symlinks. Where it does not, both
// names are resolved before they are compared: a miss would print nothing and exit 0, as a verified release does.
function isEntry(path: string | undefined): boolean {
  if (typeof import.meta.main === "boolean") return import.meta.main;
  if (!path) return false;
  try {
    return realpathSync(path) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntry(process.argv[1])) {
  const answer = proofReleaseCommand(process.argv.slice(2), Date.now());
  ownStdout(`${answer.out}\n`);
  process.exitCode = answer.code;
}
