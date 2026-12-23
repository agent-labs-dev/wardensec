import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseIndex } from "../../src/release/index.js";
import { parseRoot, pqThresholdMet } from "../../src/release/root.js";
import { verifyReleaseWitness, witnessAnchor } from "../../src/release/witness.js";
import { workstation } from "./launcher-cleanup.js";

// Bundled into the launcher. All file names are fixed or derived from a parsed root.
function check(action: string, dir: string, rootPath: string, args: string[]): boolean {
  if (action === "inspect" || action === "remove")
    return workstation(dir, rootPath, args[0] ?? "", action === "remove", (reason, relative) => {
      // The launcher shows this path. A name it cannot show safely is left out, and the refusal stays general.
      if (/^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/.test(relative) && relative.length <= 200)
        process.stdout.write(`${reason} ${relative}\n`);
    });
  if (!rootPath) return false;
  const parsed = parseRoot(readFileSync(rootPath));
  if (!parsed.ok || parsed.root.test) return false;
  const root = parsed.root;
  if (action === "root") return true;
  const read = (name: string) => readFileSync(join(dir, name));
  if (action === "pq") {
    const [role, namespace, message, newest] = args;
    if ((role !== "release" && role !== "root") || !namespace || !message || !newest || !root.pqSigning) return false;
    const latest = parseRoot(readFileSync(newest));
    if (!latest.ok) return false;
    const sigs = root.pqSigning.filter((k) => k.role === role).map(({ kid }) => read(`sigs/${kid}`));
    return pqThresholdMet(root, role, namespace, readFileSync(message), sigs, new Set(latest.root.distrust.keys()));
  }
  const [indexPath, name, digest] = args;
  if (action !== "witness" || !indexPath) return false;
  const index = parseIndex(readFileSync(indexPath));
  if (!index.ok || index.index.root !== root.serial) return false;
  const entry = index.index.releases.find((e) => e.name === name && e.sha256 === digest);
  if (!entry) return false;
  const witnesses = [...root.keys.filter((k) => k.role === "witness"), ...(root.pqWitnesses ?? [])];
  const proof = {
    journal: read("witness/journal.txt"),
    logSignature: read("witness/log.sig"),
    signatures: new Map(witnesses.map(({ kid }) => [kid, read(`witness/${kid}.sig`)])),
  };
  const verified = verifyReleaseWitness(root, entry, index.index, proof, witnessAnchor(root), { now: Date.now() });
  if (!verified.ok && verified.code === "RELEASE_TOO_YOUNG") process.exit(72);
  return verified.ok;
}

try {
  const [action, dir, root, ...args] = process.argv.slice(2);
  if (!action || !dir || root === undefined || !check(action, dir, root, args)) process.exitCode = 1;
} catch {
  process.exitCode = 1;
}
