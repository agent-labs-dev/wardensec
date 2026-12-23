import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { proofPageFacts } from "../src/proof/page-facts.js";

export function generateProofPageFacts(candidate: string, paths: readonly string[]): string {
  const records = paths.map((path) => {
    try {
      return JSON.parse(readFileSync(path, "utf8")) as unknown;
    } catch {
      throw new Error(`Cannot read swarm run record ${path}.`);
    }
  });
  return `${JSON.stringify(proofPageFacts(candidate, records), null, 2)}\n`;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [candidate, ...records] = process.argv.slice(2);
  if (candidate === undefined) {
    process.stderr.write("Usage: proof-page-facts <candidate-commit> [run-record.json ...]\n");
    process.exitCode = 2;
  } else {
    try {
      process.stdout.write(generateProofPageFacts(candidate, records));
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : "Proof page facts could not be generated."}\n`);
      process.exitCode = 1;
    }
  }
}
