import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildFieldTable, fieldsSha256, ruleFieldsJson } from "../src/rules/custom/fields.js";

// `rule-fields.json`: the WDC1 field table this release's normaliser yields, as canonical JSON.

export function ruleFieldsFile(): { bytes: Buffer; sha256: string } {
  const table = buildFieldTable();
  return { bytes: ruleFieldsJson(table), sha256: fieldsSha256(table) };
}

function main(argv: readonly string[]): void {
  const at = argv.indexOf("--out");
  const out = at >= 0 && argv[at + 1] !== undefined ? resolve(argv[at + 1] as string) : resolve("rule-fields.json");
  const { bytes, sha256 } = ruleFieldsFile();
  writeFileSync(out, bytes);
  process.stdout.write(`${sha256}  rule-fields.json\n`);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
