import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { canon } from "../src/authority/kernel/canon.js";
import { generatedRegistry, templateListing } from "../src/standing/template-reader.js";

// The managed standing-order templates' two outputs. `--registry` writes src/standing/registry.gen.json, every template
// read strictly with its digest, for the verifier and the console (src/standing/template-reader.test.ts holds it equal
// to a fresh reading). Otherwise it writes standing-templates.json, the release's listing of those digests.

export const STANDING_TEMPLATES_FILE = "standing-templates.json";
export const REGISTRY_FILE = "src/standing/registry.gen.json";

export function standingTemplatesFile(): { bytes: Buffer; sha256: string } {
  const bytes = Buffer.from(canon(templateListing()), "utf8");
  return { bytes, sha256: createHash("sha256").update(bytes).digest("hex") };
}

/** The registry file's text, as the generator writes it. */
export function registryText(root?: string): string {
  return `${JSON.stringify(generatedRegistry(root), null, 2)}\n`;
}

function main(argv: readonly string[]): void {
  if (argv.includes("--registry")) {
    const root = resolve(fileURLToPath(import.meta.url), "..", "..");
    writeFileSync(join(root, REGISTRY_FILE), registryText(root));
    process.stdout.write(`${REGISTRY_FILE}\n`);
    return;
  }
  const at = argv.indexOf("--out");
  const out =
    at >= 0 && argv[at + 1] !== undefined ? resolve(argv[at + 1] as string) : resolve(STANDING_TEMPLATES_FILE);
  const { bytes, sha256 } = standingTemplatesFile();
  writeFileSync(out, bytes);
  process.stdout.write(`${sha256}  ${STANDING_TEMPLATES_FILE}\n`);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
