import { writeFileSync } from "node:fs";
import { buildCatalogue, catalogueIssues } from "./acts/index.js";

// The act catalogue's command line. The catalogue is built in tools/acts/index.ts from one file per act beside it
// Act definitions and validation.
export * from "./acts/index.js";

// ---- cli ---------------------------------------------------------------------------------------------------------

const USAGE = `usage: tsx tools/acts.ts --release <release> [--out <file>]

Builds the step catalog from the install templates and writes it as acts.json. With no --out it prints the
catalog's own sha256 and one line per step.
`;

export function main(argv: readonly string[], stdout: (s: string) => void): number {
  let release: string | undefined;
  let out: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--release") release = argv[++i];
    else if (arg === "--out") out = argv[++i];
    else if (arg === "--help" || arg === "-h") {
      stdout(USAGE);
      return 0;
    } else {
      stdout(`unknown argument ${arg}\n\n${USAGE}`);
      return 64;
    }
  }
  if (release === undefined || release === "") {
    stdout(`--release names the release these steps belong to\n\n${USAGE}`);
    return 64;
  }
  const catalogue = buildCatalogue({ release });
  const issues = catalogueIssues(catalogue);
  if (issues.length > 0) {
    stdout(`${issues.length} problem(s) with the step catalog:\n${issues.map((i) => `  ${i}\n`).join("")}`);
    return 65;
  }
  if (out !== undefined) {
    writeFileSync(out, `${JSON.stringify(catalogue, null, 2)}\n`, "utf8");
    stdout(`${out}  ${catalogue.acts.length} steps  sha256 ${catalogue.sha256}\n`);
    return 0;
  }
  stdout(`acts ${catalogue.sha256}\n`);
  for (const act of catalogue.acts) {
    const where = act.stack === undefined ? act.kind : `stack ${act.stack.nameKey} (${act.stack.templateFile})`;
    stdout(`  ${act.id}  ${act.title.padEnd(26)} ${where.padEnd(40)} verified by ${act.verifiedBy}\n`);
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("acts.ts") === true) {
  process.exitCode = main(process.argv.slice(2), (s) => void process.stdout.write(s));
}
