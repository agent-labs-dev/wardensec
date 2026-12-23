import { writeFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { SCAN_VARIANTS } from "./console-fresh.js";

// `npx tsx tools/scenario-facts.ts <scenario> <absolute file>`: the AWS facts a first-scan scenario of the local console
// stands for (console-fresh.ts SCAN_VARIANTS), as the statement checks' facts reader writes them after a scan, so
// their local mode, given this file as the after-scan facts, judges the entries that read them. DEMO ONLY: no AWS read.

function main(): void {
  const [name, out] = process.argv.slice(2);
  const v = name === undefined ? undefined : (SCAN_VARIANTS as Record<string, { facts: unknown }>)[name];
  if (v === undefined || out === undefined || !isAbsolute(out)) {
    process.stderr.write(
      `usage: npx tsx tools/scenario-facts.ts <${Object.keys(SCAN_VARIANTS).join("|")}> <absolute file>\n`,
    );
    process.exit(2);
  }
  writeFileSync(out, `${JSON.stringify(v.facts, null, 1)}\n`, { mode: 0o600 });
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) main();
