import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { POLICY_KEY_TABLE, type PolicyRow } from "../src/authority/kernel/policykeys.js";
import { SCANNER_POLICY_KEYS } from "../src/config/ledger-policy.js";

// The release's readers.json, the readers this release ships and the policy keys each reads at
// use. A Settings row says "In effect" only when its row's reader is listed here with its key, so the list is built
// from the row table, never typed by hand. READERS names every reader a row can name:
//   kernel the authority kernel, which reads the assurance rows in the fold itself.
//   scan the scheduled run, for scanner keys that have a runtime consumer and no other reader or install gate.
//   tick the tick gate (src/run/schedule.ts), which folds the ledger each tick and reads the schedule and
//           the pause: every row that names it.
//   digest the digest (src/notify/digest-shape.ts), which reads its shape from the run's fold.
//   agents the agents step (src/agent/policy.ts agentPolicyOf), which reads its budget, models and limits.
//   rules the rules step (src/run/analyse.ts), which runs the signed customer rules and the adopted vendor pack.
//   embers the scanner’s decoy registry and event matcher.
// A gate row may also have an explicit runtime reader. The two lists are independent so reading an enabled
// lane never substitutes for the gate's deployment receipt.
//   tsx tools/gen-readers.ts write src/console/data/readers.json
//   tsx tools/gen-readers.ts --check exit 1 when the file is not what this would write

export const READERS_FILE = fileURLToPath(new URL("../src/console/data/readers.json", import.meta.url));

export type ReaderSpec =
  | { readonly shipped: true; readonly module: string }
  | { readonly shipped: false; readonly by: string };

export const READERS: Readonly<Record<string, ReaderSpec>> = Object.freeze({
  kernel: { shipped: true, module: "src/authority/kernel/fold.ts" },
  scan: { shipped: true, module: "src/config/ledger-policy.ts" },
  tick: { shipped: true, module: "src/run/schedule.ts" },
  digest: { shipped: true, module: "src/notify/digest-shape.ts" },
  agents: { shipped: true, module: "src/agent/policy.ts" },
  rules: { shipped: true, module: "src/run/analyse.ts" },
  embers: { shipped: true, module: "src/normalise/ember-observation.ts" },
});

/** The reader a row names: its own, or its area's (the kernel for assurance rows, the scheduled run otherwise). */
export function readerOf(row: PolicyRow): string {
  return row.reader ?? (row.area === "assurance" ? "kernel" : "scan");
}

// Keep older records readable without offering new changes to controls no shipped feature uses.
export const PROJECTED_ONLY = new Set([
  "assurance.second_path_classes",
  "kubernetes.crd_groups",
  "notify.vuln_ids",
  "dns.providers",
  "observe.emf",
  "observe.endpoint",
  "observe.labels",
  "observe.log_level",
  "observe.otlp",
  "observe.slo",
  "observe.unit_prices",
]);

export function readersDoc(): {
  readonly version: 1;
  readonly gate: readonly string[];
  readonly readers: Readonly<Record<string, readonly string[]>>;
} {
  const scanner = new Set(SCANNER_POLICY_KEYS);
  const readers: Record<string, string[]> = {};
  for (const [name, spec] of Object.entries(READERS)) {
    if (!spec.shipped) continue;
    readers[name] = Object.values(POLICY_KEY_TABLE)
      .filter(
        (r) =>
          !PROJECTED_ONLY.has(r.key) &&
          readerOf(r) === name &&
          (r.applies !== "gate" || r.reader !== undefined) &&
          (name !== "scan" || scanner.has(r.key)),
      )
      .map((r) => r.key)
      .sort();
  }
  const gate = Object.values(POLICY_KEY_TABLE)
    .filter((r) => r.applies === "gate")
    .map((r) => r.key)
    .sort();
  return { version: 1, readers, gate };
}

export function readersText(): string {
  return `${JSON.stringify(readersDoc(), null, 2)}\n`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes("--check")) {
    if (readFileSync(READERS_FILE, "utf8") !== readersText()) {
      process.stderr.write("src/console/data/readers.json is stale: run tsx tools/gen-readers.ts\n");
      process.exit(1);
    }
  } else writeFileSync(READERS_FILE, readersText());
}
