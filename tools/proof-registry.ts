// usage: tsx tools/proof-registry.ts [--write]
//
// The build's detection registry and Defend act table, read from its sources, and each pack's expect table. A pack's
// "expect" column is checked against it, never typed from memory. Without --write it exits 1 on drift.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expectTable, loadPack, PACK_DIR } from "../src/proof/catalog.js";
import type { Registry } from "../src/proof/types.js";
import { RULES } from "../src/rules/index.js";
import { DEFEND_ACTIONS } from "../src/verifier/actions/table.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const REGISTRY_FILE = join(PACK_DIR, "registry.json");
export const PACKS = ["core"] as const;
export const expectFile = (pack: string): string => join(PACK_DIR, `${pack}.expect.txt`);

interface Techniques {
  techniques: { technique: string; rules: string[]; cadence: string | null; status: string }[];
}

export function buildRegistry(techniquesText = readFileSync(join(ROOT, "techniques.json"), "utf8")): Registry {
  const tech = JSON.parse(techniquesText) as Techniques;
  const cadence = new Map<string, { cadence: string | null; status: string }>();
  for (const t of tech.techniques) for (const r of t.rules) cadence.set(r, { cadence: t.cadence, status: t.status });
  return {
    schema: 1,
    made_from: ["src/rules/index.ts RULES", "src/verifier/actions/table.ts DEFEND_ACTIONS", "techniques.json"],
    rules: RULES.map((r) => ({
      id: r.id,
      version: r.version,
      modes: [...r.mode],
      check_fact: r.checkFact ?? null,
      warm_days: r.warmDays ?? null,
      cadence: cadence.get(r.id)?.cadence ?? null,
      selfplay: cadence.get(r.id)?.status ?? null,
      needs: [...r.needs],
      checks: (r.checks ?? []).map((c) => ({ id: c.id, mode: c.mode, needs: [...c.needs] })),
    })),
    acts: DEFEND_ACTIONS.map((a) => ({ id: a.id, target: a.target, caveats: [...a.caveats] })),
  };
}

export const registryText = (reg: Registry): string => `${JSON.stringify(reg, null, 1)}\n`;

export function generated(): { file: string; text: string }[] {
  const out = [{ file: REGISTRY_FILE, text: registryText(buildRegistry()) }];
  for (const p of PACKS)
    out.push({ file: expectFile(p), text: expectTable(loadPack(join(PACK_DIR, `${p}.json`)).pack) });
  return out;
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  const write = process.argv.includes("--write");
  let drift = 0;
  for (const g of generated()) {
    const now = existsSync(g.file) ? readFileSync(g.file, "utf8") : "";
    if (now === g.text) continue;
    if (write) writeFileSync(g.file, g.text);
    else {
      drift++;
      process.stderr.write(`${g.file} is out of date: run tsx tools/proof-registry.ts --write\n`);
    }
  }
  process.exit(drift === 0 ? 0 : 1);
}
