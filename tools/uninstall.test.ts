import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

// (and 4.4; WIRING-AUDIT): the uninstall tree lives in the setup image and is reached only through its own entry; the
// launcher runs `warden uninstall` only on the estate's adopted release; the entry runs it over setup's readers and
// src/install/uninstall-ports.ts; and the executor makes no AWS call of its own: every write is a port the admin tree
// supplies.

const ROOT = join(import.meta.dirname, "..");
const SRC = join(ROOT, "src");
const TREE = join(SRC, "setup", "uninstall");

function sourcesUnder(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourcesUnder(p));
    else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) out.push(p);
  }
  return out;
}

const importsOf = (file: string): string[] =>
  [...readFileSync(file, "utf8").matchAll(/(?:from|import)\s*\(?\s*"([^"]+)"/g)].map((m) => m[1] ?? "");

describe("the uninstall tree", () => {
  // This test's subject changed: the launcher now runs `uninstall` under H14's admin-tree rule (only the estate's
  // adopted release, the caller's own session). It changed again: the entry runs the tree, and without a terminal for
  // the typed install id it refuses, pointing at the console's Uninstall page.
  it("is run by the launcher only on the adopted release, and its entry points at the console's Uninstall page", () => {
    // launcher/run-line-approved.test.ts runs the rule in both shells; this holds the table's text. A finished
    // uninstall then keeps the release that ran it for the cleanup it printed, forgets the installed release and the release setup was
    // pinned to (only after the adopted release's removal succeeded, by the &&), and then says where this machine's
    // record of the install is and how to remove it.
    const launcher = readFileSync(join(ROOT, "launcher", "warden"), "utf8");
    expect(launcher).toMatch(
      /\n {4}embers\) wd_admin_release && wd_exec own setup embers "\$@" ;;\n {4}uninstall\) wd_admin_release && wd_exec uninstall setup uninstall \$\{wd_wait:\+--wait\} && wd_removal_finished ;;\n/,
    );
    expect(launcher).toMatch(
      /\nwd_removal_finished\(\) \{ printf '%s\\n' "\$wd_rel" >"\$wd_data\/estate\/stopped-release" && rm -f "\$wd_data\/estate\/installer-release" "\$wd_data\/estate\/planning-release" "\$wd_data\/estate\/removal-started" && wd_local_left; \}\n/,
    );
    const words = readFileSync(join(SRC, "cli", "words.ts"), "utf8");
    expect(words).toMatch(/uninstallNeedsTerminal:\n[^\n]*The plan is on the console's Uninstall page\./);
  });

  // This test's subject changed: the tree is reached from its entry (src/setup/uninstall-entry.ts, which dispatch
  // calls, and its cluster check src/setup/frozen-cluster.ts) and its ports' types (src/install/uninstall-ports.ts,
  // src/install/retained.ts), and from nowhere else.
  it("is imported only by its entry and its ports", () => {
    const importers: string[] = [];
    for (const file of sourcesUnder(SRC)) {
      const r = relative(ROOT, file).replaceAll("\\", "/");
      if (r.startsWith("src/setup/uninstall/")) continue;
      for (const spec of importsOf(file)) {
        if (!spec.startsWith(".")) continue;
        const target = resolve(dirname(file), spec).replace(/\.js$/, "");
        // survivors.ts is re-export for setup; the executor's files are reached from nowhere yet.
        if (target === join(TREE, "survivors")) continue;
        if (target === TREE || target.startsWith(`${TREE}/`)) importers.push(r);
      }
    }
    expect([...new Set(importers)].sort()).toEqual([
      "src/install/retained.ts",
      "src/install/uninstall-ports.ts",
      "src/setup/__fixtures__/retained-estate.ts",
      "src/setup/footprint.ts",
      "src/setup/frozen-cluster.ts",
      "src/setup/uninstall-entry.ts",
    ]);
  });

  it("makes no AWS or Kubernetes call of its own: no client, no SDK, no network", () => {
    for (const file of sourcesUnder(TREE)) {
      for (const spec of importsOf(file)) {
        expect(spec, relative(ROOT, file)).not.toMatch(/awslite|aws-sdk|@aws|kube|node:(http|https|net|child_process)/);
      }
    }
  });
});
