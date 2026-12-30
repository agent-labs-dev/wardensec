import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { USAGE } from "../src/cli/args.js";
import { LAUNCHER_VERIFY_SOURCE, READ_COMMAND_HEADLINES, READ_COMMAND_SOURCES } from "../src/cli/words.js";
import { SETUP_USAGE } from "../src/setup/dispatch-surface.js";
import {
  LAUNCHER_DEPLOYED_TABLE,
  LAUNCHER_ON_CONSOLE,
  LAUNCHER_SETUP_TABLE,
  LAUNCHER_VERIFY_DEPLOYED,
  launcherRunShell,
} from "./setup-cmd.js";

// Every `warden <command>` an operator is told to type, in the docs, the runbooks, the skills and the CLI's words,
// is a command the launcher on their machine takes: one of the commands its main() admits and runs (not one it refuses
// as moved to the console), and a `warden verify` that names the run chain says `--chain`, the form the launcher
// hands to the deployed entry.

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const LAUNCHER = readFileSync(join(ROOT, "launcher/warden"), "utf8");

/** The commands main() admits: the words of the case arms that only accept, in its first `case $wd_cmd in`. */
function admitted(): Set<string> {
  const main = LAUNCHER.slice(LAUNCHER.indexOf("\nmain() {"));
  const commandCase = main.slice(main.indexOf("case $wd_cmd in"));
  const table = commandCase.slice(0, commandCase.indexOf("\n  esac"));
  const out = new Set<string>();
  for (const line of table.split("\n")) {
    const m = /^\s*([a-z][a-z |-]*)\) ;;\s*$/.exec(line);
    if (m?.[1] !== undefined) for (const w of m[1].split("|")) out.add(w.trim());
  }
  out.add("help");
  return out;
}

const SOURCES = ["docs", "runbooks", ".claude/skills"];
const FILES = ["src/cli/words.ts", "README.md"];

function files(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(join(ROOT, dir))) {
    const rel = `${dir}/${e}`;
    if (statSync(join(ROOT, rel)).isDirectory()) files(rel, out);
    else if (/\.(md|ts)$/.test(e) && !e.endsWith(".test.ts")) out.push(rel);
  }
  return out;
}

// The skills ship beside the repository, not in the image the test stage builds: a tree without them reads the rest.
const ALL = [...SOURCES.filter((d) => existsSync(join(ROOT, d))).flatMap((d) => files(d)), ...FILES];
// `warden <word>` as a command: in backticks, or at the start of a line (a shell block); prose ("the warden
// namespace") is neither.
const COMMAND = /(?:`|^\s*(?:\$ )?)warden ([a-z][a-z-]*)((?: [^`\n]*)?)/gm;

describe("every warden command the words name runs on the launcher", () => {
  const known = admitted();

  it("reads the launcher's own command table", () => {
    for (const c of ["setup", "authority", "show", "verify", "footprint", "license"]) expect(known).toContain(c);
    // Proof is out of the product: the launcher admits no `warden proof`.
    expect(known.has("proof")).toBe(false);
    for (const c of LAUNCHER_ON_CONSOLE) expect(known.has(c), c).toBe(false);
    for (const c of Object.keys(LAUNCHER_DEPLOYED_TABLE)) expect(known, c).toContain(c);
    for (const k of Object.keys(LAUNCHER_SETUP_TABLE)) expect(known, k).toContain(k.split(" ")[0]);
  });

  it("names only commands the launcher admits", () => {
    const bad: string[] = [];
    for (const f of ALL) {
      const text = readFileSync(join(ROOT, f), "utf8");
      for (const m of text.matchAll(COMMAND)) {
        const cmd = m[1] ?? "";
        if (!known.has(cmd)) bad.push(`${f}: warden ${cmd}`);
      }
    }
    expect(bad).toEqual([]);
  });

  it("names the run chain's walk as verify --chain, never a bare verify that checks the stored releases", () => {
    const bad: string[] = [];
    for (const f of ALL) {
      const text = readFileSync(join(ROOT, f), "utf8");
      for (const line of text.split("\n")) {
        if (!/run chain|whole chain|chain to genesis/.test(line)) continue;
        for (const m of line.matchAll(/`warden verify([^`]*)`/g)) {
          const flag = (m[1] ?? "").trim().split(" ")[0] ?? "";
          if (!(LAUNCHER_VERIFY_DEPLOYED as readonly string[]).includes(flag)) bad.push(`${f}: ${line.trim()}`);
        }
      }
    }
    expect(bad).toEqual([]);
  });
});

// The launcher's help and the deployed entry's usage explain which session each read-only command uses.
describe("what each read-only command reads", () => {
  it("shares the read descriptions and documents release-file checks only in the launcher", () => {
    const help = launcherRunShell();
    const headlines: Readonly<Record<string, string>> = READ_COMMAND_HEADLINES;
    for (const [name, words] of Object.entries(READ_COMMAND_SOURCES)) {
      const headline = headlines[name];
      const launcherWords = name === "verify" ? LAUNCHER_VERIFY_SOURCE : words;
      // Each row ends with the command's pinned form after its words.
      expect(help, name).toContain(
        headline === undefined ? `\t${launcherWords}\t` : `\t${headline}\t${launcherWords}\t`,
      );
    }
    // The deployed usage names where the read descriptions are, and does not print them all.
    expect(USAGE).toContain("Run warden help <command> for what a command reads and the permissions it needs.\n");
    expect(READ_COMMAND_SOURCES.verify).toContain("Verify the run chain by default");
    expect(USAGE).not.toContain("Check release files offline");
    expect(LAUNCHER_VERIFY_SOURCE).toContain("Check release files offline");
    for (const headline of Object.values(READ_COMMAND_HEADLINES)) expect(headline.length).toBeLessThanOrEqual(44);
    for (const words of [...Object.values(READ_COMMAND_SOURCES), ...Object.values(READ_COMMAND_HEADLINES)])
      expect(words).not.toContain("'");
    expect(READ_COMMAND_SOURCES.show).toContain("evidence");
    expect(READ_COMMAND_SOURCES.show).toContain("group");
    expect(READ_COMMAND_SOURCES.show).toContain("suppression");
    expect(READ_COMMAND_SOURCES.show).toContain("recent scan bundles");
    expect(READ_COMMAND_SOURCES.show).toContain("built-in rule");
    expect(READ_COMMAND_SOURCES.show).toContain("recorded install");
    expect(READ_COMMAND_SOURCES.show).toContain("wardensec-analyst");
    expect(READ_COMMAND_SOURCES.show).not.toMatch(/offline/i);
    expect(READ_COMMAND_SOURCES.verify).toContain("--chain");
    expect(READ_COMMAND_SOURCES.verify).toContain("--ledger");
    expect(READ_COMMAND_SOURCES.verify).toContain("--defend");
    expect(READ_COMMAND_SOURCES.verify).toContain("wardensec-analyst");
    expect(READ_COMMAND_SOURCES.verify).not.toMatch(/audit (role|session)/i);
    expect(SETUP_USAGE).toContain("--after-uninstall");
    expect(SETUP_USAGE).toContain("searches AWS now");
  });
});
