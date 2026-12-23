import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { LAUNCHER_HELP, RELOCATED_COMMAND_HELP, SETUP_SUBCOMMANDS } from "../src/cli/catalogue.js";

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

// Flags that take no value in printed/documented warden forms; every other flag swallows the next token.
export const BARE_FLAGS = new Set([
  "--address",
  "--admin-door",
  "--after-uninstall",
  "--chain",
  "--cleanup",
  "--clear",
  "--clear-stale-window",
  "--keep",
  "--local",
  "--defend",
  "--expert",
  "--full",
  "--help",
  "--json",
  "--ledger",
  "--long",
  "--now",
  "--plain",
  "--plan",
  "--print",
  "--reset-used",
  "--trust",
  "--uninstall-plan",
  "--verbose",
  "--verify",
  "--wait",
  "--window",
  "--yes",
]);

// Bare verb stems that appear in prose ("run `warden show` for...") without their required argument.
const INCOMPLETE_PROSE_FORMS = new Set([
  "warden edge",
  "warden show",
  "warden defend undo --print",
  "warden authority sign-offline",
  "warden authority submit",
]);

// Commands that legitimately accept positional arguments after flags.
const POSITIONAL_AFTER_FLAG = new Set([
  "authority",
  "bundle",
  "cluster",
  "defend",
  "door",
  "license",
  "org",
  "show",
  "verify",
]);

const ROOT_PIN_RE = /^--root-sha256=(?:<[^>]+>|[0-9a-f]{64})$/;
const VALID_TOKEN_RE = /^(?:--?[A-Za-z0-9][A-Za-z0-9._:=,/+@#-]*|<[^>]+>|[A-Za-z0-9._:/@+=,#|-]+)$/;

/**
 * Extracts `warden ...` command lines from TEXT, cutting prose that follows on the same line.
 * Concrete commands are runnable as printed; lines containing `<placeholder>` are returned apart.
 */
export function harvestCommandsFromText(
  text: string,
  options: { rootPin?: string; skipIncompleteProse?: boolean } = {},
): { concrete: string[][]; templated: string[] } {
  const concrete: string[][] = [];
  const templated: string[] = [];
  const pattern = /(?:^|[\s`("'])(warden (?:--root-sha256=(?:<[^>]+>|\S+) )?[a-z][^\n`]*)/g;
  for (const match of text.matchAll(pattern)) {
    // Strip trailing inline shell comments (`# ...`) and prose after a sentence break (`. `).
    const raw = (match[1] ?? "")
      .replace(/\s+#.*$/, "")
      .replace(/\.\s+[A-Z].*$/, "")
      .trim();
    // Skip banner lines (`warden launcher 3`, `warden setup — ...`) and table headers (`warden command |`).
    if (/^warden (?:launcher\b|command\b|setup\s+[—–-])/.test(raw)) continue;
    const tokens = raw.match(/--root-sha256=<[^>]+>|<[^>]+>|\S+/g) ?? [];
    const kept: string[] = [];
    let wantValue = false;
    let sawFlag = false;
    let endedOnPunctuation = false;
    for (const [i, rawWord] of tokens.entries()) {
      if (rawWord.startsWith("[")) break;
      const word = rawWord.replace(/[)'"]+$/, "");
      if (word === "") break;
      if (i === 0 || ROOT_PIN_RE.test(word) || word.startsWith("--root-sha256=")) {
        kept.push(word);
        continue;
      }
      const cleanToken = word.replace(/[.,;:]+$/, "");
      if (!VALID_TOKEN_RE.test(cleanToken)) break;
      if (wantValue) {
        if (word.startsWith("--")) break;
        kept.push(word);
        wantValue = false;
        if (/[.,;:]$/.test(word)) {
          endedOnPunctuation = true;
          break;
        }
        continue;
      }
      if (word.startsWith("--")) {
        kept.push(cleanToken);
        sawFlag = true;
        wantValue = !cleanToken.includes("=") && !BARE_FLAGS.has(cleanToken);
        if (cleanToken !== word) {
          endedOnPunctuation = true;
          break;
        }
        continue;
      }
      const cmdWord = kept.find((k, idx) => idx > 0 && !k.startsWith("--"));
      if (sawFlag && (!cmdWord || !POSITIONAL_AFTER_FLAG.has(cmdWord))) break;
      // One command, one subcommand, and one positional argument max before prose.
      const bareCount = kept.filter((k) => !k.startsWith("--")).length;
      const maxBare = cmdWord && POSITIONAL_AFTER_FLAG.has(cmdWord) ? 4 : 3;
      if (bareCount < maxBare) {
        kept.push(word);
        if (/[.,;:]$/.test(word)) {
          endedOnPunctuation = true;
          break;
        }
      } else {
        break;
      }
    }
    if (endedOnPunctuation || kept.length > 0) {
      const last = kept.at(-1);
      if (last !== undefined) kept[kept.length - 1] = last.replace(/[.,;:]+$/, "");
    }
    // Drop a trailing option that requires a value when no value followed it.
    if (wantValue && kept.at(-1)?.startsWith("--")) kept.pop();
    if (kept.length < 2) continue;
    const joined = kept.join(" ");
    if (options.skipIncompleteProse && INCOMPLETE_PROSE_FORMS.has(joined)) continue;
    if (kept.some((k) => k.includes("<") || k.includes(">") || k.includes("|"))) {
      templated.push(joined);
    } else {
      const pinned = options.rootPin
        ? kept.map((k) => k.replace(/^--root-sha256=[0-9a-f]{64}$/, `--root-sha256=${options.rootPin}`))
        : kept;
      concrete.push(pinned);
    }
  }
  return { concrete, templated };
}

type CommandsJson = {
  relocated: Record<string, string>;
  launcher: {
    id: string;
    usage: string;
    flags: string[];
    forms: string[];
    help: string[];
  }[];
  setup: {
    verb: string;
    hosting: "both" | "ecs" | "eks";
    help: string[];
  }[];
};

export type CatalogueCommandEntry = {
  id: string;
  group: "launcher" | "setup" | "relocated";
  hosting: "both" | "ecs" | "eks";
  concrete: string[];
  templated: string[];
};

export type HarvestedCommands = {
  sources: string[];
  catalogue: CatalogueCommandEntry[];
  commands: string[];
  concrete: string[];
  templated: string[];
};

function collectHelpForms(lines: readonly string[]): { concrete: string[]; templated: string[] } {
  const concrete = new Set<string>();
  const templated = new Set<string>();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("warden ")) continue;
    // Release options can precede required arguments. Omit those groups before the prose
    // reader stops at the first bracket, so both the hub and --admin-door survive.
    const required = trimmed.replace(/(--to <release>)(?: \[--[^[\]]+\])+/g, "$1");
    const found = harvestCommandsFromText(required);
    for (const cmd of found.concrete) concrete.add(cmd.join(" "));
    for (const tmpl of found.templated) templated.add(tmpl);
  }
  return { concrete: [...concrete].sort(), templated: [...templated].sort() };
}

/**
 * Reads every command directly from the generated command catalogue (`data/site/commands.json`,
 * produced from `src/cli/catalogue.ts`): all launcher entries, all setup subcommands, and all relocated commands.
 */
export function harvestProductCommands(root: string = ROOT): HarvestedCommands {
  const raw = JSON.parse(readFileSync(join(root, "data/site/commands.json"), "utf8")) as CommandsJson;
  const expectedCount =
    LAUNCHER_HELP.length + Object.keys(SETUP_SUBCOMMANDS).length + Object.keys(RELOCATED_COMMAND_HELP).length;

  const catalogue: CatalogueCommandEntry[] = [];
  const concreteSet = new Set<string>();
  const templatedSet = new Set<string>();
  const record = (entry: CatalogueCommandEntry) => {
    catalogue.push(entry);
    for (const cmd of entry.concrete) concreteSet.add(cmd);
    for (const tmpl of entry.templated) templatedSet.add(tmpl);
  };

  const setupHelpLines = raw.launcher.find((entry) => entry.id === "cmd-setup")?.help.slice(1) ?? [];

  for (const entry of raw.launcher) {
    const forms = collectHelpForms(entry.help.slice(1));
    record({
      id: entry.id,
      group: "launcher",
      hosting: "both",
      concrete: forms.concrete,
      templated: forms.templated,
    });
  }

  for (const entry of raw.setup) {
    const verbPattern = new RegExp(`\\bsetup ${entry.verb.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:\\s|$)`);
    const matchingSetupLines = setupHelpLines.filter((line) => verbPattern.test(line));
    if (matchingSetupLines.length > 0) {
      const forms = collectHelpForms(matchingSetupLines);
      record({
        id: `setup:${entry.verb}`,
        group: "setup",
        hosting: entry.hosting,
        concrete: forms.concrete,
        templated: forms.templated,
      });
    } else {
      const baseLine =
        entry.help.find((line) => line.trim().startsWith("warden "))?.trim() ?? `warden setup ${entry.verb}`;
      const bareFlags = entry.help
        .map((line) => line.trim())
        .filter((line) => /^--[a-z][a-z-]*$/.test(line) && BARE_FLAGS.has(line));
      const command = bareFlags.length > 0 ? `${baseLine} ${bareFlags.join(" ")}` : baseLine;
      record({
        id: `setup:${entry.verb}`,
        group: "setup",
        hosting: entry.hosting,
        concrete: [command],
        templated: [],
      });
    }
  }

  for (const name of Object.keys(raw.relocated).sort()) {
    record({
      id: `relocated:${name}`,
      group: "relocated",
      hosting: "both",
      concrete: [`warden ${name}`],
      templated: [],
    });
  }

  if (catalogue.length !== expectedCount) {
    throw new Error(
      `Command catalogue count mismatch: data/site/commands.json has ${catalogue.length}, src/cli/catalogue.ts has ${expectedCount}`,
    );
  }

  const concrete = [...concreteSet].sort();
  const templated = [...templatedSet].sort();
  const commands = [...new Set([...concrete, ...templated])].sort();
  return {
    sources: ["data/site/commands.json", "src/cli/catalogue.ts"],
    catalogue,
    commands,
    concrete,
    templated,
  };
}
