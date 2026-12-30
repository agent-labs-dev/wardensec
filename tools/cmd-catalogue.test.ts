import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";
import { parseArgv } from "../src/cli/args.js";
import {
  AUTHORITY_OPTION_NAMES,
  LAUNCHER_COMMAND_OPTIONS,
  LAUNCHER_HELP,
  LAUNCHER_SETUP_VERBS,
  launcherHelpForm,
  launcherHelpTopics,
  RELOCATED_COMMAND_HELP,
  SETUP_SUBCOMMANDS,
  setupCommandHelp,
} from "../src/cli/catalogue.js";
import { formatStop } from "../src/cli/stop-format.js";
import { SHARE_WORDS } from "../src/cli/words.js";
import { GATE_CODES } from "../src/gate/codes.js";
import { WARDEN_ERROR_CODES } from "../src/model/errors.js";
import { ExitCode, exitCodeForStopClass, isStopCode, launcherStopExit, STOP_CLASSES } from "../src/model/exit.js";
import { parseArgs, SETUP_USAGE } from "../src/setup/dispatch-surface.js";
import { SETUP_REFUSALS } from "../src/setup/refusal.js";

const root = new URL("../", import.meta.url);

function sourceFiles(dir: URL): URL[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name.startsWith("__")) return [];
    if (entry.isDirectory()) return sourceFiles(new URL(`${entry.name}/`, dir));
    return entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") ? [new URL(entry.name, dir)] : [];
  });
}

it("covers every launcher command in its dispatch table", () => {
  const launcher = readFileSync(new URL("launcher/warden", root), "utf8");
  const admitted = launcher.match(/^ +((?:setup \| )[^)]+)\) ;;/m)?.[1]?.split(" | ");
  expect(admitted?.sort()).toEqual(
    [...new Set(LAUNCHER_HELP.map(([usage]) => usage.split(" ")[0]))].filter((verb) => verb !== "help").sort(),
  );
  const bareSetup = launcher.match(/\*\) [^\n]*?\bwd_opts "(--[^"]+)" "\$@"/)?.[1]?.split(" ");
  expect(bareSetup).toEqual(LAUNCHER_COMMAND_OPTIONS["root:setup"]);
  const relocated = launcher.match(/^ +(doctor \| [^)]+)\)$/m)?.[1]?.split(" | ");
  expect(relocated?.sort()).toEqual(Object.keys(RELOCATED_COMMAND_HELP).sort());
});

it("shows retention costs and the irreversible lock beside the findings flag", () => {
  const lines = setupCommandHelp("answers");
  const index = lines.indexOf("  --state-retention-days");
  expect(index).toBeGreaterThan(0);
  const terms = lines.slice(index + 1, index + 5).join(" ");
  for (const term of [
    "1 to 36,500 days",
    "Object Lock COMPLIANCE",
    "cannot be shortened",
    "USD 0.02 for 30 days",
    "USD 0.30 for 400 days",
    "ten years",
  ])
    expect(terms).toContain(term);
});

it("routes help for every public setup topic before interpreting the options", () => {
  for (const verb of Object.keys(SETUP_SUBCOMMANDS)) {
    const help = setupCommandHelp(verb);
    if (verb === "recover") {
      expect(help).not.toContain("  warden setup recover");
      expect(help).toContain("  warden setup recover --window");
      expect(help).toContain("  warden setup recover --clear-stale-window");
      expect(help).toContain("  warden setup window-status");
    } else expect(help).toContain(`  warden setup ${verb}`);
    for (const invocation of [
      ["help", verb],
      [verb, "--example-option", "--help"],
    ]) {
      expect(parseArgs(["setup", ...invocation])).toMatchObject({ command: "help", help });
    }
  }
  for (const [verb, options] of Object.entries(LAUNCHER_SETUP_VERBS)) {
    const help = setupCommandHelp(verb).join("\n");
    for (const flag of options.filter((option) => option !== "--act")) expect(help).toContain(flag);
  }
});

it("keeps the optional early-release flag when a help form pins the release", () => {
  expect(launcherHelpForm("bundle fetch [--to <release> [--now]]")).toBe(
    "--root-sha256=<root-sha256> bundle fetch --to <release> [--now]",
  );
  for (const [usage, , forms] of LAUNCHER_HELP) {
    for (const form of [usage, ...(forms ?? [])]) {
      const help = launcherHelpForm(form);
      let depth = 0;
      for (const bracket of help.match(/[[\]]/g) ?? []) {
        depth += bracket === "[" ? 1 : -1;
        expect(depth, help).toBeGreaterThanOrEqual(0);
      }
      expect(depth, help).toBe(0);
    }
  }
});

it("uses the same root, release and plan placeholders in help and setup usage", () => {
  const text = [
    SETUP_USAGE,
    ...LAUNCHER_HELP.flatMap(([usage, , forms]) => [usage, ...(forms ?? [])].map(launcherHelpForm)),
    ...[...launcherHelpTopics().values()].flat(),
  ].join("\n");
  for (const [flag, value] of [
    ["root-sha256", "<root-sha256>"],
    ["to", "<release>"],
    ["plan-sha", "<hash>"],
  ]) {
    const placeholders = [...text.matchAll(new RegExp(`--${flag}[ =](<[^>]+>|[A-Z]+)`, "g"))].map((match) => match[1]);
    expect([...new Set(placeholders)], flag).toEqual([value]);
  }
});

it("explains every authority verify option in its own help topic, within 80 columns", () => {
  const help = launcherHelpTopics().get("authority verify") ?? [];
  expect(help[0]).toBe("Check the signed approval records.");
  for (const option of AUTHORITY_OPTION_NAMES.verify) expect(help.join("\n")).toContain(`--${option} <`);
  for (const form of ["--expect-fingerprint <six-words-or-sha256>", "--expect-head <seq>:<sha256>"])
    expect(help[help.indexOf(`  ${form}`) + 1], form).toMatch(/^ {6}Also c/);
  expect(help.filter((line) => line.length > 80)).toEqual([]);
});

it("lists the authority verify comparisons under the full check, and the parser refuses them with --share", () => {
  const help = launcherHelpTopics().get("authority verify") ?? [];
  const heading = help.indexOf("Options for authority verify [--from <export>], not used with --share:");
  expect(heading).toBeGreaterThan(help.indexOf("  warden authority verify --from <file> --share <sha256>"));
  expect(help.findIndex((line) => line.includes("--expect-"))).toBe(heading + 1);
  const from = ["authority", "verify", "--from", "export.json"];
  for (const option of [`--expect-fingerprint=${"a".repeat(64)}`, `--expect-head=1:${"a".repeat(64)}`]) {
    expect(parseArgv([...from, option])).toMatchObject({ action: "verify" });
    expect(() => parseArgv([...from, "--share", "a".repeat(64), option]), option).toThrow(SHARE_WORDS.usage);
  }
});

it("accepts the same setup release in either option spelling", () => {
  const separate = parseArgs(["setup", "plan", "--to", "v1.2.3"]);
  expect(separate).toMatchObject({ command: "plan", to: "v1.2.3" });
  expect(parseArgs(["setup", "plan", "--to=v1.2.3"])).toEqual(separate);
});

function literalPrefix(node: ts.Node): string {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text;
  return "";
}

it("does not print a legacy stop heading from any setup or deployed CLI module", () => {
  const issues: string[] = [];
  for (const dir of ["src/setup/", "src/cli/"]) {
    for (const url of sourceFiles(new URL(dir, root))) {
      const source = ts.createSourceFile(url.pathname, readFileSync(url, "utf8"), ts.ScriptTarget.ESNext, true);
      function visit(node: ts.Node) {
        if (/warden(?::| setup:) stopped \(/.test(literalPrefix(node))) {
          const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
          issues.push(`${url.pathname.slice(root.pathname.length)}:${line + 1}`);
        }
        ts.forEachChild(node, visit);
      }
      visit(source);
    }
  }
  expect(issues).toEqual([]);
});

function refusalRegistry(): ReadonlyMap<string, { reason: string; exit?: number; launcher_exit?: number }> {
  const facts = JSON.parse(readFileSync(new URL("data/site/commands.json", root), "utf8")) as {
    refusals: { code: string; reason: string; exit?: number; launcher_exit?: number }[];
  };
  return new Map(facts.refusals.map(({ code, ...rest }) => [code, rest]));
}

it("gives every refusal code in the registry a verified exit, and no code outside it", () => {
  const registry = refusalRegistry();
  const fromCode = new Set<string>([
    ...Object.keys(SETUP_REFUSALS),
    ...GATE_CODES,
    ...WARDEN_ERROR_CODES,
    "COMMAND_FAILED",
    ...registry.keys(),
  ]);
  expect([...fromCode].sort()).toEqual(Object.keys(STOP_CLASSES).sort());
  expect([...registry.keys()].sort()).toEqual([...fromCode].sort());
  for (const [code, fact] of registry) {
    expect(isStopCode(code), code).toBe(true);
    if (!isStopCode(code)) continue;
    const exit = exitCodeForStopClass(STOP_CLASSES[code]);
    expect(fact.exit, code).toBe(exit);
    expect(launcherStopExit(code), code).toBe(exit);
    if (fact.launcher_exit !== undefined) expect(fact.launcher_exit, code).toBe(exit);
    expect(fact.reason.length, code).toBeGreaterThan(0);
    const printed = formatStop({ code, cause: fact.reason, next: "warden setup plan" });
    expect(printed.exit, code).toBe(exit);
    expect(printed.lines[0]?.startsWith(`${code}: `), code).toBe(true);
    expect(printed.lines.slice(-2), code).toEqual(["Next:", "  warden setup plan"]);
  }
});

it("classes every refusal code the launcher can print", () => {
  const shell = [
    readFileSync(new URL("launcher/warden", root), "utf8"),
    readFileSync(new URL("tools/setup-cmd.ts", root), "utf8"),
  ].join("\n");
  const codes = new Set<string>();
  for (const pattern of [
    /\bwd_(?:die|bad|session_refusal)[ \t]+([A-Z][A-Z0-9_]+)\b/g,
    /\bwd_need[^\n]+?[ \t](?:release|root)[ \t]+([A-Z][A-Z0-9_]+)\b/g,
    /@refusal ([A-Z][A-Z0-9_]+)/g,
  ]) {
    for (const [, code] of shell.matchAll(pattern)) if (code !== undefined) codes.add(code);
  }
  expect(codes.size).toBeGreaterThan(50);
  for (const code of codes) expect(isStopCode(code), code).toBe(true);
});

it("matches the exit every deployed-command error site already answers", () => {
  const warden = new Set<string>(WARDEN_ERROR_CODES);
  const exitByName: Readonly<Record<string, number>> = ExitCode;
  const seen = new Set<string>();
  for (const url of sourceFiles(new URL("src/", root))) {
    const text = readFileSync(url, "utf8");
    for (const [, code, name] of text.matchAll(/"([A-Z][A-Z0-9_]+)",\s*ExitCode\.([A-Z_]+)/g)) {
      if (code === undefined || name === undefined || !warden.has(code)) continue;
      seen.add(code);
      expect(isStopCode(code), code).toBe(true);
      if (isStopCode(code)) expect(exitCodeForStopClass(STOP_CLASSES[code]), code).toBe(exitByName[name]);
    }
    for (const [, code, name] of text.matchAll(/^ {2}([A-Z][A-Z0-9_]+): ExitCode\.([A-Z_]+),$/gm)) {
      if (code === undefined || name === undefined || !warden.has(code)) continue;
      seen.add(code);
      expect(isStopCode(code), code).toBe(true);
      if (isStopCode(code)) expect(exitCodeForStopClass(STOP_CLASSES[code]), code).toBe(exitByName[name]);
    }
  }
  const errors = readFileSync(new URL("src/model/errors.ts", root), "utf8");
  const configCodes = errors.match(/export type ConfigInvalidCode =([^;]+);/)?.[1]?.match(/"([A-Z_]+)"/g) ?? [];
  for (const quoted of configCodes) {
    const code = quoted.slice(1, -1);
    seen.add(code);
    expect(isStopCode(code), code).toBe(true);
    if (isStopCode(code)) expect(exitCodeForStopClass(STOP_CLASSES[code]), code).toBe(ExitCode.CONFIG_INVALID);
  }
  // USAGE and SECRET_MISSING are answered by their error classes; every other code with a site is walked above.
  for (const code of ["USAGE", "SECRET_MISSING"]) seen.add(code);
  expect([...warden].filter((code) => !seen.has(code)).sort()).toEqual(["NOT_SUPPRESSIBLE"]);
});

it("routes stand-alone Warden commands through the command formatter", () => {
  const issues: string[] = [];
  for (const dir of ["src/setup/", "src/cli/", "src/console/"]) {
    for (const url of sourceFiles(new URL(dir, root))) {
      const source = ts.createSourceFile(url.pathname, readFileSync(url, "utf8"), ts.ScriptTarget.ESNext, true);
      function visit(node: ts.Node) {
        if (
          (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
          /^(?: +warden (?:--root-sha256=\S+ )?[a-z-]+\b|warden (?:[a-z-]+ ){0,3}[a-z-]+\.$)/.test(node.text)
        ) {
          const location = source.getLineAndCharacterOfPosition(node.getStart(source));
          issues.push(`${url.pathname.slice(root.pathname.length)}:${location.line + 1}: ${node.text.trim()}`);
        }
        ts.forEachChild(node, visit);
      }
      visit(source);
    }
  }
  expect(issues).toEqual([]);
});

it("accepts both release spellings on either org form and refuses empty or repeated targets", async () => {
  const { launcherParser } = await import("./printed-command-grammar.js");
  const { fileURLToPath } = await import("node:url");
  const parse = launcherParser(fileURLToPath(root));
  for (const args of [["--admin-door"], ["000000000001", "ou-aaaa-bbbbbbbb"]]) {
    expect(parse(["org", "--to", "v1.2.3", ...args])).toBeUndefined();
    expect(parse(["org", "--to=v1.2.3", ...args])).toBeUndefined();
    expect(parse(["org", ...args, "--bundle=offline.wdb", "--to=v1.2.3", "--now"])).toBeUndefined();
    expect(parse(["org", "--to=", ...args])).toBeDefined();
    expect(parse(["org", "--to=v1.2.3", "--to", "v1.2.3", ...args])).toBeDefined();
    expect(parse(["org", ...args, "--to=v1.2.3", "--bundle="])).toBeDefined();
    expect(parse(["org", "--now", ...args])).toBeDefined();
    expect(parse(["org", "--to=oops", ...args])).toBeDefined();
    expect(parse(["org", ...args, "--admin-door"])).toBeDefined();
  }
});

it("keeps try and uninstall flags identical in the parser, catalogue, help and generated site", async () => {
  const { launcherRunShell } = await import("./setup-cmd.js");
  const { launcherParser } = await import("./printed-command-grammar.js");
  const { fileURLToPath } = await import("node:url");
  const parse = launcherParser(fileURLToPath(root));
  const launcher = readFileSync(new URL("launcher/warden", root), "utf8");
  const generated = launcherRunShell();
  const site: { launcher: { id: string; flags: string[]; usage: string; forms: string[] }[] } = JSON.parse(
    readFileSync(new URL("data/site/commands.json", root), "utf8"),
  );
  for (const name of ["try", "uninstall"] as const) {
    const entry = site.launcher.find((row) => row.id === `cmd-${name}`);
    const flags = [...LAUNCHER_COMMAND_OPTIONS[`root:${name}`]].sort();
    expect(entry?.flags).toEqual(flags);
    expect([...new Set([entry?.usage, ...(entry?.forms ?? [])].join(" ").match(/--[a-z-]+/g))].sort()).toEqual(flags);
    expect(
      generated
        .split("\n")
        .find((line) => line.startsWith(`root:${name} `))
        ?.split(" ")
        .slice(1)
        .sort(),
    ).toEqual(flags);
    const standalone = name === "try" ? "--clear" : "--cleanup";
    expect(flags).toContain(standalone);
    expect(parse([name, standalone])).toBeUndefined();
    expect(parse([name, standalone, "--now"])).toBeDefined();
    expect(parse([name, "--unknown"])).toBeDefined();
  }
  expect(launcher).toContain("try) wd_trial ;;");
  expect(launcher).toContain("try:1:--clear ]; then wd_trial_clear");
  expect(launcher).toContain('[ "$1" = --cleanup ]; then wd_finishing=1');
  expect(parse(["try", "--region", "us-east-1", "--region", "us-west-2"])).toBeDefined();
  expect(parse(["post-quantum", "--local", "--region", "us-east-1"])).toBeUndefined();
});
