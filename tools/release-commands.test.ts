import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ago, DAY, ROOT1, run, SHELLS, serveIndex, sha, world } from "../launcher/fixture.js";
import { wrapLines } from "../src/cli/terminal.js";
import {
  latestBaseUpdateCommand,
  recordedReleaseCommand,
  recordedSetupResumeCommand,
  releaseCommand,
} from "../src/release/command.js";
import { missingAnswerLines } from "../src/setup/answers.js";
import { baseUpdateLines } from "../src/setup/bootstrap/base-update.js";
import { releaseSetupCommand } from "../src/setup/dispatch.js";
import { ecsAnswersFirst } from "../src/setup/hosting.js";
import { noTerminalLines } from "../src/setup/interactive.js";
import { approveLine } from "../src/setup/performed.js";
import { buildLauncher } from "./launcher.js";

const source = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const release = "v8.7.6";
const hash = "a".repeat(64);
const pin =
  /warden --root-sha256=(?:[0-9a-f]{64}|<root-sha256>) (?:setup(?: [a-z-]+)?|bundle fetch|verify|base-update|upgrade|rollback|org) --to (?:v[0-9a-z.-]+|<release>)/;
const raw =
  /\bwarden (?:setup(?: (?:go|plan|answers|show|do|skip|unskip|eks-access)(?![-\w]))?|bundle fetch|verify|base-update|upgrade|rollback)\b(?![:\w-]| (?:--help|--chain|--ledger|--defend|--expect-seal|whoami|code\b|receipt|recover --(?:window|clear-stale-window)\b|window-status\b|eks-access-remove|defend\b|org\b|upgrade\b|rollback\b|—))/g;

// The launcher fetches the newest release for these unless the command names one, so every printed form is pinned.
const selecting =
  /\bwarden (?:bundle fetch|verify|base-update|upgrade|rollback|org)\b(?![:\w-]| (?:--help|--chain|--ledger|--defend|--expect-seal|—))/g;

function sourceFiles(dir: string): string[] {
  return readdirSync(new URL(`../${dir}/`, import.meta.url)).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(new URL(`../${path}`, import.meta.url)).isDirectory()) return sourceFiles(path);
    return /\.ts$/.test(name) && !/\.(?:test|d)\.ts$/.test(name) ? [path] : [];
  });
}
const printed = [...sourceFiles("src"), ...sourceFiles("tools/acts"), "tools/setup-cmd.ts", "launcher/warden"];
const code = (file: string) =>
  source(file)
    .split("\n")
    .filter((line) => !/^\s*(?:#|\/\/|\*|\/\*)/.test(line))
    .join("\n");

// First-run and recovery copy: printed before a planning release is recorded, so setup forms select a release here.
// Later, every setup form runs the recorded planning or installed release (launcher/warden wd_setup_current).
const audited = [
  "src/applier/handler.ts",
  "src/gate/bootstrap-close-observation.ts",
  "src/setup/command-lines.ts",
  "src/setup/dispatch.ts",
  "src/gate/apply/rollback.ts",
  "src/setup/answers.ts",
  "src/setup/approve.ts",
  "src/setup/hosting-view.ts",
  "src/setup/upgrade-holds.ts",
  "src/setup/bootstrap/base-update.ts",
  "src/setup/hosting.ts",
  "src/setup/interactive.ts",
  "src/setup/performed.ts",
  "src/console/words/defend-setup.ts",
  "src/console/deployment-evidence.ts",
  "src/install/copy.ts",
  "src/cli/words.ts",
];

type Example = { command: string; message: string };
function samples(path: string): Example[] {
  const file = ts.createSourceFile(path, source(path), ts.ScriptTarget.Latest, true);
  const out: Example[] = [];
  const visit = (node: ts.Node) => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      ["releaseCommand", "setupHint"].includes(node.expression.text)
    ) {
      const hint = node.expression.text === "setupHint";
      const [verb, sub, args] = node.arguments;
      const word = (value: ts.Expression | undefined) =>
        value && ts.isStringLiteralLike(value) ? value.text : undefined;
      const name = hint ? "setup" : word(verb);
      if (name !== undefined && !(hint && !word(sub) && sub?.getText(file) !== "undefined")) {
        const value = (flag: string | undefined) =>
          name === "org"
            ? "123456789012"
            : flag === "--step"
              ? "A03"
              : flag === "--plan-sha"
                ? hash
                : flag === "--set"
                  ? "region=eu-central-1"
                  : "Name=value";
        const options: string[] = [];
        if (!hint && args && ts.isArrayLiteralExpression(args)) {
          for (const element of args.elements) {
            if (ts.isSpreadElement(element)) continue;
            const flag = options.at(-1);
            const answer =
              ts.isCallExpression(element) && element.expression.getText(file) === "flagFor"
                ? word(element.arguments[0])?.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)
                : undefined;
            options.push(word(element) ?? (answer === undefined ? value(flag) : `--${answer}`));
          }
        }
        const command = releaseCommand(name, word(sub), options, release);
        const span = node.parent;
        const message = ts.isTemplateSpan(span) ? `${span.parent.head.text}${command}${span.literal.text}` : command;
        // Multi-expression messages may have separate prose before this span, but each command is one span.
        out.push({ command, message });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

function* docCommands(): IterableIterator<Example> {
  for (const dir of ["docs", "runbooks"]) {
    for (const name of readdirSync(new URL(`../${dir}/`, import.meta.url)).filter((file) => file.endsWith(".md"))) {
      const markdown = source(join(dir, name));
      for (const match of markdown.matchAll(/`(warden --root-sha256=[^`]+)`|^ *(warden --root-sha256=[^`\n]+)$/gm)) {
        const command = (match[1] ?? match[2] ?? "").trim().replace(/\s+/g, " ");
        yield { command, message: command };
      }
    }
  }
}

describe("printed release commands", () => {
  it("constructs commands at their source and audits runnable instructions", () => {
    const launcher = source("launcher/warden");
    expect(launcher.match(/[^\n]*no MFA session[^\n]*/)?.[0]).toContain('wd_release_command "setup go" "$wd_rel"');
    expect(launcher).toContain(
      'if [ -f "$wd_data/estate/planning-release" ]; then wd_setup_current; else wd_current; fi',
    );
    expect(launcher).toContain("upgrade) wd_fetched &&");
    expect(launcher).toContain("base-update) wd_fetched &&");
    expect(latestBaseUpdateCommand(sha(ROOT1))).toBe(`warden --root-sha256=${sha(ROOT1)} base-update`);
    expect(launcher).toContain("base-update) wd_fetched && wd_exec own setup base-update");
    expect(recordedSetupResumeCommand()).toBe(recordedReleaseCommand("setup", "go", [], release));
    expect(launcher).toContain('elif [ "$wd_verb" = go ]; then wd_setup_current && wd_go "$@"');
    expect(printed.length).toBeGreaterThan(900);
    for (const file of printed)
      expect(
        [...code(file).matchAll(selecting)].map(([command]) => command),
        file,
      ).toEqual([]);
    expect(source("src/setup/dispatch.ts")).not.toContain("setupNextLines");
    const help = /WD_COMMAND_HELP='\n([\s\S]*?)\n'/.exec(buildLauncher())?.[1] ?? "";
    const forms = help.split("\n").map((row) => row.split("\t"));
    for (const [, kind, current, , , detail] of forms) {
      const invocation = `warden ${(kind === "form" ? current : detail) ?? ""}`;
      expect([...invocation.matchAll(raw)], invocation).toEqual([]);
    }
    for (const [command, kind, current] of forms) {
      if (kind !== "main") continue;
      expect([...`warden ${current ?? ""}`.matchAll(raw)], current).toEqual([]);
      if (["setup", "upgrade", "rollback", "base-update", "bundle", "verify"].includes(command ?? "")) {
        expect(current, command).toContain("--root-sha256=<root-sha256>");
        expect(current, command).toContain("--to <release>");
      }
    }
    expect(launcher.match(/uninstall\) wd_admin_release[^\n]*/)?.[0]).toContain("wd_removal_finished");
    expect(launcher.match(/\[ "\$wd_sc" = 76 \][^\n]*/)?.[0]).toContain("wd_removal_finished");
    expect(launcher.match(/wd_removal_finished\(\)[^\n]*rm -f[^\n]*/)?.[0]).toContain("planning-release");
    expect(forms.filter((row) => row.join(" ").includes("--root-sha256=<root-sha256>")).length).toBeGreaterThan(15);
    for (const file of ["launcher/warden", ...audited]) {
      expect(
        [...code(file).matchAll(raw)].map(([command]) => command),
        file,
      ).toEqual([]);
    }
    for (const dir of ["docs", "runbooks"]) {
      for (const name of readdirSync(new URL(`../${dir}/`, import.meta.url)).filter((name) => name.endsWith(".md"))) {
        const markdown = source(join(dir, name));
        const commands = [
          ...[...markdown.matchAll(/`([^`]+)`/g)].flatMap((m) =>
            [...(m[1] ?? "").matchAll(raw)].filter((match) => (m[1] ?? "").trimStart().startsWith(match[0])),
          ),
          ...markdown.matchAll(selecting),
        ];
        expect(
          commands.map(([command]) => command),
          name,
        ).toEqual([]);
      }
    }
  });

  it("renders the command messages whole at widths 40 through 120 and parses the extracted commands", async () => {
    const w = world();
    try {
      const shell = SHELLS[0] ?? { name: "dash", argv: ["dash"] };
      const published = { name: release, seq: 7, date: ago(5 * DAY), channel: "stable" as const };
      w.publish(published);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      serveIndex(w, { serial: 6, prev: sha(stored), releases: [published] });
      const fetched = run(w, shell, ["bundle", "fetch", "--to", release]);
      expect(fetched.status, fetched.stderr).toBe(0);
      const bundle = join(w.dir, `warden-${release}.wdb`);
      const launcher = buildLauncher()
        .replace("  wd_keep=$wd_w/out/wdb", "  return 0\n  wd_keep=$wd_w/out/wdb")
        .replace(
          "  case $wd_cmd in\n    setup) if",
          '  if [ "$wd_cmd" = bundle ]; then wd_cmd_bundle "$@"; fi\n  return 0\n  case $wd_cmd in\n    setup) if',
        );
      expect(launcher).toContain("then wd_cmd_bundle");
      writeFileSync(w.launcher, launcher);
      const missing: string[] = [];
      for (const columns of [46, 52, 54]) {
        const stdout = (text: string) => {
          missing.push(...text.split("\n"));
        };
        await releaseSetupCommand(["setup", "answers", "--to", release, "--journal", join(w.dir, "answers")], {
          env: {},
          exists: () => false,
          isTTY: false,
          stdout,
          stderr: stdout,
          stdoutColumns: () => columns,
        });
      }
      expect(missing.some((line) => line.includes(releaseCommand("setup", "answers", [], release)))).toBe(true);
      const messages = [
        ...missing,
        ...missingAnswerLines(release),
        ...ecsAnswersFirst(release),
        ...noTerminalLines("A03", hash, release),
        ...baseUpdateLines({ state: "done", steps: [] }, release),
        `To approve it: \`${approveLine("A03", hash, {}, undefined, release)}\`.`,
        `Run \`${releaseCommand("setup", "go", ["--plan-sha", hash], release)}\`.`,
        `Run \`${releaseCommand("base-update", undefined, ["--plan"], release)}\` first.`,
        `Apply with \`${releaseCommand("base-update", undefined, ["--plan-sha", hash], release)}\`.`,
        `Run \`${releaseCommand("upgrade", undefined, ["--plan"], release)}\` to verify it.`,
        `Run \`${releaseCommand("bundle", "fetch", [], release)}\` on a connected machine.`,
        `Run \`${releaseCommand("verify", undefined, ["./warden.wdb"], release)}\` on the install host.`,
      ];
      const examples: Example[] = [
        ...printed.filter((file) => source(file).includes("releaseCommand(")).flatMap(samples),
        ...docCommands(),
        ...messages.flatMap((message) => {
          const head = pin.exec(message);
          if (head === null) return [];
          const command =
            message
              .slice(head.index)
              .split("`", 1)[0]
              ?.trimEnd()
              .replace(/[.,:]$/, "") ?? "";
          return [{ command, message }];
        }),
      ];
      expect(examples.length).toBeGreaterThan(120);
      const parsed = new Set<string>();
      for (let width = 40; width <= 120; width++) {
        for (const { command, message } of examples) {
          const lines = wrapLines([message], width);
          const line = lines.find((line) => line.includes(command));
          expect(line, `width ${width}: ${command}`).toBeDefined();
          const start = line?.indexOf(command) ?? -1;
          if (line !== undefined) parsed.add(line.slice(start, start + command.length));
        }
      }
      const bundled = [...parsed].filter((text) => text.includes("--bundle <file>"));
      expect(bundled.map((text) => / (base-update|upgrade) --to /.exec(text)?.[1]).sort()).toEqual([
        "base-update",
        "upgrade",
      ]);
      for (const text of parsed) {
        const words = text
          .replace(/--root-sha256=\S+/, `--root-sha256=${sha(ROOT1)}`)
          .replace("<elsewhere|route53-here>", "elsewhere")
          .replace(/<hub[- ]account[- ]id>/g, "123456789012")
          .replace(/\[?<ou[- ]id>(?: \.\.\.\])?/g, "ou-ab12-cdef3456")
          .replace("<region>", "eu-central-1")
          .replace(/<(?:the plan )?hash>/g, hash)
          .replace(/<(?:release|version)>/g, release)
          .replace(/<id>/g, "A03")
          .replace("--bundle <file>", `--bundle ${bundle}`)
          .replace(/<[^>]*>/g, "example")
          .split(/\s+/)
          .slice(1);
        const result = run(w, shell, words);
        expect(result.status, `${text}\n${result.stderr}`).toBe(0);
      }
      // The root-pinned forms without --to, which eks-access takes on a first install and eks-access-remove always.
      for (const sub of ["eks-access", "eks-access-remove"]) {
        const text = recordedReleaseCommand("setup", sub, ["--plan-sha", hash], release);
        const words = text
          .replace(/--root-sha256=\S+/, `--root-sha256=${sha(ROOT1)}`)
          .split(/\s+/)
          .slice(1);
        const result = run(w, shell, words);
        expect(result.status, `${text}\n${result.stderr}`).toBe(0);
      }
    } finally {
      rmSync(w.dir, { recursive: true, force: true });
    }
  }, 120_000);
});
