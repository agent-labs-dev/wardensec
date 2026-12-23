// biome-ignore lint/style/noRestrictedImports: this test supplies a shell-local Warden stub that only captures arguments
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { lockRow } from "../src/authority/kernel/classes.js";
import { parseArgv } from "../src/cli/args.js";
import { publicationHintLines } from "../src/cli/terminal.js";
import { PUBLICATION_WORDS } from "../src/cli/words.js";
import { commandArgv, launcherParser } from "./printed-command-grammar.js";

const parseLauncher = launcherParser(fileURLToPath(new URL("..", import.meta.url)));

const hints = [
  ["resume", (path: string) => PUBLICATION_WORDS.nextPublication(path, 0)],
  ["resume", PUBLICATION_WORDS.approvalNeedsQuorum],
  ["prepare", PUBLICATION_WORDS.noSignedApproval],
] as const;

function copyCommand(text: string, width: number, replacement?: string): string[] {
  const lines = publicationHintLines(text, width) ?? [];
  const start = lines.findIndex((line) => line.startsWith("warden authority "));
  expect(start).toBeGreaterThanOrEqual(0);
  const command = lines.slice(start).join("\n");
  const invocation = replacement === undefined ? command : command.replace("<signed-file>", replacement);
  expect(invocation.replace(/\\\n +/g, "")).toMatch(
    /^warden authority (?:submit|sign-offline) (?:--publication=[\w.:/@+=,#-]+|'--publication=[\w.:/@+=,#-]+')$/,
  );
  const trace = spawnSync("sh", ["-c", `warden() { printf '%s\\0' "$@"; }\n${invocation}`], {
    encoding: "utf8",
    timeout: 2_000,
  });
  expect(trace.status, trace.stderr).toBe(0);
  const argv = trace.stdout.split("\0").slice(0, -1);
  expect(parseLauncher(argv), invocation).toBeUndefined();
  return argv;
}

it.each(hints)("passes a supported publication path to %s unchanged", (step, hint) => {
  for (const file of [
    "dir/signed-report.json",
    "--leading-dashes.json",
    "#signed.file",
    `${"a".repeat(248)}/${"b".repeat(249)}`,
  ]) {
    for (const width of [20, 60, 100]) {
      expect(parseArgv(copyCommand(hint(file), width))).toEqual({
        name: "authority",
        action: "publication",
        step,
        file,
      });
    }
  }
});

it.each(hints)("prints a usable replacement path for %s when the launcher cannot take the original", (step, hint) => {
  for (const path of [
    "",
    "signed report.json",
    "line-break.json\n",
    "terminal\u001b[2J.json",
    "dir/a '$WARDEN_TEST' \"quote\" `printf injected` $(printf injected) ; & | <> \\ *.json",
    "/outside.json",
    "dir/../outside.json",
    "a".repeat(500),
  ]) {
    const file = "signed-report.json";
    const text = hint(path);
    expect(text).toContain("Replace <signed-file>");
    if (path) expect(text).not.toContain(path);
    expect(parseArgv(copyCommand(text, 60, file))).toEqual({ name: "authority", action: "publication", step, file });
  }
});

it.each(hints)("describes rejected control characters without putting them in the %s message", (step, hint) => {
  const text = hint("a\x1b[31m\nb\r\u202ec.wdproof");
  expect([...text].some((character) => character.charCodeAt(0) < 0x20 || character === "\u202e")).toBe(false);
  for (const code of ["\\u001b", "\\u000a", "\\u000d", "\\u202e"]) expect(text).toContain(code);
  const file = "signed-report.json";
  expect(parseArgv(copyCommand(text, 60, file))).toEqual({ name: "authority", action: "publication", step, file });
});

it("pins the publication guide to the two approval cases the CLI words name", () => {
  const guide = readFileSync(new URL("../docs/PUBLICATION.md", import.meta.url), "utf8");
  const access = lockRow("access");
  const soloHours = access.solo_lock_s / 3600;
  // Two approvers: pending until the second signature, then effective at once (the pair lock).
  expect(access.lock_s).toBe(0);
  expect(guide).toContain("the approval stays pending until another approver signs");
  expect(guide).toContain("While it is pending, an approver can veto or cancel it");
  expect(guide).toContain("the approval takes effect at once");
  expect(PUBLICATION_WORDS.approvalNeedsQuorum("result.wdproof")).toContain("takes effect at once");
  expect(guide).toContain("takes effect at once");
  expect(guide).toContain("no veto or cancellation window after it takes effect");
  // Solo: the solo hold, then effect; submission is a separate later step in both cases.
  expect(guide).toContain(`the ${soloHours}-hour hold starts right away`);
  expect(guide).toContain("The approval takes effect when that hold ends");
  expect(guide).toContain("Only after the approval has taken effect, run:");
  expect(guide).toContain("recording an approval does not submit anything");
  expect(guide).not.toContain("24-hour hold");
  expect(guide).not.toContain("24 hours after approval");
});

it("shows a separate runnable command for each publication action", () => {
  const commands = [...PUBLICATION_WORDS.usage.matchAll(/`(warden authority [^`]+)`/g)].map((match) => match[1] ?? "");
  expect(commands).toHaveLength(3);
  expect(PUBLICATION_WORDS.usage).not.toContain("|");
  expect(
    commands.map((command) => {
      const [, ...args] = commandArgv(command);
      expect(parseLauncher(args)).toBeUndefined();
      return parseArgv(args);
    }),
  ).toEqual([
    { name: "authority", action: "publication", step: "prepare", file: "sample" },
    { name: "authority", action: "publication", step: "resume", file: "sample" },
    { name: "authority", action: "publication", step: "withdraw", file: "sample" },
  ]);
});
