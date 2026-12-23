import { expect, it } from "vitest";
import { cellsFit, commandLines, terminalRow, terminalWidth, wrapLine, wrapLines } from "./terminal.js";

const unwrapCommand = (lines: readonly string[]) =>
  lines
    .join("\n")
    .replace(/'\\\n'/g, "")
    .replace(/\\\n */g, "");

it("keeps a quoted approval argument intact across physical lines", () => {
  const hash = "a".repeat(64);
  const command = `warden setup do --step A02 --plan-sha ${hash} --yes --parameter Name='${"a string ".repeat(12)}'`;
  for (const width of [32, 80, 100]) {
    const lines = commandLines(command, width);
    // Only one word, or one flag with its value, longer than the row may run past it; neither is split.
    const long = lines.filter((line) => line.length > width).map((line) => line.trim().replace(/ \\$/, ""));
    expect(long.every((line) => /^(?:--\S+ )?\S+$/.test(line))).toBe(true);
    expect(lines.some((line) => line.includes(`--plan-sha ${hash}`))).toBe(true);
    expect(lines.some((line) => line.includes(hash))).toBe(true);
    expect(unwrapCommand(lines)).toBe(command);
  }
});

it("recognizes bare and indented commands with multiple leading assignments", () => {
  for (const prefix of ["", "  "]) {
    for (const tool of ["aws", "kubectl", "warden setup show"]) {
      const command = `${prefix}AWS_REGION=us-east-1 LABEL='two words' ${tool} --profile=reader --output json`;
      const lines = wrapLines([command], 50);
      expect(lines.length).toBeGreaterThan(1);
      expect(unwrapCommand(lines)).toBe(command);
    }
  }
});

it("preserves a shell-escaped quote at a line break", () => {
  const command = "warden setup do --parameter Name='one two'\\''three'";
  const lines = commandLines(command, 24);
  expect(unwrapCommand(lines)).toBe(command);
});

it("never splits a word, an ARN or a digest, and hangs continuation rows under the text", () => {
  const arn = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com";
  const digest = "4f87077030671a17e389f4e724b69d9763efb7865675d6a509d33f28791a395f";
  for (const width of [40, 60, 80, 100]) {
    const lines = [
      ...wrapLine(`  acting as   ${arn}`, width),
      ...wrapLine(`  plan ${digest}`, width),
      ...wrapLine(`WILL USE     ${"cloudformation:CreateChangeSet, ".repeat(6)}`, width),
      ...wrapLine(`  · ${"one bullet that carries on and on ".repeat(4)}`, width),
    ];
    const words = lines.flatMap((line) => line.trim().split(/\s+/));
    expect(words).toContain(arn);
    expect(words).toContain(digest);
    expect(lines.filter((line) => line.length > width).every((line) => !/\S \S/.test(line.trim()))).toBe(true);
  }
  expect(wrapLine(`WILL USE     ${"cloudformation:CreateChangeSet, ".repeat(6)}`, 80)[1]).toMatch(/^ {13}\S/);
  expect(wrapLine(`  · ${"one bullet that carries on and on ".repeat(4)}`, 60)[1]).toMatch(/^ {4}\S/);
});

it("keeps separate rows apart and lays an indented command out for the shell", () => {
  const command =
    "aws eks update-cluster-config --name demo-cluster --access-config authenticationMode=API_AND_CONFIG_MAP --region eu-central-1";
  const lines = wrapLines(
    [
      "       InstallId                  eight characters [a-z2-7] drawn when A02 runs, or read back from the base",
      "       OrgId                      (empty)",
      `           ${command}`,
    ],
    60,
  );
  expect(lines.slice(0, 2)).toEqual([
    "       InstallId                  eight characters [a-z2-7]",
    "       drawn when A02 runs, or read back from the base",
  ]);
  expect(lines[2]).toBe("       OrgId                      (empty)");
  expect(lines.slice(3)).toEqual([
    "           aws eks update-cluster-config \\",
    "             --name demo-cluster \\",
    "             --access-config authenticationMode=API_AND_CONFIG_MAP \\",
    "             --region eu-central-1",
  ]);
  expect(
    lines
      .slice(3)
      .join("\n")
      .replace(/\\\n */g, ""),
  ).toBe(`           ${command}`);
});

it("puts a wrapped command on its own line without backticks or a lone full stop below", () => {
  const command = `warden --root-sha256=${"a".repeat(64)} setup plan --to v1.2.3`;
  for (const width of [40, 52, 54, 80]) {
    const lines = wrapLines([`Run \`${command}\`.`], width);
    expect(lines).toContain(command);
    expect(lines.some((line) => line.includes("`"))).toBe(false);
    expect(lines).not.toContain(".");
  }
  expect(wrapLines([`Run \`${command}\`.`], 120)).toEqual([`Run \`${command}\`.`]);
});

it("draws a table row without cutting a word, and survives a column of no width", () => {
  const rows = terminalRow(["A01", "stack wardensec-hub-global in ap-southeast-2"], [4, 12]);
  expect(rows.flatMap((row) => row.split(/\s+/))).toEqual(
    expect.arrayContaining(["wardensec-hub-global", "ap-southeast-2"]),
  );
  expect(cellsFit(["A01", "stack wardensec-hub-global"], [4, 12])).toBe(false);
  expect(cellsFit(["A01", "stack wardensec-hub-global"], [4, 20])).toBe(true);
  expect(() => terminalRow(["A01", "queued"], [0, -3])).not.toThrow();
  expect(terminalRow(["A01", "queued"], [0, -3]).join(" ")).toContain("queued");
});

it("gives a terminal that reports no width, or a width of 0, the full width", () => {
  expect(terminalWidth(undefined)).toBe(100);
  expect(terminalWidth(0)).toBe(100);
  expect(terminalWidth(-1)).toBe(100);
  expect(terminalWidth(Number.NaN)).toBe(100);
  // A real width keeps its floor and its cap.
  expect(terminalWidth(1)).toBe(20);
  expect(terminalWidth(20)).toBe(20);
  expect(terminalWidth(80)).toBe(80);
  expect(terminalWidth(400)).toBe(100);
});

it("keeps a root-pinned command whole when a profile comes before the root hash", () => {
  const pinned = `--root-sha256=${"a".repeat(64)} setup answers --to v1.2.3 --region us-east-1 --zone security.example.com`;
  for (const profile of ["", "--profile=buyer-admin ", "--profile='buyer admin' "]) {
    const command = `warden ${profile}${pinned} --first-operator-email owner@example.com --state-retention-days 30`;
    for (const width of [20, 60, 80, 100]) {
      // An indented example row, a labelled row and a bare prose row all keep the command on one physical line.
      expect(wrapLines([`  ${command}`], width)).toEqual([`  ${command}`]);
      expect(wrapLines([command], width)).toEqual([command]);
      expect(commandLines(command, width, "  ")).toEqual([`  ${command}`]);
    }
  }
});
