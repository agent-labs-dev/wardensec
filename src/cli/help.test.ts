import { expect, it } from "vitest";
import { shortCommand } from "../release/command.js";
import { scanActions } from "../trial/operations.js";
import { USAGE } from "./args.js";
import { FOOTPRINT_COMMAND_VIEWS, guidedHelp } from "./catalogue.js";
import { HELP_TOPICS, helpText } from "./help.js";
import { LAUNCHER_SETUP_GUIDANCE, LAUNCHER_TRY_GUIDANCE, READER_COMMAND_HELP } from "./words.js";

it("has a topic for every command a person runs here", () => {
  expect([...HELP_TOPICS].sort()).toEqual(
    [...Object.keys(READER_COMMAND_HELP), "footprint", "defend", "preflight"].sort(),
  );
});

it("prints what each command reads, then its forms, at 80 columns", () => {
  for (const topic of HELP_TOPICS) {
    const text = helpText(topic);
    const [words = "", forms = "", ...rest] = text.split("\n\n");
    expect(rest, topic).toEqual([]);
    expect(text.endsWith("\n"), topic).toBe(true);
    expect(words, topic).toMatch(/^[A-Z][\s\S]*\.$/);
    expect(words.split("\n").filter((line) => line.length > 80)).toEqual([]);
    const rows = forms.trimEnd().split("\n");
    expect(rows.length, topic).toBeGreaterThan(0);
    // A form is copied whole, so it is the one line allowed past the margin.
    for (const row of rows) expect(row.startsWith(`  ${shortCommand(topic)}`), row).toBe(true);
  }
});

it.each(Object.entries(READER_COMMAND_HELP))("prints every form of %s", (topic, forms) => {
  const lines = helpText(topic).split("\n");
  for (const form of forms) expect(lines).toContain(`  ${shortCommand(form)}`);
});

it("prints the forms of the three commands outside the reader table", () => {
  for (const flag of Object.keys(FOOTPRINT_COMMAND_VIEWS))
    expect(helpText("footprint")).toContain(`  ${shortCommand("footprint", flag)}\n`);
  expect(helpText("defend").replace(/\s+/g, " ")).toContain("Print the AWS commands left to undo one action.");
  expect(helpText("defend")).toContain(`  ${shortCommand("defend", "undo")} --print <act-id>\n`);
  expect(helpText("preflight").replace(/\s+/g, " ")).toContain("Check this install's configuration, network and AWS");
  expect(helpText("preflight")).toContain(`\n  ${shortCommand("preflight")}\n`);
});

it("keeps the full usage with no topic or an unknown one, and the launcher's sentence for setup and try", () => {
  expect(helpText()).toBe(USAGE);
  for (const topic of ["nonsense", "constructor", "toString"]) expect(helpText(topic)).toBe(USAGE);
  expect(helpText("setup")).toBe(LAUNCHER_SETUP_GUIDANCE);
  expect(helpText("try")).toBe(LAUNCHER_TRY_GUIDANCE);
  expect(helpText("version")).toBe(`Print the version.\n\n  ${shortCommand("--version")}\n`);
});

it.each(["try", "post-quantum"])("says in %s help that Enter asks first, and names every AWS read", (command) => {
  const help = (guidedHelp(command) ?? []).join(" ").replace(/\s+/g, " ");
  // One Enter only opens the [y/N] question, so help may not promise the setup command for it.
  expect(help).toContain(
    "Click Finish in the report, or press Enter in the terminal and answer y, for the setup command.",
  );
  expect(help).toContain(`AWS reads ${scanActions(true)} Viewer options`);
});
