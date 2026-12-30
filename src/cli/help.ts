import { shortCommand } from "../release/command.js";
import { FOOTPRINT_COMMAND_VIEWS } from "./catalogue.js";
import { SETUP_ENTRY } from "./mode.js";
import { wrapLine } from "./terminal.js";
import {
  LAUNCHER_SETUP_GUIDANCE,
  LAUNCHER_TRY_GUIDANCE,
  READ_COMMAND_SOURCES,
  READER_COMMAND_HELP,
  usageText,
} from "./words.js";

// What `help` prints in the deployed entry. The argument parser reads this list, so nothing here imports the parser.

interface Topic {
  readonly source: string;
  readonly forms: readonly string[];
}

const USAGE = usageText(SETUP_ENTRY);
const DEFEND_FORM = "defend undo --print <act-id>";

/** The sentence the usage table prints beside a form: its second column. */
const usageWords = (form: string): string =>
  USAGE.split("\n")
    .find((line) => line.startsWith(`  ${form} `))
    ?.slice(form.length + 2)
    .trim() ?? "";

const READERS = Object.entries(READER_COMMAND_HELP).map(([name, forms]): [string, Topic] => [
  name,
  { source: READ_COMMAND_SOURCES[name as keyof typeof READER_COMMAND_HELP], forms },
]);

const TOPICS: ReadonlyMap<string, Topic> = new Map<string, Topic>([
  ...READERS,
  [
    "footprint",
    {
      source: READ_COMMAND_SOURCES.footprint,
      forms: ["footprint", ...Object.keys(FOOTPRINT_COMMAND_VIEWS).map((flag) => `footprint ${flag}`)],
    },
  ],
  ["defend", { source: usageWords(DEFEND_FORM), forms: [DEFEND_FORM] }],
  ["preflight", { source: usageWords("preflight"), forms: ["preflight"] }],
]);

/** Every command `help <command>` explains here. */
export const HELP_TOPICS: readonly string[] = [...TOPICS.keys()];

/** One command's help: what it reads, then its forms. With no topic, or one it does not know, the full usage. */
export function helpText(topic?: string): string {
  if (topic === "setup") return LAUNCHER_SETUP_GUIDANCE;
  if (topic === "try") return LAUNCHER_TRY_GUIDANCE;
  if (topic === "version") return `${usageWords("--version")}\n\n  ${shortCommand("--version")}\n`;
  const found = topic === undefined ? undefined : TOPICS.get(topic);
  if (found === undefined) return USAGE;
  const source = found.source.endsWith(".") ? found.source : `${found.source}.`;
  return `${[...wrapLine(source, 80), "", ...found.forms.map((form) => `  ${shortCommand(form)}`)].join("\n")}\n`;
}
