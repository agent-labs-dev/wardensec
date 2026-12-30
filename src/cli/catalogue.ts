import {
  ANSWER_KEYS,
  ECS_ONLY_ANSWER_KEYS,
  flagFor,
  OPTIONAL_ANSWER_KEYS,
  RETENTION_HELP,
} from "../model/setup-answer-options.js";
import { HANDOVER_OPTIONS, releaseCommand } from "../release/command.js";
import { scanActions } from "../trial/operations.js";
import { wrapLine } from "./terminal.js";
import {
  LAUNCHER_HELP,
  LAUNCHER_TOPIC_OPTIONS,
  LAUNCHER_TOPIC_SUMMARIES,
  localGuide,
  SETUP_EKS_ACCESS_HELP,
  SETUP_FOOTPRINT_HELP,
  SETUP_OPTION_WORDS,
  SETUP_RECOVER_HELP,
  SETUP_TOPIC_SUMMARIES,
  setupGuide,
  VERIFY_HELP,
} from "./words.js";

export { EXIT_WORDS, ExitCode, exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
export { LAUNCHER_HELP, RELOCATED_COMMAND_HELP } from "./words.js";

/** Each non-terminal setup verb's options through the launcher; the option checker distinguishes flags from options with values. */
export const LAUNCHER_SETUP_VERBS = Object.freeze({
  whoami: ["--to", "--now", "--bundle"],
  "eks-access-remove": ["--plan-sha", "--parameter"],
  "eks-access": ["--to", "--plan-sha", "--parameter", "--bundle", "--now"],
  plan: ["--to", "--bundle", "--now", "--hosting"],
  // `--act` is the hidden alias of `--step` for one release: the harness and the skills still type it.
  show: ["--to", "--bundle", "--now", "--step", "--act", "--parameter", "--long"],
  do: ["--to", "--bundle", "--now", "--step", "--act", "--plan-sha", "--yes", "--parameter"],
  go: ["--to", "--bundle", "--now", "--plan-sha", "--parameter", "--full", "--verbose"],
  answers: [
    "--to",
    "--bundle",
    "--now",
    "--hosting",
    "--expert",
    "--set",
    ...[...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS].map((k) => flagFor(k)),
  ],
  skip: ["--to", "--step", "--act", "--reason"],
  unskip: ["--to", "--step", "--act"],
} as const satisfies Record<string, readonly string[]>);

export const AUTHORITY_OPTION_NAMES = {
  verify: ["from", "share", "expect-fingerprint", "expect-head"],
  show: ["from", "at"],
  export: ["out", "share", "from"],
  "sign-offline": ["from", "assertion", "out"],
  submit: [],
} as const;

export const DEPLOYED_OPTION_NAMES = {
  authority: [...new Set([...Object.values(AUTHORITY_OPTION_NAMES).flat(), "publication", "withdrawal"])],
  cluster: ["account", "region"],
  defend: ["print"],
  license: ["hub"],
  "post-quantum": ["regions", "out", "json"],
  selfplay: ["verify", "map"],
  show: ["json"],
  verify: ["ledger", "expect-seal", "defend", "chain"],
} as const;

export const FOOTPRINT_COMMAND_VIEWS = {
  "--json": "json",
  "--uninstall-plan": "uninstall_plan",
  "--after-uninstall": "after_uninstall",
  "--plain": "plain",
} as const;

export const LAUNCHER_COMMAND_OPTIONS = {
  "root:setup": [
    "--to",
    "--now",
    "--bundle",
    "--license",
    "--deployment",
    "--hosting",
    "--region",
    ...HANDOVER_OPTIONS,
  ],
  "root:upgrade": ["--to", "--plan", "--bundle", "--license", "--now"],
  "root:rollback": ["--to", "--plan", "--license", "--bundle", "--now"],
  "root:base-update": ["--to", "--plan", "--now", "--bundle", "--plan-sha", "--license"],
  "root:try": [
    "--region",
    "--expect-account",
    "--expect-partition",
    "--to",
    "--bundle",
    "--now",
    "--hosting",
    "--hint-cluster",
    "--keep",
    "--clear",
  ],
  "root:uninstall": [
    "--cleanup",
    "--wait",
    "--preview",
    "--skip-restoration",
    "--confirm-install",
    "--to",
    "--now",
    "--bundle",
  ],
  "root:footprint": Object.keys(FOOTPRINT_COMMAND_VIEWS),
  receipt: ["--to", "--bundle", "--now"],
} as const;

export const SETUP_SUBCOMMANDS = {
  whoami: { summary: SETUP_TOPIC_SUMMARIES.whoami, hosting: "both" },
  plan: { summary: SETUP_TOPIC_SUMMARIES.plan, hosting: "both" },
  answers: { summary: SETUP_TOPIC_SUMMARIES.answers, hosting: "both" },
  show: { summary: SETUP_TOPIC_SUMMARIES.show, hosting: "both" },
  do: { summary: SETUP_TOPIC_SUMMARIES.do, hosting: "both" },
  go: { summary: SETUP_TOPIC_SUMMARIES.go, hosting: "both" },
  skip: { summary: SETUP_TOPIC_SUMMARIES.skip, hosting: "both" },
  unskip: { summary: SETUP_TOPIC_SUMMARIES.unskip, hosting: "both" },
  "eks-access": { summary: SETUP_TOPIC_SUMMARIES["eks-access"], hosting: "eks" },
  "eks-access-remove": { summary: SETUP_TOPIC_SUMMARIES["eks-access-remove"], hosting: "eks" },
  receipt: {
    summary: SETUP_TOPIC_SUMMARIES.receipt,
    hosting: "both",
    flags: LAUNCHER_COMMAND_OPTIONS.receipt,
  },
  code: { summary: SETUP_TOPIC_SUMMARIES.code, hosting: "both", flags: [] },
  recover: { summary: SETUP_TOPIC_SUMMARIES.recover, hosting: "both", flags: ["--window", "--clear-stale-window"] },
  "window-status": { summary: SETUP_TOPIC_SUMMARIES["window-status"], hosting: "both", flags: [] },
} as const;

const ECS_ONLY_FLAGS: readonly string[] = ECS_ONLY_ANSWER_KEYS.map((key) => flagFor(key));

const optionLines = (flag: string): string[] => {
  const words = Object.entries(SETUP_OPTION_WORDS).find(([name]) => name === flag)?.[1];
  if (words === undefined) return [`  ${flag}${ECS_ONLY_FLAGS.includes(flag) ? " (ECS only)" : ""}`];
  return wrapLine(`  ${`${flag} ${words[0]}`.trimEnd().padEnd(24)}  ${words[1]}`, 80, " ".repeat(28));
};

export function setupCommandHelp(verb: string): string[] {
  const entry = Object.entries(SETUP_SUBCOMMANDS).find(([name]) => name === verb)?.[1];
  if (entry === undefined) return [];
  const hosting = `  Hosting: ${entry.hosting === "both" ? "ECS and EKS" : entry.hosting.toUpperCase()}`;
  if (verb === "recover") return [`${entry.summary}.`, hosting, ...SETUP_RECOVER_HELP];
  const flags =
    "flags" in entry ? entry.flags : (Object.entries(LAUNCHER_SETUP_VERBS).find(([name]) => name === verb)?.[1] ?? []);
  return [
    entry.summary + ".",
    `  warden setup ${verb}`,
    ...(verb === "eks-access" ? [SETUP_EKS_ACCESS_HELP] : []),
    hosting,
    ...flags
      .filter((flag) => flag !== "--act")
      .flatMap((flag) => [
        ...optionLines(flag),
        ...(flag === flagFor("footprintSize") ? [SETUP_FOOTPRINT_HELP] : []),
        ...(flag === flagFor("stateRetentionDays") ? RETENTION_HELP : []),
      ]),
  ];
}

export const launcherHelpForm = (form: string): string => {
  if (form === "setup whoami" || /^setup (recover |window-status$)/.test(form)) return form;
  if (form.startsWith("setup eks-access ") && !form.includes("--to")) return `--root-sha256=<root-sha256> ${form}`;
  const match =
    /^(setup(?: (?:go|plan|answers|show|do|skip|unskip|eks-access|whoami|receipt)(?![-\w]))?|bundle fetch|verify|base-update|upgrade|rollback|org)(?= |$)/.exec(
      form,
    );
  if (match === null || (/^(setup (?:code|eks-access-remove)|verify --)/.test(form) && !form.startsWith("verify --to")))
    return form;
  const verb = match[0];
  const options = form
    .slice(verb.length)
    .replace(" [--to <release> [--now]]", " [--now]")
    .replace(/ \[?--to <release>\]?|^ \[<release>\]/g, "");
  const [command, subverb] = verb.split(" ");
  return releaseCommand(command as string, subverb, options.trim() ? [options.trim()] : []).slice("warden ".length);
};

export const launcherMainForm = (usage: string): string => {
  if (usage.startsWith("post-quantum ")) return "post-quantum";
  const pinned = launcherHelpForm(usage);
  return pinned === usage ? usage : pinned.replace(/ \[[^\]]*\]/g, "");
};

/** Help topics are the literal command words in the catalogue, with setup's options listed separately. */
export function launcherHelpTopics(): ReadonlyMap<string, readonly string[]> {
  const topics = new Map<string, readonly string[]>(
    Object.keys(SETUP_SUBCOMMANDS).map((verb) => [`setup ${verb}`, setupCommandHelp(verb)]),
  );
  for (const [usage, summary, forms] of LAUNCHER_HELP) {
    for (const form of [usage, ...(forms ?? [])]) {
      const topic = /^[a-z-]+ [a-z-]+(?= |$)/.exec(form)?.[0];
      if (topic === undefined || topic.startsWith("setup ")) continue;
      const command = `  warden ${launcherHelpForm(form)}`;
      const prior = topics.get(topic) ?? [`${LAUNCHER_TOPIC_SUMMARIES[topic] ?? summary}.`];
      if (!prior.includes(command)) topics.set(topic, [...prior, command]);
    }
  }
  for (const [topic, { heading, options }] of Object.entries(LAUNCHER_TOPIC_OPTIONS))
    topics.set(topic, [
      ...(topics.get(topic) ?? []),
      heading,
      ...options.flatMap(([form, words]) => [`  ${form}`, ...wrapLine(`      ${words}`, 80)]),
    ]);
  return topics;
}

function guideLines(entries: readonly (string | { form: string })[]): string[] {
  return entries.flatMap((entry) => {
    if (typeof entry === "string") return wrapLine(entry, 80);
    const { form } = entry;
    return [`  warden ${launcherHelpForm(form)}`];
  });
}

/** The terminal's short `warden help setup`. The catalogue and `--all` keep every form. */
export const setupGuideLines = (): string[] =>
  setupGuide(Object.entries(SETUP_SUBCOMMANDS).map(([verb, entry]) => [verb, entry.summary] as const));

const localOptions = LAUNCHER_COMMAND_OPTIONS["root:try"].filter((flag) => flag !== "--clear");
export function guidedHelp(command: string): string[] | undefined {
  if (command === "verify") return guideLines(VERIFY_HELP);
  if (command !== "try" && command !== "post-quantum") return undefined;
  const { start, finish } = localGuide(command === "post-quantum");
  return [
    ...guideLines(start),
    ...wrapLine(`AWS reads       ${scanActions(true)}`, 80),
    ...wrapLine(`Viewer options  ${localOptions.join(" ")}`, 80),
    ...finish,
  ];
}

export function launcherFlags(command: string): string[] {
  if (command === "setup go") return [...LAUNCHER_SETUP_VERBS.go].sort();
  const launcher: Readonly<Record<string, readonly string[]>> = LAUNCHER_COMMAND_OPTIONS;
  const deployed: Readonly<Record<string, readonly string[]>> = DEPLOYED_OPTION_NAMES;
  const forms = LAUNCHER_HELP.flatMap(([usage, , extras]) =>
    usage.split(" ")[0] === command ? [usage, ...(extras ?? [])] : [],
  );
  return [
    ...new Set([
      ...(launcher[`root:${command}`] ?? []),
      ...(command === "post-quantum" ? localOptions : []),
      ...(deployed[command] ?? []).map((name) => `--${name}`),
      ...forms.flatMap((form) => form.match(/--[a-z][a-z-]*/g) ?? []),
    ]),
  ].sort();
}
