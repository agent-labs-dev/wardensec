// biome-ignore lint/style/noRestrictedImports: this test helper invokes only the launcher argument checks
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgv } from "../src/cli/args.js";
import { HANDOVER_OPTIONS } from "../src/release/command.js";
import { parseArgs } from "../src/setup/dispatch-surface.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { launcherTemplate } from "./launcher.js";
import { LAUNCHER_DEPLOYED_TABLE, LAUNCHER_VERIFY_DEPLOYED, launcherRunShell } from "./setup-cmd.js";

const HEX = "0".repeat(64);
const ACCOUNT = "000000000000";

function placeholder(label: string, previous: string, words: readonly string[]): string {
  if (previous === "--plan-sha" || label === "root-sha256") return HEX;
  if (previous === "--step" || previous === "--act") return "A02";
  if (previous === "--at") return "2025-01-01T00:00:00Z";
  if (previous === "--region" || previous === "--regions") return "us-east-1";
  if (previous === "--expect-partition") return "aws";
  if (previous === "--hosting") return "ecs";
  if (previous === "help") return "setup";
  if (label === "subcommand" && words[0] === "help") return "go";
  if (label === "command" && previous.startsWith("--profile=")) return "status";
  if (previous === "--url-file") return "alert-links";
  if (previous === "--confirm-install") return "a2b3c4d5";
  if (previous === "--to" || /^(?:version|release|wd_rel|wd_pr)$/i.test(label)) return "v1.2.3";
  if (previous === "--deployment") return "wdd-" + "0".repeat(26);
  if (
    ["--hub", "--account", "--expect-account"].includes(previous) ||
    /^(?:account|hub(?:[ -]account[ -]id)?)$/.test(label) ||
    (words[0] === "org" && words.length === 1)
  )
    return ACCOUNT;
  if (/^(?:ou(?:[ -]id)?)$/i.test(label)) return "ou-sample-00000000";
  if (previous === "reissue") return "person@example.com";
  if (previous === "--print") return HEX.slice(0, 12);
  if (words[0] === "defend" && previous === "confirm") return HEX;
  if (words[0] === "show") return /^run[-_]id$/.test(label) ? "00000000000000000000000000" : "f/1111111111";
  if (previous === "--expect-seal") return label === "count" ? "1" : "one two three four five six";
  if (previous === "--parameter") return "Name=Value";
  return "sample";
}

/** Shell words, with placeholders treated as one word. Never evaluate the printed text. */
export function commandArgv(command: string): string[] {
  const masked: string[] = [];
  const shield = (part: string) => `@PART${masked.push(part) - 1}@`;
  const raw = command
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replaceAll("$(date +%s)", "1735689600")
    .replace(/\$\{[^{}\n]+\}|<[^<>\n]+>/g, shield);
  const words: string[] = [];
  const pattern = /"([^"]*)"|'([^']*)'|[^\s"']+/gy;
  for (let i = 0; i < raw.length; ) {
    if (/\s/.test(raw[i] ?? "")) {
      i++;
      continue;
    }
    if (raw[i] === "#") throw new Error("trailing shell comment");
    let word = "";
    while (i < raw.length && !/\s/.test(raw[i] ?? "")) {
      pattern.lastIndex = i;
      const match = pattern.exec(raw);
      if (!match) throw new Error("unclosed quote");
      word += match[1] ?? match[2] ?? match[0];
      i = pattern.lastIndex;
    }
    const previous = words.at(-1) ?? "";
    if (word.startsWith("--root-sha256=") && word.includes("@PART")) {
      words.push(`--root-sha256=${HEX}`);
      continue;
    }
    if (words.length === 1 && words[0] === "warden" && /^@PART\d+@$/.test(word)) {
      words.push(word.replace(/@PART(\d+)@/g, (_, n: string) => masked[Number(n)] ?? ""));
      continue;
    }
    word = word.replace(/@PART(\d+)@|\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z_0-9]*)/g, (_, index, expression, variable) => {
      const label =
        index === undefined ? (expression ?? variable) : masked[Number(index)]?.replace(/^\$?\{|^<|[}>]$/g, "");
      if (words[1] === "show" && word.startsWith("f/")) return "1111111111";
      return placeholder(label ?? "", previous, words.slice(1));
    });
    words.push(word);
  }
  return words;
}

function slice(text: string, from: string, to: string, start = 0): string {
  const a = text.indexOf(from, start);
  const b = text.indexOf(to, a + from.length);
  if (a < 0 || b < 0) throw new Error(`Cannot find launcher parser between ${from} and ${to}`);
  return text.slice(a, b);
}

/** Run the shipped shell's argument checks, stopping before dispatch and all account or disk access. */
export function launcherParser(root: string): (args: readonly string[]) => string | undefined {
  const script = launcherRunShell() + "\n" + launcherTemplate(root);
  const main = script.indexOf("\nmain() {");
  const parser = [
    "set -e",
    slice(script, "WD_COMMAND_HELP='", "\n'", 0) + "\n'",
    slice(script, "WD_VERB_OPTS='", "\n'", 0) + "\n'",
    ...[
      "wd_opts",
      "wd_bundle_option",
      "wd_verb_opts",
      "wd_org_opts",
      "wd_usage",
      "wd_help_topic",
      "wd_relname",
      "wd_reader_args",
      "wd_report_file",
      "wd_handover_option",
      "wd_handover_inputs",
      "wd_need_now_target",
      "wd_retry_context",
      "wd_go_resume_options",
      "wd_quote_argument",
      "wd_unknown",
      "wd_console_url",
    ].map((name) => slice(script, name + "() {", "\n}") + "\n}"),
    ...["wd_hex", "wd_region_ok", "wd_int", "wd_page", "wd_open_page", "wd_release_command"].map((name) =>
      slice(script, name + "() {", "\n"),
    ),
    'wd_die() { printf "%s\\n" "$2" >&2; exit 64; }',
    'wd_say() { :; }; wd_abs() { printf "%s" "$1"; }; wd_unbundle() { wd_src=present; }; wd_verify_bundle() { :; }; wd_local_now_hint() { return 1; }',
    'wd_option_error() { wd_die USAGE "unsupported argument: $1"; }',
    "wd_age=1 wd_to='' wd_src='' wd_view='' wd_mail='' wd_license='' wd_trace=''",
    slice(script, "  case ${1-} in --profile=*", '  [ -z "${wd_trace-}" ]', main),
    slice(script, '  if [ "$wd_cmd" != help ]', '  case "$wd_cmd:$*"', main)
      .replace(/( {4}--version\) ).*( ;;)/, "$1exit 0$2")
      .replace('wd_usage "$@" && return 0', 'wd_usage "$@" && exit 0'),
    'if [ "$wd_cmd:${1-}" = setup:whoami ]; then wd_verb=whoami wd_quiet=1; wd_verb_opts "$@"; fi',
    slice(script, "  case $wd_cmd in\n    # setup code", '  if [ -n "$wd_preview" ]; then', main),
    "case $wd_cmd:$* in",
    // Bundle fetch and offline verification check their options in their handlers, before reading releases.
    "bundle:*)",
    slice(script, '  [ "${1-}" = fetch ]', "  wd_keep=$wd_w/out/wdb"),
    ";;",
    "verify:--*) ;;",
    "verify:*)",
    '[ "$#" -le 1 ] || wd_die USAGE "verify needs one bundle path"',
    ";;",
    "esac",
    "exit 0",
  ].join("\n");
  const cwd = makeTempDir("printed-launcher-");
  writeFileSync(join(cwd, "alert-links"), "", { mode: 0o600 });
  const cache = new Map<string, string | undefined>();
  return (args) => {
    const key = JSON.stringify(args);
    if (cache.has(key)) return cache.get(key);
    const proc = spawnSync("sh", ["-c", parser, "warden", ...args], { cwd, encoding: "utf8", timeout: 2_000 });
    const failure = proc.status === 0 ? undefined : (proc.error?.message ?? proc.stderr.trim());
    cache.set(key, failure);
    return failure;
  };
}

export function wardenError(
  entry: "launcher" | "setup" | "deployed",
  argv: readonly string[],
  launcher: (args: readonly string[]) => string | undefined,
): string | undefined {
  let args = argv;
  if (entry === "launcher") {
    const failure = launcher(args);
    if (failure !== undefined) {
      if (
        args.length === 1 &&
        args[0] === "recover" &&
        failure.startsWith("Lost approver passkeys cannot be recovered.")
      ) {
        return undefined;
      }
      return failure;
    }
    if (args[0]?.startsWith("--profile=")) args = args.slice(1);
    if (args[0]?.startsWith("--root-sha256=")) args = args.slice(1);
    if (args.includes("--help") || args.includes("-h") || args[0] === "help") return undefined;
    // The launcher reads this word itself and does not pass it on.
    if (args[0] === "authority" && args[1] === "submit" && args[2] === "--closing")
      args = ["authority", "submit", ...args.slice(3)];
  }
  const [head, verb] = args;
  // Cleanup runs entirely in the launcher. Both local reads run in the verified host entry.
  if (entry === "launcher" && head === "uninstall" && verb === "--cleanup" && args.length === 2) return undefined;
  if (entry === "launcher" && (head === "try" || (head === "post-quantum" && verb === "--local"))) {
    return undefined;
  }
  const reader =
    head !== undefined &&
    Object.hasOwn(LAUNCHER_DEPLOYED_TABLE, head) &&
    (head !== "verify" || LAUNCHER_VERIFY_DEPLOYED.some((flag) => flag === verb));
  if (entry === "deployed" || (entry === "launcher" && reader)) {
    try {
      parseArgv(args);
      return undefined;
    } catch (error) {
      return error instanceof Error ? error.message : "invalid argument";
    }
  }
  if (entry === "launcher" && ["bundle", "releases", "status", "verify", "version", "--version"].includes(head ?? "")) {
    return undefined;
  }
  const supplied =
    entry === "launcher" && head === "alerts" && verb === "confirm"
      ? ["setup", "alerts", "confirm"]
      : entry === "setup" || head === "setup"
        ? args
        : ["setup", ...args];
  // These options are consumed by the launcher, never by the setup image.
  const launcherValueFlags = new Set(["--bundle", "--deployment", ...HANDOVER_OPTIONS]);
  const launcherFlags = new Set(["--now", ...launcherValueFlags]);
  const routed =
    entry === "setup"
      ? supplied
      : supplied.filter((word, i) => !launcherFlags.has(word) && !launcherValueFlags.has(supplied[i - 1] ?? ""));
  const parsed = parseArgs(routed);
  if ("error" in parsed) return parsed.error;
  switch (parsed.command) {
    case "do":
      if (!parsed.yes || !parsed.planSha) return "setup do needs --plan-sha and --yes";
      break;
    case "rollback":
      if (!parsed.to) return "rollback needs --to";
      break;
    case "eks-access-remove":
      if (!parsed.planSha) return "setup eks-access-remove needs --plan-sha";
      break;
  }
  if (["show", "do", "skip", "unskip"].includes(parsed.command) && !parsed.act) {
    return `setup ${parsed.command} needs --step`;
  }
  return undefined;
}
