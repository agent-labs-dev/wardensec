// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the generated launcher block is shell; ${...} is parameter expansion

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildSync } from "esbuild";
import { MAX_GENESIS_RECORD_BYTES } from "../src/authority/kernel/record.js";
import {
  DEPLOYED_OPTION_NAMES,
  guidedHelp,
  LAUNCHER_COMMAND_OPTIONS,
  LAUNCHER_HELP,
  LAUNCHER_SETUP_VERBS,
  launcherHelpForm,
  launcherHelpTopics,
  launcherMainForm,
  RELOCATED_COMMAND_HELP,
  STOP_CLASSES,
  setupGuideLines,
} from "../src/cli/catalogue.js";
import {
  DEPLOYED_ENTRY,
  JOURNAL_HOST_VAR,
  PROXY_AGENT_WARNING,
  SETUP_ENTRY,
  SETUP_FS_READ,
  SETUP_FS_WRITE,
  SETUP_JOURNAL_DIR,
  SETUP_TREE,
  setupRunCommand,
  setupRunCommandNotes,
} from "../src/cli/mode.js";
import { wrapLine } from "../src/cli/terminal.js";
import { ADMIN_MFA_PATH, FIRST_STEPS, REMOVAL_HELP } from "../src/cli/words.js";
import { RELEASE_FOUNDATION_STACK, RELEASE_STACK } from "../src/install/contract.js";
import { VENDOR_CONTACT } from "../src/install/vendor-contact.js";
import { MAX_LICENSE_FILE_BYTES } from "../src/license/boot.js";
import { EXIT_WORDS, ExitCode, launcherStopExit } from "../src/model/exit.js";
import { quoteCommandArgument, RELEASE_COMMAND_FORMAT } from "../src/release/command.js";
import { BUILT_IN_ROOT_SHA256 } from "../src/release/root-pin.js";
import {
  APPROVED_SETUP_EXPIRY_ENV,
  APPROVED_SETUP_SESSION,
  BOOTSTRAP_MFA_ENV,
  MFA_DEVICE_PROBLEM_ENV,
  MFA_STARTED_ENV,
  SESSION_EXPIRES_ENV,
  SOURCE_PROFILE_ENV,
} from "../src/setup/credentials.js";
import { UNATTENDED_MFA_LINE } from "../src/setup/entry.js";
import { APPROVAL_LIFETIME_MS, GO_PUBLIC_RETRY_REPLY, GO_RUN_ENV } from "../src/setup/go-output.js";
import { TRUST_MOUNT, TRUST_ROOT_ENV } from "../src/setup/launcher-trust.js";
import { REMOVAL_CHOICE_ENV } from "../src/setup/release-choice.js";
import { GO_RENEW_EXIT, IDENTITY_CENTER_ROLE, ROLE_SESSION_ARN } from "../src/setup/session-renew.js";
import { HANDOVER_ACCOUNT, HANDOVER_CLUSTER, HANDOVER_PARTITIONS } from "../src/trial/handover.js";

export { LAUNCHER_SETUP_VERBS } from "../src/cli/catalogue.js";

// `npm run -s setup:cmd <image>`: prints the one command that starts setup mode by hand from an image digest, for a
// release engineer checking an image. Operators run `warden setup` through the launcher.

/** The profile name the launcher's single-profile credentials file holds, and the one the container is told to use. */
export const LAUNCHER_SESSION_PROFILE = "warden-session";
export const RELEASE_MOUNT = "/release";
export const LICENSE_MOUNT = "/license/warden.license";
// The session lives in a directory of its own, outside the image's home (mode 700, owned by the image's uid): the
// container runs as whatever uid maps to the caller, and any uid may enter /session.
export const SESSION_DIR = "/session";
export const CREDENTIALS_MOUNT = `${SESSION_DIR}/credentials`;
// Never mounted: the SDK finds no config file, so nothing but the one credentials profile shapes the session.
export const CONFIG_PATH = `${SESSION_DIR}/config`;
// The caller's extra CA bundle (an inspecting proxy's), read-only, as Node's extra roots.
export const CA_DIR = "/ca";
export const CA_MOUNT = `${CA_DIR}/extra-ca.pem`;
/** Passed by name only: the engine copies each from the launcher's environment when it is set, and argv never holds it. */
export const PROXY_ENV = ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"] as const;

// What the setup process may read: the setup tree, the verified release files, the launcher's verified trust, the
// licence, the one session, the CA bundle, /tmp, and the journal it also writes (granted read as well, as
// SETUP_FS_READ does, so a resumed act can read its record). Never ~/.aws: the launcher mounts none of it.
export const LAUNCHER_FS_READ: readonly string[] = [
  SETUP_TREE,
  RELEASE_MOUNT,
  TRUST_MOUNT,
  "/license",
  SESSION_DIR,
  CA_DIR,
  ...SETUP_FS_READ.filter((p) => p !== SETUP_TREE && p !== "/home/nonroot/.aws"),
];
export const LAUNCHER_FS_WRITE: readonly string[] = SETUP_FS_WRITE;

export type LauncherRun = {
  /** docker or podman */
  engine: string;
  /** -it when the launcher's stdin and stdout are both terminals, -i otherwise */
  tty: string;
  /** `<uid>:<gid>` that the engine maps to the caller (wd_user_pick) */
  user: string;
  /** keep-id (rootless Podman) or host (a daemon that remaps user namespaces), when the engine needs one */
  userns?: string | undefined;
  /** host for a loopback HTTPS proxy (wd_proxy_pick) */
  network?: string | undefined;
  /** releases/<release>/ on the workstation */
  bundle: string;
  /** run/<pid>/credentials */
  creds: string;
  /** run/<pid>/source, kept after the setup walk's approval. */
  approvedSource?: string | undefined;
  approvedExpiry?: string | undefined;
  /** estate/ */
  estate: string;
  /** The host path to display when this caller exposes the journal to the operator. */
  journalHost?: string | undefined;
  /** trust/: the launcher's stored roots, index and state, mounted read-only */
  trust: string;
  /** `<serial>:<sha256>` of the newest root the launcher verified in this run */
  trustRoot: string;
  license?: string | undefined;
  legacyDeploymentDir?: string | undefined;
  handoffDir?: string | undefined;
  /** the CA bundle NODE_EXTRA_CA_CERTS or AWS_CA_BUNDLE names on the workstation */
  caBundle?: string | undefined;
  /** the session's expiry as the AWS CLI gave it, `profile-file:<time>` as the profile records it, or `unknown` */
  expires?: string | undefined;
  sourceProfile?: string | undefined;
  bootstrapMfa?: string | undefined;
  mfaDeviceProblem?: string | undefined;
  mfaStarted?: string | undefined;
  goRun?: string | undefined;
  /** How the launcher chose a stopped removal's release (`own-release` or `now`): a variable, so older releases ignore it. */
  removalChoice?: string | undefined;
  /** The launcher already printed the terminal command with the selected scope. */
  terminalHint?: string | undefined;
  /** the image id the release names for this store */
  image: string;
  /** the setup command and its arguments, from the launcher's closed table */
  args: readonly string[];
};

/** A run of words present only when VALUE is: in the shell form, each word expands only when its variable is set. */
type Part = string | { readonly when: string | undefined; readonly words: readonly string[] };

function runParts(o: LauncherRun, forwardLicense?: string): Part[] {
  const journalHost = o.journalHost ?? (o.goRun === undefined ? undefined : o.estate);
  return [
    o.engine,
    "run",
    "--rm",
    o.tty,
    "--pull",
    "never",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--pids-limit",
    "256",
    "--memory",
    "2g",
    "--user",
    o.user,
    { when: o.userns, words: ["--userns", o.userns ?? ""] },
    { when: o.network, words: ["--network", o.network ?? ""] },
    "--tmpfs",
    "/tmp:rw,size=64m",
    "-v",
    `${o.bundle}:${RELEASE_MOUNT}:ro`,
    "-v",
    `${o.creds}:${CREDENTIALS_MOUNT}:ro`,
    { when: o.approvedSource, words: ["-v", `${o.approvedSource}:${APPROVED_SETUP_SESSION}:ro`] },
    "-v",
    `${o.estate}:${SETUP_JOURNAL_DIR}`,
    { when: o.handoffDir, words: ["-v", `${o.handoffDir}:/tmp/warden-handoff`] },
    "-v",
    `${o.trust}:${TRUST_MOUNT}:ro`,
    { when: o.license, words: ["-v", `${o.license}:${LICENSE_MOUNT}:ro`] },
    ...["deployment.license", "deployment.sha256"].map((file) => ({
      when: o.legacyDeploymentDir,
      words: ["-v", `${o.legacyDeploymentDir}/${file}:/license/${file}:ro`],
    })),
    { when: o.caBundle, words: ["-v", `${o.caBundle}:${CA_MOUNT}:ro`] },
    "-e",
    `AWS_PROFILE=${LAUNCHER_SESSION_PROFILE}`,
    "-e",
    `AWS_SHARED_CREDENTIALS_FILE=${CREDENTIALS_MOUNT}`,
    "-e",
    `AWS_CONFIG_FILE=${CONFIG_PATH}`,
    "-e",
    "AWS_REGION",
    ...PROXY_ENV.flatMap((p) => ["-e", p]),
    { when: o.caBundle, words: ["-e", `NODE_EXTRA_CA_CERTS=${CA_MOUNT}`] },
    { when: o.approvedExpiry, words: ["-e", `${APPROVED_SETUP_EXPIRY_ENV}=${o.approvedExpiry}`] },
    { when: o.expires, words: ["-e", `${SESSION_EXPIRES_ENV}=${o.expires}`] },
    { when: o.bootstrapMfa, words: ["-e", `${BOOTSTRAP_MFA_ENV}=${o.bootstrapMfa}`] },
    { when: o.mfaDeviceProblem, words: ["-e", `${MFA_DEVICE_PROBLEM_ENV}=${o.mfaDeviceProblem}`] },
    { when: o.mfaStarted, words: ["-e", `${MFA_STARTED_ENV}=${o.mfaStarted}`] },
    "-e",
    `${TRUST_ROOT_ENV}=${o.trustRoot}`,
    { when: journalHost, words: ["-e", `${JOURNAL_HOST_VAR}=${journalHost}`] },
    { when: o.goRun, words: ["-e", `${GO_RUN_ENV}=${o.goRun}`] },
    { when: o.sourceProfile, words: ["-e", `${SOURCE_PROFILE_ENV}=${o.sourceProfile}`] },
    { when: o.terminalHint, words: ["-e", "WARDEN_SETUP_TERMINAL_HINT=1"] },
    { when: o.removalChoice, words: ["-e", `${REMOVAL_CHOICE_ENV}=${o.removalChoice}`] },
    o.image,
    "--permission",
    ...LAUNCHER_FS_READ.map((p) => `--allow-fs-read=${p}`),
    ...LAUNCHER_FS_WRITE.map((p) => `--allow-fs-write=${p}`),
    "--disallow-code-generation-from-strings",
    "--use-env-proxy",
    // Node's one notice that its proxy agent is experimental, by its code alone, so nothing prints above the
    // trust card when a proxy is set; every other warning still prints.
    `--disable-warning=${PROXY_AGENT_WARNING}`,
    SETUP_ENTRY,
    ...o.args,
    { when: forwardLicense, words: ["--license", LICENSE_MOUNT] },
  ];
}

export function launcherRunArgv(o: LauncherRun): string[] {
  if (o.handoffDir !== undefined && (o.args[0] !== "setup" || o.args[1] !== "session-handoff"))
    throw new Error("The private handoff mount is restricted to setup session-handoff");
  return runParts(o).flatMap((p) => (typeof p === "string" ? [p] : p.when === undefined ? [] : [...p.words]));
}

// The shell form: each launcher-supplied value is a quoted variable; an optional run expands only when it is set.
const SHELL_VARS: LauncherRun = {
  engine: "@@wd_engine",
  tty: "@@wd_tty",
  user: "@@wd_user",
  userns: "@@wd_userns",
  network: "@@wd_net",
  bundle: "@@wd_bundle",
  creds: "@@wd_creds",
  approvedSource: "@@wd_approved_source",
  approvedExpiry: "@@wd_approved_expiry",
  estate: "@@wd_estate",
  journalHost: "@@wd_journal_host",
  trust: "@@wd_trust",
  trustRoot: "@@wd_trust_root",
  license: "@@wd_license",
  legacyDeploymentDir: "@@wd_legacy_deployment",
  handoffDir: "@@wd_handoff_mount",
  caBundle: "@@wd_ca",
  expires: "@@wd_expires",
  sourceProfile: "@@wd_source_profile",
  bootstrapMfa: "@@wd_bootstrap_proof",
  mfaDeviceProblem: "@@wd_mfa_problem",
  mfaStarted: "@@wd_go_at",
  goRun: "@@wd_go_run",
  removalChoice: "@@wd_choice",
  terminalHint: "@@wd_terminal_hint",
  image: "@@wd_image",
  args: ["@@@"],
};

function shellWord(w: string): string {
  if (w.includes("@@")) return `"${w.replace(/@@([a-z_@]+)/g, (_, v: string) => `$${v}`)}"`;
  if (/^[A-Za-z0-9_./:=,+-]+$/.test(w)) return w;
  throw new Error(`run line word needs quoting: ${w}`);
}

function shellPart(p: Part): string[] {
  if (typeof p === "string") return [shellWord(p)];
  const v = /^@@(wd_[a-z_]+)$/.exec(p.when ?? "")?.[1];
  if (v === undefined) throw new Error("an optional run needs its variable");
  return p.words.map((w) => `\${${v}:+${shellWord(w)}}`);
}

function shellLine(parts: Part[]): string {
  const words = parts.flatMap(shellPart);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    if (cur !== "" && cur.length + w.length + 1 > 100) {
      lines.push(cur);
      cur = w;
    } else cur = cur === "" ? w : `${cur} ${w}`;
  }
  lines.push(cur);
  return lines.join(" \\\n    ");
}

// ---- the read-only commands, in the deployed entry ----

export const READER_CONFIG_MOUNT = "/etc/wardensec/config.yaml";
export const WORK_DIR = "/work";
export const DEPLOYED_FS_READ: readonly string[] = ["/app", "/etc/wardensec", "/tmp", SESSION_DIR, CA_DIR, WORK_DIR];
export const DEPLOYED_FS_WRITE: readonly string[] = ["/tmp", WORK_DIR];

export type DeployedRun = Pick<
  LauncherRun,
  "engine" | "tty" | "user" | "userns" | "network" | "creds" | "caBundle" | "image" | "args"
> & {
  reader?: string | undefined;
  work?: string | undefined;
};

function deployedRunParts(o: DeployedRun): Part[] {
  return [
    o.engine,
    "run",
    "--rm",
    o.tty,
    "--pull",
    "never",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--pids-limit",
    "256",
    "--memory",
    "2g",
    "--user",
    o.user,
    { when: o.userns, words: ["--userns", o.userns ?? ""] },
    { when: o.network, words: ["--network", o.network ?? ""] },
    "--tmpfs",
    "/tmp:rw,size=64m",
    "-v",
    `${o.creds}:${CREDENTIALS_MOUNT}:ro`,
    { when: o.reader, words: ["-v", `${o.reader}:${READER_CONFIG_MOUNT}:ro`] },
    { when: o.work, words: ["-v", `${o.work}:${WORK_DIR}`, "-w", WORK_DIR] },
    { when: o.caBundle, words: ["-v", `${o.caBundle}:${CA_MOUNT}:ro`] },
    "-e",
    `AWS_PROFILE=${LAUNCHER_SESSION_PROFILE}`,
    "-e",
    `AWS_SHARED_CREDENTIALS_FILE=${CREDENTIALS_MOUNT}`,
    "-e",
    `AWS_CONFIG_FILE=${CONFIG_PATH}`,
    "-e",
    "AWS_REGION",
    ...PROXY_ENV.flatMap((p) => ["-e", p]),
    { when: o.caBundle, words: ["-e", `NODE_EXTRA_CA_CERTS=${CA_MOUNT}`] },
    o.image,
    "--permission",
    ...DEPLOYED_FS_READ.map((p) => `--allow-fs-read=${p}`),
    ...DEPLOYED_FS_WRITE.map((p) => `--allow-fs-write=${p}`),
    "--disallow-code-generation-from-strings",
    "--use-env-proxy",
    `--disable-warning=${PROXY_AGENT_WARNING}`,
    DEPLOYED_ENTRY,
    ...o.args,
  ];
}

export function deployedRunArgv(o: DeployedRun): string[] {
  return deployedRunParts(o).flatMap((p) => (typeof p === "string" ? [p] : p.when === undefined ? [] : [...p.words]));
}

const DEPLOYED_SHELL_VARS: DeployedRun = {
  engine: "@@wd_engine",
  tty: "@@wd_tty",
  user: "@@wd_user",
  userns: "@@wd_userns",
  network: "@@wd_net",
  creds: "@@wd_creds",
  reader: "@@wd_reader",
  work: "@@wd_work",
  caBundle: "@@wd_ca",
  image: "@@wd_image",
  args: ["@@@"],
};

/** The read-only commands the deployed entry runs; `files`: the current directory is mounted for them. */
export const LAUNCHER_DEPLOYED_TABLE = Object.freeze({
  authority: { files: true },
  license: { files: true },
  selfplay: { files: true },
  show: { files: false },
  assurance: { files: false },
  "post-quantum": { files: true },
  cluster: { files: false },
  verify: { files: false },
} as const satisfies Record<string, { files: boolean }>);

export const LAUNCHER_VERIFY_DEPLOYED = Object.freeze(["--chain", "--ledger", "--defend", "--expect-seal"] as const);

/**
 * The launcher's command table at launch: what each launcher command hands the setup entry, by tree.
 */
export const LAUNCHER_SETUP_TABLE = Object.freeze({
  setup: { tree: "installer", argv: ["setup"] },
  upgrade: { tree: "installer", argv: ["setup", "upgrade", "--to", "<release>"] },
  rollback: { tree: "installer", argv: ["setup", "rollback", "--to", "<release>"] },
  refresh: { tree: "installer", argv: ["setup", "refresh"] },
  "door reissue": { tree: "own", argv: ["setup", "door", "reissue", "<e-mail>"] },
  // the door's state, read only, and the setup words, both named on cards and template outputs.
  door: { tree: "own", argv: ["setup", "door"] },
  "setup code": { tree: "own", argv: ["setup", "code"] },
  "setup receipt": { tree: "installer", argv: ["setup", "receipt"] },
  // the deploy window read back, under the administrator's own session.
  "setup window-status": { tree: "own", argv: ["setup", "window-status"] },
  "embers create": { tree: "admin", argv: ["setup", "embers", "create"] },
  uninstall: { tree: "admin", argv: ["setup", "uninstall"] },
  // the base's repair, under the AWS administrator's own session, from the newest verified release.
  "base-update": { tree: "own", argv: ["setup", "base-update"] },
  "base-update --plan": { tree: "own", argv: ["setup", "base-update", "--plan"] },
  // (wiring audit 2, B7): the Footprint, Defend's undo printed, and a keeper's authenticated confirmation.
  footprint: { tree: "own", argv: ["setup", "footprint"] },
  "footprint --json": { tree: "own", argv: ["setup", "footprint", "--json"] },
  "footprint --uninstall-plan": { tree: "own", argv: ["setup", "footprint", "--uninstall-plan"] },
  "footprint --after-uninstall": { tree: "own", argv: ["setup", "footprint", "--after-uninstall"] },
  "footprint --plain": { tree: "own", argv: ["setup", "footprint", "--plain"] },
  "defend on": { tree: "own", argv: ["setup", "defend", "on"] },
  "defend on --full": { tree: "own", argv: ["setup", "defend", "on", "--full"] },
  "alerts confirm": { tree: "own", argv: ["setup", "alerts", "confirm"] },
  "defend undo --print": { tree: "own", argv: ["setup", "defend", "undo", "--print", "<act12>"] },
  "defend confirm": { tree: "own", argv: ["setup", "defend", "confirm", "<token>"] },
  // (wiring audit 2, B8): the organisation hand-off bundle, written from the hub account's own reads.
  "handoff org": { tree: "own", argv: ["setup", "handoff", "org"] },
  // the organisation guards' count, read only, under the organisation admin's own session.
  org: { tree: "own", argv: ["setup", "org", "<hub-account-id>", "<ou-id>"] },
  // the organisation's door, its one write, under the management account administrator's own session.
  "org --admin-door": { tree: "own", argv: ["setup", "org", "--admin-door"] },
  // Standalone keeper-signed console switching and administrator-owned removal.
  "edge stop": { tree: "own", argv: ["setup", "edge", "stop"] },
  "edge stop --during-upgrade": { tree: "own", argv: ["setup", "edge", "stop", "--during-upgrade"] },
  "edge start": { tree: "own", argv: ["setup", "edge", "start"] },
  "edge remove": { tree: "own", argv: ["setup", "edge", "remove"] },
  "edge remove --address": { tree: "own", argv: ["setup", "edge", "remove", "--address"] },
  show: { tree: "own", argv: ["setup", "reader"] },
} as const satisfies Record<string, { tree: "installer" | "own" | "admin"; argv: readonly string[] }>);

/** Commands the console replaced (refused COMMAND_ON_CONSOLE). */
export const LAUNCHER_ON_CONSOLE = Object.freeze(
  Object.keys(RELOCATED_COMMAND_HELP) as (keyof typeof RELOCATED_COMMAND_HELP)[],
);
/** The launcher's own commands, which run no setup image. */
export const LAUNCHER_LOCAL = Object.freeze([
  "try",
  "status",
  "releases",
  "bundle",
  "verify",
  "version",
  "help",
] as const);

export const RUN_LINE_BEGIN = "# >>> run_line from tools/setup-cmd.ts (generated; edit the generator, not this copy)";
export const RUN_LINE_END = "# <<< run_line";

// The same validated launcher options feed early approval and MFA recovery.
// Save the requested target before selection can change the installer release.
// Printed where local cleanup is named. It takes no other option, so it carries no profile or release.
const CLEANUP_COMMAND = "warden uninstall --cleanup";
// Cleanup never deletes a saved local look: the person clears it with its own command first.
const TRIAL_CLEAR_COMMAND = "warden try --clear";
const TRIAL_REGION_COMMAND = "warden try --region us-east-1";

const RETRY_SHELL = [
  "wd_with_profile() {",
  "  wd_rp=${AWS_PROFILE:-${AWS_DEFAULT_PROFILE-}}",
  "  case $wd_rp in",
  "    '') printf '%s' \"$1\" ;;",
  '    *[!A-Za-z0-9_.@+=,-]*) printf \'%s --profile=%s%s\' "${1%% *}" "$(wd_quote_argument "$wd_rp")" "${1#warden}" ;;',
  '    *) printf \'%s --profile=%s%s\' "${1%% *}" "$wd_rp" "${1#warden}" ;;',
  "  esac",
  "}",
  "",
  // Quote a path for the shell command printed in a refusal.
  "wd_quote_argument() {",
  "  printf \"'\"; printf '%s' \"$1\" | sed \"s/'/'\\\\\\\\''/g\"; printf \"'\"",
  "}",
  "",
  // Use the same validated scope for an age refusal and for the non-interactive terminal handoff.
  "wd_early_command() {",
  // The local look has two names; the command printed is the one that was run.
  '  [ "$1" != try ] || [ -z "${wd_trial_pq-}" ] || set -- "post-quantum --local" "$2"',
  '  wd_hint_command=$(wd_release_command "$1" "$2")',
  '  [ -z "${wd_bundle_file-}" ] || wd_hint_command="$wd_hint_command --bundle $(wd_quote_argument "$wd_bundle_file")"',
  '  [ -z "$wd_license" ] || wd_hint_command="$wd_hint_command --license $(wd_quote_argument "$wd_license")"',
  '  case $1 in base-update | upgrade | rollback) wd_hint_command="$wd_hint_command${wd_plan:+ --plan}${wd_psha:+ --plan-sha $wd_psha}" ;; esac',
  '  if [ "$1" = "setup eks-access" ]; then wd_hint_command="$wd_hint_command${wd_psha:+ --plan-sha $wd_psha}${wd_resume_opts-}"; fi',
  '  wd_hint_command="$wd_hint_command${wd_hosting:+ --hosting $wd_hosting}${wd_region:+ --region $wd_region}"',
  '  wd_hint_command="$wd_hint_command${wd_expected_account:+ --expect-account $wd_expected_account --expect-partition $wd_expected_partition}${wd_cluster_hint:+ --hint-cluster $wd_cluster_hint}${wd_trial_keep:+ --keep}"',
  '  wd_hint_command="$wd_hint_command${wd_preview:+ --preview}${wd_skip_restoration:+ --skip-restoration}${wd_confirm_install:+ --confirm-install $wd_confirm_install}"',
  '  wd_with_profile "$wd_hint_command${wd_wait:+ --wait} --now"',
  "}",
  "",
  // A refusal can suggest a release from the previously verified local index without contacting the origin.
  "wd_need_now_target() {",
  '  [ -z "$wd_age" ] && [ -z "$wd_to" ] || return 0',
  "  wd_hint=$1 wd_hint_release=${2-}",
  '  [ -z "${wd_trial_pq-}" ] || wd_hint="post-quantum --local"',
  '  [ "$wd_code" != receipt ] || wd_hint="setup receipt"',
  '  if [ -z "$wd_bundle_file$wd_hint_release" ]; then',
  "    wd_hint_release=$(wd_local_now_hint 2>/dev/null) || wd_hint_release=''",
  "  fi",
  '  wd_next="warden help ${wd_hint%% *}"',
  '  if wd_relname "$wd_hint_release" && [ -z "${wd_deployment-}" ] && [ "$wd_hint" != upgrade ] && [ "$wd_hint" != "setup receipt" ]; then',
  '    wd_next=$(wd_early_command "$wd_hint" "$wd_hint_release")',
  "  fi",
  '  wd_die USAGE "--now needs the release named. Select the exact release before starting early." "" "$wd_next" # @refusal USAGE LOCAL',
  "}",
  "",
  // A finished removal leaves this machine's record of the install in place. Say where it is and how it goes, only
  // once the receipt of a finished removal is there: a preview, a declined plan or a removal still waiting writes none.
  "wd_local_left() {",
  '  [ -f "$wd_data/estate/removal-complete" ] && [ ! -L "$wd_data/estate/removal-complete" ] || return 0',
  `  wd_say "" "This machine still holds the local record of this install, in $(wd_quote_argument "$wd_data")." "To remove it, with the setup images it downloaded:" "  ${CLEANUP_COMMAND}"`,
  "}",
  "",
  "wd_retry_context() {",
  '  case "$wd_cmd:$wd_verb" in',
  '    setup:eks-access) wd_resume_opts=$(wd_go_resume_options "$@") || return 1 ;;',
  "    setup:show | setup:do | setup:skip | setup:unskip)",
  '      [ -n "${wd_step-}" ] || wd_die USAGE "setup $wd_verb needs --step." # @refusal USAGE LOCAL',
  '      wd_resume_opts=$(wd_go_resume_options "$@") || return 1 ;;',
  "    defend: | edge:)",
  '      if [ "$1" = confirm ]; then wd_action=confirm; else wd_action=$*; fi ;;',
  "  esac",
  "}",
  "",
  "wd_mfa_retry() {",
  "  wd_prefix=''",
  "  case $wd_cmd in",
  "    setup)",
  '      if [ -n "${wd_step-}" ]; then',
  '        wd_retry=$(wd_release_command "setup $wd_verb" "$wd_rel")',
  '        wd_retry="$wd_retry --step $wd_step${wd_psha:+ --plan-sha $wd_psha}${wd_resume_opts-}"',
  "        wd_prefix=${wd_region:+AWS_REGION=$wd_region }",
  '      elif [ "${wd_verb-}" = plan ]; then',
  '        wd_retry="$(wd_release_command "setup plan" "$wd_rel")${wd_hosting:+ --hosting $wd_hosting}"',
  '      elif [ -n "${wd_verb-}" ] && [ "$wd_verb" != go ]; then',
  '        printf "Repeat the original setup %s command." "$wd_verb"; return',
  '      elif [ -z "${wd_verb-}$wd_psha" ] && [ ! -f "$wd_data/estate/answers.json" ]; then',
  '        wd_retry=$(wd_release_command setup "$wd_rel")',
  '        wd_retry="$wd_retry${wd_hosting:+ --hosting $wd_hosting}${wd_region:+ --region $wd_region}"',
  '        wd_retry="$wd_retry${wd_expected_account:+ --expect-account $wd_expected_account --expect-partition $wd_expected_partition}${wd_cluster_hint:+ --hint-cluster $wd_cluster_hint}"',
  '        [ -n "$wd_age" ] || wd_retry="$wd_retry --now"',
  '        [ -z "$wd_bundle_file" ] || wd_retry="$wd_retry --bundle $(wd_quote_argument "$wd_bundle_file")"',
  "      else",
  "        wd_retry=$(wd_release_command 'setup go' \"$wd_rel\")",
  '        wd_retry="$wd_retry${wd_psha:+ --plan-sha $wd_psha}${wd_resume_opts-}"',
  "        wd_prefix=${wd_region:+AWS_REGION=$wd_region }",
  "      fi ;;",
  '    alerts) printf "%s" "Repeat the original alerts confirm command and supply the confirmation links again."; return ;;',
  "    defend | edge)",
  '      if [ "$wd_action" = confirm ]; then printf "%s" "Repeat the original defend confirm command with its confirmation input."; return; fi',
  '      wd_retry="warden${wd_root_pin:+ --root-sha256=$wd_root_pin} $wd_cmd $wd_action" ;;',
  '    refresh) wd_retry="warden${wd_root_pin:+ --root-sha256=$wd_root_pin} refresh" ;;',
  '    footprint) wd_retry="warden${wd_root_pin:+ --root-sha256=$wd_root_pin} footprint${wd_view:+ $wd_view}" ;;',
  "    uninstall)",
  '      wd_retry="warden${wd_root_pin:+ --root-sha256=$wd_root_pin} uninstall"',
  '      [ -n "$wd_requested_age" ] || wd_retry="$wd_retry --to $wd_requested_to --now"',
  '      [ -z "$wd_bundle_file" ] || wd_retry="$wd_retry --bundle $(wd_quote_argument "$wd_bundle_file")"',
  '      wd_retry="$wd_retry${wd_wait:+ --wait}${wd_preview:+ --preview}${wd_skip_restoration:+ --skip-restoration}${wd_confirm_install:+ --confirm-install $wd_confirm_install}" ;;',
  "    upgrade | rollback)",
  '      wd_retry=$(wd_release_command "$wd_cmd" "${wd_requested_to:-$wd_rel}")',
  '      wd_retry="$wd_retry${wd_plan:+ --plan}"',
  '      [ -z "$wd_bundle_file" ] || wd_retry="$wd_retry --bundle $(wd_quote_argument "$wd_bundle_file")"',
  '      [ -z "$wd_license" ] || wd_retry="$wd_retry --license $(wd_quote_argument "$wd_license")"',
  '      [ -n "$wd_requested_age" ] || wd_retry="$wd_retry --now" ;;',
  '    *) wd_retry=$(wd_release_command "$wd_cmd" "$wd_rel") ;;',
  "  esac",
  '  printf \'%s%s\' "$wd_prefix" "$(wd_with_profile "$wd_retry")"',
  "}",
  "",
  "wd_go_resume_options() {",
  '  while [ "$#" -gt 0 ]; do',
  "    case $1 in",
  "      --full | --verbose | --yes | --long) printf ' %s' \"$1\" ;;",
  "      --parameter | --reason)",
  '        [ "$#" -gt 1 ] || return 1',
  '        printf \' %s %s\' "$1" "$(wd_quote_argument "$2")"',
  "        shift ;;",
  '      --region | --hosting | --bundle | --license | --deployment | --to | --plan-sha) [ "$#" -gt 1 ] || return 1; shift ;;',
  "    esac",
  "    shift",
  "  done",
  "}",
];

const TRIAL_SHELL = [
  // A selected socket stays fixed for the image, capture and teardown. Never consult a remote Docker context.
  "wd_trial_socket() {",
  "  wd_socket=${DOCKER_HOST-}",
  '  [ -z "$wd_socket" ] || return 0',
  '  for wd_path in /var/run/docker.sock "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/docker.sock" "${HOME-}/.docker/run/docker.sock" "${HOME-}/.docker/desktop/docker.sock" "${HOME-}/.colima/default/docker.sock" "${HOME-}/.colima/docker.sock" "${HOME-}/.orbstack/run/docker.sock" "${HOME-}/.rd/docker.sock" "${HOME-}/.lima/default/sock/docker.sock"; do',
  '    [ -S "$wd_path" ] || continue',
  '    if [ "${1-}" = probe ]; then',
  '      if [ "${2-}" = trial ]; then',
  `        wd_socket=unix://$wd_path wd_trial_docker info --format '{{.DriverStatus}}' >/dev/null 2>&1 || continue`,
  "      else",
  `        wd_ds=$(DOCKER_HOST="unix://$wd_path" docker info --format '{{.DriverStatus}}' 2>/dev/null) || continue`,
  "      fi",
  "    fi",
  "    wd_socket=unix://$wd_path; return 0",
  "  done",
  '  [ "${1-}" != probe ] || return 1',
  "  wd_socket=unix:///var/run/docker.sock",
  "}",
  'wd_trial_docker() { env -i PATH="$PATH" "$wd_docker" --host "$wd_socket" "$@"; }',
  "wd_trial_setup() {",
  '  wd_setup_next="warden${wd_root_pin:+ --root-sha256=$wd_root_pin} setup${wd_to:+ --to $wd_to}"',
  '  [ -z "$wd_bundle_file" ] || wd_setup_next="$wd_setup_next --bundle $(wd_quote_argument "$wd_bundle_file")"',
  '  wd_setup_next="$wd_setup_next${wd_hosting:+ --hosting $wd_hosting}${wd_region:+ --region $wd_region}"',
  '  wd_setup_next="$wd_setup_next${wd_expected_account:+ --expect-account $wd_expected_account --expect-partition $wd_expected_partition}${wd_cluster_hint:+ --hint-cluster $wd_cluster_hint}"',
  '  [ -n "$wd_age" ] || wd_setup_next="$wd_setup_next --now"',
  '  wd_with_profile "$wd_setup_next"',
  "}",
  "wd_helper_absent() {",
  '  wd_names=$(wd_trial_docker container ls --all --filter "name=^/$1$" --format "{{.Names}}") && [ -z "$wd_names" ]',
  "}",
  "wd_helper_remove() {",
  '  [ -n "$wd_helper" ] || return 0',
  '  wd_trial_docker rm -v "$wd_helper" >/dev/null 2>&1 || :',
  '  wd_helper_absent "$wd_helper" || return 1',
  "  wd_helper=''",
  "}",
  "wd_trial_prerequisites() {",
  '  wd_say "Checking prerequisites..."',
  "  wd_profile=${AWS_PROFILE:-${AWS_DEFAULT_PROFILE-}}",
  '  case $wd_profile in -* | *[!A-Za-z0-9_+=,.@-]*) wd_die USAGE "Invalid AWS profile name. Use --profile=<name> without spaces or a leading dash." ;; esac # @refusal USAGE LOCAL',
  '  [ "${#wd_profile}" -le 128 ] || wd_die USAGE "Use an AWS profile name of at most 128 characters." # @refusal USAGE LOCAL',
  "  wd_next=$(wd_trial_setup)",
  "  case $(uname -s) in",
  "    Linux) ;;",
  '    Darwin) wd_die ARCH "The local look currently requires Linux. On macOS, save your answers with the command below, then run warden setup plan to preview the install. Warden makes no AWS changes until you approve the plan." "" "$wd_next" ;; # @refusal ARCH LOCAL',
  '    *) wd_die ARCH "Run the local look on Linux with Docker and Node.js 22.21 or later." "" "$wd_next" ;; # @refusal ARCH LOCAL',
  "  esac",
  '  wd_docker=$(command -v docker) && case $wd_docker in /*) [ -x "$wd_docker" ] ;; *) false ;; esac ||',
  '    wd_die ENGINE_MISSING "Install Docker on PATH for the local look." "" "$wd_next" # @refusal ENGINE_MISSING LOCAL',
  "  wd_node=$(unset NODE_OPTIONS NODE_PATH; node -p 'process.versions.node' 2>/dev/null) &&",
  "    printf '%s\\n' \"$wd_node\" | LC_ALL=C awk -F. 'NF == 3 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && ($1+0 > 22 || ($1+0 == 22 && $2+0 >= 21)) { ok=1 } END { exit !(NR == 1 && ok) }' ||",
  '    wd_die ENGINE_MISSING "Install Node.js 22.21 or later on PATH for the local look." "" "$wd_next" # @refusal ENGINE_MISSING LOCAL',
  "  wd_trial_socket probe trial || wd_trial_socket",
  '  case $wd_socket in unix:///?*) ;; *) wd_die ENGINE_DOWN "Set DOCKER_HOST to a local Unix socket (unix:///absolute/path)." "" "$wd_next" ;; esac # @refusal ENGINE_DOWN LOCAL',
  '  case $wd_socket in *[[:cntrl:]?#]*) wd_die ENGINE_DOWN "Use a local Docker socket path without control characters, a query or a fragment." "" "$wd_next" ;; esac # @refusal ENGINE_DOWN LOCAL',
  "  wd_path=${wd_socket#unix://}",
  '  if [ -S "$wd_path" ] && [ ! -w "$wd_path" ]; then',
  '    wd_die ENGINE_DOWN "Permission denied at the selected Docker socket. Ask the host administrator for access." "" "$wd_next" # @refusal ENGINE_DOWN LOCAL',
  "  fi",
  `  wd_ds=$(wd_trial_docker info --format '{{.DriverStatus}}' 2>/dev/null) || wd_die ENGINE_DOWN "Start the Docker daemon and check the local socket selected by DOCKER_HOST." "" "$wd_next" # @refusal ENGINE_DOWN LOCAL`,
  `  wd_security=$(wd_trial_docker info --format '{{.SecurityOptions}}' 2>/dev/null) || wd_die ENGINE_DOWN "Could not read Docker security settings." "" "$wd_next" # @refusal ENGINE_DOWN LOCAL`,
  "  case $wd_security in",
  '    *name=rootless* | *name=userns*) wd_die ENGINE_DOWN "The local look requires rootful Docker without user namespace remapping. Use setup with this engine instead." "" "$wd_next" ;; # @refusal ENGINE_DOWN LOCAL',
  "  esac",
  '  if [ -n "${HTTPS_PROXY-}${https_proxy-}${HTTP_PROXY-}${http_proxy-}${NODE_EXTRA_CA_CERTS-}${AWS_CA_BUNDLE-}${SSL_CERT_FILE-}${CURL_CA_BUNDLE-}" ]; then',
  '    wd_say "The AWS CLI uses your workstation network settings. The isolated local look requires direct TLS access to AWS with public certificates. If your network requires a proxy or private CA, use setup instead:" "  $wd_next" >&2',
  "  fi",
  '  command -v aws >/dev/null 2>&1 || wd_die AWS_CLI_MISSING "Install AWS CLI v2 on PATH before starting the local look." "" "$wd_next" # @refusal AWS_CLI_MISSING LOCAL',
  "  wd_trial_export_supported ||",
  '    wd_die AWS_CLI_TOO_OLD "Install AWS CLI v2 with configure export-credentials." "" "$wd_next" # @refusal AWS_CLI_TOO_OLD LOCAL',
  "}",
  // A later release carries other helpers than this launcher, so the hashes come from the selected release's own
  // launcher, whose signed record wd_fetched has checked. It is read as text and never run. The [;] keeps this
  // pattern off the one line checkLauncher counts.
  "wd_trial_pins() {",
  "  wd_nl='",
  "'",
  `  wd_pins=$(LC_ALL=C grep -E '^set -eu[;] WD_TRIAL_HELPER_SHA256=[0-9a-f]{64} WD_TRIAL_HOST_SHA256=[0-9a-f]{64}$' "$wd_rd/warden") || wd_pins=''`,
  '  case $wd_pins in "" | *"$wd_nl"*) wd_die FILE_HASH "This release does not include signed local look helpers." ;; esac # @refusal FILE_HASH LOCAL',
  "  wd_pin_viewer=${wd_pins#*WD_TRIAL_HELPER_SHA256=} wd_pin_viewer=${wd_pin_viewer%% *}",
  "  wd_pin_host=${wd_pins##*=}",
  // Later launchers and the release check read the built-in hash line. This launcher only names it, for shellcheck.
  '  : "${WD_TRIAL_HELPER_SHA256-}" "${WD_TRIAL_HOST_SHA256-}"',
  "}",
  "wd_trial() {",
  "  wd_trial_prerequisites",
  '  if [ -n "$wd_bundle_file" ]; then wd_unbundle "$wd_bundle_file"; wd_verify_bundle; fi',
  "  wd_region=${wd_region:-${AWS_REGION:-${AWS_DEFAULT_REGION-}}}",
  '  if [ -z "$wd_region" ]; then wd_region=$(aws configure get region ${wd_profile:+--profile "$wd_profile"} 2>/dev/null) || wd_region=\'\'; fi',
  `  wd_region_ok "$wd_region" || wd_die USAGE "Choose one AWS Region, for example --region us-east-1." "" "$(wd_with_profile "${TRIAL_REGION_COMMAND}")" # @refusal USAGE LOCAL`,
  '  [ -n "$wd_expected_account" ] || { [ -t 0 ] && [ -t 1 ]; } || wd_die TERMINAL_REQUIRED "Give --expect-account, --expect-partition and --region for a noninteractive look." # @refusal TERMINAL_REQUIRED LOCAL',
  // The release is checked before anything is asked: a release too young to use refuses before the person types.
  "  wd_fetched",
  "  wd_trial_pins",
  '  if [ -z "$wd_expected_account" ]; then',
  // A typed account may carry the spaces or dashes the AWS console shows. Three tries, then the command stops.
  "    wd_tries=0",
  "    while :; do",
  '      wd_say "Enter the 12-digit ID of the AWS account to read in $wd_region with ${wd_profile:+profile }${wd_profile:-your default AWS sign-in}:"',
  "      IFS= read -r wd_account || return 1",
  "      wd_account=$(printf '%s' \"$wd_account\" | tr -d ' \\t\\r-')",
  "      case $wd_account in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) break ;; esac",
  "      wd_tries=$((wd_tries + 1))",
  '      [ "$wd_tries" -lt 3 ] || wd_die USAGE "An AWS account ID has 12 digits, such as 1234-5678-9012. Nothing was read." # @refusal USAGE LOCAL',
  '      wd_say "That is not a 12-digit AWS account ID. Try again."',
  "    done",
  '    wd_handover_option --expect-account "$wd_account"',
  "    case $wd_region in cn-*) wd_expected_partition=aws-cn ;; us-gov-*) wd_expected_partition=aws-us-gov ;; *) wd_expected_partition=aws ;; esac",
  "    wd_handover_inputs",
  "  fi",
  "  wd_a=$(wd_arch) wd_engine=wd_trial_docker",
  "  wd_image_pick",
  '  wd_host="$wd_w/trial-host.mjs" wd_viewer="$wd_w/trial-viewer.mjs"',
  '  wd_nonce=$(env -i PATH="$PATH" node -p \'require("node:crypto").randomBytes(16).toString("hex")\') &&',
  "    printf '%s\\n' \"$wd_nonce\" | LC_ALL=C grep -Exq '[0-9a-f]{32}' && wd_helper_absent \"wd-trial-helpers-$wd_nonce\" ||",
  '    wd_die IMAGE_LOAD "Could not reserve a Docker name for the trial helper." # @refusal IMAGE_LOAD LOCAL',
  "  wd_helper=wd-trial-helpers-$wd_nonce",
  '  wd_copy=$(wd_trial_docker create --name "$wd_helper" --pull never --network none --read-only --tmpfs /tmp:ro,nosuid,nodev,noexec "$wd_image") ||',
  '    wd_die IMAGE_LOAD "The trial image could not be opened." # @refusal IMAGE_LOAD LOCAL',
  '  wd_hex "$wd_copy" || wd_die IMAGE_LOAD "Docker did not return a container id." # @refusal IMAGE_LOAD LOCAL',
  "  wd_copied=''",
  // The engine's own "Successfully copied" lines stay off the screen; the size and hash checks below catch a failed copy.
  '  wd_trial_docker cp "$wd_copy:/opt/wardensec/trial/trial-host.mjs" "$wd_host" >/dev/null 2>&1 &&',
  '    wd_trial_docker cp "$wd_copy:/opt/wardensec/trial/trial-viewer.mjs" "$wd_viewer" >/dev/null 2>&1 && wd_copied=1',
  '  wd_helper_remove || wd_die IMAGE_LOAD "Docker could not confirm removal of $wd_helper. Check the Docker daemon." # @refusal IMAGE_LOAD LOCAL',
  '  [ -n "$wd_copied" ] && [ -f "$wd_host" ] && [ ! -L "$wd_host" ] && [ -f "$wd_viewer" ] && [ ! -L "$wd_viewer" ] &&',
  '    [ "$(wd_sha "$wd_host")" = "$wd_pin_host" ] && [ "$(wd_sha "$wd_viewer")" = "$wd_pin_viewer" ] ||',
  '    wd_die FILE_HASH "The local look helpers do not match the ones release $wd_rel signed." # @refusal FILE_HASH LOCAL',
  '  set -- "--directory=$wd_data/trial" "--helper=$wd_viewer" "--release=$wd_rel" "--image=$wd_image" "--root-sha256=$wd_root1" --resolve-source',
  '  set -- "$@" "--expect-account=$wd_expected_account" "--expect-partition=$wd_expected_partition" "--region=$wd_region"',
  '  set -- "$@" ${wd_profile:+"--profile-name=$wd_profile"} ${wd_bundle_file:+"--bundle=$wd_bundle_file"} ${wd_trial_keep:+--keep} ${wd_trial_pq:+--post-quantum}',
  '  set -- "$@" ${wd_hosting:+"--hosting=$wd_hosting"} ${wd_cluster_hint:+"--hint-cluster=$wd_cluster_hint"}',
  '  [ -n "$wd_age" ] || set -- "$@" --early',
  // Ctrl-C reaches this shell and the host together. The host cleans up and its status says how that ended, so the
  // shell waits for it and passes it on. `exec` leaves no second shell in between to end first.
  "  wd_ended=0; trap ':' INT",
  '  (unset NODE_OPTIONS NODE_PATH; export DOCKER_HOST="$wd_socket"; exec node "$wd_host" "$@") || wd_ended=$?',
  "  trap 'exit 1' INT; return \"$wd_ended\"",
  "}",
];

const HANDOVER_SHELL = [
  "wd_handover_option() {",
  '  [ "$#" = 2 ] && [ -n "$2" ] && [ "${2#--}" = "$2" ] || wd_die USAGE "$1 needs a value." # @refusal USAGE LOCAL',
  "  case $1 in",
  "    --expect-account)",
  '      case $2 in *[!0-9]*) wd_die USAGE "--expect-account needs a 12-digit AWS account." ;; esac # @refusal USAGE LOCAL',
  `      [ -z "$wd_expected_account" ] && printf '%s\\n' "$2" | LC_ALL=C grep -Eqx '${HANDOVER_ACCOUNT}' || wd_die USAGE "--expect-account needs one 12-digit AWS account." # @refusal USAGE LOCAL`,
  "      wd_expected_account=$2 ;;",
  "    --expect-partition)",
  '      [ -z "$wd_expected_partition" ] || wd_die USAGE "--expect-partition takes one AWS partition." # @refusal USAGE LOCAL',
  `      case $2 in ${HANDOVER_PARTITIONS.join(" | ")}) wd_expected_partition=$2 ;; *) wd_die USAGE "--expect-partition needs an AWS partition." ;; esac ;; # @refusal USAGE LOCAL`,
  "    --hint-cluster)",
  '      wd_cluster_hint=""',
  "      case $2 in *[!A-Za-z0-9_-]*) return 0 ;; esac",
  `      if printf '%s\\n' "$2" | LC_ALL=C grep -Eqx '${HANDOVER_CLUSTER}'; then wd_cluster_hint=$2; fi ;;`,
  "  esac",
  "}",
  "wd_handover_inputs() {",
  '  [ -n "$wd_expected_account$wd_expected_partition" ] || return 0',
  '  [ -n "$wd_expected_account" ] && [ -n "$wd_expected_partition" ] && [ -n "$wd_region" ] ||',
  '    wd_die USAGE "Use --expect-account, --expect-partition and --region together." # @refusal USAGE LOCAL',
  "  case $wd_region in cn-*) wd_region_partition=aws-cn ;; us-gov-*) wd_region_partition=aws-us-gov ;; *) wd_region_partition=aws ;; esac",
  '  [ "$wd_expected_partition" = "$wd_region_partition" ] ||',
  '    wd_die EXPECTED_PARTITION_MISMATCH "Region $wd_region is in $wd_region_partition, but the command expected $wd_expected_partition." # @refusal EXPECTED_PARTITION_MISMATCH LOCAL',
  "}",
  "wd_handover_identity() {",
  '  [ -n "$wd_expected_account" ] || return 0',
  '  case $wd_arn in "arn:aws:iam::$wd_acct:"?* | "arn:aws:sts::$wd_acct:"?* | "arn:aws-cn:iam::$wd_acct:"?* | "arn:aws-cn:sts::$wd_acct:"?* | "arn:aws-us-gov:iam::$wd_acct:"?* | "arn:aws-us-gov:sts::$wd_acct:"?*) ;;',
  '    *) wd_die CALLER "AWS returned an account and ARN that could not be matched." ;; esac # @refusal CALLER PREFLIGHT',
  '  [ "$wd_expected_account" = "$wd_acct" ] ||',
  '    wd_die EXPECTED_ACCOUNT_MISMATCH "Setup expected AWS account $wd_expected_account in $wd_reg. Your sign-in is in $wd_acct." # @refusal EXPECTED_ACCOUNT_MISMATCH PREFLIGHT',
  "  wd_seen_partition=${wd_arn#arn:}; wd_seen_partition=${wd_seen_partition%%:*}",
  '  [ "$wd_expected_partition" = "$wd_seen_partition" ] ||',
  '    wd_die EXPECTED_PARTITION_MISMATCH "Setup expected partition $wd_expected_partition in $wd_reg. Your sign-in is in $wd_seen_partition." # @refusal EXPECTED_PARTITION_MISMATCH PREFLIGHT',
  "}",
  "wd_handover_recheck() {",
  '  [ -n "$wd_expected_account" ] || return 0',
  `  [ "$(wd_aws sts get-caller-identity --query '[Account,Arn]' --output text 2>/dev/null)" = "$wd_who" ] ||`,
  '    wd_die CALLER "The refreshed AWS sign-in could not be matched to the caller checked for setup." # @refusal CALLER PREFLIGHT',
  "}",
  "wd_handover_hint() {",
  '  [ -n "$wd_expected_account" ] && [ "$wd_hosting" = eks ] && [ -n "$wd_cluster_hint" ] || return 0',
  '  wd_live_cluster=$(AWS_MAX_ATTEMPTS=1 wd_aws eks describe-cluster --name "$wd_cluster_hint" --query cluster.arn --output text --cli-connect-timeout 4 --cli-read-timeout 4 2>/dev/null) || return 0',
  '  [ "$wd_live_cluster" = "arn:$wd_expected_partition:eks:$wd_reg:$wd_acct:cluster/$wd_cluster_hint" ] || return 0',
  '  wd_say "Setup found the EKS cluster you selected, $wd_cluster_hint. Choose it when setup asks which cluster to use."',
  "}",
];

// Split only options with values. A switch with an attached value must still reach its refusal.
function valueOptions(): string[] {
  const switches = new Set([
    "--keep",
    "--clear",
    "--cleanup",
    "--now",
    "--plan",
    "--preview",
    "--skip-restoration",
    "--wait",
    "--json",
    "--plain",
    "--uninstall-plan",
    "--after-uninstall",
    "--yes",
    "--long",
    "--expert",
    "--full",
    "--verbose",
  ]);
  const options = [...Object.values(LAUNCHER_COMMAND_OPTIONS), ...Object.values(LAUNCHER_SETUP_VERBS)].flat();
  return [
    ...new Set([
      ...options.filter((f) => !switches.has(f)),
      "--profile",
      "--root-sha256",
      "--url-file",
      ...Object.values(DEPLOYED_OPTION_NAMES)
        .flat()
        .filter((name) => !["chain", "ledger", "defend", "verify", "json"].includes(name))
        .map((name) => `--${name}`),
    ]),
  ];
}

// Generate the host check from the same role grammar and Identity Center exception as principalOf.
// Do not forward arbitrary process or provider diagnostics. Only known causes reach the terminal.
// A step can need more time than a cached role has left. Aim ten seconds inside the CLI refresh window.
// The AWS CLI caches only the sessions it issues itself: an assumed role (role_arn) and IAM Identity Center
// (sso_start_url, sso_session). A credential_process or a pasted session is never cached, so no wait can change it:
// wd_cli_caches skips the wait and the refusal comes at once.
// The journal can veto a wait, never authorize a step. The image checks the approval again on resume.
const RENEWAL_SHELL = `WD_GO_RENEW_EXIT=${GO_RENEW_EXIT}
wd_renew_read_failed() {
  case $(cat "$wd_run/why") in
    *ExpiredToken* | *RequestExpired* | *TokenRefreshRequired* | *expired*) wd_renew_refused "$1 The session expired. For Identity Center, run $wd_sso." ;;
    *Throttl*) wd_renew_refused "$1 AWS reported Throttling." ;;
    *AccessDenied*) wd_renew_refused "$1 AWS reported AccessDenied." ;;
    *timeout* | *timed\\ out*) wd_renew_refused "$1 The request timed out." ;;
    *) wd_renew_refused "$1" ;;
  esac
}
wd_renew_principal() {
  wd_identity=\${1#*"$wd_tab"}
  [ "$wd_identity" != "$1" ] && [ "$(printf '%s\\n' "$1" | wc -l | tr -d ' ')" = 1 ] &&
    printf '%s\\n' "\${1%%"$wd_tab"*}" | LC_ALL=C grep -Eqx '[0-9]{12}' || return 1
  case $wd_identity in
    arn:*:sts::*:assumed-role/*)
      printf '%s\\n' "$wd_identity" | LC_ALL=C grep -Eqx '${ROLE_SESSION_ARN}' || return 1
      case $wd_identity in *${IDENTITY_CENTER_ROLE}*) ;; *) set -- "\${1%/*}" ;; esac ;;
    arn:*:iam::*:user/?*) ;;
    *) return 1 ;;
  esac
  printf '%s' "$1"
}
WD_EPOCH_AWK='function epoch(s, stamp, zone, t, offset) {
  stamp = substr(s, 1, 19)
  t = ep(stamp)
  if (iso(t) != stamp "Z") return -1
  zone = substr(s, 20)
  sub(/^[.][0-9]+/, "", zone)
  if (zone == "Z") return t
  if (zone !~ /^[+-]([01][0-9]|2[0-3]):[0-5][0-9]$/) return -1
  offset = substr(zone, 2, 2) * 3600 + substr(zone, 5, 2) * 60
  return t + (substr(zone, 1, 1) == "+" ? -offset : offset)
}'
wd_cache_delay() {
  wd_clock=$(date -u +%s) && wd_expiry=$(cat "$wd_run/expires") || return 1
  wd_journal=$wd_data/estate/journal.ndjson
  [ ! -L "$wd_journal" ] || return 1
  [ -e "$wd_journal" ] || wd_journal=/dev/null
  [ "$wd_journal" = /dev/null ] || [ -f "$wd_journal" ] || return 1
  LC_ALL=C awk -v now="$wd_clock" -v expiry="$wd_expiry" -v plan="$wd_psha" "$WD_TIME_AWK$WD_EPOCH_AWK"'
    /"act_id":"-","event":"approved"/ && /"status":"go"/ && index($0, "\\"plan_sha256\\":\\"" plan "\\"") {
      accepted = match($0, /"ts":"[^"]+"/) ? epoch(substr($0, RSTART + 6, RLENGTH - 7)) : -1
    }
    END {
      left = epoch(expiry) - now
      delay = left - 890
      if (now !~ /^[0-9]+$/ || left <= 900 || delay > 2800) exit 1
      if (accepted != "" && (accepted > now || now + delay >= accepted + ${APPROVAL_LIFETIME_MS / 1000})) print "approval"
      else print delay
    }' "$wd_journal"
}
wd_clock_of() {
  LC_ALL=C awk -v at="$1" -v add="\${2:-0}" "$WD_TIME_AWK$WD_EPOCH_AWK"'BEGIN { t = epoch(at); if (t < 0) exit 1; print substr(iso(t + add), 12, 5) }' 2>/dev/null
}
wd_session_ends() {
  wd_ends=$(cat "$wd_run/expires" 2>/dev/null) && wd_ends=$(wd_clock_of "$wd_ends") || wd_ends=''
  printf '%s' "\${wd_ends:+ (it ends at $wd_ends UTC)}"
}
wd_cli_caches() {
  for wd_key in role_arn sso_start_url sso_session; do
    [ -z "$(aws configure get "$wd_key" \${AWS_PROFILE:+--profile "$AWS_PROFILE"} 2>/dev/null </dev/null)" ] || return 0
  done
  return 1
}
wd_still_cached() {
  wd_same="The AWS CLI returned the same session for $wd_pn, and it is too short for the next step$(wd_session_ends)."
  case $wd_arn in
    *${IDENTITY_CENTER_ROLE}*) wd_renew_refused "$wd_same Run $wd_sso, then run the command below." ;;
    *) wd_renew_refused "$wd_same Get a fresh session for $wd_pn the same way you got this one, then run the command below." ;;
  esac
}
wd_reload_profile() {
  if [ "$wd_rc" = "$WD_GO_RENEW_EXIT" ]; then
    if [ "$1" = user ]; then
      wd_window finish || wd_renew_refused "Setup could not close the prior MFA window."
    else
      if [ -z "\${AWS_PROFILE-}" ] && [ -n "\${AWS_ACCESS_KEY_ID-}" ]; then
        wd_renew_refused "Setup cannot automatically renew AWS credentials from environment variables. Refresh your environment credentials and resume this plan."
      fi
      [ "$wd_renewals" -lt 16 ] || wd_renew_refused "Setup reached its limit of 16 automatic renewals. Resume this plan to continue, or sign in with a longer session if a step needs more time."
      wd_renewals=$((wd_renewals + 1))
    fi
  fi
  wd_retried=0
  while :; do
    wd_export_profile || wd_renew_read_failed "The AWS CLI could not load credentials for $wd_pn."
    wd_creds_file env "$wd_run/env" >"$wd_creds" || wd_renew_refused "The AWS CLI returned malformed credentials for $wd_pn."
    rm -f "$wd_run/env" || wd_renew_refused "Setup could not clear the temporary profile export."
    [ "$1" = role ] || break
    grep -q '^aws_session_token = ' "$wd_creds" || wd_renew_refused "The renewed role profile is missing a session token."
    wd_diff=0
    cmp -s "$wd_creds" "$wd_approved_source" || wd_diff=$?
    case $wd_diff in
      0) [ "$wd_rc" = "$WD_GO_RENEW_EXIT" ] || break ;;
      1) break ;;
      *) wd_renew_refused "Setup could not compare the approved and renewed sessions." ;;
    esac
    [ "$wd_retried" = 0 ] && wd_cli_caches && wd_delay=$(wd_cache_delay) || wd_still_cached
    [ "$wd_delay" != approval ] || wd_renew_refused "The wait for fresh credentials would exceed the approval window. Sign in again before resuming."
    wd_say "Your AWS session on $wd_pn is too short for the next step$(wd_session_ends)." \\
      "The AWS CLI issues a new session 15 minutes before the old one ends: waiting $((wd_delay / 60)) min $((wd_delay % 60)) s. Leave this running: setup continues on its own."
    sleep "$wd_delay" || wd_renew_refused "The wait for a new AWS session was interrupted. Run the command below to continue."
    wd_retried=1
  done
  wd_renewed=$(wd_aws sts get-caller-identity --query '[Account,Arn]' --output text 2>"$wd_run/why") ||
    wd_renew_read_failed "AWS could not verify the renewed caller for $wd_pn."
  wd_before=$(wd_renew_principal "$wd_who") && wd_after=$(wd_renew_principal "$wd_renewed") ||
    wd_renew_refused "Setup could not verify the renewed caller. The account or ARN was missing or malformed."
  [ "$wd_before" = "$wd_after" ] || wd_renew_refused "The renewed AWS sign-in is not $wd_arn in account $wd_acct, the caller that approved this plan."
  [ "$1" = role ] && [ "$wd_diff" = 1 ] || return 0
  wd_fresh_expiry=$(cat "$wd_run/expires") || wd_renew_refused "Setup could not read the renewed session expiry."
  case $wd_fresh_expiry in '' | unknown | profile-file:*) wd_renew_refused "The AWS CLI did not return the renewed session expiry." ;; esac
  cp "$wd_creds" "$wd_approved_source" || wd_renew_refused "Setup could not save the renewed session."
  wd_approved_expiry=$wd_fresh_expiry
}`;

// The shell that feeds the run line: the container's user, the caller's CA bundle, each verb's closed options.
// Built from the same parsers that verify the mounted release. No code comes from the mirror.
function nodeBundle(entry: "launcher-verifier" | "launcher-trial-clear"): string {
  const bundle = buildSync({
    entryPoints: [fileURLToPath(new URL(`./release/${entry}.ts`, import.meta.url))],
    platform: "node",
    format: "cjs",
    target: "node22",
    bundle: true,
    minify: true,
    write: false,
  }).outputFiles[0];
  if (!bundle) throw new Error("LAUNCHER_VERIFIER_MISSING");
  return bundle.text;
}

// Keep the offline cleanup bundle separate from the setup commands, which also run as a single shell argument.
export function launcherTrialClearShell(): string {
  return [
    "wd_trial_clear() {",
    '  if [ ! -e "$wd_data/trial" ] && [ ! -L "$wd_data/trial" ]; then wd_say "There is no local snapshot to remove."; return; fi',
    "  wd_trial_socket",
    `  env -i PATH="$PATH" DOCKER_HOST="$wd_socket" node --input-type=commonjs - "$wd_data/trial" <<'WD_TRIAL_CLEAR'`,
    nodeBundle("launcher-trial-clear") + "WD_TRIAL_CLEAR",
    "}",
  ].join("\n");
}

// The run-line routines are also invoked in a single shell argument. Keep the standalone
// verifier bundle beside them in the shipped launcher, as with the trial cleanup bundle.
export function launcherVerifierShell(): string {
  return `wd_verifier() {
  NODE_OPTIONS='' NODE_PATH='' node --input-type=commonjs - "$@" <<'WD_VERIFIER'
${nodeBundle("launcher-verifier")}WD_VERIFIER
}`;
}

function verifierShell(): string {
  return (
    // Check runtime support with a fixed public key independent of the root being read.
    String.raw`wd_node_support() {
  NODE_OPTIONS='' NODE_PATH='' node --input-type=commonjs -e '
    const crypto = require("node:crypto");
    const key = Buffer.alloc(2614);
    key.write("30820a32300b060960864801650304031303820a2100", "hex");
    const pub = crypto.createPublicKey({key, format: "der", type: "spki"});
    crypto.verify(null, Buffer.alloc(0), pub, Buffer.alloc(4627));
  ' >/dev/null 2>&1
}

wd_finish_local() {
  wd_blocked=$(wd_verifier inspect "$wd_data" "${"$"}{HOME-}" "$$") || {
    wd_path=$wd_data/${"$"}{wd_blocked#* }
    case $wd_blocked in
      "unknown trial") wd_die SETUP_RECORD "A saved local look is still in $(wd_quote_argument "$wd_path"). Clear it with the command below, then run cleanup again. Nothing was removed." "" "${TRIAL_CLEAR_COMMAND}" ;; # @refusal SETUP_RECORD LOCAL
      "unknown "*) wd_die SETUP_RECORD "Cleanup removes only files it knows are Warden's, and $(wd_quote_argument "$wd_path") is not one. Move or delete it, then run the command below. Nothing was removed." "" "${CLEANUP_COMMAND}" ;; # @refusal SETUP_RECORD LOCAL
      "foreign "*) wd_die SETUP_RECORD "Cleanup does not follow links or touch another user's files, and $(wd_quote_argument "$wd_path") is one. Move or delete it, then run the command below. Nothing was removed." "" "${CLEANUP_COMMAND}" ;; # @refusal SETUP_RECORD LOCAL
    esac
    wd_die SETUP_RECORD "Cleanup needs completed removal, an unchanged journal and only Warden files. Keep the data directory until removal is complete." # @refusal SETUP_RECORD LOCAL
  }
  : >"$wd_w/images"
  for wd_dir in "$wd_data"/releases/*; do
    [ -d "$wd_dir" ] || continue
    wd_local "${"$"}{wd_dir##*/}"
    awk '$1 == "image" && $2 ~ /^linux\/(amd64|arm64)$/ && NF == 4 { print $3; print $4 }' "$wd_rd/release.txt" >>"$wd_w/images"
  done
  if [ -s "$wd_w/images" ]; then
    wd_engine_pick
    "$wd_engine" image ls --all --no-trunc --quiet >"$wd_w/loaded" || wd_die IMAGE_LOAD "Could not list local setup images." # @refusal IMAGE_LOAD LOCAL
    sort -u "$wd_w/images" >"$wd_w/unique"
    while read -r wd_id; do
      wd_hex "${"$"}{wd_id#sha256:}" && [ "${"$"}{wd_id%%:*}" = sha256 ] || wd_bad RELEASE_GRAMMAR "image digest"
      grep -Fxq "$wd_id" "$wd_w/loaded" || { wd_id=${"$"}{wd_id#sha256:}; grep -Fxq "$wd_id" "$wd_w/loaded" || continue; }
      [ "$("$wd_engine" image inspect --format '{{.Id}}' "$wd_id")" = "$wd_id" ] &&
        "$wd_engine" image rm "$wd_id" >/dev/null || wd_die IMAGE_LOAD "Could not remove a verified local setup image. The journal remains." # @refusal IMAGE_LOAD LOCAL
    done <"$wd_w/unique"
  fi
  wd_verifier remove "$wd_data" "${"$"}{HOME-}" "$$" || wd_die SETUP_RECORD "Could not finish local cleanup. Check the workstation files." # @refusal SETUP_RECORD LOCAL
  wd_locked=''
  wd_say "Removed the local Warden data directory."
}
wd_pq_count() {
  wd_pq=$(awk -v r="$2" '$1 == "spki" && $3 == r { print $2 }' "$3") || return 1
  [ -n "$wd_pq" ] || return 0
  for wd_pkid in $wd_pq; do
    wd_get "$4.$wd_pkid.sig" "sigs/$wd_pkid" || : >"$wd_w/sigs/$wd_pkid"
  done
  wd_verifier pq "$wd_w" "$3" "$2" "$1" "$5" "$6" || { wd_got=0; wd_rejected='Too few valid post-quantum signatures.'; }
}
wd_root_successor() {
  [ "$(wd_thr "$2" witness)" -ge "$(wd_thr "$1" witness)" ] &&
    [ "$(awk '$1 == "spki" && $3 == "root" {print 1; exit}' "$1")" = "$(awk '$1 == "spki" && $3 == "root" {print 1; exit}' "$2")" ] ||
    wd_die ROOT_GRAMMAR "The successor changes the trust policy. Obtain the independently verified installer." # @refusal ROOT_GRAMMAR LOCAL
}
wd_witness() {
  [ "$(wd_thr "$wd_top" witness)" = 0 ] && return 0
  wd_proof_dir=$wd_w/rel/witness
  mkdir "$wd_proof_dir" || return 1
  wd_wkids=$(awk '($1 == "key" || $1 == "spki") && $3 == "witness" {print $2 ".sig"}' "$wd_top") || return 1
  for wd_piece in journal.txt log.sig $wd_wkids; do
    wd_get "$wd_rel/witness/$wd_piece" "rel/witness/$wd_piece" || wd_die WITNESS_REQUIRED "The independent publication proof is missing." # @refusal WITNESS_REQUIRED LOCAL
  done
  [ "$wd_rr" = "$wd_x_root" ] && wd_verifier witness "$wd_w/rel" "$wd_top" "$wd_i" "$wd_rel" "$wd_rsha" && return 0
  case $? in
    72) wd_die RELEASE_TOO_YOUNG "The witnessed publication must be at least 72 hours old." ;; # @refusal RELEASE_TOO_YOUNG LOCAL
    *) wd_die WITNESS_REQUIRED "The publication proof does not verify against the signed index." ;; # @refusal WITNESS_REQUIRED LOCAL
  esac
}
wd_local_now_hint() {
  wd_i=$wd_w/index.old
  wd_hint_pin='' wd_hint_floor=0
  case $wd_cmd in
    (setup) wd_hint_pin=$(cat "$wd_data/estate/installer-release" 2>/dev/null) || wd_hint_pin='' ;;
    (uninstall)
      set -- "$wd_data"/estate/*/adopted
      if [ "$#" -eq 1 ] && [ -f "$1" ] && [ ! -L "$1" ]; then
        wd_hint_pin=$(wd_val "$1" release) || wd_hint_pin=''
      elif [ "$#" -eq 1 ] && [ ! -e "$1" ] && [ ! -L "$1" ]; then
        wd_installed_release
        wd_cr=$wd_installed
        wd_read_stopped_release
        wd_stopped_floor=$wd_cr
        wd_hint_floor=$(wd_release_floor)
      fi
      ;;
  esac
  wd_index_fields "$wd_i" && wd_lines pick "$wd_hint_pin" "$wd_hint_floor" | awk 'NR == 1 && $6 == "ok" { print $1 }'
}

`
  );
}

const RUN_INPUTS_SHELL = [
  // Open the actual input without following links, then copy at most the deployed reader's limit.
  `wd_stage_input() {
  NODE_OPTIONS='' NODE_PATH='' node --input-type=commonjs - "$1" "$2" "$wd_cmd" <<'WD_INPUT'
const fs = require("node:fs");
const path = require("node:path");
const [source, target, command] = process.argv.slice(2);
const limit = command === "license" ? ${MAX_LICENSE_FILE_BYTES} : ${MAX_GENESIS_RECORD_BYTES + 1};
try {
  const fd = fs.openSync(source, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  const stat = fs.fstatSync(fd);
  if (!stat.isFile() || stat.size > limit || fs.realpathSync(source) !== path.resolve(source)) process.exit(1);
  const data = Buffer.alloc(stat.size + 1);
  let offset = 0;
  while (offset < data.length) {
    const count = fs.readSync(fd, data, offset, data.length - offset, null);
    if (count === 0) break;
    offset += count;
  }
  if (offset !== stat.size) process.exit(1);
  fs.writeFileSync(target, data.subarray(0, stat.size), {flag: "wx", mode: 0o600});
} catch { process.exitCode = 1; }
WD_INPUT
}`,
  "WD_CA_HINT='For a private CA, set NODE_EXTRA_CA_CERTS, AWS_CA_BUNDLE, SSL_CERT_FILE or CURL_CA_BUNDLE.'",
  "wd_engine_pick() {",
  "  wd_engine=''",
  "  if command -v docker >/dev/null 2>&1; then",
  "    wd_engine=docker",
  "    wd_ds=$(docker info --format '{{.DriverStatus}}' 2>/dev/null) && return 0",
  '    if [ -z "${DOCKER_HOST-}${DOCKER_CONTEXT-}" ] && wd_trial_socket probe; then',
  '      export DOCKER_HOST="$wd_socket"',
  "      return 0",
  "    fi",
  "  fi",
  "  if command -v podman >/dev/null 2>&1; then",
  "    wd_engine=podman",
  "    wd_pod_rootless=$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null) && case $wd_pod_rootless in true | false) return 0 ;; esac",
  "  fi",
  '  [ -n "$wd_engine" ] || wd_die ENGINE_MISSING "Neither docker nor podman is on PATH. Install Docker (Docker Desktop, OrbStack, Colima or Docker Engine) or Podman, or use a small install host." # @refusal ENGINE_MISSING LOCAL',
  '  wd_die ENGINE_DOWN "Neither docker nor podman is available. Start a container engine and try again." # @refusal ENGINE_DOWN LOCAL',
  "}",
  "",
  "wd_early_hint() {",
  '  wd_terminal_hint=""',
  '  [ -z "$wd_age${wd_deployment:+1}$wd_license" ] && [ -n "$wd_to" ] && [ ! -t 0 ] && [ ! -e "$wd_data/estate/answers.json" ] || return 0',
  "  wd_terminal_hint=1",
  '  wd_say "To answer in a terminal, repeat setup there with your early approval:" "  $(wd_early_command setup "$wd_to")"',
  "}",
  "",
  // Rotate the original words once. Consume each value with its flag so embedded equals signs stay data.
  "wd_arguments() {",
  "  wd_left_args=$# wd_global_profile='' wd_global_root=''",
  '  while [ "$wd_left_args" -gt 0 ]; do',
  "    wd_opt=${1%%=*} wd_word=$1; shift; wd_left_args=$((wd_left_args - 1))",
  '    case " $WD_VALUE_OPTIONS " in',
  '      *" $wd_opt "*) case $wd_word in',
  "        *=*) wd_value=${wd_word#*=} ;;",
  '        *) if [ "$wd_left_args" -eq 0 ]; then case $wd_opt in --profile | --root-sha256) wd_die USAGE "$wd_opt needs a value." ;; esac; set -- "$@" "$wd_word"; break; fi # @refusal USAGE LOCAL',
  "           wd_value=$1; shift; wd_left_args=$((wd_left_args - 1)) ;;",
  "      esac ;;",
  '      *) set -- "$@" "$wd_word"; continue ;;',
  "    esac",
  "    case $wd_opt in",
  '      --profile | --root-sha256) case $wd_value in "" | --*) wd_die USAGE "$wd_opt needs a value." ;; esac ;; # @refusal USAGE LOCAL',
  "    esac",
  "    case $wd_opt in",
  '      --profile) [ -z "$wd_global_profile" ] && [ -n "$wd_value" ] && [ "${wd_value#--}" = "$wd_value" ] || wd_die USAGE "Choose one AWS profile."; wd_global_profile=--profile=$wd_value ;; # @refusal USAGE LOCAL',
  '      --root-sha256) [ -z "$wd_global_root" ] || wd_die USAGE "Give the root hash once."; wd_global_root=--root-sha256=$wd_value ;; # @refusal USAGE LOCAL',
  '      *) set -- "$@" "$wd_opt" "$wd_value" ;;',
  "    esac",
  "  done",
  '  wd_dispatch ${wd_global_profile:+"$wd_global_profile"} ${wd_global_root:+"$wd_global_root"} "$@"',
  "}",
  "wd_user_pick() {",
  "  wd_user=$(id -u):$(id -g) wd_userns='' wd_rootless=''",
  '  if [ "$wd_engine" = podman ]; then',
  "    case $wd_pod_rootless in",
  '      true) wd_userns=keep-id ;; false) ;; *) wd_die ENGINE_DOWN "podman info failed; start the container engine." ;; # @refusal ENGINE_DOWN LOCAL',
  "    esac",
  "    return 0",
  "  fi",
  `  wd_security=$(docker info --format '{{.SecurityOptions}}' 2>/dev/null) || wd_die ENGINE_DOWN "docker info failed. Start the container engine." # @refusal ENGINE_DOWN LOCAL`,
  "  case $wd_security in",
  "    *name=rootless*) wd_user=0:0 wd_rootless=1 ;; *name=userns*) wd_userns=host ;;",
  '    "") wd_die ENGINE_DOWN "Docker returned no security information. Check the container engine." ;; # @refusal ENGINE_DOWN LOCAL',
  "  esac",
  "}",
  "",
  "wd_ca_pick() {",
  "  wd_ca=${NODE_EXTRA_CA_CERTS:-${AWS_CA_BUNDLE:-${SSL_CERT_FILE:-${CURL_CA_BUNDLE:-}}}}",
  '  [ -n "$wd_ca" ] || return 0',
  '  wd_ca=$(wd_abs "$wd_ca")',
  '  wd_mount_ok "$wd_ca" && [ -f "$wd_ca" ] ||',
  `    wd_die CA_BUNDLE "NODE_EXTRA_CA_CERTS or AWS_CA_BUNDLE must name an existing file whose path holds no ':' or ','." # @refusal CA_BUNDLE LOCAL`,
  "}",
  "",
  // The proxy address may hold a password, never printed; the notice is stderr's.
  "wd_proxy_pick() {",
  "  wd_net='' wd_px=${HTTPS_PROXY:-${https_proxy:-}}",
  '  [ -n "$wd_px" ] || return 0',
  "  wd_px=${wd_px#*://} && wd_px=${wd_px##*@} && wd_px=${wd_px%%/*}",
  `  printf '%s\\n' "$wd_px" | LC_ALL=C grep -Eiqx '(127(\\.[0-9]{1,3}){3}|localhost|\\[::1])(:[0-9]{1,5})?|::1' || return 0`,
  '  case $(uname -s) in Linux) ;; *) wd_die USAGE "PROXY_UNREACHABLE: the engine VM cannot be assumed to reach a loopback proxy. Set HTTPS_PROXY to a host reachable from the VM." ;; esac # @refusal USAGE LOCAL',
  '  if [ "$wd_rootless" = 1 ]; then',
  `    wd_say "Your HTTPS proxy listens on this machine's own address, which rootless Docker's containers cannot reach; have the proxy listen on another address of this machine, or use Podman." >&2`,
  "    return 0",
  "  fi",
  "  wd_net=host",
  `  wd_say "Your HTTPS proxy listens on this machine's own address, so setup's container shares this machine's network to reach it." >&2`,
  "}",
  "",
  "wd_org_opts() {",
  "  wd_org_target='' wd_ou_count=0",
  '  while [ "$#" -gt 0 ]; do',
  '    case $1 in --to=* | --bundle=*) wd_word=$1; shift; set -- "${wd_word%%=*}" "${wd_word#*=}" "$@" ;; esac',
  "    case $1 in",
  "      --now) wd_age='' ;;",
  "      --to)",
  '        [ "$#" -ge 2 ] && [ -z "$wd_to" ] && wd_relname "$2" || wd_die USAGE "org --to needs one release name." # @refusal USAGE LOCAL',
  "        wd_to=$2; shift ;;",
  "      --bundle)",
  '        [ "$#" -ge 2 ] && [ "${2#--}" = "$2" ] || wd_die USAGE "--bundle needs a value." # @refusal USAGE LOCAL',
  '        wd_bundle_option "$2"; shift ;;',
  "      *)",
  '        if [ -z "$wd_org_target" ]; then',
  '          [ "$1" = --admin-door ] || { [ "${#1}" -eq 12 ] && case $1 in *[!0-9]*) false ;; esac; } ||',
  '            wd_die USAGE "org needs the hub\'s 12-digit account id or --admin-door." # @refusal USAGE LOCAL',
  "          wd_org_target=$1",
  "        else",
  "          wd_ou=${1#ou-}",
  '          [ "$wd_org_target" != --admin-door ] && [ "$wd_ou_count" -lt 20 ] && [ "$wd_ou" != "$1" ] && [ "${#wd_ou}" -lt 68 ] &&',
  "            case $wd_ou in *[!0-9a-z-]* | -* | *-) false ;; *-*) true ;; *) false ;; esac ||",
  '            wd_die USAGE "org takes at most 20 OU ids after the hub account id, or --admin-door alone." # @refusal USAGE LOCAL',
  "          wd_ou_count=$((wd_ou_count + 1))",
  "        fi ;;",
  "    esac",
  "    shift",
  "  done",
  '  [ -n "$wd_org_target" ] || wd_die USAGE "org needs the hub\'s 12-digit account id or --admin-door." # @refusal USAGE LOCAL',
  "  wd_need_now_target org",
  "}",
  "",
  "wd_verb_source() {",
  '  if [ "$wd_cmd" = setup ]; then',
  '    if [ "$wd_verb" != whoami ] || [ -n "$wd_bundle_file" ]; then wd_need_now_target "setup $wd_verb"; fi',
  "  fi",
  '  [ -n "$wd_bundle_file" ] || return 0',
  '  [ "$wd_verb" != eks-access ] || [ -n "$wd_to" ] || wd_die USAGE "For an upgrade, setup eks-access needs --to <release> with --bundle or --now." # @refusal USAGE LOCAL',
  '  wd_unbundle "$wd_bundle_file"',
  "  wd_verify_bundle",
  "}",
  "",
  "wd_verb_opts() {",
  `  wd_vo=$(printf '%s\\n' "$WD_VERB_OPTS" | awk -v v="$1" '$1 == v { $1 = ""; print }') && shift`,
  '  while [ "$#" -gt 0 ]; do',
  '    case $1 in --to=*) wd_target=${1#*=}; shift; set -- --to "$wd_target" "$@" ;; esac',
  '    case " $wd_vo " in *" $1 "*) ;; *) wd_option_error "$1" ;; esac',
  "    case $1 in --now) wd_age=''; shift; continue ;; --yes | --long | --expert | --full | --verbose) shift && continue ;; esac",
  '    [ "$#" -ge 2 ] && [ "${#2}" -le 512 ] || wd_die USAGE "$1 needs a value of at most 512 characters." # @refusal USAGE LOCAL',
  "    case $2 in -* | *'",
  `'*) wd_die USAGE "$1 needs a value of one line that is not an option." ;; esac # @refusal USAGE LOCAL`,
  '    case "$1:$2" in',
  '      "--operator-permission-sets:*" | "--set:operatorPermissionSets=*" | --signer-ingress-cidrs: | --console-ingress-cidrs: | --audit-region-opt-out:) shift 2; continue ;;',
  "      --first-operator-email:* | --alert-email:* | --notice-email:* | --set:firstOperatorEmail=* | --set:alertEmail=* | --set:noticeEmail=*)",
  `        printf '%s\\n' "$2" | LC_ALL=C grep -Eqx '[A-Za-z0-9._%+@=-]+' || wd_die USAGE "$1 needs a valid email address." # @refusal USAGE LOCAL`,
  "        shift 2; continue ;;",
  "    esac",
  "    case $1 in",
  '      --bundle) wd_bundle_option "$2" ;;',
  '      --hosting) case $2 in ecs | eks) wd_hosting=$2 ;; *) wd_die USAGE "--hosting needs eks or ecs." ;; esac ;; # @refusal USAGE LOCAL',
  '      --to) [ -z "$wd_to" ] && wd_relname "$2" || wd_die USAGE "--to needs one release name as warden releases lists it."; wd_to=$2 ;; # @refusal USAGE LOCAL',
  `      --step | --act) printf '%s\\n' "$2" | LC_ALL=C grep -Eqx 'A[0-9]{2}[a-z]?' || wd_die USAGE "--step needs a step id such as A02 or A06c."; wd_step=$2 ;; # @refusal USAGE LOCAL`,
  '      --plan-sha) wd_hex "$2" || wd_die USAGE "--plan-sha is the 64 lower-case hex characters of the plan you read."; wd_psha=$2 ;; # @refusal USAGE LOCAL',
  `      --reason) printf '%s\\n' "$2" | LC_ALL=C grep -Eqx '[A-Za-z0-9 ._:/@+=,#()-]+' || wd_die USAGE "--reason takes letters, digits, spaces and . _ : / @ + = , # ( ) -." ;; # @refusal USAGE LOCAL`,
  `      *) printf '%s\\n' "$2" | LC_ALL=C grep -Eqx '[A-Za-z0-9._:/@+=,#-]+' || wd_die USAGE "$1 takes letters, digits and . _ : / @ + = , # -." ;; # @refusal USAGE LOCAL`,
  "    esac",
  "    shift 2",
  "  done",
  "}",
];

/** Each command has one overview row, shared by the launcher and the website catalogue. */
export function launcherOverviewRows(view: "tasks" | "operators" | "all"): string[] {
  const brief: Record<string, string> = {
    authority: "Review or submit signed records",
    show: "Read a finding and its evidence",
    license: "Read the license or check a file",
    assurance: "Read assurance records",
    cluster: "Check cluster prerequisites",
    selfplay: "Check the bundled test cases offline",
  };
  const rows = LAUNCHER_HELP.flatMap(([usage, summary, , group]) => {
    if (view !== "all" && (view === "operators") !== (group !== undefined)) return [];
    const name = usage.split(" ")[0] ?? "";
    // The first three rows already cover the one-off look, setup and its preview.
    if (view === "tasks" && (name === "try" || usage.startsWith("setup ["))) return [];
    const label = group === undefined ? (usage.match(/^[a-z-]+(?: [a-z][a-z-]*)*/)?.[0] ?? name) : name;
    return [`  ${label.padEnd(20)}  ${brief[name] ?? summary}`];
  });
  return view === "tasks" ? [...FIRST_STEPS.map(([form, words]) => `  ${form.padEnd(20)}  ${words}`), ...rows] : rows;
}

// The topic table carries command forms and full descriptions.
function launcherHelpShell(): string[] {
  const lines = [
    ...LAUNCHER_HELP.flatMap(([usage, description, forms, group, detail]) => {
      const seen = new Set([launcherHelpForm(usage)]);
      return [
        `${usage.split(" ")[0]}\t${group ?? "main"}\t${launcherMainForm(usage)}\t${description}\t${detail ?? ""}\t${launcherHelpForm(usage)}`,
        ...(forms ?? []).flatMap((form) => {
          const shown = launcherHelpForm(form);
          if (seen.has(shown)) return [];
          seen.add(shown);
          return [`${usage.split(" ")[0]}\tform\t${shown}\t`];
        }),
      ];
    }),
    ...Object.entries(RELOCATED_COMMAND_HELP).map(([verb, summary]) => [verb, "subcommand", summary].join("\t")),
    ...["try", "post-quantum", "verify"].flatMap(
      (command) => guidedHelp(command)?.map((line) => `${command}\tguide\t${line}`) ?? [],
    ),
    ...setupGuideLines().map((line) => `setup\tguide\t${line}`),
    ...REMOVAL_HELP.map((line) => `uninstall\tlegend\t${line}`),
    "setup\tlegend\tFor a new install use setup eks-access without --to. Use --to only for an upgrade.",
    "setup\tlegend\tExit codes",
    ...Object.entries(EXIT_WORDS).flatMap(([code, words]) =>
      wrapLine(`  ${code}  ${words}`, 80).map((line) => `setup\tlegend\t${line}`),
    ),
    ...[...launcherHelpTopics()].flatMap(([topic, lines]) =>
      lines.map((line) => [topic, "subcommand", line].join("\t")),
    ),
  ];
  return [
    `WD_TASK_HELP=${quoteCommandArgument(launcherOverviewRows("tasks").join("\n"))}`,
    `WD_ALL_HELP=${quoteCommandArgument(launcherOverviewRows("all").join("\n"))}`,
    `WD_OPERATOR_HELP=${quoteCommandArgument(launcherOverviewRows("operators").join("\n"))}`,
    `WD_ADMIN_MFA_PATH=${quoteCommandArgument(ADMIN_MFA_PATH)}`,
    `WD_COMMAND_HELP=${quoteCommandArgument(`\n${lines.join("\n")}\n`)}`,
  ];
}

/** The launcher's `wd_run_container`, which runs the setup command given as its arguments, and what feeds it. */
export function launcherRunShell(): string {
  return [
    RUN_LINE_BEGIN,
    `WD_SETUP_RETRY_REPLY=${GO_PUBLIC_RETRY_REPLY} WD_PUBLIC_RETRY_EXIT=${ExitCode.RETRY}`,
    `WD_BUILT_IN_ROOT='${BUILT_IN_ROOT_SHA256}'`,
    `WD_SUPPORT_CONTACT='${VENDOR_CONTACT.support}'; WD_SECURITY_CONTACT='${VENDOR_CONTACT.security}'`,
    `WD_UNATTENDED_MFA=${quoteCommandArgument(UNATTENDED_MFA_LINE)}`,
    "wd_bootstrap_custody() {",
    `  wd_boot=$(wd_aws cloudformation describe-stacks --stack-name ${RELEASE_STACK} \\`,
    `    --query "Stacks[0].[StackStatus,Parameters[?ParameterKey=='BootstrapPrincipalArn'].ParameterValue | [0],Parameters[?ParameterKey=='DeployRoleSuffix'].ParameterValue | [0]]" --output text 2>&1) ||`,
    `    case $wd_boot in *'does not exist'*) wd_boot=absent ;; *) wd_boot='' ;; esac`,
    '  case $wd_boot in *"$wd_tab"V2)',
    `    wd_custody=$(wd_aws cloudformation describe-stacks --stack-name ${RELEASE_FOUNDATION_STACK} \\`,
    `      --query "Stacks[0].Parameters[?ParameterKey=='ReleaseCustodyStage'].ParameterValue | [0]" --output text 2>/dev/null) || wd_custody=''`,
    '    [ "$wd_custody" = stocked ] || wd_boot=absent ;;',
    "  esac",
    '  printf "%s\\n" "$wd_boot"',
    "}",
    "wd_help_topic() {",
    `  printf '%s\\n' "$WD_COMMAND_HELP" | awk -F '\t' -v topic="$1" '$1 == topic && $2 == "subcommand" { found = 1; exit } END { exit !found }'`,
    "}",
    "wd_option_destination() {",
    `  printf '%s\\n' "$WD_VERB_OPTS" | awk -v flag="$1" '{ for (i = 2; i <= NF; i++) if ($i == flag) { n++; command = $1 } } END { if (n == 1) { if (sub(/^root:/, "", command)) print "warden " command; else print "warden setup " command } }'`,
    "}",
    "wd_stop_exit() {",
    "  case $1 in",
    ...Object.keys(STOP_CLASSES).map((code) => `    ${code}) exit ${launcherStopExit(code)} ;;`),
    `    *) exit ${launcherStopExit("")} ;;`,
    "  esac",
    "}",
    "wd_usage_next() {",
    `  printf '%s\\n' "$WD_COMMAND_HELP" | awk -F '\t' -v command="${"$"}{wd_cmd-}" -v topic="${"$"}{wd_verb-}" '$1 == command { root = $1 } $1 == (command " " topic) && $2 == "subcommand" { subcommand = $1 } END { print "warden help" (subcommand != "" ? " " subcommand : root != "" && root != "help" ? " " root : "") }'`,
    "}",
    // Match whole argument lists. The regular undo parser still checks the action id before opening a session.
    "wd_removal_recovery() {",
    '  case "$wd_cmd:$#:${1-}:${2-}" in',
    "    setup:2:recover:--window | defend:3:undo:--print) return 0 ;;",
    "    verify:1:--defend:) wd_defend_reader=1 ;;",
    "    *) return 1 ;;",
    "  esac",
    "}",
    "wd_stop_words() {",
    '  case $1 in RELEASE_TOO_OLD | NO_RELEASE | RELEASE_TOO_YOUNG | RELEASE_PUBLICATION_UNPROVEN | RELEASE_DATE_INVALID) wd_next="warden releases" ;;',
    '    REMOVAL_IN_PROGRESS) wd_next="warden uninstall" ;;',
    "    GO_SESSION_ENDED) wd_next=$(wd_mfa_retry) ;;",
    "    USAGE) wd_next=$(wd_usage_next) ;;",
    '    *) wd_next="warden help" ;;',
    "  esac",
    '  wd_next=${3:-$wd_next}; printf "%s: %s\\nNext:\\n  %s\\n" "$1" "$2" "$wd_next" >&2',
    "}",
    "wd_root_record() {",
    '  [ -z "$1" ] || [ "$wd_root1" = "$1" ] || wd_die ROOT_PIN "The trust root stored on this machine is not the one named by --root-sha256." "" "Compare the hash with your signed setup instructions, then repeat this command." # @refusal ROOT_PIN LOCAL',
    "  wd_short=''",
    '  [ -n "${HOME-}" ] || return 0',
    "  wd_root_dir=$HOME/.wardensec wd_root_path=$HOME/.wardensec/trust-root",
    '  if [ -e "$wd_root_path" ] || [ -L "$wd_root_path" ]; then',
    '    [ ! -L "$wd_root_dir" ] && [ ! -L "$wd_root_path" ] && [ -f "$wd_root_path" ] && [ -n "$(find "$wd_root_path" -prune -perm 600 -print)" ] && wd_record "$wd_root_path" && [ "$(wd_sha "$wd_root_path")" = "$WD_BUILT_IN_ROOT" ] && [ "$wd_root1" = "$WD_BUILT_IN_ROOT" ] || wd_die ROOT_PIN "The trust root saved in $(wd_quote_argument "$wd_root_path") does not match the one built into this launcher." "" "Run the installer from https://wardensec.ai/install again. If it also stops, send the code above to $WD_SECURITY_CONTACT." # @refusal ROOT_PIN LOCAL',
    "    wd_short=1",
    '  elif [ -n "$1" ] && [ "$wd_root1" = "$WD_BUILT_IN_ROOT" ]; then',
    '    [ ! -L "$wd_root_dir" ] && mkdir -p "$wd_root_dir" && wd_root_temp=$(mktemp "$wd_root_dir/.trust-root.XXXXXXXX") || wd_die ROOT_PIN "The verified trust root could not be saved in $(wd_quote_argument "$wd_root_dir")." "" "Check free space and that you own that directory, then repeat this command." # @refusal ROOT_PIN LOCAL',
    '    if ! (chmod 600 "$wd_root_temp" && cat "$wd_w/root-1.txt" >"$wd_root_temp" && mv -f "$wd_root_temp" "$wd_root_path"); then',
    '      rm -f "$wd_root_temp"; wd_die ROOT_PIN "The verified trust root could not be saved in $(wd_quote_argument "$wd_root_dir")." "" "Check free space and that you own that directory, then repeat this command." # @refusal ROOT_PIN LOCAL',
    "    fi",
    "    wd_short=1",
    "  fi",
    "}",
    `WD_RELEASE_COMMAND_FORMAT='${RELEASE_COMMAND_FORMAT}'; wd_release_command() { if [ -n "${"$"}{wd_short-}" ] && [ -n "${"$"}{2-}" ]; then printf 'warden %s --to %s' "$1" "$2"; else printf '${RELEASE_COMMAND_FORMAT}' "${"$"}{wd_root1:-<root-sha256>}" "$1" "${"$"}{2:-<release>}"; fi; }`,
    "wd_run_container() {",
    "  wd_tty=-i && if [ -t 0 ] && [ -t 1 ]; then wd_tty=-it; fi",
    `  wd_expires=$(cat "$wd_run/expires" 2>/dev/null) || wd_expires=''; wd_source_profile=\${AWS_PROFILE:-\${AWS_DEFAULT_PROFILE-}}`,
    "  wd_license_arg=$wd_license wd_journal_host=$wd_estate",
    "  wd_handoff_mount=''",
    '  [ "${1-}:${2-}" != setup:session-handoff ] || wd_handoff_mount=${wd_bridge-}',
    "  wd_legacy_deployment=''",
    '  case " $* " in',
    '    *" --launcher-deployment "*)',
    '      if [ -L "$wd_data/deployment.license" ] || [ -L "$wd_data/deployment.sha256" ]; then',
    '        wd_die DEPLOYMENT_FILES "The earlier launcher’s deployment license and receipt must be regular files." # @refusal DEPLOYMENT_FILES LOCAL',
    "      fi",
    '      if [ -f "$wd_data/deployment.license" ] && [ -f "$wd_data/deployment.sha256" ]; then',
    "        wd_legacy_deployment=$wd_data",
    "      fi ;;",
    "  esac",
    "  for wd_setup_arg do case $wd_setup_arg in",
    "    help | answers) wd_license_arg='' ;;",
    '    --launcher-local-only) [ "$wd_cmd:$wd_verb" = setup: ] || wd_license_arg= ;;',
    "  esac; done",
    `  DOCKER_CLI_HINTS=false ${shellLine(runParts(SHELL_VARS, "@@wd_license_arg"))}`,
    "}",
    "",
    "wd_run_deployed() {",
    "  wd_tty=-i && if [ -t 0 ] && [ -t 1 ]; then wd_tty=-it; fi",
    `  DOCKER_CLI_HINTS=false ${shellLine(deployedRunParts(DEPLOYED_SHELL_VARS))}`,
    "}",
    "",
    ...RUN_INPUTS_SHELL,
    verifierShell(),
    RENEWAL_SHELL,
    ...HANDOVER_SHELL,
    ...RETRY_SHELL,
    ...TRIAL_SHELL,
    ...launcherHelpShell(),
    "",
    `WD_VALUE_OPTIONS='${valueOptions().join(" ")}'`,
    "WD_VERB_OPTS='",
    ...Object.entries({ ...LAUNCHER_COMMAND_OPTIONS, ...LAUNCHER_SETUP_VERBS }).map(([verb, opts]) =>
      [verb, ...opts].join(" "),
    ),
    "'",
    RUN_LINE_END,
  ].join("\n");
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const image = process.argv[2];
  if (image === undefined || !/^\S+@sha256:[0-9a-f]{64}$/.test(image)) {
    process.stderr.write("usage: npm run -s setup:cmd <registry>/wardensec@sha256:<64 hex>\n");
    process.exit(64);
  }
  process.stdout.write(`${setupRunCommand(image)}\n`);
  process.stdout.write(`\n${setupRunCommandNotes().join("\n")}\n`);
  process.stdout.write(
    `\n# the entry point is ${SETUP_ENTRY}; /app/dist/main.js is the deployed one and has no setup.\n`,
  );
}
