import type { WardenErrorCode } from "../model/errors.js";
import { formatStop } from "./stop-format.js";

// The CLI's words: the help text, the setup entry-point notes and the recovery commands' output (what an administrator's
// terminal says when the console or its door is broken). No address is ever put into these words: the administrator
// typed it, and the terminal does not say it back. Every interpolated value is Warden's own or cleaned by the caller.

import type { LedgerRefusalCall } from "../authority/snapshot.js";
import { PASSKEY_WORDS } from "../console/words/passkeys.js";
import { EXIT_LEGEND } from "../console/words/plain.js";
import { EXIT_WORDS, ExitCode } from "../model/exit.js";
import { ADD_SPARE_PASSKEY, SETUP_KEYS_LOST } from "../model/recovery-words.js";
import { HANDOVER_FORM, releaseCommand, shortCommand } from "../release/command.js";

export type { LedgerRefusalCall } from "../authority/snapshot.js";

// Status words used in the setup plan. The line below a row explains the specific cause of a wait.
export const SETUP_PROGRESS_WORDS = Object.freeze({
  done: EXIT_WORDS[ExitCode.OK],
  executed: "unverified",
  now: "running",
  later: "queued",
  handoff: "hand-off",
  skipped: "skipped",
  blocked: "blocked",
  adoption: "to adopt",
  upgrade: "to upgrade",
  inactive: "off",
});

export const REFRESH_COMMAND = "warden refresh";
export const DOOR_REISSUE_COMMAND = "warden door reissue <e-mail>";
/** The expert tool that signs a record with no console reachable. */
export const SIGN_OFFLINE_COMMAND = "warden authority sign-offline <body>";

export const REFRESH_WORDS = Object.freeze({
  noGate: (detail: string) =>
    `${REFRESH_COMMAND}: this build cannot reach the install service, which does the refresh. ${detail} Nothing was read and nothing was changed.`,
  ringing: "Re-applying everything your approvers signed, the console endpoint included. This can take a few minutes.",
  reconciled: (seq: number | null) =>
    seq === null
      ? "Done. Everything already matched what your approvers signed, so nothing changed."
      : `Done. What changed is recorded as run ${seq} under Install › Version in the console.`,
  queued:
    "A scheduled check was already running, so yours runs right after it. Run warden refresh again in a few minutes to see the result.",
  drift: (detail: string) => `Changed outside Warden and put back to what your approvers signed: ${detail}`,
  refused: "The install service refused the refresh. This command changed nothing. The reason is below.",
  healthOk: "Console health: ok. Nothing to roll back.",
  healthUnproven:
    "Console health could not be read, so nothing was rolled back. Run warden refresh again in a few minutes.",
  healthFailed: (version: string) => `Console health: failed, on the adopted release ${version}.`,
  preGenesis: `There is no adopted release before the first signature, so there is nothing to roll back to. Setup puts the console back: ${releaseCommand("setup", undefined, [], "<release>")}.`,
  noPrevious:
    "There is no earlier adopted release to roll back to, so nothing was rolled back. An approver needs to sign the adoption of a working release. If the console is down, an approver whose key can sign outside a browser uses `warden authority sign-offline <body>`. A passkey kept in a password manager signs only on the signing page.",
  belowFloor: (previous: string, adopted: string, floor: number) =>
    `ROLLBACK_BELOW_FLOOR: ${adopted} does not allow a rollback to ${previous}: the oldest release it allows has sequence ${floor}. Nothing was rolled back. An approver needs to sign the adoption of a working release.`,
  rollingBack: (previous: string) =>
    `Rolling back to the previous adopted release ${previous}. Each step shows a summary and asks you to type one word.`,
  needsTerminal:
    "Each rollback step asks you to type one word, so this needs a terminal. The steps are printed above and nothing was applied. Run warden refresh in a terminal to approve them.",
  healthAfter: (h: "ok" | "failed" | null) =>
    h === "ok"
      ? "Console health after the rollback: ok."
      : h === "failed"
        ? "Console health after the rollback: still failed. An approver needs to sign the adoption of a working release. Install › Version in the console lists what ran."
        : "Console health after the rollback could not be read yet. Run warden refresh again in a few minutes.",
});

export const DOOR_WORDS = Object.freeze({
  usage: `${DOOR_REISSUE_COMMAND}: name the person's e-mail address. Nothing was changed.`,
  badAddress: `${DOOR_REISSUE_COMMAND}: that is not an e-mail address a sign-in can have (lower case, no spaces, at most 254 characters). Nothing was changed.`,
  noDoorFor:
    "No console sign-in has that address. Nothing was mailed. Add the person in Settings › People and have an approver sign the change. Then run warden refresh and try again.",
  foreign: (username: string) =>
    `Warden did not create the user ${username} for that address, so it was left alone. Nothing was mailed. Warden manages only sign-ins whose names start with wd-.`,
  rosterUnread: (why: string) =>
    `The signed approval records could not be read (${why}), so Warden cannot confirm this person still has access. Nothing was mailed. Run warden authority verify to see why.`,
  notNamed: (username: string) =>
    `The sign-in ${username} is no longer listed as an approver, an invited person or a viewer, so Warden will delete it. Nothing was mailed. If the person should have access, add them again in Settings › People, run warden refresh, then try again.`,
  signedIn: (username: string, status: string) =>
    `The sign-in ${username} has already signed in (${status}). After verifying the person’s identity, an AWS administrator can rerun this command with --reset-used. Nothing was changed.`,
  refused: (why: string) => `Cognito refused the resend: ${why}. No mail was sent and nothing was changed.`,
  mailed: (username: string, days: number) => [
    `Cognito mailed the sign-in ${username} a new temporary password, valid ${days} days.`,
    "CloudTrail records the resend (cognito-idp AdminCreateUser, MessageAction RESEND) under your own session.",
  ],
  passkeyOffer: (passkeys: "on" | "off", ready = true): string[] => {
    const cost = "Cognito Essentials bills per active user per month either way.";
    if (passkeys === "on") {
      return [
        ready
          ? `PASSKEYS  When the console shows “${PASSKEY_WORDS.sign_in_action}”, choose it to open /sign-in/passkey.`
          : "PASSKEYS  PasskeySignIn is on for this install, and Cognito does not offer passkeys on this pool right now. On a new install, Warden enables passkeys when it successfully applies the first signed settings.",
        "  Keep your password and authenticator app for recovery. Decisions use a separate signing passkey.",
        `  ${cost}`,
      ];
    }
    return [
      "PASSKEYS  Sign in with your password and authenticator app.",
      "  Sign PasskeySignIn=on under Install, Parameters on the console to enable passkey sign-in.",
      `  ${cost}`,
    ];
  },
});

/** The website's recovery page, as words: getting the console back. */
export const RECOVERY_PAGE = Object.freeze([
  Object.freeze({
    heading: "When the console is broken",
    lines: Object.freeze([
      `Run ${REFRESH_COMMAND} with your AWS administrator credentials. It re-applies everything your approvers signed, the console endpoint included.`,
      "When the adopted release fails console health, it rolls back to the previous adopted release, if the newer release allows it. Each step shows a summary and asks you to type one word.",
    ]),
  }),
  Object.freeze({
    heading: "When a person cannot sign in",
    lines: Object.freeze([
      `Run ${DOOR_REISSUE_COMMAND}. Cognito mails a new temporary password, valid 7 days, to a person who is listed in Settings › People and has not signed in yet.`,
    ]),
  }),
  Object.freeze({
    heading: "Signing with no console",
    lines: Object.freeze([
      `An approver signs a record with ${SIGN_OFFLINE_COMMAND} and submits it with \`warden authority submit <record>\`. It is never needed for a setting while the console works.`,
    ]),
  }),
  Object.freeze({
    heading: "Every passkey lost",
    lines: Object.freeze([SETUP_KEYS_LOST, ADD_SPARE_PASSKEY]),
  }),
]);

/** The launcher's command table at launch, as words. */
const onConsole = (cmd: string, page: string) => `The ${cmd} command moved to the console: ${page}.`;
export const CONSOLE_PAGE_OF = Object.freeze({
  doctor: onConsole("doctor", "Health"),
  values: onConsole("values", "Settings"),
  params: onConsole("params", "Install › Parameters"),
  // Never commands, so nothing moved: a person types them looking for the list.
  findings: `Findings are in the Warden console. To read one here, run ${shortCommand("show")} <id>.`,
  cases: `Cases are in the Warden console. To read one finding here, run ${shortCommand("show")} <id>.`,
} as const);

/** What the deployed entry says to a command only the launcher has. */
export const LAUNCHER_ONLY_WORDS = Object.freeze({
  status: `Run \`${shortCommand("status")}\` on your own machine, not here.`,
} as const);

/** What `show` says in full sentences: what became of a delivery, what an exception did, and an id with no record. */
export const SHOW_WORDS = {
  notConfirmed: "not confirmed; the next run sends new findings again",
  notSent: "nothing sent by the run itself; the ledger lists alert deliveries",
  outcome: {
    applied: "The exception applies from the next run.",
    expired: "The exception has expired.",
    ahash_mismatch: "The evidence changed after the exception was signed.",
    rule_mismatch: "The exception is for another rule.",
    severity_exceeds: "The finding is more severe than the exception covers.",
    state_not_suppressible: "A finding in this state cannot be silenced.",
  },
  noRun: "No run is recorded yet, so no finding was matched.",
  silencesNothing: "No current finding matches this exception, so it silences nothing.",
  emptyGroup: "No findings in the latest run. The console keeps the history.",
  exceptionElsewhere:
    "not held by this configuration; suppressions are signed in the ledger: the console lists them under Settings, Exceptions",
} as const;

export const ADMIN_TREE_WORDS = Object.freeze({
  embersNeedsTerminal:
    "warden embers create: the step summary is answered by typing yes, so this needs a terminal. Nothing was read and nothing was created.",
  uninstallNeedsTerminal:
    "warden uninstall needs a terminal to type the install id, or --confirm-install <id>. Nothing was read and nothing was removed. The plan is on the console's Uninstall page.",
  embersUsage: "Use `warden embers create` in a terminal.",
});

export const LOCAL_READ_WORDS = {
  launcher: "On your machine, use the verified launcher to run warden try.",
  count: (count: number, kind: "load balancer" | "Classic Load Balancer") =>
    `${count} ${kind}${count === 1 ? "" : "s"} seen.`,
  distributions: (count: number) => `${count} distribution configuration${count === 1 ? "" : "s"} read.`,
  httpRedirects: (count: number) =>
    `${count} HTTP ${count === 1 ? "listener redirects" : "listeners redirect"} to HTTPS by default. Other rules were not checked.`,
  cloudfrontUnsupported: "CloudFront is not offered in this partition.",
  readLimitReached: (limit: number) =>
    `Read limit reached. This group allows up to ${limit} attempts. Warden follows AWS listing order and starts at the beginning on each run. Run warden help setup for broader coverage.`,
  gap: "Required inventory was unavailable.",
  noMatch: "No matching input was returned.",
  reads: (count: number) => `${count} successful read${count === 1 ? "" : "s"}.`,
} as const;

export const POST_QUANTUM_WORDS = {
  usage: "post-quantum needs --regions <region[,region...]> and --out with a file name in the current directory",
  outputExists: "post-quantum needs an unused file name in the current directory",
  missingSession: "post-quantum: this session has no AWS credentials",
  written: "Post-quantum readiness report written.",
} as const;

export const SHARE_WORDS = {
  usage: "Use authority export [--from <export>] --share <file> or authority verify --from <file> --share <sha256>",
  incomplete: "The ledger checks were incomplete or failed. No receipt was written.",
  redacted:
    "Redacted record contents, account IDs, resource names and approver details. The receipt contains fingerprints of the release root, ledger head and state.",
  send: (digest: string) => `Send this SHA-256 separately: ${digest}`,
  mismatch: "The shared file, release root or fingerprint differs.",
  matched:
    "The file matches the supplied fingerprint and release root. Checking the signatures requires the private export.",
};

export const READER_COMMAND_HELP = {
  authority: [
    "authority verify [--from <export>]",
    "authority show [--at <instant>] [--from <export>]",
    "authority export [--out <file>]",
    "authority export --share <file>",
    "authority export --from <export> --share <file>",
    "authority verify --from <file> --share <sha256>",
    "authority sign-offline <body> [--from <export>] [--assertion <file> --out <file>]",
    "authority submit <record>",
  ],
  assurance: ["assurance"],
  "post-quantum": ["post-quantum --regions <regions> --out <file-name> [--json]"],
  cluster: ["cluster preflight <name> [--account <id>] [--region <region>]"],
  license: ["license", "license check <file> [--hub <12 digits>]"],
  selfplay: ["selfplay --verify [--map <file>]"],
  show: ["show <id> [--json]"],
  verify: ["verify --chain", 'verify --ledger [--expect-seal <count>:"<six words>"]', "verify --defend"],
} as const;

/** Exact AWS reads `readLedger` makes (actions and each resource), shared by help, refusal and ledger-check copy. */
export const READ_LEDGER_PERMISSIONS = Object.freeze({
  signedRecordsBucket: Object.freeze({
    resource: "the signed-records bucket",
    actions: Object.freeze(["s3:ListBucketVersions", "s3:GetObjectVersion"] as const),
  }),
  hubRole: Object.freeze({
    resource: "Wardensec-Hub-ReadOnly",
    role: "Wardensec-Hub-ReadOnly",
    actions: Object.freeze(["iam:ListRoleTags"] as const),
  }),
  runLogGroup: Object.freeze({
    resource: "the run log group",
    actions: Object.freeze(["logs:DescribeLogStreams", "logs:GetLogEvents"] as const),
  }),
  ledgerKey: Object.freeze({
    resource: "the ledger key",
    actions: Object.freeze(["kms:Decrypt"] as const),
  }),
} as const);

export const RUN_LOG_READ_WORDS = `${READ_LEDGER_PERMISSIONS.runLogGroup.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource} (with ${READ_LEDGER_PERMISSIONS.ledgerKey.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource})`;

export const READ_LEDGER_WORDS = `${READ_LEDGER_PERMISSIONS.signedRecordsBucket.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.signedRecordsBucket.resource}, ${READ_LEDGER_PERMISSIONS.hubRole.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.hubRole.resource}, and ${RUN_LOG_READ_WORDS}`;

/** Permissions `warden verify --defend` reads across the state bucket, signed-records bucket, hub role tags and run log group. */
export const DEFEND_VERIFY_PERMISSIONS = Object.freeze({
  stateBucket: Object.freeze(["s3:ListBucketVersions", "s3:GetObjectVersion"] as const),
  authorityBucket: READ_LEDGER_PERMISSIONS.signedRecordsBucket.actions,
  hubRole: Object.freeze({
    role: READ_LEDGER_PERMISSIONS.hubRole.role,
    actions: READ_LEDGER_PERMISSIONS.hubRole.actions,
  }),
  runLogGroup: READ_LEDGER_PERMISSIONS.runLogGroup.actions,
  ledgerKey: READ_LEDGER_PERMISSIONS.ledgerKey.actions,
});

const AUDITOR = "the auditor role of the hub account (wardensec-auditor by default)";
export const AUDITOR_LEDGER_WORDS = `Use ${AUDITOR} in the Region of the install. It needs ${READ_LEDGER_WORDS}.`;
const STATE_VERSION_READS = `${DEFEND_VERIFY_PERMISSIONS.stateBucket[0]} on the state bucket (listing wardensec/<id>/) and ${DEFEND_VERIFY_PERMISSIONS.stateBucket[1]} on the recorded objects`;
/** A refusal names the role to switch to, then the least a different role needs. */
const AUDITOR_STEP = "Use the hub account's auditor role (wardensec-auditor by default) in the install's Region.";
const grantFor = (grant: string) => `To use another role, ask the hub account administrator to grant it ${grant}.`;
const RUN_AUDITOR_WORDS = `Use ${AUDITOR} in the Region of the install. It needs ${STATE_VERSION_READS} and ${RUN_LOG_READ_WORDS}.`;
const STORED_VERIFY_SOURCES = `--chain reads stored run manifests with wardensec-analyst. --ledger reads recorded objects. ${RUN_AUDITOR_WORDS} For --defend: ${AUDITOR_LEDGER_WORDS} It also needs ${STATE_VERSION_READS}.`;

/**
 * Which session each read-only command uses, and whether it reads what a scheduled check stored or AWS as it is now:
 * one description printed by both entry points. The launcher also verifies release files on the local machine.
 */
export const READ_COMMAND_SOURCES = Object.freeze({
  show: "Read a finding, evidence, event, group, suppression or run from recent scan bundles stored in the state bucket, or a built-in rule from the release catalog, using a recorded install and its wardensec-analyst session",
  cluster:
    "Read the prerequisites of one cluster as the newest run stored them, with the analyst role of the hub account",
  assurance:
    "Read the install trust settings as the newest scheduled check stored them, with the analyst role of the hub account",
  "post-quantum": "Write a Watch report to a file name in the current directory",
  license: `Read the signed license record from AWS. ${AUDITOR_LEDGER_WORDS} The check command reads a file offline.`,
  authority: `Inspect the signed records in AWS or read an export offline. ${AUDITOR_LEDGER_WORDS} Without --share, the verify command also compares the records with values you received separately: --expect-fingerprint <six-words-or-sha256> and --expect-head <seq>:<sha256>. The submit command hands a signed record to the ledger writer.`,
  selfplay: "Check the test cases this release carries, offline, with no AWS session",
  verify: `Verify the run chain by default. ${STORED_VERIFY_SOURCES}`,
  footprint:
    "Read the inventory the newest full scheduled check stored, with your AWS session; --after-uninstall searches AWS now",
} as const);

export const LAUNCHER_VERIFY_SOURCE = `Check release files offline with no AWS session. ${STORED_VERIFY_SOURCES}`;

/**
 * The same, cut to the launcher overview's one line (at most 44 characters) for the two commands it lists alone. The
 * launcher holds both tables inside single quotes, so neither carries an apostrophe.
 */
export const READ_COMMAND_HEADLINES = Object.freeze({
  verify: "Check releases and records",
  footprint: "Read the stored inventory, with your session",
} as const);

type UsageRow = readonly [form: string, words: string];

const usageRows = (rows: readonly UsageRow[]): string =>
  rows
    .map(([form, words]) =>
      form.length <= 36 ? `  ${form.padEnd(38)}${words}` : `  ${form}\n${" ".repeat(40)}${words}`,
    )
    .join("\n");

const AUTHORITY_EXPECT_WORDS = {
  fingerprint:
    "Also compare the install fingerprint: six words joined by hyphens, or the SHA-256, which is the stronger check.",
  head: "Also check that the records reach <seq>:<sha256>, a head you received separately.",
} as const;

// One line each: what the command is for, whose session it needs, and what exit 0 means.
const OPERATOR_USAGE: readonly UsageRow[] = [
  ["preflight", "Check this install's configuration, network and AWS identity. Exit 0: no gaps."],
  [
    "cluster preflight <name> [--account <id>] [--region <region>]",
    "Show what one cluster still needs. Analyst role. Exit 0: no gaps.",
  ],
  ["verify --chain", "Check the stored run history for edits or gaps. Analyst role. Exit 0: verified."],
  [
    'verify --ledger [--expect-seal <count>:"<six words>"]',
    "Check every recorded run against its log. Auditor role. Exit 0: verified or empty.",
  ],
  ["  --expect-seal", "Also compare the history with the chain line copied from a daily Warden email."],
  ["verify --defend", "Check Defend actions against approvals. Auditor role. Exit 0: verified or empty."],
  [
    "defend undo --print <act-id>",
    "Print the AWS commands left to undo one action. Warden never runs them. Auditor role. Exit 0: printed.",
  ],
  ["show <id> [--json]", "Show one finding, event, run, rule or other record. Analyst role. Exit 0: found."],
  [
    "authority verify [--from <export>]",
    "Check the signed approval records. Auditor role. Exit 0: clean, with no high or critical alarm.",
  ],
  ["  --expect-fingerprint", AUTHORITY_EXPECT_WORDS.fingerprint],
  ["  --expect-head", AUTHORITY_EXPECT_WORDS.head],
  [
    "authority show [--at <instant>] [--from <export>]",
    "Show approvers, decisions, policy and license. Auditor role. Exit 0: everything was read and is clean.",
  ],
  [
    "authority export [--out <file>]",
    "Save the signed records to a file for offline checks. Auditor role. Exit 0: saved.",
  ],
  [
    "authority export [--from <export>] --share <file>",
    "Save a redacted receipt to share. Auditor role, or no AWS session with --from. Exit 0: saved.",
  ],
  [
    "authority verify --from <file> --share <sha256>",
    "Check a receipt against the SHA-256 you were sent. No AWS session. Exit 0: it matches.",
  ],
  [
    "authority sign-offline <body> [--assertion <file> --out <file>] [--from <export>]",
    "Prepare or finish a record signed outside the console. Auditor role. Exit 0: ready to sign, or signed.",
  ],
  ["authority submit <record>", "Send a signed record to the install. Your operator role. Exit 0: accepted."],
  ["license", "Show the installed license. Auditor role. Exit 0: valid or expiring soon."],
  [
    "license check <file> [--hub <12 digits>]",
    "Check a license file offline. No AWS session. Exit 0: valid or expiring soon, and for that account with --hub.",
  ],
  [
    "post-quantum --regions <region[,region...]> --out <file-name> [--json]",
    "Write a post-quantum readiness report. Your AWS session. Exit 0: written.",
  ],
  ["assurance", "Show your install choices and how to strengthen them. Analyst role. Exit 0: read."],
  [
    "footprint [--json | --uninstall-plan | --after-uninstall | --plain]",
    "List every resource Warden runs and what it costs. Your AWS session. Exit 0: read.",
  ],
  [
    "  --uninstall-plan, --after-uninstall",
    "Print the removal order, or what a finished removal left (exit 1 if anything did).",
  ],
  ["  --json, --plain", "--json prints the data; --plain says where everything lives and who each identity is."],
  [
    "selfplay --verify [--map <file>]",
    "Replay this release's detection tests offline. No AWS session. Exit 0: all match.",
  ],
  ["help, --help, -h", "Show this help."],
  ["--version", "Print the version."],
];

const WORKER_USAGE: readonly UsageRow[] = [
  ["run", "Runs the scheduled scan. The default when no command is given."],
  ["console", "Serves the web console behind your sign-in."],
  ["lane", "Reads live security events and passes on the urgent ones."],
  ["preview [--watch]", "Previews one queued rule. With --watch, keeps checking for more."],
  ["egress", "Lets Warden reach only the hosts on its allowlist."],
];

/** The text `warden` prints for help and for a usage error. */
export const usageText = (SETUP_ENTRY: string): string => `usage: warden <command> [options]

Operator commands
${usageRows(OPERATOR_USAGE)}

  Roles are in the hub account. By default, analyst is wardensec-analyst and auditor is wardensec-auditor.

Internal workers (started by the platform, not by hand)
${usageRows(WORKER_USAGE)}

Setup runs on your own machine, not here (${SETUP_ENTRY} is a separate program).
Follow the signed setup instructions linked from https://wardensec.ai/install

Run warden help <command> for what a command reads and the permissions it needs.

${EXIT_LEGEND}
`;

/** Which shell the setup command line is for, said rather than assumed. */
export const SETUP_NOTES: readonly string[] = [
  "That is one line, on purpose: it works as typed in bash, in zsh and in PowerShell. It is not wrapped with `\\`",
  "because a backslash continues a command in bash and zsh and is a path separator in PowerShell, so a wrapped",
  "command cannot be typed on Windows as printed.",
  "  bash, zsh, PowerShell   paste the line as it is",
  "  cmd.exe                 use %USERPROFILE% for $HOME and %CD% for $PWD",
  "  -it                     is what gives it a terminal, and the terminal is what makes it setup. Without one",
  "                          it prints the plan and the command that does the next step, and exits.",
];

export const SETUP_AUDIT_WORDS =
  "Your AWS session starts setup. CloudTrail records the caller, including the role used for delegated calls.";

/** What the deployed entry says when it is handed `setup`: where setup runs, and the command to type there. */
export function wrongEntryWords(deployed: string, setup: string): string {
  return [
    `setup does not run from ${deployed}, the read-only scanner. It is a separate program, ${setup}.`,
    "Run it on your own machine with your AWS session (full steps: https://wardensec.ai/install):",
    `  ${shortCommand("setup")}`,
  ].join("\n");
}

/**
 * What the egress proxy (the deployed entry's `egress`) says when its mounted allowlist cannot serve. Reasons and codes
 * are closed words.
 */
export const EGRESS_WORDS = Object.freeze({
  notMounted: "the egress allowlist is not mounted",
  refused: (reason: string) => `the egress allowlist is refused: ${reason}`,
  drifted: (code: string, reason: string) => `${code}: the egress allowlist is not the rendered one (${reason})`,
});

export const READER_ROLE = "Use the hub account’s analyst role (wardensec-analyst by default) in the install’s Region.";

export function stateReadCause(
  kind: "state" | "ledger" | "defend" | "identity",
  bucket: string | undefined,
  logGroup: string | undefined,
): string {
  if (kind === "identity") {
    return "AWS denied this session sts:GetCallerIdentity, so Warden cannot tell which account it is in. Allow sts:GetCallerIdentity for this session, then repeat this command.";
  }
  const state = `state bucket ${bucket ?? "for this install"}`;
  const target =
    kind === "ledger"
      ? `run log group ${logGroup ?? "for this install"} or an object it records in the ${state}`
      : kind === "defend"
        ? `${state}, the signed-records bucket or the run log group ${logGroup ?? "for this install"}`
        : state;
  if (kind === "state") {
    return `AWS denied this session s3:ListBucket or s3:GetObject on the ${target}. ${READER_ROLE} ${grantFor("s3:ListBucket and s3:GetObject on that bucket")}`;
  }
  const grant =
    kind === "ledger"
      ? `${STATE_VERSION_READS}; and ${RUN_LOG_READ_WORDS}`
      : `${READ_LEDGER_WORDS}; and ${STATE_VERSION_READS}`;
  return `AWS denied this session access to the ${target}. ${AUDITOR_STEP} ${grantFor(grant)}`;
}

export const stateReadRefusal = stateReadCause;

/** A report whose session expired or holds no credentials: nothing was read, and signing in again is the remedy. */
export const SESSION_UNUSABLE_CAUSE =
  "This AWS session has expired or holds no usable credentials. Sign in again with the same profile and Region.";

export function ledgerRefusalPermission(call: LedgerRefusalCall): {
  readonly resource: string;
  readonly grant: string;
} {
  switch (call.service) {
    case "s3":
      return {
        resource: READ_LEDGER_PERMISSIONS.signedRecordsBucket.resource,
        grant: `${READ_LEDGER_PERMISSIONS.signedRecordsBucket.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.signedRecordsBucket.resource}`,
      };
    case "iam":
      return {
        resource: READ_LEDGER_PERMISSIONS.hubRole.resource,
        grant: `${READ_LEDGER_PERMISSIONS.hubRole.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.hubRole.resource}`,
      };
    case "logs":
      return {
        resource: READ_LEDGER_PERMISSIONS.runLogGroup.resource,
        grant: `${READ_LEDGER_PERMISSIONS.runLogGroup.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.runLogGroup.resource}`,
      };
    case "kms":
      return {
        resource: READ_LEDGER_PERMISSIONS.ledgerKey.resource,
        grant: `${READ_LEDGER_PERMISSIONS.ledgerKey.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.ledgerKey.resource}`,
      };
  }
}

export function ledgerRefusalNote(call: LedgerRefusalCall): string {
  const { resource, grant } = ledgerRefusalPermission(call);
  const why = call.service === "s3" ? ` ${HUB_DENIED}` : "";
  return `AWS denied ${call.action} on ${resource}.${why}\n  Next: ${AUDITOR_STEP} ${grantFor(grant)}`;
}

export function exportUnfetchedLine(count: number, shown: readonly string[], moreCount: number): string {
  const more = moreCount > 0 ? `, and ${moreCount} more` : "";
  const detail = shown.length > 0 ? `: ${shown.join(", ")}${more}` : "";
  return `export: could not fetch ${count} object${count === 1 ? "" : "s"}${detail}; no export was written.`;
}

export function licenseUnreadLines(
  caller: string,
  bucket: string,
  why: string,
  refused: readonly LedgerRefusalCall[] = [],
): string[] {
  const stop = (cause: string, detail: readonly string[]) =>
    formatStop({ code: "LICENSE_UNREAD", cause, detail, next: shortCommand("license") }).lines;
  const s3Call = refused.find((c) => c.service === "s3");
  const otherCalls = refused.filter((c) => c.service !== "s3");
  const first = s3Call ?? otherCalls[0];
  if (first !== undefined) {
    const { resource, grant } = ledgerRefusalPermission(first);
    const where = s3Call === undefined ? resource : `${resource}, ${bucket}`;
    const code = s3Call === undefined ? "AccessDenied" : why;
    return stop(`AWS denied ${first.action} on ${where} (${code}). ${caller} could not read the license.`, [
      AUDITOR_STEP,
      grantFor(grant),
      "You can also open Settings › License in the console.",
      ...otherCalls
        .filter((c) => c !== first)
        .map((c) => `AWS also denied ${c.action} on ${ledgerRefusalPermission(c).resource}.`),
    ]);
  }
  return stop(`${caller} could not read the license from ${bucket} (${why}).`, [
    why === "AccessDenied"
      ? `Open Settings › License in the console or use ${AUDITOR}.`
      : "Open Settings › License in the console, or check the license again when the records can be read.",
  ]);
}

export const APPROVAL_RECORDS_UNREAD =
  "The signed approval records could not be read. Use a session authorized to read both the Defend ledger and the signed approval records.";
export const DEFEND_VERIFY_WORDS = Object.freeze({
  revert_failed: "the undo failed and needs a person: warden defend undo --print <act-id>",
  stale_anchor: "refused: its anchor is not an approver set the verifier could have read when it wrote this entry",
  no_keeper_set: "not checked: the ledger could not be read or folded",
  unchecked: (plans: number, standingActions: number) =>
    `The ledger lists ${plans} response plan${plans === 1 ? "" : "s"} and ${standingActions} standing-order action${standingActions === 1 ? "" : "s"}. Their signatures were not checked by this command.`,
});
export const DEFEND_VERIFY_UNREAD = "Not verified: the signed approval records could not be read or folded.";
export function defendVerifyUnread(reason?: string): string {
  return reason === undefined ? DEFEND_VERIFY_UNREAD : `${DEFEND_VERIFY_UNREAD} Reason: ${reason}.`;
}

export const STATE_READ_REFUSED = `Warden was refused access to the install’s records. ${READER_ROLE}`;

export const HUB_DENIED =
  "This session cannot read the signed approval records. They can contain license details, so the analyst role has no access to them.";

/**
 * `warden defend confirm <token>` when SNS confirmed a subscription Warden does not keep. The topic named is the
 * ARN SNS gave back, checked by the caller; the topic names are Warden's own.
 */
const NEXT_CHECK =
  "Defend's pages show the confirmation after the install service's next scheduled check, within 15 minutes. Wait for it before signing an action.";
export const DEFEND_CONFIRM_WORDS = Object.freeze({
  otherTopic: "SNS accepted the token but returned an unexpected subscription. Nothing was recorded.",
  refused: (attempts: readonly string[]) =>
    `Warden could not verify confirmation (${attempts.join("; ")}). Use the token from the confirmation mail for your address. Check the subscription in Settings. If it is pending and the token expired, request a new mail. Nothing was recorded.`,
  unverified: (topic: string) =>
    `SNS accepted the token for ${topic}, but did not verify an authenticated email confirmation there. Nothing was recorded.`,
  confirmed: (topic: string, purpose: string) =>
    `Confirmed on ${topic} (${purpose}) with an authenticated request: only an authenticated request can unsubscribe it.`,
  // No command sends a test before the console exists; the console's Settings › Alerts does once setup has finished.
  testLater: "To send a test message, use Settings › Alerts in the console once setup has finished.",
  noticeListed: "SNS lists the Notice subscription as confirmed.",
  noticeUnlisted: "SNS did not list the Notice subscription as confirmed. Check it again in Settings › Alerts.",
  noticeUnread:
    "SNS accepted the Notice confirmation, but the subscription list could not be read. Check it again in Settings › Alerts.",
  // The install service's check, asked for after a confirmation.
  rang: (seq: number | null) =>
    `SNS lists the subscription as confirmed, and the install service has checked it since${seq === null ? "" : ` (check ${seq})`}; Defend's pages show it.`,
  queued: `The install service was already checking; it checks again for this confirmation if its time allows. ${NEXT_CHECK}`,
  late: `The install service took longer to answer than the connection held; it may still be checking. ${NEXT_CHECK}`,
  notRung: (why: string) => `The install service did not check this confirmation (${why}). ${NEXT_CHECK}`,
  notListed: (topic: string, seconds: number) =>
    `SNS did not list the subscription on ${topic} as confirmed within ${seconds} s, so the install service was not asked to check it yet. ${NEXT_CHECK}`,
  listUnread: (topic: string, code: string) =>
    `Listing the subscriptions of ${topic} failed (${code}), so the install service was not asked to check this one yet. ${NEXT_CHECK}`,
});

/** The ECS scanner start: said once the gate's published ECS installation is verified, before the refusal. */
export const ECS_SCANNER_NO_KUBERNETES =
  "warden: ECS scanner Kubernetes coverage unavailable (no watched cluster enrolled)\n";

/** The ECS start (src/runtime/ecs-boot.ts) and the scanner's run lease on ECS: one line each on stderr. */
export const ECS_START_WORDS = Object.freeze({
  refused: (why: string) => `warden: ECS start refused: ${why}\n`,
  why: {
    workload: "this command is not an ECS workload",
    identity: "the credentials are not an ECS task role",
    metadata: "the ECS task metadata could not be read",
    pins: "the task's list of config objects is missing or does not fit this task",
    object: "a config object could not be read, or its version or content differs from the one the install service set",
    secret: "a task secret is missing, malformed or assigned to the wrong workload",
    write: "the task's private disk already holds start files, or could not be written",
  },
  deadline: "warden: ECS scanner: the run reached its one-hour limit and stops now\n",
  inProgress: "warden: ECS scanner: run in progress (another task holds the run lease); this task stops\n",
  leaseUnread: "warden: ECS scanner: the run lease could not be read or taken, so this run does not start\n",
  leaseLost: "warden: ECS scanner: another task holds the run lease, or it could not be renewed; this run stops now\n",
  leaseUnreleased: (why: string) =>
    `warden: ECS scanner: the run lease could not be given up (${why}); the next run may wait a few minutes for it\n`,
});

export const FOOTPRINT_WORDS = Object.freeze({
  removalStacksUnread:
    "The stack identities for the removal plan could not be verified. Check CloudFormation access or open Uninstall in the console.",
  stopped: (code: string, detail: string) => `warden footprint: stopped (${code}): ${detail}`,
  afterUnread: "Warden could not search for the install's tag. Run warden footprint --after-uninstall again.",
  noReader: "No inventory reader is configured. Run `warden footprint` on the setup workstation.",
  invalid:
    "The newest inventory has an unrecognized format. Open Install › Footprint, which reads it with the installed release.",
  notYetNext: "The first full scan after setup writes it; run warden footprint again then.",
  noHubNext:
    "To install here, follow the signed setup instructions at https://wardensec.ai/install, or run warden footprint --after-uninstall after a removal.",
  noHubWithBaseNext: "Setup stacks are still present. Run warden uninstall from the machine used for setup.",
  podsUnread: ", pods not read by this scan",
  scanSource: (at: string) => `Inventory from the full scan at ${at}. See Install › Footprint for the same scan.`,
  identitiesDetail:
    "What each identity reads and writes, and what it never does, is on the console's Install › Where it lives.",
  plainSource: (at: string) =>
    `Inventory from the full scan at ${at}. The descriptions below come from the release templates.`,
  stackCost: (stack: string, cents: number, unpriced: number) => {
    if (cents === 0 && unpriced === 0) return `Stack ${stack}: no charge of its own.`;
    const missing = unpriced === 0 ? "" : `, ${unpriced} unpriced`;
    return `Stack ${stack}: $${(cents / 100).toFixed(2)} a month at list price${missing}.`;
  },
  caller: (arn: string) => ` AWS caller: ${arn}.`,
  readFailed: (reason: string) => `Install inventory read failed (${reason}).`,
  permissionsUnread:
    "The full scan's permissions inventory could not be read, so who can change Warden is not listed. Run warden footprint --plain again after the next full scan.",
  tagFailed: (reason: string) => `tag:GetResources failed (${reason}). Run warden footprint --after-uninstall again.`,
  noJournal:
    "No approved removal journal is on this machine, so Warden cannot say which of these removal keeps. Run warden footprint --after-uninstall on the workstation that approved removal to judge them.",
  searched: (account: string, region: string, at: string) =>
    `Searched account ${account}, Region ${region} at ${at} with your session for resources tagged with a Warden install. Untagged resources, Kubernetes objects and other Regions are outside this check.`,
  searchedInstalls: (account: string, region: string, at: string, installs: string) =>
    `Searched account ${account}, Region ${region} at ${at} with your session for resources tagged with the removed install (${installs}). Untagged resources, Kubernetes objects and other Regions are outside this check.`,
  independentSearch:
    "Independent regional search: this machine holds no removal journal, so this is not a verified removal check.",
  noneLeft: (account: string, region: string) =>
    `After uninstall: no resource tagged with a Warden install is left in account ${account}, Region ${region}.`,
  noneLeftFor: (installs: string, account: string, region: string) =>
    `After uninstall: no resource tagged with the removed install (${installs}) is left in account ${account}, Region ${region}.`,
  stillLeft: (installs: string) =>
    `Resources tagged with the removed install (${installs}) are still present below. Run warden uninstall on this machine to remove them, then run warden footprint --after-uninstall again.`,
  stillLeftConfirmed: (installs: string) =>
    `Confirmed resources tagged with the removed install (${installs}) are still present below. Run warden uninstall on this machine to remove the confirmed leftovers, then run warden footprint --after-uninstall again.`,
  uncheckedLeft: (installs: string) =>
    `Resources tagged with the removed install (${installs}) could not be checked below. Restore read access, then run warden footprint --after-uninstall again.`,
  unjudgedCount: (confirmed: number, kept: number, unread: number, records: number) =>
    `After uninstall: ${confirmed} confirmed tagged ${confirmed === 1 ? "resource" : "resources"} left in this Region; ${kept} kept; ${unread} could not be checked; ${records} ${records === 1 ? "is AWS's record" : "are AWS's records"} of deleted resources.`,
  stateAccess: (detail: string, region: string) =>
    `${detail} Check the session's access to the configured state bucket in ${region}.`,
});
export const LICENSE_DEPLOYMENT_UNREAD = "License includes Defend. Deployment was not checked.";

// The offline Proof verifier with release evidence (src/cli/proof-release.ts).
export const PROOF_RELEASE_WORDS = Object.freeze({
  usage: [
    "usage: node proof-release.js <file.wdproof> [--release-index <directory>] [--at <UTC time>] [--json]",
    "The evidence directory contains root-1.txt, index.txt, numbered rotations such as 2.txt, and the matching .sig files.",
  ].join("\n"),
  verified: "Verified against the signed production release index.",
  unread: "Could not read the signed file or release evidence.",
});

function publicationCommand(action: "submit" | "sign-offline", path: string): string {
  const option = "--publication=";
  // Use the same argument limits as the launcher's wd_reader_args.
  const supported =
    path.length > 0 &&
    !/[^A-Za-z0-9._:/@+=,#-]/.test(path) &&
    option.length + path.length <= 512 &&
    !path.startsWith("/") &&
    !path.split("/").includes("..");
  const command = shortCommand("authority", action, [option + (supported ? path : "<signed-file>")]);
  const hint = `\`${command}\``;
  if (supported) return hint;
  // biome-ignore lint/suspicious/noControlCharactersInRegex: name the C0, C1 and bidi controls without echoing the path.
  const controls = new Set(path.match(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g));
  const codes = [...controls].map((character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
  const detail = codes.length > 0 ? `The file name contains control characters (${codes.join(", ")}). ` : "";
  return `${detail}Copy the signed file to the current directory. Use letters, digits, dots, dashes or underscores in its name. Replace <signed-file> with that name. ${hint}`;
}

export const PUBLICATION_APPROVAL_WORDS = {
  missingRecord:
    "The matching signed record is absent from this install. Check the file and the install you are using.",
  draftRefused: "The install refused to draft this approval. Check the signed records and the approver’s access.",
  missingSigningAddress: "The install has no verified signing address. Check the install and try again.",
  noSigningPasskey: "No passkey listed in the file can sign. Check which approvers can sign in the install.",
};

export const PUBLICATION_SERVICE_REFUSALS: Readonly<Record<string, string>> = {
  release_unverified:
    "The service could not verify this release. Check the release on the install before starting a new test run.",
  expired: "This signed test result expired. Complete and sign a new test run to publish again.",
  not_yet_valid: "The statement is not yet valid. Check the clock and try again when the statement takes effect.",
  publication_locked:
    "The approval is still in its publication hold. Wait for the signed deadline and the hold to pass, then try again.",
  publication_unverified:
    "The service could not verify the publication approval. Use the applied public approval from this install for this file.",
  withdrawal_unverified:
    "The service could not verify the withdrawal. Ask an approver listed in the signed file to sign a withdrawal naming the original approval.",
  dns_key_missing:
    "The domain's DNS does not list a required passkey. Check the TXT records for the file's domain and try again.",
  dns_alias: "Use a TXT record at the exact TXT record name. The service does not follow CNAMEs.",
  dns_unavailable:
    "The DNS answer could not be verified. Check the TXT record at the exact TXT record name and try again. The service does not follow CNAMEs.",
  publication_not_found:
    "The service could not find the original publication. Check the public address and the record named by the withdrawal.",
  not_found: "The publication service is unavailable at this address. Check that the service is open and try again.",
  rate_limited: "The publication service is limiting requests for this domain or key. Try again later.",
};

export const PUBLICATION_SERVICE_WORDS = {
  published: (address: string) => `Published. ${address}`,
  withdrawn: (address: string) => `Withdrawn. The signed file remains at ${address}`,
  alreadyWithdrawn: (address: string) =>
    `This signed test result was already withdrawn at ${address}. It cannot be published again.`,
  otherPublication:
    "That address belongs to a different signed publication. Check the file and approval before trying again.",
  unclear: (address: string) =>
    `The service did not confirm the result. Check ${address} or rerun the same command with the same signed record. The command checks the public record before trying again.`,
  approvalMismatch:
    "The approval does not match the signed test result or its listed approvers. Use the signed record from this install and an approver listed in the file.",
  futureApproval: "The approval is dated in the future. Check the clock and reread the signed record.",
  checkResultFile: (sentence: string) => `${sentence} Check the file from the install before trying again.`,
  unverifiedOnlineChecks:
    "The verifier reported unchecked requirements outside publication’s online checks. Check the file from the install before trying again.",
  noPublicRecord:
    "No public record was found for this file. Check the original public address before trying to withdraw it.",
  requestRefused: "The service refused the request. Check the signed file and approval before trying again.",
};

export function publicationDisclosure(solo: boolean): readonly string[] {
  return [
    "The public page will show this test run’s results, coverage, findings and limits.",
    "Anyone can download the signed file and publication approval. They include account IDs, Region, install and approver IDs, public keys and the signing host.",
    solo
      ? "The page describes the moves tested and what the records show. It cannot establish the security of the whole install, the time you signed, whether the install applied the approval, or whether it was cancelled."
      : "The page describes the moves tested and what the records show. It cannot establish the security of the whole install, the time you signed, whether the install applied the approval, or whether another approver vetoed it.",
    "A cancellation recorded after the last check cannot stop a request already sent, so withdraw the public result if that happens.",
    "Withdrawal needs an approver’s key in the file that is still in the domain’s DNS. If you lose access to every such key, you cannot withdraw. A withdrawn file remains downloadable.",
  ];
}

export const PUBLICATION_DISCLOSURE = publicationDisclosure(false);

export const PUBLICATION_WORDS = {
  expired: (when: number) =>
    `The signed file expired at ${new Date(when).toISOString()}. Complete the test run and sign a new file before trying again.`,
  nextPublication: (path: string, when: number) =>
    `The hold ends at ${new Date(when).toISOString()}. After it ends, run this command. ${publicationCommand("submit", path)}`,
  approvalNeedsQuorum: (path: string) =>
    `Another approver must sign this approval. Once they do it takes effect at once; then run this command. ${publicationCommand("submit", path)}`,
  missingReadReport: "The live read did not return a complete report. Check access to the install and try again.",
  unread: (parts: string) => `Could not read ${parts}. Check access and try again when the records can be read.`,
  recordLimit:
    "The read reached its record limit before it finished. Check the install’s signed records before trying again.",
  unfetchedRecords:
    "Some signed records could not be read in full. Try again when the full record history is available.",
  invalidChain:
    "The complete chain of signed records could not be verified. Check the install’s records before trying again.",
  staleRead:
    "The read is too old or its time could not be verified. Check the clock and run this command again for a fresh read.",
  otherInstall: "The file was signed for a different install. Use the install that signed this file.",
  approvalVetoed:
    "An approver vetoed this approval. Check the decision in the install before requesting another approval.",
  approvalWithdrawn: "This approval was withdrawn in the install. Check the decision before attempting publication.",
  approvalWaiting:
    "The signed record has not taken effect. Check its status in the install, then run the same command again.",
  inactiveApprover: "Choose an approver whose key appears in the file and is active in the install.",
  signingLink: (url: string) =>
    `Open your install’s signing page and save the signed record beside the signed file: ${url}`,
  signedRecordPath: "Path to the saved signed record, relative to this directory: ",
  fileOutsideDirectory: "Use a signed file inside this directory.",
  recordOutsideDirectory: "Use the signed record saved inside this directory. Nothing was sent.",
  wrongSignedResponse:
    "That file is not the approver’s signed response to this request. Save the signed record from the link shown here.",
  acceptedButMissing:
    "The signed record was accepted but is not visible in the verified ledger yet. Reopen this command to check before signing again.",
  recordNotConfirmed: "The install did not confirm the signed record. Check the ledger before signing again.",
  expiresBeforePublication: "This file will expire before it can be published. Use a fresh signed result.",
  confirmPublish: 'Type "publish" to approve public sharing: ',
  publicSharingDeclined: "Public sharing was not approved. Nothing was sent.",
  expiresDuringHold: "The file will expire during the publication hold. Use a fresh signed result.",
  expiresBeforeSubmission:
    "This file expires before submission can run after the settle window. Prepare a fresh signed result before submitting.",
  approvalRecorded: "The signed approval is recorded in the install. The file has not been sent to the website.",
  recordCheckFailed: "The signed record check failed. Try again when the install can read the signed records.",
  publicationMissing:
    "No matching publication was found in the install. Check the signed approval before trying again.",
  oldInstall:
    "This install is older than Warden v0.1.0 and cannot complete the record check. Install v0.1.0 before trying again.",
  incompleteRead: "The record read was incomplete. Try again when the install can read all signed and pending records.",
  unconfirmedRead:
    "The complete signed records and pending records could not be confirmed. Run this command again when the install can read both.",
  publicationVetoed: "An approver vetoed this publication. Check the decision in the install.",
  actionUnconfirmed:
    "The complete records did not confirm this action. Check the approval and any later decisions, then run this command again.",
  recordsChanged:
    "The signed records or pending records changed during the check. Run this command again for a fresh read.",
  oneApprovalRequired:
    "The install does not show one matching public approval. Check the signed file and its approval before trying again.",
  originalApprovalMissing: "The original public approval could not be confirmed in this install.",
  noSignedApproval: (path: string) =>
    `No signed public approval was found. Run this command to prepare it. ${publicationCommand("sign-offline", path)}`,
  approvalPositionMissing: "The public approval has no verified record number.",
  passkeyInactive:
    "The approval’s passkey is no longer active in the install. Check the current approvers before trying again.",
  approvalAbsent: "The approval is absent from the verified ledger. Check the install before publishing.",
  approvalTakenBack: "The install records this approval as withdrawn. Check its public address before trying again.",
  approvalMismatch:
    "This file has no matching applied approval in the latest ledger. Check the signed record before trying again.",
  terminalRequired: "Open this command in a terminal to review and sign the request.",
  originalFileRequired: "Use the original signed file from the install.",
  requestFailed: "The request could not be completed. Check the install and try again.",
  usage:
    "Use `warden authority sign-offline --publication <signed-file>`, `warden authority submit --publication <signed-file>`, or `warden authority submit --withdrawal <signed-file>`.",
  releaseEvidenceUnread: "The release evidence could not be read completely. Check access and run the command again.",
  signedRecordsUnread: "The signed records could not be read completely. Try again when they can be read.",
  historyUnread: "The run history could not be read completely. Check access and run the command again.",
  publicPageDetailsHeading: "Public page details:",
  onlineChecksHeading: "Checks made before publication takes effect:",
  onlineCheckRelease: (version: string) =>
    `  - Release index: the publication service verifies release ${version} against Warden’s signed release index.`,
  onlineCheckDns: (name: string, fingerprints: readonly string[]) =>
    `  - DNS key record: set TXT ${name} to ${fingerprints.map((fp) => `"v=wdp2; key=${fp}"`).join(" and ")} (no CNAME); the service checks it before publishing.`,
  onlineCheckWithdrawal:
    "  - Withdrawal: this command checks both the install’s signed records and the public record before publishing.",
};

export const RELOCATED_COMMAND_HELP = {
  doctor: "Open Health in the Warden console to see the install checks.",
  values: "Open Settings in the Warden console to see install values.",
  params: "Open Install › Parameters in the Warden console to see stack parameters.",
  findings: "Open Findings in the Warden console to see the findings.",
  cases: "Open Cases in the Warden console to see the cases.",
} as const;

// Grouped commands appear in operator help and the full catalogue.
const READ = "Read install records";
const ADMIN = "Sign-in, decoys and organization";

type HelpRow = readonly [
  usage: string,
  description: string,
  forms?: readonly string[],
  group?: string,
  detail?: string,
];

export const SETUP_FOOTPRINT_HELP = "    small for a single low-volume account, or standard (default).";

export const ADMIN_MFA_PATH =
  "With IAM-user keys, you can also assume an administrator role with one MFA code before setup. Allow at least 2 hours for the role session, or longer if the plan needs it. Run setup with the profile for that role. On a fresh install without Identity Center, first create the operator roles and select --expert --operator-roles existing in setup answers. With the IAM user profile directly, setup creates MFA-protected roles.";

export const UPGRADE_BUNDLE_RETRY =
  "If you used a bundle, add the same `--bundle <file>` to the upgrade command. Keep `--now` only if you used it for this release.";

export const REMOVAL_HELP = [
  "A stopped install has not received its first signature.",
  "A stopped install can use a newer eligible release or fall back to its own",
  "verified release.",
  "  --cleanup After removal, delete local Warden files and setup images.",
  "  Back up the journal and answers first. This step cannot be undone.",
  "  --wait Wait for signed removal to take effect.",
  "  --preview Refresh the receipt for signing without removing anything.",
  "  --confirm-install Supply the install ID instead of typing it at the prompt.",
  "  --skip-restoration Skip shared settings checks and restoration if their evidence is unavailable.",
  "  --bundle Use a verified offline archive for the removal release.",
  "  --to Name the release for early removal of a stopped install.",
  "  --now Waive the 72-hour wait for the named release only.",
] as const;

const TRY_SUMMARY = "Check AWS load balancer and CloudFront TLS from Linux";

/** The first rows of `warden help`, in the same command and description order as the rest. */
export const FIRST_STEPS = [
  ["try", TRY_SUMMARY],
  ["setup", "Start setup and save your answers"],
  ["setup plan", "Preview the saved answers"],
] as const;

/** What each option of a setup subcommand takes and does. The answer options stand for the setup questions. */
export const SETUP_OPTION_WORDS = {
  "--to": ["<release>", "Use this release. --to=<release> also works."],
  "--now": ["", "Use the release named by --to before its 72-hour wait ends."],
  "--bundle": ["<file>", "Use a downloaded release bundle instead of the website."],
  "--hosting": ["ecs|eks", "Choose where Warden runs."],
  "--plan-sha": ["<hash>", "Approve only the plan with this 64-character hash."],
  "--parameter": ["Name=Value", "Set one stack parameter that setup does not ask about."],
  "--full": ["", "Show the full plan without applying it."],
  "--verbose": ["", "Show each step in detail while it runs."],
  "--step": ["<id>", "Choose one step, such as A02."],
  "--long": ["", "Show every line of the step summary."],
  "--yes": ["", "Confirm the step without a prompt."],
  "--reason": ["<text>", "Record why the step is skipped."],
  "--expert": ["", "Also show the values setup finds or defaults."],
  "--set": ["<key>=<value>", "Change one answer."],
} as const satisfies Record<string, readonly [value: string, words: string]>;

/** `warden help setup`: what it does, three examples and the subcommands. `--all` prints every form. */
export const setupGuide = (subcommands: readonly (readonly [verb: string, summary: string])[]): string[] => [
  "Install Warden on Fargate in its own VPC, or continue setup.",
  "",
  "Examples",
  `  ${shortCommand("setup").padEnd(20)}  Start setup, or continue where you stopped`,
  `  ${shortCommand("setup", "plan").padEnd(20)}  Preview the plan from your saved answers`,
  `  ${shortCommand("setup", "go").padEnd(20)}  Review the plan, then approve and apply it`,
  "",
  "Subcommands",
  ...subcommands.map(([verb, summary]) => `  ${verb.padEnd(20)}  ${summary}`),
  "",
  "To pin the trust root from your signed setup instructions, put",
  "--root-sha256=<root-sha256> directly after warden.",
  "",
  "More help",
  `  ${`${shortCommand("help", "setup")} <subcommand>`.padEnd(30)}  Options for one subcommand`,
  `  ${`${shortCommand("help", "setup")} --all`.padEnd(30)}  Every form and exit code`,
];

export const LOCAL_REQUIREMENTS = [
  "Use Linux, Docker on PATH with a local Unix socket and Node.js 22.21+.",
  "Set DOCKER_HOST to choose a local socket. The look needs direct TLS to AWS.",
  "Select an AWS CLI v2 session and one Region.",
  "Click Finish in the report, or press Enter in the terminal and answer y, for the setup command.",
];

export function localGuide(file: boolean) {
  const look = file ? shortCommand("post-quantum", "--local") : shortCommand("try");
  return {
    start: [
      ...(file ? ["Write a report file", { form: READER_COMMAND_HELP["post-quantum"][0] }] : []),
      "Open the local viewer",
      { form: file ? "post-quantum --local [--region <region>]" : "try [--region <region>]" },
      "The look reads TLS settings of load balancers in one Region and, where AWS offers it, of CloudFront across the account. It does not scan this machine.",
      ...LOCAL_REQUIREMENTS,
    ],
    finish: [
      "Without a terminal, supply all three scope options",
      `    ${look} --region us-east-1 \\`,
      "      --expect-account 000000000001 --expect-partition aws",
      "Use --keep to retain the snapshot. The next look removes it after 24 hours.",
      ...(file ? [] : ["To remove it earlier, finish the viewer and run", `  ${shortCommand("try", "--clear")}`]),
    ],
  };
}

export const VERIFY_HELP = [
  shortCommand("verify"),
  "    Check stored releases offline. No AWS session needed.",
  `  ${shortCommand("verify", "<bundle>")}`,
  `  ${releaseCommand("verify", undefined, ["<bundle>"])}`,
  "    Check a release bundle offline.",
  { form: READER_COMMAND_HELP.verify[0] },
  "    Read stored run manifests with wardensec-analyst.",
  { form: READER_COMMAND_HELP.verify[1] },
  `    Check recorded objects. ${RUN_AUDITOR_WORDS}`,
  { form: READER_COMMAND_HELP.verify[2] },
  `    Check signed approvals. ${AUDITOR_LEDGER_WORDS} It also needs ${STATE_VERSION_READS}.`,
];

const UPGRADE_SUMMARY = "Move to a newer release (this-account installs only)";
const MOVE_LICENSE_CHECK = "--license only checks the file. Add the license in the console under Settings › License";

export const LAUNCHER_HELP: readonly HelpRow[] = [
  [
    "try [--region <region>] [--keep]",
    TRY_SUMMARY,
    [
      "try --region <region> --expect-account <account> --expect-partition aws",
      "try [--to <release> [--now]] [--bundle <file>]",
      "try [--hosting ecs|eks] [--hint-cluster <name>]",
      "try --clear",
    ],
    undefined,
    "Read load balancer and CloudFront settings without installing Warden",
  ],
  [
    "setup [--hosting ecs|eks]",
    "Install or continue setup",
    [
      "setup [--to <release> [--now]] [--bundle <file>] [--region <region>]",
      HANDOVER_FORM,
      "setup --hosting eks --hint-cluster <name>",
      "setup [--deployment <code> | --license <file>]",
      "setup whoami",
      "setup whoami --to <release> [--now] [--bundle <file>]",
      "setup plan [--to <release> [--now]] [--bundle <file>] [--hosting ecs|eks]",
      "setup answers [--to <release> [--now]] [--bundle <file>] [--hosting ecs|eks] [--expert] [--set <key>=<value>]",
      "setup show --step <id> [--to <release> [--now]] [--bundle <file>] [--parameter Name=Value] [--long]",
      "setup do --step <id> --plan-sha <hash> --yes [--to <release> [--now]] [--bundle <file>] [--parameter Name=Value]",
      "setup go [--full | --plan-sha <hash>] [--verbose] [--to <release> [--now]] [--bundle <file>] [--parameter Name=Value]",
      "setup skip --step <id> [--to <release>] [--reason <text>]",
      "setup unskip --step <id> [--to <release>]",
      "setup eks-access [--plan-sha <hash>] [--parameter WatchInsideEks=ARN]",
      "setup eks-access --to <release> [--plan-sha <hash>] [--parameter WatchInsideEks=ARN] [--bundle <file>] [--now]",
      "setup eks-access-remove --plan-sha <hash> [--parameter WatchInsideEks=ARN]",
      "setup receipt --to <release> [--bundle <file> [--now]]",
      "setup recover --window",
      "setup recover --clear-stale-window",
      "setup window-status",
      "setup code",
    ],
    undefined,
    "Install Warden on Fargate in its own VPC, or continue setup",
  ],
  ["setup go", "Approve or resume a saved plan"],
  [
    "upgrade [--to <release>] [--plan]",
    UPGRADE_SUMMARY,
    [
      "upgrade [--to <release>] [--plan] [--license <file>]",
      "upgrade --bundle <file> [--to <release> [--now]] [--license <file>]",
    ],
    undefined,
    `${UPGRADE_SUMMARY}. The bundle or website must supply an index at least as new as the stored one. ${MOVE_LICENSE_CHECK}`,
  ],
  [
    "rollback --to <release> [--plan]",
    "Return to an adopted release",
    ["rollback --to <release> [--plan] [--license <file>] [--bundle <file>] [--now]"],
    undefined,
    `Return to an adopted release. ${MOVE_LICENSE_CHECK}`,
  ],
  ["refresh", "Restore a broken console"],
  [
    "base-update [--plan]",
    "Update base roles (this-account installs only)",
    [
      "base-update [--plan | --plan-sha <hash>] [--to <release> [--now]]",
      "base-update --to <release> --bundle <file> [--now]",
      "base-update --license <file>",
    ],
    undefined,
    "This-account installs only. Update base roles as an AWS administrator. With --license, prepare the confirmation key for Defend. Add the license in the console under Settings › License and have an approver run warden defend on",
  ],
  ["status", "Find the installed release and console"],
  ["help [<command> [<subcommand>]]", "Show command help"],
  ["releases", "List releases"],
  ["bundle fetch [--to <release> [--now]]", "Download a release offline"],
  [
    "verify <bundle>",
    READ_COMMAND_HEADLINES.verify,
    ["verify --to <release> <bundle>", ...READER_COMMAND_HELP.verify],
    undefined,
    LAUNCHER_VERIFY_SOURCE,
  ],
  ["version [--trust]", "Show the release or root hash with --trust"],
  [
    "uninstall [--wait] [--to <release> --now] [--bundle <file>]",
    "Remove Warden",
    [
      "uninstall [--wait] --confirm-install <id>",
      "uninstall --preview",
      "uninstall --skip-restoration",
      "uninstall --cleanup",
    ],
    undefined,
    "Signed removal runs only the adopted release",
  ],
  [
    "footprint",
    READ_COMMAND_HEADLINES.footprint,
    ["footprint [--json | --uninstall-plan | --after-uninstall | --plain]"],
    undefined,
    READ_COMMAND_SOURCES.footprint,
  ],
  [
    "defend on [--full]",
    "Turn on Defend",
    ["defend readback", "defend undo --print <act-id>", "defend confirm <token>"],
  ],
  [
    "alerts confirm",
    "Confirm alert subscriptions",
    ["alerts confirm --url-file <file>"],
    undefined,
    "Links come from a private file (mode 600) or a pipe, never as arguments",
  ],
  ["door [reissue <email>]", "Check sign-in or resend the invitation", ["door reissue <email> [--reset-used]"], ADMIN],
  [
    "edge stop|start|remove",
    "Manage the console endpoint",
    ["edge stop [--during-upgrade]", "edge start", "edge remove [--address]"],
    ADMIN,
  ],
  ["embers create", "Create decoys for keeper approval", [], ADMIN],
  [
    "org <account> [<OU> ...]",
    "Read organization policy counts",
    [
      "org [--to <release> [--now]] [--bundle <file>] <account> [<OU> ...]",
      "org [--to <release> [--now]] [--bundle <file>] --admin-door",
    ],
    ADMIN,
  ],
  ["recover", "Get help if every approver passkey is lost", [], ADMIN],
  ["handoff org", "Export organization settings (EKS only)", [], ADMIN],
  [
    "authority <verb>",
    READ_COMMAND_SOURCES.authority,
    [...READER_COMMAND_HELP.authority, "authority submit --closing <record>"],
    READ,
  ],
  [READER_COMMAND_HELP.show[0], READ_COMMAND_SOURCES.show, [], READ],
  ["license [check <file>]", READ_COMMAND_SOURCES.license, READER_COMMAND_HELP.license, READ],
  [READER_COMMAND_HELP.assurance[0], READ_COMMAND_SOURCES.assurance, [], READ],
  [
    READER_COMMAND_HELP["post-quantum"][0],
    "Write a report or open the local viewer",
    ["post-quantum --local [--region <region>]"],
    undefined,
    READ_COMMAND_SOURCES["post-quantum"],
  ],
  ["cluster preflight <name>", READ_COMMAND_SOURCES.cluster, READER_COMMAND_HELP.cluster, READ],
  [READER_COMMAND_HELP.selfplay[0], READ_COMMAND_SOURCES.selfplay, [], READ],
];

export const SETUP_RECOVER_HELP = [
  "Check the current deployment window.",
  `  ${shortCommand("setup", "window-status")}`,
  "Recover an interrupted deployment window.",
  `  ${shortCommand("setup", "recover", ["--window"])}`,
  "Clear a stale deployment window.",
  `  ${shortCommand("setup", "recover", ["--clear-stale-window"])}`,
] as const;

export const SETUP_EKS_ACCESS_HELP =
  "Use the recorded release for a new install. Only upgrades take --to. For an offline or early upgrade, repeat its --bundle and --now options.";

export const SETUP_TOPIC_SUMMARIES = {
  whoami: "Show AWS identity, account, Region and session expiry",
  plan: "Preview the plan after saving your setup answers",
  answers: "Read or write the setup answers",
  show: "Review one step and its approval command",
  do: "Apply one approved step",
  go: "Approve or resume a saved plan",
  skip: "Mark a setup step skipped",
  unskip: "Remove the skip decision for a setup step",
  "eks-access": "Review or apply the cluster access manifest",
  "eks-access-remove": "Remove recorded cluster access after uninstall",
  receipt: "Show the pending first-signature receipt",
  code: "Draw the setup words at a private terminal",
  recover: "Recover an expired or stale deployment window",
  "window-status": "Show whether a deployment window is open",
} as const;

export const LAUNCHER_TOPIC_SUMMARIES: Readonly<Record<string, string>> = {
  "alerts confirm": "Confirm alert subscriptions from a private file or standard input",
  "authority export": "Export the signed authority records",
  "authority show": "Show the effective authority at a selected time",
  "authority sign-offline": "Prepare or assemble a record for offline signing",
  "authority submit": "Submit an already signed authority record",
  "authority verify": "Check the signed approval records",
  "defend confirm": "Confirm one AWS alert subscription by token",
  "defend readback": "Read the deployment access and its digest",
  "defend undo": "Print the remaining commands to undo a verified Defend act",
  "door reissue": "Resend a console invitation",
  "edge remove": "Remove the stopped console endpoint",
  "edge start": "Open the console endpoint",
  "edge stop": "Stop the console endpoint",
  "license check": "Check an offline license file",
};

/** Options listed below a topic's forms. The heading names the form that takes them. */
export const LAUNCHER_TOPIC_OPTIONS: Readonly<Record<string, { heading: string; options: readonly UsageRow[] }>> = {
  "authority verify": {
    heading: "Options for authority verify [--from <export>], not used with --share:",
    options: [
      ["--expect-fingerprint <six-words-or-sha256>", AUTHORITY_EXPECT_WORDS.fingerprint],
      ["--expect-head <seq>:<sha256>", AUTHORITY_EXPECT_WORDS.head],
    ],
  },
};

export const CLI_FAILURE_CAUSES = {
  USAGE: "The command did not accept these arguments.",
  SECRET_MISSING: "A required local credential or key file is missing.",
  CONFIG_INVALID: "The command could not use the current configuration.",
  CONFIG_MISSING: "The command did not find its configuration.",
  ADMISSION_MANAGERS_UNSET: "The cluster has not configured its admission managers.",
  PARTITION_UNSUPPORTED: "This installation cannot run in the selected AWS partition.",
  NAMESPACE_MISMATCH: "The configured namespace differs from the namespace running Warden.",
  FIELD_POLICY: "The configured field handling rules did not accept this input.",
  HUB_IDENTITY_FAILED: "AWS could not confirm the hub account and identity.",
  HUB_IDENTITY_UNPARSEABLE: "The AWS response did not identify a usable hub session.",
  ASSUME_ROLE_INCOMPLETE: "AWS returned incomplete credentials for the requested role.",
  NOT_FOUND: "The requested record could not be found.",
  NOT_SUPPRESSIBLE: "This finding cannot be suppressed.",
  PROJECTION_REJECTED: "The requested record failed its data checks.",
  REDACTION_FAILURE: "Warden could not safely show the requested data.",
  STATE_LOCK_UNVERIFIED: "Warden could not verify the state lock.",
  STATE_OBJECT_INVALID: "A stored state record did not pass validation.",
  STATE_KEY_FOREIGN: "The requested state key belongs to another installation.",
  STATE_WRITE_FAILED: "AWS did not confirm the state write.",
  LEDGER_MISMATCH: "The ledger differs from the record Warden expected.",
  LEDGER_WRITE_FAILED: "AWS did not confirm the ledger write.",
  STATE_PRECONDITION_FAILED: "State changed before the command could apply its update.",
  STATE_OVERWRITE_REFUSED: "Warden refused to overwrite an existing state record.",
  AGGREGATES_KEY_MISMATCH: "The aggregate state does not match its recorded key.",
  FILE_UNREADABLE: "The command could not open its input file.",
  FILE_UNWRITABLE: "The command could not write its output file.",
  AUTHORITY_UNREAD: "The command could not read the signed authority records.",
  EXPORT_INVALID: "The exported authority records did not pass verification.",
  SIGN_OFFLINE_REFUSED: "The record did not pass the checks for offline signing.",
  SUBMIT_REFUSED: "The authority ledger refused the submitted record.",
  RECORD_INVALID: "The submitted record did not pass validation.",
  AWS_CREDENTIALS_MISSING: "The selected AWS session has no usable credentials.",
} as const satisfies Record<WardenErrorCode, string>;

export const UNEXPECTED_CLI_FAILURE = "Warden could not finish this command. Read the run log for details.";

export const LAUNCHER_SETUP_GUIDANCE = "Setup uses the launcher. Run warden help setup on your machine.\n";
export const LAUNCHER_TRY_GUIDANCE = "The try command uses the launcher. Run warden help try on your machine.\n";
export const DEFEND_OFF_GUIDANCE =
  "Turn Defend off in the console under Settings › Defend. An approver signs the change.";

// What `warden authority verify` and `export` say about a file: what it proves, what is missing from it, and why it was
// refused. Every interpolated value is a hash, a position or a closed word, or is escaped by the caller.

/** What a file given to `--from` shows, for a person who holds the same values from somewhere else. */
export const FILE_PROOF_WORDS = Object.freeze({
  fingerprint: (words: string, hash: string) => `fingerprint: ${words} · ${hash}`,
  head: (seq: number, hash: string) => `head: ${seq}:${hash}`,
  compare:
    "These values come from the file. Compare them with values you received separately. Records signed after this head are not in the file.",
  noRecords: "This file holds no signed records. Export again with this release.",
});

export type ComparedSource = "file" | "ledger";

export const EXPECTED_WORDS = Object.freeze({
  repeated: (flag: string) => `--${flag} was given twice; give it once`,
  fingerprintShape: "--expect-fingerprint takes the six words joined by hyphens, or the 64 character SHA-256",
  headShape: "--expect-head takes <seq>:<sha256>, as authority verify --from prints it",
  fingerprintMatches: "fingerprint matches",
  fingerprintDiffers: (expected: string, words: string, hash: string) =>
    `fingerprint does not match: expected ${expected}, found ${words} (${hash})`,
  noFingerprint: (source: ComparedSource) => `the ${source} has no verified fingerprint to compare`,
  headMatches: "head matches",
  headExtends: "head extends the expected one",
  headShort: (source: ComparedSource, ends: number, expected: number) =>
    `the ${source} ends at ${ends}; records up to ${expected} are missing`,
  headDiffers: (source: ComparedSource) => `the ${source} holds a different history`,
  noHead: (source: ComparedSource) => `the ${source} has no verified head to compare`,
});

const AUTHORITY_PART_WORDS = Object.freeze({
  hub: "The signed records were",
  mailbox: "The approver mailbox was",
  tags: "The hub role tags were",
  checkpoint: "The signed checkpoint was",
});

export const EXPORT_WORDS = Object.freeze({
  releaseFiles: "This export includes release files. Verify it with Warden v0.1.1 or later, even after a rollback.",
  isPrivate:
    "This file is private. It holds account IDs, approver details and the license text. To share proof without them, use --share.",
  terminal: "This export is private, so Warden does not print it to a terminal. Save it to a file.",
  terminalNext: `${shortCommand("authority", "export", ["--out"])} <file>`,
  incomplete: "The file was written but is incomplete:",
  noAnswer: "No answer came before the time limit for reading the ledger.",
  partUnread: (part: keyof typeof AUTHORITY_PART_WORDS, why: string) =>
    `${AUTHORITY_PART_WORDS[part]} not read (${why}).`,
  capped: "Reading stopped at a size limit, so records are missing.",
  historyUnread: "The run history was not read.",
  degraded: (cause: string) => `The ledger could not be fully checked: ${cause}.`,
  tooLarge: (mib: number) => `This export is larger than the ${mib} MiB Warden reads back, so it was not written.`,
  releaseDenied: (actions: readonly string[], bucket?: string | null) => {
    const where = bucket ? `release bucket ${bucket}` : "the release bucket";
    return `AWS denied ${actions.join(" and ")} on ${where}. Its files judge the signed settings.\n  Next: Ask the hub account administrator to grant this role s3:GetObject and s3:ListBucket on ${where}.`;
  },
  notAdopted: "The signed records do not adopt the release this install runs, so it cannot be checked offline.",
  unchecked: "The release files in it do not reproduce this result, so it cannot be checked offline.",
});

/** Why a file given to `--from` was refused. */
export const EXPORT_REFUSAL_WORDS = Object.freeze({
  notAnExport: "This is not an authority export.",
  receipt: "This is a share receipt. Check it with --share <sha256>.",
  changed: "The export was changed after it was written, or it is damaged.",
  release: "The release this export names is not one its signed records and release files prove.",
  newer: "A newer Warden release wrote this export. Read it with that release.",
});

/** Why a share receipt was refused. */
export const RECEIPT_REFUSAL_WORDS = Object.freeze({
  privateExport: "This is a private export, not a share receipt.",
  digest: (found: string, expected: string) => `The file's SHA-256 is ${found}, not ${expected}.`,
  root: "The receipt was made under a different release root.",
});
