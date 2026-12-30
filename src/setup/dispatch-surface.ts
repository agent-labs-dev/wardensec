import { z } from "zod";
import type { Transport } from "../awslite/http.js";
import type { FootprintView } from "../cli/args.js";
import { FOOTPRINT_COMMAND_VIEWS, setupCommandHelp } from "../cli/catalogue.js";
import { SETUP_ENTRY, SETUP_JOURNAL_DIR } from "../cli/mode.js";
import { DEFEND_OFF_GUIDANCE } from "../cli/words.js";
import { EXIT_LEGEND } from "../console/words/plain.js";
import type { CredentialSnapshot, SdkLoader } from "../install/aws-call.js";
import type { PublicDns } from "../install/checks/types.js";
import type { ControllerPodBinding, KubeObject, KubeRef } from "../install/kube/client.js";
import type { ClusterAccess, ClusterApiReader } from "../install/kube/prerequisites.js";
import type { WorkloadsReader } from "../install/kube/workloads.js";
import type { DnsEnv } from "../launch/dns.js";
import type { EksReaderProof } from "../model/eks-reader-proof.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { RELEASE_NAME } from "../release/index.js";
import type { BootstrapPort, BootstrapSource } from "./a02.js";
import type { ReleaseDirPort } from "./a03.js";
import {
  ANSWER_KEYS,
  type AnswerKey,
  flagFor,
  needsExpert,
  OPTIONAL_ANSWER_KEYS,
  type OptionalAnswerKey,
} from "./answers.js";
import type { ReleaseTrust } from "./code-signing.js";
import type { ContextDeps } from "./context.js";
import { type credentialsFor, MFA_STARTED_ENV, type SetupSession } from "./credentials.js";
import type { AdministratorDoor } from "./doors.js";
import type { EdgeVerb } from "./edge-door.js";
import type { createEksAccess, removeEksAccess, updateEksAccess } from "./eks-access.js";
import type { GateClient, GateInvoke, ReadbackPort } from "./gate-client.js";
import type { GoView, PlanAct } from "./go.js";
import type { GoBindings } from "./go-bindings.js";
import type { goProgress } from "./go-output.js";
import type { SetupPrompt, WalkProgress } from "./interactive.js";
import type { JournalIo } from "./journal.js";
import type { LauncherTrust, TrustIo } from "./launcher-trust.js";
import type { NodeForecastData } from "./node-forecast.js";
import type { submitFoundingRecord } from "./pairing-aws.js";
import type { RefreshPort } from "./refresh.js";
import { type ReleaseChoice, removalChoiceOf, stoppedRelease } from "./release-choice.js";
import { INSTALLER_MFA_WINDOW_SECONDS } from "./session-budget.js";
import type { SigningCustody } from "./signing-evidence.js";
import type { ReleaseRef, UpgradePort } from "./upgrade.js";
import type { BootstrapWalk } from "./walk-proof.js";
import { laterAnswer } from "./zone-answer.js";

// The setup entry's command surface: its usage words, flags, commands and the ports it is given.

export function flagLines(keys: readonly string[]): string {
  const lines: string[] = [];
  for (const flag of keys.map(flagFor)) {
    const last = lines.length - 1;
    if (last >= 0 && (lines[last] as string).length + flag.length < 110) lines[last] += ` ${flag}`;
    else lines.push(`  ${flag}`);
  }
  return lines.join("\n");
}

export const SETUP_USAGE = `usage: ${SETUP_ENTRY} setup [command]
  Setup defaults to Fargate in Warden's own VPC.
  Setup checks where you can install for the Watch scope in your answers.

commands
  (none)                      Setup asks for a console name and email at a terminal.
                                        On EKS it reads who AWS says you are,
                                        what your environment already has, then one step at a time — its step summary, the step id
                                        you type to do it, CloudFormation's own change list, the stack's events, and
                                        the row that reads your environment afterwards. It stops when you type q, and
                                        Ctrl-C between steps creates nothing. With no terminal it prints the plan and
                                        the command that does the next step, and exits.
                                        d gives details. --verbose shows cards.
  whoami                                the session this would act with: who AWS says you are, which account and
                                        region, and when it expires
  answers [--to <release>] [--hosting <mode>] [--expert] [--set <key>=<value>] [the answers options below]
                                        the questions a step needs answered — the cluster, the region, the name
                                        Warden gets and the rest. Printed with no arguments; written or changed
                                        with the options below. They live beside the journal on your machine and
                                        never in AWS.
  plan [--to <release>] [--hosting <mode>]  show the setup plan
  eks-access [--to <release>] [--plan-sha <hash>] [--parameter WatchInsideEks=ARN]  review or apply the verified cluster access manifest
  eks-access-remove --plan-sha <hash> [--parameter WatchInsideEks=ARN]  remove the recorded cluster access objects after uninstall
  show --step <id> [--to <release>] [--parameter Name=Value] [--long]
                                        the whole step summary for one step: what it creates, what it costs, what cannot be
                                        undone, what it will not do, the plan hash that binds an approval, and the
                                        do line that approves it, with every --parameter given here
  do --step <id> --plan-sha <hash> --yes [--to <release>] [--parameter Name=Value]
                                        approve and run exactly that one step with that exact parameter map: change
                                        set first, the declared-changes gate, execute, watch, then verify by reading
                                        your environment. This is setup written down — for no terminal, a second
                                        operator, a script, or an audit replay
  go [--full | --plan-sha <hash>] [--verbose] [--to <release>] [--parameter Name=Value]
                                        review the plan and type its short ID at this terminal to approve it.
                                        --full shows the full plan without applying it. Without a terminal, pass the
                                        full hash with --plan-sha.
                                        --details also shows the full plan.
                                        --verbose shows the detailed run.
  skip --step <id> [--to <release>] [--reason <text>]
                                        say you do not want a step. The choice is kept only in the journal.
  unskip --step <id> [--to <release>]    remove that choice from the journal
  receipt                               show the pending first-signature receipt at this terminal
  code                                  draw the setup code: 27 words shown once, only at a terminal, and kept
                                        nowhere, and the commitment A06 or A06b takes. Only the person who founds
                                        the install keeps them
  recover --window                      recover an expired installation deploy window
  recover --clear-stale-window          remove a stale deploy-window tag from the deploy
                                        role once nothing is pending
  window-status                         read the deploy-window record and the deploy role:
                                        what is pending, if anything. Reads only
  recover --new-generation              if every approver passkey is lost, ask the account administrator to remove
                                        Warden and reinstall it. Signed records stay locked
                                        for ten years. See the footprint after uninstall.
  door                                  the console's sign-in account: whether it has signed in, and passkey sign-in at
                                        the sign-in offered with its cost. Reads only
  upgrade [--to <release>] [--plan]     move the install to the release this setup belongs to, through the install
                                        gate: one summary and one typed plan ID per step, nothing before approvers
                                        have signed for the release. --plan prints the step summaries and applies nothing
  rollback --to <release> [--plan]      the same engine, back to an older release approvers adopted; only adopted
                                        floors bind
  door reissue <e-mail> [--reset-used]  mail a new temporary password, valid 7 days, to the sign-in of a person an
                                        effective approver or people.set record names, by the install service's own sign-in
                                        rule. For a used sign-in, an administrator verifies the person before requesting the reset
  embers create                         create decoys for keeper approval
  uninstall [--wait] [--to <release> --now]  finish the signed removal.
                                        With the wait option, it confirms the install id now and waits for the
                                        signed removal to take effect.
  uninstall --confirm-install <id>          confirm without a terminal.
  uninstall --preview                       refresh the signed preview.
  uninstall --skip-restoration          continue if shared settings evidence is
                                        unavailable. Skip its checks and restoration.
  base-update [--plan | --plan-sha <hash>]
                                        an AWS administrator brings wardensec-base and wardensec-base-deploy to this
                                        release's templates: IAM only, every value kept, each change list shown first
  edge stop | start                     the console endpoint's emergency stop, and opening it again: every Warden
                                        address answers a fixed 503 while stopped. start asks for a typed confirm
  edge stop --during-upgrade            close the console although an upgrade is not finished, once the endpoint holds
                                        the approved release. An earlier console can sign nothing after this
  edge remove [--address]               remove the console endpoint (stop first), then, once public DNS no longer delegates
                                        its name, the address and its zone
  footprint [--json | --uninstall-plan | --after-uninstall | --plain]
                                        every Warden resource, why it exists and its price, from the newest
                                        inventory the scheduled check stored, with your AWS session; or that
                                        inventory as JSON, or the ordered uninstall plan, printed and never run;
                                        or, plain, where everything lives and who can change it; or, after
                                        uninstall, searches AWS now for resources still carrying the install tag
  defend undo --print <act12>           the remaining undo of a Defend act as plain AWS commands, printed only when the
                                        Defend ledger and the step's signatures verify; Warden runs none of them
  defend on [--full]                    review and sign the two stages of first-time Defend
  defend readback                       read current deployment access and its digest
  alerts confirm [--url-file <file>]    confirm AWS subscription links with an authenticated request, from a
                                        file only you can read (mode 600) or standard input; never as arguments
  defend confirm <token>                confirm your Pager, Notice or Defend subscription with the token in SNS's mail
                                        and request authenticated unsubscribe
  reader                                write the config the read-only commands (authority, show, license,
                                        assurance, cluster and verify's ledger walks) read on this machine, from the
                                        base and hub stacks' outputs, into the journal directory. Reads only
  refresh                               the console is broken: ask the install service to re-apply the effective state
                                        to every stack, the console endpoint included, and when the adopted release fails console
                                        health, roll back to the previous adopted release, one step summary per step
  help, --help, -h                      this text

options
  --region <region>                     the region to act in, when AWS_REGION is not set
  --hosting <mode>                      select another hosting mode when the release offers it
  --journal <dir>                       where the journal and your answers live (default ${SETUP_JOURNAL_DIR})
  --steps <file>                         a step catalog other than the one this image carries; use it from a
                                        checkout of the repository, where the image's copy does not exist
  --capabilities <file>                 the capability manifest, for the same reason and from the same build. Without
                                        it from a checkout there is no hash to submit as ReviewedCapabilities, and a
                                        stack launched without one is a stack whose powers nobody reviewed
  --expect-acts-sha <64 hex>            the sha256 the release records for acts.json. Given one, Warden refuses any
                                        catalog that does not match it
  --long                                on show: every line, not the first six
  --parameter Name=Value                on show and do: a value for a parameter the questions do not cover. It is
                                        used for this one step and never written to disk
  --license <file>                      check a license before you install: its state, its plan and the account it
                                        names, in one line. It is optional and never stops the install: without a
                                        license Warden installs and watches, and a license is added later

answers options
${flagLines([...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS].filter((k) => !needsExpert(k)))}
  (with --expert) the values setup finds or defaults:
${flagLines([...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS].filter(needsExpert))}
  --set <key>=<value>                   change one answer

${EXIT_LEGEND}
`;

export const CallerIdentity = z.object({ Account: z.string(), Arn: z.string() });

export interface SetupDeps {
  submitFirstSignature?: (region: string) => ReturnType<typeof submitFoundingRecord>;
  approvedReaderInstallId?: string;
  approvedEksReadersSha256?: string;
  walkApproved?: true;
  heldSession?: import("./held-session.js").SetupHeldSession;
  heldWorkMs?: number;
  withInstaller?: (snapshot: CredentialSnapshot, run: () => Promise<number>) => Promise<number>;
  foundationWalk?: BootstrapWalk;
  env: Readonly<Record<string, string | undefined>>;
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  exists: ContextDeps["exists"];
  isTTY: boolean;
  // process.stdout.isTTY in production.
  stdoutIsTTY?: boolean;
  stdoutColumns?: () => number;
  stdoutRows?: () => number;
  loader?: SdkLoader;
  now?: () => number;
  timeoutMs?: number;
  // The journal directory's filesystem.
  files?: JournalIo;
  sleep?: (ms: number) => Promise<void>;
  readAlertLinks?: () => Promise<string>;
  // Opened only when the walk needs it.
  prompt?: () => SetupPrompt;
  // For `edge remove --address`; absent, the public resolvers.
  dns?: PublicDns;
  // The resolvers `setup answers` asks for the parent of a zone answered --where-dns-lives elsewhere; absent, answers
  // asks no name server (go still does before approval).
  delegationDns?: DnsEnv;
  // Read by the SIGINT handler.
  progress?: WalkProgress;
  recordChanges?: ReturnType<typeof goProgress>["recordChanges"];
  onDnsHandoff?: (lines: readonly string[]) => void;
  refusedChangeRows?: (changeSetId: string, rows: readonly unknown[]) => void;
  // `setup code`'s random source.
  drawBytes?: (n: number) => Uint8Array;
  // What a release is verified against before setup signs.
  releaseTrust?: ReleaseTrust | null;
  launcherTrust?: LauncherTrust;
  // Absent, `upgrade` and `rollback` refuse and change nothing.
  upgradeGate?: (ctx: { region: string; account: string }) => UpgradeGate | null;
  // Absent, `refresh` refuses and changes nothing.
  refreshGate?: (ctx: { region: string; account: string }) => RefreshGate | null;
  // A02's bootstrap tree (administrator's session); absent, A02 writes nothing.
  bootstrap?: (ctx: {
    region: string;
    account: string;
    partition: string;
    journalDir?: string;
    credentials?: ReturnType<typeof credentialsFor>;
    settling?: (until: number) => void;
  }) => BootstrapPort | null;
  // The launcher's verified release directory; absent, A03 puts nothing.
  releaseDir?: () => ReleaseDirPort | null;
  /** Reads the approved administrator source used for the short pre-founding deployment session. */
  bootstrapSource?: (scope: { region: string; account: string; partition: string }) => BootstrapSource | null;
  /** The administrator session mounted alongside the installer for Defend. */
  approvedSetupSession?: () => CredentialSnapshot | null;
  /** The person-run setup session after its administrator approval, restricted to signing and evidence custody. */
  signingCustody?: (scope: Omit<SigningCustody, "aws"> & { session?: CredentialSnapshot }) => SigningCustody | null;
  // Absent, an act after genesis submits nothing: the workstation never applies after genesis.
  gate?: (ctx: { region: string; account: string }) => GateClient | null;
  // base-update's one question to the gate (is genesis written): only gate and reader roles read the authority
  // bucket. Absent, base-update reads position 0 itself.
  gateInvoke?: (ctx: {
    region: string;
    account: string;
    credentials?: CredentialSnapshot | undefined;
  }) => GateInvoke | null;
  // Read with the installer's EKS token before any stack reaches the cluster; absent, A00 and R9 say unread.
  clusterApis?: (ctx: { region: string }) => ClusterApiReader | null;
  embeddedDns?: (cluster: ClusterAccess) => Promise<{ pods: readonly KubeObject[]; daemonSets: readonly KubeObject[] }>;
  nodeLeaseRenewal?: (cluster: ClusterAccess, node: string) => Promise<number | null>;
  installPods?: (cluster: ClusterAccess) => Promise<readonly KubeObject[]>;
  nodeScheduling?: (cluster: ClusterAccess) => Promise<NodeForecastData>;
  // The cluster access manifest's objects as the cluster holds them, read with this session's EKS token.
  eksAccessRemoval?: (cluster: ClusterAccess) => Parameters<typeof removeEksAccess>[3];
  eksAccessAdmin?: (
    cluster: ClusterAccess,
  ) => Parameters<typeof createEksAccess>[3] & Parameters<typeof updateEksAccess>[4];
  eksAccessReader?: (
    cluster: ClusterAccess,
    session?: CredentialSnapshot,
  ) => (ref: KubeRef) => Promise<KubeObject | null>;
  controllerAccountReader?: (
    cluster: ClusterAccess,
    session: SetupSession,
  ) => (ref: KubeRef) => Promise<KubeObject | null>;
  controllerPods?: (cluster: ClusterAccess, session: SetupSession) => Promise<readonly ControllerPodBinding[]>;
  // R13's read of the install's pods, with the installer's EKS token.
  workloads?: (ctx: { region: string }) => WorkloadsReader | null;
  // After genesis only: the administrator's door, for what the gate refuses by design.
  administratorDoor?: (ctx: { region: string; account: string; partition: string }) => AdministratorDoor | null;
  // Absent, HTTPS.
  awsTransport?: Transport;
  // The launcher's verified /trust, and setup's one binary write: the hand-off bundle.
  trustFiles?: TrustIo;
  writeBytes?: (path: string, bytes: Uint8Array) => void;
  /** `setup reader`'s atomic replace. */
  rename?: (from: string, to: string) => void;
}

export interface RefreshGate {
  readonly port: RefreshPort;
  /** The A17 readback through the install service; absent where this build carries no transport for it. */
  readonly readback?: ReadbackPort;
  readonly consoleLink: (release: ReleaseRef) => string;
}

export interface UpgradeGate {
  readonly port: UpgradePort;
  readonly target: ReleaseRef;
  readonly consoleLink: (release: ReleaseRef) => string;
}

// An ARN's names are estate data: printed as data, control characters out, length capped.
export function printable(raw: string, max = 200): string {
  let clean = "";
  for (const ch of raw) {
    const code = ch.codePointAt(0) ?? 0;
    clean += code < 0x20 || code === 0x7f ? "?" : ch;
  }
  return clean.length <= max ? clean : `${clean.slice(0, max)}…`;
}

// `walk` is `warden setup` with no subcommand; naming it would make the one command two again.
export type Command =
  | "walk"
  | "receipt"
  | "whoami"
  | "help"
  | "plan"
  | "show"
  | "do"
  | "go"
  | "skip"
  | "unskip"
  | "answers"
  | "code"
  | "recover"
  | "door"
  | "upgrade"
  | "rollback"
  | "refresh"
  | "embers"
  | "uninstall"
  | "base-update"
  | "footprint"
  | "defend"
  | "alerts"
  | "handoff"
  | "org"
  | "edge"
  | "reader"
  | "eks-access"
  | "eks-access-remove"
  | "window-status";

export interface Parsed {
  help?: string[];
  shortCommands?: boolean;
  sourceProfile?: string;
  recoverWindow?: true;
  defendReader?: true;
  clearStaleWindow?: true;
  hintRelease?: () => string | undefined;
  command: Command;
  hosting?: string;
  deploymentOrigin?: string;
  placementOnly?: true;
  region?: string;
  journal?: string;
  acts?: string;
  capabilities?: string;
  expectActsSha?: string;
  act?: string;
  planSha?: string;
  yes: boolean;
  go?: {
    check(step: string, view: GoView): boolean;
    installerMfaWindow: number;
    bootstrapDeadline: number;
    /** The approved plan's resume line, as GO_SESSION_ENDED prints it: its --plan-sha and every typed --parameter. */
    resume?: string;
    bindings?: GoBindings;
    stackPlan?: PlanAct;
    hasFollowingAct?: boolean;
    stackInputs?: Readonly<Record<string, string>>;
    runtimeApproval?: {
      sha: string;
      installId?: string;
      readers: readonly EksReaderProof[];
    };
  };
  long: boolean;
  full?: boolean;
  verbose?: boolean;
  reissue: boolean;
  resetUsed?: true;
  create: boolean;
  // `uninstall --stopped`: no adopted release, so only an install that never reached genesis.
  stopped: boolean;
  /** How the launcher chose the stopped removal's release: the install's own, or a newer one under --now. */
  releaseChoice?: ReleaseChoice;
  /** `uninstall --wait`: poll until the signed removal is in force, then remove. */
  wait: boolean;
  confirmInstall?: string;
  previewUninstall?: true;
  skipRestoration?: true;
  handoffOrg: boolean;
  // The words after `org`, as typed.
  orgTargets: string[];
  edge?: EdgeVerb;
  edgeDuringUpgrade?: boolean;
  address?: string;
  footprint?: FootprintView;
  // `defend undo --print <act12>` and `defend confirm <token>`.
  defend?:
    | { verb: "undo"; act12?: string; print: boolean }
    | { verb: "confirm"; token?: string }
    | { verb: "on" | "readback" };
  alertsConfirm?: true;
  /** `alerts confirm --url-file <path>`: the private file the links are read from. */
  alertsUrlFile?: string;
  localOnly?: boolean;
  planOnly: boolean;
  // `--expert`: defaults and found values may be set, each held to its row.
  expert: boolean;
  to?: string;
  targetSha?: string;
  reason?: string;
  license?: string;
  setupWordsFile?: string;
  /** Bare `setup --license` enters the go planner but keeps the walk's exit when nothing is answered yet. */
  fromWalk?: true;
  parameters: Record<string, string>;
  answers: Partial<Record<AnswerKey | OptionalAnswerKey, string>>;
  set: { key: string; value: string }[];
}

export const SETUP_COMMANDS: ReadonlySet<string> = new Set([
  "receipt",
  "whoami",
  "plan",
  "show",
  "do",
  "go",
  "skip",
  "unskip",
  "answers",
  "code",
  "recover",
  "door",
  "upgrade",
  "rollback",
  "refresh",
  "embers",
  "uninstall",
  "base-update",
  "footprint",
  "defend",
  "alerts",
  "handoff",
  "org",
  "edge",
  "reader",
  "eks-access",
  "eks-access-remove",
  "window-status",
]);

// The setup commands a person types as a launcher command of their own (`warden upgrade`), not as `warden setup <verb>`.
export const LAUNCHER_COMMANDS: ReadonlySet<string> = new Set(
  [...SETUP_COMMANDS].filter(
    (c) =>
      ![
        "whoami",
        "plan",
        "show",
        "do",
        "go",
        "skip",
        "unskip",
        "answers",
        "code",
        "reader",
        "eks-access",
        "eks-access-remove",
        "window-status",
      ].includes(c),
  ),
);

/** The launcher command whose --help answers a usage error in ARGV: `setup`, or the command typed on its own. */
export function helpCommandOf(argv: readonly string[]): string {
  const typed = argv.slice(1).find((a) => SETUP_COMMANDS.has(a));
  return typed !== undefined && LAUNCHER_COMMANDS.has(typed) ? typed : "setup";
}

// As the deployed CLI names them (src/cli/args.ts).
export const FOOTPRINT_VIEWS: Readonly<Record<string, FootprintView>> = FOOTPRINT_COMMAND_VIEWS;

export const PLACEMENT_COMMANDS: ReadonlySet<string> = new Set([
  "walk",
  "plan",
  "go",
  "show",
  "do",
  "skip",
  "unskip",
  "code",
]);
export const PLANNING_COMMANDS: ReadonlySet<string> = new Set([...PLACEMENT_COMMANDS, "answers"]);

/** A confirmation link on the command line would sit in the process list and shell history: never read, never echoed. */
export const ALERT_LINK_ARGUMENT =
  "alerts confirm takes no link on the command line. Put the links in a file only you can read and use --url-file <file>, or pipe them to standard input.";

export function parseArgs(argv: readonly string[]): Parsed | { error: string } {
  const [head, ...rest] = argv;
  if (head !== "setup") {
    return {
      error: `this entry point runs one command, \`setup\`; it was given ${head === undefined ? "nothing" : `\`${printable(head, 40)}\``}`,
    };
  }
  if (rest[0] === "defend" && rest[1] === "off") return { error: DEFEND_OFF_GUIDANCE };
  const leadingHelp = rest[0] === "help";
  if (leadingHelp || rest.includes("--help") || rest.includes("-h")) {
    const verb = rest[leadingHelp ? 1 : 0];
    const help = verb === undefined ? [] : setupCommandHelp(verb);
    const licenseAt = rest.indexOf("--license");
    const license = licenseAt < 0 ? undefined : rest[licenseAt + 1];
    return {
      command: "help",
      help,
      ...(license === undefined || license.startsWith("--") ? {} : { license }),
      yes: false,
      long: false,
      reissue: false,
      create: false,
      stopped: false,
      wait: false,
      handoffOrg: false,
      orgTargets: [],
      planOnly: false,
      expert: false,
      parameters: {},
      answers: {},
      set: [],
    };
  }
  const parsed: Parsed = {
    command: "walk",
    yes: false,
    long: false,
    reissue: false,
    create: false,
    stopped: false,
    wait: false,
    handoffOrg: false,
    orgTargets: [],
    planOnly: false,
    expert: false,
    parameters: {},
    answers: {},
    set: [],
  };
  const flagToAnswer = new Map<string, AnswerKey | OptionalAnswerKey>(
    [...ANSWER_KEYS, ...OPTIONAL_ANSWER_KEYS].map((key) => [flagFor(key as AnswerKey), key]),
  );
  const value = (i: number, name: string): string | { error: string } => {
    const v = rest[i];
    return v === undefined || v.startsWith("--") ? { error: `${name} needs a value` } : v;
  };
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] ?? "";
    const answerKey = flagToAnswer.get(arg);
    if (arg === "help" || arg === "--help" || arg === "-h") parsed.command = "help";
    else if (arg === "org" && parsed.command === "handoff" && !parsed.handoffOrg) parsed.handoffOrg = true;
    else if (parsed.command === "org" && /^(?:[0-9]{12}|ou-[0-9a-z-]{1,80}|--admin-door)$/.test(arg)) {
      parsed.orgTargets.push(arg);
    } else if (parsed.command === "edge" && parsed.edge === undefined && /^(?:stop|start|remove)$/.test(arg)) {
      parsed.edge = arg as EdgeVerb;
    } else if (parsed.edge === "remove" && arg === "--address") parsed.edge = "remove-address";
    else if (parsed.edge === "stop" && arg === "--during-upgrade") parsed.edgeDuringUpgrade = true;
    else if (SETUP_COMMANDS.has(arg)) parsed.command = arg as Command;
    else if (arg === "--defend" && parsed.command === "reader" && !parsed.defendReader) parsed.defendReader = true;
    else if (arg === "--launcher-local-only") parsed.localOnly = true;
    else if (arg === "--launcher-placement-only") parsed.placementOnly = true;
    else if (arg === "--hosting") {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      parsed.hosting = v;
    } else if (arg === "--yes") parsed.yes = true;
    else if (arg === "--stopped" && parsed.command === "uninstall") parsed.stopped = true;
    // The launcher selects the release and enforces named early approval, and this records the choice for the running release.
    else if (parsed.command === "uninstall" && arg === "--now") parsed.releaseChoice = "now";
    else if (arg === "--wait" && parsed.command === "uninstall") parsed.wait = true;
    else if (arg === "--skip-restoration" && parsed.command === "uninstall") parsed.skipRestoration = true;
    else if (arg === "--preview" && parsed.command === "uninstall") parsed.previewUninstall = true;
    else if (arg === "--confirm-install" && parsed.command === "uninstall") {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      if (parsed.confirmInstall !== undefined)
        return { error: "--confirm-install takes one install id exactly as shown." };
      parsed.confirmInstall = v;
    } else if (arg === "--long") parsed.long = true;
    else if (arg === "--full" || arg === "--details") parsed.full = true;
    else if (arg === "--verbose") parsed.verbose = true;
    else if (arg === "--window" && parsed.command === "recover" && !parsed.clearStaleWindow)
      parsed.recoverWindow = true;
    else if (arg === "--clear-stale-window" && parsed.command === "recover" && !parsed.recoverWindow)
      parsed.clearStaleWindow = true;
    else if (arg === "--new-generation" && parsed.command === "recover") continue;
    else if (arg === "--plan") parsed.planOnly = true;
    else if (arg === "--expert") parsed.expert = true;
    else if (arg === "--reset-used" && parsed.reissue && parsed.address !== undefined && !parsed.resetUsed)
      parsed.resetUsed = true;
    else if (arg === "reissue" && parsed.command === "door" && !parsed.reissue) parsed.reissue = true;
    else if (arg === "create" && parsed.command === "embers" && !parsed.create) parsed.create = true;
    else if (parsed.command === "footprint" && FOOTPRINT_VIEWS[arg] !== undefined) {
      if (parsed.footprint !== undefined)
        return { error: "footprint takes one of --json, --uninstall-plan, --after-uninstall and --plain" };
      parsed.footprint = FOOTPRINT_VIEWS[arg];
    } else if (parsed.command === "alerts" && arg === "confirm" && !parsed.alertsConfirm) {
      parsed.alertsConfirm = true;
    } else if (parsed.alertsConfirm && arg === "--url-file" && parsed.alertsUrlFile === undefined) {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      parsed.alertsUrlFile = v;
    } else if (parsed.command === "alerts" && (/^--url(?:=|$)/.test(arg) || /^https?:|Token=/i.test(arg))) {
      return { error: ALERT_LINK_ARGUMENT };
    } else if (parsed.command === "defend" && parsed.defend === undefined && (arg === "on" || arg === "readback")) {
      parsed.defend = { verb: arg };
    } else if (parsed.command === "defend" && parsed.defend === undefined && (arg === "undo" || arg === "confirm")) {
      parsed.defend = arg === "undo" ? { verb: "undo", print: false } : { verb: "confirm" };
    } else if (parsed.defend?.verb === "undo" && arg === "--print" && !parsed.defend.print) parsed.defend.print = true;
    else if (parsed.defend?.verb === "undo" && parsed.defend.act12 === undefined && /^[0-9a-f]{12}$/.test(arg)) {
      parsed.defend.act12 = arg;
    } else if (parsed.defend?.verb === "confirm" && parsed.defend.token === undefined && !arg.startsWith("-")) {
      parsed.defend.token = arg;
    } else if (parsed.reissue && parsed.address === undefined && !arg.startsWith("--") && rest[i - 1] === "reissue") {
      parsed.address = arg;
    }
    // Read before the answer flags: --region is both the session's region and an answer, and must not differ.
    else if (arg === "--region") {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      if (parsed.region !== undefined && parsed.region !== v)
        return { error: "--region was given two values. Give it once. Nothing was changed." };
      parsed.region = v;
      parsed.answers.region = v;
    } else if (answerKey !== undefined) {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      parsed.answers[answerKey] = laterAnswer(answerKey, parsed.answers[answerKey], v);
    } else if (arg === "--parameter") {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      const at = v.indexOf("=");
      if (at <= 0) return { error: "--parameter is Name=Value" };
      parsed.parameters[v.slice(0, at)] = v.slice(at + 1);
    } else if (arg === "--set") {
      const v = value(++i, arg);
      if (typeof v !== "string") return v;
      const at = v.indexOf("=");
      if (at <= 0) return { error: "--set is key=value" };
      parsed.set.push({ key: v.slice(0, at), value: v.slice(at + 1) });
    } else if (arg.startsWith("--to=")) {
      parsed.to = arg.slice("--to=".length);
    } else if (arg.startsWith("--")) {
      const named = arg.slice(2);
      const simple: Readonly<Record<string, keyof Parsed>> = {
        journal: "journal",
        acts: "acts",
        // Old names stay as hidden aliases for one release.
        steps: "acts",
        step: "act",
        capabilities: "capabilities",
        "expect-acts-sha": "expectActsSha",
        act: "act",
        "plan-sha": "planSha",
        reason: "reason",
        license: "license",
        "setup-words-file": "setupWordsFile",
        "launcher-deployment": "deploymentOrigin",
        to: "to",
        ...(parsed.command === "rollback" ? { "target-sha": "targetSha" as const } : {}),
      };
      if (simple[named] !== undefined) {
        const v = value(++i, arg);
        if (typeof v !== "string") return v;
        (parsed as unknown as Record<string, string>)[simple[named] as string] = v;
      } else {
        return { error: `unknown argument \`${printable(arg, 40)}\`` };
      }
    } else {
      return { error: `unknown argument \`${printable(arg, 40)}\`` };
    }
  }
  if (
    (parsed.full || (parsed.verbose && parsed.command !== "walk")) &&
    parsed.command !== "go" &&
    parsed.command !== "help" &&
    !(parsed.full && !parsed.verbose && parsed.defend?.verb === "on")
  ) {
    return { error: "--full belongs to setup go and defend on. Use --verbose with setup go or setup." };
  }
  if (parsed.full && parsed.planSha !== undefined) {
    return { error: "Use --full to read the plan or --plan-sha to approve it." };
  }
  // The launcher carries a plan approved at the first `warden setup` into a fresh session by its full hash.
  if (
    parsed.command === "walk" &&
    parsed.deploymentOrigin === undefined &&
    (parsed.planSha !== undefined || parsed.license !== undefined)
  ) {
    parsed.command = "go";
    if (parsed.planSha === undefined && parsed.license !== undefined) parsed.fromWalk = true;
  }
  if (
    parsed.command === "uninstall" &&
    parsed.confirmInstall !== undefined &&
    !INSTALL_ID_PATTERN.test(parsed.confirmInstall)
  )
    return { error: "--confirm-install takes one install id exactly as shown." };
  if (parsed.previewUninstall && (parsed.wait || parsed.skipRestoration || parsed.confirmInstall !== undefined))
    return { error: "Use uninstall --preview by itself to refresh the signing receipt." };
  if (parsed.to !== undefined && !RELEASE_NAME.test(parsed.to)) {
    return { error: "--to needs a release name as warden releases lists it." };
  }
  if (parsed.command !== "answers" && parsed.command !== "help" && parsed.answers.watchScope !== undefined) {
    return { error: "--watch-scope belongs to setup answers." };
  }
  if (
    (parsed.placementOnly === true && parsed.command !== "walk") ||
    (parsed.deploymentOrigin !== undefined && (parsed.command !== "walk" || parsed.license === undefined))
  ) {
    return { error: "The launcher supplies deployment details only for setup." };
  }
  if (Object.hasOwn(parsed.parameters, "ManagementAccount")) {
    return { error: "ManagementAccount comes from AWS Organizations and cannot be supplied by hand." };
  }
  if (PLACEMENT_COMMANDS.has(parsed.command) && Object.hasOwn(parsed.parameters, "OrgId")) {
    return { error: "OrgId comes from your saved Watch scope and AWS Organizations." };
  }
  return parsed;
}

/** What `warden uninstall` hands the removal from its arguments: the stopped removal's release and how it was chosen. */
export function uninstallOptions(parsed: Parsed, dir: ReleaseDirPort | null, env: SetupDeps["env"]) {
  const choice = removalChoiceOf(env, parsed.releaseChoice === "now");
  // The launcher's MFA sign-in for an IAM user: the installer trust honours it for its window.
  const started = env[MFA_STARTED_ENV] ?? "";
  return {
    ...(parsed.stopped ? { stopped: stoppedRelease(dir, choice) } : {}),
    ...(parsed.wait ? { wait: true as const } : {}),
    ...(parsed.previewUninstall ? { preview: true as const } : {}),
    ...(parsed.skipRestoration && !parsed.stopped ? { skipRestoration: true as const } : {}),
    ...(parsed.confirmInstall === undefined ? {} : { confirmInstall: parsed.confirmInstall }),
    ...(/^[1-9][0-9]{9}$/.test(started)
      ? { mfa: { startedMs: Number(started) * 1000, windowSeconds: INSTALLER_MFA_WINDOW_SECONDS } }
      : {}),
  };
}

export function journalDirOf(parsed: Parsed, env: Readonly<Record<string, string | undefined>>): string {
  return parsed.journal ?? env.WARDEN_JOURNAL_DIR ?? SETUP_JOURNAL_DIR;
}
