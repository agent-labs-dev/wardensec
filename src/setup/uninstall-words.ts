import { lockRow } from "../authority/kernel/classes.js";
import { type ProgressStep, type StepStatus, stepLine } from "../footprint/uninstall-progress.js";

import type { AwsCallError } from "../install/aws-call.js";
import { LEASE_TTL_SECONDS } from "../install/deploy-window.js";
import { redactString } from "../redact/log-text.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";
import { awsFailureLines } from "./aws-failure-words.js";
import { formatDuration } from "./session.js";
import { mfaAgeLine } from "./session-budget.js";

export function dnsWaitLine(target: string, detail?: string, deadline?: number | null): string {
  const why = detail ?? "DNS withdrawal is still in progress.";
  const limit = deadline == null ? "" : ` The signed removal window ends at ${new Date(deadline).toISOString()}.`;
  return `Waiting for DNS before removing ${target}. ${why} Other removal steps can continue.${limit}`;
}

const hours = (seconds: number): number => Math.round(seconds / 3600);

/** How long a signed removal waits, read from the policy row so the words cannot drift from what the ledger enforces. */
export function decommissionWaits(): string {
  const row = lockRow("install.decommission");
  const solo = `after a ${hours(row.solo_lock_s)}-hour wait`;
  const pair = row.lock_s <= 0 ? "at once" : `after ${hours(row.lock_s)} hours`;
  return `With one approver it takes effect ${solo}; with two, ${pair}.`;
}

/** The one thing to do when the install has signed records: where to sign, and how long until it is in force. */
export function signedRemovalSentence(page: string | null | undefined): string {
  return `an approver signs the removal with their passkey on the console's Uninstall page${page === null || page === undefined ? "" : `, ${page}`}. ${decommissionWaits()}`;
}

export const UNINSTALL_UPGRADE = `Upgrade this Warden install with \`${releaseCommand("upgrade", undefined, [], "<release>")}\` before running \`warden uninstall\` again. ${ROOT_TRUST_HINT}`;
export const UNINSTALL_INSTALLER_UNREAD =
  "Could not assume Wardensec-Installer for this uninstall. Renew your AWS sign-in and use a principal trusted by Wardensec-Installer.";
const INSTALLER_MFA_AGE = "Could not assume Wardensec-Installer for this uninstall: ";

/** the installer trust honours an MFA sign-in only while it is younger than its window. */
export function uninstallMfaAge(startedMs: number, windowSeconds: number, nowMs: number): string {
  return `${INSTALLER_MFA_AGE}${mfaAgeLine(startedMs, windowSeconds, nowMs)} Run \`warden uninstall\` again and enter a fresh MFA code; it continues from here.`;
}

/** Either refusal of the installer session: the sign-in, or an MFA sign-in older than the trust honours. */
export const isInstallerUnread = (e: unknown): e is Error =>
  e instanceof Error && (e.message === UNINSTALL_INSTALLER_UNREAD || e.message.startsWith(INSTALLER_MFA_AGE));

export const UNINSTALL_RECEIPTS_UNREAD = "The install service could not remove its create receipts. Removal stopped.";

/** Read again just before Defend's stacks are deleted: null when it could not be read. Nothing more is deleted. */
export function defendHeldAgain(live: number | null): string {
  return live === null
    ? "Removal stopped before Defend's stacks: Warden could not read what Defend is holding. Run `warden uninstall` again; it continues from here."
    : `Removal stopped before Defend's stacks: Defend is holding ${live} ${live === 1 ? "item" : "items"}. Undo everything Defend is holding, then run \`warden uninstall\` again; it continues from here.`;
}

export const ORIGINAL_MACHINE =
  "To finish this removal, run `warden uninstall` on the original machine that recorded the approval.";

export const UNINSTALL_KUBERNETES_UNREAD = "The installed chart and its live Kubernetes identities could not be read.";
export const UNINSTALL_CHART_RENDER_UNREAD =
  "The install service could not verify the applied chart render against the installed objects.";
export const UNINSTALL_KUBE_METADATA_UNREAD =
  "The install service could not verify live Kubernetes metadata. Check the removal role's read access and the objects' ownership. Then run `warden uninstall` again.";

export const EMPTY_ROLLBACK =
  "Creation failed and AWS removed what it had made. Deleting this stack removes only its empty stack record.";
export const PARTIAL_ROLLBACK = "Creation failed. AWS rolled it back. Check the resources listed below.";
export const CLAIM_UNCONFIRMED =
  "The install service did not confirm the stop claim. No stack deletion was requested. Run warden uninstall again to check the claim and the remaining versions.";
export const VERSIONS_UNCHECKED = "Could not check which approved release bucket versions remain.";

export function releaseVersionLine(v: { Key: string; VersionId: string }, proof: string, state: string): string {
  const version =
    /^[A-Za-z0-9_./+=-]{1,1024}$/.test(v.VersionId) && redactString(v.VersionId) === v.VersionId
      ? JSON.stringify(v.VersionId)
      : `withheld (version record SHA-256 ${proof})`;
  const key = JSON.stringify(redactString(v.Key)).replace(/[^ -~]/g, "?");
  return `Release object ${key}, version ${version}: ${state}.`;
}

export const stillWaiting = (subject: string) => `Still waiting for ${subject}.`;
export const INSTALL_SERVICE = "the install service";
export const stacksDeleting = (names: readonly string[]) =>
  `Still waiting for ${names.map(removalName).join(", ")}. ${names.length === 1 ? "Its deletion is" : "Their deletions are"} in progress and can take half an hour or more.`;
export const stoppedWaitingAfter = (ms: number) => `Stopped waiting after ${Math.round(ms / 3_600_000)} hours.`;
export const stoppedWaitingWindow = (endMs: number) =>
  `Stopped waiting: the signed removal's window ends at ${new Date(endMs).toISOString().slice(0, 16).replace("T", " ")} UTC, too soon for another check.`;
export const waitSubject = (name: string, status?: string) =>
  status && /^[A-Z_]{1,48}$/.test(status) ? `${name} (last stack status: ${status})` : name;
export const removalName = (name: string) =>
  `‹${redactString(name.slice(0, 2048))
    .slice(0, 256)
    .replace(/[^a-zA-Z0-9._:/@+=-]/g, "?")}›`;
export const startingStack = (name: string) => `Starting removal of ${name}.`;
export const earlierStack = (name: string) => `Earlier removal record: ${name} was removed.`;
function liveLine(row: ProgressStep): string {
  return stepLine({ ...row, target: redactString(row.target.slice(0, 2048)).slice(0, 256) });
}

export function startingStep(row: ProgressStep, grouped = false): string {
  const start = `Starting step ${row.n}.`;
  if (grouped) return `${start} Waiting for the install service to report on stack ${removalName(row.target)}.`;
  if (row.action === "delete_stack")
    return `${start} Waiting for AWS to finish removal of stack ${removalName(row.target)}.`;
  if (row.action === "after_uninstall_proof") return `${start} Searching for resources left with the install's tag.`;
  if (row.action === "empty_before_delete")
    return row.target.endsWith("Repository")
      ? `${start} Preparing ${removalName(row.target)} to empty with the release stack.`
      : `${start} Waiting for AWS to empty ${removalName(row.target)}.`;
  if (row.action === "delete_retained")
    return `${start} Waiting for AWS to finish removal of ${removalName(row.target)}.`;
  return `Starting step ${liveLine({ ...row, status: "running" })}`;
}
export const earlierStep = (row: ProgressStep) => `Earlier removal record: ${liveLine(row)}`;
export const endStep = (n: number, status: StepStatus, code?: string) => {
  if (status === "done") return `Step ${n} finished.`;
  if (status === "absent") return `Step ${n} finished. Already absent.`;
  if (status === "not_started") return `Step ${n} did not start.`;
  return `Step ${n} could not be confirmed${code ? ` (${code})` : ""}. Check the report and run warden uninstall again.`;
};
export const waitingForReceipts = "Checking the install service’s create receipts.";
export const receiptsChecked = "The create receipt check finished.";
export const retainedStart = (name: string) => `Starting work on retained resource ${removalName(name)}.`;
export const retainedEnd = (name: string) => `Finished work on retained resource ${removalName(name)}.`;
export const waitingForUpdate = (name: string) => `Waiting for the approved update to ${name}.`;
export const drainingRelease = (name: string) =>
  `Waiting for AWS to empty the approved versions from ${removalName(name)}.`;

export const waitingForDelete = (name: string) => `Waiting for AWS to finish deletion of ${name}.`;
export const networkInterfaces = (name: string) => `the network interfaces of ${name} to clear`;
export const waitingForClaim = "Waiting for the install service to claim the stopped removal.";
export const claimConfirmed = "The install service confirmed the stopped removal claim.";

export const HUB_REMOVED_GOING_ON =
  "The approved hub deletion was confirmed. Going on with the rest of the removal plan, as approved.";

// ---- a session shorter than the removal (uninstall/session-end.ts) ----

/** What names a step in these sentences. */
export type StepRef = Pick<ProgressStep, "n" | "action" | "target" | "quarantined">;
const clock = (ms: number): string => new Date(ms).toISOString().slice(11, 16);
const dated = (ms: number): string => new Date(ms).toISOString().slice(0, 16).replace("T", " ");
export const stepName = (s: StepRef): string =>
  s.action === "after_uninstall_proof"
    ? `step ${s.n} (the final search for anything left with the install's tag)`
    : `step ${s.n} (${liveLine({ ...s, phase: "stacks", by: "administrator", status: "running" }).replace(/^\d+\. |: running$/g, "")})`;

/** Said before the install id is typed, and again after a wait: the session ends first. It refuses nothing. */
export const removalOutlastsSession = (o: {
  readonly usualMs: number;
  readonly leftMs: number;
  readonly endsAt: number;
  readonly defend: boolean;
  readonly continuing: boolean;
  /** False for an install that never reached its first signature: its removal has no signed plan to speak of. */
  readonly signed?: boolean;
}) =>
  `${o.continuing ? "Finishing this removal usually takes up to about" : "Removing this install usually takes about"} ${formatDuration(o.usualMs)}${o.defend ? " with Defend" : ""}, and your AWS session ends in ${formatDuration(o.leftMs)}, at ${clock(o.endsAt)} UTC: the removal will stop then, and running \`warden uninstall\` on this machine after you sign in again continues from where it stopped${o.signed === false ? "" : ", with no new signature while the signed removal is in force"}; to finish in one run, start from a session that lasts longer.`;

function stoodAt(o: {
  readonly running?: readonly StepRef[];
  readonly stacks?: "deleting" | "together";
  readonly next?: StepRef | undefined;
  readonly waiting?: boolean;
}): { readonly when: string; readonly from: string } {
  const [first, second, ...more] = o.running ?? [];
  const here = "from where the removal stands";
  if (o.waiting) return { when: "while Warden waited for the removal to be signed", from: here };
  if (first === undefined)
    return o.next === undefined
      ? { when: "before this run started a removal step", from: here }
      : { when: `before ${stepName(o.next)} started`, from: `from step ${o.next.n}` };
  const stacks = "the stack removals from where AWS has them";
  if (o.stacks === "together")
    return { when: `during the stack removals that begin with ${stepName(first)}`, from: stacks };
  const names = [first, ...(second ? [second] : []), ...more].map(stepName).join(", ");
  if (o.stacks === "deleting")
    return { when: `during the stack removals, with ${names} last read as deleting`, from: stacks };
  return { when: `while ${names} was running`, from: `from step ${first.n}` };
}

/** The one paragraph that ends a run whose administrator session is over. */
export function sessionEndedStop(o: {
  /** When it ended: the time the session carried (`given`), else when AWS refused it. */
  readonly at: number;
  readonly given: boolean;
  readonly now: number;
  readonly signedUntil: number | null;
  readonly running?: readonly StepRef[];
  readonly stacks?: "deleting" | "together";
  readonly next?: StepRef | undefined;
  readonly waiting?: boolean;
  /**
   * The deploy role whose window this run holds open while the install service, which closes a window nobody holds, is
   * gone (the expiry fell in the administrator's own steps after wardensec-gate); null when no window is left so.
   */
  readonly windowLeft: string | null;
}): string {
  const { when, from } = stoodAt(o);
  const expired = o.given
    ? `Your AWS session expired at ${clock(o.at)} UTC`
    : `Your AWS session has expired (AWS refused it at ${clock(o.at)} UTC)`;
  const command = o.waiting ? "warden uninstall --wait" : "warden uninstall";
  // A window that has ended continues nothing: that run lists what remains (expiredAfterHub and the entry's own words),
  // the deploy role's own detach commands among it, and closes nothing itself.
  const ended = o.signedUntil !== null && o.now >= o.signedUntil;
  const next = ended
    ? `it says what remains and how to remove it, since the signed removal's window ended at ${dated(o.signedUntil ?? 0)} UTC.`
    : `it continues ${from}${o.signedUntil === null ? "" : `, with no new signature until ${dated(o.signedUntil)} UTC, when the signed removal's window ends`}.`;
  const role = `The administrator's deploy role ${o.windowLeft}`;
  const window = !o.windowLeft
    ? ""
    : ended
      ? ` ${role} stays open: that run lists the commands that close it.`
      : ` ${role} stays open until that run closes it, or, if the signed removal's window has ended by then, lists the commands that close it. For up to ${LEASE_TTL_SECONDS / 60} minutes after this stop the role's lease is still running: a rerun in that time says when it ends and asks you to run it again then.`;
  return `${expired}, ${when}, so this run stopped there. A stack deletion already asked for goes on in AWS by itself, and nothing is lost. Sign in to AWS again (\`aws sso login\` for an SSO profile, or your usual MFA or access-key step), then run \`${command}\` on this machine: ${next}${window}`;
}

/** The one line a later run says before it goes on. */
export const continuingRemoval = (next: StepRef, finished: number) =>
  `Continuing the removal approved on this machine from ${stepName(next)}; ${finished} ${finished === 1 ? "step is" : "steps are"} already finished.`;
export const CONTINUING_HUB_DELETE =
  "Continuing the removal approved on this machine: the deletion of wardensec-hub is still in progress in AWS, so Warden waits for it and then runs the rest of the plan.";
export const hubDeleteEnded = (status: string, region: string, id: string) =>
  `The deletion of wardensec-hub ended as ${/^[A-Z_]{1,48}$/.test(status) ? status : "an unread status"}, so this run stopped. Check it with \`aws --region ${region} cloudformation describe-stack-events --stack-name ${id}\`, then run \`warden uninstall\` again.`;
export const HUB_DELETE_UNREAD =
  "The deletion of wardensec-hub could not be read, so this run stopped. The deletion already asked for goes on in AWS by itself. Run `warden uninstall` again.";
export const RUN_AGAIN_AFTER_HUB = "Run `warden uninstall` again when the deletion of wardensec-hub has finished.";
export const windowEndedWhileHubDeletes = (endMs: number) =>
  `The signed removal's window ended at ${dated(endMs)} UTC. The deletion of wardensec-hub already asked for goes on in AWS by itself. Run \`warden uninstall\` again when it has finished: it lists what remains and how to remove it.`;
export const checkingProtection = (name: string) => `Checking deletion protection on ${removalName(name)}.`;
export const protectionChecked = (name: string) => `Finished checking deletion protection on ${removalName(name)}.`;
export const createReceipts = "the create receipt check";
export const finalTagSearch = "the final tag search";
export const stoppedClaim = "the stopped removal claim";
export const proofStrays = (n: number, unreadOnly: boolean) =>
  unreadOnly
    ? `Step ${n}: the state of resources the tag search found could not be read. Run warden footprint --after-uninstall to check them again.`
    : `Step ${n}: the tag search found unexpected resources. Run warden footprint --after-uninstall to inspect them.`;
export const stoppedBeforeRemaining = (n: number) => `Removal stopped. Steps that did not start: ${n}.`;

export function kubeObservation(identity: string, state: "present" | "gone" | "replaced"): string {
  const [, kind, , name] = identity.split("/");
  if (state === "replaced")
    return `Kept Kubernetes resources: ${kind} ${redactString(name ?? "")} was replaced since approval.`;
  return `${state === "gone" ? "Already gone" : "Still present"}: ${kind} ${redactString(name ?? "")}`;
}

/** Added to a stop's reason when the deploy window could not be shown closed. Its counts go to the local record. */
export const WINDOW_NOT_CONFIRMED_CLOSED = "Warden could not confirm its temporary deploy permissions were closed.";
/** How a stop's reason names the call AWS refused. The stop screen reads it back: a reason with it adds nothing. */
export const awsAnswered = (e: AwsCallError) => `${e.service}:${e.action} answered ${e.code}`;
const windowStillClosing = (command: string) =>
  `Warden's temporary deploy permissions are still closing; if you run ${command} before they have closed, it tells you the exact time to run it again. Sign in to AWS again first if your session is short.`;

export function stoppedRemovalLines(x: {
  readonly at: string;
  readonly detail: string;
  readonly gone: boolean;
  readonly awsError: AwsCallError | undefined;
  readonly left: readonly string[];
  readonly removed: readonly string[];
  readonly keptCertificates: readonly string[];
  readonly writersStopped: boolean;
  readonly protectedImage: boolean;
}): string[] {
  const unclosed = x.detail.endsWith(WINDOW_NOT_CONFIRMED_CLOSED);
  const summary = `Removed: ${x.removed.length === 0 ? "no stacks or retained resources" : x.removed.join(", ")}. Still there: ${x.left.join(", ")}.`;
  const existing = [
    x.gone ? x.detail : `${x.at} was not removed: ${x.detail}`,
    ...x.keptCertificates,
    summary,
    ...(x.protectedImage
      ? []
      : [
          [
            "Run `warden uninstall` again: it continues from what is left.",
            ...(unclosed ? [windowStillClosing("it")] : []),
            ...(x.writersStopped
              ? [
                  "Resume on this workstation to finish cleaning the deploy role now that the install service has stopped.",
                ]
              : []),
          ].join(" "),
        ]),
  ];
  if (x.awsError === undefined) return existing;
  const command = "`warden uninstall`";
  const refusal = awsFailureLines(`Remove ${x.at}`, x.awsError, {
    command: "uninstall",
    resume: command,
    remove: command,
    progress: [summary, ...x.keptCertificates],
    conflict: existing,
  });
  // What AWS refused, what Warden itself found and a close that could not be confirmed are separate facts, and each is
  // said once. A reason that only names AWS's answer is already in the refusal. One that says more (the check of an
  // empty stack record's events, say) follows it. Whatever the refusal's own next step is, the close is said last,
  // with what running the command again will do about it.
  const reason = unclosed ? x.detail.slice(0, -WINDOW_NOT_CONFIRMED_CLOSED.length).trimEnd() : x.detail;
  const said = (words: string) => refusal.some((line) => line.includes(words));
  return [
    ...refusal,
    ...(reason === "" || reason.includes(awsAnswered(x.awsError)) || said(reason) ? [] : [reason]),
    ...(!unclosed || said(WINDOW_NOT_CONFIRMED_CLOSED)
      ? []
      : [`${WINDOW_NOT_CONFIRMED_CLOSED} ${windowStillClosing(command)}`]),
  ];
}
