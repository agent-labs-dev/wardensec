import type { AdoptionProof } from "../gate/adoption-proof.js";
import { ExitCode, exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
import { releaseCommand } from "../release/command.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import type { Described } from "./stack-reads.js";
import { clean, MOVE_READ_CHECK, type UpgradeStatus } from "./upgrade.js";
import { formatObserveFailure, isTransientDegradedCause, type ObserveRolloutFailure } from "./upgrade-observe.js";

// Upgrade asks for a retry only where one can succeed. Before its first signature an install has nobody to sign a move.

export const GATE_STACK_WAIT_STOP = formatSetupRefusal(
  "GATE_DEPLOY_NOT_SETTLED",
  "APPROVED",
  "CloudFormation did not confirm that wardensec-gate settled within 30 minutes. " +
    "Rerun the same upgrade command after the stack settles.",
);

/** The one line for an installer whose base does not yet grant the alias reads this release makes. */
export const baseUpdateFirst = (version: string): string =>
  formatSetupRefusal(
    "BASE_UPDATE_FIRST",
    "PREFLIGHT",
    `AWS refused the installer's alias read. An AWS administrator runs \`${releaseCommand("base-update", undefined, [], version)}\`, then you rerun \`${releaseCommand("upgrade", undefined, [], version)}\` (both with \`--bundle <file>\` if you used one).`,
  );

/** The deployed applier carries the signed plan out. An earlier one refuses a change that it does not know. */
export const applierUpdateFirst = (version: string): string =>
  formatSetupRefusal(
    "BASE_UPDATE_FIRST",
    "PREFLIGHT",
    `wardensec-applier still runs the code of another release, and it can refuse a change of this release after the signature. An AWS administrator runs \`${releaseCommand("base-update", undefined, [], version)}\`, then you rerun \`${releaseCommand("upgrade", undefined, [], version)}\` (both with \`--bundle <file>\` if you used one).`,
  );

/** The state of an applier stack that CloudFormation has not finished with, and what ends that state. */
export function applierUnsettled(stack: Described, version: string): string {
  const id = stack.StackId ?? "wardensec-applier";
  const status = /^[A-Z_]{1,40}$/.test(stack.StackStatus ?? "") ? String(stack.StackStatus) : "in an unknown state";
  const again = `then you rerun \`${releaseCommand("upgrade", undefined, [], version)}\` (with \`--bundle <file>\` if you used one).`;
  const next = status.endsWith("_IN_PROGRESS")
    ? `Wait until CloudFormation has finished, ${again}`
    : status === "UPDATE_ROLLBACK_FAILED"
      ? `Do not delete this stack. An AWS administrator fixes the cause that its events name and runs \`aws cloudformation continue-update-rollback --stack-name ${id} --region ${id.split(":")[3] ?? "<region>"}\`. When the stack is UPDATE_ROLLBACK_COMPLETE, ${again}`
      : `An AWS administrator opens the events of this stack in CloudFormation and repairs it, ${again}`;
  return `wardensec-applier is ${status}, so setup cannot tell what it runs, and it cannot carry a signed plan out. ${next}`;
}

/** What setup says when the live-alias proof did not prove: a mismatch is loud, a refusal names the base update. */
export function aliasStopLine(proof: AdoptionProof, which: string, version: string): string {
  if (proof.kind === "mismatch")
    return formatSetupRefusal(
      "GATE_CODE_MISMATCH",
      "APPROVED",
      `the live Lambda aliases did not all verify at the ${which}.`,
    );
  if (proof.kind === "unread" && proof.refused) return baseUpdateFirst(version);
  return formatSetupRefusal("GATE_ALIAS_UNREAD", "APPROVED", "The live aliases could not be read just now. Rerun.");
}

type Said = Pick<UpgradeStatus, "mode" | "install_id" | "degraded_cause">;

const SETTINGS: readonly (readonly [RegExp, string])[] = [
  [/^GENESIS_HASH is not a record hash$/, "its first-signature setting is not a record hash"],
  [/^AUTHORITY_BUCKET is not a bucket name$/, "its signed-records bucket setting is not a bucket name"],
  [
    /^a first signature exists and AUTHORITY_BUCKET is empty/,
    "its signed-records bucket setting is empty, yet its ledger holds a first signature",
  ],
  [
    /^first signature signed bucket \S+, AUTHORITY_BUCKET is \S+$/,
    "its signed-records bucket setting names another bucket than its first signature does",
  ],
  [/^GENESIS_HASH is set and AUTHORITY_BUCKET is empty$/, "its signed-records bucket setting is empty"],
];
const LEDGER: readonly (readonly [RegExp, string])[] = [
  [/^the first signature does not verify/, "the first signature in its ledger does not verify"],
  [
    /^GENESIS_HASH is set and the ledger bucket holds no first signature$/,
    "its ledger no longer holds its first signature",
  ],
  [
    /^GENESIS_HASH is \S+, the listed first signature is \S+$/,
    "the first signature in its ledger is not the one it was set up with",
  ],
];

type UpgradeStopCode = Extract<keyof typeof STOP_CLASSES, `UPGRADE_${string}`>;

function upgradeStop(id: UpgradeStopCode, words: string) {
  return { line: `${id}: ${words}`, exit: exitCodeForStopClass(STOP_CLASSES[id]) };
}

function degradedRefusal(cause: string, version: string) {
  if (isTransientDegradedCause(cause)) return null;
  const setting = SETTINGS.find(([re]) => re.test(cause))?.[1];
  if (setting !== undefined)
    return upgradeStop(
      raiseSetupRefusal("UPGRADE_SERVICE_SETTINGS", "APPROVED"),
      `the install service refuses every change because ${setting}. Retrying will not clear it. An AWS administrator finds the change to the wardensec-gate stack in AWS CloudTrail and restores the values it replaced; then run \`${releaseCommand("upgrade", undefined, [], version)}\`.`,
    );
  const ledger = LEDGER.find(([re]) => re.test(cause))?.[1] ?? "of a fault in its ledger or settings";
  return upgradeStop(
    raiseSetupRefusal("UPGRADE_LEDGER_CHANGED", "APPROVED"),
    `the install service refuses every change because ${ledger}. Retrying or upgrading will not clear it. Treat it as a security event: find what changed the signed-records bucket or the wardensec-gate stack in AWS CloudTrail.`,
  );
}

function statusRefusal(status: Said, installId: string, version: string) {
  if (status.install_id !== undefined && status.install_id !== installId)
    return upgradeStop(
      raiseSetupRefusal("UPGRADE_OTHER_INSTALL", "APPROVED"),
      `the install service in this account answered for install ${clean(status.install_id, 64)}, and this account's wardensec-base belongs to install ${installId}.`,
    );
  if (status.mode === "degraded" && status.degraded_cause !== undefined)
    return degradedRefusal(status.degraded_cause, version);
  if (status.mode !== "pre_genesis") return null;
  return upgradeStop(
    raiseSetupRefusal("UPGRADE_BEFORE_FIRST_SIGNATURE", "APPROVED"),
    `finish the first signature in the console on the installed release before upgrading. Run \`warden status\` to find the console.`,
  );
}

/** Says why the status stops a deployment's move and returns the exit; null when the move may go on. */
export function statusHold(
  status: Said | null,
  installId: string,
  version: string,
  say: (lines: string[]) => void,
  failure?: ObserveRolloutFailure<unknown>,
): number | null {
  const refusal = status === null ? null : statusRefusal(status, installId, version);
  if (refusal !== null) {
    say([refusal.line]);
    return refusal.exit;
  }
  if (failure !== undefined && failure.reason === "permanent") {
    say([`Could not verify deployment now: ${formatObserveFailure(failure)}`]);
    return ExitCode.FAILED;
  } else if (status?.mode !== "post_genesis" || status.install_id !== installId)
    say([
      `Could not verify deployment now. ${MOVE_READ_CHECK} Run ${releaseCommand("upgrade", undefined, [], version)} again.`,
    ]);
  else return null;
  return ExitCode.PARTIAL;
}
