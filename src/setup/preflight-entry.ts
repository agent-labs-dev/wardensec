import { formatStop } from "../cli/stop-format.js";
import type { StopCode } from "../model/exit.js";
import { credentialsFor, MFA_DEVICE_PROBLEM_ENV, type SetupSession } from "./credentials.js";
import { isIamUser } from "./operator-roles.js";
import { hasCommandPlaceholder, raiseSetupRefusal, splitRunnableCommand } from "./refusal.js";

export { hasCommandPlaceholder, splitRunnableCommand };

export interface EntryRefusal {
  readonly code: "INSTALLER_MFA" | "INSTALLER_MFA_PATTERN";
  readonly sentence: string;
}

export function mfaDeviceProblemFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): { readonly code: "INSTALLER_MFA" | "INSTALLER_MFA_PATTERN"; readonly reason: string } | null {
  switch (env[MFA_DEVICE_PROBLEM_ENV]) {
    case "missing":
      return {
        code: raiseSetupRefusal("INSTALLER_MFA", "PREFLIGHT"),
        reason: "The selected IAM user has no MFA device that takes a code. Enrol one.",
      };
    case "unread":
      return {
        code: raiseSetupRefusal("INSTALLER_MFA", "PREFLIGHT"),
        reason: "AWS did not return your MFA devices. Set mfa_serial in the selected profile.",
      };
    case "pattern":
      return {
        code: raiseSetupRefusal("INSTALLER_MFA_PATTERN", "PREFLIGHT"),
        reason: "grep rejected the MFA device expression. Check that grep supports POSIX extended expressions.",
      };
    case "tr":
      return {
        code: raiseSetupRefusal("INSTALLER_MFA_PATTERN", "PREFLIGHT"),
        reason: "tr failed while reading the MFA device list. Check local POSIX utilities.",
      };
    case "head":
      return {
        code: raiseSetupRefusal("INSTALLER_MFA_PATTERN", "PREFLIGHT"),
        reason: "head failed while reading the MFA device list. Check local POSIX utilities.",
      };
    default:
      return null;
  }
}

/**
 * Aggregates upfront IAM-user setup prerequisites before any MFA prompt:
 * 1) credential kind (long-term key profile required so Warden can verify MFA age),
 * 2) code-capable MFA device discovery (enrolment or utility failure).
 * Operator people roles never refuse an IAM user here: the plan discloses their trust instead.
 */
export function iamUserEntryRefusals(input: {
  readonly arn: string;
  readonly session: SetupSession;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly peopleRoleProblem: string | null;
  readonly planning?: boolean;
  readonly advisory?: boolean;
}): EntryRefusal[] {
  if (!isIamUser(input.arn)) return [];
  const out: EntryRefusal[] = [];
  const isKey = input.session.auth === "iam-access-key";
  const isLauncherMfa = input.session.auth === "launcher-mfa";
  const hasSessionToken =
    typeof credentialsFor(input.session)?.sessionToken === "string" &&
    credentialsFor(input.session)?.sessionToken !== "";
  // Refuse a non-key, non-launcher-mfa IAM user only during a launcher-driven `setup go` planning pass
  // (matching approveAndRunGo). Read-only `setup whoami` passes advisory: true to print diagnostics (exit 0).
  const refuseCredentialKind =
    (input.planning === true || (input.advisory === true && hasSessionToken)) && !isKey && !isLauncherMfa;
  if (refuseCredentialKind) {
    const selected = input.session.profile ? ` (currently ${input.session.profile})` : "";
    out.push({
      code: raiseSetupRefusal("INSTALLER_MFA", "PREFLIGHT"),
      sentence: `Select the IAM user's long-term key profile${selected} so Warden can verify the age of its MFA sign-in.`,
    });
  }
  const device = mfaDeviceProblemFromEnv(input.env);
  if (device !== null && (input.advisory === true || refuseCredentialKind || input.peopleRoleProblem !== null)) {
    out.push({ code: device.code, sentence: device.reason });
  }
  return out;
}

export function formatEntryRefusals(refusals: readonly EntryRefusal[], retryCommand?: string): string {
  const lines = refusals.map((r) => `A00 Preflight: refused (${r.code}). ${r.sentence}`);
  if (retryCommand) lines.push(`Then run:\n${retryCommand}`);
  return `${lines.join("\n")}\n`;
}

export interface ReviewShell {
  name: string;
  id?: string;
  created?: Date;
  recorded: boolean | null;
  disposition: "in-flight" | "declined" | "unattributed";
  recovery?: string;
  conditionalDelete?: string;
}

export function shellReviewRow(shell: ReviewShell) {
  const when = shell.created ? `created ${shell.created.toISOString()}` : "creation time unavailable";
  const receipt =
    shell.recorded === null
      ? "Its local creating receipts could not be checked unambiguously."
      : shell.recorded
        ? "Its creating receipt is in this installation's local record."
        : "Its creating receipt was not found in this installation's local record.";
  return {
    id: raiseSetupRefusal("REVIEW_IN_PROGRESS", "PREFLIGHT"),
    status: shell.disposition === "in-flight" ? "posture" : "refuse",
    sentence: `${shell.id ?? shell.name} is REVIEW_IN_PROGRESS (${when}). ${receipt} ${
      shell.disposition === "in-flight"
        ? "The approved plan will resume this creation."
        : shell.disposition === "declined"
          ? "The proposal was declined. The account administrator verifies it never executed, then deletes only this change set."
          : "Have the original administrator verify which approved plan created this shell before continuing setup."
    }`,
    ...(shell.recovery === undefined ? {} : splitRunnableCommand(shell.recovery)),
    ...(shell.conditionalDelete ? { conditionalDelete: shell.conditionalDelete } : {}),
  } as const;
}

export function shellStop(
  code: StopCode,
  sentence: string,
  command: string,
  resume: string,
  detail: readonly string[],
) {
  return [
    ...formatStop({
      code,
      cause: sentence,
      detail: [
        ...detail,
        "Warden deleted nothing. Only after an administrator verifies ownership and an empty resource list, delete that shell by ID.",
      ],
    }).lines,
    command,
    "Once the shell is gone, resume setup.",
    resume,
  ];
}
