import { SETUP_JOURNAL_DIR } from "../cli/mode.js";
import { wrapLines } from "../cli/terminal.js";
import { quoteCommandArgument, recordedReleaseCommand, shortOrPinnedCommand } from "../release/command.js";
import { answersPath, missingAnswerLines } from "./answers.js";
import type { Parsed, SetupDeps } from "./dispatch-surface.js";

export function hostAnswerPath(dir: string, hostDir?: string): string {
  if (hostDir) return answersPath(hostDir);
  return dir === SETUP_JOURNAL_DIR ? "the mounted journal (host path unavailable)" : answersPath(dir);
}

export const releaseOf = (deps: SetupDeps, parsed?: Parsed): string | undefined =>
  parsed?.to ?? deps.releaseDir?.()?.release.verified.text.release;

export const setupHint = (deps: SetupDeps, subverb?: string, parsed?: Parsed): string =>
  shortOrPinnedCommand(
    deps.launcherTrust?.kind === "verified" && parsed?.to === undefined,
    "setup",
    subverb,
    [],
    releaseOf(deps, parsed),
  );
/** A step refused under an approved plan names that plan's resume line; only without an approval, a fresh plan. */
export const goHint = (deps: SetupDeps, parsed?: Parsed, approval?: Parsed["go"]): string =>
  (approval ?? parsed?.go)?.resume ?? setupHint(deps, "go", parsed);
/** `setup eks-access` root-pinned without --to, which would route it to the upgrade review (recordedReleaseCommand). */
export const eksAccessHint = (deps: SetupDeps, parsed?: Parsed): string =>
  deps.launcherTrust?.kind === "verified"
    ? shortOrPinnedCommand(true, "setup", "eks-access")
    : recordedReleaseCommand("setup", "eks-access", [], releaseOf(deps, parsed));
export const DEPLOYMENT_ANSWERS_NEXT = "After saving your answers, rerun the same deployment command you started with.";

export function deploymentSetup(parsed: Parsed): boolean {
  return parsed.placementOnly === true || parsed.deploymentOrigin !== undefined;
}

export function missingAnswerLinesFor(deps: SetupDeps, parsed: Parsed): string[] {
  return missingAnswerLines(releaseOf(deps, parsed), {
    hosting: parsed.hosting,
    terminal: deps.isTTY,
    region: parsed.region,
    command: (command) => withSourceProfile(command, parsed.sourceProfile),
  });
}

/** The label above the ECS `setup go` row: the command stands alone on the next row, so it pastes whole. */
export const APPROVE_PLAN_LABEL = "Then read the whole plan and approve it once:";

export function answerRecoveryLines(lines: readonly string[], parsed: Parsed, columns: number): string {
  if (!deploymentSetup(parsed)) return wrapLines(lines, columns).join("\n");
  const next = lines.lastIndexOf("Next:");
  const detail = next === -1 ? lines : lines.slice(0, next);
  // A deployment setup is rerun as it was started: the plain setup go row and its label are left out.
  const kept = detail.filter((line, index) => line !== APPROVE_PLAN_LABEL && detail[index - 1] !== APPROVE_PLAN_LABEL);
  return wrapLines([...kept, DEPLOYMENT_ANSWERS_NEXT], columns).join("\n");
}

export const withSourceProfile = (command: string, profile?: string): string =>
  profile === undefined
    ? command
    : command.replace(/^warden(?= )/, () => `warden --profile=${quoteCommandArgument(profile)}`);

export const goLine = (sha: string | undefined, parsed: Parsed, options: readonly string[] = []): string =>
  (parsed.region === undefined ? "" : `AWS_REGION=${quoteCommandArgument(parsed.region)} `) +
  withSourceProfile(
    shortOrPinnedCommand(
      parsed.shortCommands === true && parsed.to === undefined,
      "setup",
      "go",
      [
        ...(sha === undefined ? [] : ["--plan-sha", sha]),
        ...Object.entries(parsed.parameters).flatMap(([key, value]) => ["--parameter", `${key}=${value}`]),
        ...options,
      ],
      parsed.to ?? parsed.hintRelease?.(),
    ),
    parsed.sourceProfile,
  );

export function doContinuationLine(deps: SetupDeps, parsed: Parsed, step: string, planSha: string): string {
  return (
    (parsed.region === undefined ? "" : `AWS_REGION=${quoteCommandArgument(parsed.region)} `) +
    shortOrPinnedCommand(
      deps.launcherTrust?.kind === "verified" && parsed.to === undefined,
      "setup",
      "do",
      [
        "--step",
        step,
        "--plan-sha",
        planSha,
        "--yes",
        ...Object.entries(parsed.parameters).flatMap(([key, value]) => ["--parameter", `${key}=${value}`]),
      ],
      releaseOf(deps, parsed),
    )
  );
}

/** A new plan after the controller changed; run directly (not through the launcher), it repeats the image's options. */
export function controllerNewPlanLine(parsed: Parsed, direct: boolean): string {
  const options = direct
    ? ([
        ["--hosting", parsed.hosting],
        ["--journal", parsed.journal],
        ["--steps", parsed.acts],
        ["--expect-acts-sha", parsed.expectActsSha],
        ["--capabilities", parsed.capabilities],
        ["--license", parsed.license],
      ] as const)
    : [];
  return goLine(undefined, parsed, [
    ...options.flatMap(([flag, value]) => (value === undefined ? [] : [flag, value])),
    ...(parsed.full ? ["--full"] : []),
    ...(parsed.verbose ? ["--verbose"] : []),
  ]);
}
