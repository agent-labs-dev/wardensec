import { BUILT_IN_ROOT_SHA256 } from "./root-pin.js";

export const RELEASE_COMMAND_FORMAT = "warden --root-sha256=%s %s --to %s";
export const HANDOVER_FORM = "setup --expect-account <account> --expect-partition <partition> --region <region>";
export const HANDOVER_OPTIONS = ["--expect-account", "--expect-partition", "--hint-cluster"] as const;
export const ROOT_TRUST_HINT = "`warden version --trust` prints the root sha256.";

export const quoteCommandArgument = (arg: string): string =>
  /^[A-Za-z0-9_.,:/@+=-][A-Za-z0-9_.,:/@+=#-]*$/.test(arg) ? arg : `'${arg.replaceAll("'", "'\"'\"'")}'`;

export const shortCommand = (verb: string, subverb?: string, args: readonly string[] = []): string =>
  ["warden", verb, ...(subverb === undefined ? [] : [subverb]), ...args.map(quoteCommandArgument)].join(" ");

export function shortOrPinnedCommand(
  trusted: boolean,
  verb: string,
  subverb?: string,
  args: readonly string[] = [],
  release?: string,
): string {
  return trusted
    ? shortCommand(verb, subverb, args)
    : releaseCommand(verb, subverb, args.map(quoteCommandArgument), release);
}

export function releaseCommand(
  verb: string,
  subverb?: string,
  args: readonly string[] = [],
  release?: string,
  root = BUILT_IN_ROOT_SHA256,
): string {
  const values = [
    release === undefined || release.startsWith("<") ? "<root-sha256>" : root,
    subverb === undefined ? verb : `${verb} ${subverb}`,
    release === undefined ? "<release>" : /^[0-9]/.test(release) ? `v${release}` : release,
  ];
  return [RELEASE_COMMAND_FORMAT.replace(/%s/g, () => values.shift() ?? ""), ...args].join(" ");
}

/**
 * A setup form the launcher runs on the recorded planning or installed release, pinned to the root alone: the launcher
 * takes no --to for eks-access-remove, and `setup eks-access --to` is the upgrade review, which refuses (exit 65)
 * before the install service exists.
 */
export function recordedReleaseCommand(
  verb: string,
  subverb?: string,
  args: readonly string[] = [],
  release?: string,
): string {
  const root = release === undefined || release.startsWith("<") ? "<root-sha256>" : BUILT_IN_ROOT_SHA256;
  return [`warden --root-sha256=${root} ${subverb === undefined ? verb : `${verb} ${subverb}`}`, ...args].join(" ");
}

/** Resumes the planning release the launcher recorded for this installation. */
export function recordedSetupResumeCommand(): string {
  return `warden --root-sha256=${BUILT_IN_ROOT_SHA256} setup go`;
}

/** Selects the newest verified release through the launcher's administrator base-update route. */
export function latestBaseUpdateCommand(root: string = BUILT_IN_ROOT_SHA256): string {
  return `warden --root-sha256=${root} base-update`;
}
