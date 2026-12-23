import { join } from "node:path";
import { STACK_NAMES } from "../install/contract.js";
import type { LocalRelease } from "./gate-client.js";
import type { ReleaseDirBytes } from "./release-dir.js";

// How the launcher chose a stopped removal's release: the install's own, or a newer one under --now. It travels as a
// container variable, never an argument: older releases refuse unknown arguments and ignore unknown variables.
// The launcher selects the release and enforces named early approval, and this records the choice for the running release.

export type ReleaseChoice = "own" | "now";

export const REMOVAL_CHOICE_ENV = "WARDEN_REMOVAL_CHOICE";

const CHOICES: Readonly<Record<string, ReleaseChoice>> = Object.freeze({ "own-release": "own", now: "now" });

/** --now typed to the setup entry itself means the same as the launcher's `now`. */
export function removalChoiceOf(
  env: Readonly<Record<string, string | undefined>>,
  now: boolean,
): ReleaseChoice | undefined {
  const named = env[REMOVAL_CHOICE_ENV];
  return named !== undefined && Object.hasOwn(CHOICES, named) ? CHOICES[named] : now ? "now" : undefined;
}

const OWN_ARTIFACTS = [
  ["GateZipSha256", "wardensec-gate.zip"],
  ["GateTemplateSha256", `${STACK_NAMES.gate}.yaml`],
] as const;

/**
 * Whether stacks that name the release's gate artifacts name this release's. Run inside the release judged, it catches
 * only a wrong or stale local record read by an honest release; whoever can write the person's data directory already
 * controls their commands, the same trust as typing --now.
 */
export function ownReleaseRefusal(
  release: LocalRelease | null,
  stacks: readonly (Readonly<Record<string, string>> | null)[],
): string | null {
  const named = stacks.filter((p): p is Readonly<Record<string, string>> => p !== null);
  if (!named.some((p) => OWN_ARTIFACTS.some(([key]) => p[key] !== undefined))) return null;
  const files = new Map((release?.verified.text.files ?? []).map((f) => [f.name, f.sha256]));
  for (const p of named)
    for (const [key, file] of OWN_ARTIFACTS)
      if (p[key] !== undefined && p[key] !== files.get(file))
        return `${release?.verified.text.release ?? "This release"} did not make this install: its stacks name another release's install service. Nothing was removed. Run warden uninstall --to <release> --now with the release you approve for removal.`;
  return null;
}

export function recordNow(
  names:
    | { readonly dir: string; readonly files: { mkdir(dir: string): void; write(file: string, text: string): void } }
    | undefined,
  install: string,
  release: string,
  at: number,
): string {
  if (names !== undefined) {
    const dir = join(names.dir, install);
    names.files.mkdir(dir);
    names.files.write(join(dir, "uninstall-now"), `${JSON.stringify({ release, at: new Date(at).toISOString() })}\n`);
  }
  return `This removal's journal records that you chose --now for ${release}.`;
}

export function stoppedRelease(
  dir: { readonly release: LocalRelease; readonly bytes: ReleaseDirBytes } | null,
  choice: ReleaseChoice | undefined,
): { release: LocalRelease | null; bytes?: ReleaseDirBytes; choice?: ReleaseChoice } {
  return {
    release: dir?.release ?? null,
    ...(dir === null ? {} : { bytes: dir.bytes }),
    ...(choice === undefined ? {} : { choice }),
  };
}
