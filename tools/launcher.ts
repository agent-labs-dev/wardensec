import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stripShellComments } from "./release/shipped.js";
import { buildTrialHelpers } from "./release/trial-helper.js";
import {
  launcherRunShell,
  launcherTrialClearShell,
  launcherVerifierShell,
  RUN_LINE_BEGIN,
  RUN_LINE_END,
} from "./setup-cmd.js";

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const SSHSIG_OK_PATH = "launcher/sshsig-ok.sh";
/** The one whole line a launcher or installer template holds where `sshsig_ok` goes. */
export const SSHSIG_OK_MARKER = "# @warden:sshsig_ok";

const BEGIN_PREFIX = "# >>> sshsig_ok from launcher/sshsig-ok.sh sha256=";
const BEGIN_SUFFIX = " (generated; edit the source, not this copy)";
const END_LINE = "# <<< sshsig_ok";

export function sshsigOkSource(root: string = ROOT): string {
  return readFileSync(join(root, SSHSIG_OK_PATH), "utf8");
}

export function sshsigOkSha256(source: string): string {
  return createHash("sha256").update(source, "utf8").digest("hex");
}

function lineIndexes(text: string, line: string): number[] {
  const out: number[] = [];
  text.split("\n").forEach((l, i) => {
    if (l === line) out.push(i);
  });
  return out;
}

/**
 * Replaces the template's one marker line with the committed source. Refuses (by code) a template with no marker or
 * two, and any source other than the committed one, so no build can ship an edited or stale copy.
 */
export function embedSshsigOk(template: string, source: string, root: string = ROOT): string {
  if (source !== sshsigOkSource(root)) throw new Error("LAUNCHER_SSHSIG_OK_SOURCE");
  const at = lineIndexes(template, SSHSIG_OK_MARKER);
  if (at.length === 0) throw new Error("LAUNCHER_MARKER_ABSENT");
  if (at.length > 1) throw new Error("LAUNCHER_MARKER_TWICE");
  if (template.includes(BEGIN_PREFIX) || template.includes(END_LINE)) throw new Error("LAUNCHER_SSHSIG_OK_TWICE");
  const lines = template.split("\n");
  const block = `${BEGIN_PREFIX}${sshsigOkSha256(source)}${BEGIN_SUFFIX}\n${source}${END_LINE}`;
  lines[at[0] as number] = block;
  return lines.join("\n");
}

/** The embedded block's source and hash. Refuses a script with no block, two, or a block edited after embedding. */
export function extractSshsigOk(script: string): { source: string; sha256: string } {
  const begins = script.split(BEGIN_PREFIX).length - 1;
  if (begins === 0) throw new Error("LAUNCHER_SSHSIG_OK_ABSENT");
  if (begins > 1) throw new Error("LAUNCHER_SSHSIG_OK_TWICE");
  const start = script.indexOf(BEGIN_PREFIX);
  if (start !== 0 && script[start - 1] !== "\n") throw new Error("LAUNCHER_SSHSIG_OK_EDITED");
  const headEnd = script.indexOf("\n", start);
  const head = script.slice(start, headEnd);
  const declared = head.slice(BEGIN_PREFIX.length, BEGIN_PREFIX.length + 64);
  if (!/^[0-9a-f]{64}$/.test(declared) || head !== `${BEGIN_PREFIX}${declared}${BEGIN_SUFFIX}`) {
    throw new Error("LAUNCHER_SSHSIG_OK_EDITED");
  }
  const endAt = script.indexOf(`\n${END_LINE}`, headEnd);
  if (endAt < 0) throw new Error("LAUNCHER_SSHSIG_OK_EDITED");
  const after = script.slice(endAt + 1 + END_LINE.length);
  if (after !== "" && !after.startsWith("\n")) throw new Error("LAUNCHER_SSHSIG_OK_EDITED");
  const source = script.slice(headEnd + 1, endAt + 1);
  if (sshsigOkSha256(source) !== declared) throw new Error("LAUNCHER_SSHSIG_OK_EDITED");
  return { source, sha256: declared };
}

export const LAUNCHER_TEMPLATE_PATH = "launcher/warden";

export function launcherTemplate(root: string = ROOT): string {
  return readFileSync(join(root, LAUNCHER_TEMPLATE_PATH), "utf8");
}

/** The one whole line the launcher template holds where the generated run line goes (3.8, tools/setup-cmd.ts). */
export const RUN_LINE_MARKER = "# @warden:run_line";

function runBlock(): string {
  return `${launcherRunShell()}\n${launcherVerifierShell()}\n${launcherTrialClearShell()}`;
}

/** Replaces the template's one run-line marker with the generated `wd_run_container`; refuses none, two, or a copy. */
export function embedRunLine(template: string): string {
  const at = lineIndexes(template, RUN_LINE_MARKER);
  if (at.length === 0) throw new Error("LAUNCHER_RUN_LINE_MARKER_ABSENT");
  if (at.length > 1) throw new Error("LAUNCHER_RUN_LINE_MARKER_TWICE");
  if (template.includes(RUN_LINE_BEGIN) || template.includes(RUN_LINE_END)) throw new Error("LAUNCHER_RUN_LINE_TWICE");
  const lines = template.split("\n");
  lines[at[0] as number] = runBlock();
  return lines.join("\n");
}

/** The release file the shipped launcher is (RELEASE_FILES_V2); the one-line installer fetches it by its line. */
export const LAUNCHER_FILE = "warden";

const TRIAL_DIGESTS = "; WD_TRIAL_HELPER_SHA256=";

function trialDigests(root: string): string {
  const { viewer, host } = buildTrialHelpers(root);
  return `${TRIAL_DIGESTS}${viewer.sha256} WD_TRIAL_HOST_SHA256=${host.sha256}`;
}

/**
 * the shipped launcher's check, run by the release build on what it built. The script must carry the one sshsig_ok
 * block, unedited and from the committed source, and exactly one run line, byte for byte the generated
 * `wd_run_container`, with no marker left.
 */
export function checkLauncher(script: string, root: string = ROOT): { sshsig_ok_sha256: string } {
  const got = extractSshsigOk(script);
  if (got.source !== sshsigOkSource(root)) throw new Error("LAUNCHER_SSHSIG_OK_SOURCE");
  if (lineIndexes(script, SSHSIG_OK_MARKER).length > 0) throw new Error("LAUNCHER_MARKER_LEFT");
  if (lineIndexes(script, RUN_LINE_MARKER).length > 0) throw new Error("LAUNCHER_MARKER_LEFT");
  const begins = script.split(RUN_LINE_BEGIN).length - 1;
  const block = runBlock();
  if (begins !== 1 || script.split("wd_trial_clear() {").length !== 2 || !script.includes(`\n${block}\n`)) {
    throw new Error("LAUNCHER_RUN_LINE_EDITED");
  }
  const pins = script.split("\n").filter((line) => line.includes(TRIAL_DIGESTS));
  if (pins.length !== 1 || pins[0] !== `set -eu${trialDigests(root)}`) throw new Error("LAUNCHER_TRIAL_DIGESTS");
  return { sshsig_ok_sha256: got.sha256 };
}

/** The shipped launcher: the template without its comments, with every generated block in place of its marker line. */
export function buildLauncher(root: string = ROOT): string {
  const template = stripShellComments(launcherTemplate(root), [SSHSIG_OK_MARKER, RUN_LINE_MARKER]);
  const script = embedRunLine(embedSshsigOk(template, sshsigOkSource(root), root));
  return script.replace(/^set -eu$/m, `set -eu${trialDigests(root)}`);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // tsx tools/launcher.ts <out>: writes the shipped launcher, mode 0755, for the release build.
  const out = process.argv[2];
  if (out === undefined) throw new Error("usage: tsx tools/launcher.ts <out>");
  writeFileSync(out, buildLauncher(), { mode: 0o755 });
}
