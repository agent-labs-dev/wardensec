import type { AwsActionPair } from "../install/aws-call.js";
import { SETUP_NOTES, wrongEntryWords } from "./words.js";

// The two modes (setup).

export type Mode = "deployed" | "setup";

// What a mode may do, named in one place so the two are comparable: the AWS pairs its door admits and the commands its
// argv parser knows.
export interface ModeCapabilities {
  readonly mode: Mode;
  readonly aws: readonly AwsActionPair[];
  readonly commands: readonly string[];
}

export const DEPLOYED_ENTRY = "/app/dist/main.js";
// The setup tree's root; tsconfig.setup.json emits src/setup/main.ts to <SETUP_TREE>/setup/main.js.
export const SETUP_TREE = "/opt/wardensec";
export const SETUP_ENTRY = `${SETUP_TREE}/setup/main.js`;

// The Node permission flags are the enforcement, not decoration.
export const SETUP_JOURNAL_DIR = "/journal";
// Where that folder sits on the person's own machine, so a report can name it rather than the container's path.
export const JOURNAL_HOST_VAR = "WARDEN_JOURNAL_HOST";
export const SETUP_FS_READ: readonly string[] = [SETUP_TREE, "/home/nonroot/.aws", "/tmp", SETUP_JOURNAL_DIR];
export const SETUP_FS_WRITE: readonly string[] = ["/tmp", SETUP_JOURNAL_DIR];
// node's experimental proxy-agent notice, the one warning setup turns off.
export const PROXY_AGENT_WARNING = "UNDICI-EHPA";

// The command that starts setup from an image digest (`npm run -s setup:cmd <image>`, for a release engineer).
export function setupRunCommand(image: string): string {
  const fs = [
    ...SETUP_FS_READ.map((p) => `--allow-fs-read=${p}`),
    ...SETUP_FS_WRITE.map((p) => `--allow-fs-write=${p}`),
  ];
  return [
    "docker run --rm -it",
    '-v "$HOME/.aws:/home/nonroot/.aws:ro"',
    `-v "$PWD/warden-journal:${SETUP_JOURNAL_DIR}"`,
    `-e "${JOURNAL_HOST_VAR}=$PWD/warden-journal"`,
    "-e AWS_PROFILE -e AWS_REGION",
    image,
    "--permission",
    fs.join(" "),
    "--disallow-code-generation-from-strings --use-env-proxy",
    `--disable-warning=${PROXY_AGENT_WARNING}`,
    `${SETUP_ENTRY} setup`,
  ].join(" ");
}

// Which shell the line above is for, said rather than assumed.
export function setupRunCommandNotes(): string[] {
  return [...SETUP_NOTES];
}

// What the deployed entry says when it is handed `setup`.
export function wrongEntryPointMessage(): string {
  return wrongEntryWords(DEPLOYED_ENTRY, SETUP_ENTRY);
}
