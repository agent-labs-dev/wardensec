import { consoleCommand } from "../console/command.js";
import { UsageError } from "../model/errors.js";
import { runCommand } from "../run/lifecycle.js";
import { preflightCommand } from "../selfcheck/preflight.js";
import { assuranceCommand } from "./assurance.js";
import { authorityCommand } from "./authority.js";
import { clusterCommand } from "./cluster.js";
import { defendUndoCommand } from "./defend-undo.js";
import { egressCommand } from "./egress.js";
import { footprintCommand } from "./footprint.js";
import { laneCommand } from "./lane.js";
import { licenseCommand } from "./license.js";
import { LOCAL_COMMANDS } from "./local-read.js";
import { type Mode, wrongEntryPointMessage } from "./mode.js";
import { postQuantumCommand } from "./post-quantum.js";
import { previewCommand } from "./preview.js";
import { selfplayCommand } from "./selfplay.js";
import { showCommand } from "./show.js";
import type { CommandTable } from "./types.js";
import { verifyCommand } from "./verify.js";

import { LOCAL_READ_WORDS } from "./words.js";

export const tryCommand: CommandTable["try"] = async ({ localRead }) => {
  if (!localRead || localRead.binding.command !== "try") throw new UsageError(LOCAL_READ_WORDS.launcher);
  localRead.report(await LOCAL_COMMANDS.try(localRead.reader, localRead.binding));
  return { kind: "exit", code: 0 };
};

// The command table behind src/main.ts: one handler for every command name.
export const COMMANDS: CommandTable = {
  try: tryCommand,
  run: runCommand,
  console: consoleCommand,
  preflight: preflightCommand,
  show: showCommand,
  verify: verifyCommand,
  cluster: clusterCommand,
  authority: authorityCommand,
  license: licenseCommand,
  assurance: assuranceCommand,
  "post-quantum": postQuantumCommand,
  defend: defendUndoCommand,
  footprint: footprintCommand,
  selfplay: selfplayCommand,
  lane: laneCommand,
  preview: previewCommand,
  egress: egressCommand,
};

// The command table of a mode (setup).
export function commandsFor(mode: Mode): CommandTable {
  if (mode !== "deployed") throw new UsageError(wrongEntryPointMessage());
  return COMMANDS;
}
