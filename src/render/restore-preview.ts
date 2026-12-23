import { releaseCommand } from "../release/command.js";

/** The reader names the release. */
export const RESTORE_PREVIEW = releaseCommand("upgrade", undefined, ["--plan"], "<release>");
