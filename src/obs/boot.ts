// The second import of every entry module (enforced by tools/entry-order.test.ts). The break-glass log level never stops a
// start; src/obs/env-guard.ts reports it (logLevelOverride). Only entry modules import it: importing it runs it, and in
// a test that would guard the test runner's own streams.

import { writeSync } from "node:fs";
import { ENV_REFUSAL_EXIT, envRefusal, refusalLine } from "./env-guard.js";
import { lineStdout } from "./line.js";
import { installProcessStdioGuard, ownStdout } from "./stdio-guard.js";

const refusal = envRefusal(process.env);
if (refusal !== null) {
  try {
    writeSync(2, refusalLine(refusal));
  } catch {
    // A closed stderr still ends in the same exit code.
  }
  process.exit(ENV_REFUSAL_EXIT);
}

installProcessStdioGuard();
lineStdout.write = ownStdout;
