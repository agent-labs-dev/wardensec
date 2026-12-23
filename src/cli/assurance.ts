// `warden assurance`: the assurance panel as text, the same rows as /assurance.

import { s3ClientOf } from "../aws/s3-client.js";
import { ownStdout } from "../obs/stdio-guard.js";
import { assuranceOf, assuranceText, parsePosture } from "../posture/assurance.js";
import { displayAssuranceRow } from "../posture/assurance-display.js";
import { storedPosture } from "../posture/store.js";
import { StateStore } from "../state/s3.js";
import { readRefusalOf } from "./read-refusal.js";
import type { CommandContext, CommandHandler } from "./types.js";

export const ASSURANCE_NOT_READ_LINE = "Assurance: not read. Warden could not read how this install is set up.";

export interface AssuranceCliDeps {
  // The panel's facts; parsed by src/posture/assurance.ts. Absent: not wired in this build.
  read?: () => Promise<unknown>;
}

export function assuranceCommandWith(deps: AssuranceCliDeps): CommandHandler {
  return async (ctx) => {
    const write = ctx.stdout ?? ownStdout;
    let facts = null;
    if (deps.read !== undefined) {
      try {
        facts = parsePosture(await deps.read());
      } catch (error) {
        if (readRefusalOf(error) !== null) throw error;
        // A failed read is said on stdout as "not read" and in the exit code; it carries no text of its own.
        facts = null;
      }
    }
    if (facts === null) {
      write(`${ASSURANCE_NOT_READ_LINE}\n`);
      return { kind: "exit", code: 1 };
    }
    write(`${assuranceText(assuranceOf(facts).map(displayAssuranceRow)).join("\n")}\n`);
    return { kind: "exit", code: 0 };
  };
}

/**
 * The panel the run wrote, read with the caller's own session from the state bucket, the object the console and the
 * daily letter read too.
 */
export function storedPostureReader(ctx: CommandContext): (() => Promise<unknown>) | undefined {
  const config = ctx.config;
  if (config === undefined) return undefined;
  const env = ctx.env ?? process.env;
  const region = env.AWS_REGION ?? env.AWS_DEFAULT_REGION ?? env.WARDEN_HOME_REGION;
  if (region === undefined || region === "") return undefined;
  const store = new StateStore({
    s3: s3ClientOf({ region }),
    bucket: config.config.state.bucket,
    instance_id: config.config.instance_id,
    log: ctx.log,
  });
  return storedPosture(store, store.scope, () => Date.now());
}

export const assuranceCommand: CommandHandler = (ctx) => {
  const read = storedPostureReader(ctx);
  return assuranceCommandWith(read === undefined ? {} : { read })(ctx);
};
