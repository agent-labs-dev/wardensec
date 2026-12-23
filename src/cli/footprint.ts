// `warden footprint` in the deployed CLI: the command (src/cli/footprint-view.ts) with the stored inventory read
// through the state store.

import { s3ClientOf } from "../aws/s3-client.js";
import { FootprintReadError, newestInventory } from "../footprint/read.js";
import { StateStore } from "../state/s3.js";
import { FOOTPRINT_DEPS, footprintCommandWith } from "./footprint-view.js";
import { terminalWidth } from "./terminal.js";
import type { CommandContext, CommandHandler } from "./types.js";
import { FOOTPRINT_WORDS } from "./words.js";

export * from "./footprint-view.js";

/** The newest inventory the full sweep stored, read with the caller's own session. */
export function storedInventoryReader(ctx: CommandContext): (() => Promise<unknown>) | undefined {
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
  const read = newestInventory(store, true);
  return async () => {
    try {
      return await read();
    } catch (e) {
      if (!(e instanceof FootprintReadError)) throw e;
      throw new FootprintReadError(FOOTPRINT_WORDS.stateAccess(e.message, region), { code: e.code, cause: e });
    }
  };
}

export const footprintCommand: CommandHandler = (ctx) => {
  const read = storedInventoryReader(ctx);
  const raw = Number((ctx.env ?? process.env).COLUMNS);
  const columns = Number.isFinite(raw) && raw > 0 ? terminalWidth(raw) : FOOTPRINT_DEPS.columns;
  return footprintCommandWith({ ...FOOTPRINT_DEPS, columns, ...(read === undefined ? {} : { read }) })(ctx);
};
