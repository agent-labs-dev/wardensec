import type { CommandName } from "../args.js";
import type { CommandHandler, CommandTable } from "../types.js";

const NAMES: readonly CommandName[] = [
  "run",
  "console",
  "preflight",
  "show",
  "verify",
  "cluster",
  "authority",
  "license",
  "assurance",
  "defend",
  "footprint",
  "selfplay",
  "lane",
  "preview",
  "egress",
];

/** A command table for a dispatch test: the handlers it names, and a handler that rejects for every other command. */
export function testCommands(handlers: Partial<Record<CommandName, CommandHandler>>): CommandTable {
  const unused =
    (name: CommandName): CommandHandler =>
    () =>
      Promise.reject(new Error(`${name}: this test gave no handler`));
  return Object.fromEntries(NAMES.map((n) => [n, handlers[n] ?? unused(n)])) as Record<CommandName, CommandHandler>;
}
