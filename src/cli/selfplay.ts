import { ExitCode } from "../model/exit.js";
import { ownStderr, ownStdout } from "../obs/stdio-guard.js";
import { shortCommand } from "../release/command.js";
import { BAKED_MAP, readMapFile } from "../selfplay/baked-map.js";
import { compareWithMap, type Measured, parseTechniqueMap } from "../selfplay/map.js";
import { play } from "../selfplay/score.js";
import { writeCommandFailure } from "./stop-format.js";
import type { CommandHandler, CommandResult } from "./types.js";

export { BAKED_MAP, MAP_MAX_BYTES, readMapFile } from "../selfplay/baked-map.js";

// `warden selfplay --verify [--map <file>]` (closes S20's last bullet).

export interface Replayed {
  generator: string;
  corpus: { attack: number; benign: number };
  benign_false_positives: number;
  techniques: Measured[];
}

export interface SelfplayCliDeps {
  /** The map's bytes, or null when the file cannot be read (absent, unreadable, too large). */
  readMap: (path: string) => string | null;
  /** Replays the corpus in this image. */
  replay: () => Promise<Replayed>;
}

export async function replayCorpus(): Promise<Replayed> {
  const { score } = await play();
  return {
    generator: score.generator,
    corpus: score.corpus,
    benign_false_positives: score.benign_false_positives,
    techniques: Object.entries(score.techniques).map(([technique, t]) => ({
      technique,
      variants: t.variants,
      detected: t.detected,
    })),
  };
}

export const NOT_READ_LINE = "The technique map could not be read. Nothing was replayed.";
export const NOT_A_MAP_LINE = "The file is not a technique map. Nothing was replayed.";

export function selfplayCommandWith(deps: SelfplayCliDeps): CommandHandler {
  return async (ctx) => {
    const out = ctx.stdout ?? ownStdout;
    const stop = (cause: string): CommandResult => ({
      kind: "exit",
      code: writeCommandFailure(
        ctx.stderr ?? ownStderr,
        { code: "COMMAND_FAILED", cause, next: shortCommand("help", "selfplay") },
        ExitCode.FAILED,
      ),
    });
    const command = ctx.command;
    if (command.name !== "selfplay") throw new Error(`selfplay handler given ${command.name}`);
    const text = deps.readMap(command.map ?? BAKED_MAP);
    if (text === null) return stop(NOT_READ_LINE);
    const map = parseTechniqueMap(text);
    if (map === null) return stop(NOT_A_MAP_LINE);
    const replayed = await deps.replay();
    const disagreements = compareWithMap(map, replayed, replayed.techniques);
    const scored = map.techniques.filter((r) => r.variants > 0).length;
    out(`${map.label}\n`);
    out(
      `Replayed ${replayed.corpus.attack} attack and ${replayed.corpus.benign} benign variants (${replayed.generator}) against ${scored} scored techniques of the map.\n`,
    );
    for (const d of disagreements) out(`DISAGREES ${d}\n`);
    if (disagreements.length > 0) {
      out(`Self-play verify: ${disagreements.length} disagreement(s) with the signed map.\n`);
      return { kind: "exit", code: ExitCode.FAILED };
    }
    out("Self-play verify: every recall band agrees with the signed map.\n");
    return { kind: "exit", code: ExitCode.OK };
  };
}

export const selfplayCommand: CommandHandler = selfplayCommandWith({ readMap: readMapFile, replay: replayCorpus });
