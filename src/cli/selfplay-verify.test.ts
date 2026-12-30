import { readFileSync } from "node:fs";
import { Writable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { createObsLogger } from "../log.js";
import { UsageError } from "../model/errors.js";
import { parseTechniqueMap, type TechniqueMap } from "../selfplay/map.js";
import { parseArgv, USAGE } from "./args.js";
import { COMMANDS } from "./commands.js";
import { dispatch } from "./dispatch.js";
import {
  NOT_A_MAP_LINE,
  NOT_READ_LINE,
  type Replayed,
  replayCorpus,
  selfplayCommand,
  selfplayCommandWith,
} from "./selfplay.js";
import type { CommandHandler } from "./types.js";

// (closes S20): `warden selfplay --verify` replays the corpus the image carries through the image's own pipeline,
// offline, and exits 0 only when every recall band agrees with the signed technique map.

const MAP_TEXT = readFileSync(new URL("../../techniques.json", import.meta.url), "utf8");
const MAP = parseTechniqueMap(MAP_TEXT) as TechniqueMap;
const log = createObsLogger({ level: "silent" });

const agreeing = (): Replayed => ({
  generator: MAP.generator,
  corpus: MAP.corpus,
  benign_false_positives: MAP.benign_false_positives,
  techniques: MAP.techniques
    .filter((r) => r.variants > 0)
    .map((r) => ({ technique: r.technique, variants: r.variants, detected: r.detected })),
});

async function verify(
  deps: { readMap?: (p: string) => string | null; replay?: () => Promise<Replayed> },
  argv = ["selfplay", "--verify"],
): Promise<{ code: number; out: string; err: string; read: string[] }> {
  const out: string[] = [];
  const err: string[] = [];
  const read: string[] = [];
  const handler = selfplayCommandWith({
    readMap: (p) => {
      read.push(p);
      return deps.readMap === undefined ? MAP_TEXT : deps.readMap(p);
    },
    replay: deps.replay ?? (() => Promise.resolve(agreeing())),
  });
  const r = await handler({
    command: parseArgv(argv),
    log,
    stdout: (t) => void out.push(t),
    stderr: (t) => void err.push(t),
  });
  if (r.kind !== "exit") throw new Error("not an exit");
  return { code: r.code, out: out.join(""), err: err.join(""), read };
}

describe("warden selfplay --verify", () => {
  it("parses selfplay --verify [--map <file>] and nothing else", () => {
    expect(parseArgv(["selfplay", "--verify"])).toEqual({ name: "selfplay", verify: true });
    expect(parseArgv(["selfplay", "--verify", "--map", "/tmp/t.json"])).toEqual({
      name: "selfplay",
      verify: true,
      map: "/tmp/t.json",
    });
    expect(() => parseArgv(["selfplay"])).toThrow(UsageError);
    expect(() => parseArgv(["selfplay", "--verify", "extra"])).toThrow(UsageError);
    expect(() => parseArgv(["selfplay", "--verify", "--map"])).toThrow(UsageError);
    expect(() => parseArgv(["selfplay", "--verify", "--write"])).toThrow(UsageError);
    expect(USAGE).toContain("  selfplay --verify [--map <file>]");
  });

  it("is a landed command", () => {
    expect(COMMANDS.selfplay).toBe(selfplayCommand);
  });

  it("exits 0 when every band agrees, reading the baked map unless --map names another", async () => {
    const baked = await verify({});
    expect(baked.code).toBe(0);
    expect(baked.err).toBe("");
    expect(baked.read[0]).toMatch(/techniques\.json$/);
    expect(baked.out).toContain("Synthetic and offline");
    expect(baked.out).toContain("every recall band agrees with the signed map");
    const named = await verify({}, ["selfplay", "--verify", "--map", "/keeper/techniques.json"]);
    expect(named.read).toEqual(["/keeper/techniques.json"]);
    expect(named.code).toBe(0);
  });

  it("exits 1 and reports the variant counts for a disagreement below the band minimum", async () => {
    const r = await verify({
      replay: () =>
        Promise.resolve({
          ...agreeing(),
          techniques: agreeing().techniques.map((t) => (t.technique === "V-002" ? { ...t, detected: 0 } : t)),
        }),
    });
    expect(r.code).toBe(1);
    expect(r.err).toBe("");
    expect(r.out).toContain("DISAGREES V-002: map 1/1 variants, image 0/1");
    expect(r.out).toContain("1 disagreement(s)");
  });

  it("exits 1 on a map made by another generator, or a different benign false-positive count", async () => {
    expect((await verify({ replay: () => Promise.resolve({ ...agreeing(), generator: "other 9" }) })).code).toBe(1);
    expect((await verify({ replay: () => Promise.resolve({ ...agreeing(), benign_false_positives: 99 }) })).code).toBe(
      1,
    );
  });

  it("replays nothing when the map cannot be read or is not a map", async () => {
    const replay = vi.fn(() => Promise.resolve(agreeing()));
    const unread = await verify({ readMap: () => null, replay });
    expect(unread).toMatchObject({ code: 1, out: "" });
    expect(unread.err).toBe(`COMMAND_FAILED: ${NOT_READ_LINE}\nNext:\n  warden help selfplay\n`);
    const forged = JSON.parse(MAP_TEXT) as TechniqueMap;
    (forged.techniques.find((t) => t.variants > 0) as { band: string }).band = "0%";
    const notMap = await verify({ readMap: () => JSON.stringify(forged), replay });
    expect(notMap).toMatchObject({ code: 1, out: "" });
    expect(notMap.err).toBe(`COMMAND_FAILED: ${NOT_A_MAP_LINE}\nNext:\n  warden help selfplay\n`);
    expect(replay).not.toHaveBeenCalled();
  });

  it("runs with no config at all: nothing to load, nothing to call", async () => {
    const selfplay = vi.fn<CommandHandler>().mockResolvedValue({ kind: "exit", code: 0 });
    const paths = makeEstate();
    paths.configFile = `${paths.configFile}.absent`;
    const sink = new Writable({ write: (_c, _e, cb) => cb() });
    const code = await dispatch(["selfplay", "--verify"], {
      commands: { ...COMMANDS, selfplay },
      paths,
      env: {},
      log: createObsLogger({ level: "silent", destination: sink }),
      stdout: () => undefined,
      stderr: () => undefined,
    });
    expect(code).toBe(0);
    expect(selfplay.mock.calls[0]?.[0].config).toBeUndefined();
  });

  it("reproduces the checked-in map with the corpus this tree carries, end to end", async () => {
    const r = await verify({ replay: replayCorpus });
    expect(r.out).not.toContain("DISAGREES");
    expect(r.code).toBe(0);
  }, 120_000);
});
