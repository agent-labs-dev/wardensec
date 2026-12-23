import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildCapabilities,
  CapabilitiesError,
  diffCapabilities,
  manifestJson,
  ROOT,
  readManifest,
} from "./capabilities/index.js";

// The capability manifest's command line.
export * from "./capabilities/index.js";

// ---- cli -------------------------------------------------------------------------------------------------------------

interface Args {
  root: string;
  release: string;
  out?: string;
  base?: string;
  check?: string;
  defend?: boolean;
}

const USAGE =
  "usage: capabilities --release <name> [--defend] [--out <file>] [--base <manifest.json>] [--check <manifest.json>] [--root <dir>]";

export function parseArgs(argv: readonly string[]): Args {
  const args: Args = { root: ROOT, release: "" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    const value = argv[i + 1];
    const take = (): string => {
      if (value === undefined) throw new CapabilitiesError(`${a} needs a value. ${USAGE}`);
      i++;
      return value;
    };
    if (a === "--root") args.root = take();
    else if (a === "--release") args.release = take();
    else if (a === "--out") args.out = take();
    else if (a === "--base") args.base = take();
    else if (a === "--check") args.check = take();
    else if (a === "--defend") args.defend = true;
    else throw new CapabilitiesError(`unknown argument ${a}. ${USAGE}`);
  }
  if (args.release === "") throw new CapabilitiesError(`--release is required. ${USAGE}`);
  return args;
}

export function main(argv: readonly string[], stdout: (s: string) => void): number {
  const args = parseArgs(argv);
  const root = resolve(args.root);
  const manifest = buildCapabilities({
    root,
    release: args.release,
    ...(args.defend === true ? { defend: true } : {}),
  });
  if (args.base !== undefined) {
    const diff = diffCapabilities(readManifest(resolve(root, args.base)), manifest);
    stdout(diff.length === 0 ? "no change to what Warden may do\n" : `${diff.join("\n")}\n`);
    return 0;
  }
  if (args.check !== undefined) {
    const path = resolve(root, args.check);
    const diff = diffCapabilities(readManifest(path), manifest);
    if (diff.length === 0 && readManifest(path).sha256 === manifest.sha256) {
      stdout(`${args.check}: current (${manifest.sha256})\n`);
      return 0;
    }
    stdout(`${args.check} is not what this tree builds (${manifest.sha256}):\n${diff.join("\n")}\n`);
    return 1;
  }
  if (args.out !== undefined) {
    writeFileSync(resolve(root, args.out), manifestJson(manifest), "utf8");
    stdout(`${args.out}: ${manifest.sha256}\n`);
    return 0;
  }
  stdout(manifestJson(manifest));
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
  } catch (e: unknown) {
    process.stderr.write(`capabilities: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  }
}
