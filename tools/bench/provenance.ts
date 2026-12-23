import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildSync } from "esbuild";
import { RELEASE_EVIDENCE } from "../../src/release/files.js";

export interface BenchSource {
  release: string;
  sourceDateEpoch: number;
}

export interface BenchProvenance {
  readonly release: string;
  readonly date: string;
  readonly date_basis: "simulation" | "release";
  readonly generator_file: string;
  readonly generator: string;
  readonly generator_sha256: string;
}

/** Without a release, identify the local source by content and date the simulation by its virtual clock. */
export function benchProvenance(source: URL, simulationMs: number, build?: BenchSource): BenchProvenance {
  const generator = `tools/bench/${basename(fileURLToPath(source))}`;
  const generator_sha256 = createHash("sha256").update(readFileSync(source)).digest("hex");
  return {
    release: build?.release ?? `standalone-${generator_sha256}`,
    date: new Date(build ? build.sourceDateEpoch * 1000 : simulationMs).toISOString().slice(0, 10),
    date_basis: build ? "release" : "simulation",
    generator_file: build ? RELEASE_EVIDENCE.file : generator,
    generator,
    generator_sha256,
  };
}

/** Reproduction arguments follow the output path, on a checkout of the signed commit with its pinned dependencies. */
export function replayArgs(args: string[]): { seed: number; source: BenchSource } | undefined {
  if (!args.length) return undefined;
  const [release, epoch, seed] = args;
  if (
    args.length !== 3 ||
    !release ||
    !/^v[0-9a-z.-]+$/.test(release) ||
    !epoch ||
    !/^[1-9][0-9]{0,11}$/.test(epoch) ||
    !seed ||
    !/^[0-9]{1,10}$/.test(seed)
  )
    throw new Error("Expected release, source date epoch and seed");
  return { seed: Number(seed), source: { release, sourceDateEpoch: Number(epoch) } };
}

/** Hash the local runtime import graph by source bytes, independent of checkout paths and emitted code.
 * Package inputs are pinned separately by the release lockfiles. */
export function swarmSourceDigest(entry: URL): string {
  const root = fileURLToPath(new URL("../../", entry));
  const { metafile } = buildSync({
    absWorkingDir: root,
    entryPoints: [fileURLToPath(entry)],
    bundle: true,
    write: false,
    platform: "node",
    format: "esm",
    packages: "external",
    metafile: true,
    preserveSymlinks: true,
  });
  const paths = Object.keys(metafile.inputs).sort();
  if (
    !paths.some((path) => path.startsWith("src/verifier/")) ||
    paths.some((path) => !path.startsWith("src/") && !path.startsWith("tools/"))
  )
    throw new Error("Unexpected swarm source inputs");
  const pairs = paths.map((path) => [
    path,
    createHash("sha256")
      .update(readFileSync(join(root, path)))
      .digest("hex"),
  ]);
  return createHash("sha256").update(JSON.stringify(pairs)).digest("hex");
}
