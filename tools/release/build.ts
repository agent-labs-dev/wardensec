import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { RELEASE_ORIGIN } from "../../src/awslite/publication-origin.js";
import { requireFreshRegionalPrices } from "../../src/footprint/list-prices.js";
import { RELEASE_NAME } from "../../src/release/index.js";
import { PLATFORMS } from "../../src/release/text.js";
import { BENCH_FILE, containBenchBytes, runContainBench } from "../bench/contain.js";
import type { BenchSource } from "../bench/provenance.js";
import { runSwarmBench, SWARM_FILE, swarmBenchBytes } from "../bench/swarm.js";
import { BUNDLE_KEYS, buildLambda, RELEASED_BUNDLED_KEYS, ROOT } from "../build-lambda.js";
import { releaseListIssues } from "../check-ip-ranges.js";
import { buildLauncher, checkLauncher, LAUNCHER_FILE } from "../launcher.js";
import { prepare } from "./assemble.js";
import {
  assertBuildSource,
  LICENCE_SOURCE,
  PROFILE_FILE,
  profileArtifactInput,
  profileSources,
  SHIPPED_PROFILE,
  type VerifiedProfile,
  withProfileBundleSources,
} from "./build-profile.js";
import { ChartError, chartManifests, packChart } from "./chart-pack.js";
import { BUILDKIT_IMAGE, EMULATOR_IMAGE } from "./images.js";
import { KERNEL_FILE, linkKernel } from "./link.js";
import { type OciImage, readOciImage } from "./tar.js";
import { buildTree, missingFromTree, TreeError } from "./tree.js";
import { versionFaults } from "./version-parity.js";
import { WHERE_FILE, whereItLivesBytes } from "./where-it-lives.js";

const ADMIN_EMBERS_POLICY_PATH = "policies/admin-embers.json";
const ADMIN_EMBERS_FILE = "admin-embers.json";

// The vendor build, image part.

export { BUILDKIT_IMAGE, EMULATOR_IMAGE };

/** The builder this tool creates and removes; never the host's default builder. */
export const BUILDER = "wardensec-release";

export type Platform = (typeof PLATFORMS)[number];
export type Arch = "amd64" | "arm64";
export type Exec = (cmd: string, args: readonly string[], env: Record<string, string>) => void;

export class BuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BuildError";
  }
}

export interface ImageBuildInput {
  context: string;
  out: string;
  commit: string;
  sourceDateEpoch: number;
  release: string;
  hostArch: Arch;
  exec: Exec;
  /** The environment the docker calls' own is drawn from (`dockerEnv`); process.env when absent. */
  hostEnv?: Readonly<Record<string, string | undefined>>;
  verifySource?: () => void;
  artifactInput?: string;
  /** True only when the release workflow's `ci` job already ran the Dockerfile `test` stage on this exact commit. */
  testsVerifiedByCi?: boolean;
}

/** what `buildRelease` needs beyond the image build, for tools/release/tree.ts. */
export interface ReleaseBuildInput extends ImageBuildInput {
  /** The previous release's commit, or 40 zeros for the first release. */
  from: string;
  /** The website's installer and the SHA-256 the release tag pins it to. */
  installSh: string;
  installShSha256: string;
}

export interface BuiltFile {
  name: string;
  sha256: string;
  bytes: number;
}

export function imageFileName(p: Platform): string {
  return `image-${p.replace("/", "-")}.oci.tar`;
}

function check(i: ImageBuildInput): void {
  if (!Number.isSafeInteger(i.sourceDateEpoch) || i.sourceDateEpoch < 1) {
    throw new BuildError("SOURCE_DATE_EPOCH must be a positive integer (the commit's time)");
  }
  if (!/^[0-9a-f]{40}$/.test(i.commit)) throw new BuildError("commit must be 40 lowercase hex");
  if (!RELEASE_NAME.test(i.release))
    throw new BuildError("release must be a release name (vX.Y.Z or vX.Y.Z-alpha.N, -beta.N, -rc.N)");
  if (i.context === "" || i.out === "") throw new BuildError("context and out are required");
}

// ---- the image builds and what each one takes from the builder's cache ------------------------------------------
//
// One builder per job builds both platforms twice (slots a and b). Standalone builds run `--target test` uncached first
// and reuse deps and build across all four runtime builds; when the release tag workflow's `ci` job already ran `test`
// on the exact tagged commit, runtime build 1 runs uncached and builds 2 to 4 rebuild every stage except deps, build
// and test from that builder's cache (created under a fresh name and pruned before build 1). No build names a build
// context or imports a cache (checkBuildArgs), every docker call gets only `dockerEnv` (refused when any BUILDX_,
// BUILDKIT_ or EXPERIMENTAL_BUILDKIT_ variable is set), and the builder uses an empty configuration file this run
// writes. Deps, build and test run on the build platform; the check after the builds holds the layers copied from
// those stages equal in both platforms' layouts.

/** The stages build 1 makes, the suite in `test`, and builds 2 to 4 of the same builder take from its cache. */
export const CACHED_STAGES = ["deps", "build", "test"] as const;
/** Every stage except deps, build and test: every build rebuilds them uncached. A stage in neither list stops the build. */
export const REBUILT_STAGES = ["setup-build", "prod-deps", "setup-deps", "runtime"] as const;

export interface Stage {
  name: string;
  /** The image or stage the FROM line names. */
  base: string;
  /** The FROM line's --platform value, or "" when it has none. */
  platform: string;
  /** The stage's instructions after its FROM line, one logical line each. */
  lines: string[];
}

/**
 * A parser directive as BuildKit reads one: `# name=value` on the lines before anything else (leading blanks allowed).
 * The `//` form is the one BuildKit's frontend detection also takes `syntax=` from.
 */
const DIRECTIVE = /^(#|\/\/)\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$/;
/** The one directive taken: the frontend, pinned by digest (tools/dockerfile-frontend.test.ts holds the repository to it). */
const PINNED_SYNTAX = /@sha256:[0-9a-f]{64}$/;

/** Refuse every parser directive but a `# syntax=` pinned by digest; `lines` are the file's lines. */
function checkDirectives(lines: readonly string[]): void {
  for (const [k, raw] of lines.entries()) {
    // BuildKit ends the directives at the first line that is not one; this stops there too, and refuses even a
    // `name=value` comment BuildKit would read as a comment because it does not know the name.
    const m = DIRECTIVE.exec(raw.trimStart());
    if (m === null) return;
    const [, mark, name, value] = m as unknown as [string, string, string, string];
    if (mark === "#" && name.toLowerCase() === "syntax" && PINNED_SYNTAX.test(value)) continue;
    throw new BuildError(
      `Dockerfile line ${k + 1}: the parser directive ${raw.trim()} is refused: only a # syntax= line pinned by ` +
        "digest is taken, so the release build parses the file as BuildKit does",
    );
  }
}

/** A line BuildKit continues: it ends in the escape character, which no directive here changes, then blanks. */
const CONTINUED = /\\[ \t]*$/;
const isComment = (raw: string): boolean => raw.trimStart().startsWith("#");

/**
 * The Dockerfile's instructions, one logical line each, joined as BuildKit joins them: a line ending in `\` goes on
 * with the next line that is neither a comment nor blank (BuildKit skips both inside a continuation), appended as it
 * stands, with nothing put between. Comments and blank lines outside a continuation are dropped, and only ARG may come
 * before the first FROM.
 */
function logicalLines(text: string): string[] {
  const lines = text
    .replace(/^\uFEFF/, "")
    .split("\n")
    .map((l) => l.replace(/\r$/, ""));
  checkDirectives(lines);
  const out: string[] = [];
  for (let k = 0; k < lines.length; k++) {
    const first = (lines[k] as string).trimStart();
    if (first === "" || isComment(first)) continue;
    let line = first;
    let open = CONTINUED.test(line);
    if (open) line = line.replace(CONTINUED, "");
    while (open && k + 1 < lines.length) {
      const raw = lines[++k] as string;
      if (raw.trim() === "" || isComment(raw)) continue;
      open = CONTINUED.test(raw);
      line += open ? raw.replace(CONTINUED, "") : raw;
    }
    out.push(line.trim());
  }
  const from = out.findIndex((l) => /^FROM(\s|$)/i.test(l));
  for (const l of out.slice(0, from === -1 ? out.length : from))
    if (!/^ARG(\s|$)/i.test(l)) throw new BuildError(`Dockerfile: only ARG may come before the first FROM: ${l}`);
  return out;
}

/** Every stage of the Dockerfile, in order. Every stage must be named, once, so that a filter can name it. */
export function dockerfileStages(text: string): Stage[] {
  const stages: Stage[] = [];
  for (const line of logicalLines(text)) {
    const words = line.split(/\s+/);
    if ((words[0] as string).toUpperCase() !== "FROM") {
      stages.at(-1)?.lines.push(line);
      continue;
    }
    let k = 1;
    let platform = "";
    for (; k < words.length && (words[k] as string).startsWith("--"); k++) {
      const w = words[k] as string;
      if (w.startsWith("--platform=")) platform = w.slice("--platform=".length);
    }
    const base = words[k];
    const as = words[k + 1];
    const name = words[k + 2];
    if (base === undefined || as?.toUpperCase() !== "AS" || name === undefined || words.length !== k + 3)
      throw new BuildError(`Dockerfile: every stage must be named (FROM <image> AS <name>): ${line}`);
    const lower = name.toLowerCase();
    if (stages.some((s) => s.name === lower)) throw new BuildError(`Dockerfile: the stage ${lower} is named twice`);
    stages.push({ name: lower, base, platform, lines: [] });
  }
  return stages;
}

/**
 * The --no-cache-filter of builds 2 to 4: every stage except deps, build and test, in the Dockerfile's order. Refused
 * when one of those three or the runtime stage is missing, or when a stage exists that neither list classifies, so a
 * stage added later is never taken from the cache by default.
 */
export function noCacheFilter(stages: readonly Stage[]): string[] {
  const names = stages.map((s) => s.name);
  for (const s of [...CACHED_STAGES, "runtime"])
    if (!names.includes(s)) throw new BuildError(`Dockerfile: no ${s} stage; the build order depends on it`);
  const known: readonly string[] = [...CACHED_STAGES, ...REBUILT_STAGES];
  const unknown = names.filter((n) => !known.includes(n));
  if (unknown.length > 0)
    throw new BuildError(
      `Dockerfile: the stage ${unknown.join(", ")} is neither cached nor rebuilt; classify it in tools/release/build.ts`,
    );
  // Build 1's one suite run covers the second platform's image only because deps, build and test run on the build
  // platform: then builds 3 and 4 take the same stages from the cache, and the layers the runtime stage copies from them
  // are the ones the suite ran against.
  for (const n of CACHED_STAGES) {
    const stage = stages.find((s) => s.name === n) as Stage;
    if (!onBuildPlatform(stages, stage))
      throw new BuildError(
        `Dockerfile: the ${n} stage no longer runs on the build platform (FROM --platform=$BUILDPLATFORM, or built on a ` +
          "stage that does): the one suite run of build 1 would not cover the second platform's image",
      );
  }
  return names.filter((n) => !(CACHED_STAGES as readonly string[]).includes(n));
}

/**
 * Refuse a build that names an extra build context or imports a cache. A named context stands in for the stage or base
 * image of the same name (`--build-context test=<dir>` replaces the test stage and runs no suite; one named like a
 * base image replaces it), and an imported cache could hand builds 2 to 4 stages this builder never ran.
 */
export function checkBuildArgs(args: readonly string[]): void {
  for (const a of args) {
    if (a === "--build-context" || a.startsWith("--build-context="))
      throw new BuildError("an image build takes no named build context: one can stand in for a stage or a base image");
    if (a === "--cache-from" || a.startsWith("--cache-from="))
      throw new BuildError(
        "an image build imports no cache: builds 2 to 4 take only what build 1 made in this builder",
      );
  }
}

/** What docker needs to find its daemon, its home and the path: the only variables a docker call of this build sees. */
export const DOCKER_ENV = ["PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"] as const;
/** Variables buildx and BuildKit read that change a build: their presence stops the build before it starts. */
export const REFUSED_ENV_PREFIXES = ["BUILDX_", "BUILDKIT_", "EXPERIMENTAL_BUILDKIT_"] as const;

/**
 * The environment of every docker call of the release build: `DOCKER_ENV` taken from `host`, and SOURCE_DATE_EPOCH.
 * Refused, naming each, when `host` sets a variable with a prefix in `REFUSED_ENV_PREFIXES`: on the installed buildx
 * one sets an experimental source policy that can rewrite any source the build names, the digest-pinned base images
 * included, and one moves the buildx configuration directory.
 */
export function dockerEnv(
  host: Readonly<Record<string, string | undefined>>,
  sourceDateEpoch: number,
): Record<string, string> {
  const refused = Object.keys(host)
    .filter((k) => REFUSED_ENV_PREFIXES.some((p) => k.toUpperCase().startsWith(p)))
    .sort();
  if (refused.length > 0)
    throw new BuildError(
      `the environment sets ${refused.join(", ")}: buildx and BuildKit read these, and the release build takes none; unset them`,
    );
  const env: Record<string, string> = {};
  for (const k of DOCKER_ENV) {
    const v = host[k];
    if (v !== undefined) env[k] = v;
  }
  env.SOURCE_DATE_EPOCH = String(sourceDateEpoch);
  return env;
}

/** `buildx create` of a builder on the pinned BuildKit, given the configuration file `config` and no other. */
export function createArgs(config: string, name: string = BUILDER): string[] {
  return [
    "buildx",
    "create",
    "--name",
    name,
    "--driver",
    "docker-container",
    "--driver-opt",
    `image=${BUILDKIT_IMAGE}`,
    "--buildkitd-config",
    config,
    // Started here: buildx refuses to prune a builder that has never run ("driver not running").
    "--bootstrap",
  ];
}

/** Build the `test` stage uncached once for standalone builds that were not gated by the workflow's `ci` job. */
function testBuildArgs(i: ImageBuildInput): string[] {
  const args = [
    "buildx",
    "build",
    "--builder",
    BUILDER,
    "--target",
    "test",
    "--no-cache",
    "--provenance=false",
    "--sbom=false",
    "--build-arg",
    "TEST_PART=all",
    "--build-arg",
    `SOURCE_DATE_EPOCH=${i.sourceDateEpoch}`,
    "--output",
    "type=cacheonly",
    i.context,
  ];
  checkBuildArgs(args);
  return args;
}

/** Build n of 1 to 4: build 1 uncached when tests ran in CI, else all 4 reuse deps and build from the test stage. */
function buildArgs(i: ImageBuildInput, p: Platform, dest: string, filter: readonly string[] | null): string[] {
  const args = [
    "buildx",
    "build",
    "--builder",
    BUILDER,
    "--platform",
    p,
    "--target",
    "runtime",
    ...(filter === null ? ["--no-cache"] : ["--no-cache-filter", filter.join(",")]),
    "--provenance=false",
    "--sbom=false",
    "--build-arg",
    `GIT_SHA=${i.commit}`,
    "--build-arg",
    `SOURCE_DATE_EPOCH=${i.sourceDateEpoch}`,
    "--build-arg",
    `RELEASE=${i.release}`,
    ...(i.artifactInput === undefined ? [] : ["--build-arg", `WD_BUILD_PROFILE=${i.artifactInput}`]),
    "--output",
    `type=oci,dest=${dest},tar=true,rewrite-timestamp=true`,
    i.context,
  ];
  checkBuildArgs(args);
  return args;
}

/** A stage that runs on the build platform: named so on its FROM line, or built on one that does and naming none. */
function onBuildPlatform(stages: readonly Stage[], s: Stage): boolean {
  if (/^\$\{?BUILDPLATFORM\}?$/.test(s.platform)) return true;
  if (s.platform !== "") return false;
  const parent = stages.find((t) => t.name === s.base.toLowerCase());
  return parent !== undefined && stages.indexOf(parent) < stages.indexOf(s) && onBuildPlatform(stages, parent);
}

/**
 * The runtime layers that come from build-platform stages (the compiled dist, setup-dist and the files beside them),
 * as BuildKit records them in the image's history: `COPY <src> <dest> # buildkit`. These layers carry what the one
 * suite run tested; they must be in the image of each platform with the same digest.
 */
export function platformNeutralCopies(stages: readonly Stage[]): string[] {
  const runtime = stages.find((s) => s.name === "runtime");
  if (runtime === undefined) throw new BuildError("Dockerfile: no runtime stage");
  const out: string[] = [];
  for (const line of runtime.lines) {
    const words = line.split(/\s+/);
    if ((words[0] as string).toUpperCase() !== "COPY") continue;
    const from = words.find((w) => w.startsWith("--from="))?.slice("--from=".length);
    const stage = stages.find((s) => s.name === from?.toLowerCase());
    if (stage === undefined || !onBuildPlatform(stages, stage)) continue;
    out.push(`${["COPY", ...words.slice(1).filter((w) => !w.startsWith("--from="))].join(" ")} # buildkit`);
  }
  for (const [must, why] of REQUIRED_COPIES)
    if (!out.includes(must)) throw new BuildError(`Dockerfile: the runtime stage no longer copies ${must}: ${why}`);
  return out;
}

/** The copies from build-platform stages the runtime stage must make, and what goes wrong without each. */
const REQUIRED_COPIES: readonly (readonly [string, string])[] = [
  ["COPY /app/dist ./dist # buildkit", "the image would not carry the code the suite tested"],
  ["COPY /app/setup-dist/ /opt/wardensec/ # buildkit", "the image would not carry the setup tree"],
];

/** Each named layer's digest in a single-platform layout, found through the image config's history. */
function layersByHistory(layout: Buffer, what: string, names: readonly string[]): Map<string, string> {
  let image: OciImage;
  try {
    image = readOciImage(layout);
  } catch (e) {
    throw new BuildError(`${what}: ${e instanceof Error ? e.message : "not an OCI layout"}`);
  }
  const config = JSON.parse(image.blob(image.config).toString("utf8")) as {
    history?: { created_by?: string; empty_layer?: boolean }[];
  };
  const made = (config.history ?? []).filter((h) => h.empty_layer !== true);
  if (made.length !== image.layers.length)
    throw new BuildError(`${what}: the history names ${made.length} layers and the manifest ${image.layers.length}`);
  const got = new Map<string, string>();
  for (const n of names) {
    const at = made.flatMap((h, k) => (h.created_by === n ? [k] : []));
    if (at.length !== 1) throw new BuildError(`${what}: ${at.length} layers made by ${n}`);
    got.set(n, (image.layers[at[0] as number] as { digest: string }).digest);
  }
  return got;
}

/**
 * After the four runtime builds: the layers the build-platform stages made are equal in both platforms' layouts, so the one
 * suite run of this builder tested what both images carry. Throws, naming the layer, when they differ.
 */
export function checkPlatformNeutralLayers(
  stages: readonly Stage[],
  layouts: readonly { p: Platform; bytes: Buffer }[],
): void {
  const names = platformNeutralCopies(stages);
  const [first, ...rest] = layouts.map(({ p, bytes }) => ({
    p,
    layers: layersByHistory(bytes, p, names),
  }));
  if (first === undefined) throw new BuildError("no image layout to check");
  for (const o of rest)
    for (const n of names)
      if (o.layers.get(n) !== first.layers.get(n))
        throw new BuildError(
          `${o.p}: the layer made by ${n} is ${o.layers.get(n)}, ${first.p}'s is ${first.layers.get(n)}: the suite ran ` +
            `against ${first.p}'s only`,
        );
}

/** The offset of the first byte at which two buffers differ, or -1 when they are equal. */
export function firstDifference(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let k = 0; k < n; k++) if (a[k] !== b[k]) return k;
  return a.length === b.length ? -1 : n;
}

/**
 * Build both platforms twice in one builder this run creates and prunes, keeping each platform's layout only when its
 * two builds are byte-identical. Standalone runs build `--target test` uncached first and reuse deps and build across
 * all four runtime builds; when CI already ran `test`, runtime build 1 runs uncached and builds 2 to 4 reuse deps and build.
 */
export function buildImages(i: ImageBuildInput): BuiltFile[] {
  check(i);
  const dockerfile = join(i.context, "Dockerfile");
  if (!existsSync(dockerfile)) throw new BuildError(`${dockerfile}: no Dockerfile`);
  const stages = dockerfileStages(readFileSync(dockerfile, "utf8"));
  const filter = noCacheFilter(stages);
  platformNeutralCopies(stages);
  const env = dockerEnv(i.hostEnv ?? process.env, i.sourceDateEpoch);
  // Every scratch directory of this run is made here and removed when the run ends, however it ends.
  const scratch: string[] = [];
  const scratchDir = (prefix: string): string => {
    const dir = mkdtempSync(join(tmpdir(), prefix));
    scratch.push(dir);
    return dir;
  };
  // The builder's configuration, written here for this run and empty: BuildKit's defaults, and no default file from
  // the buildx configuration directory (`buildkitd.default.toml`), which buildx reads when it is given none.
  const config = scratchDir("wd-buildkitd-");
  writeFileSync(join(config, "buildkitd.toml"), "");
  try {
    i.exec("docker", createArgs(join(config, "buildkitd.toml")), env);
  } catch (e) {
    for (const d of scratch) rmSync(d, { recursive: true, force: true });
    // buildx refuses a name it already holds; a builder this run did not create is never used, and never removed.
    throw new BuildError(
      `could not create the builder ${BUILDER} (${e instanceof Error ? e.message : "failed"}): if one of that name is ` +
        `left from an earlier run, remove it with \`docker buildx rm ${BUILDER}\`; this build uses only a builder it creates`,
    );
  }
  try {
    // A builder's state outlives it: `buildx rm --keep-state`, or a container removed without buildx, leaves the volume,
    // and a builder created again under the same name boots on it with the old cache. Pruned before build 1, so builds
    // 2 to 4 can take from the cache only what build 1 made.
    i.exec("docker", ["buildx", "prune", "--builder", BUILDER, "--all", "--force"], env);
    for (const p of PLATFORMS) {
      const arch = p.slice("linux/".length);
      if (arch !== i.hostArch)
        i.exec("docker", ["run", "--rm", "--privileged", EMULATOR_IMAGE, "--install", arch], env);
    }
    const kept: { p: Platform; file: string; bytes: Buffer }[] = [];
    let n = 0;
    if (i.testsVerifiedByCi !== true) {
      i.verifySource?.();
      try {
        i.exec("docker", testBuildArgs(i), env);
      } finally {
        i.verifySource?.();
      }
      n = 1;
    }
    for (const p of PLATFORMS) {
      const layouts: Buffer[] = [];
      let first = "";
      for (const slot of ["a", "b"]) {
        const dir = scratchDir(`wd-image-${slot}-`);
        const dest = join(dir, imageFileName(p));
        i.verifySource?.();
        try {
          i.exec("docker", buildArgs(i, p, dest, n++ === 0 ? null : filter), env);
        } finally {
          i.verifySource?.();
        }
        if (!existsSync(dest)) throw new BuildError(`${p}: build ${slot} wrote no OCI layout`);
        layouts.push(readFileSync(dest));
        if (first === "") first = dest;
      }
      const at = firstDifference(layouts[0] as Buffer, layouts[1] as Buffer);
      if (at !== -1) throw new BuildError(`${p}: image is not reproducible: the two builds differ at byte ${at}`);
      kept.push({ p, file: first, bytes: layouts[0] as Buffer });
    }
    checkPlatformNeutralLayers(stages, kept);
    mkdirSync(i.out, { recursive: true });
    return kept.map(({ p, file, bytes }) => {
      const name = imageFileName(p);
      copyFileSync(file, join(i.out, name));
      return {
        name,
        sha256: createHash("sha256").update(bytes).digest("hex"),
        bytes: bytes.length,
      };
    });
  } finally {
    for (const d of scratch) rmSync(d, { recursive: true, force: true });
    i.exec("docker", ["buildx", "rm", BUILDER], env);
  }
}

/** The trust path's zips, built without a bundler since, and authority-kernel.js, linked by tools/release/link.ts. */
export async function buildBundles(out: string, root = ROOT): Promise<BuiltFile[]> {
  mkdirSync(out, { recursive: true });
  const kept: BuiltFile[] = [];
  // and the bundled functions a release carries (tools/build-lambda.ts RELEASED_BUNDLED_ENTRIES), off the trust path,
  // under the same two-build rule.
  for (const key of [...BUNDLE_KEYS, ...RELEASED_BUNDLED_KEYS]) {
    const a = await buildLambda(key, { root });
    const b = await buildLambda(key, { root });
    const at = firstDifference(a.archive, b.archive);
    if (at !== -1)
      throw new BuildError(`${a.zipName}: bundle is not reproducible: the two builds differ at byte ${at}`);
    writeFileSync(join(out, a.zipName), a.archive);
    kept.push({ name: a.zipName, sha256: a.sha256, bytes: a.archive.length });
  }
  // the kernel as one file, linked in-repo (tools/release/link.ts), under the same two-build rule.
  const k1 = Buffer.from(linkKernel(root).text, "utf8");
  const k2 = Buffer.from(linkKernel(root).text, "utf8");
  const at = firstDifference(k1, k2);
  if (at !== -1) throw new BuildError(`${KERNEL_FILE}: link is not reproducible: the two links differ at byte ${at}`);
  writeFileSync(join(out, KERNEL_FILE), k1);
  kept.push({
    name: KERNEL_FILE,
    sha256: createHash("sha256").update(k1).digest("hex"),
    bytes: k1.length,
  });
  return kept;
}

/** The product chart the release packs. */
export const CHART_DIR = join(ROOT, "charts", "wardensec");

/** Run `make` twice and keep the bytes only when both runs agree, the rule every release file keeps. */
function twice(name: string, make: () => Buffer): Buffer {
  const [a, b] = [make(), make()];
  const at = firstDifference(a, b);
  if (at !== -1) throw new BuildError(`${name}: build is not reproducible: the two builds differ at byte ${at}`);
  return a;
}

const built = (name: string, b: Buffer): BuiltFile => ({
  name,
  sha256: createHash("sha256").update(b).digest("hex"),
  bytes: b.length,
});

/**
 * the shipped launcher (tools/launcher.ts: the template with the generated run line and the one sshsig_ok source),
 * built twice, checked, and written as the release file `warden`, mode 0755.
 */
export function buildLauncherFile(out: string, root = ROOT, origin?: string): BuiltFile {
  const b = twice(LAUNCHER_FILE, () => {
    const launcher = buildLauncher(root);
    const base = /^WD_BASE=.*$/gm;
    if (launcher.match(base)?.length !== 1) throw new BuildError("Expected one launcher release origin");
    return Buffer.from(
      launcher.replace(base, () => `WD_BASE=${origin ?? RELEASE_ORIGIN}`),
      "utf8",
    );
  });
  try {
    checkLauncher(b.toString("utf8"), root);
  } catch (e) {
    throw new BuildError(`${LAUNCHER_FILE}: ${e instanceof Error ? e.message : "check failed"}`);
  }
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, LAUNCHER_FILE), b, { mode: 0o755 });
  return built(LAUNCHER_FILE, b);
}

/** the chart archive (chart-pack.ts), packed twice from the product chart. */
export function buildChart(out: string, sourceDateEpoch: number, dir = CHART_DIR, installImage = false): BuiltFile {
  let name = "";
  const tgz = twice("chart", () => {
    const p = packChart(dir, sourceDateEpoch, installImage);
    name = p.name;
    return p.tgz;
  });
  if (chartManifests(tgz).length === 0) throw new BuildError(`${name}: the chart carries no manifest`);
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, name), tgz);
  return built(name, tgz);
}

/** where-it-lives.json (tools/release/where-it-lives.ts), built twice and kept only when both agree. */
export function buildWhereItLives(out: string): BuiltFile {
  const b = twice(WHERE_FILE, () => whereItLivesBytes());
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, WHERE_FILE), b);
  return built(WHERE_FILE, b);
}

/** admin-embers.json, the embers tree's least-privilege policy, as the source tree holds it. */
export function buildAdminEmbers(out: string, root = ROOT): BuiltFile {
  const b = readFileSync(join(root, ADMIN_EMBERS_POLICY_PATH));
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, ADMIN_EMBERS_FILE), b);
  return built(ADMIN_EMBERS_FILE, b);
}

/** contain-bench.json (tools/bench/contain.ts), run twice from its seed and kept only when both agree. */
export async function buildContainBench(out: string, source?: BenchSource): Promise<BuiltFile> {
  const a = containBenchBytes(await runContainBench(source === undefined ? {} : { source }));
  const b = containBenchBytes(await runContainBench(source === undefined ? {} : { source }));
  const at = firstDifference(a, b);
  if (at !== -1) throw new BuildError(`${BENCH_FILE}: build is not reproducible: the two builds differ at byte ${at}`);
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, BENCH_FILE), a);
  return built(BENCH_FILE, a);
}

/** swarm-bench.json (tools/bench/swarm.ts, a simulation), run twice from its seed and kept only when both agree. */
export async function buildSwarmBench(out: string, source?: BenchSource): Promise<BuiltFile> {
  const a = swarmBenchBytes(await runSwarmBench(source === undefined ? {} : { source }));
  const b = swarmBenchBytes(await runSwarmBench(source === undefined ? {} : { source }));
  const at = firstDifference(a, b);
  if (at !== -1) throw new BuildError(`${SWARM_FILE}: build is not reproducible: the two builds differ at byte ${at}`);
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, SWARM_FILE), a);
  return built(SWARM_FILE, a);
}

/**
 * Every file this build makes: the images, the bundles, the launcher, the chart, Where it lives, the embers policy,
 * the contain benchmark, and (tools/release/tree.ts) every other launch release file, so the tree is whole for
 * `assemble.ts prepare` and `digest-set`.
 */
export async function buildRelease(i: ReleaseBuildInput, root = ROOT, profile?: VerifiedProfile): Promise<BuiltFile[]> {
  const verifySource = () => assertBuildSource(root, i.commit, i.out);
  verifySource();
  const sources = profile === undefined ? undefined : profileSources(profile, root);
  const images = buildImages({
    ...i,
    verifySource,
    artifactInput: sources === undefined ? undefined : profileArtifactInput(sources, root),
  });
  const lists = releaseListIssues(root);
  if (lists.length > 0) throw new BuildError(`the verifier's address lists: ${lists.join("; ")}`);
  const bundles =
    sources === undefined
      ? await buildBundles(i.out, root)
      : await withProfileBundleSources(root, sources, (bundleRoot) => buildBundles(i.out, bundleRoot));
  const gateZip = bundles.find((f) => f.name === "wardensec-gate.zip");
  if (gateZip === undefined) throw new BuildError("the release is missing the gate ZIP");
  const chart = buildChart(i.out, i.sourceDateEpoch, join(root, "charts", "wardensec"), true);
  prepare(i.out, { sourceDateEpoch: i.sourceDateEpoch });
  const files = [
    ...images,
    ...bundles,
    buildLauncherFile(i.out, root, profile?.origin),
    built(chart.name, readFileSync(join(i.out, chart.name))),
    buildWhereItLives(i.out),
    buildAdminEmbers(i.out, root),
    await buildContainBench(i.out, i),
    await buildSwarmBench(i.out, i),
  ];
  files.push(
    ...buildTree({
      root,
      out: i.out,
      release: i.release,
      commit: i.commit,
      sourceDateEpoch: i.sourceDateEpoch,
      from: i.from,
      installSh: i.installSh,
      installShSha256: i.installShSha256,
      gateZipSha256: gateZip.sha256,
      ...(profile === undefined || sources === undefined
        ? {}
        : {
            artifactIdentity: {
              root: profile.root,
              licence: sources[LICENCE_SOURCE] as string,
              origin: profile.origin,
            },
          }),
      hubArchives: Object.fromEntries(bundles.map(({ name, sha256 }) => [name, sha256])),
    }),
  );
  const profileBytes = profile?.bytes ?? SHIPPED_PROFILE;
  writeFileSync(join(i.out, PROFILE_FILE), profileBytes);
  files.push(built(PROFILE_FILE, profileBytes));
  verifySource();
  const version = /^warden-(.+)\.tgz$/.exec(chart.name)?.[1] as string;
  const missing = missingFromTree(i.out, version);
  if (missing.length > 0) throw new BuildError(`the tree is short of: ${missing.join(", ")}`);
  return files;
}

/** Only bounded, non-interactive reads. Never relay helper stderr (or its credentials). */
export function readProofCommand(
  cmd: "git" | "/usr/local/bin/gh",
  args: readonly string[],
  env: Record<string, string>,
  cwd?: string,
): Buffer {
  const r = spawnSync(cmd, args, {
    cwd,
    env,
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 30000,
    maxBuffer: 4 * 1024 * 1024,
  });
  if (r.status !== 0 || r.error) throw new BuildError("Rehearsal CI proof read failed");
  return r.stdout;
}

/** Run without a shell, with the environment supplied by the caller. */
export function spawnExec(
  cmd: string,
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
  options?: { cwd: string; capture: boolean; input?: string },
): string {
  const r = spawnSync(cmd, args, {
    stdio:
      options === undefined
        ? "inherit"
        : [options.input === undefined ? "ignore" : "pipe", options.capture ? "pipe" : 2, 2],
    input: options?.input,
    cwd: options?.cwd,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    env: { ...env },
  });
  if (r.status !== 0 || r.error !== undefined) {
    const detail = r.error ? `: ${r.error.message}` : "";
    throw new BuildError(`${cmd} ${args.slice(0, 2).join(" ")} exited ${String(r.status)}${detail}`);
  }
  return r.stdout ?? "";
}

function hostArch(a: string): Arch {
  if (a === "arm64") return "arm64";
  if (a === "x64") return "amd64";
  throw new BuildError(`host architecture ${a} builds neither platform natively`);
}

function flag(argv: string[], name: string): string {
  const k = argv.indexOf(name);
  const v = k === -1 ? undefined : argv[k + 1];
  if (v === undefined) throw new BuildError(`${name} is required`);
  return v;
}

export interface MainOptions {
  env?: Readonly<Record<string, string | undefined>>;
  exec?: Exec;
  runRelease?: typeof buildRelease;
  rigTestsVerified?: boolean;
}

export function checkTestedInCi(
  release: string,
  commit: string,
  env: Readonly<Record<string, string | undefined>>,
  profile?: VerifiedProfile,
): void {
  if (profile !== undefined) {
    throw new BuildError("--tested-in-ci is refused with a build profile");
  }
  if (
    env.GITHUB_ACTIONS !== "true" ||
    env.GITHUB_WORKFLOW !== "wardensec-release-build" ||
    env.GITHUB_EVENT_NAME !== "push" ||
    env.GITHUB_REF !== `refs/tags/${release}` ||
    env.GITHUB_SHA !== commit
  ) {
    throw new BuildError(
      `--tested-in-ci is refused outside wardensec-release-build push on refs/tags/${release} at ${commit}`,
    );
  }
}

function proofPath(
  argv: string[],
  env: Readonly<Record<string, string | undefined>>,
  mixed: boolean,
): string | undefined {
  if (argv.some((a) => a.split("=")[0] === "--tests-verified-by-ci"))
    throw new BuildError("Unknown option --tests-verified-by-ci");
  const option = "--rehearsal-ci-proof";
  // Signers and archive paths are fixed relative to the proof. Refuse attempts to override either.
  if (!argv.some((a) => a.startsWith("--rehearsal-"))) return undefined;
  if (mixed || env.GITHUB_ACTIONS === "true" || env.GITHUB_RUN_ID || env.GITHUB_WORKFLOW)
    throw new BuildError("Rehearsal proof requires a local production build");
  const allowed = new Set([
    "--out",
    "--commit",
    "--release",
    "--source-date-epoch",
    "--from",
    "--install-sh",
    "--install-sha256",
    option,
  ]);
  for (let i = 0; i < argv.length; i += 2) {
    const value = argv[i + 1];
    if (!allowed.delete(argv[i] as string) || !value?.trim() || value.startsWith("-"))
      throw new BuildError("Expected distinct valued rehearsal build options");
  }
  return resolve(flag(argv, option));
}

export async function main(
  argv: string[],
  write: (s: string) => void,
  profile?: VerifiedProfile,
  options?: MainOptions,
): Promise<number> {
  try {
    const env = options?.env ?? process.env;
    const sde = argv.includes("--source-date-epoch") ? flag(argv, "--source-date-epoch") : env.SOURCE_DATE_EPOCH;
    const from = flag(argv, "--from");
    const installSh = resolve(flag(argv, "--install-sh"));
    const installShSha256 = flag(argv, "--install-sha256");
    const out = resolve(flag(argv, "--out"));
    const commit = flag(argv, "--commit");
    const release = flag(argv, "--release");
    const testedInCi = argv.includes("--tested-in-ci");
    const proof = proofPath(argv, env, testedInCi || profile !== undefined || options?.rigTestsVerified === true);
    if (testedInCi) checkTestedInCi(release, commit, env, profile);
    if (options?.rigTestsVerified === true && profile === undefined) {
      throw new BuildError("rig CI proof requires a build profile");
    }
    if (sde !== undefined && (!/^[0-9]{1,12}$/.test(sde) || Number(sde) < 1)) {
      throw new BuildError("SOURCE_DATE_EPOCH must be a positive integer (the commit's time)");
    }
    const sourceDateEpoch = sde === undefined ? undefined : Number(sde);
    try {
      requireFreshRegionalPrices(sourceDateEpoch === undefined ? new Date() : new Date(sourceDateEpoch * 1000));
    } catch (error) {
      throw new BuildError(error instanceof Error ? error.message : "Regional price validation failed");
    }
    if (sourceDateEpoch === undefined) throw new BuildError("--source-date-epoch is required");
    // A profile cut names a scratch release; only the production build must carry its own version everywhere.
    if (profile === undefined && options?.runRelease === undefined) {
      const faults = versionFaults(release, ROOT);
      if (faults.length > 0) throw new BuildError(`version parity: ${faults.join("; ")}`);
    }
    if (proof !== undefined) throw new BuildError("Rehearsal proof is unavailable in the public build");
    const run = options?.runRelease ?? buildRelease;
    const files = await run(
      {
        from,
        installSh,
        installShSha256,
        context: fileURLToPath(new URL("../..", import.meta.url)),
        out,
        commit,
        sourceDateEpoch,
        release,
        hostArch: hostArch(process.arch),
        exec: options?.exec ?? spawnExec,
        ...(options?.env === undefined ? {} : { hostEnv: options.env }),
        ...(testedInCi || options?.rigTestsVerified === true ? { testsVerifiedByCi: true } : {}),
      },
      ROOT,
      profile,
    );
    for (const f of files) write(`${f.name} sha256:${f.sha256} ${f.bytes}\n`);
    return 0;
  } catch (e) {
    write(
      `build: ${e instanceof BuildError || e instanceof ChartError || e instanceof TreeError ? e.message : "failed"}\n`,
    );
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main(process.argv.slice(2), (s) => process.stdout.write(s)).then((code) => {
    process.exitCode = code;
  });
}
