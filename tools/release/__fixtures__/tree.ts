import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { BASELINE_FILES, PROFILE_FILE, releaseFileNames } from "../../../src/release/files.js";
import { BUILT_IN_ROOT_SHA256 } from "../../../src/release/root-pin.js";
import { DEFAULT_LIMITS } from "../../../src/verifier/judge/limits.js";
import { prepare } from "../assemble.js";
import { packChart } from "../chart-pack.js";
import { BASELINE_FILE } from "../contain-ratchet.js";
import { SHIPPED_PROFILE } from "../profile-receipt.js";
import { SHAPES, STANDING_TEMPLATES_FILE, SWARM_FILE } from "../swarm-gate.js";
import expected from "../swarm-targets.json" with { type: "json" };
import { dpkg, dpkgCopyright, ociTar } from "./oci.js";

// A contain benchmark that passes the pinned baseline: the baseline's own figures, no promise broken. `salt` keeps two
// fixture releases different.
export function passingBench(salt: string): Buffer {
  const base = JSON.parse(readFileSync(BASELINE_FILE, "utf8")) as {
    basis: string;
    p95: Record<string, number | null>;
  };
  const stat = (p95: number | null) => (p95 === null ? null : { n: 1, p50: p95, p95 });
  return Buffer.from(
    `${JSON.stringify({
      v: 1,
      basis: base.basis,
      note: salt,
      figures_s: {
        detection_lag: stat(base.p95.detection_lag ?? null),
        detect_to_plan: stat(base.p95.detect_to_plan ?? null),
        sign_to_now_tranche: stat(base.p95.sign_to_now_tranche ?? null),
      },
      sequential_aws_calls: stat(base.p95.sequential_aws_calls ?? null),
      promises: [],
    })}\n`,
  );
}

// The fixture release's standing-templates.json: one template, so the ceremony's steps load no template code.
export const FIXTURE_TEMPLATES = { templates: [{ id: "T0-fixture", version: 1, sha256: "0".repeat(64) }] };

// A swarm benchmark that passes the swarm gate: the release's own templates, every required target acted on per shape with
// every stage timed, nothing harmless. `salt` keeps two fixture releases different.
export function passingSwarm(salt: string): Buffer {
  const row = {
    side: "attack",
    stages_ms: { delivery: 1000, wake: 1000, judge: 1000, act: 1000, propagation: 1000 },
    first_move_to_denial_ms: 5000,
    first_matched_move_to_denial_ms: 5000,
  };
  const runs = SHAPES.map((shape) => ({
    shape,
    seed: 1,
    acted: expected[shape].acted.map((target) => ({ ...row, target })),
  }));
  return Buffer.from(
    `${JSON.stringify({
      v: 1,
      basis: "simulated",
      words: "SIMULATION: a fixture.",
      note: salt,
      release: null,
      verifier_sha256: null,
      templates: FIXTURE_TEMPLATES.templates,
      expected,
      limits: DEFAULT_LIMITS,
      runs,
      variants: [{ name: "young_install", limits: DEFAULT_LIMITS, runs: runs.map((r) => ({ ...r, acted: [] })) }],
    })}\n`,
  );
}

/** The fixture's body for a release file a gate reads, or null for the plain fixture text. */
export function gatedBody(name: string, salt: string): Buffer | null {
  if (name === "sbom.spdx.json")
    return Buffer.from(
      JSON.stringify({
        packages: [
          { name: "libc6", versionInfo: "2.36", licenseDeclared: "LicenseRef-Debian-test", SPDXID: "SPDXRef-deb-test" },
        ],
      }),
    );
  if (name === "contain-bench.json") return passingBench(salt);
  if (name === SWARM_FILE) return passingSwarm(salt);
  if (name === STANDING_TEMPLATES_FILE) return Buffer.from(JSON.stringify(FIXTURE_TEMPLATES));
  return null;
}

// A release tree as a builder leaves it, made without a container: every release file but the assembled ones, built
// deterministically from fixtures (the same shapes tools/release/two-builders.test.ts builds). The publish suite and
// `ceremony.sh --rehearse` use it; it is never a release. `salt` changes the plain files so two releases differ.

export const FIXTURE_SDE = 1_760_000_000;
// The product chart, as two-builders.test.ts packs it (replaced the fixture chart with charts/wardensec).
const CHART = fileURLToPath(new URL("../../../charts/wardensec", import.meta.url));
const TEMPLATE = 'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Queue:\n    Type: AWS::SQS::Queue\n';

export function skillFixture(release = "v0.1.0", root = BUILT_IN_ROOT_SHA256): string {
  return `sh install.sh --root-sha256=${root} --to=${release}\n`;
}

export function writeTree(
  dir: string,
  o: { salt?: string; sourceDelta?: string; baseline?: boolean; release?: string; rootSha256?: string } = {},
): string {
  mkdirSync(dir, { recursive: true });
  const chart = packChart(CHART, FIXTURE_SDE);
  for (const name of releaseFileNames(chart.version)) {
    if (name === "provenance.intoto.json" || name === "image-index.json") continue;
    // The advisory baseline is a release's all or none: `baseline: false` is a release built before one existed.
    if (o.baseline === false && BASELINE_FILES.includes(name)) continue;
    let body: Buffer = Buffer.from(`${o.salt ?? ""}${name}\n`);
    if (name === "warden-install.md") body = Buffer.from(skillFixture(o.release, o.rootSha256));
    if (name.endsWith(".yaml")) body = Buffer.from(TEMPLATE);
    body = gatedBody(name, o.salt ?? "") ?? body;
    if (name === chart.name) body = chart.tgz;
    if (name === "image-linux-amd64.oci.tar") body = ociTar([[dpkg("libc6", "2.36", "amd64"), dpkgCopyright("libc6")]]);
    if (name === "image-linux-arm64.oci.tar")
      body = ociTar([[dpkg("libc6", "2.36", "arm64"), dpkgCopyright("libc6")]], "arm64");
    writeFileSync(join(dir, name), body);
  }
  if (o.sourceDelta !== undefined) copyFileSync(o.sourceDelta, join(dir, "source-delta.txt"));
  writeFileSync(join(dir, PROFILE_FILE), SHIPPED_PROFILE);
  prepare(dir);
  return dir;
}

// tree.ts <dir> [--salt <text>] [--source-delta <file>]
if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const opt = (n: string) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
  const salt = opt("--salt");
  const sourceDelta = opt("--source-delta");
  const release = opt("--release");
  const rootSha256 = opt("--root-sha256");
  writeTree(resolve(argv[0] as string), {
    ...(release === undefined ? {} : { release }),
    ...(rootSha256 === undefined ? {} : { rootSha256 }),
    ...(salt === undefined ? {} : { salt }),
    ...(sourceDelta === undefined ? {} : { sourceDelta }),
  });
}
