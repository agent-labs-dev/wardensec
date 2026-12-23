import { createHash } from "node:crypto";
import { canonTemplate } from "./canon.js";

// The closed list of files a release carries. `release.txt`'s `file` lines must name exactly this set.

// These members travel inside the signed provenance. Installed readers require the existing flat file set.
export const RELEASE_EVIDENCE = {
  file: "provenance.intoto.json",
  generators: ["contain-bench.json", "swarm-bench.json"],
  measurements: ["install_minutes", "upgrade_minutes"],
} as const;

export const PROFILE_FILE = "build-profile.json";

export const CHART_TGZ = "warden-{chart}.tgz";

/** The install skill an agent follows, signed with the release, and where the checkout keeps it. */
export const INSTALL_SKILL_FILE = "warden-install.md";
export const INSTALL_SKILL_SOURCE = ".claude/skills/warden-install/SKILL.md";

/**
 * Portable SHA-256 verification for piped checksum lines on macOS (including macOS 26) and Linux.
 * Prefers `shasum -a 256 -c -` when `shasum` exists, and passes `-` explicitly to `sha256sum -c -`
 * so BSD `sha256sum` reads stdin instead of refusing a missing file operand.
 */
export const PORTABLE_SHA256_CHECK =
  "if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c -; else sha256sum -c -; fi";

export const INSTALL_AGE_FLOOR_HOURS = 72;

export const INSTALL_AGE_FLOOR_SENTENCE =
  "A release installs by default 72 hours after publication; to install during the 72-hour wait after verifying the release hashes, pass --now.";

/** Builds the canonical curl + portable checksum + installer invocation for a release. */
export function installCommandSnippet(opts: {
  origin: string;
  installerSha256: string;
  root1Sha256: string;
  release: string;
  now?: boolean;
}): string {
  const early = opts.now === true ? " --now" : "";
  return `curl -fsSLo install.sh ${opts.origin}/sha256/${opts.installerSha256} && echo "${opts.installerSha256} *install.sh" | (${PORTABLE_SHA256_CHECK}) && sh install.sh --root-sha256=${opts.root1Sha256} --to=${opts.release}${early}`;
}

// The advisory baseline a release may carry. Flat names, none with a '/': the signed manifest, the
// delegation current at the build, and one archive for each shard the feed's snapshot always holds
// (infra/vendor/feed/files.ts SHARD_PLAN, held equal by tools/check-advisories.test.ts).
export const BASELINE_MANIFEST = "advisories-baseline.manifest";
export const BASELINE_DELEGATION = "advisories-delegation";
export const baselineShardName = (shard: string): string => `advisories-baseline-${shard}.ndjson.gz`;
export const BASELINE_SHARDS = [
  "osv-npm",
  "osv-pypi",
  "osv-maven",
  "osv-go",
  "osv-crates",
  "osv-rubygems",
  "osv-nuget",
  "osv-packagist",
  "osv-hex",
  "cpe",
  "distro-debian",
  "distro-ubuntu",
  "distro-alpine",
  "distro-amzn",
  "distro-redhat",
  "distro-bottlerocket",
  "kernel-debian",
  "kernel-ubuntu",
  "kernel-amzn",
  "kernel-rhel",
  "kernel-bottlerocket",
  "k8s",
  "aws",
  "lifecycle",
  "curated",
] as const;
export const BASELINE_FILES: readonly string[] = [
  BASELINE_MANIFEST,
  BASELINE_DELEGATION,
  ...BASELINE_SHARDS.map(baselineShardName),
];

// the vendor rule pack a release may carry, the RulePack bytes (src/release/rulepack.ts) under one flat name. Optional
// and all-or-none like the baseline: a release with no pack lists none.
export const RULEPACK_FILE = "rulepack.json";

// Proof object names are reserved and excluded from product releases.
export const PROOF_FILES = {
  arena: "wardensec-proof-arena.json",
  attestor: "wardensec-proof-attestor.zip",
  catalogue: "wardensec-proof-core.json",
  module: "wardensec-proof-module.json",
  registry: "wardensec-proof-registry.json",
  runner: "wardensec-proof-runner.zip",
  stop: "wardensec-proof-stop.zip",
} as const;

export const RELEASE_FILES_V2 = [
  ...BASELINE_FILES,
  RULEPACK_FILE,
  "acts.json",
  // The least-privilege policy for the embers tree's own permission set, the file the embers card points to.
  "admin-embers.json",
  "asn-prefixes.bin",
  "authority-kernel.js",
  "capabilities-defend.json",
  "capabilities.json",
  // Assembly pins the simulated contain benchmark p50/p95, labelled assumed until measured in the cloud.
  "contain-bench.json",
  "detection.json",
  "warden",
  INSTALL_SKILL_FILE,
  CHART_TGZ,
  "wardensec-address.yaml",
  "wardensec-applier.yaml",
  "wardensec-applier.zip",
  "wardensec-advisories.zip",
  "wardensec-base.yaml",
  // the deploy role's generated managed policies, apart from the base so each fits an inline TemplateBody.
  "wardensec-base-deploy-ecs.yaml",
  "wardensec-base-deploy.yaml",
  "wardensec-base-sign-in.yaml",
  "wardensec-boundaries.yaml",
  "wardensec-checks.zip",
  "wardensec-cluster.yaml",
  "wardensec-defend-cluster.yaml",
  "wardensec-defend.yaml",
  // Generated from the signed ECS workload manifest: A05e deploys the network, then A11e deploys the tasks.
  "wardensec-ecs.yaml",
  "wardensec-edge.yaml",
  "wardensec-fence-writer.zip",
  // the flow-log sensor, launched by hand in the flow-log bucket's region (the gate never applies it).
  "wardensec-flowlogs.yaml",
  "wardensec-gate.yaml",
  "wardensec-gate.zip",
  "wardensec-hub-global.yaml",
  "wardensec-hub.yaml",
  "wardensec-member-defend.yaml",
  "wardensec-member-fence-admin.yaml",
  "enroll-member-defend.sh",
  // The Watch role for each watched account and Region. The org template embeds it byte for byte.
  "wardensec-member.yaml",
  "wardensec-notary.zip",
  "wardensec-org.yaml",
  // the release store, created as Wardensec-Deploy after the base.
  "wardensec-release.yaml",
  "wardensec-signer.zip",
  // the spoke StackSet older installs carry, which src/setup/migrate-member.ts reads and replaces.
  "wardensec-spoke.yaml",
  "wardensec-verifier.zip",
  "wardensec-witness-seed.yaml",
  "wardensec-witness-updater.zip",
  "wardensec-witness.yaml",
  "wardensec-witness.zip",
  "image-index.json",
  "image-linux-amd64.oci.tar",
  "image-linux-arm64.oci.tar",
  "install.sh",
  "license-keys.json",
  "model-prices.json",
  "params.json",
  "provenance.intoto.json",
  // The normaliser's WDC1 field table, whose digest is the fields_sha256 every customer rule names.
  "rule-fields.json",
  "sbom.spdx.json",
  // the self-play score, its generator version and every ratchet entry.
  "selfplay-score.json",
  "source-delta.txt",
  "standing-templates.json",
  // The offline swarm benchmark, checked by tools/release/swarm-gate.ts at assembly.
  "swarm-bench.json",
  // the release technique map, re-proved offline by `warden selfplay --verify`.
  "techniques.json",
  // Where it lives, for the website: the static tables Install draws, never the live row.
  "where-it-lives.json",
  "witness-duties.json",
] as const;

/** The trust-path files: a change to any of them always needs effective adoption. */
export const TRUST_PATH_FILES = [
  "authority-kernel.js",
  "wardensec-applier.yaml",
  "wardensec-applier.zip",
  "wardensec-gate.zip",
  "wardensec-verifier.zip",
  "wardensec-signer.zip",
  "wardensec-notary.zip",
  "wardensec-witness.zip",
  "wardensec-witness-updater.zip",
  "wardensec-witness-seed.yaml",
  "wardensec-witness.yaml",
  "wardensec-org.yaml",
  "witness-duties.json",
] as const;

export const WITNESS_FILES = [
  "wardensec-witness-seed.yaml",
  "wardensec-witness-updater.zip",
  "wardensec-witness.yaml",
  "wardensec-witness.zip",
  "witness-duties.json",
] as const;

const isWitnessFile = (name: string): boolean => (WITNESS_FILES as readonly string[]).includes(name);

/** The one image's entry points. The signer is a function, never an entry point. */
export const ENTRYPOINTS = ["scan", "console", "egress", "setup", "broker", "obs", "relay"] as const;

const isBaselineFile = (name: string): boolean => BASELINE_FILES.includes(name);
const isPackFile = (name: string): boolean => name === RULEPACK_FILE;

/** The exact file names of a release whose chart is `chartVersion`, sorted as `release.txt` sorts them. */
export function releaseFileNames(chartVersion: string, witness = true, baseline = witness, rulepack = false): string[] {
  return RELEASE_FILES_V2.filter(
    (f) => (witness || !isWitnessFile(f)) && (baseline || !isBaselineFile(f)) && (rulepack || !isPackFile(f)),
  )
    .map((f) => (f === CHART_TGZ ? `warden-${chartVersion}.tgz` : f))
    .sort(byteOrder);
}

// Both tags build the same 48-name launch set with releaseFileNames(chart, false) in src/release/files.ts:
// v0.1.0-alpha.1 (104bfc80) and v0.1.0-alpha.2 (23c87ab0).
const EARLIER_LAUNCH_FILES = [
  "acts.json",
  "admin-embers.json",
  "asn-prefixes.bin",
  "authority-kernel.js",
  "capabilities-defend.json",
  "capabilities.json",
  "contain-bench.json",
  "detection.json",
  "image-index.json",
  "image-linux-amd64.oci.tar",
  "image-linux-arm64.oci.tar",
  "install.sh",
  "license-keys.json",
  "model-prices.json",
  "params.json",
  "provenance.intoto.json",
  "rule-fields.json",
  "sbom.spdx.json",
  "selfplay-score.json",
  "source-delta.txt",
  "techniques.json",
  "warden",
  "warden-install.md",
  "warden-{chart}.tgz",
  "wardensec-address.yaml",
  "wardensec-advisories.zip",
  "wardensec-base-deploy.yaml",
  "wardensec-base.yaml",
  "wardensec-checks.zip",
  "wardensec-cluster.yaml",
  "wardensec-defend-cluster.yaml",
  "wardensec-defend.yaml",
  "wardensec-edge.yaml",
  "wardensec-fence-writer.zip",
  "wardensec-flowlogs.yaml",
  "wardensec-gate.yaml",
  "wardensec-gate.zip",
  "wardensec-hub-global.yaml",
  "wardensec-hub.yaml",
  "wardensec-member-defend.yaml",
  "wardensec-member.yaml",
  "wardensec-notary.zip",
  "wardensec-org.yaml",
  "wardensec-release.yaml",
  "wardensec-signer.zip",
  "wardensec-spoke.yaml",
  "wardensec-verifier.zip",
  "where-it-lives.json",
] as const;

// The tagged readers also support the self-test set from df80d014 and its parent, from before the install skill.
// Keep the tags' optional sets independent of changes to the current release's files.
const EARLIER_WITNESS_FILES = [
  "wardensec-witness-seed.yaml",
  "wardensec-witness-updater.zip",
  "wardensec-witness.yaml",
  "wardensec-witness.zip",
  "witness-duties.json",
] as const;
const EARLIER_BASELINE_FILES = [
  "advisories-baseline-aws.ndjson.gz",
  "advisories-baseline-cpe.ndjson.gz",
  "advisories-baseline-curated.ndjson.gz",
  "advisories-baseline-distro-alpine.ndjson.gz",
  "advisories-baseline-distro-amzn.ndjson.gz",
  "advisories-baseline-distro-bottlerocket.ndjson.gz",
  "advisories-baseline-distro-debian.ndjson.gz",
  "advisories-baseline-distro-redhat.ndjson.gz",
  "advisories-baseline-distro-ubuntu.ndjson.gz",
  "advisories-baseline-k8s.ndjson.gz",
  "advisories-baseline-kernel-amzn.ndjson.gz",
  "advisories-baseline-kernel-bottlerocket.ndjson.gz",
  "advisories-baseline-kernel-debian.ndjson.gz",
  "advisories-baseline-kernel-rhel.ndjson.gz",
  "advisories-baseline-kernel-ubuntu.ndjson.gz",
  "advisories-baseline-lifecycle.ndjson.gz",
  "advisories-baseline-osv-crates.ndjson.gz",
  "advisories-baseline-osv-go.ndjson.gz",
  "advisories-baseline-osv-hex.ndjson.gz",
  "advisories-baseline-osv-maven.ndjson.gz",
  "advisories-baseline-osv-npm.ndjson.gz",
  "advisories-baseline-osv-nuget.ndjson.gz",
  "advisories-baseline-osv-packagist.ndjson.gz",
  "advisories-baseline-osv-pypi.ndjson.gz",
  "advisories-baseline-osv-rubygems.ndjson.gz",
  "advisories-baseline.manifest",
  "advisories-delegation",
] as const;

// Add each new release file set here and keep every published set.
const EARLIER_FILE_SETS = ["alpha.1-and-2", "alpha.3", "selftest-with-skill", "selftest-before-skill"] as const;
/** What v0.1.0-alpha.3 added to the launch set of alpha.1 and alpha.2. Its signed record stays readable. */
const ALPHA_3_FILES = ["standing-templates.json", "swarm-bench.json", "wardensec-ecs.yaml"] as const;
export type EarlierFileSet = (typeof EARLIER_FILE_SETS)[number];

export function earlierReleaseFileNames(
  chartVersion: string,
  set: EarlierFileSet,
  { witness = false, baseline = false, rulepack = false } = {},
): string[] {
  const names: string[] = EARLIER_LAUNCH_FILES.filter(
    (name) => set !== "selftest-before-skill" || name !== "warden-install.md",
  );
  if (set === "alpha.3") names.push(...ALPHA_3_FILES);
  else if (set !== "alpha.1-and-2") names.push("wardensec-selftest.yaml");
  if (witness) names.push(...EARLIER_WITNESS_FILES);
  if (baseline) names.push(...EARLIER_BASELINE_FILES);
  if (rulepack) names.push("rulepack.json");
  return names.map((name) => (name === "warden-{chart}.tgz" ? `warden-${chartVersion}.tgz` : name)).sort(byteOrder);
}

/**
 * The one release file set `names` may be: with the Witness's files when it names any of them, else the core set; with
 * the advisory baseline when it names any of its files, else without; with the rule pack when it names it.
 */
export function releaseFileNamesFor(chartVersion: string, names: Iterable<string>): string[] {
  const all = [...names];
  const current = releaseFileNames(
    chartVersion,
    all.some(isWitnessFile),
    all.some(isBaselineFile),
    all.some(isPackFile),
  );
  if (all.includes(PROFILE_FILE)) current.push(PROFILE_FILE);
  current.sort(byteOrder);
  const given = [...all].sort(byteOrder);
  const previous = current.filter(
    (name) => name !== "wardensec-member-fence-admin.yaml" && name !== "enroll-member-defend.sh",
  );
  if (previous.length === given.length && previous.every((name, i) => name === given[i])) return previous;
  const options = {
    witness: EARLIER_WITNESS_FILES.some((name) => all.includes(name)),
    baseline: EARLIER_BASELINE_FILES.some((name) => all.includes(name)),
    rulepack: all.includes("rulepack.json"),
  };
  for (const earlier of EARLIER_FILE_SETS) {
    const set = earlierReleaseFileNames(chartVersion, earlier, options);
    if (set.length === given.length && set.every((n, i) => n === given[i])) return set;
  }
  return current;
}

/** Byte order of ASCII names, the order `release.txt` lines are sorted in (and `LC_ALL=C sort`). */
export function byteOrder(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function isTemplate(name: string): boolean {
  return name.endsWith(".yaml");
}

// How each release file reaches the estate: a field of release.json that release.txt does not state, so it is a rule
// of the file's name alone and release.json derives from release.txt (manifest-of.ts).
const INLINE = new Set([
  "wardensec-address.yaml",
  "wardensec-applier.yaml",
  "wardensec-base.yaml",
  "wardensec-base-deploy-ecs.yaml",
  "wardensec-base-deploy.yaml",
  "wardensec-base-sign-in.yaml",
  "wardensec-boundaries.yaml",
  "wardensec-cluster.yaml",
  "wardensec-defend-cluster.yaml",
  "wardensec-hub-global.yaml",
  "wardensec-release.yaml",
  // wardensec-org.yaml is not inline: it embeds wardensec-member and passes 51,200 bytes, and the management account
  // launches it by a quick-create link to its vendor-bucket key. The gate's too: A02 creates it by TemplateURL.
]);

/** A release file's `delivery` in release.json, by its name. */
export function deliveryOf(name: string): ("inline" | "bucket" | "registry" | "local")[] {
  if (INLINE.has(name)) return ["inline"];
  if (isTemplate(name) || name.endsWith(".zip") || name === "authority-kernel.js") return ["bucket"];
  if (/^warden-.+\.tgz$/.test(name)) return ["bucket", "registry"];
  if (name.endsWith(".oci.tar") || name === "image-index.json") return ["registry"];
  return ["local"];
}

export type FileLine = { name: string; sha256: string; bytes: number };
export type CanonLine = { name: string; sha256: string };

/** Do these bytes match their `file` line: the same name, size and SHA-256. */
export function fileMatches(name: string, bytes: Uint8Array, line: FileLine): boolean {
  return (
    line.name === name &&
    line.bytes === bytes.length &&
    createHash("sha256").update(bytes).digest("hex") === line.sha256
  );
}

/** Does this template body canonicalise to its `canon` line. A body the strict subset refuses never matches. */
export function canonMatches(name: string, bytes: Uint8Array, line: CanonLine): boolean {
  if (line.name !== name || !isTemplate(name)) return false;
  try {
    return createHash("sha256").update(canonTemplate(bytes)).digest("hex") === line.sha256;
  } catch {
    return false;
  }
}
