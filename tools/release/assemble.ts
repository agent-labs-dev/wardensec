import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { OWN_FOLD_RULES } from "../../src/authority/kernel/fold-rules.js";
import { parseStrict } from "../../src/authority/kernel/strictjson.js";
import { chartFilesOf } from "../../src/release/blob.js";
import { canonTemplate, parseTemplateStrict } from "../../src/release/canon.js";
import {
  byteOrder,
  deliveryOf,
  ENTRYPOINTS,
  INSTALL_SKILL_FILE,
  isTemplate,
  RELEASE_EVIDENCE,
  releaseFileNamesFor,
} from "../../src/release/files.js";
import { INSTALL_IMAGE_LAUNCHER, INSTALL_IMAGE_REF_PATTERN } from "../../src/release/image-source.js";
import {
  CATALOGUE_FIELDS,
  EMPTY_SHA256,
  formsAgree,
  GUARD_FILES,
  manifestText,
  ReleaseManifestV2,
} from "../../src/release/manifest.js";
import { manifestOfText } from "../../src/release/manifest-of.js";
import { BUILT_IN_ROOT_SHA256 } from "../../src/release/root-pin.js";
import { PLATFORMS, parseReleaseText, releaseText, type STORES } from "../../src/release/text.js";
import { openCore, pathRule } from "../open-core-paths.js";
import { chartOci } from "./chart-pack.js";
import { containGate } from "./contain-ratchet.js";
import { embedEcsWorkloads } from "./ecs-workloads.js";
import { memberOf, parseAuthorization } from "./feed-cosigner-update.js";
import { NOTICE_LOCKFILES, RELEASE_NOTICES_FILE, releaseNoticesText, SERVED_NOTICES_FILE } from "./notices.js";
import {
  type BuilderReceipt,
  type Measurements,
  measuredDate,
  provenance,
  type ReleaseEvidence,
} from "./provenance.js";
import { skillPinError } from "./skill-pins.js";
import { parseSwarm, STANDING_TEMPLATES_FILE, SWARM_FILE, swarmGate } from "./swarm-gate.js";
import { readMaybeGzipTar, readOciImage } from "./tar.js";
import { agreedDigestSet, BUILDER_IDS, type BuilderId, compareDigestSets } from "./two-builders.js";

/** Genesis, adoption and both signed release formats share one declaration. */
export const ASSEMBLY_FOLD_RULES: readonly string[] = OWN_FOLD_RULES;

export class AssembleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AssembleError";
  }
}

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

// ---- template shape ------------------------------------------------------------------------------------------

const HOOK_OR_ACTIVATION =
  /^AWS::CloudFormation::(TypeActivation|HookVersion|HookDefaultVersion|HookTypeConfig|GuardHook|LambdaHook|ResourceVersion|ResourceDefaultVersion|ModuleVersion|ModuleDefaultVersion|PublicTypeVersion|Publisher)$/;

/** Every forbidden construct in a template, sorted; empty when the template may be released. */
export function templateShape(bytes: Uint8Array): string[] {
  try {
    canonTemplate(bytes);
  } catch (e) {
    return [`does not canonicalise: ${e instanceof Error ? e.message : "refused"}`];
  }
  const doc = parseTemplateStrict(bytes) as {
    Transform?: unknown;
    Parameters?: Record<string, { Type?: unknown; Default?: unknown }>;
    Resources?: Record<string, { Type?: unknown; Properties?: Record<string, unknown> }>;
  };
  const out: string[] = [];
  if (doc.Transform !== undefined) out.push("Transform section");
  for (const [id, p] of Object.entries(doc.Parameters ?? {})) {
    const type = String(p.Type);
    if (!type.startsWith("AWS::SSM::Parameter::")) continue;
    if (typeof p.Default !== "string" || !p.Default.startsWith("/aws/service/")) {
      out.push(`${id}: SSM-typed parameter outside /aws/service/`);
    }
  }
  for (const [id, r] of Object.entries(doc.Resources ?? {})) {
    const type = String(r.Type);
    if (type === "AWS::CloudFormation::Stack") out.push(`${id}: nested stack`);
    else if (type.endsWith("::MODULE")) out.push(`${id}: module ${type}`);
    else if (type === "AWS::CloudFormation::Macro") out.push(`${id}: macro`);
    else if (type === "AWS::CloudFormation::CustomResource" || type.startsWith("Custom::")) {
      out.push(`${id}: custom resource ${type}`);
    } else if (HOOK_OR_ACTIVATION.test(type)) out.push(`${id}: hook or activation type ${type}`);
    else if (!type.startsWith("AWS::")) out.push(`${id}: non-AWS type ${type}`);
    if (type === "AWS::Lambda::Function" && r.Properties?.Layers !== undefined) out.push(`${id}: Lambda layers`);
  }
  if (Buffer.from(bytes).toString("utf8").includes("{{resolve:")) out.push("a {{resolve: dynamic reference");
  const at = Buffer.from(bytes).findIndex((b) => b > 0x7f);
  if (at !== -1) {
    const line = Buffer.from(bytes).subarray(0, at).toString("latin1").split("\n").length;
    out.push(`line ${line}: a character outside ASCII, which CloudFormation keeps as "?"`);
  }
  return out.sort(byteOrder);
}

// ---- the builder's tree ------------------------------------------------------------------------------------------

/**
 * Files a builder's tree may hold beside the digest set's: what assembly and the ceremony write. The third-party
 * notices are not a `file` line: every installed alpha.4 build refuses a release whose file set differs from its own
 * (tools/compat/installed-readers.test.ts), so they are bound to the signed provenance as a named subject by digest instead.
 */
export const ASSEMBLED_FILES: readonly string[] = Object.freeze([
  "provenance.intoto.json",
  "release.json",
  "release.txt",
  "digest-set.txt",
  RELEASE_NOTICES_FILE,
]);
const ASSEMBLED = new Set(ASSEMBLED_FILES);

function chartIn(dir: string): { version: string; tgz: Buffer; chartYaml: Buffer } {
  const tgzs = readdirSync(dir).filter((f) => /^warden-.+\.tgz$/.test(f));
  if (tgzs.length !== 1) throw new AssembleError("exactly one chart archive is required");
  const tgz = readFileSync(join(dir, tgzs[0] as string));
  const chartYaml = readMaybeGzipTar(tgz).find((e) => e.path === "wardensec/Chart.yaml")?.data;
  if (chartYaml === undefined) throw new AssembleError(`${tgzs[0]}: no wardensec/Chart.yaml`);
  const version = /^warden-(.+)\.tgz$/.exec(tgzs[0] as string)?.[1] as string;
  return { version, tgz, chartYaml };
}

/**
 * The release files a digest set covers, for this chart version: every file but the provenance statement. The launch
 * set when the tree holds no Witness file, the whole set when it holds any (so a partial Witness is missing some).
 */
function covered(version: string, dir: string): string[] {
  return releaseFileNamesFor(version, readdirSync(dir)).filter((f) => f !== "provenance.intoto.json");
}

/** Write `image-index.json`, the exact OCI index over the two single-platform layouts. */
export function prepare(dir: string, ecsWorkloads?: { sourceDateEpoch: number }): void {
  const platforms: ReleaseManifestV2["image"]["platforms"] = {} as ReleaseManifestV2["image"]["platforms"];
  const manifests = PLATFORMS.map((p) => {
    const img = readOciImage(readFileSync(join(dir, `image-${p.replace("/", "-")}.oci.tar`)));
    platforms[p] = { manifest: img.manifest.digest, config: img.config.digest };
    return { ...img.manifest, platform: { architecture: p.slice("linux/".length), os: "linux" } };
  });
  const index = { schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json", manifests };
  const bytes = Buffer.from(JSON.stringify(index));
  writeFileSync(join(dir, "image-index.json"), bytes);
  if (ecsWorkloads) {
    const chart = chartIn(dir);
    writeFileSync(
      join(dir, `warden-${chart.version}.tgz`),
      embedEcsWorkloads(chart.tgz, { index: `sha256:${sha(bytes)}`, platforms }, ecsWorkloads.sourceDateEpoch),
    );
  }
}

/** `digest-set.txt` for a builder's tree: one sorted `file` line per covered file, then `end`. */
export function digestSet(dir: string): Buffer {
  const { version } = chartIn(dir);
  const want = covered(version, dir);
  const present = readdirSync(dir).sort(byteOrder);
  const extra = present.filter((f) => !want.includes(f) && !ASSEMBLED.has(f));
  if (extra.length > 0) throw new AssembleError(`not a release file: ${extra.join(", ")}`);
  const missing = want.filter((f) => !present.includes(f));
  if (missing.length > 0) throw new AssembleError(`missing: ${missing.join(", ")}`);
  const lines = want.map((f) => {
    // Both public downloaders limit an individual object to 400 MB.
    if (statSync(join(dir, f)).size > 400_000_000)
      throw new AssembleError(`${f}: exceeds the public installer's 400 MB download limit`);
    const b = readFileSync(join(dir, f));
    if (b.length === 0) throw new AssembleError(`${f}: empty`);
    return `file ${f} sha256:${sha(b)} ${b.length}`;
  });
  return Buffer.from(`${lines.join("\n")}\nend\n`, "latin1");
}

// ---- assembly ----------------------------------------------------------------------------------------------------

type SchemaPair = { writes: number; reads_min: number };
export interface ReleaseFacts {
  release: string;
  seq: number;
  channel: "stable" | "candidate";
  commit: string;
  sourceDateEpoch: number;
  root: number;
  from: number;
  rollbackFloor: number;
  /** The live sandbox swarm record path, held to the swarm gate when given. */
  swarmLive?: string;
  measurements?: { record: string; record_sha256: string };
  builderReceipts?: Record<BuilderId, BuilderReceipt>;
  schema: Record<(typeof STORES)[number], SchemaPair>;
  minLauncher: number;
}

/**
 * The release grammar's sequence rule, said before anything is built: `from` is a positive seq below `seq`, so no
 * release is seq 1 and the first release is seq 2, from 1.
 */
export function seqFacts(facts: Pick<ReleaseFacts, "seq" | "from">): void {
  const pos = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 1;
  if (facts.seq === 1) {
    throw new AssembleError(
      "seq 1 cannot be signed: the first release is seq 2, from 1 (from is a positive seq below seq)",
    );
  }
  if (!pos(facts.seq) || !pos(facts.from) || facts.from >= facts.seq) {
    throw new AssembleError(
      `seq ${String(facts.seq)} from ${String(facts.from)}: from must be a positive seq below seq; the first release is seq 2, from 1`,
    );
  }
}

/** The first launcher that stores the root chain beside a release for setup (launcher/warden wd_keep_roots). */
export const ROOT_CHAIN_LAUNCHER = 2;

/**
 * Why a release under `root` cannot carry `min-launcher` `minLauncher`, or null. Roots 2 and up reach setup only through
 * a launcher that stores the root chain beside the release (launcher/warden wd_keep_roots, launcher 2): an older launcher
 * would hand setup a release, or an index, it cannot verify. The test is written so that a value that is not a number at
 * least 2 (missing, NaN, text) fails it.
 */
export function launcherRefusal(root: number, minLauncher: number): string | null {
  return root >= 2 && !(minLauncher >= ROOT_CHAIN_LAUNCHER)
    ? `root ${String(root)} cannot be signed with minLauncher ${String(minLauncher)}: a release under root 2 or later needs a launcher that carries the root chain to setup (minLauncher ${String(ROOT_CHAIN_LAUNCHER)})`
    : null;
}

export function launcherFacts(facts: Pick<ReleaseFacts, "root" | "minLauncher">): void {
  const why = launcherRefusal(facts.root, facts.minLauncher);
  if (why !== null) throw new AssembleError(why);
}

/**
 * The vendor co-signer record a declared update's release commits to, held to the facts before anything is built: the
 * same release, sequence and commit, on the stable channel. Null for an ordinary release.
 */
export function cosignerFacts(facts: ReleaseFacts, authorization: Uint8Array | undefined): Uint8Array | null {
  if (authorization === undefined) return null;
  let u: ReturnType<typeof parseAuthorization>;
  try {
    u = parseAuthorization(authorization);
  } catch (e) {
    throw new AssembleError(`the co-signer record: ${e instanceof Error ? e.message : "refused"}`);
  }
  if (u.release !== facts.release || u.sequence !== facts.seq || u.commit !== facts.commit) {
    throw new AssembleError("the co-signer record names another release, sequence or commit than the facts");
  }
  if (facts.channel !== "stable") throw new AssembleError("a co-signer update rides a stable release only");
  return authorization;
}

const measurementRecord = z.strictObject({
  release: z.string(),
  date: z.string().refine(measuredDate),
  install_minutes: z.number().positive(),
  upgrade_minutes: z.number().positive(),
});

function readMeasurements(ref: NonNullable<ReleaseFacts["measurements"]>, release: string): Measurements {
  const input = z
    .strictObject({ record: z.string().min(1), record_sha256: z.string().regex(/^[0-9a-f]{64}$/) })
    .safeParse(ref);
  if (!input.success) throw new AssembleError("invalid measurement record reference");
  const { record, record_sha256 } = input.data;
  const bytes = readFileSync(record);
  if (sha(bytes) !== record_sha256) throw new AssembleError("measurement record digest mismatch");
  const parsed = parseStrict(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  const measured = measurementRecord.safeParse(parsed.ok ? parsed.value : null);
  if (!measured.success || measured.data.release !== release)
    throw new AssembleError("invalid install or upgrade measurements");
  return { ...measured.data, record_sha256 };
}

const verifierDecisions = z.object({
  basis: z.literal("simulated"),
  swarm_source_sha256: z.string().regex(/^[a-f0-9]{64}$/),
  runs: z.array(z.object({ caps: z.object({ fired: z.record(z.string(), z.int().nonnegative()) }) })).min(1),
});

export function releaseEvidence(dir: string, repo: string, facts: ReleaseFacts, live?: Buffer): ReleaseEvidence {
  const verifier_sha256 = sha(readFileSync(join(dir, "wardensec-verifier.zip")));
  const result: ReleaseEvidence = { generators: [], verifier_sha256 };
  result.generators = RELEASE_EVIDENCE.generators.flatMap((file) => {
    const bench = JSON.parse(readFileSync(join(dir, file), "utf8"));
    // Earlier unseeded reports had no replay inputs. A seeded report always carries the whole binding.
    if (["seed", "generator", "generator_file", "generator_sha256", "date"].every((key) => !Object.hasOwn(bench, key)))
      return [];
    const generator = file === SWARM_FILE ? "tools/bench/swarm.ts" : "tools/bench/contain.ts";
    const source = readFileSync(join(repo, generator), "utf8");
    const generator_sha256 = sha(Buffer.from(source));
    if (
      bench.basis !== (file === SWARM_FILE ? "simulated" : "assumed") ||
      bench.generator_file !== RELEASE_EVIDENCE.file ||
      bench.generator !== generator ||
      bench.generator_sha256 !== generator_sha256 ||
      bench.release !== facts.release ||
      bench.date !== new Date(facts.sourceDateEpoch * 1000).toISOString().slice(0, 10) ||
      !Number.isSafeInteger(bench.seed) ||
      bench.seed < 0 ||
      bench.seed >= 1e10
    )
      throw new AssembleError(`${file}: inconsistent generator, seed or release`);
    // Count actual standing_fired records, never the virtual clock's modeled denial times.
    if (file === SWARM_FILE && bench.runs?.some((run: { caps?: unknown }) => run.caps !== undefined)) {
      const { runs, swarm_source_sha256 } = verifierDecisions.parse(bench);
      result.offline_containment = {
        basis: "simulated-inputs",
        scope: "In-process verifier decisions on simulated inputs",
        release: facts.release,
        date: bench.date,
        swarm_source_sha256,
        digest_scope:
          "SHA-256 of sorted JSON path and SHA-256 pairs for the swarm generator and its local runtime imports.",
        runs: runs.length,
        containment_decisions: runs.reduce((n, r) => n + Object.values(r.caps.fired).reduce((a, b) => a + b, 0), 0),
      };
    }
    return [
      {
        file,
        generator,
        generator_sha256,
        source,
        args: [file, facts.release, String(facts.sourceDateEpoch), String(bench.seed)],
      },
    ];
  });
  if (facts.measurements !== undefined) result.measurements = readMeasurements(facts.measurements, facts.release);
  if (live) {
    const measured = parseSwarm(live);
    if (measured?.date !== undefined) {
      if (
        measured.basis !== "measured" ||
        measured.release !== facts.release ||
        typeof measured.date !== "string" ||
        !measuredDate(measured.date) ||
        measured.verifier_sha256 !== verifier_sha256
      )
        throw new AssembleError("live measurement does not match release");
      const times = measured.runs.flatMap((r) => r.acted.map((a) => a.first_move_to_denial_ms));
      if (!times.length || times.some((t) => t === undefined)) throw new AssembleError("missing live measurement");
      result.containment = {
        basis: "measured",
        release: facts.release,
        date: measured.date,
        verifier_sha256,
        record_sha256: sha(live),
        first_move_to_denial_ms: times as number[],
      };
    }
  }
  return result;
}

export function assemble(
  dir: string,
  facts: ReleaseFacts,
  builders: Record<BuilderId, Uint8Array>,
  repo: string,
  root1Sha256 = BUILT_IN_ROOT_SHA256,
  opts: { cosignerUpdate?: Uint8Array } = {},
): { digestSetSha256: string } {
  seqFacts(facts);
  launcherFacts(facts);
  const cosigner = cosignerFacts(facts, opts.cosignerUpdate);
  const agreed = agreedDigestSet(BUILDER_IDS.map((id) => builders[id]));
  compareDigestSets(digestSet(dir), builders.ci, "the builders' agreed set");

  const { version, tgz, chartYaml } = chartIn(dir);
  const names = covered(version, dir);
  if (names.includes(INSTALL_SKILL_FILE)) {
    const why = skillPinError(readFileSync(join(dir, INSTALL_SKILL_FILE)), facts.release, root1Sha256);
    if (why !== null) throw new AssembleError(why);
  }
  const shape = names
    .filter(isTemplate)
    .flatMap((f) => templateShape(readFileSync(join(dir, f))).map((v) => `${f} ${v}`));
  if (shape.length > 0) throw new AssembleError(`template shape: ${shape.join("; ")}`);
  // Warden's own p95 may not have regressed by more than 20 percent, and no promise of 5.1 may be broken.
  const contain = containGate(readFileSync(join(dir, "contain-bench.json")));
  if (contain.length > 0) throw new AssembleError(`contain bench: ${contain.join("; ")}`);
  // No harmless target acted on in the offline swarm, every expected target acted on, every stage timed, the release's
  // own templates; and the live record, when the facts attach one, judged by this release's verifier.
  const live = facts.swarmLive === undefined ? undefined : readFileSync(facts.swarmLive);
  const swarm = swarmGate(
    readFileSync(join(dir, SWARM_FILE)),
    {
      templates: readFileSync(join(dir, STANDING_TEMPLATES_FILE)),
      ...(live === undefined ? {} : { verifier_sha256: sha(readFileSync(join(dir, "wardensec-verifier.zip"))) }),
    },
    live,
  );
  if (swarm.length > 0) throw new AssembleError(`swarm bench: ${swarm.join("; ")}`);

  const files: ReleaseManifestV2["files"] = {};
  const add = (name: string, b: Buffer) => {
    files[name] = {
      sha256: sha(b),
      bytes: b.length,
      ...(isTemplate(name) ? { canon_sha256: sha(canonTemplate(b)) } : {}),
      delivery: deliveryOf(name),
    };
  };
  for (const f of names) add(f, readFileSync(join(dir, f)));

  const platforms = Object.fromEntries(
    PLATFORMS.map((p) => {
      const img = readOciImage(readFileSync(join(dir, `image-${p.replace("/", "-")}.oci.tar`)));
      return [p, { manifest: img.manifest.digest, config: img.config.digest }];
    }),
  ) as ReleaseManifestV2["image"]["platforms"];
  const chart = chartFilesOf(tgz, sha(tgz), {
    index: `sha256:${sha(readFileSync(join(dir, "image-index.json")))}`,
    platforms,
  });
  const schema = JSON.parse(chart.schemaJson);
  const installImage = schema.properties?.image?.properties?.ref?.pattern === INSTALL_IMAGE_REF_PATTERN;
  if (
    installImage &&
    (!names.includes("warden") ||
      !readFileSync(join(dir, "warden"), "utf8").includes(`\nWD_LAUNCHER=${INSTALL_IMAGE_LAUNCHER}\n`))
  ) {
    throw new AssembleError("the install image chart needs the launcher that carries both OCI layouts");
  }
  if (!installImage && facts.minLauncher >= INSTALL_IMAGE_LAUNCHER) {
    throw new AssembleError("launcher 3 or later requires a chart pinned to the install-owned image repository");
  }
  const agreedBuilders = BUILDER_IDS.map((id) => ({ id, digest_set_sha256: agreed }));

  const lockfiles = NOTICE_LOCKFILES.map((path) => ({
    path,
    bytes: readFileSync(join(repo, path)),
  }));
  // From the same lockfile bytes the provenance pins, so the provenance's digests name exactly this file's inputs.
  const sbom = readFileSync(join(dir, "sbom.spdx.json"));
  if (sha(sbom) !== files["sbom.spdx.json"]?.sha256) throw new AssembleError("SBOM changed during assembly");
  const notices = releaseNoticesText(lockfiles, sbom);
  const prov = provenance({
    evidence: releaseEvidence(dir, repo, facts, live),
    commit: facts.commit,
    sourceDateEpoch: facts.sourceDateEpoch,
    dockerfile: readFileSync(join(repo, "Dockerfile"), "utf8"),
    lockfiles,
    files: [
      ...names.map((name) => ({ name, sha256: (files[name] as { sha256: string }).sha256 })),
      { name: SERVED_NOTICES_FILE, sha256: sha(notices) },
    ],
    images: { "linux/amd64": platforms["linux/amd64"].manifest, "linux/arm64": platforms["linux/arm64"].manifest },
    builders: agreedBuilders,
    ...(facts.builderReceipts !== undefined ? { builderReceipts: facts.builderReceipts } : {}),
    ...(cosigner === null ? {} : { feedCosignerUpdate: memberOf(cosigner) }),
  });
  add(RELEASE_EVIDENCE.file, prov);

  const fileSha = (name: string) => (files[name] as { sha256: string }).sha256;
  const candidate = {
    v: 2,
    product: "wardensec",
    release: facts.release,
    seq: facts.seq,
    channel: facts.channel,
    commit: facts.commit,
    created: new Date(facts.sourceDateEpoch * 1000).toISOString().replace(".000Z", "Z"),
    source_date_epoch: facts.sourceDateEpoch,
    root: facts.root,
    from: facts.from,
    rollback_floor: facts.rollbackFloor,
    schema: facts.schema,
    // A release built with the shipped launcher must carry both OCI layouts to setup.
    min_launcher: installImage ? Math.max(facts.minLauncher, INSTALL_IMAGE_LAUNCHER) : facts.minLauncher,
    image: { index: `sha256:${fileSha("image-index.json")}`, platforms, entrypoints: [...ENTRYPOINTS] },
    chart: {
      name: "wardensec",
      version,
      oci_manifest: chartOci(tgz, chartYaml, facts.sourceDateEpoch).manifestDigest,
      tgz_sha256: sha(tgz),
    },
    files: Object.fromEntries(
      Object.keys(files)
        .sort(byteOrder)
        .map((n) => [n, files[n]]),
    ),
    ...Object.fromEntries(Object.entries(CATALOGUE_FIELDS).map(([field, file]) => [field, fileSha(file)])),
    // the guarded code's hashes, from the files themselves (a folder classifies an adoption).
    guards: Object.fromEntries(
      Object.entries(GUARD_FILES).map(([guard, file]) => [guard, file === null ? EMPTY_SHA256 : fileSha(file)]),
    ),
    // The current builder always ships the install-owned image chart (launcher 3).
    // Reproducing a legacy chart must keep the old signed grammar for its frozen readers.
    ...(installImage ? { fold_rules: [...ASSEMBLY_FOLD_RULES] } : {}),
    builders: agreedBuilders,
  };
  const parsed = ReleaseManifestV2.safeParse(candidate);
  if (!parsed.success) {
    throw new AssembleError(`release.json: ${parsed.error.issues.map((i) => i.message).join("; ")}`);
  }
  // Again on the parsed manifest, the facts the signed release.txt will state.
  launcherFacts({ root: parsed.data.root, minLauncher: parsed.data.min_launcher });
  const json = Buffer.from(`${JSON.stringify(parsed.data, null, 1)}\n`, "utf8");
  const text = Buffer.from(releaseText(manifestText(parsed.data)), "latin1");
  if (!formsAgree(parsed.data, text) || !parseReleaseText(text).ok) {
    throw new AssembleError("release.json and release.txt do not state the same release");
  }
  // Setup derives release.json from the signed release.txt alone and refuses any other bytes (manifest-of.ts).
  const derived = manifestOfText(text);
  if (!derived.ok || !derived.json.equals(json)) {
    throw new AssembleError("release.json is not the one release.txt derives");
  }
  writeFileSync(join(dir, "provenance.intoto.json"), prov);
  writeFileSync(join(dir, RELEASE_NOTICES_FILE), notices);
  writeFileSync(join(dir, "release.json"), json);
  writeFileSync(join(dir, "release.txt"), text);
  return { digestSetSha256: agreed };
}

// ---- source delta (3.5 step 4b) ----------------------------------------------------------------------------------

/** The source of each guarded component (the kernel's GUARDED_CODE, in its order). */
export const GUARD_SOURCES = {
  verifier: ["src/verifier/"],
  fence_writer: ["src/fence-writer/"],
  enclave: ["src/enclave/"],
} as const satisfies Record<keyof typeof GUARD_FILES, readonly string[]>;

/**
 * The shared code the trust-path zips are built from outside their own directories (tools/build-lambda.ts
 * BUNDLE_ENTRIES, each zip's emitClosure inputs). A change here changes a zip's bytes, so it is a trust path too; a test
 * holds every closure input under SOURCE_DELTA_PATHS, so a new import into a trust zip must be declared here.
 */
export const TRUST_ZIP_SOURCES = [
  "src/console/authority/deployment-setting.ts",
  "src/authority/commitment-prints.ts",
  "src/authority/defend-standing.ts",
  "src/authority/deployment-limits.ts",
  "src/authority/evidence.ts",
  "src/authority/people-hmac.ts",
  "src/authority/run-facts.ts",
  "src/authority/trust-facts.ts",
  "src/authority/viewers-waiting.ts",
  "src/authority/words/",
  "src/awslite/",
  "src/chart/",
  "src/checks/",
  "src/console/alb.ts",
  "src/console/css-case.ts",
  "src/console/css-first.ts",
  "src/console/css-install.ts",
  "src/authority/genesis-words.ts",
  "src/console/css-now.ts",
  "src/console/css.ts",
  "src/console/headers.ts",
  "src/console/theme.ts",
  "src/console/words/status.ts",
  "src/footprint/physical-id-words.ts",
  "src/footprint/retire-preview.ts",
  "src/footprint/uninstall-controllers.ts",
  "src/footprint/uninstall-id.ts",
  "src/footprint/uninstall-namespace.ts",
  "src/footprint/uninstall-progress-write.ts",
  "src/footprint/uninstall-progress.ts",
  "src/install/approval-scopes.ts",
  "src/install/approved-network.ts",
  "src/install/bootstrap-proof.ts",
  "src/install/cfn-guarded-send.ts",
  "src/install/cfn-reconciliation-table.ts",
  "src/install/cfn-reconciliation.ts",
  "src/install/cidr-patterns.ts",
  "src/install/contract.ts",
  "src/install/defend-network.ts",
  "src/install/defend-plan-request.ts",
  "src/install/deployment-intent.ts",
  "src/install/deployment-request.ts",
  "src/install/deployment-review.ts",
  "src/install/channel-deployment.ts",
  "src/install/deployment-state.ts",
  "src/install/deploy-window.ts",
  "src/install/deploy-window-fuse.ts",
  "src/install/journal-window-port.ts",
  "src/install/upgraded-stack.ts",
  "src/install/window-close-authority.ts",
  "src/install/window-close-wire.ts",
  "src/install/window-close-writer.ts",
  "src/install/window-close.ts",
  "src/install/window-context.ts",
  "src/install/window-dispatch.ts",
  "src/install/window-failure.ts",
  "src/install/window-journal.ts",
  "src/install/window-no-send.ts",
  "src/install/ecs-copy.ts",
  "src/install/ecs-ready.ts",
  "src/install/ecs-removal-cause.ts",
  "src/install/ecs-removal-settlement.ts",
  "src/install/ecs-retry-fence.ts",
  "src/install/edge-protection.ts",
  "src/install/edge-values.ts",
  "src/install/endpoint-service.ts",
  "src/install/footprint-size.ts",
  "src/install/gate-archive.ts",
  "src/install/gate-docs.ts",
  "src/install/hub-names.ts",
  "src/install/kube/",
  "src/install/log-encryption.ts",
  "src/install/member-deployment-scope.ts",
  "src/install/member-deployment-state.ts",
  "src/install/pager-removal.ts",
  "src/install/param-sources.ts",
  "src/install/parameter-changes.ts",
  "src/install/params-manifest.ts",
  "src/install/params-snapshot.ts",
  "src/install/removal-evidence.ts",
  "src/install/removal-stack-binding.ts",
  "src/install/removal-target.ts",
  "src/install/retirement-manifest.ts",
  "src/install/row-parts.ts",
  "src/install/s3-path.ts",
  "src/install/schema-lite.ts",
  "src/install/serial-window-authority.ts",
  "src/install/setup-walk-proof.ts",
  "src/install/signing-evidence.ts",
  "src/install/stack-policy-deployment.ts",
  "src/install/subscription-slots.ts",
  "src/install/template-parameters.ts",
  "src/install/trail-group.ts",
  "src/install/values-sources.ts",
  "src/install/regional-audit.ts",
  "src/install/values.ts",
  "src/install/writer-freeze-limit.ts",
  "src/json/parse.ts",
  "src/lane/use-index.ts",
  "src/launch/dns.ts",
  "src/model/bedrock-serving.ts",
  "src/model/console-target.ts",
  "src/model/coverage-periods.ts",
  "src/model/ecs-task-families.ts",
  "src/model/edge-shapes.ts",
  "src/model/eks-reader-fields.ts",
  "src/model/eni-pins.ts",
  "src/model/estate-read.ts",
  "src/model/exit.ts",
  "src/model/grid.ts",
  "src/model/hostnames.ts",
  "src/model/install-id.ts",
  "src/model/limits.ts",
  "src/model/makers.ts",
  "src/model/model-choice.ts",
  "src/model/psl.ts",
  "src/model/recovery-words.ts",
  "src/model/scanner-route.ts",
  "src/model/scanner-words.ts",
  "src/model/ulid.ts",
  "src/notify/alert-test.ts",
  "src/notify/subscription-counts.ts",
  "src/notify/words.ts",
  "src/obs/boot.ts",
  "src/obs/emf.ts",
  "src/obs/env-guard.ts",
  "src/obs/events.ts",
  "src/obs/fields.ts",
  "src/obs/line.ts",
  "src/obs/stdio-guard.ts",
  "src/obs/thresholds.ts",
  "src/obs/untrusted.ts",
  "src/plane/constants.ts",
  "src/redact/log-text.ts",
  "src/proof/wdp2/note.ts",
  "src/redact/redact.ts",
  "src/render/html-escape.ts",
  "src/setup/agents.ts",
  "src/setup/model-refusal.ts",
  "src/setup/refusal.ts",
  "src/standing/registry.gen.json",
  "src/state/stored-version.ts",
  "src/time/trusted.ts",
] as const;

/** The trust paths whose changes the ceremony prints and the release publishes as `source-delta.txt`. */
export const SOURCE_DELTA_PATHS = [
  "src/applier/",
  "src/release/",
  "src/gate/",
  "src/runtime/",
  "src/authority/kernel/",
  "src/notary/",
  "src/defend/",
  "src/signer/",
  "src/witness/",
  "src/rules/",
  "src/egress/",
  "infra/",
  "charts/",
  "tools/release/",
  "tools/param-class.ts",
  "tools/detection-manifest.ts",
  "launcher/",
  "trust/",
  ...GUARD_SOURCES.verifier,
  ...GUARD_SOURCES.fence_writer,
  ...GUARD_SOURCES.enclave,
  ...TRUST_ZIP_SOURCES,
] as const;

const under = (paths: readonly string[], p: string) => paths.some((t) => (t.endsWith("/") ? p.startsWith(t) : p === t));
export function publicSourcePaths(paths: readonly string[]): string[] {
  const manifest = openCore();
  return paths.filter((path) => {
    if (
      !/^[!-~]+(?: [!-~]+)*$/.test(path) ||
      path.includes("\\") ||
      path.split("/").some((part) => !part || part === "." || part === "..")
    )
      throw new AssembleError("invalid source path");
    const kind = pathRule(manifest, path);
    if (kind === undefined) throw new AssembleError(`unclassified source path: ${path}`);
    return kind !== "vendor";
  });
}

const underTrustPath = (p: string) => under(SOURCE_DELTA_PATHS, p);

/**
 * `source-delta.txt`: the changed files under the trust paths between two commits, sorted, with their count, then a
 * `guard <component>` line for each guarded component whose source changed, in GUARD_SOURCES order.
 */
export function sourceDelta(changed: readonly string[], from: string, to: string): Buffer {
  if (!/^[0-9a-f]{40}$/.test(from) || !/^[0-9a-f]{40}$/.test(to)) throw new AssembleError("commits are 40 hex");
  for (const p of changed) {
    if (!/^[!-~]+(?: [!-~]+)*$/.test(p)) throw new AssembleError("a changed path is not printable ASCII on one line");
  }
  const paths = [...new Set(changed.filter(underTrustPath))].sort(byteOrder);
  const guards = Object.entries(GUARD_SOURCES)
    .filter(([, src]) => paths.some((p) => under(src, p)))
    .map(([guard]) => `guard ${guard}\n`);
  return Buffer.from(
    `source-delta ${from}..${to} ${paths.length}\n${paths.map((p) => `${p}\n`).join("")}${guards.join("")}end\n`,
    "latin1",
  );
}

/** The private comparison includes release tooling. Only its public projection travels with the release. */
export function publicSourceDelta(changed: readonly string[], from: string, to: string): Buffer {
  return sourceDelta(publicSourcePaths(changed), from, to);
}

// ---- command line ------------------------------------------------------------------------------------------------

export function main(argv: string[], write: (s: string) => void): number {
  try {
    const [cmd, dir] = argv;
    if (cmd === "source-delta") {
      // assemble.ts source-delta <from> <to> <changed-list-file>: the list is `git diff --name-only`, one per line.
      const [, from, to, list] = argv;
      if (from === undefined || to === undefined || list === undefined) {
        throw new AssembleError("usage: assemble.ts source-delta <from> <to> <changed-list-file>");
      }
      const changed = readFileSync(list, "latin1")
        .split("\n")
        .filter((l) => l !== "");
      write(publicSourceDelta(changed, from, to).toString("latin1"));
      return 0;
    }
    if (dir === undefined) {
      throw new AssembleError(
        "usage: assemble.ts prepare|digest-set|assemble <dir> ... | source-delta <from> <to> <list>",
      );
    }
    const at = resolve(dir);
    const opt = (name: string) => {
      const k = argv.indexOf(name);
      const v = k === -1 ? undefined : argv[k + 1];
      if (v === undefined) throw new AssembleError(`${name} is required`);
      return v;
    };
    if (cmd === "prepare") prepare(at);
    else if (cmd === "digest-set") write(digestSet(at).toString("latin1"));
    else if (cmd === "assemble") {
      const facts = JSON.parse(readFileSync(opt("--facts"), "utf8")) as ReleaseFacts;
      const sets = Object.fromEntries(BUILDER_IDS.map((id) => [id, readFileSync(opt(`--${id}`))])) as Record<
        BuilderId,
        Buffer
      >;
      const root1 = argv.includes("--root-1") ? sha(readFileSync(opt("--root-1"))) : undefined;
      // Only a release with a co-signer update names the update record.
      const cosignerUpdate = argv.includes("--cosigner-update") ? readFileSync(opt("--cosigner-update")) : undefined;
      const repo = fileURLToPath(new URL("../..", import.meta.url));
      write(
        `${assemble(at, facts, sets, repo, root1, cosignerUpdate === undefined ? {} : { cosignerUpdate }).digestSetSha256}\n`,
      );
    } else throw new AssembleError(`unknown command ${String(cmd)}`);
    return 0;
  } catch (e) {
    write(`assemble: ${e instanceof Error ? e.message : "failed"}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
