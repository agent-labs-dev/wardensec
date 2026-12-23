import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { RELEASE_ORIGIN } from "../../src/awslite/publication-origin.js";
import { DEPLOYMENT_BUCKET_SUB, RELEASE_FOUNDATION_STACK, RELEASE_STACK } from "../../src/install/contract.js";
import { HUB_DEPLOYMENT_ARCHIVES } from "../../src/install/deployment-intent.js";
import { protectedSignedArchiveKey } from "../../src/install/signing-evidence.js";
import { parseAsnTable } from "../../src/intel/asn.js";
import { builtInRootBytes } from "../../src/release/builtin-root.js";
import {
  INSTALL_SKILL_FILE,
  INSTALL_SKILL_SOURCE,
  isTemplate,
  RELEASE_FILES_V2,
  RULEPACK_FILE,
  releaseFileNames,
  WITNESS_FILES,
} from "../../src/release/files.js";
import { RELEASE_NAME } from "../../src/release/index.js";
import { type RootState, verifyRootChain } from "../../src/release/root.js";
import { RulePack, rulePackBytes } from "../../src/release/rulepack.js";
import { PLATFORMS } from "../../src/release/text.js";
import { buildCatalogue, catalogueIssues } from "../acts/index.js";
import { buildCapabilities, manifestJson } from "../capabilities/index.js";
import { detectionJson, detectionSources } from "../detection-manifest.js";
import { ruleFieldsFile } from "../gen-rule-fields.js";
import { STANDING_TEMPLATES_FILE, standingTemplatesFile } from "../gen-standing-templates.js";
import { extractSshsigOk, SSHSIG_OK_MARKER, sshsigOkSource } from "../launcher.js";
import { paramsJson } from "../param-class.js";
import { zipEntry, zipNames } from "../zip.js";
import { publicSourceDelta } from "./assemble.js";
import { baselineDir, baselineTreeFiles } from "./baseline.js";
import { bash32Problems } from "./bash32.js";
import { checkoutLockfiles } from "./notices.js";
import { installerText } from "./root-module.js";
import { sbom } from "./sbom.js";
import { shippedTemplate } from "./shipped.js";
import { skillPinError } from "./skill-pins.js";

// Every release file that is not an image, a bundle, the launcher, the chart, Where it lives, the embers policy or the
// contain benchmark, written by the generator that owns it, so `buildRelease` on a clean checkout leaves the whole
// launch release tree and `assemble.ts digest-set` reads it.

export const ZERO_COMMIT = "0".repeat(40);

export class TreeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TreeError";
  }
}

export interface TreeInput {
  /** The checkout the release is built from. */
  root: string;
  /** The release tree; the images and the bundles are already in it (the SBOM reads them). */
  out: string;
  release: string;
  commit: string;
  sourceDateEpoch: number;
  /** The previous release's commit, or ZERO_COMMIT for the first release (every file is then in the delta). */
  from: string;
  /** The website's installer, a file, and the SHA-256 the release tag pins it to. */
  installSh: string;
  installShSha256: string;
  /** The root chain the advisory baseline's delegation is checked against; the root built into this code by default. */
  rootState?: RootState;
  /** Required by the production builder, from the reproducible gate bundle it just built. */
  gateZipSha256?: string;
  hubArchives?: Readonly<Record<string, string>>;
  artifactIdentity?: { root: string; licence: string; origin: string };
}

export interface TreeFile {
  name: string;
  sha256: string;
  bytes: number;
}

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** The templates the launch release carries (the Witness's come after launch), as the checkout holds them. */
export function releaseTemplates(): string[] {
  return RELEASE_FILES_V2.filter(isTemplate).filter((f) => !(WITNESS_FILES as readonly string[]).includes(f));
}

/** The plain files copied from the checkout as they are: release name to source path. */
export const COPIED = {
  "license-keys.json": "src/authority/kernel/data/license-keys.json",
  "model-prices.json": "data/model-prices.json",
  "techniques.json": "techniques.json",
  "selfplay-score.json": "tools/selfplay-score.json",
  "asn-prefixes.bin": "data/asn-prefixes.bin",
} as const;

export const SKILL_INSTALLER_SHA = "<script sha256>";
export const SKILL_ROOT_SHA = "<root 1 sha256>";
export const SKILL_RELEASE = "<signed release>";
export const SKILL_RELEASE_ORIGIN = "<release origin>";

/** Render the install instructions from the same release facts and bytes we ship. */
export function assembledSkill(
  source: Buffer,
  installerSha256: string,
  root1Sha256: string,
  release: string,
  origin: string = RELEASE_ORIGIN,
): Buffer {
  if (!HEX64.test(installerSha256) || !HEX64.test(root1Sha256)) throw new TreeError(`${INSTALL_SKILL_FILE}: bad hash`);
  if (!RELEASE_NAME.test(release)) throw new TreeError(`${INSTALL_SKILL_FILE}: bad release name`);
  const text = source.toString("utf8");
  const pins = [
    [SKILL_INSTALLER_SHA, installerSha256],
    [SKILL_ROOT_SHA, root1Sha256],
    [SKILL_RELEASE, release],
    [SKILL_RELEASE_ORIGIN, origin],
  ] as const;
  if (pins.some(([slot]) => !text.includes(slot))) {
    throw new TreeError(`${INSTALL_SKILL_FILE}: the release fill-ins are missing from ${INSTALL_SKILL_SOURCE}`);
  }
  const out = pins.reduce((body, [slot, value]) => body.replaceAll(slot, value), text);
  if (/<[^<>\n]*sha256>/.test(out)) throw new TreeError(`${INSTALL_SKILL_FILE}: a sha256 fill-in is left`);
  return Buffer.from(out, "utf8");
}

function twice(name: string, make: () => Buffer): Buffer {
  const a = make();
  const b = make();
  if (!a.equals(b)) throw new TreeError(`${name}: build is not reproducible: two builds differ`);
  return a;
}

export function git(root: string, args: readonly string[]): { status: number | null; out: string } {
  const r = spawnSync("git", ["-C", root, ...args], { encoding: "latin1", maxBuffer: 256 * 1024 * 1024 });
  return { status: r.status, out: r.stdout ?? "" };
}

/** The changed paths since `from` (the whole tree for the first release), as the ceremony lists them. */
export function changedPaths(root: string, from: string, commit: string): string[] {
  if (!HEX40.test(from) || !HEX40.test(commit)) throw new TreeError("commits are 40 lowercase hex");
  let r: { status: number | null; out: string };
  if (from === ZERO_COMMIT) r = git(root, ["ls-tree", "-r", "--name-only", commit]);
  else {
    if (git(root, ["merge-base", "--is-ancestor", from, commit]).status !== 0) {
      throw new TreeError(`${commit} does not descend from the previous release's commit ${from}`);
    }
    r = git(root, ["diff", "--name-only", from, commit]);
  }
  if (r.status !== 0) throw new TreeError("git could not list the changed paths");
  return r.out.split("\n").filter((l) => l !== "");
}

/** The website's installer, refused unless it is the pinned bytes and carries the product's one sshsig_ok. */
export function checkedInstaller(bytes: Buffer, pinned: string, root: string): Buffer {
  if (!HEX64.test(pinned)) throw new TreeError("install.sh: the pinned SHA-256 is 64 lowercase hex");
  if (sha(bytes) !== pinned) throw new TreeError("install.sh: not the installer the release tag pins");
  const text = bytes.toString("utf8");
  let source: string;
  try {
    source = extractSshsigOk(text).source;
  } catch {
    throw new TreeError("install.sh: carries no unedited sshsig_ok block");
  }
  if (source !== sshsigOkSource(root)) throw new TreeError("install.sh: its sshsig_ok is not this checkout's");
  if (text.split("\n").includes(SSHSIG_OK_MARKER)) throw new TreeError("install.sh: a marker line is left");
  const problems = bash32Problems(text, "install.sh");
  if (problems.length > 0) throw new TreeError(problems.join("\n"));
  return bytes;
}

function read(root: string, rel: string): Buffer {
  const p = join(root, rel);
  if (!existsSync(p)) throw new TreeError(`${rel}: missing from the checkout`);
  return readFileSync(p);
}

export function asciiTemplate(name: string, bytes: Buffer): Buffer {
  const at = bytes.findIndex((b) => b > 0x7f);
  if (at === -1) return bytes;
  const line = bytes.subarray(0, at).toString("latin1").split("\n").length;
  throw new TreeError(
    `${name}: line ${line} carries a character outside ASCII. CloudFormation keeps it as "?", so the gate would refuse the stack as a foreign template; write it in ASCII`,
  );
}

/** Bind the old planner's keeper parameter to this release and the four published versions to the bytes. */
export function pinGateTemplate(source: Uint8Array, hex: string): Buffer {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new TreeError("the gate ZIP hash is invalid");
  const body = Buffer.from(source).toString("utf8");
  const key = /(^ {2}GateZipKey:\n {4}Type: String\n)/gm;
  const sha = /(^ {2}GateZipSha256:\n {4}Type: String\n)/gm;
  const version =
    /(^ {2}(?:Gate|Hands|Retire|RetireKube)Version:\n {4}Type: AWS::Lambda::Version\n {4}Properties:\n)/gm;
  const code =
    /(^ {6}Code:\n) {8}S3Bucket: !Ref ReleaseBucket\n {8}S3Key: [^\n]+\n(?= {8}S3ObjectVersion: !Ref GateZipVersion)/gm;
  if (
    [...body.matchAll(key)].length !== 1 ||
    [...body.matchAll(sha)].length !== 1 ||
    [...body.matchAll(version)].length !== 4 ||
    [...body.matchAll(code)].length !== 4
  ) {
    throw new TreeError("the gate stack does not have its code binding slots");
  }
  return Buffer.from(
    body
      .replace(key, '$1    AllowedValues: ["stock"]\n')
      .replace(sha, `$1    AllowedValues: ["${hex}"]\n`)
      .replace(
        code,
        `$1        S3Bucket: !Sub "wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}"\n        S3Key: !Sub "code/\${GateZipSha256}"\n`,
      )
      .replace(version, `$1      CodeSha256: "${Buffer.from(hex, "hex").toString("base64")}"\n`),
  );
}

export function pinHubTemplate(source: Uint8Array, artifacts: Readonly<Record<string, string>>): Buffer {
  const text = Buffer.from(source).toString("utf8");
  const code =
    /(^ {6}Code:\n) {8}S3Bucket: !Ref ReleaseBucket\n {8}S3Key: !Sub "releases\/\$\{Release\}\/([^"]+\.zip)"\n/gm;
  const expected = Object.values(HUB_DEPLOYMENT_ARCHIVES).sort();
  const found = [...text.matchAll(code)].map((row) => row[2]).sort();
  if (found.length !== expected.length || found.some((file, position) => file !== expected[position])) {
    throw new TreeError("the hub stack does not have its code binding slots");
  }
  return Buffer.from(
    text.replace(code, (_body, header: string, file: string) => {
      const digest = artifacts[file];
      if (digest === undefined || !/^[0-9a-f]{64}$/.test(digest)) {
        throw new TreeError(`the hub archive digest is unread for ${file}`);
      }
      return `${header}        S3Bucket: !Sub "wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}"\n        S3Key: "code/${digest}"\n`;
    }),
  );
}

function pinSignedTemplate(
  source: Uint8Array,
  binding: { template: string; key: string; version: string; slots: number; bucket?: string; signingPrefix: string },
): string {
  const text = Buffer.from(source).toString("utf8");
  const code = new RegExp(
    `(^ {6}Code:\\n) {8}S3Bucket: !Ref SignedCodeBucket\\n {8}S3Key: !Ref ${binding.key}\\n`,
    "gm",
  );
  const key = new RegExp(`(^ {2}${binding.key}:\\n {4}Type: String\\n {4}AllowedPattern: )"[^"]+"`, "gm");
  if ([...text.matchAll(code)].length !== binding.slots || [...text.matchAll(key)].length !== 1) {
    throw new TreeError(`the ${binding.template} stack does not have its code binding slots`);
  }
  return text
    .replace(
      code,
      `$1        S3Bucket: !Sub "${binding.bucket ?? DEPLOYMENT_BUCKET_SUB}"\n        S3Key: !Ref ${binding.key}\n        S3ObjectVersion: !Ref ${binding.version}\n`,
    )
    .replace(key, `$1"^${protectedSignedArchiveKey(binding.signingPrefix, "[0-9a-f]{64}")}$"`);
}

export function pinMemberDefendTemplate(source: Uint8Array): Buffer {
  const text = Buffer.from(source);
  const body = text.toString("utf8");
  const binding = [
    '        S3Bucket: !Sub "wardensec-templates-${HubAccountId}-${HubRegion}-${InstallId}"',
    "        S3Key: !Ref FenceWriterSignedKey",
    "        S3ObjectVersion: !Ref FenceWriterSignedVersion",
  ].join("\n");
  if (
    body.split(binding).length !== 2 ||
    !body.includes('  FenceWriterSignedKey:\n    Type: String\n    AllowedPattern: "^member-code/[0-9a-f]{64}$"') ||
    !body.includes("  FenceWriterSignedVersion:\n    Type: String\n")
  )
    throw new TreeError("the member Defend stack does not have its versioned archive binding");
  return text;
}

export function pinEdgeTemplate(source: Uint8Array): Buffer {
  const pinned = pinSignedTemplate(source, {
    template: "edge",
    key: "SignerSignedKey",
    version: "SignerCodeVersion",
    slots: 1,
    signingPrefix: "signed/wardensec-signer/",
  });
  const group = /^ {6}GroupId: \{Fn::ImportValue: !Sub "wardensec-console-group-\$\{InstallId\}"\}$/gm;
  if ([...pinned.matchAll(group)].length !== 1)
    throw new TreeError("the edge stack does not have its console ingress binding");
  return Buffer.from(pinned.replace(group, "      GroupId: !Ref ClusterSecurityGroupId"));
}

export function pinDefendTemplate(source: Uint8Array): Buffer {
  const text = Buffer.from(source);
  const slots = /^ {8}S3ObjectVersion: !Ref VerifierSignedVersion$/gm;
  if ([...text.toString("utf8").matchAll(slots)].length !== 4)
    throw new TreeError("the Defend stack does not have its versioned archive bindings");
  return text;
}

export function releaseFoundationTemplate(root: string) {
  const name = `${RELEASE_FOUNDATION_STACK}.yaml`;
  const bytes = shippedTemplate(asciiTemplate(name, read(root, `infra/cloudformation/${name}`)));
  return { name, bytes };
}

export function signedReleaseTemplates(
  root: string,
  gateZipSha256?: string,
  hubArchives?: Readonly<Record<string, string>>,
  includeFoundation = true,
) {
  return releaseTemplates().map((name) => {
    const source = read(root, `infra/cloudformation/${name}`);
    const bytes =
      name === "wardensec-gate.yaml" && gateZipSha256 !== undefined
        ? pinGateTemplate(source, gateZipSha256)
        : name === "wardensec-hub.yaml" && hubArchives !== undefined
          ? pinHubTemplate(source, hubArchives)
          : name === "wardensec-edge.yaml" && hubArchives !== undefined
            ? pinEdgeTemplate(source)
            : name === "wardensec-defend.yaml" && hubArchives !== undefined
              ? pinDefendTemplate(source)
              : name === "wardensec-member-defend.yaml" && hubArchives !== undefined
                ? pinMemberDefendTemplate(source)
                : source;
    if (includeFoundation && name === `${RELEASE_STACK}.yaml`) {
      const { bytes: foundation } = releaseFoundationTemplate(root);
      const holder = Buffer.concat([
        bytes,
        Buffer.from(`\nMetadata:\n  WardensecReleaseFoundation: "${foundation.toString("base64")}"\n`, "ascii"),
      ]);
      return { name, bytes: shippedTemplate(asciiTemplate(name, holder)) };
    }
    return { name, bytes: shippedTemplate(asciiTemplate(name, bytes)) };
  });
}

/** Write every file this module owns into `i.out` and return their lines. */
export function buildTree(i: TreeInput): TreeFile[] {
  if (!HEX40.test(i.commit)) throw new TreeError("commit must be 40 lowercase hex");
  mkdirSync(i.out, { recursive: true });
  const files = new Map<string, Buffer>();
  // The two outside inputs first, so a wrong installer or previous commit stops the build before anything is made.
  const pinnedInstaller = checkedInstaller(readFileSync(i.installSh), i.installShSha256, i.root);
  const installer =
    i.artifactIdentity === undefined
      ? pinnedInstaller
      : Buffer.from(
          installerText(pinnedInstaller.toString("latin1"), Buffer.from(i.artifactIdentity.root)).replaceAll(
            RELEASE_ORIGIN,
            i.artifactIdentity.origin,
          ),
          "latin1",
        );
  files.set("install.sh", installer);
  files.set("source-delta.txt", publicSourceDelta(changedPaths(i.root, i.from, i.commit), i.from, i.commit));

  files.set("enroll-member-defend.sh", read(i.root, "launcher/enroll-member-defend.sh"));
  const templates = signedReleaseTemplates(i.root, i.gateZipSha256, i.hubArchives);
  for (const t of templates) files.set(t.name, t.bytes);
  files.set(
    "params.json",
    twice("params.json", () => paramsJson([...templates, releaseFoundationTemplate(i.root)])),
  );
  files.set(
    "acts.json",
    twice("acts.json", () => {
      const catalogue = buildCatalogue({ release: i.release, root: i.root });
      const issues = catalogueIssues(catalogue, i.root);
      if (issues.length > 0) throw new TreeError(`acts.json: ${issues.join("; ")}`);
      return Buffer.from(`${JSON.stringify(catalogue, null, 2)}\n`, "utf8");
    }),
  );
  for (const [name, defend] of [
    ["capabilities.json", false],
    ["capabilities-defend.json", true],
  ] as const) {
    files.set(
      name,
      twice(name, () =>
        Buffer.from(
          manifestJson(buildCapabilities({ root: i.root, release: i.release, ...(defend ? { defend } : {}) })),
          "utf8",
        ),
      ),
    );
  }
  const rootUrl = pathToFileURL(i.root.endsWith("/") ? i.root : `${i.root}/`);
  files.set(
    "detection.json",
    twice("detection.json", () => detectionJson(detectionSources(rootUrl, i.sourceDateEpoch))),
  );
  files.set(
    "rule-fields.json",
    twice("rule-fields.json", () => ruleFieldsFile().bytes),
  );
  files.set(
    STANDING_TEMPLATES_FILE,
    twice(STANDING_TEMPLATES_FILE, () => standingTemplatesFile().bytes),
  );
  for (const [name, rel] of Object.entries(COPIED)) files.set(name, read(i.root, rel));
  if (i.artifactIdentity !== undefined) files.set("license-keys.json", Buffer.from(i.artifactIdentity.licence));
  const root1 = i.artifactIdentity === undefined ? builtInRootBytes() : Buffer.from(i.artifactIdentity.root);
  if (root1 === null) throw new TreeError("the root built into this code is missing");
  const root1Sha256 = sha(Buffer.from(root1));
  const skill = assembledSkill(
    read(i.root, INSTALL_SKILL_SOURCE),
    sha(installer),
    root1Sha256,
    i.release,
    i.artifactIdentity?.origin,
  );
  const skillError = skillPinError(skill, i.release, root1Sha256);
  if (skillError !== null) throw new TreeError(skillError);
  files.set(INSTALL_SKILL_FILE, skill);
  // the advisory baseline, when the checkout holds one (tools/refresh-advisories.ts): all of it or none, and a
  // delegation that does not lapse within seven days of the build.
  const rootOf = (): RootState => {
    if (i.rootState !== undefined) return i.rootState;
    const built = builtInRootBytes();
    const chain = built === null ? null : verifyRootChain(Buffer.from(built), [], {});
    if (chain === null || !chain.ok) throw new TreeError("the root built into this code does not verify");
    return chain.state;
  };
  try {
    const baseline = baselineTreeFiles(baselineDir(i.root), rootOf, new Date(i.sourceDateEpoch * 1000));
    if (baseline !== null) for (const [name, b] of baseline) files.set(name, b);
  } catch (e) {
    throw new TreeError(e instanceof Error ? e.message : "data/advisories does not verify");
  }
  // the vendor rule pack, when the checkout holds the one the ceremony built.
  const pack = rulePackTreeFile(i.root);
  if (pack !== null) files.set(RULEPACK_FILE, pack);
  try {
    parseAsnTable(files.get("asn-prefixes.bin") as Buffer);
  } catch {
    throw new TreeError("asn-prefixes.bin: the table does not read (rebuild it with tools/build-asn.ts)");
  }

  files.set(
    "sbom.spdx.json",
    twice("sbom.spdx.json", () => releaseSbom(i)),
  );

  const kept: TreeFile[] = [];
  for (const [name, b] of [...files.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    writeFileSync(join(i.out, name), b);
    kept.push({ name, sha256: sha(b), bytes: b.length });
  }
  return kept;
}

/** The SBOM reads packages and licence evidence from the runtime images and Lambda bundles already in the tree. */
export function releaseSbom(i: Pick<TreeInput, "root" | "out" | "release" | "sourceDateEpoch">): Buffer {
  return sbom({
    release: i.release,
    sourceDateEpoch: i.sourceDateEpoch,
    lockfiles: checkoutLockfiles(i.root),
    productLicense: read(i.root, "LICENSE"),
    runtimeImages: PLATFORMS.map((platform) => ({
      platform,
      tar: read(i.out, `image-${platform.replace("/", "-")}.oci.tar`),
    })),
    lambdas: readdirSync(i.out)
      .filter((file) => file.endsWith(".zip"))
      .sort()
      .map((zip) => {
        const archive = readFileSync(join(i.out, zip));
        return { zip, files: zipNames(archive).map((name) => ({ name, data: zipEntry(archive, name) })) };
      }),
  });
}

/** Where the checkout keeps the pack the ceremony built, as `tools/release/rulepack.ts build --out` writes it. */
export const RULEPACK_SOURCE = "data/rulepack.json";

/**
 * the release's `rulepack.json`, or null when the checkout holds no pack (a release then lists none). Only a strict
 * RulePack in its canonical bytes is taken, so the file's sha256 is the one the ceremony's index line names; anything
 * else stops the build rather than ship a pack the scanner would refuse.
 */
export function rulePackTreeFile(root: string): Buffer | null {
  const path = join(root, RULEPACK_SOURCE);
  if (!existsSync(path)) return null;
  const bytes = readFileSync(path);
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new TreeError(`${RULEPACK_SOURCE}: not JSON`);
  }
  const pack = RulePack.safeParse(doc);
  if (!pack.success) throw new TreeError(`${RULEPACK_SOURCE}: not a rule pack`);
  if (!Buffer.from(rulePackBytes(pack.data)).equals(bytes)) {
    throw new TreeError(`${RULEPACK_SOURCE}: not the canonical bytes tools/release/rulepack.ts writes`);
  }
  return bytes;
}

/**
 * The launch release files a builder's tree still lacks: every name of the set but the two assembly writes
 * (`image-index.json` by prepare, `provenance.intoto.json` by assemble). Empty when the tree is whole.
 */
export function missingFromTree(out: string, chartVersion: string): string[] {
  const present = new Set(readdirSync(out));
  return releaseFileNames(chartVersion, false).filter(
    (f) => f !== "image-index.json" && f !== "provenance.intoto.json" && !present.has(f),
  );
}
