import { createHash } from "node:crypto";
import { cpSync, lstatSync, mkdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { z } from "zod";
import { parseLicenseKeys } from "../../src/authority/kernel/license.js";
import * as shipped from "../../src/authority/kernel/release-timings.js";
import { parseStrict } from "../../src/authority/kernel/strictjson.js";
import { canonicalJson } from "../../src/release/canon.js";
import { countSignatures, parseRoot, thresholdMet } from "../../src/release/root.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { allowedTrackedSymlinkTarget } from "../tracked-symlinks.js";
import { pinText, ROOT_PIN, ROOT_TS, ROOT_TXT, rootModuleText } from "./root-module.js";
import { git } from "./tree.js";

export { PROFILE_FILE } from "../../src/release/files.js";

export const PROFILE_NAMESPACE = "wardensec-build-profile-v1";
const digest = (value: Uint8Array) => createHash("sha256").update(value).digest("hex");

export { SHIPPED_PROFILE } from "./profile-receipt.js";

const seconds = (min: number, max: number) => z.number().int().min(min).max(max).optional();
const profileShape = z.strictObject({
  version: z.literal(1),
  kind: z.enum(["test", "community"]).optional(),
  root: z.string().min(1).max(8_192),
  origin: z.string().regex(/^https:\/\/[a-z0-9.-]+(?::[0-9]{1,5})?\/releases(?:\/v1)?$/),
  hub_account: z.string().regex(/^\d{12}$/),
  licence: z.strictObject({
    kid: z.string(),
    alg: z.literal("Ed25519"),
    public_key: z.string(),
    not_after: z.string(),
  }),
  timings: z
    .strictObject({
      authority_lock_cap_s: seconds(1, 3_600),
      authority_settle_s: seconds(1, 300),
      console_health_s: seconds(1, 1_800),
      defend_hold_cap_s: seconds(1, 900),
      night_watch_rehearsal_s: seconds(0, 604_800),
    })
    .optional(),
});
type Profile = z.infer<typeof profileShape>;
const verifiedProfile = Symbol("verified build profile");
export type VerifiedProfile = Readonly<Profile> & {
  readonly [verifiedProfile]: true;
  readonly bytes: Buffer;
  readonly sha256: string;
};

export function canonicalProfile(value: unknown): Buffer {
  const text = canonicalJson(value as Parameters<typeof canonicalJson>[0]);
  if (text !== text.normalize("NFC")) throw new Error("Build profile text must be NFC");
  return Buffer.from(text, "utf8");
}

export function readBuildProfile(bytes: Buffer, signatures: readonly Buffer[]): VerifiedProfile {
  if (bytes.length > 16_384 || signatures.length > 16 || signatures.some((sig) => sig.length > 16_384))
    throw new Error("Build profile exceeds its input bounds");
  const json = parseStrict(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (!json.ok) throw new Error("Invalid build profile JSON");
  if (!canonicalProfile(json.value).equals(bytes)) throw new Error("Build profile JSON must be canonical");
  const profile = profileShape.parse(json.value);
  const origin = new URL(profile.origin);
  if (!origin.hostname || (origin.hostname.replace(/\.$/, "") === "wardensec.ai" && origin.pathname !== "/releases/v1"))
    throw new Error("Invalid release origin");
  const root = parseRoot(Buffer.from(profile.root, "utf8"));
  if (!root.ok || root.root.thresholds.release < 2 || !root.root.distinctCustody)
    throw new Error("Build profile requires a distinct-custody release root");
  const keys = parseLicenseKeys({ keys: [profile.licence] });
  if (!keys.ok) throw new Error("Invalid build-profile licence key");
  const counted = countSignatures({
    message: bytes,
    sigs: signatures,
    record: root.root,
    role: "release",
    namespace: PROFILE_NAMESPACE,
    distrusted: new Set(),
  });
  if (thresholdMet(counted, root.root, "release") !== "met")
    throw new Error("Build profile signature threshold not met");
  Object.freeze(profile.licence);
  if (profile.timings) Object.freeze(profile.timings);
  return Object.freeze({
    ...profile,
    bytes: Buffer.from(bytes),
    sha256: digest(bytes),
    [verifiedProfile]: true as const,
  });
}

export const LICENCE_SOURCE = "src/authority/kernel/data/license-keys.json";
const TIMING_SOURCE = "src/authority/kernel/release-timings.ts";
const ORIGIN_SOURCE = "src/awslite/publication-origin.ts";
const KIND_SOURCE = "src/awslite/build-kind.ts";

export function profileSources(profile: VerifiedProfile, root: string): Readonly<Record<string, string>> {
  if (profile[verifiedProfile] !== true || digest(profile.bytes) !== profile.sha256)
    throw new Error("Build profile changed after verification");
  const salt = Buffer.from(profile.root, "utf8");
  const baseRoot = readFileSync(join(root, ROOT_TXT));
  if (digest(salt) === digest(baseRoot)) throw new Error("A profile must use a separate release root");
  const shippedRoot = parseRoot(baseRoot);
  const rigRoot = parseRoot(salt);
  if (
    !shippedRoot.ok ||
    !rigRoot.ok ||
    rigRoot.root.keys.some((key) =>
      shippedRoot.root.keys.some((shippedKey) => shippedKey.key.blob.equals(key.key.blob)),
    )
  )
    throw new Error("Build profile cannot reuse shipped trust keys");
  const keys: { keys: Profile["licence"][] } = JSON.parse(readFileSync(join(root, LICENCE_SOURCE), "utf8"));
  if (keys.keys.some(({ public_key }) => public_key === profile.licence.public_key))
    throw new Error("Build-profile licence key already listed");
  keys.keys.push(profile.licence);
  if (!parseLicenseKeys(keys).ok) throw new Error("Invalid artifact licence list");
  const timings = profile.timings ?? {};
  const constants = {
    AUTHORITY_LOCK_CAP_S: timings.authority_lock_cap_s ?? shipped.AUTHORITY_LOCK_CAP_S,
    AUTHORITY_SETTLE_S: timings.authority_settle_s ?? shipped.AUTHORITY_SETTLE_S,
    CONSOLE_HEALTH_S: timings.console_health_s ?? shipped.CONSOLE_HEALTH_S,
    DEFEND_HOLD_CAP_S: timings.defend_hold_cap_s ?? shipped.DEFEND_HOLD_CAP_S,
    NIGHT_WATCH_REHEARSAL_S: timings.night_watch_rehearsal_s ?? shipped.NIGHT_WATCH_REHEARSAL_S,
  };
  return {
    [ROOT_TXT]: profile.root,
    [ROOT_TS]: rootModuleText(salt),
    [ROOT_PIN]: pinText(readFileSync(join(root, ROOT_PIN), "utf8"), salt),
    [LICENCE_SOURCE]: `${JSON.stringify(keys, null, 2)}\n`,
    [TIMING_SOURCE]: Object.entries(constants)
      .map(([name, value]) => `export const ${name} = ${value};\n`)
      .join(""),
    [ORIGIN_SOURCE]: `export const RELEASE_ORIGIN = ${JSON.stringify(profile.origin)};\n`,
    [KIND_SOURCE]: `export const BUILD_KIND: "commercial" | "community" | "test" = "${profile.kind ?? "test"}";\n`,
  };
}

export function profileArtifactInput(sources: Readonly<Record<string, string>>, root: string): string {
  const configPath = join(root, "tsconfig.build.json");
  const config = ts.getParsedCommandLineOfConfigFile(
    configPath,
    {},
    {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: () => {
        throw new Error("Cannot read artifact compiler options");
      },
    },
  );
  if (config === undefined || config.errors.length) throw new Error("Invalid artifact compiler options");
  const emitted = Object.fromEntries(
    [ROOT_TS, ROOT_PIN, LICENCE_SOURCE, TIMING_SOURCE, KIND_SOURCE, ORIGIN_SOURCE].map((path) => {
      const source = sources[path];
      if (source === undefined) throw new Error(`Missing generated artifact source ${path}`);
      if (!path.endsWith(".ts")) return [path.slice(4), source];
      const result = ts.transpileModule(source, {
        compilerOptions: config.options,
        fileName: join(root, path.replace(/\.ts$/, ".mts")),
        reportDiagnostics: true,
      });
      if (result.diagnostics?.some((entry) => entry.category === ts.DiagnosticCategory.Error))
        throw new Error(`Could not emit artifact module ${path}`);
      return [path.slice(4).replace(/\.ts$/, ".js"), result.outputText];
    }),
  );
  return Buffer.from(JSON.stringify(emitted)).toString("base64");
}

function stageTrackedSymlink(path: string, linkTarget: string, dest: string, artifactRoot: string): void {
  if (isAbsolute(linkTarget)) {
    throw new Error(`Refusing tracked symlink with absolute target: ${path} -> ${linkTarget}`);
  }
  const rootAbs = resolve(artifactRoot);
  const resolved = resolve(dirname(dest), linkTarget);
  const rel = relative(rootAbs, resolved);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`Refusing tracked symlink escaping artifact root: ${path} -> ${linkTarget}`);
  }
  const expected = allowedTrackedSymlinkTarget(path);
  if (expected === undefined || linkTarget !== expected) {
    throw new Error(`Refusing tracked symlink outside allowlist: ${path} -> ${linkTarget}`);
  }
  symlinkSync(linkTarget, dest);
}

function assertWritableArtifactPath(artifactRoot: string, path: string): string {
  if (isAbsolute(path)) {
    throw new Error(`Refusing generated source outside artifact root: ${path}`);
  }
  const rootAbs = resolve(artifactRoot);
  const dest = resolve(rootAbs, path);
  const rel = relative(rootAbs, dest);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`Refusing generated source outside artifact root: ${path}`);
  }
  let cursor = rootAbs;
  for (const segment of rel.split(sep)) {
    cursor = join(cursor, segment);
    const stat = lstatSync(cursor, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) {
      throw new Error(`Refusing generated source at symlink: ${path}`);
    }
  }
  return dest;
}

export async function withProfileBundleSources<T>(
  root: string,
  sources: Readonly<Record<string, string>>,
  use: (artifactRoot: string) => Promise<T>,
): Promise<T> {
  const artifactRoot = makeTempDir("warden-profile-artifacts-", tmpdir());
  try {
    const paths = gitSource(root, ["ls-files", "-z"]).split("\0").filter(Boolean);
    for (const path of paths) {
      const src = join(root, path);
      const target = join(artifactRoot, path);
      mkdirSync(dirname(target), { recursive: true });
      if (lstatSync(src).isSymbolicLink()) stageTrackedSymlink(path, readlinkSync(src), target, artifactRoot);
      else cpSync(src, target, { verbatimSymlinks: true });
    }
    symlinkSync(join(root, "node_modules"), join(artifactRoot, "node_modules"), "dir");
    for (const [path, bytes] of Object.entries(sources)) {
      writeFileSync(assertWritableArtifactPath(artifactRoot, path), bytes);
    }
    return await use(artifactRoot);
  } finally {
    rmSync(artifactRoot, { recursive: true, force: true });
  }
}

function gitSource(root: string, args: readonly string[]): string {
  const result = git(root, args);
  if (result.status !== 0) throw new Error("Could not read the exact artifact source");
  return result.out;
}

export function assertBuildSource(
  root: string,
  commit: string,
  out: string,
  read: (root: string, args: readonly string[]) => string = gitSource,
): void {
  const readGit = (...args: string[]) => read(root, args);
  if (readGit("rev-parse", "HEAD").trim() !== commit || readGit("status", "--porcelain=v1", "--untracked-files=no"))
    throw new Error("Artifact build requires the exact commit with zero tracked changes");
  const output = relative(resolve(root), resolve(out));
  const ignoredOutput = output && !output.startsWith("..") ? `${output}/` : "";
  if (
    readGit("ls-files", "-z", "--others", "--exclude-standard")
      .split("\0")
      .some((path) => path && (!ignoredOutput || !path.startsWith(ignoredOutput)))
  )
    throw new Error("Artifact build requires zero added source paths");
}
