import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { CAPABILITIES_FILE } from "../src/install/bundle.js";
import { APPLIER_STACK, LAMBDA_BUILD, LAMBDA_ENTRIES } from "../src/install/contract.js";
import { RELEASE_MANIFEST_FILES } from "../src/install/release.js";
import { PSL_FILE } from "../src/model/psl.js";
import { RUNNER_LOCK_FILE, RUNNER_PRICES_FILE } from "../src/proof/runner/lambda.js";
import { PROOF_FILES } from "../src/release/files.js";
import { stripJsComments, thirdPartyNotices } from "./release/shipped.js";
import { TrustPathError, trustPathZip } from "./release/zip.js";
import { type ZipFile, zip, zipEntry, zipNames } from "./zip.js";

// The Lambda bundles of a release: the launch helper and the setup responder, each a zip holding index.js and the data
// files it reads beside it.

export const SECTION = "§3.8";
export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const SHA256SUMS = "SHA256SUMS";

// The bundle is CommonJS (a .js file in a zip with no package.json is CommonJS to the runtime), so import.meta.url,
// which the Public Suffix List loader falls back to, is replaced by the file's own URL rather than left empty.
const IMPORT_META_URL = "__wardensec_import_meta_url";
const IMPORT_META_BANNER = `const ${IMPORT_META_URL} = require("node:url").pathToFileURL(__filename).href;`;

// The trust-path zips: functions on the trust paths that import no package.
export const BUNDLE_ENTRIES = {
  applier: {
    entry: "src/applier/handler.ts",
    export: ["handler", "handlerEcs", "handlerEks", "fuseHandlerEcs", "fuseHandlerEks"],
    zip: "wardensec-applier.zip",
    files: [LAMBDA_BUILD.bundle],
  },
  notary: {
    entry: "src/notary/handler.ts",
    export: "handler",
    zip: "wardensec-notary.zip",
    files: [LAMBDA_BUILD.bundle],
  },
  // the signer, a pinned function behind the edge, launched by wardensec-edge.yaml.
  signer: {
    entry: "src/signer/lambda.ts",
    export: "handler",
    zip: "wardensec-signer.zip",
    files: [LAMBDA_BUILD.bundle],
  },
  // the Defend verifier, a closed graph (tools/verifier-imports.test.ts); built when asked for.
  verifier: {
    entry: "src/verifier/main.ts",
    // one zip, four functions; wardensec-defend-intake's Handler is index.intake, wardensec-defend-plan's index.plan,
    // wardensec-defend-orders' index.orders.
    export: ["handler", "intake", "plan", "orders"],
    zip: "wardensec-verifier.zip",
    files: [LAMBDA_BUILD.bundle],
  },
  // the fence writer, one per Defend account, launched by wardensec-member-defend.yaml.
  "fence-writer": {
    entry: "src/fence-writer/index.ts",
    export: "handler",
    zip: "wardensec-fence-writer.zip",
    files: [LAMBDA_BUILD.bundle],
  },
  // The checks function behind the read-only Check buttons, launched by wardensec-hub.yaml.
  checks: {
    entry: "src/checks/handler.ts",
    export: "handler",
    zip: "wardensec-checks.zip",
    files: [LAMBDA_BUILD.bundle],
  },
  // The install gate, one zip for its four functions (head, hands, retire, retire-kube), told apart at run time by the
  // function name the runtime gives (src/gate/handler.ts).
  gate: {
    entry: "src/gate/handler.ts",
    export: "handler",
    zip: "wardensec-gate.zip",
    files: [LAMBDA_BUILD.bundle],
  },
} as const;

// functions a release carries that are not on the trust path, so they are bundled: the advisory fetch function verifies
// the feed with the feed's own schemas (src/advisories/format.ts, which a trust-path closure refuses for its package),
// and nothing it writes is trusted without the scanner verifying it again.
export const RELEASED_BUNDLED_ENTRIES = {
  advisories: {
    entry: "src/advisories/lambda.ts",
    // wardensec-advisories is index.handler; wardensec-sbom is index.sbom.
    export: ["handler", "sbom"],
    zip: "wardensec-advisories.zip",
    files: [LAMBDA_BUILD.bundle, LAMBDA_BUILD.notices],
  },
} as const;

// The three Proof functions stay outside product releases. They remain buildable by name
// (`--only`) so their tests keep running, and no release carries them: RELEASED_BUNDLED_KEYS does not list them.
export const PROOF_BUNDLED_ENTRIES = {
  // the Proof runner (src/proof/runner/lambda.ts): off the trust path, since every write it asks for goes through the
  // run session the signed order bounds. It reads the release's models.lock and price table beside the bundle.
  "proof-runner": {
    entry: "src/proof/runner/lambda.ts",
    export: "handler",
    zip: PROOF_FILES.runner,
    files: [LAMBDA_BUILD.bundle, LAMBDA_BUILD.notices, RUNNER_LOCK_FILE, RUNNER_PRICES_FILE],
  },
  // Proof-Stop, the kill switch (src/proof/stop-fn.ts): the module's R6 function, launched from the release bucket.
  "proof-stop": {
    entry: "src/proof/stop-fn.ts",
    export: "handler",
    zip: PROOF_FILES.stop,
    files: [LAMBDA_BUILD.bundle, LAMBDA_BUILD.notices],
  },
  // the attestor (src/proof/attestor-fn.ts): the module's R7 function, which signs a run's records with the estate key.
  "proof-attestor": {
    entry: "src/proof/attestor-fn.ts",
    export: "handler",
    zip: PROOF_FILES.attestor,
    files: [LAMBDA_BUILD.bundle, LAMBDA_BUILD.notices],
  },
} as const;

export const FUNCTION_ENTRIES = {
  ...LAMBDA_ENTRIES,
  ...BUNDLE_ENTRIES,
  ...RELEASED_BUNDLED_ENTRIES,
  ...PROOF_BUNDLED_ENTRIES,
} as const;
export type LambdaKey = keyof typeof FUNCTION_ENTRIES;
export type BundleKey = keyof typeof BUNDLE_ENTRIES;
/** The install's functions; a build not told `--only` makes these and DEFAULT_BUNDLES. */
export const LAMBDA_KEYS = Object.keys(LAMBDA_ENTRIES) as LambdaKey[];
export const BUNDLE_KEYS = Object.keys(BUNDLE_ENTRIES) as BundleKey[];
/** The bundled functions a release carries beside the trust-path zips. */
export const RELEASED_BUNDLED_KEYS = Object.keys(RELEASED_BUNDLED_ENTRIES) as LambdaKey[];
/** The Proof's three functions: internal, built by name and never by a release build. */
export const PROOF_BUNDLE_KEYS = [
  "proof-runner",
  "proof-stop",
  "proof-attestor",
] as const satisfies readonly LambdaKey[];
/** The deployment bundles supplied with the default install build. */
export const DEFAULT_BUNDLES: readonly BundleKey[] = ["applier", "signer", "verifier"];
const FUNCTION_KEYS = Object.keys(FUNCTION_ENTRIES) as LambdaKey[];

function isBundle(key: LambdaKey): key is BundleKey {
  return Object.hasOwn(BUNDLE_ENTRIES, key);
}

export class BuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BuildError";
  }
}

// The archive writer and reader live in tools/zip.ts, which costs nothing but node:zlib; they are re-exported here
// because this module was their address first and the release tooling reads them by that name.
export { type ZipFile, zip, zipEntry, zipNames };

export async function bundleJs(key: LambdaKey, root = ROOT): Promise<Buffer> {
  return (await bundleWithInputs(key, root)).js;
}

/** The bundle and every source file esbuild put in it. A trust-path zip is never bundled: esbuild touches none of it. */
export async function bundleWithInputs(key: LambdaKey, root = ROOT): Promise<{ js: Buffer; inputs: string[] }> {
  if (isBundle(key)) {
    throw new BuildError(
      `${BUNDLE_ENTRIES[key].zip} is a trust-path zip, built without a bundler (tools/release/zip.ts)`,
    );
  }
  return await bundleEntry(FUNCTION_ENTRIES[key].entry, root);
}

/** One entry file bundled the way every Lambda here is: the same target, externals, banner and comment stripping. */
export async function bundleEntry(entry: string, root = ROOT): Promise<{ js: Buffer; inputs: string[] }> {
  const result = await build({
    absWorkingDir: root,
    preserveSymlinks: true,
    entryPoints: [entry],
    outfile: LAMBDA_BUILD.bundle,
    bundle: true,
    write: false,
    platform: "node",
    target: [`node${LAMBDA_BUILD.runtime.replace(/^nodejs/, "").replace(/\.x$/, "")}`],
    // CommonJS, so `exports.handler` is what the runtime's `index.handler` finds.
    format: "cjs",
    external: [...LAMBDA_BUILD.external],
    metafile: true,
    sourcemap: false,
    minify: false,
    treeShaking: true,
    legalComments: "none",
    logLevel: "silent",
    define: { "import.meta.url": IMPORT_META_URL },
    banner: { js: IMPORT_META_BANNER },
  });
  const file = result.outputFiles?.[0];
  if (file === undefined) throw new BuildError(`${entry} produced no bundle`);
  const inputs = Object.keys(result.metafile?.inputs ?? {}).sort();
  // The bundler keeps its own comments (each module's path, purity annotations) unless it minifies; the release ships
  // the same program without them, and the licence texts it dropped travel in NOTICES_FILE.
  return { js: Buffer.from(stripJsComments(file.text), "utf8"), inputs };
}

/** A trust-path zip and what is in it: every file name, the source behind each emitted file, the node: builtins. */
export interface TrustPathBuild {
  archive: Buffer;
  files: string[];
  inputs: string[];
  builtins: string[];
}

/** Build one trust-path zip with the compiler alone (tools/release/zip.ts); a refusal is a BuildError. */
export function trustPathBuild(key: BundleKey, root = ROOT): TrustPathBuild {
  const entry = BUNDLE_ENTRIES[key];
  try {
    return trustPathZip(entry.entry, entry.export, root);
  } catch (e) {
    if (e instanceof TrustPathError) throw new BuildError(`${entry.zip}: ${e.message}`);
    throw e;
  }
}

export interface BuiltLambda {
  key: LambdaKey;
  zipName: string;
  files: string[];
  archive: Buffer;
  /** The zip's SHA-256 in hex: the form release.txt and SHA256SUMS carry. */
  sha256: string;
  /** The same digest in base64: the form Lambda's CodeSha256 carries (integrity item 2). */
  codeSha256: string;
}

export function sha256Of(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Lambda's CodeSha256 for a hex SHA-256: the same 32 bytes in base64. A template pins a function version with it from
 * the adopted release's hex digest, so anything but exactly 64 lowercase hex characters is refused.
 */
export function codeSha256OfHex(hex: string): string {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new BuildError("a SHA-256 digest is 64 lowercase hex characters");
  return Buffer.from(hex, "hex").toString("base64");
}

/** The hex SHA-256 for a Lambda CodeSha256; the inverse of codeSha256OfHex. */
export function hexOfCodeSha256(b64: string): string {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(b64)) throw new BuildError("a CodeSha256 is 44 base64 characters");
  const bytes = Buffer.from(b64, "base64");
  if (bytes.length !== 32 || bytes.toString("base64") !== b64) throw new BuildError("a CodeSha256 is 32 bytes");
  return bytes.toString("hex");
}

export async function buildLambda(
  key: LambdaKey,
  opts: { root?: string; capabilities?: Buffer } = {},
): Promise<BuiltLambda> {
  const root = opts.root ?? ROOT;
  if (isBundle(key)) {
    const t = trustPathBuild(key, root);
    return {
      key,
      zipName: BUNDLE_ENTRIES[key].zip,
      files: t.files,
      archive: t.archive,
      sha256: sha256Of(t.archive),
      codeSha256: createHash("sha256").update(t.archive).digest("base64"),
    };
  }
  const entry = FUNCTION_ENTRIES[key];
  const bundle = await bundleWithInputs(key, root);
  const files: ZipFile[] = [{ name: LAMBDA_BUILD.bundle, data: bundle.js }];
  for (const name of entry.files) {
    if (name === LAMBDA_BUILD.bundle) continue;
    if (name === LAMBDA_BUILD.notices) {
      files.push({ name, data: Buffer.from(thirdPartyNotices(bundle.inputs, root), "utf8") });
    } else if (name === RUNNER_LOCK_FILE) {
      files.push({ name, data: readFileSync(join(root, RUNNER_LOCK_FILE)) });
    } else if (name === RUNNER_PRICES_FILE) {
      files.push({ name, data: readFileSync(join(root, "data", RUNNER_PRICES_FILE)) });
    } else if (name === PSL_FILE) {
      files.push({ name, data: readFileSync(join(root, "data", PSL_FILE)) });
    } else if (name === CAPABILITIES_FILE) {
      if (opts.capabilities === undefined) {
        throw new BuildError(
          `${entry.zip} carries ${CAPABILITIES_FILE}: build it first with npm run capabilities -- --values <values file> --release <release> --out <dir>/${CAPABILITIES_FILE}`,
        );
      }
      files.push({ name, data: opts.capabilities });
    } else {
      throw new BuildError(`${entry.zip} names a file this builder does not know how to produce: ${name}`);
    }
  }
  const archive = zip(files);
  return {
    key,
    zipName: entry.zip,
    files: files.map((f) => f.name).sort(),
    archive,
    sha256: sha256Of(archive),
    codeSha256: createHash("sha256").update(archive).digest("base64"),
  };
}

// The digests the release publishes: every file of a release but release.json and SHA256SUMS, which cannot name their
// own.
export function sha256sumsText(entries: readonly { name: string; sha256: string }[]): string {
  return `${[...entries]
    .sort((a, b) => (a.name < b.name ? -1 : 1))
    .map((e) => `${e.sha256}  ${e.name}`)
    .join("\n")}\n`;
}

export function releaseDigests(outDir: string): { name: string; sha256: string }[] {
  const names = new Set([...RELEASE_MANIFEST_FILES, `${APPLIER_STACK}.yaml`, BUNDLE_ENTRIES.applier.zip]);
  return [...names]
    .filter((name) => existsSync(join(outDir, name)))
    .map((name) => ({
      name,
      sha256: sha256Of(readFileSync(join(outDir, name))),
    }));
}

interface Args {
  out: string;
  root: string;
  capabilities?: string;
  only?: LambdaKey;
}

const USAGE =
  "usage: build-lambda --out <dir> [--root <dir>] [--capabilities <file>] [--only helper|responder|applier|notary|signer|verifier]";

export function parseArgs(argv: readonly string[]): Args {
  const args: Args = { out: "", root: ROOT };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    const value = argv[i + 1];
    const take = (): string => {
      if (value === undefined) throw new BuildError(`${a} needs a value. ${USAGE}`);
      i++;
      return value;
    };
    if (a === "--out") args.out = take();
    else if (a === "--root") args.root = take();
    else if (a === "--capabilities") args.capabilities = take();
    else if (a === "--only") {
      const key = take();
      if (!FUNCTION_KEYS.includes(key as LambdaKey)) throw new BuildError(`--only is ${FUNCTION_KEYS.join(" or ")}.`);
      args.only = key as LambdaKey;
    } else throw new BuildError(`unknown argument ${a}. ${USAGE}`);
  }
  if (args.out === "") throw new BuildError(`--out is required. ${USAGE}`);
  return args;
}

export async function main(argv: readonly string[], stdout: (s: string) => void): Promise<number> {
  const args = parseArgs(argv);
  const root = resolve(args.root);
  const outDir = resolve(root, args.out);
  mkdirSync(outDir, { recursive: true });
  const capabilitiesPath = resolve(root, args.capabilities ?? join(outDir, CAPABILITIES_FILE));
  const keys = args.only === undefined ? [...LAMBDA_KEYS, ...DEFAULT_BUNDLES] : [args.only];
  for (const key of keys) {
    const needsCapabilities = (FUNCTION_ENTRIES[key].files as readonly string[]).includes(CAPABILITIES_FILE);
    const built = await buildLambda(key, {
      root,
      ...(needsCapabilities && existsSync(capabilitiesPath) ? { capabilities: readFileSync(capabilitiesPath) } : {}),
    });
    writeFileSync(join(outDir, built.zipName), built.archive);
    stdout(`${built.zipName}: ${built.archive.length} bytes, ${built.files.join(" + ")}, sha256 ${built.sha256}\n`);
  }
  const digests = releaseDigests(outDir);
  writeFileSync(join(outDir, SHA256SUMS), sha256sumsText(digests), "utf8");
  stdout(`${SHA256SUMS}: ${digests.length} file(s)\n`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2), (s) => process.stdout.write(s)).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`build-lambda: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = 1;
    },
  );
}
