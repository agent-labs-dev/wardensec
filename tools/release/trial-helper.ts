// biome-ignore lint/style/noRestrictedImports: the release tool copies local image files through the engine.
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { rmdir, unlink } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildSync } from "esbuild";
import { freshPrivateDirectory } from "../../src/trial/channel.js";
import { readVerifiedHelper } from "../../src/trial/helper.js";

// The local trial's two host files, each one self-contained ES module built from the committed source with no
// timestamp, path or environment in its bytes: the viewer helper (the post-broker loopback viewer and the closure it
// runs) and the host entry that starts it. The viewer's SHA-256 is compiled into the host entry, which refuses to
// start any viewer whose bytes differ (src/trial/helper.ts). The release build writes both with
// `tsx tools/release/trial-helper.ts <directory>`.

export const ROOT = fileURLToPath(new URL("../..", import.meta.url));
export const TRIAL_VIEWER_ENTRY = "src/trial/viewer-process.ts";
export const TRIAL_HOST_ENTRY = "src/trial/host-entry.ts";
export const TRIAL_VIEWER_FILE = "trial-viewer.mjs";
export const TRIAL_HOST_FILE = "trial-host.mjs";
/** The identifier the host entry reads its signed viewer digest from; the build replaces it with the literal. */
export const VIEWER_DIGEST_NAME = "__WD_TRIAL_VIEWER_SHA256__";

export interface TrialBundle {
  readonly bytes: Buffer;
  readonly sha256: string;
  /** Every source file the bundle carries, relative to the checkout. */
  readonly inputs: readonly string[];
  /** The modules it leaves to the runtime: Node's own, by name. */
  readonly imports: readonly string[];
}

function bundle(root: string, entry: string, define: Record<string, string>): TrialBundle {
  const result = buildSync({
    absWorkingDir: root,
    entryPoints: [entry],
    outfile: "trial.mjs",
    bundle: true,
    write: false,
    platform: "node",
    format: "esm",
    target: ["node22"],
    metafile: true,
    sourcemap: false,
    minify: false,
    treeShaking: true,
    legalComments: "none",
    // Paths as the checkout names them, so a linked dependency directory leaves no trace in the bytes.
    preserveSymlinks: true,
    charset: "utf8",
    logLevel: "silent",
    define,
  });
  const file = result.outputFiles[0];
  const output = Object.values(result.metafile.outputs)[0];
  if (result.outputFiles.length !== 1 || file === undefined || output === undefined)
    throw new Error("TRIAL_HELPER_BUNDLE_SHAPE");
  const bytes = Buffer.from(file.contents);
  return {
    bytes,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    inputs: Object.keys(result.metafile.inputs).sort(),
    imports: [...new Set(output.imports.filter(({ external }) => external).map(({ path }) => path))].sort(),
  };
}

export function buildTrialViewer(root: string = ROOT): TrialBundle {
  return bundle(root, TRIAL_VIEWER_ENTRY, {});
}

export function buildTrialHost(viewerSha256: string, root: string = ROOT): TrialBundle {
  if (!/^[0-9a-f]{64}$/.test(viewerSha256)) throw new Error("TRIAL_HELPER_DIGEST");
  return bundle(root, TRIAL_HOST_ENTRY, { [VIEWER_DIGEST_NAME]: JSON.stringify(viewerSha256) });
}

export function buildTrialHelpers(root: string = ROOT): { viewer: TrialBundle; host: TrialBundle } {
  const viewer = buildTrialViewer(root);
  return { viewer, host: buildTrialHost(viewer.sha256, root) };
}

type Engine = (args: string[]) => Promise<string>;

const localDocker: Engine = (args) =>
  new Promise((resolve, reject) => {
    execFile(
      "/usr/bin/docker",
      ["--host", "unix:///var/run/docker.sock", ...args],
      {
        env: {},
        timeout: 30_000,
        maxBuffer: 128 * 1024,
      },
      (error, stdout) => {
        if (error) reject(new Error("TRIAL_HELPER_ENGINE"));
        else resolve(stdout);
      },
    );
  });

// Use the image ID and digests from the verified release. The copy container
// never starts, and both files are checked in a directory created for this copy.
export async function extractTrialHelpers(
  input: { image: string; directory: string; viewerSha256: string; hostSha256: string },
  engine: Engine = localDocker,
) {
  const { image, directory, viewerSha256, hostSha256 } = input;
  const digest = /^[a-f0-9]{64}$/;
  if (
    !image.startsWith("sha256:") ||
    !digest.test(image.slice(7)) ||
    !digest.test(viewerSha256) ||
    !digest.test(hostSha256)
  )
    throw new Error("TRIAL_HELPER_BINDING");
  if ((await engine(["image", "inspect", "--format", "{{.Id}}", image])).trim() !== image)
    throw new Error("TRIAL_HELPER_IMAGE");
  const name = `wd-trial-helpers-${randomBytes(16).toString("hex")}`;
  const containers = () => engine(["container", "ls", "--all", "--format", "{{.Names}}"]);
  const requireAbsent = async () => {
    const names = (await containers()).split("\n").filter(Boolean);
    if (names.includes(name) || names.some((value) => !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(value)))
      throw new Error("TRIAL_HELPER_CONTAINER");
  };
  await requireAbsent();
  const root = (await freshPrivateDirectory(directory)).path;
  const paths = { viewer: join(root, TRIAL_VIEWER_FILE), host: join(root, TRIAL_HOST_FILE) };
  try {
    try {
      await engine([
        "create",
        "--name",
        name,
        "--pull",
        "never",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:ro,nosuid,nodev,noexec",
        image,
      ]);
      await engine(["cp", `${name}:/opt/wardensec/trial/${TRIAL_VIEWER_FILE}`, paths.viewer]);
      await engine(["cp", `${name}:/opt/wardensec/trial/${TRIAL_HOST_FILE}`, paths.host]);
    } finally {
      await engine(["rm", "--volumes", name]);
      await requireAbsent();
    }
    await readVerifiedHelper(paths.viewer, viewerSha256);
    await readVerifiedHelper(paths.host, hostSha256);
    return paths;
  } catch (error) {
    await Promise.allSettled([unlink(paths.viewer), unlink(paths.host)]);
    await rmdir(root).catch(() => undefined);
    throw error;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [out, image, directory, viewerSha256, hostSha256, ...extra] = process.argv.slice(2);
  if (out === "--extract" && image && directory && viewerSha256 && hostSha256 && !extra.length) {
    await extractTrialHelpers({ image, directory, viewerSha256, hostSha256 });
  } else {
    if (!out || out === "--extract" || image !== undefined)
      throw new Error(
        "usage: trial-helper <directory> | trial-helper --extract <image ID> <directory> <viewer digest> <host digest>",
      );
    const { viewer, host } = buildTrialHelpers();
    writeFileSync(join(out, TRIAL_VIEWER_FILE), viewer.bytes, { mode: 0o644 });
    writeFileSync(join(out, TRIAL_HOST_FILE), host.bytes, { mode: 0o644 });
    process.stdout.write(`${viewer.sha256}  ${TRIAL_VIEWER_FILE}\n${host.sha256}  ${TRIAL_HOST_FILE}\n`);
  }
}
