import { createHash, randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { open, unlink } from "node:fs/promises";
import { join } from "node:path";
import { freshPrivateDirectory } from "./channel.js";

// The viewer helper the host starts after verified teardown is one file whose SHA-256 the release build fixed. The
// host reads it once, refuses anything but a regular file no other user can write whose digest is the expected one,
// and starts only a private copy of exactly the bytes it checked.

export const HELPER_BYTES = 16 * 1024 * 1024;

export type HelperProblem = "unsigned" | "missing" | "unsafe" | "tampered";

const WORDS: Readonly<Record<HelperProblem, string>> = {
  unsigned: "This build carries no signed digest for the local viewer helper, so it starts none.",
  missing: "The local viewer helper is not on this machine.",
  unsafe: "The local viewer helper is not a regular file that only you or the system can change.",
  tampered: "The local viewer helper does not match the digest this release signed.",
};

export class HelperRefused extends Error {
  override readonly name = "HelperRefused";
  constructor(readonly problem: HelperProblem) {
    super(`TRIAL_HELPER_${problem.toUpperCase()}: ${WORDS[problem]}`);
  }
}

const DIGEST = /^[0-9a-f]{64}$/;

function code(error: unknown): string | undefined {
  return error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined;
}

export async function readVerifiedHelper(file: string, sha256: string | undefined): Promise<Buffer> {
  if (sha256 === undefined || !DIGEST.test(sha256)) throw new HelperRefused("unsigned");
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK).catch(
    (error: unknown) => {
      throw new HelperRefused(code(error) === "ENOENT" ? "missing" : "unsafe");
    },
  );
  try {
    const info = await handle.stat();
    const uid = process.getuid?.();
    if (
      !info.isFile() ||
      info.size === 0 ||
      info.size > HELPER_BYTES ||
      (info.mode & 0o022) !== 0 ||
      (info.uid !== uid && info.uid !== 0)
    )
      throw new HelperRefused("unsafe");
    const bytes = Buffer.alloc(info.size);
    for (let offset = 0; offset < bytes.length; ) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) throw new HelperRefused("tampered");
      offset += bytesRead;
    }
    if (createHash("sha256").update(bytes).digest("hex") !== sha256) throw new HelperRefused("tampered");
    return bytes;
  } finally {
    await handle.close();
  }
}

export interface StagedHelper {
  readonly path: string;
  remove(): Promise<void>;
}

// A private copy, written once with O_EXCL into a mode 0700 directory this run creates (one that already exists is
// refused), and checked again before it is handed back: what the host starts is the file it verified, not a path
// someone can swap after the check.
export async function stageVerifiedHelper(
  file: string,
  sha256: string | undefined,
  directory: string,
): Promise<StagedHelper> {
  const bytes = await readVerifiedHelper(file, sha256);
  const { path: root } = await freshPrivateDirectory(directory);
  const path = join(root, `viewer-${randomBytes(16).toString("hex")}.mjs`);
  const handle = await open(
    path,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  const remove = () =>
    unlink(path).catch((error: unknown) => {
      if (code(error) !== "ENOENT") throw error;
    });
  try {
    await readVerifiedHelper(path, sha256);
  } catch (error) {
    await remove();
    throw error;
  }
  return { path, remove };
}
