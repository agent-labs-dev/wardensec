import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import type { IncomingMessage } from "node:http";
import { request } from "node:https";
import { join } from "node:path";
import { TLSSocket } from "node:tls";
import { checkSetupLicenseText, MAX_LICENSE_FILE_BYTES } from "../license/boot.js";
import { ExitCode } from "../model/exit.js";

export const DEPLOYMENT_LICENCE_FILE = "deployment.license";
const RECORD_FILE = "deployment.sha256";
const MAX_RESPONSE = 128 * 1024;
const MAX_RECORD = 512;
const OFFLINE = "To set up offline, use --license <file> with the licence file from the deployment's page.";

type Reply = { bytes: Buffer } | { failure: string };

const INCOMPLETE =
  "The site did not return a complete answer. The code may already be used. If the same command now says it was used, make a new install command on the deployment's page.";
const UNREACHABLE = "The site could not be reached before sending the code. Check your connection and try again.";
const INVALID =
  "The site did not return a valid licence. Make a new install command on the deployment's page and try again.";

function endpoint(origin: string): URL | null {
  try {
    const url = new URL(origin);
    if (
      url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      url.pathname === "/"
    ) {
      return new URL("/api/deployments/redeem", url);
    }
  } catch {
    // Do not print any part of the input.
  }
  return null;
}

async function exchange(url: URL, code: string, timeoutMs: number): Promise<Reply> {
  const body = JSON.stringify({ code });
  const abort = new AbortController();
  const deadline = setTimeout(() => abort.abort(), timeoutMs);
  let sent = false;
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      // Use the setup process's HTTPS agent, including its existing proxy and CA configuration.
      const req = request(
        url,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "text/plain",
            "content-length": Buffer.byteLength(body),
          },
          signal: abort.signal,
        },
        resolve,
      );
      req.once("error", reject);
      req.once("socket", (socket) => {
        const send = () => {
          if (abort.signal.aborted || req.destroyed) return;
          sent = true;
          req.end(body);
        };
        // Do not queue the POST until the destination's TLS handshake succeeds.
        if (req.reusedSocket || (socket instanceof TLSSocket && socket.authorized)) send();
        else socket.once("secureConnect", send);
      });
    });
    try {
      if (response.statusCode === 404) {
        return {
          failure:
            "The code was unknown, already used or expired. Make a new install command on the deployment's page.",
        };
      }
      if (response.statusCode === 429) return { failure: "Too many attempts. Wait a few minutes and try again." };
      if (response.statusCode !== 200) return { failure: INCOMPLETE };

      if (Number(response.headers["content-length"]) > MAX_RESPONSE) return { failure: INCOMPLETE };
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of response as AsyncIterable<Buffer>) {
        size += chunk.length;
        if (size > MAX_RESPONSE) return { failure: INCOMPLETE };
        chunks.push(chunk);
      }
      if (!response.complete) return { failure: INCOMPLETE };
      if (response.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "text/plain") {
        return { failure: INVALID };
      }
      return { bytes: Buffer.concat(chunks, size) };
    } finally {
      response.destroy();
    }
  } catch {
    return { failure: sent ? INCOMPLETE : UNREACHABLE };
  } finally {
    clearTimeout(deadline);
  }
}

async function readCode(input: AsyncIterable<Buffer>): Promise<string | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of input) {
    size += chunk.length;
    if (size > 32) return null;
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks, size)
    .toString("utf8")
    .replace(/\r?\n$/, "");
  if (text.length !== 30) return null;
  const match = /^wdd-([0-9A-HJKMNP-TV-Z]{26})$/i.exec(text);
  return match?.[1] === undefined ? null : `wdd-${match[1].toUpperCase()}`;
}

function sha256(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function readSaved(path: string, limit: number) {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  try {
    const stat = fstatSync(fd, { bigint: true });
    if (!stat.isFile() || stat.nlink !== 1n) throw new Error("Unsafe deployment file");
    if (stat.size > BigInt(limit)) return null;
    const bytes = Buffer.alloc(Number(stat.size));
    let offset = 0;
    while (offset < bytes.length) {
      const read = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (read === 0) return null;
      offset += read;
    }
    return { bytes, identity: `${stat.ino} ${sha256(bytes)}` };
  } finally {
    closeSync(fd);
  }
}

function verified(bytes: Buffer, now: () => number) {
  const boot = checkSetupLicenseText(bytes.toString("utf8"), now());
  if (boot.kind !== "checked" || (boot.status.state !== "valid" && boot.status.state !== "expiring")) return undefined;
  return boot.status.license;
}

function matchingRecord(record: Buffer | undefined, identity: string): string | undefined {
  return record
    ?.toString("ascii")
    .split("\n")
    .find((line) => /^[0-9a-f]{64} /.test(line) && line.slice(65) === identity);
}

interface DeploymentIo {
  stdin: AsyncIterable<Buffer>;
  dataDir: string;
  legacyDataDir?: string;
  stdout: (line: string) => void;
  stderr: (line: string) => void;
  now: () => number;
  timeoutMs?: number;
}

export async function redeemDeployment(args: readonly string[], io: DeploymentIo): Promise<number> {
  const fail = (message: string) => {
    io.stderr(`${message} ${OFFLINE}\n`);
    return ExitCode.FAILED;
  };
  const [origin, hostPath] = args;
  const url = origin === undefined ? null : endpoint(origin);
  if (args.length !== 2 || hostPath === undefined || url === null) {
    return fail("Setup needs the launcher's HTTPS site address. Run the install command from the deployment's page.");
  }

  let code: string | null;
  try {
    code = await readCode(io.stdin);
  } catch {
    code = null;
  }
  if (code === null) return fail("Copy the install command from the deployment's page.");

  const licence = join(io.dataDir, DEPLOYMENT_LICENCE_FILE);
  const record = join(io.dataDir, RECORD_FILE);
  const codeHash = sha256(code);
  let previous: string | undefined;
  let oldRecord: Buffer | undefined;
  let legacy: Buffer | undefined;
  try {
    const saved = readSaved(licence, MAX_LICENSE_FILE_BYTES);
    const stored = readSaved(record, MAX_RECORD);
    if (stored === null) throw new Error("Unreadable deployment record");
    oldRecord = stored?.bytes;
    if (saved) {
      previous = matchingRecord(oldRecord, saved.identity);
      if (previous?.startsWith(codeHash)) {
        const licenceInfo = verified(saved.bytes, io.now);
        if (licenceInfo === undefined) {
          return fail("The saved licence is no longer valid. Make a new install command on the deployment's page.");
        }
        io.stdout(
          `Using the saved licence ${licenceInfo.license_id} (expires ${licenceInfo.expires_at}) at ${hostPath}.\n`,
        );
        return ExitCode.OK;
      }
    }
    if (io.legacyDataDir !== undefined) {
      const oldLicence = readSaved(join(io.legacyDataDir, DEPLOYMENT_LICENCE_FILE), MAX_LICENSE_FILE_BYTES);
      const oldReceipt = readSaved(join(io.legacyDataDir, RECORD_FILE), MAX_RECORD);
      if (oldLicence && oldReceipt && matchingRecord(oldReceipt.bytes, oldLicence.identity)?.startsWith(codeHash)) {
        legacy = oldLicence.bytes;
        if (verified(legacy, io.now) === undefined)
          return fail("The saved licence is no longer valid. Make a new install command on the deployment's page.");
      }
    }
  } catch {
    return fail(
      `Setup could not safely read the deployment files beside ${hostPath}. Check that they are regular files with one link each and try again.`,
    );
  }

  const reply = legacy === undefined ? await exchange(url, code, io.timeoutMs ?? 15_000) : { bytes: legacy };
  if ("failure" in reply) return fail(reply.failure);
  if (reply.bytes.length > MAX_LICENSE_FILE_BYTES) return fail(INVALID);

  let stage: string | undefined;
  try {
    if (verified(reply.bytes, io.now) === undefined) return fail(INVALID);
    stage = mkdtempSync(join(io.dataDir, ".deployment-"));
    const newLicence = join(stage, DEPLOYMENT_LICENCE_FILE);
    const newRecord = join(stage, RECORD_FILE);
    writeFileSync(newLicence, reply.bytes, { mode: 0o600 });

    const inode = lstatSync(newLicence, { bigint: true }).ino;
    // The licence rename commits the pair. Until then the old file still matches its own record line.
    const pair = `${codeHash} ${inode} ${sha256(reply.bytes)}\n`;
    writeFileSync(newRecord, previous === undefined ? pair : `${pair}${previous}\n`, { mode: 0o600 });
    const backup = join(stage, "previous");
    if (oldRecord !== undefined) writeFileSync(backup, oldRecord, { mode: 0o600 });
    renameSync(newRecord, record);
    try {
      renameSync(newLicence, licence);
    } catch (error) {
      if (oldRecord === undefined) rmSync(record);
      else renameSync(backup, record);
      throw error;
    }

    io.stdout(
      `${legacy === undefined ? "Saved the deployment licence" : "Reused the licence saved by the earlier launcher"} at ${hostPath}.\n`,
    );
    return ExitCode.OK;
  } catch {
    return fail(
      "Setup could not save the licence. Check that the data directory is writable and make a new install command on the deployment's page.",
    );
  } finally {
    if (stage !== undefined) rmSync(stage, { recursive: true, force: true });
  }
}
