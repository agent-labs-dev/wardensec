import { randomBytes } from "node:crypto";
import { constants, type Stats } from "node:fs";
import { lstat, mkdir, open, readdir, realpath, rename, rmdir, unlink } from "node:fs/promises";
import { join, resolve } from "node:path";
import { z } from "zod";
import { sha256Hex } from "../model/primitives.js";
import { canonical } from "../policy/canonical.js";
import { budgets, type Manifest, type ReleaseBinding } from "./contract.js";
import type { TrialSigner } from "./host-seal.js";
import type { IsolationMode } from "./isolation.js";
import { requireTrialSeal, type TrialKeys, trialSeal } from "./seal.js";
import { type ReportEvidence, readWorkerBinding, readWorkerReport } from "./worker-schema.js";

const hour = 60 * 60 * 1000;
const snapshotName = "snapshot.json";
const sessionName = "session.active";
const pendingName = ".snapshot-pending";
const viewerName = /^viewer-([1-9]\d{0,9})-[a-f0-9]{32}\.active$/;
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const stored = z.strictObject({
  version: z.literal(1),
  savedAt: z
    .number()
    .int()
    .nonnegative()
    .max(8.64e15 - 24 * hour),
  retained: z.boolean(),
  isolation: z.enum(["default", "remapped", "rootless"]).optional(),
  scope: z.unknown(),
  ledger: z.strictObject({
    attemptCount: z.number().int().nonnegative(),
    attemptsSha256: digest,
    localRefusalCount: z.number().int().nonnegative(),
    localRefusalsSha256: digest,
  }),
  report: z.base64(),
});
const signedBody = z.strictObject({
  run: z.string().regex(/^wd-trial-[a-f0-9]{32}$/),
  transcript: z.string().regex(/^[a-f0-9]{128}$/),
  snapshot: stored,
});
const signedSnapshot = z.strictObject({ version: z.literal(2), body: signedBody, signatures: trialSeal });
const snapshotLimit = 4 * Math.ceil(budgets.reportBytes / 3) + 16384;

export type TrialReport = ReturnType<typeof readWorkerReport>;
export interface OpenSnapshot {
  readonly file: string;
  readonly stat: Stats;
  readonly expiresAt: number;
  readonly retained: boolean;
  readonly isolation?: IsolationMode | undefined;
  readonly report: TrialReport;
}

function isMissing(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}

async function pathInfo(path: string): Promise<Stats | null> {
  try {
    return await lstat(path);
  } catch (error) {
    if (isMissing(error)) return null;
    throw error;
  }
}

async function privateDirectory(directory: string): Promise<string> {
  const absolute = resolve(directory);
  if (/[\p{Cc}\p{Cf}]/u.test(absolute)) throw new Error("TRIAL_DIRECTORY_NAME");
  const info = await lstat(absolute);
  if (!info.isDirectory() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o700) {
    throw new Error("TRIAL_DIRECTORY_NOT_PRIVATE");
  }
  if ((await realpath(absolute)) !== absolute) throw new Error("TRIAL_DIRECTORY_HAS_LINK");
  return absolute;
}

async function hold(
  directory: string,
  own: string,
  check: (root: string) => Promise<void>,
): Promise<() => Promise<void>> {
  const root = await privateDirectory(directory);
  const marker = join(root, own);
  await mkdir(marker, { mode: 0o700 });
  let held = true;
  const release = async () => {
    if (!held) return;
    await rmdir(marker);
    held = false;
  };
  try {
    await check(root);
    return release;
  } catch (error) {
    await release();
    throw error;
  }
}

async function checkViewers(root: string, own?: string): Promise<void> {
  const names = await readdir(root);
  if (names.length > 64) throw new Error("TRIAL_DIRECTORY_LIMIT");
  for (const name of names) {
    if (name === own) continue;
    const pid = viewerName.exec(name)?.[1];
    if (pid === undefined) continue;
    try {
      process.kill(Number(pid), 0);
    } catch (error) {
      if (!(error instanceof Error) || !("code" in error) || error.code !== "ESRCH") throw error;
      await rmdir(join(root, name)).catch((failure) => {
        if (!isMissing(failure)) throw failure;
      });
      continue;
    }
    throw new Error("TRIAL_IN_USE");
  }
}

// Only the host that verified teardown releases the capture marker. A local viewer marker can be recovered after
// its process exits. Each viewer publishes a uniquely named marker before checking for competing owners.
export function holdTrialSession(directory: string): Promise<() => Promise<void>> {
  return hold(directory, sessionName, checkViewers);
}

const recoveryId = /^[a-f0-9]{32}$/;

// An empty list on another daemon cannot verify cleanup. Legacy runs used only the system socket.
function recoveryName(id: string, socket?: string): string {
  return !socket || socket === "unix:///var/run/docker.sock" ? id : `${id}.${sha256Hex(socket)}`;
}

// Publish the run id before starting Docker. The live owner also holds a
// process marker, so a concurrent clear cannot mistake pre-start absence
// for successful teardown. After a crash checkViewers retires the dead PID.
export async function reserveTrialRun(
  directory: string,
  id: string,
  socket?: string,
): Promise<(clean: boolean) => Promise<void>> {
  if (!recoveryId.test(id)) throw new Error("TRIAL_RUN_ID");
  const root = await privateDirectory(directory);
  const marker = join(root, sessionName);
  const name = recoveryName(id, socket);
  const owner = `viewer-${process.pid}-${id}.active`;
  const releaseOwner = await hold(root, owner, (path) => checkViewers(path, owner));
  try {
    // Publish the directory and its id together. A crash on either side of
    // rename leaves either a recoverable active run or no active marker.
    const pending = join(root, `session-${id}.pending`);
    await mkdir(pending, { mode: 0o700 });
    try {
      await mkdir(join(pending, name), { mode: 0o700 });
      await checkViewers(root, owner);
      if (await pathInfo(marker)) throw new Error("TRIAL_IN_USE");
      await rename(pending, marker);
    } catch (error) {
      await rmdir(join(pending, name)).catch(() => undefined);
      await rmdir(pending).catch(() => undefined);
      throw error;
    }
    return async (clean) => {
      try {
        if (clean) await retireRun(root, marker, name);
      } finally {
        await releaseOwner();
      }
    };
  } catch (error) {
    await releaseOwner();
    throw error;
  }
}

async function recoveryRun(marker: string): Promise<string | undefined> {
  const info = await pathInfo(marker);
  if (info === null) return undefined;
  if (!info.isDirectory() || info.uid !== process.getuid?.()) throw new Error("TRIAL_IN_USE");
  const [id, extra] = await readdir(marker);
  return id && extra === undefined && /^[a-f0-9]{32}(?:\.[a-f0-9]{64})?$/.test(id) ? id : undefined;
}

async function retireRun(root: string, marker: string, id: string): Promise<void> {
  if ((await recoveryRun(marker)) !== id) throw new Error("TRIAL_IN_USE");
  const retired = join(root, `session-${randomBytes(16).toString("hex")}.retired`);
  // Move the complete marker out of the way in one step after verified absence.
  await rename(marker, retired);
  await rmdir(join(retired, id))
    .then(() => rmdir(retired))
    .catch(() => undefined);
}

export async function recheckTrialSession(
  directory: string,
  verify: (id: string) => Promise<void>,
  socket?: string,
): Promise<void> {
  const root = await privateDirectory(directory);
  const marker = join(root, sessionName);
  if ((await recoveryRun(marker)) === undefined) return;
  const name = `viewer-${process.pid}-${randomBytes(16).toString("hex")}.active`;
  const release = await hold(root, name, (path) => checkViewers(path, name));
  try {
    const id = await recoveryRun(marker);
    if (id === undefined) return;
    const runId = id.slice(0, 32);
    if (id !== recoveryName(runId, socket)) throw new Error("TRIAL_SOCKET_CHANGED");
    await verify(runId);
    await retireRun(root, marker, id);
  } finally {
    await release();
  }
}

export function holdTrialViewer(directory: string): Promise<() => Promise<void>> {
  const name = `viewer-${process.pid}-${randomBytes(16).toString("hex")}.active`;
  return hold(directory, name, async (root) => {
    if ((await pathInfo(join(root, sessionName))) !== null) throw new Error("TRIAL_IN_USE");
    await checkViewers(root, name);
    const pending = join(root, pendingName);
    const leftover = await pathInfo(pending);
    if (leftover !== null) {
      if (!privateFile(leftover)) throw new Error("TRIAL_SNAPSHOT_CHANGED");
      await unlink(pending);
    }
  });
}

function sameFile(before: Stats, after: Stats | null): boolean {
  if (after === null || !privateFile(after)) return false;
  const { dev: previousDevice } = before;
  const { dev: currentDevice } = after;
  return (
    previousDevice === currentDevice &&
    before.ino === after.ino &&
    before.size === after.size &&
    before.mtimeMs === after.mtimeMs &&
    before.ctimeMs === after.ctimeMs
  );
}

function privateFile(info: Stats): boolean {
  return info.isFile() && info.nlink === 1 && info.uid === process.getuid?.() && (info.mode & 0o7777) === 0o600;
}

export async function snapshotUnchanged(snapshot: OpenSnapshot): Promise<boolean> {
  return sameFile(snapshot.stat, await pathInfo(snapshot.file));
}

async function readSnapshotBytes(file: string): Promise<{ bytes: Buffer; stat: Stats } | null> {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK).catch((error) => {
    if (isMissing(error)) return null;
    throw error;
  });
  if (handle === null) return null;
  try {
    const stat = await handle.stat();
    if (!privateFile(stat) || stat.size > snapshotLimit || stat.size <= 65)
      throw new Error("TRIAL_SNAPSHOT_SIZE_OR_MODE");
    const bytes = Buffer.alloc(stat.size);
    for (let offset = 0; offset < bytes.length; ) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) throw new Error("TRIAL_SNAPSHOT_CHANGED");
      offset += bytesRead;
    }
    if (!sameFile(stat, await handle.stat())) throw new Error("TRIAL_SNAPSHOT_CHANGED");
    return { bytes, stat };
  } finally {
    await handle.close();
  }
}

function validateReport(bytes: Buffer, evidence: ReportEvidence): TrialReport {
  const report = readWorkerReport(bytes, evidence);
  const scopes = evidence.admittedScopes;
  if (scopes.length !== 1) throw new Error("TRIAL_SNAPSHOT_SCOPE");
  const admitted = new Set(
    evidence.manifest.operations.filter(({ commands }) => commands.includes(report.command)).map(({ id }) => id),
  );
  if (
    [...report.attempts, ...report.localRefusals, ...report.receipts].some(({ operation }) => !admitted.has(operation))
  )
    throw new Error("TRIAL_SNAPSHOT_OPERATION");
  return report;
}

// The host supplies broker-owned evidence independently of the worker report and publishes after verified teardown.
export async function publishTrialSnapshot(
  directory: string,
  bytes: Buffer,
  evidence: ReportEvidence,
  options: {
    now?: number;
    retain?: boolean;
    isolation?: IsolationMode | undefined;
    seal?: { run: string; transcript: string; signer: TrialSigner };
  } = {},
): Promise<string> {
  if (bytes.length > budgets.reportBytes) throw new Error("TRIAL_SNAPSHOT_SIZE");
  const report = validateReport(bytes, evidence);
  const envelope = stored.parse({
    version: 1,
    savedAt: options.now ?? Date.now(),
    retained: options.retain === true,
    isolation: options.isolation,
    scope: report.scope,
    ledger: evidence.ledger,
    report: bytes.toString("base64"),
  });
  let payload = JSON.stringify(envelope);
  if (options.seal) {
    const { run, transcript, signer } = options.seal;
    if (!report.attempts.length || [...report.attempts, ...report.localRefusals].some((row) => row.run !== run))
      throw new Error("TRIAL_RUN_MISMATCH");
    const body = signedBody.parse({ run, transcript, snapshot: envelope });
    const message = canonical(body);
    const signatures = signer.seal(message);
    requireTrialSeal(message, signatures, signer.keys);
    payload = JSON.stringify({ version: 2, body, signatures });
  }
  const root = await privateDirectory(directory);
  const release = await holdTrialViewer(root);
  const file = join(root, snapshotName);
  const stage = join(root, pendingName);
  try {
    if ((await pathInfo(file)) !== null) throw new Error("TRIAL_SNAPSHOT_EXISTS");
    const handle = await open(
      stage,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
    try {
      try {
        await handle.writeFile(`${sha256Hex(payload)}\n${payload}`);
        await handle.sync();
      } finally {
        await handle.close();
      }
      await rename(stage, file);
    } finally {
      await unlink(stage).catch((error) => {
        if (!isMissing(error)) throw error;
      });
    }
  } finally {
    await release();
  }
  return file;
}

async function readEnvelope(directory: string) {
  const file = join(await privateDirectory(directory), snapshotName);
  const opened = await readSnapshotBytes(file);
  if (opened === null) return null;
  const { bytes, stat } = opened;
  const payload = bytes.subarray(65);
  if (bytes[64] !== 10 || bytes.subarray(0, 64).toString("latin1") !== sha256Hex(payload)) {
    throw new Error("TRIAL_SNAPSHOT_DIGEST");
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(payload);
  const decoded: unknown = JSON.parse(text);
  return { file, stat, decoded, text };
}

function expiresAt(envelope: z.infer<typeof stored>) {
  return envelope.savedAt + hour * (envelope.retained ? 24 : 1);
}

// The previous run's verification keys have been erased. Under the capture
// marker, inspect retention only. This path never authorizes viewer content.
export async function prepareTrialSnapshot(
  directory: string,
  release: ReleaseBinding,
  manifest: Manifest,
  now: number,
) {
  const opened = await readEnvelope(directory);
  if (!opened) return "absent";
  const { decoded, stat, text } = opened;
  const value = z.union([stored, signedSnapshot]).parse(decoded);
  if (JSON.stringify(value) !== text) throw new Error("TRIAL_SNAPSHOT_ENCODING");
  const envelope = value.version === 2 ? value.body.snapshot : value;
  const bytes = Buffer.from(envelope.report, "base64");
  // A newer launcher can still retire a snapshot of the same manifest.
  const prior = z.object({ release: z.unknown() }).parse(JSON.parse(bytes.toString("utf8")));
  const binding = readWorkerBinding({ version: 1, command: "try", release: prior.release, scope: envelope.scope });
  const { scope } = binding;
  validateReport(bytes, {
    release: binding.release,
    manifestSha256: release.manifestSha256,
    manifest,
    ledger: envelope.ledger,
    admittedScopes: [scope],
  });
  if (expiresAt(envelope) > now) return "live";
  if (!(await removeTrialSnapshot(directory, { stat }))) throw new Error("TRIAL_SNAPSHOT_CHANGED");
  return "expired";
}

// The caller holds the viewer marker for the full read and lifetime of any result it serves.
export async function readTrialSnapshot(
  directory: string,
  release: ReleaseBinding,
  manifest: Manifest,
  keys?: TrialKeys,
): Promise<OpenSnapshot | null> {
  const opened = await readEnvelope(directory);
  if (!opened) return null;
  const { file, stat, decoded, text } = opened;
  const signed = keys ? signedSnapshot.parse(decoded) : undefined;
  if (signed && keys) {
    if (JSON.stringify(signed) !== text) throw new Error("TRIAL_SEAL_ENCODING");
    requireTrialSeal(canonical(signed.body), signed.signatures, keys);
  }
  const envelope = signed ? signed.body.snapshot : stored.parse(decoded);
  const { scope } = readWorkerBinding({ version: 1, command: "try", release, scope: envelope.scope });
  const report = validateReport(Buffer.from(envelope.report, "base64"), {
    release,
    manifestSha256: release.manifestSha256,
    manifest,
    ledger: envelope.ledger,
    admittedScopes: [scope],
  });
  return {
    file,
    stat,
    report,
    retained: envelope.retained,
    isolation: envelope.isolation,
    expiresAt: expiresAt(envelope),
  };
}

export async function removeTrialSnapshot(directory: string, expected?: Pick<OpenSnapshot, "stat">): Promise<boolean> {
  const file = join(await privateDirectory(directory), snapshotName);
  const found = await pathInfo(file);
  if (found === null) return false;
  if (!privateFile(found) || (expected !== undefined && !sameFile(expected.stat, found))) {
    throw new Error("TRIAL_SNAPSHOT_CHANGED");
  }
  await unlink(file);
  return (await pathInfo(file)) === null;
}

export async function clearTrialSnapshot(directory: string): Promise<boolean> {
  const release = await holdTrialViewer(directory);
  try {
    return await removeTrialSnapshot(directory);
  } finally {
    await release();
  }
}
