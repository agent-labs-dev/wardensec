import { readFile } from "node:fs/promises";
import { createConnection, createServer, type Socket } from "node:net";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { LOCAL_COMMANDS } from "../cli/local-read.js";
import { ownStderr, ownStdout } from "../obs/stdio-guard.js";
import { productionAuthorities, productionManifest } from "./artifacts.js";
import { Broker, BrokerHalted, OtherAccount, productionTrust, systemClock } from "./broker.js";
import { captureBinding } from "./capture-binding.js";
import {
  brokerAccountRefusal,
  brokerIdentityRefusal,
  DRAIN_MS,
  FrameReader,
  serveWorker,
  WORKER_READY,
  WorkerConnection,
} from "./ipc.js";
import { socketDirectories } from "./isolation.js";
import { summarizeLedger } from "./receipts.js";
import { openRelayChannel, productionRelayPorts, serveRelay } from "./relay.js";
import { parseProcessCredentials, SessionError, SOURCE_BYTES } from "./session.js";

import { TrialTranscript } from "./transcript.js";

const workerSocket = `${socketDirectories.worker}/broker.sock`;
const relaySocket = `${socketDirectories.relay}/relay.sock`;

function socketAt(path: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(path);
    socket.once("error", reject);
    socket.once("connect", () => {
      socket.off("error", reject);
      resolve(socket);
    });
  });
}

async function waitSocket(path: string): Promise<Socket> {
  for (let attempt = 0; attempt < 2500; attempt++) {
    const socket = await socketAt(path).catch(() => undefined);
    if (socket) return socket;
    await pause(100);
  }
  throw new Error("TRIAL_SOCKET_UNREAD");
}

function serveOnce(path: string, accept: (socket: Socket) => Promise<void>): Promise<void> {
  return new Promise((resolve, reject) => {
    const server = createServer((socket) => {
      server.close();
      void accept(socket).then(resolve, reject);
    });
    server.once("error", reject);
    server.listen(path);
  });
}

async function relay(): Promise<void> {
  const relayPorts = productionRelayPorts(productionAuthorities, productionManifest.limits.attemptMs, 16 * 1024 * 1024);
  const server = createServer((socket) => serveRelay(socket, relayPorts));
  await new Promise<void>((_resolve, reject) => {
    server.once("error", reject);
    server.listen(relaySocket);
  });
}

// Credential bytes are received once on the broker's stdin, after the host
// checked all three running processes. The stream has no log or disk sink.
async function sessionBytes(): Promise<Buffer> {
  const frames = new FrameReader(SOURCE_BYTES + 1024);
  for await (const chunk of process.stdin) {
    if (!Buffer.isBuffer(chunk)) throw new Error("TRIAL_SESSION_FRAME");
    try {
      const values = frames.push(chunk);
      if (values.length === 1 && frames.pending === 0) return Buffer.from(JSON.stringify(values[0]));
      if (values.length > 1) break;
    } finally {
      chunk.fill(0);
    }
  }
  throw new Error("TRIAL_SESSION_FRAME");
}

export function loadBrokerSession(bytes: Buffer, account: string, now: Date) {
  try {
    const source = parseProcessCredentials(bytes, now);
    if (source.accountId !== null && source.accountId !== account) throw new Error("TRIAL_SESSION_SCOPE");
    return source.credentials;
  } finally {
    bytes.fill(0);
  }
}

async function broker(input: ReturnType<typeof captureBinding>): Promise<void> {
  const { release, scope, command } = input.worker;
  const limits = productionManifest.limits;
  const instance = new Broker({
    manifest: productionManifest,
    authorities: productionAuthorities,
    release,
    command,
    run: input.run,
    regions: [scope.region],
    channel: async (request, signal) => openRelayChannel(await socketAt(relaySocket), request, signal),
    trust: productionTrust(),
    clock: systemClock,
  });
  try {
    instance.load(loadBrokerSession(await sessionBytes(), scope.account, new Date()), null);
    await instance.bind(scope.account, null);
    instance.acknowledge();
    const transcript = new TrialTranscript(input.run);
    await serveOnce(workerSocket, (socket) => serveWorker(socket, instance, limits.frameBytes, DRAIN_MS, transcript));
    const attempts = instance.records;
    const localRefusals = instance.refusals;
    ownStdout(
      JSON.stringify({
        transcript: transcript.digest(),
        attempts,
        localRefusals,
        receipts: instance.receipts(),
        ledger: summarizeLedger(attempts, localRefusals),
      }),
    );
  } catch (error) {
    const attempt = instance.records.at(-1);
    if (error instanceof OtherAccount) ownStdout(brokerAccountRefusal(error.found));
    else if (error instanceof SessionError && error.code === "SOURCE_EXPIRED")
      ownStdout(brokerIdentityRefusal("expired"));
    else if (
      error instanceof BrokerHalted &&
      attempt?.operation === "sts.identity" &&
      attempt.outcome !== "complete" &&
      attempt.outcome !== "absent"
    )
      ownStdout(brokerIdentityRefusal(attempt.outcome));
    else throw error;
  } finally {
    instance.close();
  }
}

async function worker({ run, worker: binding }: ReturnType<typeof captureBinding>): Promise<void> {
  // Readiness must reach the attached host before the broker receives a session.
  const ready = setInterval(() => ownStdout(WORKER_READY), 250);
  const socket = await waitSocket(workerSocket).finally(() => clearInterval(ready));
  const transcript = new TrialTranscript(run);
  const connection = new WorkerConnection(socket, binding, productionManifest.limits.frameBytes, transcript);
  try {
    const checks = await LOCAL_COMMANDS[binding.command](connection, binding);
    if (Buffer.byteLength(JSON.stringify(checks)) > productionManifest.limits.reportBytes)
      throw new Error("TRIAL_REPORT_BYTES");
    ownStdout(JSON.stringify({ checks, transcript: transcript.digest() }));
  } finally {
    connection.close();
  }
}

export async function readRoleProbe(read: (path: string, encoding: "utf8") => Promise<string> = readFile) {
  const [status, uidMap, mounts] = await Promise.all([
    read("/proc/1/status", "utf8"),
    read("/proc/1/uid_map", "utf8"),
    read("/proc/1/mountinfo", "utf8"),
  ]);
  return { status, uidMap, mounts };
}

async function main(role: string | undefined, raw: string | undefined) {
  if (role === "probe") {
    ownStdout(JSON.stringify(await readRoleProbe()));
    return;
  }
  if (raw === undefined) throw new Error("TRIAL_CAPTURE_CONTRACT");
  const bound = captureBinding(JSON.parse(raw));
  // Group permissions are for just the peer on the volume; other users have no access.
  process.umask(0o007);
  if (role === "worker") return worker(bound);
  if (role === "broker") return broker(bound);
  if (role === "relay") return relay();
  throw new Error("TRIAL_CAPTURE_ROLE");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    await main(process.argv[2], process.argv[3]);
  } catch {
    process.exitCode = 1;
    ownStderr("The trial container could not finish.\n");
  }
}
