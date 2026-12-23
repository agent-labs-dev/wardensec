import { createHash } from "node:crypto";
import { once } from "node:events";
import { connect, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { fixture, release, scope } from "./__fixtures__/snapshot.js";
import { type BrokerEndpoint, DRAIN_MS, encodeFrame, serveWorker, WorkerConnection } from "./ipc.js";
import { TrialTranscript } from "./transcript.js";

function frame(text: string) {
  const body = Buffer.from(text);
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

it("binds each frame, its direction, order and run to the transcript", () => {
  type Row = readonly ["request" | "response", Buffer];
  const rows: Row[] = [
    ["request", frame('{"id":1}')],
    ["response", frame('{"id":2}')],
    ["request", frame('{"id":3}')],
    ["response", frame('{"id":4}')],
  ];
  const digest = (items: Row[], run = "example") => {
    const t = new TrialTranscript(run);
    for (const [direction, bytes] of items) t.record(direction, bytes);
    return t.digest();
  };
  const reference = createHash("sha512").update("wardensec/trial/frames/v1\0example\0");
  for (const [direction, bytes] of rows) reference.update(direction).update(bytes);
  const expected = reference.digest("hex");
  expect(digest(rows)).toBe(expected);
  expect(digest(rows, "other")).not.toBe(expected);
  for (const [i, [direction, bytes]] of rows.entries()) {
    const replace = (row: Row) => rows.map((current, j) => (i === j ? row : current));
    expect(digest(replace([direction, frame("{}")]))).not.toBe(expected);
    expect(digest(replace([direction === "request" ? "response" : "request", bytes]))).not.toBe(expected);
    expect(digest(rows.filter((_, j) => j !== i))).not.toBe(expected);
    for (const [j, other] of rows.entries()) {
      if (j <= i) continue;
      const swapped = replace(other);
      swapped[j] = [direction, bytes];
      expect(digest(swapped)).not.toBe(expected);
    }
  }
});

async function pair() {
  const path = join(makeTempDir("trial-frame-"), "broker.sock");
  const server = createServer();
  server.listen(path);
  await once(server, "listening");
  const connected = new Promise<Socket>((resolve) => server.once("connection", resolve));
  const worker = connect(path);
  const broker = await connected;
  server.close();
  return { worker, broker };
}

it.each([true, false])("refuses the expanding JSON frame at a 64-byte limit (transcript %s)", async (enabled) => {
  const text = `{"v":1,"hello":[${Array(8).fill("1e9").join(",")}]}`;
  expect(Buffer.byteLength(text)).toBeLessThanOrEqual(64);
  expect(Buffer.byteLength(JSON.stringify(JSON.parse(text)))).toBeGreaterThan(64);
  const { worker, broker } = await pair();
  try {
    const endpoint: BrokerEndpoint = { accept: () => true, read: () => Promise.reject(new Error("unexpected read")) };
    const transcript = enabled ? new TrialTranscript("fixture") : undefined;
    const served = serveWorker(broker, endpoint, 64, DRAIN_MS, transcript);
    const received: Buffer[] = [];
    worker.on("data", (chunk: Buffer) => received.push(chunk));
    worker.setTimeout(2000, () => worker.destroy());
    worker.write(frame(text));
    await once(worker, "close");
    await served;
    const refusal = encodeFrame({ v: 1, id: null, rejected: "frame" }, 64);
    expect(Buffer.concat(received)).toEqual(refusal);
    if (transcript) {
      const expected = new TrialTranscript("fixture");
      expected.record("request", frame(text));
      expected.record("response", refusal);
      expect(transcript.digest()).toBe(expected.digest());
    }
  } finally {
    worker.destroy();
    broker.destroy();
  }
});

it("drains a pending broker read before finalizing on worker close", async () => {
  const { worker, broker } = await pair();
  const transcript = new TrialTranscript("fixture");
  let start: () => void = () => undefined;
  const started = new Promise<void>((resolve) => {
    start = resolve;
  });
  let finish: () => void = () => undefined;
  const pending = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const receipt = fixture().report.receipts[0];
  if (!receipt) throw new Error("missing fixture receipt");
  const endpoint: BrokerEndpoint = {
    accept: () => true,
    read: async () => {
      start();
      await pending;
      return { kind: "refused", reason: "operation", receipt };
    },
  };
  let finalized = false;
  const served = serveWorker(broker, endpoint, 65536, DRAIN_MS, transcript).then(() => {
    transcript.digest();
    finalized = true;
  });
  try {
    worker.write(encodeFrame({ v: 1, hello: { version: 1, command: "try", release, scope } }, 65536));
    worker.write(
      encodeFrame({ v: 1, id: 1, operation: "sts.identity", region: scope.region, input: {}, page: null }, 65536),
    );
    await started;
    const closed = once(broker, "close");
    worker.destroy();
    broker.destroy();
    await closed;
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(finalized).toBe(false);
  } finally {
    finish();
    worker.destroy();
    broker.destroy();
    await served;
  }
  expect(finalized).toBe(true);
});

it("records successful broker replies into both endpoints' transcripts at the exact known-answer digest", async () => {
  const { worker, broker } = await pair();
  const brokerTranscript = new TrialTranscript("ok-run");
  const workerTranscript = new TrialTranscript("ok-run");
  const { report } = fixture();
  const attempt = report.attempts[0];
  const receipt = report.receipts[0];
  if (!attempt || !receipt) throw new Error("missing fixture attempt/receipt");
  const reply = {
    kind: "completed" as const,
    projection: { account: scope.account },
    next: null,
    attempt,
    receipt,
  };
  const endpoint: BrokerEndpoint = {
    accept: () => true,
    read: async () => reply,
  };
  const served = serveWorker(broker, endpoint, 65536, DRAIN_MS, brokerTranscript);
  const binding = { version: 1 as const, command: "try" as const, release, scope };
  const conn = new WorkerConnection(worker, binding, 65536, workerTranscript);
  try {
    const got = await conn.read("sts.identity", scope.region, {}, null);
    expect(got).toMatchObject({ kind: "completed", projection: { account: scope.account } });
    worker.end();
    await served;
    const helloFrame = encodeFrame({ v: 1, hello: binding }, 65536);
    const reqFrame = encodeFrame(
      { v: 1, id: 1, operation: "sts.identity", region: scope.region, input: {}, page: null },
      65536,
    );
    const resFrame = encodeFrame({ v: 1, id: 1, reply }, 65536);
    const fullExpected = new TrialTranscript("ok-run");
    fullExpected.record("request", helloFrame);
    fullExpected.record("request", reqFrame);
    fullExpected.record("response", resFrame);
    const requestsOnly = new TrialTranscript("ok-run");
    requestsOnly.record("request", helloFrame);
    requestsOnly.record("request", reqFrame);
    const expectedDigest = fullExpected.digest();
    expect(expectedDigest).not.toBe(requestsOnly.digest());
    expect(brokerTranscript.digest()).toBe(expectedDigest);
    expect(workerTranscript.digest()).toBe(expectedDigest);
  } finally {
    worker.destroy();
    broker.destroy();
    await served;
  }
});

it("turns an unexpected frame handler error into a clean frame refusal without crashing the broker", async () => {
  const { worker, broker } = await pair();
  try {
    const endpoint: BrokerEndpoint = {
      accept: () => {
        throw new Error("boom in accept");
      },
      read: () => Promise.reject(new Error("unexpected read")),
    };
    const served = serveWorker(broker, endpoint, 65536, DRAIN_MS);
    const received: Buffer[] = [];
    worker.on("data", (chunk: Buffer) => received.push(chunk));
    worker.write(encodeFrame({ v: 1, hello: { version: 1, command: "try", release, scope } }, 65536));
    await once(worker, "close");
    await served;
    expect(Buffer.concat(received)).toEqual(encodeFrame({ v: 1, id: null, rejected: "frame" }, 65536));
  } finally {
    worker.destroy();
    broker.destroy();
  }
});

it("destroys the socket cleanly when a refusal frame itself exceeds a tiny frame limit", async () => {
  const { worker, broker } = await pair();
  try {
    const endpoint: BrokerEndpoint = { accept: () => true, read: () => Promise.reject(new Error("unexpected read")) };
    const served = serveWorker(broker, endpoint, 16, DRAIN_MS);
    worker.write(frame("{}"));
    await once(worker, "close");
    await served;
    expect(broker.destroyed).toBe(true);
  } finally {
    worker.destroy();
    broker.destroy();
  }
});
