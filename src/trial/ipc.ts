import type { Socket } from "node:net";
import { z } from "zod";
import type { Reply, WireFailure, WorkerBinding } from "./contract.js";
import type { TrialTranscript } from "./transcript.js";
import { readWorkerBinding } from "./worker-schema.js";

// Frames on the worker socket and the relay socket: a 4-byte big-endian length, then that many bytes of UTF-8 JSON.
// A declared length over the limit is refused before a byte of the body is buffered.
export const WORKER_READY = "trial-worker-ready\n";
// A refused identity check reports only a fixed outcome or the account AWS identified.
export const brokerAccountRefusal = (account: string): string => JSON.stringify({ refused: "account", account });

export const brokerIdentityRefusal = (reason: WireFailure): string => JSON.stringify({ refused: "identity", reason });

export class FrameError extends Error {
  override readonly name = "FrameError";
}

export function encodeFrame(value: unknown, limit: number): Buffer {
  const body = Buffer.from(JSON.stringify(value), "utf8");
  if (body.length > limit) throw new FrameError("FRAME_BYTES_LIMIT");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);
const MAX_DEPTH = 32;

// Reads JSON text once by hand before JSON.parse sees it: a member named twice, or named __proto__, constructor or
// prototype, at any depth, refuses the frame. JSON.parse keeps the last of two equal keys and a record parser can
// skip an own __proto__ member, so either would give one frame two readings.
export function strictJson(text: string): unknown {
  let at = 0;
  const fail = (): never => {
    throw new FrameError("FRAME_MALFORMED");
  };
  const space = () => {
    while (at < text.length && " \t\n\r".includes(text.charAt(at))) at++;
  };
  const stringToken = (): string => {
    if (text[at] !== '"') fail();
    const start = at++;
    while (at < text.length && text[at] !== '"') at += text[at] === "\\" ? 2 : 1;
    if (text[at] !== '"') fail();
    at++;
    try {
      return JSON.parse(text.slice(start, at)) as string;
    } catch {
      return fail();
    }
  };
  const value = (depth: number): void => {
    if (depth > MAX_DEPTH) fail();
    space();
    const char = text[at];
    if (char === "{") {
      at++;
      const seen = new Set<string>();
      space();
      if (text[at] === "}") {
        at++;
        return;
      }
      for (;;) {
        space();
        const key = stringToken();
        if (seen.has(key) || FORBIDDEN_KEYS.has(key)) fail();
        seen.add(key);
        space();
        if (text[at++] !== ":") fail();
        value(depth + 1);
        space();
        const separator = text[at++];
        if (separator === "}") return;
        if (separator !== ",") fail();
      }
    }
    if (char === "[") {
      at++;
      space();
      if (text[at] === "]") {
        at++;
        return;
      }
      for (;;) {
        value(depth + 1);
        space();
        const separator = text[at++];
        if (separator === "]") return;
        if (separator !== ",") fail();
      }
    }
    if (char === '"') {
      stringToken();
      return;
    }
    const literal = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(at, at + 64));
    if (!literal) fail();
    at += literal?.[0].length ?? 0;
  };
  value(0);
  space();
  if (at !== text.length) fail();
  try {
    return JSON.parse(text);
  } catch {
    return fail();
  }
}

interface ReceivedFrame {
  value: unknown;
  wire: Buffer;
}

// The 4-byte prefix is read on its own first: a declared length over the limit is refused before a byte of its
// body is copied, and no more than one frame's declared body is ever held.
export class FrameReader {
  private header = Buffer.alloc(0);
  private body: Buffer[] = [];
  private bodyBytes = 0;
  private expected: number | null = null;
  constructor(private readonly limit: number) {}

  push(chunk: Buffer): unknown[] {
    return this.receive(chunk).map((frame) => frame.value);
  }

  // Keep the bounded wire bytes. Parsing and stringifying a number can change
  // its representation and even increase the size beyond the frame limit.
  receive(chunk: Buffer): ReceivedFrame[] {
    const frames: ReceivedFrame[] = [];
    let offset = 0;
    while (offset < chunk.length) {
      if (this.expected === null) {
        const take = Math.min(4 - this.header.length, chunk.length - offset);
        this.header = Buffer.concat([this.header, chunk.subarray(offset, offset + take)]);
        offset += take;
        if (this.header.length < 4) break;
        const length = this.header.readUInt32BE(0);
        if (length > this.limit) throw new FrameError("FRAME_BYTES_LIMIT");
        this.expected = length;
      }
      const take = Math.min(this.expected - this.bodyBytes, chunk.length - offset);
      if (take > 0) this.body.push(Buffer.from(chunk.subarray(offset, offset + take)));
      this.bodyBytes += take;
      offset += take;
      if (this.bodyBytes < this.expected) break;
      const wire = Buffer.concat([this.header, ...this.body], this.bodyBytes + 4);
      this.header = Buffer.alloc(0);
      this.body = [];
      this.bodyBytes = 0;
      this.expected = null;
      let text: string;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(wire.subarray(4));
      } catch {
        throw new FrameError("FRAME_MALFORMED");
      }
      frames.push({ value: strictJson(text), wire });
    }
    return frames;
  }

  get pending(): number {
    return this.header.length + this.bodyBytes;
  }
}

const token = z.string().regex(/^[A-Za-z0-9_-]{32,128}$/);
const region = z.string().regex(/^[a-z]{2}(?:-[a-z0-9]+)+-\d{1,2}$/);
const sequence = z.number().int().min(1).max(1_000_000);

// What a worker may send. Strict: a URL, a header, an endpoint, a raw page marker or any other member is refused.
export const workerRequestSchema = z.strictObject({
  v: z.literal(1),
  id: sequence,
  operation: z.string().regex(/^[a-z][a-z0-9.-]{0,127}$/),
  region,
  input: z.record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9]{0,63}$/), token),
  page: token.nullable(),
});
export type WorkerRequest = z.infer<typeof workerRequestSchema>;

const hello = z.strictObject({ v: z.literal(1), hello: z.unknown() });

export function readHello(input: unknown): WorkerBinding {
  return readWorkerBinding(hello.parse(input).hello);
}

export type BrokerReply =
  | { readonly v: 1; readonly id: number; readonly reply: Reply<string, unknown> }
  | { readonly v: 1; readonly id: number | null; readonly rejected: Rejection };

export type Rejection = "frame" | "release" | "halted" | "overrun";

// A worker that has spent the run's local refusals is closed: refusals are kept for the report, so their number is
// bounded like everything else a worker can cause.
export class WorkerOverrun extends Error {
  override readonly name = "WorkerOverrun";
}

export interface BrokerEndpoint {
  accept(hello: WorkerBinding): boolean;
  read(hello: WorkerBinding, request: WorkerRequest): Promise<Reply<string, unknown>>;
}

// At most this many frames wait behind the one being answered; the socket is paused while any wait, so a worker
// that writes ahead fills its own kernel buffer, not the broker's memory.
export const QUEUED_FRAMES = 4;

// How long an answer may wait for a worker that is not reading before its socket is closed.
export const DRAIN_MS = 30_000;

// The broker's side of one worker connection. One frame is read at a time, so one read is in flight per worker. Input
// waits in a bounded queue with the socket paused; an answer the worker is not reading stops the queue until the
// socket drains, for at most drainMs, and a worker that leaves more than a few frames unread is closed.
export function serveWorker(
  socket: Socket,
  broker: BrokerEndpoint,
  limit: number,
  drainMs = DRAIN_MS,
  transcript?: TrialTranscript,
): Promise<void> {
  const reader = new FrameReader(limit);
  let binding: WorkerBinding | null = null;
  let queue = Promise.resolve();
  let queued = 0;
  let closed = false;
  const reject = (id: number | null, rejected: Rejection) => {
    if (closed) return;
    closed = true;
    if (socket.destroyed) return;
    try {
      const encoded = encodeFrame({ v: 1, id, rejected } satisfies BrokerReply, limit);
      transcript?.record("response", encoded);
      socket.end(encoded, () => socket.destroy());
    } catch {
      socket.destroy();
    }
  };
  const send = async (encoded: Buffer) => {
    if (socket.destroyed) return;
    if (socket.writableLength + encoded.length > QUEUED_FRAMES * limit) {
      closed = true;
      socket.destroy();
      return;
    }
    if (!socket.write(encoded))
      await new Promise<void>((resolve) => {
        const stalled = setTimeout(() => {
          closed = true;
          socket.destroy();
        }, drainMs);
        const done = () => {
          clearTimeout(stalled);
          socket.off("drain", done);
          socket.off("close", done);
          resolve();
        };
        socket.on("drain", done);
        socket.on("close", done);
      });
  };
  const handle = async ({ value: frame, wire }: ReceivedFrame) => {
    if (socket.destroyed || closed) return;
    transcript?.record("request", wire);
    if (binding === null) {
      let candidate: WorkerBinding;
      try {
        candidate = readHello(frame);
      } catch {
        reject(null, "frame");
        return;
      }
      if (!broker.accept(candidate)) {
        reject(null, "release");
        return;
      }
      binding = candidate;
      return;
    }
    const parsed = workerRequestSchema.safeParse(frame);
    if (!parsed.success) {
      reject(null, "frame");
      return;
    }
    let reply: Reply<string, unknown>;
    try {
      reply = await broker.read(binding, parsed.data);
    } catch (error) {
      reject(parsed.data.id, error instanceof WorkerOverrun ? "overrun" : "halted");
      return;
    }
    if (socket.destroyed || closed) return;
    let encoded: Buffer;
    try {
      encoded = encodeFrame({ v: 1, id: parsed.data.id, reply } satisfies BrokerReply, limit);
    } catch {
      const shrunk: Reply<string, unknown> =
        reply.kind === "refused"
          ? reply
          : { kind: "failed", reason: "protocol", attempt: reply.attempt, receipt: reply.receipt };
      encoded = encodeFrame({ v: 1, id: parsed.data.id, reply: shrunk } satisfies BrokerReply, limit);
    }
    transcript?.record("response", encoded);
    await send(encoded);
  };
  return new Promise((resolve) => {
    // Capture finalizes the transcript as soon as this promise resolves.
    // A read already in progress still owns the transcript until it settles.
    socket.on("close", () => {
      closed = true;
      resolve(queue);
    });
    socket.on("error", () => socket.destroy());
    socket.on("data", (chunk: Buffer) => {
      if (closed) return;
      let frames: ReceivedFrame[];
      try {
        frames = reader.receive(chunk);
      } catch {
        reject(null, "frame");
        return;
      }
      if (queued + frames.length > QUEUED_FRAMES + 1) {
        reject(null, "overrun");
        return;
      }
      for (const frame of frames) {
        queued++;
        socket.pause();
        queue = queue.then(async () => {
          try {
            await handle(frame);
          } catch {
            reject(null, "frame");
          } finally {
            queued--;
            if (queued === 0 && !closed && !socket.destroyed) socket.resume();
          }
        });
      }
    });
  });
}

const replySchema = z.union([
  z.strictObject({ v: z.literal(1), id: sequence, reply: z.record(z.string(), z.unknown()) }),
  z.strictObject({
    v: z.literal(1),
    id: sequence.nullable(),
    rejected: z.enum(["frame", "release", "halted", "overrun"]),
  }),
]);

export class BrokerRefused extends Error {
  override readonly name = "BrokerRefused";
  constructor(readonly reason: Rejection | "closed") {
    super(`the broker refused the worker: ${reason}`);
  }
}

// The worker's side. A request is a typed operation id, a Region of the bound run, the opaque handles the broker
// issued and an opaque page handle. Nothing else can be expressed.
export class WorkerConnection {
  private readonly reader: FrameReader;
  private next = 1;
  private waiting = new Map<number, (value: z.infer<typeof replySchema> | BrokerRefused) => void>();
  private queue: Promise<unknown> = Promise.resolve();
  private failure: BrokerRefused | null = null;

  constructor(
    private readonly socket: Socket,
    binding: WorkerBinding,
    private readonly limit: number,
    private readonly transcript?: TrialTranscript,
  ) {
    this.reader = new FrameReader(limit);
    socket.on("data", (chunk: Buffer) => this.receive(chunk));
    socket.on("close", () => this.fail(new BrokerRefused("closed")));
    socket.on("error", () => this.fail(new BrokerRefused("closed")));
    this.send({ v: 1, hello: binding });
  }

  private send(value: unknown) {
    const frame = encodeFrame(value, this.limit);
    this.transcript?.record("request", frame);
    this.socket.write(frame);
  }

  private fail(error: BrokerRefused): void {
    this.failure ??= error;
    for (const resolve of this.waiting.values()) resolve(this.failure);
    this.waiting.clear();
  }

  private receive(chunk: Buffer): void {
    let frames: ReceivedFrame[];
    try {
      frames = this.reader.receive(chunk);
    } catch {
      this.socket.destroy();
      return;
    }
    for (const { value: frame, wire } of frames) {
      this.transcript?.record("response", wire);
      const parsed = replySchema.safeParse(frame);
      if (!parsed.success) {
        this.socket.destroy();
        return;
      }
      if ("rejected" in parsed.data) {
        this.fail(new BrokerRefused(parsed.data.rejected));
        continue;
      }
      const resolve = this.waiting.get(parsed.data.id);
      this.waiting.delete(parsed.data.id);
      resolve?.(parsed.data);
    }
  }

  read(
    operation: string,
    regionName: string,
    input: Readonly<Record<string, string>>,
    page: string | null,
  ): Promise<Reply<string, unknown>> {
    const run = async (): Promise<Reply<string, unknown>> => {
      if (this.failure) throw this.failure;
      const id = this.next++;
      const request: WorkerRequest = { v: 1, id, operation, region: regionName, input: { ...input }, page };
      const answer = new Promise<z.infer<typeof replySchema> | BrokerRefused>((resolve) =>
        this.waiting.set(id, resolve),
      );
      this.send(request);
      const result = await answer;
      if (result instanceof BrokerRefused) throw result;
      if ("rejected" in result) throw new BrokerRefused(result.rejected);
      return result.reply as unknown as Reply<string, unknown>;
    };
    const result = this.queue.then(run, run);
    this.queue = result.catch(() => undefined);
    return result;
  }

  close(): void {
    this.socket.end();
  }
}
