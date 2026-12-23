// The stdout guard (closes AB M10 step 3). pino writes to file descriptor 1 directly, through its own destination, so
// the pods' log lines never pass through process.stdout. What it cannot do: code that writes to the file descriptor
// itself (fs.writeSync(1, ...)) never passes a stream.

import { closeRecord } from "./fields.js";
import { admitUntrusted, untrusted } from "./untrusted.js";

export const GUARDED_STREAMS = Object.freeze(["stdout", "stderr"] as const);
export type GuardedStreamName = (typeof GUARDED_STREAMS)[number];

// The part of a writable stream the guard uses. process.stdout and process.stderr satisfy it.
export interface WritableLike {
  write(chunk: unknown, encoding?: unknown, cb?: unknown): boolean;
}

export interface StdioGuardOptions {
  // Milliseconds since the epoch, for the record's time. Default Date.now.
  now?: () => number;
}

export interface StdioGuard {
  // Foreign lines replaced so far, on both streams.
  foreignLines(): number;
  // A writer for Warden's own text on that stream: the stream's write as it was before the guard.
  own(stream: GuardedStreamName): (text: string) => void;
  // Hand every foreign record the guard writes to this sink as well (the run log buffer), or stop with null.
  tee(sink: ((record: string) => void) | null): void;
}

type Write = WritableLike["write"];

interface Held {
  readonly guard: StdioGuard;
  readonly original: Write;
}

// The streams a guard holds, so a second install wraps nothing twice and ownOutput can find the original write.
const HELD = new WeakMap<object, Held>();

const UTF8 = new TextDecoder("utf-8");
const ENCODER = new TextEncoder();

function textOf(chunk: unknown, encoding: unknown): string {
  if (typeof chunk === "string") {
    const plain = encoding === undefined || encoding === "utf8" || encoding === "utf-8" || typeof encoding !== "string";
    return plain ? chunk : Buffer.from(chunk, encoding as BufferEncoding).toString("utf8");
  }
  if (chunk instanceof Uint8Array) return UTF8.decode(chunk);
  return String(chunk);
}

function foreignRecord(text: string, stream: GuardedStreamName, at: number): string {
  const record = closeRecord(
    "stdout.foreign",
    { stream, line: untrusted(text), bytes: ENCODER.encode(text).byteLength },
    admitUntrusted,
  );
  return JSON.stringify({
    level: "warn",
    time: new Date(at).toISOString(),
    service: "wardensec",
    ...record.fields,
    msg: record.event,
  });
}

// What a chunk the guard could not read is written as: still one foreign record, with nothing from the chunk.
function unreadableRecord(stream: GuardedStreamName, at: number): string {
  return JSON.stringify({
    level: "warn",
    time: new Date(at).toISOString(),
    service: "wardensec",
    stream,
    unreadable: true,
    msg: "stdout.foreign",
  });
}

// Install the guard on both streams. A stream already held keeps its guard; the guard of the first install is returned.
export function installStdioGuard(
  streams: Readonly<Record<GuardedStreamName, WritableLike>>,
  options: StdioGuardOptions = {},
): StdioGuard {
  const already = HELD.get(streams.stdout) ?? HELD.get(streams.stderr);
  if (already !== undefined) return already.guard;
  const now = options.now ?? Date.now;
  let foreign = 0;
  let sink: ((record: string) => void) | null = null;
  const originals = {
    stdout: streams.stdout.write,
    stderr: streams.stderr.write,
  } as const satisfies Record<GuardedStreamName, Write>;

  const screen = (chunk: unknown, encoding: unknown, name: GuardedStreamName): string => {
    let text: string;
    try {
      text = textOf(chunk, encoding);
    } catch {
      foreign += 1;
      const rec = unreadableRecord(name, now());
      sink?.(rec);
      return `${rec}\n`;
    }
    const lines = text.split("\n");
    if (lines.at(-1) === "") lines.pop();
    let out = "";
    for (const line of lines) {
      foreign += 1;
      let rec: string;
      try {
        rec = foreignRecord(line, name, now());
      } catch {
        rec = unreadableRecord(name, now());
      }
      try {
        sink?.(rec);
      } catch {
        // A broken tee costs the run log a line, never the write.
      }
      out += `${rec}\n`;
    }
    return out;
  };

  const guard: StdioGuard = Object.freeze({
    foreignLines: () => foreign,
    own:
      (name: GuardedStreamName) =>
      (text: string): void =>
        void Reflect.apply(originals[name], streams[name], [text]),
    tee: (next: ((record: string) => void) | null): void => {
      sink = next;
    },
  });

  for (const name of GUARDED_STREAMS) {
    const stream = streams[name];
    const original = originals[name];
    const guarded: Write = (chunk, encoding, cb) => {
      const done = typeof encoding === "function" ? encoding : cb;
      const out = screen(chunk, typeof encoding === "function" ? undefined : encoding, name);
      if (out === "") {
        if (typeof done === "function") queueMicrotask(() => (done as () => void)());
        return true;
      }
      const args: unknown[] = typeof done === "function" ? [out, done] : [out];
      return Reflect.apply(original, stream, args) as boolean;
    };
    stream.write = guarded;
    HELD.set(stream, { guard, original });
  }
  return guard;
}

// ---- The process ----

let processGuard: StdioGuard | null = null;

// Install the guard on this process's stdout and stderr. Called once, by src/obs/boot.ts.
export function installProcessStdioGuard(): StdioGuard {
  processGuard ??= installStdioGuard({ stdout: process.stdout, stderr: process.stderr });
  return processGuard;
}

// The process's guard, or null before boot (a test, a tool).
export function processStdioGuard(): StdioGuard | null {
  return processGuard;
}

// RunTelemetry.stdout_foreign_lines: foreign lines replaced in this process so far; 0 when no guard is installed.
export function stdoutForeignLines(): number {
  return processGuard?.foreignLines() ?? 0;
}

const stdout = () => process.stdout;

// Warden's own text for a person, on stdout or stderr. Before boot (a test) these are the streams' writes.
export function ownStdout(text: string): void {
  if (processGuard === null) stdout().write(text);
  else processGuard.own("stdout")(text);
}

export function ownStderr(text: string): void {
  if (processGuard === null) process.stderr.write(text);
  else processGuard.own("stderr")(text);
}

// A view of a guarded stream for a terminal library (setup's readline): its write is the stream's own write from before
// the guard, so a prompt and its echo reach the person unchanged.
export function ownOutput<S extends WritableLike>(stream: S, guard: StdioGuard | null = processGuard): S {
  const held = HELD.get(stream);
  if (held === undefined || guard === null || held.guard !== guard) return stream;
  const original = held.original;
  const write: Write = (chunk, encoding, cb) => {
    const args = cb !== undefined ? [chunk, encoding, cb] : encoding !== undefined ? [chunk, encoding] : [chunk];
    return Reflect.apply(original, stream, args) as boolean;
  };
  return new Proxy(stream, {
    get(target, prop) {
      if (prop === "write") return write;
      const value: unknown = Reflect.get(target, prop, target);
      return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value;
    },
  });
}

export const ownTerminalStdout = () => ownOutput(stdout());
