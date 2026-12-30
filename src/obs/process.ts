import { flushLog } from "../log.js";
import { GUARDED_STREAMS, ownOutput } from "./stdio-guard.js";

// A downstream reader can close either pipe before the command finishes. Keep the command's exit status.
export function handleClosedPipes(): void {
  for (const name of GUARDED_STREAMS) {
    process[name].on("error", (error: NodeJS.ErrnoException) => {
      if (error.code !== "EPIPE") throw error;
    });
  }
}

export const FLUSH_MS = 10_000;

/** Exit once the log and the output are written out, or after `withinMs` when they are not; at once when it is 0. */
export async function flushAndExit(code: number, withinMs = FLUSH_MS): Promise<void> {
  process.exitCode = code;
  if (withinMs <= 0) return process.exit(code);
  const timeout = setTimeout(() => process.exit(code || 1), withinMs);
  await flushLog();
  // The logger flushes its own descriptor. Queue a callback behind each stream's pending CLI output, even
  // below the high water mark. The guard acknowledges an empty foreign write immediately, so use its own writer.
  const pending = GUARDED_STREAMS.map((name) => {
    const stream = process[name];
    if (stream.destroyed || stream.writableLength === 0) return Promise.resolve();
    return new Promise<void>((done) => ownOutput(stream).write("", () => done()));
  });
  await Promise.all(pending);
  clearTimeout(timeout);
  process.exit(code);
}
