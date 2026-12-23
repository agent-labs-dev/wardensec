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

export async function flushAndExit(code: number): Promise<void> {
  process.exitCode = code;
  await flushLog();
  // The logger flushes its own descriptor. Queue a callback behind each stream's pending CLI output, even
  // below the high water mark. The guard acknowledges an empty foreign write immediately, so use its own writer.
  const pending = GUARDED_STREAMS.map((name) => {
    const stream = process[name];
    if (stream.destroyed || stream.writableLength === 0) return Promise.resolve();
    return new Promise<void>((done) => ownOutput(stream).write("", () => done()));
  });
  const timeout = setTimeout(() => process.exit(code || 1), 10_000);
  await Promise.all(pending);
  clearTimeout(timeout);
  process.exit(code);
}
