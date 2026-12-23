import { once } from "node:events";
import { z } from "zod";
import { manifestSchema } from "./manifest-schema.js";
import { eraseTrialKeys, trialKeys } from "./seal.js";
import { openTrialViewer } from "./serve.js";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
const launch = z.strictObject({
  directory: z.string().min(1).max(4096),
  release: z.strictObject({ release: z.string().min(1).max(128), manifestSha256: digest, authoritySha256: digest }),
  manifest: manifestSchema,
  keys: trialKeys.optional(),
});

// The verified host starts this entry over inherited IPC with an empty environment. Its disconnect ends the viewer.
// A terminal interrupt (Ctrl+C reaches every process of the foreground group) or a termination request closes the
// viewer the same way a "close" message does, so an ephemeral snapshot is removed before the process ends.
async function main(): Promise<void> {
  if (!process.connected || process.send === undefined || Object.keys(process.env).length !== 0) {
    process.exitCode = 1;
    return;
  }
  let stop: ((command: unknown) => void) | undefined;
  let interrupted = false;
  let wake: (() => void) | undefined;
  const woken = new Promise<void>((resolve) => {
    wake = resolve;
  });
  const interrupt = () => {
    interrupted = true;
    wake?.();
    stop?.("close");
  };
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);
  try {
    const disconnected = once(process, "disconnect");
    const message = await Promise.race([once(process, "message"), disconnected, woken]);
    if (message === undefined) return;
    const input: unknown = message[0];
    let viewer: Awaited<ReturnType<typeof openTrialViewer>>;
    try {
      if (!process.connected || interrupted) return;
      viewer = await openTrialViewer(launch.parse(input));
    } finally {
      if (typeof input === "object" && input !== null && "keys" in input) eraseTrialKeys(input.keys);
    }
    if (viewer.kind === "refused") {
      if (process.connected) process.send(viewer);
      return;
    }
    let requested: Promise<"cleared" | "closed" | "cleanup-failed"> | undefined;
    stop = (command: unknown) => {
      if (requested !== undefined) return;
      if (command === "clear")
        requested = viewer.clear().then(
          () => "cleared",
          () => "cleanup-failed",
        );
      if (command === "close")
        requested = viewer.close().then(
          () => "closed",
          () => "cleanup-failed",
        );
    };
    process.on("message", stop);
    try {
      if (interrupted) stop("close");
      else if (process.connected) process.send({ kind: "open", url: viewer.url });
      await Promise.race([viewer.done, disconnected]);
      if (!process.connected) await viewer.close();
      const state = await (requested ?? viewer.done);
      if (process.connected) process.send({ kind: state });
      if (state === "cleanup-failed") process.exitCode = 1;
    } finally {
      process.off("message", stop);
    }
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
  }
}

try {
  await main();
} catch {
  if (process.connected) process.send?.({ kind: "refused", message: "The local viewer could not open the snapshot." });
  process.exitCode = 1;
} finally {
  if (process.connected) process.disconnect?.();
}
