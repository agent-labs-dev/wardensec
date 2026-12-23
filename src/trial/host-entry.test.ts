import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { productionManifest } from "./artifacts.js";
import { resolveTrialSource } from "./host-entry.js";
import { SOURCE_BYTES } from "./session.js";

const launch = vi.hoisted(() =>
  vi.fn<
    (
      command: string,
      args: readonly string[],
      options: { stdio: string[]; signal: AbortSignal; timeout: number },
    ) => unknown
  >(),
);
vi.mock("node:child_process", async (load) => ({ ...(await load<object>()), spawn: launch }));

function provider(output: Buffer, diagnostic: Buffer, code: number) {
  const child = Object.assign(new EventEmitter(), {
    stdout: Readable.from([output]),
    stderr: Readable.from([diagnostic]),
    kill: vi.fn(),
  });
  launch.mockImplementationOnce(() => {
    queueMicrotask(() => child.emit("close", code));
    return child;
  });
  return child;
}

describe("trial profile export", () => {
  it.each([true, false])("inherits only an interactive terminal for MFA (TTY %s)", async (isTTY) => {
    vi.spyOn(process, "stdin", "get").mockReturnValue(Object.assign(new Readable(), { isTTY }) as typeof process.stdin);
    provider(Buffer.alloc(0), Buffer.from("sso: private diagnostic"), 1);
    const { signal } = new AbortController();
    const result = resolveTrialSource("team", signal);
    await expect(result).rejects.toThrow("aws sso login --profile team");
    await expect(result).rejects.not.toThrow("private diagnostic");
    const [command, args, options] = launch.mock.calls[0] ?? [];
    expect(command).toBe("aws");
    expect(args).toEqual(["configure", "export-credentials", "--format", "process", "--profile", "team"]);
    expect(options?.stdio).toEqual([isTTY ? "inherit" : "ignore", "pipe", "pipe"]);
    expect(options?.signal).toBe(signal);
    expect(options?.timeout).toBe(productionManifest.limits.sourceMs);
  });

  it.each(["stdout", "stderr"])("stops the provider when %s exceeds its byte limit", async (stream) => {
    const large = Buffer.alloc(SOURCE_BYTES + 1);
    const empty = Buffer.alloc(0);
    const child = provider(stream === "stdout" ? large : empty, stream === "stderr" ? large : empty, 0);
    await expect(resolveTrialSource("team", new AbortController().signal)).rejects.toThrow("TRIAL_CAPTURE");
    expect(child.kill).toHaveBeenCalledOnce();
  });
});
