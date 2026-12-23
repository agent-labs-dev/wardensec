// biome-ignore lint/style/noRestrictedImports: test only. Whether a process ends is read only from a fresh Node process; nothing under src/ spawns at run time
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { exitWhenWritten } from "./exit.js";

// after the first signature `setup plan` printed its whole plan and never exited (node in
// epoll_wait with 46 sockets open) until `docker kill`. The command now exits with its code once its output is written.

const HERE = dirname(fileURLToPath(import.meta.url));
const EXIT_MODULE = pathToFileURL(join(HERE, "exit.ts")).href;

// A process shaped like setup after genesis: keep-alive sockets hold the event loop, then a long plan is printed.
const script = (call: boolean) => `
import { createServer, connect } from "node:net";
import { exitWhenWritten } from ${JSON.stringify(EXIT_MODULE)};
const server = createServer((s) => s.on("error", () => {}));
await new Promise((r) => server.listen(0, "127.0.0.1", r));
for (let i = 0; i < 46; i++) connect(server.address().port, "127.0.0.1").setKeepAlive(true);
process.stdout.write("plan line\\n".repeat(200000) + "release v0 · steps end\\n");
process.stderr.write("A17: refused\\n");
${call ? "await exitWhenWritten(3, { streams: [process.stdout, process.stderr], exit: (c) => process.exit(c) });" : "process.exitCode = 3;"}
`;

function runNode(
  src: string,
  boundMs: number,
): Promise<{ code: number | null; ms: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", src], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString();
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString();
    });
    const kill = setTimeout(() => child.kill("SIGKILL"), boundMs);
    child.on("close", (code) => {
      clearTimeout(kill);
      resolve({ code, ms: Date.now() - started, stdout, stderr });
    });
  });
}

describe("setup exits once its output is written", () => {
  it("ends with its code, every line written, while sockets are still open", async () => {
    const r = await runNode(script(true), 30_000);
    expect(r.code).toBe(3);
    expect(r.stdout.endsWith("release v0 · steps end\n")).toBe(true);
    expect(r.stdout.length).toBe("plan line\n".length * 200000 + "release v0 · steps end\n".length);
    expect(r.stderr).toContain("A17: refused");
  }, 40_000);

  it("is what makes it end: the same process left to its event loop is still running when killed", async () => {
    const r = await runNode(script(false), 3_000);
    expect(r.code).toBeNull();
    expect(r.ms).toBeGreaterThanOrEqual(3_000);
  }, 20_000);

  it("waits for a stream to drain, and never past its bound", async () => {
    const exits: number[] = [];
    let drain: (() => void) | undefined;
    const none = { writableNeedDrain: false, once: () => undefined, write: () => undefined };
    const slow = {
      ...none,
      writableLength: 5,
      writableNeedDrain: true,
      once: (_e: "drain", l: () => void) => {
        drain = l;
      },
    };
    const done = exitWhenWritten(1, {
      streams: [slow, { ...none, writableLength: 0 }],
      exit: (c) => void exits.push(c),
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(exits).toEqual([]);
    drain?.();
    await done;
    expect(exits).toEqual([1]);
    const stuck = { ...none, writableLength: 5, writableNeedDrain: true };
    await exitWhenWritten(2, { streams: [stuck], exit: (c) => void exits.push(c), boundMs: 30 });
    expect(exits).toEqual([1, 2]);
  });

  it("does not wait on a drain that never comes when the buffer is under its mark: an empty write's callback ends it", async () => {
    const exits: number[] = [];
    let flushed: (() => void) | undefined;
    const under = {
      writableLength: 5,
      writableNeedDrain: false,
      once: () => undefined,
      write: (_c: string, d: () => void) => {
        flushed = d;
      },
    };
    const done = exitWhenWritten(3, { streams: [under], exit: (c) => void exits.push(c), boundMs: 5_000 });
    await new Promise((r) => setTimeout(r, 20));
    expect(exits).toEqual([]);
    flushed?.();
    await done;
    expect(exits).toEqual([3]);
  });

  it("is how the setup entry point ends", () => {
    const main = readFileSync(join(HERE, "main.ts"), "utf8").trimEnd();
    expect(main.split("\n").at(-1)).toMatch(
      /^await exitWhenWritten\(code, \{ streams: \[process\.stdout, process\.stderr\]/,
    );
    expect(main).not.toMatch(/process\.exitCode = code/);
  });
});
