import { execFile } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type CanaryReport, PROBE_SOURCE, parseCanaryReport } from "../src/proof/cluster/canary.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";

// The Proof cluster gate's probe (src/proof/cluster/canary.ts), run here as the canary pod runs it: `node -e` with its
// targets, its output path and its timeout. A listening port reads as reached, a refused one as reached too
// (something at the address answered), a name that does not resolve as unknown (never as safe), and the control call
// goes to the API server address the kubelet puts in every pod's environment. A silent address cannot be made on
// every test machine (some networks refuse rather than drop), so "unreachable" is held by the verdict tests beside the
// gate.
describe("the cluster gate's probe script", () => {
  let server: Server;
  let port = 0;
  let dir = "";
  beforeAll(async () => {
    dir = makeTempDir("wdp-canary-");
    server = createServer((s) => s.end());
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as { port: number }).port;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    rmSync(dir, { recursive: true, force: true });
  });

  const run = (
    targets: unknown[],
    env: Record<string, string>,
    opts: { prefix?: string; timeoutMs?: number } = {},
  ): Promise<CanaryReport | null> =>
    new Promise((resolve, reject) => {
      const out = join(dir, `t-${Math.random()}`);
      execFile(
        process.execPath,
        ["-e", `${opts.prefix ?? ""}${PROBE_SOURCE}`, JSON.stringify(targets), out, String(opts.timeoutMs ?? 400)],
        { env: { PATH: "/usr/bin:/bin", ...env }, timeout: 10_000 },
        (err) => (err ? reject(err) : resolve(parseCanaryReport(readFileSync(out, "utf8")))),
      );
    });

  const closedPort = (): Promise<number> =>
    new Promise((r) => {
      const s = createServer();
      s.listen(0, "127.0.0.1", () => {
        const p = (s.address() as { port: number }).port;
        s.close(() => r(p));
      });
    });

  it("reports a listening target and a refusing one as reached, and an unresolvable one as unknown", async () => {
    const report = await run(
      [
        { name: "imds", host: "127.0.0.1", port },
        { name: "service", host: "127.0.0.1", port: await closedPort() },
        { name: "pod", host: "canary.invalid", port: 8080 },
      ],
      { KUBERNETES_SERVICE_HOST: "127.0.0.1", KUBERNETES_SERVICE_PORT: String(port) },
    );
    expect(report).toEqual({ imds: "reached", service: "reached", pod: "unknown", control: "reached" });
  });

  it("keeps a reached target when another target's lookup stalls past the deadline", async () => {
    const prefix = [
      'const {EventEmitter}=require("node:events");',
      "const started=new Set();",
      'require("net").connect=({host})=>{',
      "  started.add(host);",
      "  const socket=new EventEmitter(); socket.destroy=()=>{};",
      '  if(host==="ready.test")queueMicrotask(()=>socket.emit("connect"));',
      '  else if(host!=="stalled.invalid")throw Error("unexpected test target");',
      "  return socket;",
      "};",
      'process.on("exit",()=>{if(started.size!==2)process.exitCode=1});',
    ].join("");
    const report = await run(
      [
        { name: "pod", host: "stalled.invalid", port: 8080 },
        { name: "imds", host: "ready.test", port: 8080 },
      ],
      {},
      { prefix, timeoutMs: 50 },
    );
    expect(report).toEqual({ imds: "reached", service: "unknown", pod: "unknown", control: "unknown" });
  });

  it("reports no control result when the pod has no API server address", async () => {
    const report = await run([{ name: "imds", host: "127.0.0.1", port }], {});
    expect(report?.control).toBe("unknown");
  });
});
