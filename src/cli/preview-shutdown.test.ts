// biome-ignore lint/style/noRestrictedImports: test only. Real OS SIGTERM delivery during a busy in-memory backtest must be checked in a child Node process.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { readPreview } from "../console/pages/rule-wizard.js";
import type { LoadedConfig } from "../model/config.js";
import { ExitCode } from "../model/exit.js";
import type { PreviewRequest } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import type { EventContext } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import type { PreviewJobDeps, PreviewStore } from "../preview/job.js";
import { stateSource } from "../preview/source.js";
import { instance, keyed, NOW } from "../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../rules/custom/fields.js";
import { previewKey } from "../rules/custom/preview.js";
import type { Wdc1Rule } from "../rules/custom/types.js";
import { ulidTimeMs } from "../state/s3.js";
import { makePreviewCommand } from "./preview.js";

const NOW_MS = Date.parse(NOW);
const INSTANCE = "wardensec";
const PREFIX = "wardensec/wardensec";
const FAKE_CONFIG = { config: { instance_id: INSTANCE } } as unknown as LoadedConfig;

const ASSET_MATCH: Wdc1Rule["match"] = {
  over: "asset",
  kind: "ec2.instance",
  where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
};

const EVENT_MATCH: Wdc1Rule["match"] = {
  over: "event",
  calls: ["iam.amazonaws.com|CreateAccessKey"],
  where: { eq: ["failed", false] },
};

function makeRequest(match: Wdc1Rule["match"], window_days: 1 | 7 = 1): PreviewRequest {
  return {
    v: 1,
    kind: "preview",
    instance_id: INSTANCE as never,
    created: new Date(NOW_MS - 60_000).toISOString() as never,
    not_after: new Date(NOW_MS + 4 * 60_000).toISOString() as never,
    actor: "keeper@example.org" as never,
    nonce: "bm9uY2Utbm9uY2Utbm9uY2UtMQ0000",
    key: previewKey(match, FIELDS_SHA256),
    match: match as never,
    window_days,
  } as PreviewRequest;
}

function makeLog() {
  const lines: { level: string; event: string }[] = [];
  const target = (): LogTarget => {
    const at = (level: string) => (_f: object, event: string) => lines.push({ level, event });
    return {
      debug: at("debug"),
      info: at("info"),
      warn: at("warn"),
      error: at("error"),
      fatal: at("fatal"),
      child: () => target(),
    };
  };
  return { log: obsLog(target()), lines };
}

function captureSignals() {
  const beforeTerm = [...process.listeners("SIGTERM")];
  const beforeInt = [...process.listeners("SIGINT")];
  return {
    baselineTerm: beforeTerm.length,
    baselineInt: beforeInt.length,
    fire(sig: "SIGTERM" | "SIGINT") {
      const base = sig === "SIGTERM" ? beforeTerm : beforeInt;
      const added = process.listeners(sig).filter((fn) => !base.includes(fn));
      expect(added).toHaveLength(1);
      (added[0] as () => void)();
    },
  };
}

const eventCtx = (): EventContext => ({
  keyed: keyedHasher(),
  handles: new HandleTable({ rng: seededRng(5) }),
  ipClass: IpClassifier.from([], [], [], [], []),
  orgAccounts: new Set(["123456789012"]),
});

describe("preview --watch shutdown cancellation", () => {
  it("retries both setup and listing errors in watch mode with a fresh poll", async () => {
    const signals = captureSignals();
    const { log, lines } = makeLog();
    let polls = 0;
    let lists = 0;
    const command = makePreviewCommand({
      pollIntervalMs: 1,
      build: () => {
        polls++;
        if (polls === 1) return Promise.reject(new Error("temporary setup failure"));
        if (polls === 4) signals.fire("SIGTERM");
        return Promise.resolve({
          store: {
            listPreviewRequests: () => {
              if (++lists === 1) return Promise.reject(new Error("temporary listing failure"));
              return Promise.resolve({ ids: [], truncated: false });
            },
            getPreviewRequest: async () => null,
            getPreviewBytes: async () => null,
            putPreviewOnce: async () => "written" as const,
          },
          source: { evidence: async () => null, events: async () => null },
          guards: { underAttack: async () => false, laneBehind: async () => false },
          instanceId: INSTANCE,
          clock: () => new Date(NOW_MS),
          keyed,
          log,
        } satisfies PreviewJobDeps);
      },
    });
    const result = await command({ command: { name: "preview", watch: true }, config: FAKE_CONFIG, log, env: {} });
    expect(result).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(lines.filter((l) => l.event === "preview.failed" && l.level === "warn")).toHaveLength(2);
    expect(lines.some((l) => l.event === "preview.idle")).toBe(true);
    expect(lists).toBe(2);
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
  });

  it("propagates a single poll failure outside watch mode", async () => {
    const { log } = makeLog();
    const command = makePreviewCommand({
      build: () => Promise.reject(new Error("single poll failed")),
    });
    await expect(command({ command: { name: "preview" }, config: FAKE_CONFIG, log, env: {} })).rejects.toThrow(
      "single poll failed",
    );
  });

  it("cancels a delayed listPreviewRequests read on SIGTERM with zero second poll and restores listeners", async () => {
    const signals = captureSignals();
    const { log } = makeLog();
    let builds = 0;
    let listCalls = 0;
    let passedSignal: AbortSignal | undefined;
    let releaseReadStarted!: () => void;
    const readStarted = new Promise<void>((r) => {
      releaseReadStarted = r;
    });

    const command = makePreviewCommand({
      pollIntervalMs: 60_000,
      build: (_config, _env, _log, signal) => {
        builds += 1;
        passedSignal = signal;
        const store: PreviewStore = {
          listPreviewRequests: (_from, _to, opts) => {
            listCalls += 1;
            expect(opts?.signal).toBeInstanceOf(AbortSignal);
            releaseReadStarted();
            return new Promise(() => undefined);
          },
          getPreviewRequest: () => Promise.resolve(null),
          getPreviewBytes: () => Promise.resolve(null),
          putPreviewOnce: () => Promise.resolve("written"),
        };
        return Promise.resolve({
          store,
          source: { evidence: () => Promise.resolve(null), events: () => Promise.resolve(null) },
          guards: { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) },
          instanceId: INSTANCE,
          clock: () => new Date(NOW_MS),
          keyed,
          log,
          signal,
        } satisfies PreviewJobDeps);
      },
    });

    const pending = command({
      command: { name: "preview", watch: true },
      config: FAKE_CONFIG,
      log,
      env: {},
    });
    await readStarted;
    expect(passedSignal?.aborted).toBe(false);
    signals.fire("SIGTERM");
    expect(await pending).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(passedSignal?.aborted).toBe(true);
    expect(builds).toBe(1);
    expect(listCalls).toBe(1);
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
  });

  it("cancels a delayed dependency build promptly on SIGTERM without polling again", async () => {
    const signals = captureSignals();
    const { log } = makeLog();
    let builds = 0;
    let buildSignal: AbortSignal | undefined;
    let markStarted!: () => void;
    const started = new Promise<void>((r) => {
      markStarted = r;
    });

    const command = makePreviewCommand({
      pollIntervalMs: 60_000,
      build: (_config, _env, _log, signal) => {
        builds += 1;
        buildSignal = signal;
        markStarted();
        return new Promise(() => undefined);
      },
    });

    const pending = command({
      command: { name: "preview", watch: true },
      config: FAKE_CONFIG,
      log,
      env: {},
    });
    await started;
    signals.fire("SIGTERM");
    expect(await pending).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(buildSignal?.aborted).toBe(true);
    expect(builds).toBe(1);
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
  });

  it("cancels mid-day hourly S3 listings on SIGINT without publishing a partial result or polling again", async () => {
    const signals = captureSignals();
    const { log, lines } = makeLog();
    const req = makeRequest(EVENT_MATCH, 1);
    const reqId = ulid(NOW_MS - 30_000, new Uint8Array(10).fill(1));
    let builds = 0;
    let writes = 0;
    const listedHours: string[] = [];
    let hourTwoStarted!: () => void;
    const atHourTwo = new Promise<void>((r) => {
      hourTwoStarted = r;
    });

    const command = makePreviewCommand({
      pollIntervalMs: 60_000,
      build: (_config, _env, _log, signal) => {
        builds += 1;
        const store: PreviewStore = {
          listPreviewRequests: () => Promise.resolve({ ids: [reqId], truncated: false }),
          getPreviewRequest: () => Promise.resolve(req),
          getPreviewBytes: () => Promise.resolve(null),
          putPreviewOnce: () => {
            writes += 1;
            return Promise.resolve("written");
          },
        };
        const source = stateSource({
          state: {
            prefix: PREFIX,
            listRunsSince: () => Promise.resolve({ runs: [], truncated: false }),
            getBaselineSnapshot: () => Promise.resolve(null),
            listKeys: (dir) => {
              listedHours.push(dir);
              if (listedHours.length === 2) {
                hourTwoStarted();
                return new Promise(() => undefined);
              }
              return Promise.resolve({ keys: [], complete: true });
            },
            getBytes: () => Promise.resolve(null),
          },
          events: eventCtx(),
          ulidTimeMs,
          sinceMs: NOW_MS - 86_400_000,
          signal,
        });
        return Promise.resolve({
          store,
          source,
          guards: { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) },
          instanceId: INSTANCE,
          clock: () => new Date(NOW_MS),
          keyed,
          log,
          signal,
        });
      },
    });

    const pending = command({
      command: { name: "preview", watch: true },
      config: FAKE_CONFIG,
      log,
      env: {},
    });
    await atHourTwo;
    signals.fire("SIGINT");
    expect(await pending).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(listedHours).toHaveLength(2);
    expect(builds).toBe(1);
    expect(writes).toBe(0);
    expect(lines.some((l) => l.event === "preview.written")).toBe(false);
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
  });

  it("lets an already-started complete write settle within the bound and cuts off a hung write with zero second poll", async () => {
    const signalsA = captureSignals();
    const logA = makeLog();
    const req = makeRequest(ASSET_MATCH, 1);
    const reqId = ulid(NOW_MS - 30_000, new Uint8Array(10).fill(2));
    const stored = new Map<string, Uint8Array>();
    let buildsA = 0;
    let writeStartedA!: () => void;
    const waitWriteA = new Promise<void>((r) => {
      writeStartedA = r;
    });
    let releaseWriteA!: () => void;

    const cmdA = makePreviewCommand({
      pollIntervalMs: 60_000,
      writeSettleMs: 250,
      build: (_config, _env, _log, signal) => {
        buildsA += 1;
        return Promise.resolve({
          store: {
            listPreviewRequests: () => Promise.resolve({ ids: [reqId], truncated: false }),
            getPreviewRequest: () => Promise.resolve(req),
            getPreviewBytes: () => Promise.resolve(null),
            putPreviewOnce: (key, bytes) => {
              writeStartedA();
              return new Promise<"written">((resolve) => {
                releaseWriteA = () => {
                  stored.set(key, bytes);
                  resolve("written");
                };
              });
            },
          },
          source: {
            evidence: () => Promise.resolve({ at: NOW, records: [instance(1, { tokens: "optional" })] }),
            events: () => Promise.resolve(null),
          },
          guards: { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) },
          instanceId: INSTANCE,
          clock: () => new Date(NOW_MS),
          keyed,
          log: logA.log,
          signal,
        });
      },
    });

    const runA = cmdA({ command: { name: "preview", watch: true }, config: FAKE_CONFIG, log: logA.log, env: {} });
    await waitWriteA;
    signalsA.fire("SIGTERM");
    releaseWriteA();
    expect(await runA).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(buildsA).toBe(1);
    expect(readPreview(stored.get(req.key) as Uint8Array, req.key)?.file.window_days).toBe(1);
    expect(logA.lines.some((l) => l.event === "preview.written")).toBe(true);
    expect(process.listenerCount("SIGTERM")).toBe(signalsA.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signalsA.baselineInt);

    // Hung write past writeSettleMs exits promptly without claiming completion and without a second poll.
    const signalsB = captureSignals();
    const logB = makeLog();
    let buildsB = 0;
    let writeSignalB: AbortSignal | undefined;
    let writeStartedB!: () => void;
    const waitWriteB = new Promise<void>((r) => {
      writeStartedB = r;
    });

    const cmdB = makePreviewCommand({
      pollIntervalMs: 60_000,
      writeSettleMs: 30,
      build: (_config, _env, _log, signal) => {
        buildsB += 1;
        return Promise.resolve({
          store: {
            listPreviewRequests: () => Promise.resolve({ ids: [reqId], truncated: false }),
            getPreviewRequest: () => Promise.resolve(req),
            getPreviewBytes: () => Promise.resolve(null),
            putPreviewOnce: (_key, _bytes, writeSignal) => {
              writeSignalB = writeSignal;
              writeStartedB();
              return new Promise<"written">(() => undefined);
            },
          },
          source: {
            evidence: () => Promise.resolve({ at: NOW, records: [instance(1, { tokens: "optional" })] }),
            events: () => Promise.resolve(null),
          },
          guards: { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) },
          instanceId: INSTANCE,
          clock: () => new Date(NOW_MS),
          keyed,
          log: logB.log,
          signal,
        });
      },
    });

    const runB = cmdB({ command: { name: "preview", watch: true }, config: FAKE_CONFIG, log: logB.log, env: {} });
    await waitWriteB;
    signalsB.fire("SIGTERM");
    expect(await runB).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(writeSignalB?.aborted).toBe(true);
    expect(buildsB).toBe(1);
    expect(logB.lines.some((l) => l.event === "preview.written")).toBe(false);
    expect(process.listenerCount("SIGTERM")).toBe(signalsB.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signalsB.baselineInt);
  });

  it("handles real OS SIGTERM mid-backtest in a child Node process without ever starting putPreviewOnce", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const previewMod = pathToFileURL(join(here, "preview.ts")).href;
    const estateMod = pathToFileURL(join(here, "../rules/custom/__fixtures__/estate.ts")).href;
    const fieldsMod = pathToFileURL(join(here, "../rules/custom/fields.ts")).href;
    const rulesPreviewMod = pathToFileURL(join(here, "../rules/custom/preview.ts")).href;
    const ulidMod = pathToFileURL(join(here, "../model/ulid.ts")).href;
    const obsLogMod = pathToFileURL(join(here, "../obs/log.ts")).href;

    const childScript = `
import { makePreviewCommand } from ${JSON.stringify(previewMod)};
import { instance, keyed, NOW } from ${JSON.stringify(estateMod)};
import { FIELDS_SHA256 } from ${JSON.stringify(fieldsMod)};
import { previewKey } from ${JSON.stringify(rulesPreviewMod)};
import { ulid } from ${JSON.stringify(ulidMod)};
import { obsLog } from ${JSON.stringify(obsLogMod)};

const NOW_MS = Date.parse(NOW);
const INSTANCE = "wardensec";
const match = {
  over: "asset",
  kind: "ec2.instance",
  where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
};
const req = {
  v: 1,
  kind: "preview",
  instance_id: INSTANCE,
  created: new Date(NOW_MS - 60_000).toISOString(),
  not_after: new Date(NOW_MS + 4 * 60_000).toISOString(),
  actor: "keeper@example.org",
  nonce: "bm9uY2Utbm9uY2Utbm9uY2UtMQ0000",
  key: previewKey(match, FIELDS_SHA256),
  match,
  window_days: 1,
};
const reqId = ulid(NOW_MS - 30_000, new Uint8Array(10).fill(3));
const noop = () => undefined;
const logTarget = { debug: noop, info: noop, warn: noop, error: noop, fatal: noop, child: () => logTarget };
const log = obsLog(logTarget);
const sample = instance(1, { tokens: "optional" });

let recordsRead = 0;
let writes = 0;
let polls = 0;
const started = Date.now();
const command = makePreviewCommand({
  pollIntervalMs: 60_000,
  build: (_c, _e, _l, signal) => {
    polls += 1;
    return Promise.resolve({
      store: {
        listPreviewRequests: () => Promise.resolve({ ids: [reqId], truncated: false }),
        getPreviewRequest: () => Promise.resolve(req),
        getPreviewBytes: () => Promise.resolve(null),
        putPreviewOnce: () => {
          writes += 1;
          return Promise.resolve("written");
        },
      },
      source: {
        evidence: () =>
          Promise.resolve({
            at: NOW,
            records: (function* () {
              for (let i = 0; i < 200_000; i += 1) {
                recordsRead += 1;
                if (recordsRead === 101) process.stdout.write("READY\\n");
                yield sample;
              }
            })(),
          }),
        events: () => Promise.resolve(null),
      },
      guards: { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) },
      instanceId: INSTANCE,
      clock: () => new Date(NOW_MS),
      keyed,
      log,
      signal,
    });
  },
});

const out = await command({
  command: { name: "preview", watch: true },
  config: { config: { instance_id: INSTANCE } },
  log,
  env: {},
});
process.stdout.write("RESULT:" + JSON.stringify({ out, writes, polls, recordsRead, elapsedMs: Date.now() - started }) + "\\n");
`;

    const res = await new Promise<{
      exitCode: number | null;
      signal: NodeJS.Signals | null;
      stdout: string;
      stderr: string;
    }>((resolve, reject) => {
      const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", childScript], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      let sentTerm = false;
      const kill = setTimeout(() => child.kill("SIGKILL"), 25_000);
      child.stdout.on("data", (chunk: Buffer) => {
        stdout += chunk.toString();
        if (!sentTerm && stdout.includes("READY\n")) {
          sentTerm = true;
          child.kill("SIGTERM");
        }
      });
      child.stderr.on("data", (chunk: Buffer) => {
        stderr += chunk.toString();
      });
      child.on("error", (err) => {
        clearTimeout(kill);
        reject(err);
      });
      child.on("close", (exitCode, signal) => {
        clearTimeout(kill);
        resolve({ exitCode, signal, stdout, stderr });
      });
    });

    expect(res.stderr).toBe("");
    expect(res.signal).toBeNull();
    expect(res.exitCode).toBe(0);
    const line = res.stdout.split("\n").find((l) => l.startsWith("RESULT:"));
    expect(line).toBeDefined();
    const parsed = JSON.parse((line as string).slice("RESULT:".length)) as {
      out: { kind: string; code: number };
      writes: number;
      polls: number;
      recordsRead: number;
      elapsedMs: number;
    };
    expect(parsed.out).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(parsed.writes).toBe(0);
    expect(parsed.polls).toBe(1);
    expect(parsed.recordsRead).toBeGreaterThanOrEqual(101);
    expect(parsed.recordsRead).toBeLessThan(50_000);
  }, 30_000);
});
