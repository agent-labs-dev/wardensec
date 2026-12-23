import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../model/index.js";
import type { CapturePoints } from "./capture.js";
import type { SweepResult } from "./died.js";

// Observability is not in the trust path: the offline estate is run with observability on, and again with
// every observability entry point the run calls replaced by a no-op — the telemetry capture points (src/obs/capture.ts)
// and the stopped-run sweep (src/obs/died.ts) — and with no log output at all. Findings, run state, exit code, the
// summary's outcome, what was delivered, the coverage, and the ledger record minus its `obs` block must be
// byte-identical, wall-clock durations aside (MEASURED). `src/analytics/**` and `src/export/**` have no entry point in
// the run yet; the change that adds one adds it to OFF below (adds `src/analytics/isolation.test.ts`).
//
// The one declared difference: the sweep adds a `cause` fact to RUN_STOPPED, and raises RUN_STOPPED for a
// Job that died before writing anything. With observability gone a stopped run is still found, by the baseline step,
// and the finding is the same finding with one fact fewer.

const EMPTY_SWEEP: SweepResult = { won: [], died: [], died_elided: 0, causes: new Map(), started: [] };

// How many runs took the replaced capture: proof the module graph the second world ran was the one with it gone.
let replaced = 0;

class NoCapture implements CapturePoints {
  constructor() {
    replaced += 1;
  }
  begin = (): void => undefined;
  end = (): void => undefined;
  step = (): void => undefined;
  plan = (): void => undefined;
  receipt = (): void => undefined;
  settle = (): void => undefined;
  limiters = (): void => undefined;
  wall = (): void => undefined;
}

const OFF = ["./capture.js", "./died.js"] as const;

afterEach(() => {
  for (const m of OFF) vi.doUnmock(m);
  vi.resetModules();
});

type Crash = { stage: "rules" } | null;

interface Observed {
  findings: string;
  state: string;
  exit_code: number;
  outcome: string;
  ledger: string;
  // The ledger record without the three hashes over what was reported (the board, the digest, the chain link that
  // covers them): the declared difference reaches those, and only those.
  ledger_unreported: string;
  coverage: string;
  delivered: string;
  stopped: Finding[];
}

// Wall-clock durations are measured, not decided: two runs of the same estate never take the same milliseconds, with
// observability or without. They are zeroed, and so are the two values that hash over them (the coverage hash, and the
// seal, which also covers the `obs` block); the coverage itself is compared field by field.
const MEASURED = new Set(["duration_ms"]);

function canonical(v: unknown): string {
  return JSON.stringify(v, (k, x: unknown) => {
    if (MEASURED.has(k) && typeof x === "number") return 0;
    if (x instanceof Map) return Object.fromEntries([...x.entries()].sort());
    if (x !== null && typeof x === "object" && !Array.isArray(x)) {
      return Object.fromEntries(Object.entries(x as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : 1)));
    }
    return x;
  });
}

// One world: a fresh module graph, with observability on or replaced, running `crashes.length` runs a day apart.
async function world(observability: boolean, crashes: readonly Crash[]): Promise<Observed[]> {
  vi.resetModules();
  if (!observability) {
    vi.doMock("./capture.js", async (importOriginal) => ({
      ...(await importOriginal<typeof import("./capture.js")>()),
      RunCapture: NoCapture,
      observe: () => undefined,
    }));
    vi.doMock("./died.js", async (importOriginal) => ({
      ...(await importOriginal<typeof import("./died.js")>()),
      sweepDied: () => Promise.resolve(EMPTY_SWEEP),
    }));
  }
  const { makeEstate } = await import("../config/__fixtures__/estate.js");
  const { loadConfig, NEEDS_RUN } = await import("../config/load.js");
  const { createObsLogger } = await import("../log.js");
  const { messageText } = await import("../render/blocks.js");
  const fx = await import("../run/__fixtures__/estate.js");
  const { runLifecycle } = await import("../run/lifecycle.js");
  const { buildStages } = await import("../run/stages.js");

  const estate = fx.makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: fx.ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const random = fx.deterministicRandom("noninterference");
  const out: Observed[] = [];
  for (const [i, crash] of crashes.entries()) {
    if (i > 0) estate.clock.advance(fx.DAY_MS);
    fx.installAwsMocks(estate.clock, estate.scenario);
    const lines: string[] = [];
    const log = createObsLogger(
      observability
        ? { level: "debug", destination: { write: (l: string) => lines.push(l) > 0 } as never }
        : { level: "silent" },
    );
    const built = buildStages(estate.deps(i + 1));
    if (crash !== null) {
      built.stages = {
        ...built.stages,
        [crash.stage]: () => {
          const gone = () => new Error("the pod is gone");
          estate.bucket.failPut = gone;
          estate.group.failPut = gone();
          estate.group.failCreate = gone();
          return Promise.reject(gone());
        },
      };
    }
    try {
      const result = await runLifecycle({ config, log, env: fx.ENV, paths, clock: estate.clock, random, ...built });
      const {
        obs: _obs,
        rc: _rc,
        coverage_hash: _coverageHash,
        ...ledger
      } = (result.artifacts.ledger ?? {}) as Record<string, unknown>;
      out.push({
        findings: canonical(result.artifacts.findings.map(withoutSweepFacts)),
        state: result.state,
        exit_code: result.summary.exit_code,
        outcome: canonical({ failed_step: result.summary.failed_step, self_drift: result.summary.self_drift }),
        ledger: canonical(ledger),
        ledger_unreported: canonical({
          ...ledger,
          report_hash: null,
          digest_sha256: null,
          chain_hash: null,
        }),
        coverage: canonical(result.artifacts.manifest?.coverage ?? null),
        delivered: fx.renderedDigest(result).parent.map(messageText).join("\n"),
        stopped: result.artifacts.findings.filter((f) => f.facts.code === "RUN_STOPPED"),
      });
    } finally {
      estate.bucket.failPut = () => null;
      estate.group.failPut = null;
      estate.group.failCreate = null;
    }
  }
  return out;
}

// The declared difference: the sweep's `cause` fact on RUN_STOPPED, nothing else.
function withoutSweepFacts(f: Finding): Finding {
  if (f.facts.code !== "RUN_STOPPED" || !("cause" in f.facts)) return f;
  const { cause: _cause, ...facts } = f.facts;
  return { ...f, facts } as Finding;
}

describe("observability is not in the trust path (non-interference)", () => {
  it("three ordinary runs: findings, state, exit code, delivery and the ledger record minus obs are identical", async () => {
    const on = await world(true, [null, null, null]);
    replaced = 0;
    const off = await world(false, [null, null, null]);
    expect(replaced).toBe(3);
    expect(on).toHaveLength(3);
    for (const [i, a] of on.entries()) {
      const b = off[i] as Observed;
      expect(b.findings, `run ${i + 1} findings`).toBe(a.findings);
      expect(b.state, `run ${i + 1} state`).toBe(a.state);
      expect(b.exit_code, `run ${i + 1} exit code`).toBe(a.exit_code);
      expect(b.outcome).toBe(a.outcome);
      expect(b.ledger, `run ${i + 1} ledger record`).toBe(a.ledger);
      expect(b.coverage, `run ${i + 1} coverage`).toBe(a.coverage);
      expect(b.delivered, `run ${i + 1} delivery`).toBe(a.delivered);
    }
    expect(JSON.parse(on[0]?.findings ?? "[]")).not.toEqual([]);
  }, 120_000);

  it("a run that stops: it is found either way, and the sweep adds only its cause", async () => {
    const on = await world(true, [null, { stage: "rules" }, null]);
    const off = await world(false, [null, { stage: "rules" }, null]);
    for (const [i, a] of on.entries()) {
      const b = off[i] as Observed;
      expect(b.findings, `run ${i + 1} findings`).toBe(a.findings);
      expect(b.state).toBe(a.state);
      expect(b.exit_code).toBe(a.exit_code);
      expect(b.coverage).toBe(a.coverage);
      if (a.stopped.length === 0) expect(b.ledger, `run ${i + 1} ledger record`).toBe(a.ledger);
      else expect(b.ledger_unreported, `run ${i + 1} ledger record`).toBe(a.ledger_unreported);
    }
    const third = { on: on[2]?.stopped ?? [], off: off[2]?.stopped ?? [] };
    expect(third.off).toHaveLength(1);
    expect(third.on.map((f) => f.facts.subject)).toEqual(third.off.map((f) => f.facts.subject));
    expect(third.on[0]?.facts).toMatchObject({ stopped_before: "manifest", cause: "unknown" });
    expect(third.off[0]?.facts).not.toHaveProperty("cause");
  }, 120_000);
});
