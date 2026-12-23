import { describe, expect, it } from "vitest";
import { ProofRunnerError } from "../lambda.js";
import type { RunState } from "../tick.js";
import { FakeRun } from "./__fixtures__/fake-run.js";
import { composeRunnerIo, productionWiring, RUNNER_OWED } from "./index.js";

// The composition's own rules; lambda.test.ts drives whole runs through it.

const stopping = async (r: FakeRun): Promise<RunState> => ({
  ...(await r.state()),
  phase: "stopping",
  stop: { by: "person", reason: "stopped by k-alice", at: "2026-11-02T10:00:00Z" },
});

describe("the composed io", () => {
  it("refuses an order that names another run, before any call", async () => {
    const r = await new FakeRun().init();
    const io = composeRunnerIo({
      ...r.wiring,
      orders: () => Promise.resolve({ ...r.orders, meter: { ...r.orders.meter, run: "zzz999zzz" } }),
    });
    r.now = Date.parse("2026-11-02T09:30:00Z");
    // The observation names the failed read and looks at nothing else; the tick counts it towards the dead man.
    const seen = await io.observe(await r.state());
    expect(seen.window_armed).toBeUndefined();
    expect(seen.observe_failed).toEqual([expect.stringMatching(/^window: .*names run zzz999zzz/)]);
    await expect(io.act({ kind: "arm_window", at: "x" }, await r.state())).rejects.toThrow(ProofRunnerError);
    expect(r.aws.calls).toEqual([]);
  });

  it("stops a run whose order cannot be read: the stop needs no order", async () => {
    const r = await new FakeRun().init();
    const io = composeRunnerIo({ ...r.wiring, orders: () => Promise.reject(new Error("the bucket is unreachable")) });
    const s = await stopping(r);
    expect(await io.observe(s)).toEqual({ stopped: false });
    await io.act({ kind: "stop", reason: "stopped by k-alice" }, s);
    expect(r.stops).toEqual([{ run: s.run, by: "person", reason: "stopped by k-alice" }]);
    expect((await r.state()).stopped_at).not.toBeNull();
  });

  it("tries an order read that failed again on the next tick", async () => {
    const r = await new FakeRun().init();
    let fail = true;
    const io = composeRunnerIo({
      ...r.wiring,
      orders: (run) => (fail ? Promise.reject(new Error("throttled")) : r.wiring.orders(run)),
    });
    r.now = Date.parse("2026-11-02T09:30:00Z");
    expect((await io.observe(await r.state())).observe_failed).toEqual(["window: throttled"]);
    fail = false;
    expect(await io.observe(await r.state())).toMatchObject({ window_armed: false });
  });

  it("looks at nothing before the window opens", async () => {
    const r = await new FakeRun().init();
    r.now = Date.parse("2026-11-02T08:00:00Z");
    const io = composeRunnerIo(r.wiring);
    expect(await io.observe(await r.state())).toEqual({ stopped: false, stop_request: null });
    expect(r.aws.calls).toEqual([]);
  });
});

describe("the production wiring", () => {
  it("refuses each owed port by name and wires the stop", async () => {
    const w = productionWiring(() => ({ AWS_REGION: "eu-west-1" }));
    await expect(w.orders("abc123")).rejects.toThrow(RUNNER_OWED[0]);
    const p = w.ports("abc123");
    expect(() => p.runner()).toThrow(RUNNER_OWED[1]);
    expect(() => p.swarm()).toThrow(RUNNER_OWED[2]);
    expect(() => p.meter()).toThrow(RUNNER_OWED[3]);
    expect(() => p.estate()).toThrow(RUNNER_OWED[5]);
    await expect(p.stop().findings([])).rejects.toThrow(RUNNER_OWED[4]);
    expect(typeof p.stop().invoke).toBe("function");
  });
});
