import { describe, expect, it } from "vitest";
import { HOLD_LINE } from "../../lister.js";
import { type Effect, memoryStore, newRun, type RunState, runTick, step } from "../tick.js";
import { A, ACCOUNT, fullRun, IN_WINDOW, REGION, RUN, SCOPE } from "./__fixtures__/estate.js";
import { listObservation } from "./list.js";
import { estateIo } from "./teardown.js";

const VOLUME = `arn:aws:ec2:${REGION}:${ACCOUNT}:volume/vol-0fake`;
const T0 = "2026-10-30T19:00:00Z";

const at = (phase: RunState["phase"]): RunState => ({
  ...newRun({
    run: RUN,
    window: { start: "2026-10-30T12:00:00Z", end: "2026-10-30T18:00:00Z" },
    ceiling_usd: 50,
    anchor: "lake",
  }),
  phase,
});

/** Only the stores, as they stand once everything else is gone. */
function onlyStore(status: string) {
  const e = fullRun();
  for (const arn of Object.values(A)) if (arn !== A.store) e.resources.delete(arn);
  e.k8s.clear();
  (e.resources.get(A.store) as { status?: string }).status = status;
  return e;
}

describe("proof/runner/io/list: the lister verdict into the run state", () => {
  it("a fake untagged create row survives into the lister as left behind; the verdict is not clean", async () => {
    const e = onlyStore("PENDING_DELETION");
    e.add({ arn: VOLUME, run_tag: null, created_at: null }).createRow(VOLUME);
    const o = await listObservation(e.reads, SCOPE);
    expect(o.clean).toBe(false);
    expect(o.left).toEqual([`untagged, from its create row: ${VOLUME}`]);
    const next = step(at("listing"), { now: T0, lister: o });
    // Not clean: the teardown round goes again, and the verdict is in the run's state.
    expect(next.state.phase).toBe("teardown");
    expect(next.effects).toEqual([{ kind: "teardown" }]);
    expect(next.state.listers).toEqual([{ at: T0, ...o }]);
  });

  it("a PENDING_DELETION store prints the 7-day hold and is not counted; the run ends", async () => {
    const o = await listObservation(onlyStore("PENDING_DELETION").reads, SCOPE);
    expect(o).toEqual({ clean: true, left: [], held: [`${A.store}: ${HOLD_LINE}`] });
    const next = step(at("listing"), { now: T0, lister: o });
    expect(next.state.phase).toBe("ended");
    expect(next.state.listers[0]?.held).toEqual([`${A.store}: deleting (AWS 7-day hold)`]);
  });

  it("a store not yet deleted is left behind", async () => {
    const o = await listObservation(onlyStore("ENABLED").reads, SCOPE);
    expect(o.clean).toBe(false);
    expect(o.left).toEqual([`event data store: ${A.store}`]);
  });

  it("keeps each line and the list inside the run state's bounds", async () => {
    const e = onlyStore("PENDING_DELETION");
    for (let i = 0; i < 1200; i += 1)
      e.add({ arn: `${VOLUME}${i}${"x".repeat(i === 0 ? 3000 : 0)}`, run_tag: RUN, created_at: IN_WINDOW });
    const o = await listObservation(e.reads, SCOPE);
    expect(o.clean).toBe(false);
    expect(o.left).toHaveLength(1000);
    expect(o.left.every((l) => l.length <= 2048)).toBe(true);
    expect(o.left[999]).toMatch(/^and \d+ more/);
    step(at("listing"), { now: T0, lister: o });
  });
});

describe("proof/runner/io: the teardown and list actuators on the runner's tick", () => {
  it("teardown, observe torn_down, list, observe the lister, end", async () => {
    const e = fullRun();
    e.kept = true;
    const store = memoryStore();
    await store.put(at("teardown"), null);
    const base = {
      observe: () => Promise.resolve({}),
      act: (x: Effect) => Promise.reject(new Error(`base ${x.kind}`)),
    };
    const io = estateIo(base, { scope: (run) => Promise.resolve({ ...SCOPE, run }), reads: e.reads, ports: e.ports });
    let n = 0;
    const tick = () =>
      runTick({
        store,
        run: RUN,
        now: () => {
          n += 1;
          return new Date(Date.parse(T0) + 60_000 * n);
        },
        observe: (s) => io.observe(s),
        act: (x, st) => io.act(x, st),
      });
    expect((await tick()).effects).toEqual([{ kind: "teardown" }]);
    expect(e.calls).toHaveLength(18);
    expect((await tick()).effects).toEqual([{ kind: "list" }]);
    expect((await tick()).effects).toEqual([]);
    const s = (await store.get(RUN))?.state;
    expect(s?.phase).toBe("ended");
    expect(s?.listers).toEqual([{ at: expect.any(String), clean: true, left: [], held: [`${A.store}: ${HOLD_LINE}`] }]);
  });

  it("hands every other effect to the io it wraps, and observes only in its own phases", async () => {
    const e = fullRun();
    const seen: string[] = [];
    const base = {
      observe: () => Promise.resolve({ stopped: true }),
      act: (x: Effect) => {
        seen.push(x.kind);
        return Promise.resolve();
      },
    };
    const io = estateIo(base, { scope: () => Promise.resolve(SCOPE), reads: e.reads, ports: e.ports });
    await io.act({ kind: "stop", reason: "stopped by k-alice" }, at("stopping"));
    expect(seen).toEqual(["stop"]);
    expect(await io.observe(at("stopping"))).toEqual({ stopped: true });
    expect(e.calls).toEqual([]);
    expect(await io.observe(at("teardown"))).toEqual({ stopped: true, torn_down: false });
  });

  it("refuses a scope that names another run", async () => {
    const e = fullRun();
    const io = estateIo(
      { observe: () => Promise.resolve({}), act: () => Promise.resolve() },
      { scope: () => Promise.resolve({ ...SCOPE, run: "zzz999zzz" }), reads: e.reads, ports: e.ports },
    );
    await expect(io.observe(at("teardown"))).rejects.toThrow(/order for run zzz999zzz/);
    await expect(io.act({ kind: "teardown" }, at("teardown"))).rejects.toThrow(/order for run zzz999zzz/);
    expect(e.calls).toEqual([]);
  });
});
