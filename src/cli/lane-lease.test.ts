import { describe, expect, it, vi } from "vitest";
import { FakeLeaseApi, world } from "../lane/__fixtures__/worker.js";
import { LaneLease, type LeaseApi } from "../lane/lease.js";
import { runLane } from "../lane/run.js";
import { laneLeaseApi } from "./lane.js";

// The lane holds the Kubernetes Lease on EKS as it always did, and the state-bucket lease on ECS; neither path
// touches the other's.

const fake = (): LeaseApi => ({ get: vi.fn(), create: vi.fn(), replace: vi.fn() });

describe("the lane's lease by runtime", () => {
  it("refreshes a waiting ECS worker before every lease read, takeover, heartbeat and release", async () => {
    const store = new FakeLeaseApi();
    const active = new LaneLease({ api: store, identity: "active-00000001", clock: () => 0 });
    await active.tryAcquire();
    let access = false;
    const requests: string[] = [];
    const fresh = (operation: string) => {
      if (!access) throw new Error("expired session");
      access = false;
      requests.push(operation);
    };
    const refresh = vi.fn(() => {
      access = true;
      return Promise.resolve();
    });
    const api = await laneLeaseApi(
      { WARDEN_RUNTIME: "ecs" },
      {
        ecs: () => ({
          get() {
            fresh("get");
            return store.get();
          },
          create(spec) {
            fresh("create");
            return store.create(spec);
          },
          replace(spec, rv) {
            fresh(spec.holder ? "put" : "release");
            return store.replace(spec, rv);
          },
        }),
        eks: async () => fake(),
        refresh,
      },
    );
    const w = world({ maxCycles: 1 });
    const lease = new LaneLease({ api, identity: "standby-00000002", clock: w.clock.read });
    let waits = 0;
    const prepared: string[] = [];
    const result = await runLane({
      ...w.d,
      lease,
      stopping: () => waits > 3,
      timers: {
        every: () => () => undefined,
        async sleep(ms) {
          waits++;
          w.clock.now += ms;
          await active.release();
        },
      },
      beforeCycle: () => {
        prepared.push(...requests);
        return Promise.resolve();
      },
    });
    expect(prepared).toEqual(["get", "get", "put"]);
    expect(result).toEqual({ exit: "stopped", cycles: 1 });
    expect(requests).toEqual(["get", "get", "put", "put", "release"]);
    expect(refresh).toHaveBeenCalledTimes(requests.length);
  });

  it("retries ECS credential renewal without sending a stale lease request", async () => {
    const store = new FakeLeaseApi();
    const refresh = vi.fn(async () => undefined).mockRejectedValueOnce(new Error("temporary refresh failure"));
    const get = vi.spyOn(store, "get");
    const api = await laneLeaseApi({ WARDEN_RUNTIME: "ecs" }, { ecs: () => store, eks: async () => fake(), refresh });
    const lease = new LaneLease({ api, identity: "worker-00000001", clock: () => 0 });
    expect(await lease.tryAcquire()).toBe(false);
    expect(get).not.toHaveBeenCalled();
    expect(await lease.tryAcquire()).toBe(true);
    expect(refresh).toHaveBeenCalledTimes(3);
    refresh.mockRejectedValueOnce(new Error("temporary refresh failure"));
    expect(await lease.renew()).toBe(true);
    expect(store.rec?.rv).toBe(1);
    expect(await lease.renew()).toBe(true);
    expect(store.rec?.rv).toBe(2);
  });

  it("EKS: the Kubernetes Lease, and the S3 lease is never built", async () => {
    const kube = fake();
    const ecs = vi.fn(fake);
    expect(await laneLeaseApi({ HOSTNAME: "lane-0" }, { ecs, eks: async () => kube })).toBe(kube);
    expect(ecs).not.toHaveBeenCalled();
  });

  it("ECS: the state-bucket lease, and no in-cluster call is made", async () => {
    const s3 = fake();
    const eks = vi.fn(async () => fake());
    expect(await laneLeaseApi({ WARDEN_RUNTIME: "ecs" }, { ecs: () => s3, eks })).toBe(s3);
    expect(eks).not.toHaveBeenCalled();
  });
});
