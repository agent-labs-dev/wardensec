import { describe, expect, it } from "vitest";
import {
  EKS_LANE_TIMING,
  holderIdentity,
  LAST_CYCLE_ANNOTATION,
  LaneLease,
  LEASE_DURATION_S,
  LEASE_NAME,
  LEASE_PATH,
  LEASE_SAFETY_MS,
  LEASE_TIMEOUT_MS,
  type LeaseApi,
  type LeaseHttp,
  type LeaseRecord,
  type LeaseSpec,
  leaseApi,
  leaseBody,
  parseLease,
} from "./lease.js";

// one replica drains. The lease is taken over only after this pod has watched it unchanged for a whole duration, a
// holder stops counting on it before anyone else could take it, and the lease names the last finished cycle so a
// successor restores the window by its exact key.

class FakeApi implements LeaseApi {
  rec: (LeaseSpec & { rv: number }) | null = null;
  fail = false;
  writes = 0;
  private view(): LeaseRecord | null {
    const r = this.rec;
    return r === null
      ? null
      : {
          holder: r.holder,
          durationS: r.durationS,
          transitions: r.transitions,
          lastCycle: r.lastCycle,
          resourceVersion: String(r.rv),
        };
  }
  get() {
    if (this.fail) return Promise.reject(new Error("down"));
    return Promise.resolve(this.view());
  }
  create(spec: LeaseSpec) {
    if (this.fail) return Promise.reject(new Error("down"));
    if (this.rec !== null) return Promise.resolve({ ok: false as const, reason: "conflict" as const });
    this.writes++;
    this.rec = { ...spec, rv: 1 };
    return Promise.resolve({ ok: true as const, record: this.view() as LeaseRecord });
  }
  replace(spec: LeaseSpec, rv: string) {
    if (this.fail) return Promise.reject(new Error("down"));
    if (this.rec === null || String(this.rec.rv) !== rv) {
      return Promise.resolve({ ok: false as const, reason: "conflict" as const });
    }
    this.writes++;
    this.rec = { ...spec, rv: this.rec.rv + 1 };
    return Promise.resolve({ ok: true as const, record: this.view() as LeaseRecord });
  }
}

const CYCLE = "20261022T100000Z-0a1b2c3d";

function pod(api: LeaseApi, name: string, t: { now: number }) {
  return new LaneLease({ api, identity: holderIdentity(name, "00c0ffee"), clock: () => t.now });
}

describe("the lane's lease", () => {
  it("takes a lease nobody holds at once and names no previous cycle", async () => {
    const api = new FakeApi();
    const t = { now: 0 };
    const a = pod(api, "wardensec-lane-7d9-abc", t);
    expect(await a.tryAcquire()).toBe(true);
    expect(a.held).toBe(true);
    expect(a.previousCycle).toBeNull();
    expect(api.rec?.holder).toBe(a.identity);
  });

  it("a second pod never takes a live lease, and takes a dead one only after watching it unchanged a full duration", async () => {
    const api = new FakeApi();
    const t = { now: 0 };
    const a = pod(api, "lane-a", t);
    const b = new LaneLease({ api, identity: holderIdentity("lane-b", "0badf00d"), clock: () => t.now });
    await a.tryAcquire();
    expect(await b.tryAcquire()).toBe(false);
    // a renews: b's observation restarts each time the lease moves.
    for (let i = 0; i < 10; i++) {
      t.now += 20_000;
      expect(await a.renew()).toBe(true);
      expect(await b.tryAcquire()).toBe(false);
    }
    // a dies. b needs the same resourceVersion for a whole duration of its own watching.
    t.now += LEASE_DURATION_S * 1000 - 1;
    expect(await b.tryAcquire()).toBe(false);
    // By then a has already stopped counting on it (no renewal for longer than the duration less the margin).
    expect(a.held).toBe(false);
    t.now += 1;
    expect(await b.tryAcquire()).toBe(true);
    expect(api.rec?.holder).toBe(b.identity);
    expect(api.rec?.transitions).toBe(1);
    // a wakes up: it does not renew and says why.
    expect(await a.renew()).toBe(false);
    expect(a.lost).toBe("unrenewed");
  });

  it("an EKS successor times expiry on its own clock and an expired holder cannot renew", async () => {
    const api = new FakeApi();
    let elapsed = 0;
    const a = new LaneLease({ api, timing: EKS_LANE_TIMING, identity: "lane-00000001", clock: () => elapsed });
    const b = new LaneLease({
      api,
      timing: EKS_LANE_TIMING,
      identity: "lane-00000002",
      clock: () => elapsed + 300_000,
    });
    expect(await a.tryAcquire()).toBe(true);
    expect(await b.tryAcquire()).toBe(false);
    elapsed = 10_000;
    expect(a.held).toBe(false);
    elapsed = 14_999;
    expect(await b.tryAcquire()).toBe(false);
    elapsed = 16_000;
    expect(await b.tryAcquire()).toBe(true);
    expect(await a.renew()).toBe(false);
    expect(api.rec?.holder).toBe(b.identity);
  });

  it("a holder whose renewal finds another writer counts itself lost at once", async () => {
    const api = new FakeApi();
    const t = { now: 0 };
    const a = pod(api, "lane-a", t);
    await a.tryAcquire();
    (api.rec as { rv: number }).rv += 1; // someone else wrote it
    t.now += 20_000;
    expect(await a.renew()).toBe(false);
    expect(a.lost).toBe("taken");
  });

  it("a holder whose renewals fail stops counting on the lease before a successor could take it", async () => {
    const api = new FakeApi();
    const t = { now: 0 };
    const a = pod(api, "lane-a", t);
    await a.tryAcquire();
    api.fail = true;
    t.now += 20_000;
    expect(await a.renew()).toBe(true); // a failed call, inside the margin
    t.now = LEASE_DURATION_S * 1000 - LEASE_SAFETY_MS - 1;
    expect(a.held).toBe(true);
    t.now += 1;
    expect(a.held).toBe(false);
    expect(a.lost).toBe("unrenewed");
    // The margin ends before any watcher could have seen the lease unchanged for a whole duration.
    expect(LEASE_SAFETY_MS).toBeGreaterThan(20_000);
  });

  it("dates a renewal from when it was sent, not when its answer came back, and says until when it holds", async () => {
    const t = { now: 0 };
    // An API server that takes 8 s to answer: the lease's renewTime is the send time, so the holder counts from it.
    class SlowApi extends FakeApi {
      override replace(spec: LeaseSpec, rv: string) {
        t.now += 8_000;
        return super.replace(spec, rv);
      }
    }
    const api = new SlowApi();
    const a = pod(api, "lane-a", t);
    await a.tryAcquire();
    t.now = 20_000;
    expect(await a.renew()).toBe(true);
    expect(t.now).toBe(28_000);
    expect(a.holdUntil).toBe(20_000 + LEASE_DURATION_S * 1000 - LEASE_SAFETY_MS);
    t.now = 20_000 + LEASE_DURATION_S * 1000 - LEASE_SAFETY_MS;
    expect(a.held).toBe(false);
  });

  it("names the last finished cycle on renewal and hands it to the next holder; an id off its grammar is not carried", async () => {
    const api = new FakeApi();
    const t = { now: 0 };
    const a = pod(api, "lane-a", t);
    await a.tryAcquire();
    t.now += 5_000;
    await a.renew(CYCLE);
    expect(api.rec?.lastCycle).toBe(CYCLE);
    await a.renew("latest");
    expect(api.rec?.lastCycle).toBe(CYCLE);
    await a.release();
    expect(api.rec?.holder).toBeNull();
    const b = new LaneLease({ api, identity: holderIdentity("lane-b", "0badf00d"), clock: () => t.now });
    expect(await b.tryAcquire()).toBe(true); // released: taken at once
    expect(b.previousCycle).toBe(CYCLE);
  });

  it("holds the identity to its grammar and parses only a Lease of its own name", () => {
    expect(holderIdentity("Wardensec-Lane_5f6!", "0a0b0c0d")).toBe("wardensec-lane5f6-0a0b0c0d");
    expect(holderIdentity(undefined, "0a0b0c0d")).toBe("lane-0a0b0c0d");
    expect(() => holderIdentity("x", "nothex!!")).toThrow();
    const body = leaseBody(
      { holder: "lane-0a0b0c0d", durationS: 90, transitions: 2, lastCycle: CYCLE, acquireTime: "a", renewTime: "b" },
      "42",
    );
    const rec = parseLease(body);
    expect(rec).toEqual({
      holder: "lane-0a0b0c0d",
      durationS: 90,
      transitions: 2,
      lastCycle: CYCLE,
      resourceVersion: "42",
    });
    expect(parseLease({ ...body, metadata: { name: "other", resourceVersion: "1" } })).toBeNull();
    const forged = {
      ...body,
      metadata: { name: LEASE_NAME, resourceVersion: "3", annotations: { [LAST_CYCLE_ANNOTATION]: "../../x" } },
    };
    expect(parseLease(forged)?.lastCycle).toBeNull();
  });

  it.each(["timeout", "conflict", "server error"])(
    "recovers a lost renewal after %s only under the same owner and transition",
    async (fault) => {
      let current: LeaseSpec = {
        holder: "worker-00000001",
        transitions: 2,
        durationS: 15,
        lastCycle: null,
        acquireTime: "a",
        renewTime: "b",
      };
      const calls: string[] = [];
      let rv = 7;
      let lose = true;
      const api = leaseApi({
        request(method, _path, body) {
          if (method === "GET") {
            calls.push("get");
            return Promise.resolve({ status: 200, body: leaseBody(current, String(rv)) });
          }
          const sent = JSON.parse(body ?? "{}");
          calls.push(`put ${sent.metadata.resourceVersion}`);
          if (sent.metadata.resourceVersion !== String(rv)) return Promise.resolve({ status: 409, body: {} });
          rv++;
          if (lose) {
            lose = false;
            if (fault === "timeout") return Promise.reject(new Error("timeout"));
            return Promise.resolve({ status: fault === "conflict" ? 409 : 503, body: {} });
          }
          current = { ...current, lastCycle: sent.metadata.annotations?.[LAST_CYCLE_ANNOTATION] ?? null };
          return Promise.resolve({ status: 200, body: leaseBody(current, String(rv)) });
        },
      });
      const outcome = await api.replace({ ...current, lastCycle: CYCLE }, "7");
      expect(outcome).toMatchObject({
        ok: true,
        record: { holder: current.holder, transitions: 2, lastCycle: CYCLE, resourceVersion: "9" },
      });
      expect(calls).toEqual(["put 7", "get", "put 8"]);
    },
  );

  it("recognizes a committed renewal after the reply is lost and uses its version on the next write", async () => {
    let data: Record<string, unknown> | undefined;
    let n = 0;
    const writes: string[] = [];
    const api = leaseApi({
      request(method, _path, body) {
        if (method === "GET") return Promise.resolve({ status: data ? 200 : 404, body: data });
        const parsed = JSON.parse(body ?? "{}");
        if (method === "PUT") writes.push(parsed.metadata.resourceVersion);
        parsed.metadata.resourceVersion = String(++n);
        data = parsed;
        if (n === 2) return Promise.reject(new Error("reply lost"));
        return Promise.resolve({ status: 200, body: data });
      },
    });
    let now = 0;
    const holder = new LaneLease({ api, identity: "worker-00000001", timing: EKS_LANE_TIMING, clock: () => now });
    expect(await holder.tryAcquire()).toBe(true);
    now += 2000;
    expect(await holder.renew(CYCLE)).toBe(true);
    expect(holder.holdUntil).toBe(12000);
    now += 2000;
    expect(await holder.renew()).toBe(true);
    expect(writes).toEqual(["1", "2"]);
    expect(parseLease(data)?.lastCycle).toBe(CYCLE);
  });

  it.each(["other holder", "later transition", "gone", "unreadable", "release", "second conflict"])(
    "stops recovery at %s",
    async (scenario) => {
      const spec = {
        holder: "worker-00000001",
        transitions: 2,
        durationS: 15,
        lastCycle: null,
        acquireTime: "a",
        renewTime: "b",
      };
      const current = {
        ...spec,
        holder: scenario === "other holder" ? "worker-00000002" : spec.holder,
        transitions: scenario === "later transition" ? 3 : 2,
      };
      const calls: string[] = [];
      const api = leaseApi({
        request(method) {
          calls.push(method);
          if (method === "PUT") return Promise.resolve({ status: 409, body: {} });
          return Promise.resolve({
            status: scenario === "gone" ? 404 : 200,
            body: scenario === "unreadable" ? {} : leaseBody(current, "8"),
          });
        },
      });
      expect(await api.replace({ ...spec, holder: scenario === "release" ? null : spec.holder }, "7")).toEqual({
        ok: false,
        reason: "conflict",
      });
      expect(calls).toEqual(
        scenario === "release" ? ["PUT"] : scenario === "second conflict" ? ["PUT", "GET", "PUT"] : ["PUT", "GET"],
      );
    },
  );

  it("keeps the completed cycle a previous renewal had already stored", async () => {
    const spec: LeaseSpec = {
      holder: "worker-00000001",
      transitions: 1,
      durationS: 15,
      lastCycle: null,
      acquireTime: "a",
      renewTime: "b",
    };
    const api = leaseApi({
      request(method, _path, body) {
        if (method === "GET")
          return Promise.resolve({ status: 200, body: leaseBody({ ...spec, lastCycle: CYCLE }, "8") });
        const sent = JSON.parse(body ?? "{}");
        if (sent.metadata.resourceVersion === "7") return Promise.resolve({ status: 409, body: {} });
        sent.metadata.resourceVersion = "9";
        return Promise.resolve({ status: 200, body: sent });
      },
    });
    expect(await api.replace(spec, "7")).toMatchObject({
      ok: true,
      record: { lastCycle: CYCLE, resourceVersion: "9" },
    });
  });

  it("does not retry a refused write or count a failed readback as renewal", async () => {
    const spec: LeaseSpec = {
      holder: "worker-00000001",
      transitions: 1,
      durationS: 15,
      lastCycle: null,
      acquireTime: "a",
      renewTime: "b",
    };
    for (const status of [403, 408]) {
      const calls: string[] = [];
      const api = leaseApi({
        request(method) {
          calls.push(method);
          if (method === "GET") return Promise.reject(new Error("read refused"));
          return Promise.resolve({ status, body: {} });
        },
      });
      expect(await api.replace(spec, "7")).toEqual({ ok: false, reason: "failed" });
      expect(calls).toEqual(status === 403 ? ["PUT"] : ["PUT", "GET"]);
    }
  });

  it("gives the API more than one tick and never revives an expired holder on a late reply", async () => {
    expect(LEASE_TIMEOUT_MS).toBeGreaterThan(EKS_LANE_TIMING.retryMs);
    expect(LEASE_TIMEOUT_MS + EKS_LANE_TIMING.retryMs).toBeLessThan(
      EKS_LANE_TIMING.durationS * 1000 - EKS_LANE_TIMING.safetyMs,
    );
    let now = 0;
    class Delayed extends FakeApi {
      override replace(spec: LeaseSpec, rv: string) {
        now = 10_001;
        return super.replace(spec, rv);
      }
    }
    const holder = new LaneLease({
      api: new Delayed(),
      identity: "worker-00000001",
      timing: EKS_LANE_TIMING,
      clock: () => now,
    });
    expect(await holder.tryAcquire()).toBe(true);
    now = 2000;
    expect(await holder.renew()).toBe(false);
    expect(holder.lost).toBe("unrenewed");
  });

  it("speaks to one path only: GET and PUT on the lease, POST on its collection; 409 is a conflict, 404 is none", async () => {
    const calls: string[] = [];
    let status = 404;
    const http: LeaseHttp = {
      request(method, path, body) {
        calls.push(`${method} ${path}`);
        if (method === "GET") return Promise.resolve({ status, body: status === 200 ? leaseBody(spec, "7") : {} });
        return Promise.resolve({
          status: method === "POST" ? 201 : 409,
          body: body === undefined ? {} : (JSON.parse(body) as unknown),
        });
      },
    };
    const spec: LeaseSpec = {
      holder: "lane-0a0b0c0d",
      durationS: 90,
      transitions: 0,
      lastCycle: null,
      acquireTime: "a",
      renewTime: "b",
    };
    const api = leaseApi(http);
    expect(await api.get()).toBeNull();
    status = 200;
    expect((await api.get())?.resourceVersion).toBe("7");
    const created = await api.create(spec);
    expect(created.ok).toBe(false); // the echoed body has no resourceVersion: not a lease
    expect(await api.replace(spec, "7")).toEqual({ ok: false, reason: "conflict" });
    expect(calls).toEqual([
      `GET ${LEASE_PATH}/${LEASE_NAME}`,
      `GET ${LEASE_PATH}/${LEASE_NAME}`,
      `POST ${LEASE_PATH}`,
      `PUT ${LEASE_PATH}/${LEASE_NAME}`,
      `GET ${LEASE_PATH}/${LEASE_NAME}`,
    ]);
  });
});
