import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ProxyRefusedError, TransportError } from "../awslite/http.js";
import { ulid } from "../model/ulid.js";
import { trailAttachmentFields, trailRead } from "../normalise/trail.js";
import { runPreviewJob } from "../preview/job.js";
import { instance, keyed as previewKeyed, rule } from "../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../rules/custom/fields.js";
import { previewKey } from "../rules/custom/preview.js";
import type { CaseRecord } from "../run/steps/cases.js";
import { LANE, PRIORITY, type Store, world } from "./__fixtures__/worker.js";
import { SeenIds } from "./drain.js";
import type { TrailEvent } from "./event.js";
import { EKS_LANE_TIMING, holderIdentity, LaneLease } from "./lease.js";
import { cycleId, parseReceipt, receiptKey } from "./receipt.js";
import { ACCT, type Ev, event, messageBody, T0, USER, uuid } from "./rules/__fixtures__/lane.js";
import type { LaneTrailProof } from "./rules/lr-01.js";
import { principalOf } from "./rules/lr-shared.js";
import { type CustomRulesSource, laneCycle, runLane } from "./run.js";
import { LaneWindow, windowKey } from "./window.js";

// the lane worker. One replica drains under a lease; each cycle restores the window by the previous cycle's exact id,
// drains with the window's id set and the lane rules, hands its high hits to A's code inside the cycle, writes its
// window once and names it on the lease; the worker keeps draining while INVESTIGATE runs, and exits at its memory
// ceiling with the lease released.

const ALICE = USER("alice", "AKIAALICE00000000001");
const MINT = (id: string, user = "victim"): Ev => ({
  name: "CreateAccessKey",
  who: ALICE,
  rp: { userName: user },
  re: { accessKey: { accessKeyId: `AKIA${user.toUpperCase().padEnd(16, "0")}`, userName: user, status: "Active" } },
  at: T0,
  id,
});
const READ = (id: string): Ev => ({ name: "ListUsers", who: ALICE, readOnly: true, at: T0, id });

const lines = (store: Store, prefix: string): string[] =>
  [...store.objects]
    .filter(([k]) => k.startsWith(prefix))
    .flatMap(([, v]) => gunzipSync(v).toString("utf8").trim().split("\n"));

const outputRule = rule({
  over: "event",
  calls: ["iam.amazonaws.com|CreateAccessKey"],
  where: { eq: ["failed", false] },
});
const outputRuleSource = (): CustomRulesSource => ({
  version: "v1",
  entries: [{ body: outputRule, provenance: "custom", enabled_by: "b".repeat(64), severity: outputRule.severity }],
  cpu_ms: () => 0,
});
const outputKeys = (store: Store) =>
  store.order.filter(
    (k) => k.startsWith("lane/custom/") || k.includes("/proposals/defend/") || k.includes("/lane/latency/"),
  );
const customKey = (k: string) => k.startsWith("lane/custom/");
const proposalKey = (k: string) => k.includes("/proposals/defend/");
const latencyKey = (k: string) => k.includes("/lane/latency/");

function replayWorld() {
  return world({
    custom: outputRuleSource,
    maxCycles: 1,
    timers: { every: () => () => undefined, sleep: () => Promise.resolve() },
  });
}

async function restart(w: ReturnType<typeof replayWorld>) {
  w.clock.advance(300_000);
  w.queues.redeliver();
  const next = world(w.d.custom === undefined ? { maxCycles: 1 } : { custom: w.d.custom, maxCycles: 1 }, w);
  await runLane({
    ...next.d,
    embeddedEks: true,
    lease: new LaneLease({
      timing: EKS_LANE_TIMING,
      api: next.api,
      identity: holderIdentity("lane", "0000cafe"),
      clock: next.clock.read,
    }),
  });
  return next;
}

describe("acknowledgement of lane output writes", () => {
  it.each(["both", "vendor", "custom", "latency"] as const)("retries when %s output writes fail", async (failed) => {
    const w = replayWorld();
    const put = w.store.putIfAbsent.bind(w.store);
    const write = w.store.putBytesOnce.bind(w.store);
    w.store.putIfAbsent = (key, body) => {
      if (customKey(key) && (failed === "both" || failed === "custom"))
        return Promise.reject(new Error("denied fixture"));
      return put(key, body);
    };
    w.store.putBytesOnce = (key, body): ReturnType<Store["putBytesOnce"]> => {
      if (
        (proposalKey(key) && (failed === "both" || failed === "vendor")) ||
        (failed === "latency" && latencyKey(key))
      ) {
        return Promise.reject(new Error("denied fixture"));
      }
      return write(key, body);
    };
    const body = messageBody(MINT(uuid()));
    w.queues.send(PRIORITY, body);
    w.queues.send(PRIORITY, body); // A same-batch duplicate must wait for the original's outputs.
    w.queues.send(LANE, "invalid fixture");
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(2);
    expect(lines(w.store, "events/")).toHaveLength(1);
    expect(lines(w.store, "lane/rejects/")).toHaveLength(1);
    expect(outputKeys(w.store).length).toBe({ both: 0, vendor: 1, custom: 2, latency: 2 }[failed]);
    w.store.putIfAbsent = put;
    w.store.putBytesOnce = write;
    const next = await restart(w);
    expect(next.lines.find((l) => l.event === "lane.cycle.finished")?.f).toMatchObject({
      window: "restored",
      received: 2,
      persisted: 1,
      deleted: 2,
    });
    expect(w.queues.inflight.size).toBe(0);
    expect(outputKeys(w.store)).toHaveLength(3);
  });

  it.each(["proposal", "custom"] as const)("retries the same keys when the %s reply is lost", async (lost) => {
    const w = replayWorld();
    const put = w.store.putIfAbsent.bind(w.store);
    const write = w.store.putBytesOnce.bind(w.store);
    w.store.putIfAbsent = async (key, bytes) => {
      const result = await put(key, bytes);
      if (lost === "custom" && customKey(key)) throw new Error("lost reply");
      return result;
    };
    w.store.putBytesOnce = async (key, bytes) => {
      const result = await write(key, bytes);
      if (lost === "proposal" && proposalKey(key)) throw new Error("lost reply");
      return result;
    };
    w.queues.send(PRIORITY, messageBody(MINT(uuid())));
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(1);
    const first = outputKeys(w.store);
    expect(first.some(customKey)).toBe(true);
    expect(first.some(proposalKey)).toBe(true);
    w.store.putIfAbsent = put;
    w.store.putBytesOnce = write;
    const next = await restart(w);
    expect(next.queues.inflight.size).toBe(0);
    expect(outputKeys(w.store)).toHaveLength(3);
    expect(outputKeys(w.store)).toEqual(expect.arrayContaining(first));
  });

  it.each(["raw", "outputs", "checkpoint"] as const)("recovers when the worker dies after %s", async (where) => {
    const w = replayWorld();
    const put = w.store.putIfAbsent.bind(w.store);
    const del = w.queues.deleteMessageBatch.bind(w.queues);
    const replace = w.api.replace.bind(w.api);
    const outputsAtDelete: number[] = [];
    let reached!: () => void;
    const halted = new Promise<void>((resolve) => {
      reached = resolve;
    });
    const crash = <T>(): Promise<T> => {
      reached();
      return new Promise<T>(() => {
        // Simulate a terminated worker by abandoning this operation and its continuation.
      });
    };
    w.store.putIfAbsent = async (key, bytes) => {
      const result = await put(key, bytes);
      return where === "raw" && key.startsWith("events/") ? crash() : result;
    };
    w.queues.deleteMessageBatch = (url, entries) => {
      outputsAtDelete.push(outputKeys(w.store).length);
      if (where === "outputs") return crash();
      if (where === "checkpoint") return Promise.resolve({ deleted: [], failed: [] });
      return del(url, entries);
    };
    w.api.replace = async (spec, rv) => {
      const result = await replace(spec, rv);
      return where === "checkpoint" && spec.lastCycle !== null ? crash() : result;
    };
    const eventId = uuid();
    w.queues.send(PRIORITY, messageBody(MINT(eventId)));
    const worker = runLane(w.d);
    await Promise.race([
      halted,
      worker.then(() => {
        throw new Error("worker exited before crash boundary");
      }),
    ]);
    expect(w.queues.inflight.size).toBe(1);
    expect(lines(w.store, "events/")).toHaveLength(1);
    expect(outputKeys(w.store)).toHaveLength(where === "raw" ? 0 : 3);
    expect(outputsAtDelete).toEqual(where === "raw" ? [] : [3]);
    expect(w.api.rec?.lastCycle !== null).toBe(where === "checkpoint");
    w.store.putIfAbsent = put;
    w.queues.deleteMessageBatch = (url, entries) => {
      outputsAtDelete.push(outputKeys(w.store).length);
      return del(url, entries);
    };
    w.api.replace = replace;
    const next = await restart(w);
    expect(next.queues.inflight.size).toBe(0);
    expect(outputKeys(w.store)).toHaveLength(3);
    expect(outputsAtDelete).toEqual(where === "raw" ? [3] : [3, 3]);
    expect([...w.store.objects.keys()].filter((k) => k.includes("/event-work/finished/"))).toHaveLength(1);
    expect(new Set(lines(w.store, "events/").map((line) => JSON.parse(line).event.detail.eventID))).toEqual(
      new Set([eventId]),
    );
    expect(outputKeys(w.store).filter(proposalKey)).toHaveLength(1);
    expect(lines(w.store, "events/")).toHaveLength(where === "checkpoint" ? 1 : 2);
  });

  it("acknowledges both copies of a completed event without writing its outputs again", async () => {
    const w = replayWorld();
    const body = messageBody(MINT(uuid()));
    w.queues.send(PRIORITY, body);
    const del = w.queues.deleteMessageBatch.bind(w.queues);
    const deleted: string[] = [];
    const outputsAtDelete: number[] = [];
    w.queues.deleteMessageBatch = (url, entries) => {
      outputsAtDelete.push(outputKeys(w.store).length);
      deleted.push(...entries.map((e) => e.receiptHandle));
      return del(url, entries);
    };
    await runLane(w.d);
    const keys = outputKeys(w.store);
    w.queues.send(LANE, body);
    await restart(w);
    expect(deleted).toEqual(["rh-1", "rh-2"]);
    expect(outputsAtDelete).toEqual([3, 3]);
    expect(outputKeys(w.store)).toEqual(keys);
    expect(lines(w.store, "events/")).toHaveLength(1);
  });

  it("reuses the customer object when a separately queued copy arrives before the unfinished delivery", async () => {
    const w = replayWorld();
    const body = messageBody(MINT(uuid()));
    const put = w.store.putIfAbsent.bind(w.store);
    w.store.putIfAbsent = async (key, bytes) => {
      const result = await put(key, bytes);
      if (customKey(key)) throw new Error("lost reply");
      return result;
    };
    w.queues.send(PRIORITY, body);
    await runLane(w.d);
    expect(w.queues.inflight.size).toBe(1);
    const keys = outputKeys(w.store).filter(customKey);
    expect(keys).toHaveLength(1);
    w.store.putIfAbsent = put;
    w.queues.send(PRIORITY, body);
    await restart(w);
    expect(w.queues.inflight.size).toBe(0);
    expect(outputKeys(w.store).filter(customKey)).toEqual(keys);
  });

  it.each(["first", "later"] as const)("reuses the group proposal when only its %s member returns", async (which) => {
    const w = replayWorld();
    const ids = [uuid(901), uuid(902)] as const;
    const deferred = ids[which === "first" ? 0 : 1];
    const put = w.store.putIfAbsent.bind(w.store);
    w.store.putIfAbsent = (key, body) =>
      customKey(key) && key.includes(deferred) ? Promise.reject(new Error("write refused")) : put(key, body);
    for (const [i, id] of ids.entries()) {
      w.queues.send(PRIORITY, messageBody({ ...MINT(id), at: T0 + i * 1000 }));
    }
    await runLane(w.d);
    const proposals = outputKeys(w.store).filter(proposalKey);
    expect(proposals).toHaveLength(1);
    expect(w.queues.inflight.size).toBe(1);
    w.store.putIfAbsent = put;
    await restart(w);
    expect(w.queues.inflight.size).toBe(0);
    expect(outputKeys(w.store).filter(proposalKey)).toEqual(proposals);
    expect(outputKeys(w.store).filter(latencyKey)).toHaveLength(1);
  });

  it.each(["down", "lost reply"] as const)(
    "recovers after three hours with the original publication %s",
    async (fault) => {
      const w = replayWorld();
      const write = w.store.putBytesOnce.bind(w.store);
      w.store.putBytesOnce = async (key, bytes) => {
        if (!proposalKey(key)) return write(key, bytes);
        if (fault === "lost reply") await write(key, bytes);
        throw new Error("write refused");
      };
      w.queues.send(PRIORITY, messageBody(MINT(uuid())));
      await runLane(w.d);
      expect(w.queues.inflight.size).toBe(1);
      const original = outputKeys(w.store).filter(proposalKey);
      expect(original).toHaveLength(fault === "down" ? 0 : 1);
      w.clock.advance(3 * 3_600_000);
      w.store.putBytesOnce = write;
      const get = w.store.getBytes.bind(w.store);
      w.store.getBytes = (key) => (proposalKey(key) ? Promise.reject(new Error("read refused")) : get(key));
      await restart(w);
      expect(w.queues.inflight.size).toBe(1);
      expect(outputKeys(w.store).filter(proposalKey)).toEqual(original);
      w.store.getBytes = get;
      await restart(w);
      const recovered = outputKeys(w.store).filter(proposalKey);
      expect(recovered).toHaveLength(1);
      expect(w.queues.inflight.size).toBe(0);
      if (fault === "lost reply") expect(recovered).toEqual(original);
      else expect(recovered[0]).toContain("/proposals/defend/2026102011/");
      const trace = outputKeys(w.store).find(latencyKey);
      expect(JSON.parse(Buffer.from(w.store.objects.get(trace ?? "") ?? []).toString())).toMatchObject({
        request_key: recovered[0],
      });
    },
  );

  it("persists the high-signal reject before deleting an exhausted delivery", async () => {
    const w = replayWorld();
    const put = w.store.putIfAbsent.bind(w.store);
    let denyReject = true;
    w.store.putIfAbsent = (key, body) =>
      customKey(key) || (denyReject && key.startsWith("lane/rejects/"))
        ? Promise.reject(new Error("write refused"))
        : put(key, body);
    const body = messageBody(MINT(uuid()));
    w.queues.send(PRIORITY, body);
    await runLane(w.d);
    for (let count = 2; count <= 12; count++) await restart(w);
    expect(w.queues.inflight.size).toBe(1);
    expect(lines(w.store, "lane/rejects/")).toEqual([]);
    // The newer copy arrives first in this batch. The older receipt reached the cutoff.
    w.queues.send(PRIORITY, body);
    const atLimit = await restart(w);
    expect(
      atLimit.lines.some(
        (l) => l.event === "lane.finding" && "reject" in l.f && l.f.reject === "output_write_exhausted",
      ),
    ).toBe(true);
    expect(w.queues.inflight.size).toBe(2);
    denyReject = false;
    const last = await restart(w);
    expect(last.queues.inflight.size).toBe(0);
    expect(lines(w.store, "lane/rejects/").map((line) => JSON.parse(line))).toEqual([
      expect.objectContaining({ reason: "output_write_exhausted", message_id: "m-1" }),
    ]);
  });
});

describe("the lane worker", () => {
  it("restores the window by the previous cycle's exact id: a redelivered event is a duplicate across cycles", async () => {
    const w = world();
    await w.lease.tryAcquire();
    const id = uuid();
    w.queues.send(LANE, messageBody(READ(id)));
    const one = await laneCycle(w.d, null);
    await w.lease.renew(one.cycleId);
    expect(one.window).toBe("fresh");
    expect(one.windowWritten).toBe(true);
    expect(w.store.objects.has(windowKey(one.cycleId))).toBe(true);
    // The same event again (SQS's at-least-once delivery).
    w.queues.send(LANE, messageBody(READ(id)));
    const two = await laneCycle(w.d, one.cycleId);
    expect(two.window).toBe("restored");
    expect(two.result.receipt.received).toBe(1);
    expect(two.result.receipt.persisted).toBe(0);
    expect(lines(w.store, "events/")).toHaveLength(1);
  });

  it("asks whose endpoint a call came through only when the history knows its address by the old name", async () => {
    const seen = async (answer: () => Promise<boolean>, known: string) => {
      const w = world();
      const asked: string[] = [];
      const ruleContext = {
        ...w.d.ruleContext(),
        networkBaseline: (_p: string, net: string) => (net === known ? ("seen" as const) : ("new" as const)),
      };
      const ownEndpoint = (id: string) => {
        asked.push(id);
        return answer();
      };
      await w.lease.tryAcquire();
      const extra = { vpcEndpointId: "vpce-0123456789abcdef0" };
      w.queues.send(LANE, messageBody({ name: "CreateTags", source: "ec2.amazonaws.com", at: T0, id: uuid(), extra }));
      const { result } = await laneCycle({ ...w.d, ruleContext: () => ruleContext, ownEndpoint }, null);
      return { asked: asked.length, hits: result.receipt.hits_by_rule["LR-12"] ?? 0 };
    };
    const own = "198.51.100.0/24";
    expect(await seen(() => Promise.resolve(true), own)).toEqual({ asked: 1, hits: 0 });
    expect(await seen(() => Promise.resolve(false), own)).toEqual({ asked: 1, hits: 1 });
    expect(await seen(() => Promise.reject(new Error("throttled")), own)).toEqual({ asked: 1, hits: 1 });
    expect(await seen(() => Promise.resolve(true), "203.0.113.0/24")).toEqual({ asked: 0, hits: 1 });
  });

  it("proves an additive trail change and places its endpoint on the same event", async () => {
    const region = "us-east-1";
    const name = `arn:aws:cloudtrail:${region}:${ACCT}:trail/audit`;
    const cloudWatchLogsLogGroupArn = `arn:aws:logs:${region}:${ACCT}:log-group:audit:*`;
    const cloudWatchLogsRoleArn = `arn:aws:iam::${ACCT}:role/Delivery`;
    const readAt = (at: number, sent: Record<string, string> = {}) => {
      const raw = {
        TrailARN: name,
        HomeRegion: region,
        Status: { IsLogging: true },
        S3BucketName: "bucket",
        IsMultiRegionTrail: true,
        IsOrganizationTrail: false,
        LogFileValidationEnabled: true,
        IncludeGlobalServiceEvents: true,
        ...sent,
      };
      const read = trailRead(raw, ACCT, region, new Date(at).toISOString(), previewKeyed);
      if (!read) throw new Error("the trail fixture does not read");
      return read;
    };
    const before = readAt(T0 - 1000);
    const after = readAt(T0 + 2000, {
      CloudWatchLogsLogGroupArn: cloudWatchLogsLogGroupArn,
      CloudWatchLogsRoleArn: cloudWatchLogsRoleArn,
    });
    const hits = async (proven: boolean, listed: boolean) => {
      const w = world();
      const ruleContext = {
        ...w.d.ruleContext(),
        networkBaseline: (_p: string, net: string) =>
          net === "198.51.100.0/24" ? ("seen" as const) : ("new" as const),
      };
      const readTrail = (e: TrailEvent): Promise<LaneTrailProof | undefined> => {
        const request = trailAttachmentFields(e.requestParameters?.structure(), previewKeyed);
        request.trail_h = before.trail_h;
        const proof = { before, after, time: e.eventTime ?? "" };
        return Promise.resolve(proven ? { event: e, request, proof } : undefined);
      };
      await w.lease.tryAcquire();
      w.queues.send(
        LANE,
        messageBody({
          name: "UpdateTrail",
          source: "cloudtrail.amazonaws.com",
          rp: { name, cloudWatchLogsLogGroupArn, cloudWatchLogsRoleArn },
          at: T0,
          id: uuid(),
          extra: { vpcEndpointId: "vpce-0123456789abcdef0" },
        }),
      );
      const { result } = await laneCycle(
        { ...w.d, ruleContext: () => ruleContext, readTrail, ownEndpoint: () => Promise.resolve(listed) },
        null,
      );
      const by = result.receipt.hits_by_rule;
      return [by["LR-01"] ?? 0, by["LR-12"] ?? 0];
    };
    expect(await hits(false, false)).toEqual([1, 1]);
    expect(await hits(true, false)).toEqual([0, 1]);
    expect(await hits(false, true)).toEqual([1, 0]);
    expect(await hits(true, true)).toEqual([0, 0]);
  });

  it("logs each event the priority queue delivered by its event id, and whether this copy was the one kept", async () => {
    const w = world();
    await w.lease.tryAcquire();
    const id = uuid();
    w.queues.send(PRIORITY, messageBody(MINT(id)));
    w.queues.send(LANE, messageBody(MINT(id)));
    await laneCycle(w.d, null);
    const line = w.lines.find((l) => l.event === "lane.cycle.finished");
    expect(line?.f).toMatchObject({
      priority_events: 1,
      priority: [{ event_id: id, account: ACCT, region: "us-east-1", kept: "new" }],
    });
  });

  it("starts a fresh window, loudly, when the named window is missing or not one", async () => {
    const w = world();
    await w.lease.tryAcquire();
    const prev = "20261020T075500Z-deadbeef";
    await w.store.putIfAbsent(`lane/window/${prev}.json`, Buffer.from(new LaneWindow().serialise(prev, T0)));
    const out = await laneCycle(w.d, prev);
    expect(out.window).toBe("lost");
    expect(w.lines.some((l) => l.event === "lane.window.lost")).toBe(true);
  });

  it("starts a fresh window quietly when the bucket expired the named one, and loudly in every other case", async () => {
    const day = 86_400_000;
    const hub = readFileSync(new URL("../../infra/cloudformation/wardensec-hub.yaml", import.meta.url), "utf8");
    expect(hub).toMatch(/Id: lane-window-expire,[^\n]*\n\s*ExpirationInDays: 30,/);
    for (const [age, body, window] of [
      [30 * day, null, "fresh"],
      [90 * day, null, "fresh"],
      [30 * day - 1000, null, "lost"],
      [90 * day, "{}", "lost"],
    ] as const) {
      const w = world();
      await w.lease.tryAcquire();
      const prev = cycleId(T0 - age, "deadbeef");
      if (body !== null) await w.store.putIfAbsent(windowKey(prev), Buffer.from(body));
      expect((await laneCycle(w.d, prev)).window, `${age} ${body}`).toBe(window);
      expect(w.lines.some((l) => l.event === "lane.window.lost")).toBe(window === "lost");
    }
  });

  it("writes the plan request inside the cycle, before the cycle's receipt", async () => {
    const w = world();
    await w.lease.tryAcquire();
    w.queues.send(PRIORITY, messageBody(MINT(uuid())));
    const out = await laneCycle(w.d, null);
    expect(out.result.receipt.cases_seeded).toBe(1);
    expect(out.result.receipt.plans_requested).toBe(1);
    const proposal = w.store.order.findIndex((k) => k.startsWith("wardensec/wardensec/proposals/defend/"));
    const receipt = w.store.order.indexOf(receiptKey(out.cycleId));
    expect(proposal).toBeGreaterThanOrEqual(0);
    expect(proposal).toBeLessThan(receipt);
    // through the real drain, the call-to-plan record names the call's SentTimestamp and its events/ object.
    const latency = w.store.order.find((k) => k.startsWith("wardensec/wardensec/lane/latency/")) as string;
    const rec = JSON.parse(Buffer.from(w.store.objects.get(latency) as Uint8Array).toString("utf8"));
    expect(rec.sent_ms).toBe(T0);
    expect(rec.events_key).toMatch(/^wardensec\/wardensec\/events\/2026\/10\/20\/08\/.+-0001\.ndjson\.gz$/);
    expect(w.store.objects.has((rec.events_key as string).slice("wardensec/wardensec/".length))).toBe(true);
  });

  it("keeps draining while INVESTIGATE runs, and never waits on it", async () => {
    let release = (): void => undefined;
    const started: (readonly CaseRecord[])[] = [];
    const investigate = (cases: readonly CaseRecord[]) => {
      started.push(cases);
      return new Promise<void>((r) => {
        release = r;
      });
    };
    const w = world({ investigate, maxCycles: 2 });
    w.queues.send(PRIORITY, messageBody(MINT(uuid())));
    for (let i = 0; i < 25; i++) w.queues.send(LANE, messageBody(READ(uuid())));
    const out = await runLane(w.d);
    // INVESTIGATE started on the lane case and is still running; both cycles ran and every event was kept.
    expect(started).toHaveLength(1);
    expect(started[0]?.[0]?.plan_request?.requests.length).toBe(2);
    expect(out).toEqual({ exit: "stopped", cycles: 2 });
    expect(lines(w.store, "events/")).toHaveLength(26);
    release();
  });

  it("one replica drains: a second pod waits on a held lease and receives nothing", async () => {
    const a = world();
    await a.lease.tryAcquire();
    let sleeps = 0;
    const b = world(
      {
        timers: {
          every: () => () => undefined,
          sleep: (ms) => {
            sleeps++;
            a.clock.now += ms;
            void a.lease.renew();
            return Promise.resolve();
          },
        },
        stopping: () => sleeps >= 5,
      },
      { api: a.api, store: a.store, clock: a.clock },
    );
    const bLease = new LaneLease({ api: a.api, identity: holderIdentity("lane", "0000cafe"), clock: a.clock.read });
    const out = await runLane({ ...b.d, lease: bLease });
    expect(out).toEqual({ exit: "stopped", cycles: 0 });
    expect(b.queues.receives).toBe(0);
    expect(b.lines.some((l) => l.event === "lane.lease.waiting")).toBe(true);
  });

  it("shows a sign of life before it waits for the lease, and stops it on every return", async () => {
    const order: string[] = [];
    const healthBeat = () => {
      order.push("beat");
      return () => {
        order.push("beat stopped");
      };
    };
    const a = world();
    await a.lease.tryAcquire();
    let sleeps = 0;
    const waiting = world(
      {
        healthBeat,
        timers: {
          every: () => () => undefined,
          sleep: () => {
            order.push("waited");
            sleeps++;
            return Promise.resolve();
          },
        },
        stopping: () => sleeps >= 2,
      },
      { api: a.api, store: a.store, clock: a.clock },
    );
    const lease = new LaneLease({ api: a.api, identity: holderIdentity("lane", "0000cafe"), clock: a.clock.read });
    expect(await runLane({ ...waiting.d, lease })).toEqual({ exit: "stopped", cycles: 0 });
    expect(order).toEqual(["beat", "waited", "waited", "beat stopped"]);

    order.length = 0;
    const broken = world({ healthBeat });
    broken.lease.tryAcquire = () => Promise.reject(new Error("lease store down"));
    await expect(runLane(broken.d)).rejects.toThrow("lease store down");
    expect(order).toEqual(["beat", "beat stopped"]);
  });

  it("names its last cycle on the lease, so a restarted pod restores that window", async () => {
    const a = world({ maxCycles: 1 });
    a.queues.send(LANE, messageBody(READ(uuid())));
    const first = await runLane(a.d);
    expect(first.exit).toBe("stopped");
    const named = a.api.rec?.lastCycle;
    expect(named).toMatch(/^\d{8}T\d{6}Z-[0-9a-f]{8}$/);
    expect(a.api.rec?.holder).toBeNull(); // released on a clean stop
    const b = world({ maxCycles: 1 }, { api: a.api, store: a.store, clock: a.clock });
    const restored: string[] = [];
    const get = b.store.get.bind(b.store);
    b.store.get = (k: string) => {
      restored.push(k);
      return get(k);
    };
    await runLane(b.d);
    // The predecessor's receipt (whether a run of refused cycles carries on), then its window.
    expect(restored).toEqual([receiptKey(named as string), windowKey(named as string)]);
  });

  it("exits at the memory ceiling with the lease released, so Kubernetes restarts it clean", async () => {
    const w = world({ memory: () => 470 * 1_048_576 });
    const out = await runLane(w.d);
    expect(out).toEqual({ exit: "memory_ceiling", cycles: 1 });
    expect(w.api.rec?.holder).toBeNull();
    expect(w.lines.some((l) => l.event === "lane.memory.ceiling")).toBe(true);
  });

  it("ends its cycle at the next receive when the lease is lost, and says so", async () => {
    const w = world();
    await w.lease.tryAcquire();
    // Someone else writes the lease mid-cycle; the next renewal finds it.
    const receive = w.queues.receiveMessage.bind(w.queues);
    let calls = 0;
    w.queues.receiveMessage = async (url, o) => {
      calls++;
      if (calls === 3) {
        (w.api.rec as { rv: number }).rv += 1;
        await w.lease.renew();
      }
      return receive(url, o);
    };
    const out = await runLane(w.d);
    expect(out.exit).toBe("lease_lost");
    expect(calls).toBeLessThan(8);
    expect(w.lines.some((l) => l.event === "lane.lease.lost")).toBe(true);
  });

  it("lane.cycle.finished names the first receive fault's class and code", async () => {
    const w = world();
    await w.lease.tryAcquire();
    w.queues.receiveMessage = async () => {
      await Promise.resolve();
      throw new TransportError("network", "secret text");
    };
    await laneCycle(w.d, null);
    const line = w.lines.find((l) => l.event === "lane.cycle.finished");
    // The priority queue's failed poll and the lane queue's four (one queue's fault never skips the other).
    expect((line?.f as { receives?: unknown } | undefined)?.receives).toEqual({
      priority: { calls: 1, failed: 1 },
      lane: { calls: 4, failed: 4 },
    });
    expect((line?.f as { faults?: unknown } | undefined)?.faults).toMatchObject({
      receive: 5,
      receive_class: "TransportError",
      receive_code: "network",
    });
    expect(JSON.stringify(w.lines)).not.toContain("secret text");
  });

  it("counts what the window's ceilings evict, so the cycle can say so (LANE_WINDOW_EVICTED)", () => {
    const seen = new SeenIds({ maxEntries: 2 });
    for (let i = 0; i < 5; i++) seen.add(ACCT, uuid(), T0);
    const win = new LaneWindow(seen);
    expect(win.takeEvicted()).toBe(3);
    expect(win.takeEvicted()).toBe(0);
  });
});

// customer event rules in the lane, through the production path (laneCycle -> drain -> rules -> receipt). They run
// after the vendor rules, over a window of their own; the carried window is the vendor rules' and a ceiling's eviction
// of it is loud.
describe("a stop during a round of long polls", () => {
  afterEach(() => vi.useRealTimers());

  const realTimers = {
    every: (ms: number, f: () => void) => {
      const t = setInterval(f, ms);
      return () => clearInterval(t);
    },
    sleep: () => Promise.resolve(),
  };
  const receiptOf = (store: Store, id: string) => parseReceipt(String(store.objects.get(receiptKey(id))));

  // A worker holding the lease whose lane polls stay open until the test answers them, `answer(n)` aside.
  async function openPolls(
    over: Parameters<typeof world>[0] = {},
    answer: (n: number) => Promise<never[]> | null = () => null,
  ) {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
    const w = world({ timers: realTimers, ...over });
    await w.lease.tryAcquire();
    const fail: ((e: Error) => void)[] = [];
    const real = w.queues.receiveMessage.bind(w.queues);
    let n = 0;
    w.queues.receiveMessage = (url, o) =>
      url === PRIORITY
        ? real(url, o)
        : (answer(++n) ??
          new Promise((_resolve, reject) => {
            fail.push(reject);
          }));
    return { ...w, fail };
  }

  it("ends the cycle within 500 ms, with a receipt and no fault, though the polls answer later", async () => {
    let stopping = false;
    const w = await openPolls({ stopping: () => stopping });
    let ended = false;
    const cycle = laneCycle(w.d, null).finally(() => {
      ended = true;
    });
    await vi.advanceTimersByTimeAsync(5_000);
    expect(w.fail).toHaveLength(4);
    expect(ended).toBe(false);
    stopping = true;
    await vi.advanceTimersByTimeAsync(500);
    expect(ended).toBe(true);
    const out = await cycle;
    // The abandoned polls fail afterwards, as they do when the process closes their sockets.
    for (const fail of w.fail) fail(new TransportError("network", "closed"));
    await vi.advanceTimersByTimeAsync(0);
    expect(out.result.faults).toMatchObject({ receive: 0, startup: 0, receives: { lane: { calls: 4, failed: 0 } } });
    expect(out.result.failure).toBeNull();
    const receipt = receiptOf(w.store, out.cycleId);
    expect(receipt).toMatchObject({ cycle_id: out.cycleId, received: 0, deleted: 0 });
    expect(receipt?.refused_since).toBeUndefined();
    expect(w.fail).toHaveLength(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("still ends the cycle when the stop is seen only once", async () => {
    let looks = 0;
    const w = await openPolls({ stopping: () => looks > 0 && looks++ === 1 });
    const cycle = laneCycle(w.d, null);
    await vi.advanceTimersByTimeAsync(1_000);
    looks = 1;
    await vi.advanceTimersByTimeAsync(250);
    expect((await cycle).result.failure).toBeNull();
    expect(w.fail).toHaveLength(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("counts a poll that failed before the stop, and only that one", async () => {
    let stopping = false;
    const w = await openPolls({ stopping: () => stopping });
    const cycle = laneCycle(w.d, null);
    await vi.advanceTimersByTimeAsync(1_000);
    w.fail[0]?.(new TransportError("network", "closed"));
    await vi.advanceTimersByTimeAsync(1_000);
    stopping = true;
    await vi.advanceTimersByTimeAsync(250);
    const out = await cycle;
    for (const fail of w.fail) fail(new TransportError("network", "closed"));
    await vi.advanceTimersByTimeAsync(0);
    expect(out.result.faults).toMatchObject({ receive: 1, receives: { lane: { calls: 4, failed: 1 } } });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("does not wait for open polls when memory pressure ends the cycle in the same round", async () => {
    let calls = 0;
    // The second lane poll finds the memory above the soft ceiling; the first is already open.
    const w = await openPolls({ memory: () => (calls >= 1 ? 400 : 100) * 1_048_576 }, () => {
      calls++;
      return null;
    });
    w.queues.send(PRIORITY, messageBody(READ(uuid())));
    const cycle = laneCycle(w.d, null);
    await vi.advanceTimersByTimeAsync(250);
    const out = await cycle;
    expect(calls).toBe(1);
    expect(out.result.receipt).toMatchObject({ received: 1, deleted: 1 });
    expect(out.result.failure).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  const REFUSED_SINCE = T0 - 60_000;
  const refusal = () => new ProxyRefusedError("sqs.us-east-1.amazonaws.com", 403, "EGRESS_ADDRESS_REFUSED", undefined);
  it.each([
    ["starts a run of refusals", "refused", null, "2026-10-20T08:00:00Z"],
    ["carries a run of refusals on", "refused", REFUSED_SINCE, "2026-10-20T07:59:00Z"],
    ["carries it through a cycle whose own fault was another", "closed", REFUSED_SINCE, "2026-10-20T07:59:00Z"],
    ["starts none on another fault", "closed", null, undefined],
    ["ends it once a receive got through", "empty", REFUSED_SINCE, undefined],
  ] as const)("%s, in the receipt written and the one returned", async (_what, priority, refusedSince, expected) => {
    let stopping = false;
    const w = await openPolls({ stopping: () => stopping });
    const open = w.queues.receiveMessage;
    w.queues.receiveMessage = (url, o) => {
      if (url !== PRIORITY || priority === "empty") return open(url, o);
      return Promise.reject(priority === "refused" ? refusal() : new TransportError("network", "closed"));
    };
    const cycle = laneCycle(w.d, null, undefined, undefined, undefined, { startup: true, refusedSince });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(w.fail).toHaveLength(4);
    stopping = true;
    await vi.advanceTimersByTimeAsync(250);
    const out = await cycle;
    expect(out.result.receipt.refused_since).toBe(expected);
    expect(receiptOf(w.store, out.cycleId)).toEqual(out.result.receipt);
  });

  it("carries a run of refusals through a cycle stopped before its first receive", async () => {
    const w = world({ stopping: () => true });
    await w.lease.tryAcquire();
    const out = await laneCycle(w.d, null, undefined, undefined, undefined, {
      startup: true,
      refusedSince: REFUSED_SINCE,
    });
    expect(w.queues.receives).toBe(0);
    expect(out.result.receipt.refused_since).toBe("2026-10-20T07:59:00Z");
    expect(receiptOf(w.store, out.cycleId)).toEqual(out.result.receipt);
  });

  it("leaves no timer behind when the polls answer first", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const w = world({ timers: realTimers });
    await w.lease.tryAcquire();
    w.queues.send(LANE, messageBody(READ(uuid())));
    const out = await laneCycle(w.d, null);
    expect(out.result.receipt).toMatchObject({ received: 1, deleted: 1 });
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("customer event rules in the lane worker", () => {
  const CALL = "iam.amazonaws.com|CreateAccessKey";
  const entry = (id: string, match: Record<string, unknown>) => {
    const body = rule({ over: "event", calls: [CALL], where: { eq: ["failed", false] }, ...match } as never, {
      id: id as never,
    });
    return { body, provenance: "custom" as const, enabled_by: "b".repeat(64), severity: body.severity };
  };
  const source = (over: Partial<CustomRulesSource> = {}): CustomRulesSource => ({
    version: "v1",
    entries: [entry("CR-001", { count: { at_least: 2, within_minutes: 10, per: "principal" } })],
    cpu_ms: () => 0,
    ...over,
  });
  const mints = (n: number): Ev[] =>
    Array.from({ length: n }, (_, i) => ({
      name: "CreateAccessKey",
      who: ALICE,
      rp: { userName: "victim" },
      re: { accessKey: { accessKeyId: "AKIAVICTIM000000000", userName: "victim", status: "Active" } },
      at: T0 + i * 1000,
      id: uuid(900 + i),
    }));
  const receiptOf = (store: Store, id: string) =>
    parseReceipt(Buffer.from(store.objects.get(receiptKey(id)) as Uint8Array).toString("utf8"));

  it("runs after the vendor rules: the count rule fires on the second mint, the receipt and the window say so", async () => {
    const w = world({ custom: () => source() });
    await w.lease.tryAcquire();
    for (const e of mints(3)) w.queues.send(LANE, messageBody(e));
    const out = await laneCycle(w.d, null);
    expect(out.customHits.map((h) => h.rule_id)).toEqual(["CR-001"]);
    expect(out.customHits[0]?.eventId).toBe(uuid(901));
    // The vendor lane saw the same events as ever (LR-03 and LR-04 are not CR-001's business).
    const receipt = receiptOf(w.store, out.cycleId);
    expect(receipt?.custom_hits_by_rule).toEqual({ "CR-001": 1 });
    expect(receipt?.custom_unobserved).toBeUndefined();
    expect(Object.keys(receipt?.hits_by_rule ?? {}).every((k) => k.startsWith("LR-"))).toBe(true);
  });

  it("leaves the carried window and the vendor hits exactly as they are without customer rules", async () => {
    const without = world();
    const withRules = world({ custom: () => source() });
    await without.lease.tryAcquire();
    await withRules.lease.tryAcquire();
    for (const e of mints(4)) {
      without.queues.send(LANE, messageBody(e));
      withRules.queues.send(LANE, messageBody(e));
    }
    const a = await laneCycle(without.d, null);
    const b = await laneCycle(withRules.d, null);
    const bodyOf = (s: Store, id: string) => {
      const o = JSON.parse(Buffer.from(s.objects.get(windowKey(id)) as Uint8Array).toString("utf8"));
      delete o.cycle;
      delete o.written_at;
      return o;
    };
    expect(bodyOf(withRules.store, b.cycleId)).toEqual(bodyOf(without.store, a.cycleId));
    expect(b.result.receipt.hits_by_rule).toEqual(a.result.receipt.hits_by_rule);
    expect(b.result.hits).toEqual(a.result.hits);
    expect(a.customHits).toEqual([]);
  });

  it("reports a rule over its CPU share as UNOBSERVED with CUSTOM_RULE_BUDGET, in the receipt and in the log", async () => {
    let ms = 0;
    const first = { first_time: { dimension: "principal_event" } };
    const w = world({
      custom: () =>
        source({
          entries: [entry("CR-001", first)],
          baselines: {
            read: () => {
              ms += 40;
              return "new";
            },
          },
          cpu_ms: () => ms,
        }),
    });
    await w.lease.tryAcquire();
    for (const e of mints(2)) w.queues.send(LANE, messageBody(e));
    const out = await laneCycle(w.d, null);
    expect(out.customHits).toEqual([]);
    expect(receiptOf(w.store, out.cycleId)?.custom_unobserved).toEqual({ "CR-001": "cpu_share" });
    const line = w.lines.find((l) => l.event === "lane.custom.skipped");
    expect(line?.f).toMatchObject({ code: "CUSTOM_RULE_BUDGET", rule: "CR-001", reason: "cpu_share" });
  });

  it("says a refused body did not run (CUSTOM_RULE_INVALID), once per set of rules", async () => {
    const bad = { ...entry("CR-001", {}), body: { nonsense: true } };
    const w = world({ custom: () => source({ entries: [bad] }) });
    await w.lease.tryAcquire();
    const one = await laneCycle(w.d, null);
    await laneCycle(w.d, one.cycleId);
    const refused = w.lines.filter((l) => l.event === "lane.custom.refused");
    expect(refused).toHaveLength(2);
    expect(refused[0]?.f).toMatchObject({ code: "CUSTOM_RULE_INVALID" });
  });

  it("raises LANE_WINDOW_EVICTED (high) once, with the count, when the carried window drops entries at a ceiling", async () => {
    const w = world();
    await w.lease.tryAcquire();
    const prev = "20261020T075500Z-deadbeef";
    const window = new LaneWindow();
    const launch = { name: "RunInstances", source: "ec2.amazonaws.com", who: ALICE };
    const bucket = `run:${principalOf(event(launch))}`;
    for (let i = 0; i < 512; i++) window.add(bucket, uuid(5000 + i), T0 - 1000);
    await w.store.putIfAbsent(windowKey(prev), Buffer.from(window.serialise(prev, T0)));
    for (let i = 0; i < 8; i++) w.queues.send(LANE, messageBody({ ...launch, id: uuid(6000 + i) }));
    const out = await laneCycle(w.d, prev);
    expect(out.evicted).toBe(8);
    const lines = w.lines.filter((l) => l.event === "lane.window.evicted");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ level: "error", f: { code: "LANE_WINDOW_EVICTED", severity: "high", count: 8 } });
  });

  it("does not raise it for a cycle that evicted nothing, customer-window overflow included", async () => {
    const w = world({ custom: () => source() });
    await w.lease.tryAcquire();
    for (const e of mints(3)) w.queues.send(LANE, messageBody(e));
    await laneCycle(w.d, null);
    expect(w.lines.some((l) => l.event === "lane.window.evicted")).toBe(false);
  });
});

// (step 3): previews run in their own CronJob, never in the lane. Here the job runs in the same process and on the same
// event loop as a drain, interleaved with it on every await, and the drain is measured: its clock, its receipt, its
// hits and the window it writes are exactly those of a drain with no preview anywhere.
describe("the lane's drain beside a running preview", () => {
  it("is unchanged while previews run: same clock, receipt, hits and window", async () => {
    const fill = (w: ReturnType<typeof world>) => {
      for (let i = 0; i < 60; i++) {
        w.queues.send(
          LANE,
          messageBody({
            name: i % 3 === 0 ? "CreateAccessKey" : "ListUsers",
            who: ALICE,
            readOnly: i % 3 !== 0,
            at: T0 + i * 1000,
            id: uuid(7000 + i),
          }),
        );
      }
    };
    const solo = world();
    await solo.lease.tryAcquire();
    fill(solo);
    const a = await laneCycle(solo.d, null);

    const beside = world();
    await beside.lease.tryAcquire();
    fill(beside);
    const match = {
      over: "asset" as const,
      kind: "ec2.instance" as const,
      where: { eq: ["MetadataOptions.HttpTokens", "optional"] as [string, string] },
    };
    const key = previewKey(match, FIELDS_SHA256);
    const request = {
      v: 1,
      kind: "preview",
      instance_id: "wardensec",
      created: new Date(T0).toISOString(),
      not_after: new Date(T0 + 5 * 60_000).toISOString(),
      actor: "keeper@example.org",
      nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbg",
      key,
      match,
    };
    let previewTurns = 0;
    const files = new Map<string, Uint8Array>();
    const previews = Array.from({ length: 3 }, (_, n) =>
      runPreviewJob({
        store: {
          listPreviewRequests: () =>
            Promise.resolve({ ids: [ulid(T0, new Uint8Array(10).fill(n + 1))], truncated: false }),
          getPreviewRequest: () => Promise.resolve(request as never),
          getPreviewBytes: () => Promise.resolve(files.get(key) ?? null),
          putPreviewOnce: (k, b) => {
            files.set(k, b);
            return Promise.resolve("written" as const);
          },
        },
        source: {
          evidence: async () => {
            for (let i = 0; i < 200; i++) {
              previewTurns++;
              await Promise.resolve();
            }
            return { at: new Date(T0).toISOString(), records: [instance(1, { tokens: "optional" })] };
          },
          events: () => Promise.resolve(null),
        },
        guards: { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) },
        instanceId: "wardensec",
        clock: () => new Date(T0),
        keyed: previewKeyed,
        log: beside.d.log,
        cpu_ms: () => 0,
      }),
    );
    const [b] = await Promise.all([laneCycle(beside.d, null), ...previews]);
    expect(previewTurns).toBeGreaterThan(100);
    expect(files.size).toBe(1);

    expect(beside.clock.now).toBe(solo.clock.now);
    const strip = (r: object) => ({ ...r, cycle_id: undefined });
    expect(strip(b.result.receipt)).toEqual(strip(a.result.receipt));
    expect(b.result.hits).toEqual(a.result.hits);
    expect(b.result.faults).toEqual(a.result.faults);
    const win = (s: Store, id: string) => {
      const o = JSON.parse(Buffer.from(s.objects.get(windowKey(id)) as Uint8Array).toString("utf8"));
      return { ...o, cycle: undefined, written_at: undefined };
    };
    expect(win(beside.store, b.cycleId)).toEqual(win(solo.store, a.cycleId));
    expect(beside.queues.receives).toBe(solo.queues.receives);
  });
});
