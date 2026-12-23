import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import { ulid } from "../model/ulid.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../run/gate.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore, ulidTimeMs } from "../state/s3.js";
import {
  type ClusterReads,
  DIED_GRACE_MS,
  type DiedCause,
  diedCause,
  parseJobs,
  parsePods,
  SCAN_CRONJOBS,
  startDeathRunId,
  sweepDied,
} from "./died.js";
import { DiedRun } from "./telemetry.js";

const NOW = Date.parse("2026-10-19T12:00:00.000Z");
const HOUR = 3600_000;
const zero = new Uint8Array(10);

function idAt(ms: number, n = 0): RunId {
  const r = new Uint8Array(10);
  r[9] = n;
  return ulid(ms, n === 0 ? zero : r);
}

function rig() {
  const bucket = fakeBucket();
  const full = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const log = full.withProfile("log");
  return { bucket, full, log, stores: [["full", full] as const, ["log", log] as const] };
}

async function marker(store: StateStore, runId: RunId, pod: string | undefined, profile: RunProfile = "full") {
  await store.putRunStart({
    v: 1,
    run_id: runId,
    instance_id: INSTANCE,
    started: new Date(ulidTimeMs(runId)).toISOString(),
    trigger: "scheduled",
    profile,
    ...(pod === undefined ? {} : { pod_name: pod }),
  });
}

interface JobSpec {
  uid?: string;
  created?: number;
  failed?: { reason: string; at: number };
  cron?: string;
}

function job(name: string, s: JobSpec = {}): unknown {
  return {
    metadata: {
      name,
      uid: s.uid ?? "0b9c1a52-6f0e-4c8e-9d2a-3b1f5e7a9c11",
      creationTimestamp: new Date(s.created ?? NOW - 10 * HOUR).toISOString(),
      ownerReferences: [{ kind: "CronJob", name: s.cron ?? "wardensec" }],
    },
    status: {
      startTime: new Date(s.created ?? NOW - 10 * HOUR).toISOString(),
      ...(s.failed === undefined
        ? {}
        : {
            conditions: [
              {
                type: "Failed",
                status: "True",
                reason: s.failed.reason,
                lastTransitionTime: new Date(s.failed.at).toISOString(),
              },
            ],
          }),
    },
  };
}

interface PodSpec {
  reason?: string;
  disruption?: string;
  terminated?: { reason: string; exitCode: number };
}

function pod(name: string, jobName: string, s: PodSpec = {}): unknown {
  return {
    metadata: { name, ownerReferences: [{ kind: "Job", name: jobName }] },
    status: {
      ...(s.reason === undefined ? {} : { reason: s.reason }),
      ...(s.disruption === undefined ? {} : { conditions: [{ type: "DisruptionTarget", reason: s.disruption }] }),
      containerStatuses: [
        s.terminated === undefined ? { state: { running: {} } } : { state: { terminated: s.terminated } },
      ],
    },
  };
}

function cluster(jobs: unknown[] | null, pods: unknown[] | null = []): ClusterReads {
  return { jobs: () => Promise.resolve(jobs), pods: () => Promise.resolve(pods) };
}

const OLD = NOW - RUN_ACTIVE_DEADLINE_MS - DIED_GRACE_MS - 60_000;

describe("diedCause: each cause from a Job and its pod", () => {
  const failed = (reason: string) => parseJobs([job("wardensec-1", { failed: { reason, at: NOW - HOUR } })])[0];
  const cases: [string, unknown, PodSpec, DiedCause][] = [
    [
      "OOMKilled container",
      failed("BackoffLimitExceeded"),
      { terminated: { reason: "OOMKilled", exitCode: 137 } },
      "oom_killed",
    ],
    [
      "the Job's deadline",
      failed("DeadlineExceeded"),
      { terminated: { reason: "Error", exitCode: 143 } },
      "deadline_exceeded",
    ],
    ["an evicted pod", failed("BackoffLimitExceeded"), { reason: "Evicted" }, "evicted"],
    ["an eviction through the API", failed("BackoffLimitExceeded"), { disruption: "EvictionByEvictionAPI" }, "evicted"],
    ["a lost node", failed("BackoffLimitExceeded"), { reason: "NodeLost" }, "node_lost"],
    [
      "a pod the GC deleted with its node",
      failed("BackoffLimitExceeded"),
      { disruption: "DeletionByPodGC" },
      "node_lost",
    ],
    ["a non-zero exit", failed("BackoffLimitExceeded"), { terminated: { reason: "Error", exitCode: 1 } }, "error_exit"],
    ["backoff with the pod gone", failed("BackoffLimitExceeded"), {}, "error_exit"],
    ["nothing to say", parseJobs([job("wardensec-1")])[0], {}, "unknown"],
  ];
  for (const [name, j, p, want] of cases) {
    it(name, () => {
      expect(diedCause(j as never, parsePods([pod("wardensec-1-abcde", "wardensec-1", p)]))).toBe(want);
    });
  }

  it("is unknown with no Job at all", () => {
    expect(diedCause(undefined, [])).toBe("unknown");
  });
});

describe("sweepDied", () => {
  it("records each cause read from the Job its marker names, at both keys, once", async () => {
    const r = rig();
    const causes: [string, PodSpec, string, DiedCause][] = [
      ["oom", { terminated: { reason: "OOMKilled", exitCode: 137 } }, "BackoffLimitExceeded", "oom_killed"],
      ["dead", { terminated: { reason: "Error", exitCode: 143 } }, "DeadlineExceeded", "deadline_exceeded"],
      ["evic", { reason: "Evicted" }, "BackoffLimitExceeded", "evicted"],
      ["node", { reason: "NodeLost" }, "BackoffLimitExceeded", "node_lost"],
      ["exit", { terminated: { reason: "Error", exitCode: 2 } }, "BackoffLimitExceeded", "error_exit"],
    ];
    const jobs: unknown[] = [];
    const pods: unknown[] = [];
    const ids: RunId[] = [];
    for (const [i, [tag, p, reason]] of causes.entries()) {
      const id = idAt(OLD - i * HOUR);
      ids.push(id);
      await marker(r.full, id, `wardensec-${tag}-x1y2z`);
      jobs.push(job(`wardensec-${tag}`, { failed: { reason, at: OLD - i * HOUR + 60_000 } }));
      pods.push(pod(`wardensec-${tag}-x1y2z`, `wardensec-${tag}`, p));
    }
    const own = idAt(NOW);
    const out = await sweepDied({
      stores: r.stores,
      cluster: cluster(jobs, pods),
      own,
      ownPod: "wardensec-own-aaaaa",
      now: NOW,
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: silentLog,
    });
    expect(out.won).toHaveLength(causes.length);
    for (const [i, [, , , want]] of causes.entries()) {
      const id = ids[i] as RunId;
      expect(out.causes.get(id)).toBe(want);
      const stored = DiedRun.parse(r.bucket.getJson(stateKeys.died(INSTANCE, id)));
      expect(stored).toMatchObject({ run_id: id, profile: "full", found_by: own, cause: want, job_found: true });
      const obsKeys = [...r.bucket.objects.keys()].filter((k) => k.includes("/obs/died/") && k.endsWith(`-${id}.json`));
      expect(obsKeys).toHaveLength(1);
      expect(r.bucket.getJson(obsKeys[0] as string)).toEqual(stored);
      expect(r.bucket.puts.get(stateKeys.died(INSTANCE, id))?.ifNoneMatch).toBe("*");
    }
    expect(out.started).toEqual([]);
  });

  it("is written once: the second finder loses, counts nothing and writes no second obs/ copy", async () => {
    const r = rig();
    const dead = idAt(OLD);
    await marker(r.full, dead, "wardensec-9-abcde");
    const input = {
      stores: r.stores,
      cluster: cluster([job("wardensec-9", { failed: { reason: "DeadlineExceeded", at: OLD + HOUR } })]),
      ownPod: null,
      now: NOW,
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: silentLog,
    };
    const first = await sweepDied({ ...input, own: idAt(NOW, 1) });
    expect(first.won.map((d) => d.run_id)).toEqual([dead]);
    // A second finder that listed before the first wrote: it sees no died record and tries again.
    const second = await sweepDied({
      ...input,
      own: idAt(NOW, 2),
      stores: [
        [
          "full",
          {
            listRunsSince: async () => ({
              runs: [{ run_id: dead, started: true, manifest: false, post: false }],
              truncated: false,
            }),
            getRunStart: (id: RunId) => r.full.getRunStart(id),
            getDied: (id: RunId) => r.full.getDied(id),
            putDied: (d: DiedRun, f: string) => r.full.putDied(d, f),
          },
        ],
      ],
    });
    expect(second.won).toEqual([]);
    expect(second.causes.get(dead)).toBe("deadline_exceeded");
    expect([...r.bucket.objects.keys()].filter((k) => k.includes("/obs/died/"))).toHaveLength(1);
    expect(DiedRun.parse(r.bucket.getJson(stateKeys.died(INSTANCE, dead))).found_by).toBe(idAt(NOW, 1));
    // A later sweep sees the record in the listing and reads nothing for that run.
    const third = await sweepDied({ ...input, own: idAt(NOW, 3) });
    expect(third.won).toEqual([]);
    expect(third.causes.size).toBe(0);
  });

  it("is found by a log run: a full run's death is swept by the next run of any profile", async () => {
    const r = rig();
    const dead = idAt(OLD);
    await marker(r.full, dead, "wardensec-7-abcde");
    const logRun = idAt(NOW, 4);
    await marker(r.log, logRun, "wardensec-8-abcde", "log");
    const out = await sweepDied({
      stores: [
        ["log", r.log],
        ["full", r.full],
      ],
      cluster: cluster(
        [job("wardensec-7", { failed: { reason: "BackoffLimitExceeded", at: OLD + 60_000 } })],
        [pod("wardensec-7-abcde", "wardensec-7", { terminated: { reason: "OOMKilled", exitCode: 137 } })],
      ),
      own: logRun,
      ownPod: "wardensec-8-abcde",
      now: NOW,
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: silentLog,
    });
    expect(out.won).toEqual([
      {
        v: 1,
        run_id: dead,
        profile: "full",
        started: expect.any(String),
        found_by: logRun,
        cause: "oom_killed",
        job_found: true,
      },
    ]);
    expect(r.bucket.objects.has(stateKeys.died(INSTANCE, dead))).toBe(true);
    expect(r.bucket.objects.has(stateKeys.died({ instance_id: INSTANCE, profile: "log" }, dead))).toBe(false);
    // The listing now marks the run, and nothing lists a died record as a run of its own.
    const listed = await r.full.listRuns();
    expect(listed.find((x) => x.run_id === dead)).toMatchObject({ started: true, manifest: false, died: true });
  });

  it("leaves a run in flight alone and its own marker alone", async () => {
    const r = rig();
    const young = idAt(NOW - RUN_ACTIVE_DEADLINE_MS);
    const own = idAt(NOW - 60_000);
    await marker(r.full, young, "wardensec-5-abcde");
    await marker(r.full, own, "wardensec-6-abcde");
    const out = await sweepDied({
      stores: r.stores,
      cluster: cluster([]),
      own,
      ownPod: "wardensec-6-abcde",
      now: NOW,
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: silentLog,
    });
    expect(out.won).toEqual([]);
    expect([...r.bucket.objects.keys()].some((k) => k.includes("died"))).toBe(false);
  });

  it("records an unknown cause, job_found false, when the Job is gone or cannot be read", async () => {
    const r = rig();
    const gone = idAt(OLD);
    const unread = idAt(OLD - HOUR);
    await marker(r.full, gone, "wardensec-3-abcde");
    await marker(r.full, unread, undefined);
    const out = await sweepDied({
      stores: r.stores,
      cluster: cluster(null, null),
      own: idAt(NOW),
      ownPod: null,
      now: NOW,
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: silentLog,
    });
    expect(out.won.map((d) => [d.cause, d.job_found])).toEqual([
      ["unknown", false],
      ["unknown", false],
    ]);
  });

  it("caps the telemetry view at 64 by started and counts what it elided", async () => {
    const r = rig();
    for (let i = 0; i < 70; i++) await marker(r.full, idAt(OLD - i * 60_000), `wardensec-${i}-abcde`);
    const out = await sweepDied({
      stores: r.stores,
      cluster: cluster([]),
      own: idAt(NOW),
      ownPod: null,
      now: NOW,
      deadline_ms: RUN_ACTIVE_DEADLINE_MS,
      log: silentLog,
      max: 100,
    });
    expect(out.won).toHaveLength(70);
    expect(out.died).toHaveLength(64);
    expect(out.died_elided).toBe(6);
    const started = out.died.map((d) => d.started);
    expect(started).toEqual([...started].sort());
  });

  it("stops at its budget and leaves the rest for the next run", async () => {
    const r = rig();
    for (let i = 0; i < 5; i++) await marker(r.full, idAt(OLD - i * 60_000), `wardensec-${i}-abcde`);
    const sweep = (n: number) =>
      sweepDied({
        stores: r.stores,
        cluster: cluster([]),
        own: idAt(NOW, n),
        ownPod: null,
        now: NOW,
        deadline_ms: RUN_ACTIVE_DEADLINE_MS,
        log: silentLog,
        max: 3,
      });
    expect((await sweep(1)).won).toHaveLength(3);
    expect((await sweep(2)).won).toHaveLength(2);
    expect((await sweep(3)).won).toHaveLength(0);
  });

  describe("a Job that died before writing anything", () => {
    const UID = "7d1f3c2a-9b8e-4f6d-8a5c-1e2b3c4d5e6f";
    const created = NOW - 5 * HOUR;

    it("is one record and one start death, under an id every finder derives alike", async () => {
      const r = rig();
      const jobs = [
        job("wardensec-29000001", {
          uid: UID,
          created,
          failed: { reason: "BackoffLimitExceeded", at: created + 30_000 },
        }),
      ];
      const pods = [
        pod("wardensec-29000001-qwert", "wardensec-29000001", { terminated: { reason: "OOMKilled", exitCode: 137 } }),
      ];
      const input = {
        stores: r.stores,
        cluster: cluster(jobs, pods),
        ownPod: null,
        now: NOW,
        deadline_ms: RUN_ACTIVE_DEADLINE_MS,
        log: silentLog,
      };
      const first = await sweepDied({ ...input, own: idAt(NOW, 1) });
      const id = startDeathRunId(UID, created);
      expect(first.started).toEqual([
        {
          v: 1,
          run_id: id,
          profile: "full",
          started: new Date(created).toISOString(),
          found_by: idAt(NOW, 1),
          cause: "oom_killed",
          job_found: true,
        },
      ]);
      expect(first.won).toEqual(first.started);
      const again = await sweepDied({ ...input, own: idAt(NOW, 2) });
      expect(again.started).toEqual([]);
      expect(again.won).toEqual([]);
      // A death that never started is not a run: no listing shows it.
      expect((await r.full.listRuns()).some((x) => x.run_id === id)).toBe(false);
    });

    // The log profile runs in the scan CronJob's own pod (its due list), so no CronJob is named for it: a Job that
    // claims a `wardensec-log` CronJob is not a scan run.
    it("records nothing for a Job of a CronJob the chart does not render", async () => {
      const r = rig();
      const jobs = [
        job("wardensec-log-29000009", {
          uid: UID,
          created,
          cron: "wardensec-log",
          failed: { reason: "DeadlineExceeded", at: created + HOUR },
        }),
      ];
      const out = await sweepDied({
        stores: r.stores,
        cluster: cluster(jobs, []),
        own: idAt(NOW),
        ownPod: null,
        now: NOW,
        deadline_ms: RUN_ACTIVE_DEADLINE_MS,
        log: silentLog,
      });
      expect(out.started).toEqual([]);
      expect([...r.bucket.objects.keys()].filter((k) => k.includes(`/${INSTANCE}/obs/died/`))).toEqual([]);
    });

    it("is not a start death when its own marker is there, and other Jobs are not runs", async () => {
      const r = rig();
      const mine = idAt(created + 10_000);
      await marker(r.full, mine, "wardensec-29000002-asdfg");
      const jobs = [
        job("wardensec-29000002", {
          uid: UID,
          created,
          failed: { reason: "BackoffLimitExceeded", at: created + 60_000 },
        }),
        job("wardensec-selftest-1", {
          uid: "11111111-2222-4333-8444-555555555555",
          created,
          cron: "wardensec-selftest",
          failed: { reason: "BackoffLimitExceeded", at: created + 60_000 },
        }),
        job("wardensec-29000003", { uid: "21111111-2222-4333-8444-555555555555", created }),
      ];
      const out = await sweepDied({
        stores: r.stores,
        cluster: cluster(jobs, []),
        own: idAt(NOW),
        ownPod: null,
        now: NOW,
        deadline_ms: RUN_ACTIVE_DEADLINE_MS,
        log: silentLog,
      });
      expect(out.started).toEqual([]);
      // The marker's own death is the ordinary kind, recorded with its Job's cause.
      expect(out.won.map((d) => [d.run_id, d.cause])).toEqual([[mine, "error_exit"]]);
    });

    it("stays silent when a marker in its window cannot be read or the listing is incomplete", async () => {
      const r = rig();
      const other = idAt(created + 10_000);
      await marker(r.full, other, "wardensec-other-asdfg");
      r.bucket.failGet = (key: string) => (key.includes(other) ? new Error("throttled") : null);
      const jobs = [
        job("wardensec-29000004", {
          uid: UID,
          created,
          failed: { reason: "BackoffLimitExceeded", at: created + 60_000 },
        }),
      ];
      const base = {
        cluster: cluster(jobs, []),
        own: idAt(NOW),
        ownPod: null,
        now: NOW,
        deadline_ms: RUN_ACTIVE_DEADLINE_MS,
        log: silentLog,
      };
      expect((await sweepDied({ ...base, stores: r.stores })).started).toEqual([]);
      r.bucket.failGet = () => null;
      r.bucket.failList = new Error("throttled");
      expect((await sweepDied({ ...base, stores: r.stores })).started).toEqual([]);
    });
  });
});

describe("SCAN_CRONJOBS", () => {
  it("names only CronJobs the chart renders", () => {
    const chart = readChart(new URL("../../charts/wardensec", import.meta.url).pathname);
    const objects = renderChart(chart, chartValues(chart)).objects as { kind?: string; metadata?: { name?: string } }[];
    const cronjobs = objects.filter((o) => o.kind === "CronJob").map((o) => o.metadata?.name);
    expect(Object.keys(SCAN_CRONJOBS).length).toBeGreaterThan(0);
    for (const name of Object.keys(SCAN_CRONJOBS)) expect(cronjobs, name).toContain(name);
  });
});
