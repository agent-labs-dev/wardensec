import { describe, expect, it } from "vitest";
import { K8sApiError, type K8sResponse, type K8sTransport } from "../collectors/k8s/client.js";
import { InClusterKubeReads, nextCronRun } from "./kube.js";

const next = (schedule: string, after: string): string | null =>
  nextCronRun(schedule, new Date(after))?.toISOString() ?? null;

describe("nextCronRun", () => {
  it("reads the scanner's daily schedule and the shapes a CronJob accepts", () => {
    expect(next("0 6 * * *", "2026-09-10T06:04:00Z")).toBe("2026-09-11T06:00:00.000Z");
    expect(next("0 6 * * *", "2026-09-10T05:59:30Z")).toBe("2026-09-10T06:00:00.000Z");
    // Strictly after: a run due this very minute is the one that just started.
    expect(next("0 6 * * *", "2026-09-10T06:00:00Z")).toBe("2026-09-11T06:00:00.000Z");
    expect(next("*/15 * * * *", "2026-09-10T06:04:00Z")).toBe("2026-09-10T06:15:00.000Z");
    expect(next("5/20 * * * *", "2026-09-10T06:06:00Z")).toBe("2026-09-10T06:25:00.000Z");
    // 2026-09-11 is a Friday: the next weekday is Monday.
    expect(next("30 5 * * 1-5", "2026-09-11T06:00:00Z")).toBe("2026-09-14T05:30:00.000Z");
    expect(next("0 0 * JAN,jul MON", "2026-09-11T00:00:00Z")).toBe("2027-01-04T00:00:00.000Z");
    expect(next("0 0 * * 7", "2026-09-12T10:00:00Z")).toBe("2026-09-13T00:00:00.000Z");
    expect(next("@daily", "2026-09-10T06:04:00Z")).toBe("2026-09-11T00:00:00.000Z");
    expect(next("@hourly", "2026-09-10T06:04:00Z")).toBe("2026-09-10T07:00:00.000Z");
    expect(next("0 6 1 */3 *", "2026-09-10T06:04:00Z")).toBe("2026-10-01T06:00:00.000Z");
  });

  it("fires on either day field when both restrict, and on both when one is a star", () => {
    // The 13th or any Friday: from Friday 00:00 the next is Sunday the 13th.
    expect(next("0 0 13 * 5", "2026-09-11T00:00:00Z")).toBe("2026-09-13T00:00:00.000Z");
    // A star day-of-month leaves the weekday alone to decide; a stepped one restricts.
    expect(next("0 0 * * 5", "2026-09-11T00:00:00Z")).toBe("2026-09-18T00:00:00.000Z");
    expect(next("0 0 */2 * 5", "2026-09-11T00:00:00Z")).toBe("2026-09-13T00:00:00.000Z");
  });

  it("returns null for anything it does not understand, and for a schedule that never fires", () => {
    for (const bad of [
      "",
      "* * * *",
      "61 * * * *",
      "0 24 * * *",
      "0 0 0 * *",
      "0 0 * 13 *",
      "*/0 * * * *",
      "1-2-3 * * * *",
      "5-1 * * * *",
      "0 0 * * FUNDAY",
      "TZ=UTC 0 6 * * *",
      "@every 1h",
      "0 0 30 2 *",
    ]) {
      expect(nextCronRun(bad, new Date("2026-09-10T06:04:00Z")), bad).toBeNull();
    }
  });
});

function res(status: number, body: unknown): K8sResponse {
  return { status, bytes: 64, sha256: "0".repeat(64), body };
}

function fakeTransport(routes: Record<string, K8sResponse | Error>): K8sTransport & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    get(path, query) {
      const key = query?.continue === undefined ? path : `${path}?continue=${query.continue}`;
      calls.push(key);
      const r = routes[key];
      if (r instanceof Error) return Promise.reject(r);
      return Promise.resolve(r ?? res(404, { kind: "Status", reason: "NotFound", code: 404 }));
    },
  };
}

const CRONJOB = "/apis/batch/v1/namespaces/wardensec/cronjobs/wardensec";
const JOBS = "/apis/batch/v1/namespaces/wardensec/jobs";
// The owner the CronJob controller sets on a Job, and `kubectl create job --from=cronjob/<name>` sets too.
const ownedBy = (name: string) => [
  { apiVersion: "batch/v1", kind: "CronJob", name, uid: `uid-${name}`, controller: true },
];

describe("InClusterKubeReads", () => {
  it("reads the wardensec CronJob's schedule, suspension and last schedule time, and null when it is absent", async () => {
    const t = fakeTransport({
      [CRONJOB]: res(200, {
        kind: "CronJob",
        spec: {
          schedule: "0 6 * * *",
          suspend: false,
          jobTemplate: {
            spec: {
              template: {
                spec: {
                  containers: [{ name: "container", resources: { requests: { memory: "2Gi" } } }],
                },
              },
            },
          },
        },
        status: { lastScheduleTime: "2026-09-12T06:00:00Z" },
      }),
    });
    const kube = new InClusterKubeReads(() => Promise.resolve(t));
    expect(await kube.cronJob()).toEqual({
      schedule: "0 6 * * *",
      suspend: false,
      lastScheduleTime: "2026-09-12T06:00:00Z",
      memoryRequest: "2Gi",
    });
    expect(t.calls).toEqual([CRONJOB]);
    const absent = new InClusterKubeReads(() => Promise.resolve(fakeTransport({})));
    expect(await absent.cronJob()).toBeNull();
  });

  it("throws on a refusal or a malformed object rather than inventing a schedule", async () => {
    const denied = new InClusterKubeReads(() =>
      Promise.resolve(fakeTransport({ [CRONJOB]: res(403, { kind: "Status", reason: "Forbidden", code: 403 }) })),
    );
    await expect(denied.cronJob()).rejects.toBeInstanceOf(K8sApiError);
    const malformed = new InClusterKubeReads(() =>
      Promise.resolve(fakeTransport({ [CRONJOB]: res(200, { spec: { suspend: true } }) })),
    );
    await expect(malformed.cronJob()).rejects.toBeInstanceOf(K8sApiError);
  });

  it("lists every page of Jobs and keeps only the active ones, oldest first", async () => {
    const t = fakeTransport({
      [JOBS]: res(200, {
        metadata: { continue: "page-2" },
        items: [
          {
            metadata: { name: "wardensec-29301000", ownerReferences: ownedBy("wardensec") },
            status: { succeeded: 1, startTime: "2026-09-11T06:00:00Z" },
          },
          {
            metadata: { name: "wardensec-manual-b", ownerReferences: ownedBy("wardensec") },
            status: { active: 1, startTime: "2026-09-12T09:58:00Z" },
          },
        ],
      }),
      [`${JOBS}?continue=page-2`]: res(200, {
        metadata: {},
        items: [
          {
            metadata: { name: "wardensec-29302440", ownerReferences: ownedBy("wardensec") },
            status: { active: 1, startTime: "2026-09-12T06:00:00Z" },
          },
          { metadata: { name: "wardensec-pending", ownerReferences: ownedBy("wardensec") }, status: { active: 1 } },
          { metadata: { ownerReferences: ownedBy("wardensec") }, status: { active: 1 } },
        ],
      }),
    });
    const kube = new InClusterKubeReads(() => Promise.resolve(t));
    expect(await kube.activeJobs()).toEqual([
      { name: "wardensec-pending", startTime: null },
      { name: "wardensec-29302440", startTime: "2026-09-12T06:00:00Z" },
      { name: "wardensec-manual-b", startTime: "2026-09-12T09:58:00Z" },
    ]);
    expect(t.calls).toEqual([JOBS, `${JOBS}?continue=page-2`]);
    const denied = new InClusterKubeReads(() =>
      Promise.resolve(fakeTransport({ [JOBS]: res(403, { kind: "Status", reason: "Forbidden" }) })),
    );
    await expect(denied.activeJobs()).rejects.toBeInstanceOf(K8sApiError);
  });

  it("counts only the Jobs the wardensec CronJob owns: the selftest's Jobs and ownerless ones are not scans", async () => {
    const t = fakeTransport({
      [JOBS]: res(200, {
        metadata: {},
        items: [
          {
            metadata: {
              name: "wardensec-selftest-29302380",
              labels: { app: "wardensec" },
              ownerReferences: ownedBy("wardensec-selftest"),
            },
            status: { active: 1, startTime: "2026-09-13T05:00:00Z" },
          },
          { metadata: { name: "wardensec-by-hand", labels: { app: "wardensec" } }, status: { active: 1 } },
          {
            metadata: {
              name: "wardensec-child",
              ownerReferences: [{ apiVersion: "batch/v1", kind: "Job", name: "wardensec", uid: "uid-job" }],
            },
            status: { active: 1 },
          },
          {
            metadata: {
              name: "wardensec-manual-0913",
              labels: { app: "wardensec" },
              ownerReferences: ownedBy("wardensec"),
            },
            status: { active: 1, startTime: "2026-09-13T05:02:00Z" },
          },
        ],
      }),
    });
    expect(await new InClusterKubeReads(() => Promise.resolve(t)).activeJobs()).toEqual([
      { name: "wardensec-manual-0913", startTime: "2026-09-13T05:02:00Z" },
    ]);
  });

  it("connects on first use and tries again after a failed connection", async () => {
    let attempts = 0;
    const t = fakeTransport({ [JOBS]: res(200, { metadata: {}, items: [] }) });
    const kube = new InClusterKubeReads(() => {
      attempts += 1;
      return attempts === 1 ? Promise.reject(new Error("not in cluster")) : Promise.resolve(t);
    });
    expect(attempts).toBe(0);
    await expect(kube.activeJobs()).rejects.toThrow("not in cluster");
    expect(await kube.activeJobs()).toEqual([]);
    expect(await kube.activeJobs()).toEqual([]);
    expect(attempts).toBe(2);
  });
});
