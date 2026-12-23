import { describe, expect, it } from "vitest";
import {
  healthy,
  RELEASE,
  RUNTIME,
  reader,
  runtimeAnswer,
  stopped,
  task,
  type World,
} from "../__fixtures__/ecs-checklist.js";
import {
  awsError,
  type EstateOptions,
  estate,
  estateRoutes,
  NOW,
  type Route,
  shapeIssues,
} from "../__fixtures__/estate.js";
import type { ChartRelease } from "../context.js";
import { rowChecks } from "./index.js";

// R13's lane queue wait on Fargate: in the first hour after the runtime stack settled, the queue's waiting
// ages are paired with their timestamps across every page and held to the 600-second bound at their peak.
// Late is a problem; unread waits the row and is never a pass beside a healthy claim.

interface Sample {
  /** Minutes before the fixture's now. */
  readonly agoMin: number;
  readonly age: number;
}

interface Setup {
  settledMinutesAgo?: number;
  samples?: readonly Sample[] | "throws" | "unpaired";
  /** Split the samples over two metric pages. */
  paged?: boolean;
  /** CloudWatch MetricDataResult.StatusCode returned on page two (page one is PartialData). */
  pageTwoStatus?: "Complete" | "PartialData" | "InternalError" | "Forbidden" | "missing";
  /** Omit Id on page two (with Complete status) to verify partial reads require explicit laneage completion. */
  pageTwoOmitId?: boolean;
  world?: Partial<World>;
}

const at = (agoMin: number) => new Date(NOW.getTime() - agoMin * 60_000);

function setup(opts: Setup = {}) {
  const base = estateRoutes()["cloudformation:DescribeStacks"] as Route;
  const baseMetric = estateRoutes()["cloudwatch:GetMetricData"] as Route;
  const samples: readonly Sample[] =
    opts.samples === undefined
      ? [{ agoMin: 1, age: 42 }]
      : opts.samples === "throws" || opts.samples === "unpaired"
        ? []
        : opts.samples;
  const resultFor = (part: readonly Sample[]) => ({
    Timestamps: part.map((s) => at(s.agoMin)),
    Values: part.map((s) => s.age),
  });
  const routes = {
    "cloudformation:DescribeStacks": ((input, region) => {
      if (input.StackName !== RUNTIME) return base(input, region);
      return runtimeAnswer({ settledMinutesAgo: opts.settledMinutesAgo ?? 10 });
    }) as Route,
    "cloudwatch:GetMetricData": ((input: Readonly<Record<string, unknown>>) => {
      const ids = (input.MetricDataQueries as { Id?: string }[] | undefined)?.map((q) => q.Id) ?? [];
      if (!ids.includes("laneage")) return baseMetric(input, undefined);
      if (opts.samples === "throws") throw awsError("cloudwatch", "GetMetricData", "AccessDenied");
      if (opts.samples === "unpaired") return { MetricDataResults: [{ Values: [42] }] };
      if (opts.paged === true && input.NextToken === undefined)
        return {
          MetricDataResults: [
            {
              Id: "laneage",
              ...(opts.pageTwoStatus === undefined ? {} : { StatusCode: "PartialData" }),
              ...resultFor(samples.slice(0, 1)),
            },
          ],
          NextToken: "page-2",
        };
      if (opts.paged === true)
        return {
          MetricDataResults: [
            {
              ...(opts.pageTwoOmitId === true ? {} : { Id: "laneage" }),
              ...(opts.pageTwoStatus === undefined || opts.pageTwoStatus === "missing"
                ? {}
                : { StatusCode: opts.pageTwoStatus }),
              ...resultFor(samples.slice(1)),
            },
          ],
        };
      return { MetricDataResults: [resultFor(samples)] };
    }) as Route,
  };
  const estateOpts: EstateOptions = {
    routes,
    chartRelease: () => Promise.resolve(RELEASE as ChartRelease),
  };
  const e = estate(estateOpts);
  const world = { ...healthy(), ...opts.world };
  const deps = { ...e.deps, hosting: "ecs" as const, ecs: reader(world) };
  const run = async () => {
    const check = rowChecks(deps).find((c) => c.id === "R13");
    if (check === undefined) throw new Error("no row R13");
    const result = await check.run(e.ctx);
    expect(shapeIssues(result), "R13 shape").toEqual([]);
    return result;
  };
  return { e, run };
}

describe("R13 on Fargate: the lane queue wait in its first hour", () => {
  it("excludes the hub's pre-start backlog and counts only time the new lane could read it", async () => {
    const { e, run } = setup({
      settledMinutesAgo: 50,
      world: { running: [task("wardensec-lane", { createdAt: at(3), startedAt: at(2) })] },
      samples: [
        { agoMin: 6, age: 3000 },
        { agoMin: 2, age: 3116 },
        { agoMin: 1, age: 4 },
      ],
    });
    const r = await run();
    expect(r.status).toBe("done");
    expect(r.evidence.some((e) => e.label === "Lane queue wait" && e.value.includes("4 seconds"))).toBe(true);
    expect(e.aws.calls.some((c) => c.action === "GetMetricData" && Number(c.input.StartTime) === +at(3))).toBe(true);
  });

  it("still reports a backlog that persists more than ten minutes after the lane was deployed", async () => {
    const r = await setup({
      world: { running: [task("wardensec-lane", { createdAt: at(12), startedAt: at(11) })] },
      samples: [{ agoMin: 1, age: 3716 }],
    }).run();
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("660 seconds");
  });

  it("leaves a first cycle unread when all observations precede the workload-on fallback", async () => {
    const r = await setup({
      settledMinutesAgo: 3,
      world: { running: [task("wardensec-lane", { createdAt: null, startedAt: null })] },
      samples: [{ agoMin: 4, age: 3116 }],
    }).run();
    expect(r.status).toBe("waiting");
    expect(r.summary).toContain("could not be read");
  });

  it("does not reset the first cycle when ECS replaces the lane", async () => {
    const r = await setup({
      settledMinutesAgo: 20,
      world: {
        running: [task("wardensec-lane", { createdAt: at(3), startedAt: at(2) })],
        stopped: [...healthy().stopped, stopped("wardensec-lane", 4, { createdAt: at(15), startedAt: at(14) })],
      },
      samples: [{ agoMin: 1, age: 720 }],
    }).run();
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("720 seconds");
  });

  it("passes the ten-minute interval as SDK timestamps on every queue page", async () => {
    const { e, run } = setup({
      paged: true,
      samples: [
        { agoMin: 1, age: 42 },
        { agoMin: 6, age: 31 },
      ],
    });
    await run();
    const pages = e.aws.calls.filter(
      (c) =>
        c.action === "GetMetricData" && (c.input.MetricDataQueries as { Id: string }[]).some((q) => q.Id === "laneage"),
    );
    expect(pages).toHaveLength(2);
    for (const { input } of pages) expect(input).toMatchObject({ StartTime: at(10), EndTime: NOW });
  });

  it("is a problem when the newest sample is past the bound ([900, 42] newest first)", async () => {
    const r = await setup({
      samples: [
        { agoMin: 1, age: 900 },
        { agoMin: 6, age: 42 },
      ],
    }).run();
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("900 seconds");
  });

  it("is a problem when an older sample breached the bound, newest first or not ([42, 900])", async () => {
    const r = await setup({
      samples: [
        { agoMin: 6, age: 900 },
        { agoMin: 1, age: 42 },
      ],
    }).run();
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("900 seconds");
  });

  it("reads the peak across metric pages, not only the first page", async () => {
    const r = await setup({
      paged: true,
      samples: [
        { agoMin: 1, age: 42 },
        { agoMin: 6, age: 900 },
      ],
    }).run();
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("900 seconds");
  });

  it("records the newest wait as evidence when every sample is inside the bound", async () => {
    const r = await setup({
      samples: [
        { agoMin: 1, age: 42 },
        { agoMin: 6, age: 300 },
      ],
    }).run();
    expect(r.status).not.toBe("problem");
    expect(r.evidence.some((e) => e.label === "Lane queue wait" && e.value.includes("42 seconds"))).toBe(true);
  });

  it.each([
    ["no datapoint", []],
    ["a refused metric read", "throws"],
    ["values with no timestamps", "unpaired"],
  ] as const)("waits, and never reads as healthy, on %s", async (_name, samples) => {
    const r = await setup({ samples }).run();
    expect(r.status).toBe("waiting");
    expect(r.summary).toContain("could not be read");
  });

  it.each([
    ["InternalError", "InternalError"],
    ["Forbidden", "Forbidden"],
    ["trailing PartialData", "PartialData"],
    ["missing status", "missing"],
  ] as const)("waits when page two ends with %s instead of Complete", async (_name, pageTwoStatus) => {
    const r = await setup({
      paged: true,
      pageTwoStatus,
      samples: [{ agoMin: 1, age: 42 }],
    }).run();
    expect(r.status).toBe("waiting");
    expect(r.summary).toContain("could not be read");
  });

  it("waits when page two reports Complete without an explicit laneage Id after PartialData", async () => {
    const r = await setup({
      paged: true,
      pageTwoStatus: "Complete",
      pageTwoOmitId: true,
      samples: [{ agoMin: 1, age: 42 }],
    }).run();
    expect(r.status).toBe("waiting");
    expect(r.summary).toContain("could not be read");
  });

  it("finishes when PartialData on page one completes on page two inside the bound", async () => {
    const r = await setup({
      paged: true,
      pageTwoStatus: "Complete",
      samples: [{ agoMin: 1, age: 42 }],
    }).run();
    expect(r.status).toBe("done");
    expect(r.evidence.some((e) => e.label === "Lane queue wait" && e.value.includes("42 seconds"))).toBe(true);
  });

  it.each(["listTasks RUNNING", "listTasks STOPPED"] as const)(
    "still catches a late lane queue in the first hour when %s cannot be read",
    async (failingCall) => {
      const r = await setup({
        samples: [{ agoMin: 1, age: 900 }],
        settledMinutesAgo: 30,
        world: { failing: new Set([failingCall]) },
      }).run();
      expect(r.status).toBe("problem");
      expect(r.summary).toContain("900 seconds");
    },
  );

  it.each(["listTasks RUNNING", "listTasks STOPPED"] as const)(
    "waits in the first hour when %s fails and the lane metric is unread",
    async (failingCall) => {
      const r = await setup({
        samples: "throws",
        world: { failing: new Set([failingCall]) },
      }).run();
      expect(r.status).toBe("waiting");
      expect(r.summary).toContain("could not be read");
    },
  );

  it("does not judge a first cycle once the stack settled more than an hour ago", async () => {
    const r = await setup({ samples: [{ agoMin: 1, age: 900 }], settledMinutesAgo: 180 }).run();
    expect(r.status).not.toBe("problem");
    expect(r.evidence.some((e) => e.label === "Lane queue wait")).toBe(false);
  });
});
