import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  awsError,
  type EstateOptions,
  estate,
  estateRoutes,
  REGION,
  type Route,
  shapeIssues,
} from "../__fixtures__/estate.js";
import type { ChartRelease } from "../context.js";
import { ECS_SERVICES } from "../ecs-ready.js";
import { rowChecks } from "./index.js";
import type { RowId } from "./types.js";

// The three rows that read the cluster, on Fargate: one fixture per state, and a reader that is missing or fails is
// never success.

import {
  healthy,
  minutesAgo,
  OTHER,
  PLATFORM,
  RELEASE,
  RUNTIME,
  reader,
  runtimeAnswer,
  service,
  stopped,
  task,
  td,
  type World,
} from "../__fixtures__/ecs-checklist.js";

interface Setup {
  world?: Partial<World>;
  runtime?: null | { status?: string; parameters?: Record<string, string>; settledMinutesAgo?: number };
  release?: ChartRelease | null | { unread: string };
  noReader?: boolean;
  estate?: EstateOptions;
}

function setup(opts: Setup = {}) {
  const base = estateRoutes()["cloudformation:DescribeStacks"] as Route;
  const runtime = opts.runtime === undefined ? {} : opts.runtime;
  const routes = {
    ...opts.estate?.routes,
    "cloudformation:DescribeStacks": ((input, region) => {
      if (input.StackName !== RUNTIME) return base(input, region);
      if (runtime === null) throw awsError("cloudformation", "DescribeStacks", "ValidationError");
      return runtimeAnswer(runtime);
    }) as Route,
  };
  const e = estate({
    ...opts.estate,
    routes,
    chartRelease: () => Promise.resolve(opts.release === undefined ? RELEASE : opts.release),
  });
  const world = { ...healthy(), ...opts.world };
  const ecs = reader(world);
  const deps = { ...e.deps, hosting: "ecs" as const, ...(opts.noReader === true ? {} : { ecs }) };
  const run = async (id: RowId) => {
    const check = rowChecks(deps).find((c) => c.id === id);
    if (check === undefined) throw new Error(`no row ${id}`);
    const result = await check.run(e.ctx);
    expect(shapeIssues(result), `${id} shape`).toEqual([]);
    return result;
  };
  return { e, ecs, run, world };
}

describe("R9 on Fargate: the stack is complete and the cluster is ACTIVE", () => {
  it("is done, and reads no Kubernetes", async () => {
    const { e, run } = setup();
    const r = await run("R9");
    expect(r.status).toBe("done");
    expect(r.summary).toBe("Warden's network and the ECS cluster wardensec are ready.");
    expect(e.aws.calls.some((c) => c.service === "eks")).toBe(false);
  });

  it("asks for step A05e when there is no stack yet", async () => {
    const r = await setup({ runtime: null }).run("R9");
    expect(r.status).toBe("needs_you");
    expect(r.fix?.text).toBe("Run step A05e.");
  });

  it("waits while the stack is changing and refuses one that rolled back or failed", async () => {
    expect((await setup({ runtime: { status: "UPDATE_IN_PROGRESS" } }).run("R9")).status).toBe("waiting");
    for (const status of ["UPDATE_ROLLBACK_COMPLETE", "CREATE_FAILED", "ROLLBACK_IN_PROGRESS"]) {
      const r = await setup({ runtime: { status } }).run("R9");
      expect(r.status, status).toBe("problem");
      expect(r.summary).toContain(status);
    }
  });

  it("refuses a cluster ECS does not know and one that is not ACTIVE", async () => {
    const gone = await setup({ world: { cluster: null } }).run("R9");
    expect(gone.status).toBe("problem");
    expect(gone.summary).toContain("does not know a cluster by that name");
    const inactive = await setup({ world: { cluster: { name: "wardensec", status: "INACTIVE" } } }).run("R9");
    expect(inactive.status).toBe("problem");
    expect(inactive.summary).toBe(
      "The ECS cluster wardensec is INACTIVE, not ACTIVE, so it cannot run Warden's tasks.",
    );
  });

  it("is never done when ECS was not read", async () => {
    const without = setup({ noReader: true });
    const r = await without.run("R9");
    expect(r.status).toBe("waiting");
    expect(r.summary).toContain("did not read ECS from here");
    expect(without.e.aws.calls.some((c) => c.service === "eks")).toBe(false);
    const refused = await setup({ world: { failing: new Set(["describeCluster"]) } }).run("R9");
    expect(refused.status).toBe("waiting");
    expect(refused.summary).toContain("your session may not read ECS");
  });
});

describe("R11 on Fargate: every service steady, on the stack's version and the release's image", () => {
  it("is done when each service runs its count on the stack's revision, from this release's image", async () => {
    const { e, run } = setup();
    const r = await run("R11");
    expect(r.status, r.summary).toBe("done");
    expect(r.summary).toBe(
      "All 4 Warden services are running at the counts this install needs, from the stack's own versions, and the console is healthy.",
    );
    expect(r.evidence).toContainEqual({ label: "wardensec-console", value: "2 of 2 running, revision 3" });
    expect(r.evidence).toContainEqual({ label: "Image", value: "All running tasks use release 1.2.3's image." });
    expect(e.aws.calls.some((c) => c.service === "eks")).toBe(false);
  });

  it("asks for the right step before the tasks exist", async () => {
    expect((await setup({ runtime: null }).run("R11")).fix?.text).toBe("Run step A05e, then step A11e.");
    const off = await setup({ runtime: { parameters: { Workload: "off" } } }).run("R11");
    expect(off.status).toBe("needs_you");
    expect(off.fix?.text).toBe("Run step A11e. It registers the tasks and starts them.");
  });

  it("waits while the stack changes and refuses one that did not finish", async () => {
    expect((await setup({ runtime: { status: "UPDATE_IN_PROGRESS" } }).run("R11")).status).toBe("waiting");
    expect((await setup({ runtime: { status: "UPDATE_ROLLBACK_COMPLETE" } }).run("R11")).status).toBe("problem");
  });

  it("refuses a service that is missing or not active", async () => {
    const services = ECS_SERVICES.filter((s) => s !== "wardensec-egress").map((s) => service(s));
    const missing = await setup({ world: { services } }).run("R11");
    expect(missing.status).toBe("problem");
    expect(missing.summary).toBe(
      "The stack says it made the service wardensec-egress, but cluster wardensec has none by that name.",
    );
    const draining = await setup({
      world: {
        services: ECS_SERVICES.map((s) => (s === "wardensec-lane" ? service(s, { status: "DRAINING" }) : service(s))),
      },
    }).run("R11");
    expect(draining.summary).toBe("The service wardensec-lane is DRAINING, not ACTIVE.");
  });

  it("refuses a service on a revision the stack did not make", async () => {
    const services = ECS_SERVICES.map((s) =>
      s === "wardensec-console" ? service(s, { taskDefinition: td(s, 4) }) : service(s),
    );
    const r = await setup({ world: { services } }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("wardensec-console is set to run revision 4, but the stack made revision 3");
    expect(r.fix?.text).toContain("Run step A11e again");
  });

  it("refuses a count that is not this install's size", async () => {
    const services = ECS_SERVICES.map((s) =>
      s === "wardensec-console" ? service(s, { desired: 0, running: 0 }) : service(s),
    );
    const r = await setup({ world: { services } }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.summary).toBe("wardensec-console is set to run 0 tasks, but this install's size needs 2.");
  });

  it("holds a small install to one console and one egress task", async () => {
    const small = ECS_SERVICES.map((s) => service(s, { desired: 1, running: 1 }));
    const world = {
      services: small,
      running: [task("wardensec-console"), task("wardensec-egress"), task("wardensec-lane"), task("wardensec-preview")],
    };
    const r = await setup({ world, runtime: { parameters: { FootprintSize: "small" } }, estate: smallTargets() }).run(
      "R11",
    );
    expect(r.status, r.summary).toBe("done");
  });

  it("refuses a roll-out ECS gave up on, with ECS's own latest message", async () => {
    const failed = service("wardensec-console", {
      deployments: [
        {
          status: "PRIMARY",
          rolloutState: "FAILED",
          rolloutReason: "tasks failed to start",
          taskDefinition: td("wardensec-console"),
          failed: 3,
        },
      ],
      events: [{ message: "service wardensec-console was unable to place a task" }],
    });
    const r = await setup({
      world: {
        services: [failed, service("wardensec-egress"), service("wardensec-lane"), service("wardensec-preview")],
      },
    }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.summary).toBe(
      "The new version of wardensec-console could not start, and ECS gave up on it: tasks failed to start.",
    );
    expect(r.fix?.text).toContain("service wardensec-console was unable to place a task");
    expect(r.fix?.copy).toBe(`aws ecs list-tasks --region ${REGION} --cluster wardensec --desired-status STOPPED`);
  });

  it("waits while a roll-out runs and while tasks are still starting", async () => {
    const rolling = service("wardensec-console", {
      deployments: [
        {
          status: "PRIMARY",
          rolloutState: "IN_PROGRESS",
          rolloutReason: null,
          taskDefinition: td("wardensec-console"),
          failed: 0,
        },
        {
          status: "ACTIVE",
          rolloutState: "COMPLETED",
          rolloutReason: null,
          taskDefinition: td("wardensec-console", 2),
          failed: 0,
        },
      ],
    });
    const a = await setup({
      world: {
        services: [rolling, service("wardensec-egress"), service("wardensec-lane"), service("wardensec-preview")],
      },
    }).run("R11");
    expect(a.status).toBe("waiting");
    expect(a.summary).toBe("wardensec-console is changing from one version to the next.");
    const starting = service("wardensec-egress", { running: 1, pending: 1 });
    const b = await setup({
      world: {
        services: [service("wardensec-console"), starting, service("wardensec-lane"), service("wardensec-preview")],
      },
    }).run("R11");
    expect(b.status).toBe("waiting");
    expect(b.summary).toBe("wardensec-egress has 1 of 2 tasks running.");
  });

  // A task whose role ECS will not hand out stays PENDING with no error for ever (the spike saw 27 minutes).
  it("times out a task that has waited to start, and says what to look at", async () => {
    const pending = task("wardensec-egress", { lastStatus: "PENDING", createdAt: minutesAgo(8), startedAt: null });
    const services = ECS_SERVICES.map((s) =>
      s === "wardensec-egress" ? service(s, { running: 1, pending: 1 }) : service(s),
    );
    const running = [
      ...healthy().running.filter((t) => t.taskDefinition !== td("wardensec-egress")),
      task("wardensec-egress"),
      pending,
    ];
    const r = await setup({ world: { services, running } }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.summary).toBe(
      `The wardensec-egress task ${pending.arn.split("/").pop()} has been waiting to start for 8 minutes, and ECS has reported no error.`,
    );
    expect(r.fix?.text).toContain("ECS could not give the task its role");
    expect(r.fix?.text).toContain("both trust statements");
    expect(r.fix?.copy).toContain(
      `aws ecs describe-tasks --region ${REGION} --cluster wardensec --tasks ${pending.arn.split("/").pop()}`,
    );
  });

  it("keeps waiting on a task that has been starting for less than the limit", async () => {
    const pending = task("wardensec-egress", { lastStatus: "PENDING", createdAt: minutesAgo(2), startedAt: null });
    const services = ECS_SERVICES.map((s) =>
      s === "wardensec-egress" ? service(s, { running: 1, pending: 1 }) : service(s),
    );
    const running = [
      ...healthy().running.filter((t) => t.taskDefinition !== td("wardensec-egress")),
      task("wardensec-egress"),
      pending,
    ];
    const r = await setup({ world: { services, running } }).run("R11");
    expect(r.status).toBe("waiting");
  });

  it("refuses a running task whose image is not this release's", async () => {
    const running = healthy().running.map((t, i) =>
      i === 0 ? { ...t, containers: [{ exitCode: null, reason: null, imageDigest: OTHER }] } : t,
    );
    const r = await setup({ world: { running } }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.evidence).toContainEqual({
      label: "Image",
      value: "The running tasks have not proved the signed image yet.",
    });
    expect(r.summary).toBe(
      `A wardensec-console task runs an image (${"9".repeat(8)}) that is not release 1.2.3, whose image is ${"1".repeat(8)}.`,
    );
  });

  it("waits when ECS has not yet reported a task's image, and never takes silence for a match", async () => {
    const running = healthy().running.map((t, i) =>
      i === 0 ? { ...t, containers: [{ exitCode: null, reason: null, imageDigest: null }] } : t,
    );
    const r = await setup({ world: { running } }).run("R11");
    expect(r.status).toBe("waiting");
    expect(r.summary).toBe(
      "ECS has not yet reported which image the wardensec-console tasks run, so they cannot be held to the release.",
    );
  });

  it("refuses a stack applied with an image that is not the release's", async () => {
    const r = await setup({ runtime: { parameters: { ImageDigest: OTHER } } }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("wardensec-ecs was applied with the image");
  });

  it("says the images were not compared when there is no release to hold them to, and waits when it cannot be read", async () => {
    const none = await setup({ release: null }).run("R11");
    expect(none.status).toBe("done");
    expect(none.evidence.find((x) => x.label === "Image")?.value).toContain("were not compared with a release here");
    const unread = await setup({ release: { unread: "the ledger: position 0 read was refused" } }).run("R11");
    expect(unread.status).toBe("waiting");
    expect(unread.summary).toContain("position 0 read was refused");
    const moved = await setup({ release: { ...RELEASE, index: OTHER, adopted: false } }).run("R11");
    expect(moved.status).toBe("done");
  });

  it("is held by the console's targets: sick ones are a problem, missing ones a wait", async () => {
    const sick = await setup({
      estate: targets([
        { ip: "10.0.40.12", state: "healthy" },
        { ip: "10.0.40.13", state: "unhealthy", reason: "Target.Timeout" },
      ]),
    }).run("R11");
    expect(sick.status).toBe("problem");
    const few = await setup({ estate: targets([{ ip: "10.0.40.12", state: "healthy" }]) }).run("R11");
    expect(few.status).toBe("waiting");
    const none = await setup({ estate: targets([]) }).run("R11");
    expect(none.status).toBe("waiting");
    expect(none.summary).toContain("Console");
  });

  it("is never done when ECS was not read", async () => {
    const without = await setup({ noReader: true }).run("R11");
    expect(without.status).toBe("waiting");
    expect(without.summary).toContain("did not read ECS from here");
    for (const failing of ["describeServices", "listTasks RUNNING", "listTasks STOPPED", "stackTaskDefinitions"]) {
      const r = await setup({ world: { failing: new Set([failing]) } }).run("R11");
      expect(r.status, failing).toBe("waiting");
      expect(r.summary, failing).toContain("your session may not read ECS");
    }
  });

  it("reports a restarting lane as problem (never done) even when runningCount === desiredCount", async () => {
    const loops = [1, 4, 8, 12].map((ago) =>
      stopped("wardensec-lane", ago, {
        stopCode: "EssentialContainerExited",
        stoppedReason: "Essential container in task exited",
        containers: [{ exitCode: 1, reason: "memory_ceiling", imageDigest: PLATFORM }],
      }),
    );
    const r = await setup({ world: { stopped: [...healthy().stopped, ...loops] } }).run("R11");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("wardensec-lane");
    expect(r.summary).toContain("restarting");
    expect(r.summary).toContain("4");
    expect(r.summary).toContain("memory_ceiling");
    expect(r.summary).toContain("/wardensec/ecs/lane");
  });
});

describe("R13 on Fargate: task faults from stopped tasks, and a schedule that starts nothing", () => {
  it("is done when a run finished and nothing stopped on an error", async () => {
    const { e, run } = setup();
    const r = await run("R13");
    expect(r.status, r.summary).toBe("done");
    expect(r.evidence).toContainEqual({
      label: "Tasks",
      value: "No task has stopped on an error, and the scan schedule is starting tasks.",
    });
    expect(e.aws.calls.some((c) => c.service === "eks")).toBe(false);
  });

  it("refuses a service task that stopped on an error, with the exit code and a command to read it", async () => {
    const dead = stopped("wardensec-console", 4, {
      containers: [{ exitCode: 1, reason: null, imageDigest: PLATFORM }],
    });
    const running = healthy().running.map((t) => ({ ...t, startedAt: minutesAgo(20) }));
    const r = await setup({ world: { stopped: [...healthy().stopped, dead], running } }).run("R13");
    expect(r.status).toBe("problem");
    expect(r.summary).toBe(
      `The wardensec-console task ${dead.arn.split("/").pop()} stopped on an error: a container exited with code 1.`,
    );
    expect(r.fix?.copy).toContain("aws ecs describe-tasks");
  });

  it("lets a service's fault go once a task of that family has started since", async () => {
    const dead = stopped("wardensec-console", 40, {
      containers: [{ exitCode: 137, reason: "OutOfMemoryError", imageDigest: PLATFORM }],
    });
    const r = await setup({ world: { stopped: [...healthy().stopped, dead] } }).run("R13");
    expect(r.status, r.summary).toBe("done");
  });

  it("never lets a restart-looping service pass just because a replacement task started", async () => {
    const loops = [2, 6, 10].map((ago) =>
      stopped("wardensec-lane", ago, {
        stopCode: "EssentialContainerExited",
        stoppedReason: "Essential container in task exited",
        containers: [{ exitCode: 1, reason: "memory_ceiling", imageDigest: PLATFORM }],
      }),
    );
    const running = healthy().running.map((t) =>
      t.taskDefinition === td("wardensec-lane") ? { ...t, startedAt: minutesAgo(1) } : t,
    );
    const r = await setup({ world: { stopped: [...healthy().stopped, ...loops], running } }).run("R13");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("wardensec-lane");
    expect(r.summary).toContain("restarting");
    expect(r.summary).toContain("3");
    expect(r.summary).toContain("memory_ceiling");
    expect(r.summary).toContain("/wardensec/ecs/lane");
  });

  it("reads an image pull that failed as a fault and points at the endpoints", async () => {
    const dead = stopped("wardensec-lane", 3, {
      stopCode: "TaskFailedToStart",
      stoppedReason: "CannotPullContainerError: pull image manifest has been retried 5 time(s): i/o timeout",
      containers: [{ exitCode: null, reason: null, imageDigest: null }],
    });
    const running = healthy().running.map((t) => ({ ...t, startedAt: minutesAgo(60) }));
    const r = await setup({ world: { stopped: [...healthy().stopped, dead], running } }).run("R13");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("CannotPullContainerError");
    expect(r.summary).toContain("ecr, S3, logs and secretsmanager endpoints");
  });

  it("is not moved by stops that ECS or a person asked for", async () => {
    const roll = stopped("wardensec-console", 3, {
      stopCode: "ServiceSchedulerInitiated",
      stoppedReason: "Scaling activity initiated by deployment ecs-svc/123",
      containers: [{ exitCode: 143, reason: null, imageDigest: PLATFORM }].map((c) => ({ ...c, exitCode: null })),
    });
    const r = await setup({ world: { stopped: [...healthy().stopped, roll] } }).run("R13");
    expect(r.status, r.summary).toBe("done");
  });

  it("refuses a scan that failed, until a later scan ends well", async () => {
    const bad = stopped("wardensec-scanner", 3, { containers: [{ exitCode: 2, reason: null, imageDigest: PLATFORM }] });
    const failing = await setup({ world: { stopped: [bad, stopped("wardensec-scanner", 8)] } }).run("R13");
    expect(failing.status).toBe("problem");
    expect(failing.summary).toContain("The wardensec-scanner task");
    const mended = await setup({
      world: {
        stopped: [stopped("wardensec-scanner", 2), stopped("wardensec-scanner", 8, { containers: bad.containers })],
      },
    }).run("R13");
    expect(mended.status).toBe("done");
  });

  it("times out a scan task that has waited to start", async () => {
    const pending = task("wardensec-scanner", { lastStatus: "PENDING", createdAt: minutesAgo(9), startedAt: null });
    const r = await setup({ world: { running: [...healthy().running, pending] } }).run("R13");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("has been waiting to start for 9 minutes");
  });

  // A scheduled run whose task role ECS refuses leaves no task and no trace; the only sign is that nothing starts.
  it("notices a schedule that has started no scan task, and says what to look at", async () => {
    const r = await setup({ world: { stopped: [] }, runtime: { settledMinutesAgo: 40 } }).run("R13");
    expect(r.status).toBe("problem");
    expect(r.summary).toBe(
      "The schedule should start a scan task every 5 minutes, but none has started in the last 40 minutes (the stack finished 40 minutes ago).",
    );
    expect(r.fix?.text).toContain("leaves no task and no error behind");
    expect(r.fix?.copy).toBe(
      `aws scheduler get-schedule --region ${REGION} --group-name wardensec-ecs --name wardensec-scanner --query '[State,Target.RoleArn]'`,
    );
  });

  it("notices a schedule that stopped after it had run, even with an earlier run on record", async () => {
    const r = await setup({ world: { stopped: [stopped("wardensec-scanner", 21)] } }).run("R13");
    expect(r.status).toBe("problem");
    expect(r.summary).toContain("none has started in the last 22 minutes");
  });

  it("gives the schedule three periods before calling it silent", async () => {
    const fresh = await setup({ world: { stopped: [] }, runtime: { settledMinutesAgo: 12 } }).run("R13");
    expect(fresh.status, fresh.summary).toBe("done");
    const recent = await setup({ world: { stopped: [stopped("wardensec-scanner", 10)] } }).run("R13");
    expect(recent.status, recent.summary).toBe("done");
  });

  it("waits when the always-on reader is not running", async () => {
    const running = healthy().running.filter((t) => t.taskDefinition !== td("wardensec-lane"));
    const r = await setup({ world: { running } }).run("R13");
    expect(r.status).toBe("waiting");
    expect(r.summary).toBe("The always-on event reader is not running.");
  });

  it("says the tasks were not read, and still settles on the run itself, when ECS cannot be read", async () => {
    for (const s of [setup({ noReader: true }), setup({ world: { failing: new Set(["listTasks STOPPED"]) } })]) {
      const r = await s.run("R13");
      expect(r.status).toBe("done");
      const tasks = r.evidence.find((x) => x.label === "Tasks");
      expect(tasks?.value).toContain("does not claim anything");
    }
  });

  it("waits for the first run without any Kubernetes command", async () => {
    const r = await setup({ estate: { metrics: { ran: [] } } }).run("R13");
    expect(r.status).toBe("waiting");
    expect(r.fix?.copy).toBeUndefined();
    expect(r.fix?.text).toContain("every 5 minutes");
  });
});

describe("the rows stay Kubernetes' on a Kubernetes install", () => {
  it("reads EKS for R9 and never the ECS reader", async () => {
    const e = estate();
    const ecs = reader(healthy());
    const check = rowChecks({ ...e.deps, ecs }).find((c) => c.id === "R9");
    await check?.run(e.ctx);
    expect(e.aws.calls.some((c) => c.service === "eks")).toBe(true);
    expect(ecs.calls).toEqual([]);
  });
});

// The default estate's two console targets, replaced.
function targets(list: readonly { ip: string; state: string; reason?: string }[]): EstateOptions {
  return {
    routes: {
      "elasticloadbalancing:DescribeTargetHealth": (input) => ({
        TargetHealthDescriptions: String(input.TargetGroupArn).includes("-con/")
          ? list.map((t) => ({
              Target: { Id: t.ip, Port: 8080 },
              TargetHealth: { State: t.state, ...(t.reason === undefined ? {} : { Reason: t.reason }) },
            }))
          : [
              {
                Target: { Id: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-signer:live` },
                TargetHealth: { State: "healthy" },
              },
            ],
      }),
    },
  };
}

function smallTargets(): EstateOptions {
  return targets([{ ip: "10.0.40.12", state: "healthy" }]);
}
