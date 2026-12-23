import { describe, expect, it } from "vitest";
import {
  type EcsReadiness,
  type EcsTaskFacts,
  familyOf,
  PENDING_LIMIT_MS,
  readTasks,
  revisionOf,
  stackPhase,
  stopFault,
  stuckTasks,
  TASK_PAGES,
} from "./ecs-ready.js";

// The facts the three ECS rows turn on, apart from the rows.

const NOW = new Date("2026-11-19T12:00:00Z");
const TD = (family: string): string => `arn:aws:ecs:eu-west-1:111122223333:task-definition/${family}:5`;
let n = 0;
const arn = (): string => `arn:aws:ecs:eu-west-1:111122223333:task/wardensec/${(++n).toString(16).padStart(32, "0")}`;

function task(family: string, over: Partial<EcsTaskFacts> = {}): EcsTaskFacts {
  return {
    arn: arn(),
    taskDefinition: TD(family),
    lastStatus: "STOPPED",
    createdAt: NOW,
    startedAt: NOW,
    stoppedAt: NOW,
    stoppedReason: null,
    stopCode: null,
    containers: [{ exitCode: 0, reason: null, imageDigest: null }],
    ...over,
  };
}

describe("names", () => {
  it("reads the family and the revision out of a task definition ARN", () => {
    expect(familyOf(TD("wardensec-console"))).toBe("wardensec-console");
    expect(familyOf("wardensec-lane:3")).toBe("wardensec-lane");
    expect(revisionOf(TD("wardensec-console"))).toBe("revision 5");
    expect(revisionOf("wardensec-console")).toBe("an unknown revision");
  });
});

describe("a stack's phase", () => {
  it("is ready only when complete, building while it changes, and broken after a rollback or a failure", () => {
    expect(stackPhase("CREATE_COMPLETE")).toBe("ready");
    expect(stackPhase("UPDATE_COMPLETE")).toBe("ready");
    expect(stackPhase("UPDATE_IN_PROGRESS")).toBe("building");
    expect(stackPhase("UPDATE_COMPLETE_CLEANUP_IN_PROGRESS")).toBe("building");
    for (const s of [
      "UPDATE_ROLLBACK_COMPLETE",
      "UPDATE_ROLLBACK_IN_PROGRESS",
      "ROLLBACK_COMPLETE",
      "CREATE_FAILED",
      "DELETE_IN_PROGRESS_X_FAILED",
    ]) {
      expect(stackPhase(s), s).toBe("broken");
    }
  });
});

describe("a task that never started", () => {
  const pending = (ageMs: number, status = "PENDING") =>
    task("wardensec-egress", {
      lastStatus: status,
      createdAt: new Date(NOW.getTime() - ageMs),
      startedAt: null,
      stoppedAt: null,
    });

  it("is stuck only after the limit, and only while it is meant to be starting", () => {
    expect(stuckTasks([pending(PENDING_LIMIT_MS)], NOW)).toEqual([]);
    expect(stuckTasks([pending(PENDING_LIMIT_MS + 1)], NOW)).toHaveLength(1);
    expect(stuckTasks([pending(PENDING_LIMIT_MS * 2, "PROVISIONING")], NOW)).toHaveLength(1);
    expect(stuckTasks([pending(PENDING_LIMIT_MS * 2, "ACTIVATING")], NOW)).toHaveLength(1);
    expect(stuckTasks([pending(PENDING_LIMIT_MS * 2, "RUNNING")], NOW)).toEqual([]);
    expect(stuckTasks([task("wardensec-egress", { lastStatus: "PENDING", createdAt: null })], NOW)).toEqual([]);
  });

  it("is listed oldest first", () => {
    const a = pending(PENDING_LIMIT_MS * 2);
    const b = pending(PENDING_LIMIT_MS * 4);
    expect(stuckTasks([a, b], NOW)).toEqual([b, a]);
  });
});

describe("a stopped task's fault", () => {
  const exit = (code: number | null, reason: string | null = null) => [{ exitCode: code, reason, imageDigest: null }];

  it("is an error exit of any task", () => {
    for (const family of ["wardensec-console", "wardensec-scanner"]) {
      const f = stopFault(task(family, { containers: exit(1, "oom") }));
      expect(f?.detail, family).toBe("a container exited with code 1 (oom)");
    }
  });

  it("is any exit of a service's essential container, and none of a scan's that ended well", () => {
    expect(stopFault(task("wardensec-lane", { stopCode: "EssentialContainerExited" }))?.detail).toBe(
      "a container exited with code 0",
    );
    expect(stopFault(task("wardensec-scanner", { stopCode: "EssentialContainerExited" }))).toBeNull();
  });

  it("is a task ECS could not start, with the endpoint hint for a pull or a secret", () => {
    const f = stopFault(
      task("wardensec-console", {
        stopCode: "TaskFailedToStart",
        stoppedReason: "ResourceInitializationError: unable to pull secrets",
        containers: exit(null),
      }),
    );
    expect(f?.detail).toContain("ECS could not start it: ResourceInitializationError");
    expect(f?.detail).toContain("check the VPC's ecr, S3, logs and secretsmanager endpoints");
    const health = stopFault(
      task("wardensec-console", {
        stoppedReason: "Task failed ELB health checks in (target-group x)",
        containers: exit(null),
      }),
    );
    expect(health?.detail).toBe("Task failed ELB health checks in (target-group x)");
  });

  it("is not a stop that ECS or a person asked for", () => {
    for (const stopCode of ["ServiceSchedulerInitiated", "UserInitiated", "SpotInterruption", "TerminationNotice"]) {
      expect(stopFault(task("wardensec-console", { stopCode, containers: exit(null) })), stopCode).toBeNull();
    }
  });
});

describe("reading the tasks", () => {
  function listing(pages: readonly (readonly EcsTaskFacts[])[]): EcsReadiness & { described: number[] } {
    const described: number[] = [];
    const never = (): never => {
      throw new Error("not asked");
    };
    return {
      described,
      listTasks: (_c, token) => {
        const i = token === null ? 0 : Number(token);
        return Promise.resolve({
          items: (pages[i] ?? []).map((t) => t.arn),
          next: i + 1 < pages.length ? String(i + 1) : null,
        });
      },
      describeTasks: (_c, arns) => {
        described.push(arns.length);
        return Promise.resolve(pages.flat().filter((t) => arns.includes(t.arn)));
      },
      describeCluster: never,
      describeServices: never,
      stackTaskDefinitions: never,
    };
  }

  it("reads every page, describes at most 100 at a time and answers the newest first", async () => {
    const all = Array.from({ length: 150 }, (_, i) =>
      task("wardensec-console", { createdAt: new Date(NOW.getTime() + i * 1000) }),
    );
    const reads = listing([all.slice(0, 100), all.slice(100)]);
    const got = await readTasks(reads, "wardensec", { desired: "STOPPED" });
    expect(got).toHaveLength(150);
    expect(reads.described).toEqual([100, 50]);
    expect(got[0]?.createdAt?.getTime()).toBeGreaterThan(got[149]?.createdAt?.getTime() ?? 0);
  });

  it("refuses to answer from a listing it could not finish", async () => {
    const pages = Array.from({ length: TASK_PAGES + 1 }, () => [task("wardensec-console")]);
    await expect(readTasks(listing(pages), "wardensec", { desired: "STOPPED" })).rejects.toThrow(/more tasks than/);
  });
});
