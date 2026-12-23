import { describe, expect, it } from "vitest";
import { readEvent } from "../../stop-fn.js";
import { HUB, policyFor, RUN, STOP, signedDeploy, WINDOW } from "./__fixtures__/deploy-order.js";
import { FakeAws } from "./__fixtures__/fake-aws.js";
import {
  armWindow,
  deadManSchedule,
  deadManScheduleName,
  openRunSession,
  ProofArmError,
  windowArmed,
  windowSchedule,
  windowScheduleName,
} from "./arm.js";

const d = signedDeploy();
const world = () => new FakeAws({ hub: HUB, run: RUN, policy: policyFor(d) });

describe("arm_window: the window's one-shot stop", () => {
  it("is one Scheduler one-shot at the window's end, invoking Proof-Stop with the run id, deleted once fired", () => {
    expect(windowSchedule(d)).toEqual({
      Name: `wardensec-proof-${RUN}-window`,
      ScheduleExpression: `at(${WINDOW.end.slice(0, -1)})`,
      ScheduleExpressionTimezone: "UTC",
      FlexibleTimeWindow: { Mode: "OFF" },
      ActionAfterCompletion: "DELETE",
      State: "ENABLED",
      Target: {
        Arn: STOP.functionArn,
        RoleArn: STOP.roleArn,
        Input: JSON.stringify({ run: RUN, by: "window", reason: "the window closed" }),
        RetryPolicy: { MaximumEventAgeInSeconds: 86_400, MaximumRetryAttempts: 185 },
      },
    });
    expect(windowScheduleName(RUN).length).toBeLessThanOrEqual(64);
  });

  it("hands Proof-Stop an event it takes: the run, stopped by the window", () => {
    expect(readEvent(JSON.parse(windowSchedule(d).Target.Input))).toEqual({
      stop: { run: RUN, by: "window", reason: "the window closed" },
    });
  });

  it("refuses a stop target outside the hub, outside its Region, or a role outside the proof path", () => {
    const bad = [
      { ...STOP, functionArn: STOP.functionArn.replace(HUB, "999999999999") },
      { ...STOP, functionArn: STOP.functionArn.replace("us-east-1", "eu-west-1") },
      { ...STOP, roleArn: `arn:aws:iam::${HUB}:role/OrgAdmin` },
      { ...STOP, roleArn: STOP.roleArn.replace(HUB, "999999999999") },
    ];
    for (const stop of bad) expect(() => windowSchedule({ ...d, stop })).toThrow(ProofArmError);
  });

  it("is created as the run session, once; a second arm finds it armed and makes nothing", async () => {
    const aws = world();
    const { io } = await openRunSession(aws, d.arena);
    expect(aws.assumes).toHaveLength(1);
    expect(aws.assumes[0]).toMatchObject({ sourceIdentity: `wdr-${RUN}`, policy: policyFor(d) });
    expect(await windowArmed(io, d)).toBe(false);
    expect(await armWindow(io, d)).toBe("armed");
    expect(await windowArmed(io, d)).toBe(true);
    expect(await armWindow(io, d)).toBe("already");
    expect(aws.calls.filter((c) => c === "scheduler.create")).toHaveLength(2);
    expect([...aws.schedules.keys()]).toEqual([windowScheduleName(RUN), deadManScheduleName(RUN)]);
  });

  it("arms the dead man's own schedule beside it: Proof-Stop checks the run every five minutes until after the window", () => {
    expect(deadManSchedule(d)).toEqual({
      Name: `wardensec-proof-${RUN}-deadman`,
      ScheduleExpression: "rate(5 minutes)",
      ScheduleExpressionTimezone: "UTC",
      EndDate: "2026-11-02T16:00:00Z",
      FlexibleTimeWindow: { Mode: "OFF" },
      ActionAfterCompletion: "DELETE",
      State: "ENABLED",
      Target: {
        Arn: STOP.functionArn,
        RoleArn: STOP.roleArn,
        Input: JSON.stringify({ check: "dead-man", run: RUN }),
        RetryPolicy: { MaximumEventAgeInSeconds: 86_400, MaximumRetryAttempts: 185 },
      },
    });
    expect(WINDOW.end).toBe("2026-11-02T15:00:00Z");
    expect(deadManScheduleName(RUN).length).toBeLessThanOrEqual(64);
    expect(readEvent(JSON.parse(deadManSchedule(d).Target.Input))).toEqual({ check: { run: RUN } });
  });

  it("reads the run unarmed while the dead man's schedule is missing or not this run's", async () => {
    const aws = world();
    const { io } = await openRunSession(aws, d.arena);
    await armWindow(io, d);
    const dm = deadManSchedule(d);
    aws.schedules.set(dm.Name, { ...dm, EndDate: "2026-11-03T15:00:00Z" });
    expect(await windowArmed(io, d)).toBe(false);
    await expect(armWindow(io, d)).rejects.toThrow(/never overwritten/);
    aws.schedules.delete(dm.Name);
    expect(await windowArmed(io, d)).toBe(false);
    expect(await armWindow(io, d)).toBe("armed");
    expect(await windowArmed(io, d)).toBe(true);
  });

  it("never overwrites a schedule by the run's name that is not this run's stop", async () => {
    const aws = world();
    const { io } = await openRunSession(aws, d.arena);
    const other = windowSchedule(d);
    aws.schedules.set(other.Name, {
      ...other,
      Target: { ...other.Target, Arn: STOP.functionArn.replace("stop", "x") },
    });
    await expect(armWindow(io, d)).rejects.toThrow(/never overwritten/);
    expect(await windowArmed(io, d)).toBe(false);
    expect(aws.calls).not.toContain("scheduler.create");
  });

  it("opens no session when R1's assume is not the run's, and makes nothing", async () => {
    const aws = new FakeAws({ hub: HUB, run: RUN, policy: "{}" });
    await expect(openRunSession(aws, d.arena)).rejects.toThrow(/session policy/);
    expect(aws.writes()).toEqual([]);
  });
});
