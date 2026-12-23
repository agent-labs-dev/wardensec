import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { schedulerClient } from "./scheduler.js";

// EventBridge Scheduler (`Plane`): GetSchedule. The SDK's Scheduler client is not in this tree, so the recording was
// written by hand from Scheduler's published REST-JSON protocol (GET /schedules/{Name}, groupName as a query member, no
// body) and is held by awslite alone.

const NAME = "wardensec-forward-beat";
const sched = (t: Transport) => schedulerClient(serviceOptions(t));

const ANSWER = {
  Arn: `arn:aws:scheduler:eu-west-1:111122223333:schedule/default/${NAME}`,
  Name: NAME,
  GroupName: "default",
  State: "ENABLED",
  ScheduleExpression: "rate(1 hour)",
  FlexibleTimeWindow: { Mode: "OFF" },
  Target: {
    Arn: "arn:aws:scheduler:::aws-sdk:ssm:putParameter",
    RoleArn: "arn:aws:iam::111122223333:role/Wardensec-ForwardBeat",
    Input: '{"Name":"/wardensec/forward-beat","Value":"<aws.scheduler.execution-id>","Overwrite":true}',
  },
  CreationDate: 1790000000,
  LastModificationDate: 1790000100,
};

describe("Scheduler request bytes equal the recorded examples (written from Scheduler's published REST-JSON protocol)", async () => {
  await holdRequests(new URL("./__fixtures__/scheduler.requests.json", import.meta.url), [
    {
      name: "GetSchedule in the default group",
      sdk: null,
      awslite: () => awsliteRequest((t) => sched(t).getSchedule(NAME, null)),
    },
    {
      name: "GetSchedule in a named group",
      sdk: null,
      awslite: () => awsliteRequest((t) => sched(t).getSchedule(NAME, "wardensec")),
    },
  ]);
});

describe("GetSchedule", () => {
  it("reads the state, expression, target and its role; the input is data", async () => {
    const fake = new Fake(() => jsonAnswer(ANSWER, 200, "application/json"));
    const s = await sched(fake.transport).getSchedule(NAME, null);
    expect(s).toMatchObject({
      name: NAME,
      groupName: "default",
      state: "ENABLED",
      scheduleExpression: "rate(1 hour)",
      scheduleExpressionTimezone: null,
      flexibleTimeWindow: { mode: "OFF", maximumWindowInMinutes: null },
      target: { roleArn: ANSWER.Target.RoleArn, input: ANSWER.Target.Input, deadLetterArn: null },
      creationDate: new Date(1790000000 * 1000),
    });
    expect(fake.requests[0]?.host).toBe("scheduler.eu-west-1.amazonaws.com");
  });

  it("a state that is not ENABLED or DISABLED, or a missing target, is malformed", async () => {
    for (const bad of [
      { ...ANSWER, State: "PAUSED" },
      { ...ANSWER, Target: undefined },
    ]) {
      const e = await rejection(
        sched(new Fake(() => jsonAnswer(bad, 200, "application/json")).transport).getSchedule(NAME, null),
      );
      expect(e).toMatchObject({ kind: "malformed", operation: "GetSchedule" });
    }
  });

  it("refuses a malformed name or group before any request", async () => {
    const fake = new Fake(() => jsonAnswer(ANSWER, 200, "application/json"));
    for (const p of [
      sched(fake.transport).getSchedule("a/b", null),
      sched(fake.transport).getSchedule("..", null),
      sched(fake.transport).getSchedule(NAME, ""),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});
