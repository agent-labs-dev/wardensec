import { restJsonClient, restPath } from "../restjson.js";
import { int, opt, req, str, struct, time } from "../shape.js";
import { ARN, checkPattern, clientOptions, type ServiceOptions } from "./service.js";

// EventBridge Scheduler (REST-JSON): GetSchedule, the one read the reader role's `Plane` statement allows, for the
// forward beat's schedule and the updater's.

const NAME = /^[0-9A-Za-z_.-]{1,64}$/;
const STATE = /^(ENABLED|DISABLED)$/;
const WORD = /^[A-Z_]{1,32}$/;

export interface Schedule {
  readonly arn: string;
  readonly name: string;
  readonly groupName: string;
  readonly state: "ENABLED" | "DISABLED";
  readonly scheduleExpression: string;
  readonly scheduleExpressionTimezone: string | null;
  readonly startDate: Date | null;
  readonly endDate: Date | null;
  readonly kmsKeyArn: string | null;
  readonly flexibleTimeWindow: { readonly mode: string; readonly maximumWindowInMinutes: number | null };
  readonly target: {
    readonly arn: string;
    readonly roleArn: string;
    readonly input: string | null;
    readonly deadLetterArn: string | null;
  };
  readonly actionAfterCompletion: string | null;
  readonly creationDate: Date | null;
  readonly lastModificationDate: Date | null;
}

export interface SchedulerClient {
  // `groupName` null is the default group.
  getSchedule(name: string, groupName: string | null): Promise<Schedule>;
}

const Arn = str({ pattern: ARN });

export function schedulerClient(opts: ServiceOptions): SchedulerClient {
  const client = restJsonClient(clientOptions("scheduler", opts));
  return {
    async getSchedule(name, groupName) {
      const path = restPath("/schedules/{Name}", { Name: checkPattern(name, NAME, "schedule name") });
      const query: Array<readonly [string, string]> =
        groupName === null ? [] : [["groupName", checkPattern(groupName, NAME, "schedule group")]];
      const r = await client.call(
        "GetSchedule",
        { method: "GET", path, query },
        struct({
          Arn: req(Arn),
          Name: req(str({ pattern: NAME })),
          GroupName: req(str({ pattern: NAME })),
          State: req(str({ pattern: STATE })),
          ScheduleExpression: req(str({ maxLength: 256 })),
          ScheduleExpressionTimezone: opt(str({ maxLength: 50 })),
          StartDate: opt(time()),
          EndDate: opt(time()),
          KmsKeyArn: opt(Arn),
          FlexibleTimeWindow: req(
            struct({ Mode: req(str({ pattern: /^(OFF|FLEXIBLE)$/ })), MaximumWindowInMinutes: opt(int()) }),
          ),
          Target: req(
            struct({
              Arn: req(Arn),
              RoleArn: req(Arn),
              Input: opt(str({ maxLength: 8192 })),
              DeadLetterConfig: opt(struct({ Arn: opt(Arn) })),
            }),
          ),
          ActionAfterCompletion: opt(str({ pattern: WORD })),
          CreationDate: opt(time()),
          LastModificationDate: opt(time()),
        }),
      );
      const v = r.value;
      return {
        arn: v.Arn,
        name: v.Name,
        groupName: v.GroupName,
        state: v.State as "ENABLED" | "DISABLED",
        scheduleExpression: v.ScheduleExpression,
        scheduleExpressionTimezone: v.ScheduleExpressionTimezone,
        startDate: v.StartDate,
        endDate: v.EndDate,
        kmsKeyArn: v.KmsKeyArn,
        flexibleTimeWindow: {
          mode: v.FlexibleTimeWindow.Mode,
          maximumWindowInMinutes: v.FlexibleTimeWindow.MaximumWindowInMinutes,
        },
        target: {
          arn: v.Target.Arn,
          roleArn: v.Target.RoleArn,
          input: v.Target.Input,
          deadLetterArn: v.Target.DeadLetterConfig?.Arn ?? null,
        },
        actionAfterCompletion: v.ActionAfterCompletion,
        creationDate: v.CreationDate,
        lastModificationDate: v.LastModificationDate,
      };
    },
  };
}
