import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, normalise, parseTemplate } from "./cfn.js";
import { type EventPattern, type InputTransformer, matchesEvent, renderInput } from "./event-match.js";
import { envelope } from "./forward-pattern.js";

// The two hub rules that stand in, on ECS hosting, for the admission, namespace and audit alarms of a cluster: one pages
// on a change to Warden's tasks, services and task definitions by anybody but the install service and the scan
// schedule, the other on a use of the ECS execution roles outside Warden's own task definitions and cluster. Each is
// run over CloudTrail records shaped as AWS documents ECS's calls (request members in lower camel case):
// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html

const DIR = join(import.meta.dirname, "..", "infra", "cloudformation");
const read = (f: string): CfnObject => parseTemplate(readFileSync(join(DIR, f), "utf8"));
const HUB_T = read("wardensec-hub.yaml");
const ECS_T = read("wardensec-ecs.yaml");

const P = "aws";
const ACCOUNT = "111122223333";
const OTHER = "444455556666";
const REGION = "eu-central-1";
const PAGER = `arn:${P}:sns:${REGION}:${ACCOUNT}:wardensec-pager`;
const DEPLOY = `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const CLUSTER_ARN = `arn:${P}:ecs:${REGION}:${ACCOUNT}:cluster/wardensec`;

type Rule = { readonly condition: unknown; readonly props: CfnObject };
function ruleOf(id: string, conditions: Record<string, boolean> = { IsEcs: true }): Rule {
  const r = (HUB_T.Resources as Record<string, CfnObject>)[id];
  if (r === undefined) throw new Error(`no resource ${id}`);
  return {
    condition: r.Condition,
    props: normalise(r.Properties as CfnValue, {
      pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
      refs: { DeployRoleArn: DEPLOY, DeployRoleSuffix: "", PagerTopic: PAGER },
      getAtts: {},
      conditions,
    }) as CfnObject,
  };
}
const CHANGE = ruleOf("EcsChangeWatcherRule");
const ROLES = ruleOf("EcsRoleUseWatcherRule");
const SCHEDULES = ruleOf("EcsScheduleWatcherRule");
const OVERRIDES = ruleOf("EcsOverrideWatcherRule");
const patternOf = (r: Rule): EventPattern => r.props.EventPattern as EventPattern;

// ---- CloudTrail records ----

type Who = Record<string, unknown>;
const assumed = (role: string, account = ACCOUNT): Who => ({
  type: "AssumedRole",
  principalId: "AROAEXAMPLE:session",
  arn: `arn:${P}:sts::${account}:assumed-role/${role}/session`,
  accountId: account,
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROAEXAMPLE",
      arn: `arn:${P}:iam::${account}:role/${role}`,
      accountId: account,
      userName: role,
    },
    attributes: { creationDate: "2026-11-19T00:00:00Z", mfaAuthenticated: "false" },
  },
});
const user = (name: string): Who => ({
  type: "IAMUser",
  principalId: "AIDAEXAMPLE",
  arn: `arn:${P}:iam::${ACCOUNT}:user/${name}`,
  accountId: ACCOUNT,
  userName: name,
});
const ROOT: Who = { type: "Root", principalId: ACCOUNT, arn: `arn:${P}:iam::${ACCOUNT}:root`, accountId: ACCOUNT };
const DEPLOYER = assumed("Wardensec-Deploy");
const SCHEDULE = assumed("Wardensec-Ecs-Schedule");
const ADMIN = assumed("Admin");
const ECS_SCHEDULER: Who = { type: "AWSService", invokedBy: "ecs.amazonaws.com" };
const OTHER_SERVICE: Who = { type: "AWSService", invokedBy: "events.amazonaws.com" };

type Ev = Record<string, unknown> & { detail: Record<string, unknown> };
const ecs = (eventName: string, requestParameters: Record<string, unknown>, who: Who): Ev =>
  envelope({
    eventVersion: "1.09",
    userIdentity: who,
    eventTime: "2026-11-19T00:00:00Z",
    eventSource: "ecs.amazonaws.com",
    eventName,
    awsRegion: REGION,
    sourceIPAddress: "192.0.2.10",
    userAgent: "aws-cli/2.15.33",
    requestParameters,
    responseElements: null,
    readOnly: false,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    eventCategory: "Management",
  }) as Ev;

const hits = (rule: Rule, e: Ev): boolean => matchesEvent(patternOf(rule), e);
const pageText = (rule: Rule, e: Ev): string => {
  const targets = rule.props.Targets as CfnObject[];
  expect(targets).toHaveLength(1);
  expect(targets[0]?.Arn).toBe(PAGER);
  return renderInput(targets[0]?.InputTransformer as unknown as InputTransformer, e);
};

const WHOM_IT_PAGES: [string, Who][] = [
  ["an IAM user", user("alice")],
  ["the root user", ROOT],
  ["an administrator's role", ADMIN],
  ["another account's role of the same name", assumed("Wardensec-Deploy", OTHER)],
  ["a look-alike role", assumed("Wardensec-Deploy-2")],
  ["another AWS service", OTHER_SERVICE],
];
const WHOM_IT_LETS_BY: [string, Who][] = [
  ["the deploy role (CloudFormation's service role)", DEPLOYER],
  ["the scan schedule's role", SCHEDULE],
  ["ECS's own service scheduler", ECS_SCHEDULER],
];

const WARDEN_FAMILIES = [
  "wardensec-scanner",
  "wardensec-preview",
  "wardensec-lane",
  "wardensec-console",
  "wardensec-egress",
];
const taskDefArn = (family: string, revision = 7) =>
  `arn:${P}:ecs:${REGION}:${ACCOUNT}:task-definition/${family}:${revision}`;
const serviceArn = (name: string, cluster = "wardensec") =>
  `arn:${P}:ecs:${REGION}:${ACCOUNT}:service/${cluster}/${name}`;
const taskArn = (cluster = "wardensec", id = "0123456789abcdef") =>
  `arn:${P}:ecs:${REGION}:${ACCOUNT}:task/${cluster}/${id}`;

describe("the ECS rules follow the stack they watch", () => {
  const resources = ECS_T.Resources as Record<string, CfnObject>;
  const families = Object.values(resources)
    .filter((r) => r.Type === "AWS::ECS::TaskDefinition")
    .map((r) => (r.Properties as CfnObject).Family);
  const named = (type: string, key: string) =>
    Object.values(resources)
      .filter((r) => r.Type === type)
      .map((r) => (r.Properties as CfnObject)[key]);

  it("exist on ECS hosting only", () => {
    for (const id of [
      "EcsChangeWatcherRule",
      "EcsRoleUseWatcherRule",
      "EcsScheduleWatcherRule",
      "EcsOverrideWatcherRule",
    ]) {
      expect((HUB_T.Resources as Record<string, CfnObject>)[id]?.Condition, id).toBe("IsEcs");
    }
    expect((HUB_T.Conditions as Record<string, CfnValue>).IsEcs).toEqual({ "Fn::Equals": [{ Ref: "Hosting" }, "ecs"] });
  });

  it("name the cluster, every task definition family and the roles the ECS stack makes", () => {
    expect(named("AWS::ECS::Cluster", "ClusterName")).toEqual(["wardensec"]);
    expect([...families].sort()).toEqual([...WARDEN_FAMILIES].sort());
    for (const f of families) expect(String(f).startsWith("wardensec-"), String(f)).toBe(true);
    const roles = named("AWS::IAM::Role", "RoleName");
    for (const r of [
      "Wardensec-Ecs-Exec",
      "Wardensec-Ecs-Exec-Scanner",
      "Wardensec-Ecs-Exec-Worker",
      "Wardensec-Ecs-Schedule",
    ])
      expect(roles, r).toContain(r);
  });

  it("send a page to the hub's pager only, with one transformer each", () => {
    for (const rule of [CHANGE, ROLES, SCHEDULES, OVERRIDES]) {
      expect(rule.props.State).toBe("ENABLED");
      expect(rule.props.EventBusName).toBeUndefined();
      const [target, ...rest] = rule.props.Targets as CfnObject[];
      expect(rest).toEqual([]);
      expect(target?.Arn).toBe(PAGER);
      expect(target?.InputTransformer).toBeDefined();
    }
    expect(CHANGE.props.Name).toBe("wardensec-watch-ecs");
    expect(ROLES.props.Name).toBe("wardensec-watch-ecs-roles");
    expect(SCHEDULES.props.Name).toBe("wardensec-watch-ecs-schedule");
    expect(OVERRIDES.props.Name).toBe("wardensec-watch-ecs-overrides");
  });
});

describe("wardensec-watch-ecs pages on a change to Warden's ECS runtime by anybody but the install service and the schedule", () => {
  const SERVICE_CALLS = ["CreateService", "UpdateService", "DeleteService"] as const;
  const TASK_CALLS = ["RunTask", "StartTask", "StopTask", "ExecuteCommand"] as const;

  it("pages on each service and task call in the cluster wardensec, however the cluster is spelled, for every other caller", () => {
    for (const [who, caller] of WHOM_IT_PAGES) {
      for (const call of [...SERVICE_CALLS, ...TASK_CALLS]) {
        for (const cluster of ["wardensec", CLUSTER_ARN]) {
          expect(
            hits(CHANGE, ecs(call, { cluster, service: "wardensec-console", task: "t" }, caller)),
            `${who} ${call} ${cluster}`,
          ).toBe(true);
        }
      }
    }
  });

  it("is silent for the deploy role, the scan schedule and ECS's own scheduler", () => {
    for (const [who, caller] of WHOM_IT_LETS_BY) {
      for (const call of [...SERVICE_CALLS, ...TASK_CALLS]) {
        expect(
          hits(CHANGE, ecs(call, { cluster: "wardensec", service: "wardensec-lane" }, caller)),
          `${who} ${call}`,
        ).toBe(false);
      }
      expect(hits(CHANGE, ecs("RegisterTaskDefinition", { family: "wardensec-scanner" }, caller)), who).toBe(false);
    }
  });

  it("pages on a registration, deregistration or deletion of one of Warden's families, never on a customer's own", () => {
    for (const family of WARDEN_FAMILIES) {
      expect(
        hits(CHANGE, ecs("RegisterTaskDefinition", { family, containerDefinitions: [] }, user("alice"))),
        family,
      ).toBe(true);
      for (const ref of [`${family}:3`, taskDefArn(family, 3)]) {
        expect(hits(CHANGE, ecs("DeregisterTaskDefinition", { taskDefinition: ref }, ADMIN)), ref).toBe(true);
        expect(hits(CHANGE, ecs("DeleteTaskDefinitions", { taskDefinitions: [ref] }, ADMIN)), ref).toBe(true);
        expect(hits(CHANGE, ecs("DeleteTaskDefinitions", { taskDefinitions: ["billing:1", ref] }, ADMIN)), ref).toBe(
          true,
        );
      }
    }
    for (const family of ["billing", "wardensecurity", "my-wardensec-scanner"]) {
      expect(hits(CHANGE, ecs("RegisterTaskDefinition", { family }, user("alice"))), family).toBe(false);
      expect(hits(CHANGE, ecs("DeregisterTaskDefinition", { taskDefinition: `${family}:1` }, ADMIN)), family).toBe(
        false,
      );
      expect(
        hits(CHANGE, ecs("DeregisterTaskDefinition", { taskDefinition: taskDefArn(family, 1) }, ADMIN)),
        family,
      ).toBe(false);
    }
  });

  it("pages on a call that names Warden's service or task by ARN and leaves the cluster out", () => {
    expect(hits(CHANGE, ecs("UpdateService", { service: serviceArn("wardensec-lane"), desiredCount: 0 }, ADMIN))).toBe(
      true,
    );
    expect(hits(CHANGE, ecs("DeleteService", { service: serviceArn("wardensec-console"), force: true }, ADMIN))).toBe(
      true,
    );
    expect(hits(CHANGE, ecs("StopTask", { task: taskArn() }, ADMIN))).toBe(true);
    expect(hits(CHANGE, ecs("ExecuteCommand", { task: taskArn(), command: "sh", interactive: true }, ADMIN))).toBe(
      true,
    );
    // The same names in another cluster are the customer's.
    expect(hits(CHANGE, ecs("UpdateService", { service: serviceArn("wardensec-lane", "dev") }, ADMIN))).toBe(false);
    expect(hits(CHANGE, ecs("StopTask", { task: taskArn("dev") }, ADMIN))).toBe(false);
  });

  it("pages on a task of Warden's definitions started anywhere, by anybody but the install service and the schedule", () => {
    for (const taskDefinition of ["wardensec-scanner", "wardensec-scanner:12", taskDefArn("wardensec-scanner")]) {
      expect(hits(CHANGE, ecs("RunTask", { cluster: "dev", taskDefinition }, user("alice"))), taskDefinition).toBe(
        true,
      );
      expect(
        hits(CHANGE, ecs("RunTask", { taskDefinition }, user("alice"))),
        `${taskDefinition} (default cluster)`,
      ).toBe(true);
      expect(hits(CHANGE, ecs("StartTask", { cluster: "dev", taskDefinition }, ADMIN)), taskDefinition).toBe(true);
      expect(hits(CHANGE, ecs("RunTask", { cluster: "dev", taskDefinition }, SCHEDULE)), taskDefinition).toBe(false);
    }
  });

  it("stays quiet for the customer's own clusters, for reads and for calls that change nothing", () => {
    for (const cluster of [
      "dev",
      "default",
      "wardensec-dev",
      "my-wardensec",
      `arn:${P}:ecs:${REGION}:${ACCOUNT}:cluster/dev`,
    ]) {
      for (const call of [...SERVICE_CALLS, ...TASK_CALLS])
        expect(hits(CHANGE, ecs(call, { cluster, taskDefinition: "billing:2" }, ADMIN)), `${call} ${cluster}`).toBe(
          false,
        );
    }
    // The same cluster name in another account is that account's, whose events never reach this bus.
    for (const call of [
      "DescribeServices",
      "ListTasks",
      "DescribeTasks",
      "DescribeTaskDefinition",
      "ListClusters",
      "TagResource",
    ])
      expect(hits(CHANGE, ecs(call, { cluster: "wardensec", services: ["wardensec-lane"] }, ADMIN)), call).toBe(false);
  });

  it("judges a caller that is not a role session by its type alone, and a role session by its issuer", () => {
    const bare = { type: "IAMUser" } as Who;
    expect(hits(CHANGE, ecs("StopTask", { cluster: "wardensec", task: "t" }, bare))).toBe(true);
    const federated = { ...assumed("Wardensec-Deploy"), type: "FederatedUser" } as Who;
    expect(hits(CHANGE, ecs("StopTask", { cluster: "wardensec", task: "t" }, federated))).toBe(true);
    expect(hits(CHANGE, ecs("StopTask", { cluster: "wardensec", task: "t" }, assumed("Wardensec-Ecs-Schedule")))).toBe(
      false,
    );
  });

  it("names the workload change and omits the caller and event fields", () => {
    const text = pageText(CHANGE, ecs("UpdateService", { cluster: "wardensec", service: "wardensec-lane" }, ADMIN));
    expect(text).not.toContain("UpdateService");
    expect(text).not.toContain(`arn:${P}:sts::${ACCOUNT}:assumed-role/Admin/session`);
    expect(text).not.toContain(`arn:${P}:iam::${ACCOUNT}:role/Admin`);
    expect(text).not.toContain("cluster as sent: wardensec");
    expect(text).toContain("only through the install service");
    expect(text).toContain("An account administrator can still start a changed task before this page arrives.");
    expect(text).not.toMatch(/\bexpected\b/i);
    expect(text).not.toContain("<");
  });
});

describe("wardensec-watch-ecs-roles pages on a use of the ECS execution roles outside Warden's own definitions and cluster", () => {
  const ROLE_NAMES = ["Wardensec-Ecs-Exec", "Wardensec-Ecs-Exec-Scanner", "Wardensec-Ecs-Exec-Worker"];
  const asArn = (name: string) => `arn:${P}:iam::${ACCOUNT}:role/${name}`;
  const spellings = ROLE_NAMES.flatMap((n) => [n, asArn(n)]);

  it("pages on a registration outside the wardensec- families that names either role, by short name or ARN, whoever registers it", () => {
    for (const role of spellings) {
      for (const field of ["taskRoleArn", "executionRoleArn"]) {
        for (const [who, caller] of [...WHOM_IT_PAGES, ...WHOM_IT_LETS_BY]) {
          expect(
            hits(ROLES, ecs("RegisterTaskDefinition", { family: "evil", [field]: role }, caller)),
            `${who} ${field} ${role}`,
          ).toBe(true);
        }
      }
    }
  });

  it("is silent for Warden's own families, and for a registration that names no such role", () => {
    for (const family of WARDEN_FAMILIES) {
      for (const role of spellings)
        expect(
          hits(ROLES, ecs("RegisterTaskDefinition", { family, taskRoleArn: role, executionRoleArn: role }, DEPLOYER)),
          family,
        ).toBe(false);
    }
    for (const role of [
      "Wardensec-Hub-ReadOnly",
      asArn("Wardensec-Console"),
      asArn("billing-task"),
      "Wardensec-Ecs-Egress",
    ]) {
      expect(
        hits(
          ROLES,
          ecs("RegisterTaskDefinition", { family: "evil", taskRoleArn: role, executionRoleArn: role }, ADMIN),
        ),
        role,
      ).toBe(false);
    }
    expect(hits(ROLES, ecs("RegisterTaskDefinition", { family: "evil" }, ADMIN))).toBe(false);
  });

  it("pages on a RunTask or StartTask that overrides a task's role to either one, in any cluster", () => {
    for (const role of spellings) {
      for (const field of ["taskRoleArn", "executionRoleArn"]) {
        for (const cluster of ["wardensec", "dev"]) {
          expect(
            hits(ROLES, ecs("RunTask", { cluster, taskDefinition: "billing:1", overrides: { [field]: role } }, ADMIN)),
            `${field} ${role} ${cluster}`,
          ).toBe(true);
        }
        expect(
          hits(ROLES, ecs("StartTask", { taskDefinition: "billing:1", overrides: { [field]: role } }, ADMIN)),
        ).toBe(true);
      }
    }
    expect(
      hits(
        ROLES,
        ecs(
          "RunTask",
          { cluster: "dev", taskDefinition: "billing:1", overrides: { taskRoleArn: asArn("billing-task") } },
          ADMIN,
        ),
      ),
    ).toBe(false);
    expect(
      hits(ROLES, ecs("RunTask", { cluster: "dev", taskDefinition: "billing:1", overrides: { cpu: "256" } }, ADMIN)),
    ).toBe(false);
  });

  it("pages on a task or service of Warden's families outside the cluster wardensec, the cluster left out included, by anybody", () => {
    for (const call of ["RunTask", "StartTask", "CreateService", "UpdateService"]) {
      for (const taskDefinition of ["wardensec-scanner:12", taskDefArn("wardensec-scanner"), "wardensec-egress"]) {
        for (const [who, caller] of [...WHOM_IT_PAGES, ...WHOM_IT_LETS_BY]) {
          expect(
            hits(ROLES, ecs(call, { cluster: "dev", taskDefinition }, caller)),
            `${who} ${call} ${taskDefinition}`,
          ).toBe(true);
          expect(
            hits(ROLES, ecs(call, { taskDefinition }, caller)),
            `${who} ${call} ${taskDefinition} (no cluster)`,
          ).toBe(true);
        }
        for (const cluster of ["wardensec", CLUSTER_ARN])
          expect(hits(ROLES, ecs(call, { cluster, taskDefinition }, user("alice"))), `${call} ${cluster}`).toBe(false);
      }
      // Another cluster's own definitions are not Warden's.
      expect(hits(ROLES, ecs(call, { cluster: "dev", taskDefinition: "billing:2" }, ADMIN)), call).toBe(false);
    }
  });

  it("says what the roles trust and why a use outside Warden's tasks matters, naming the caller and the call", () => {
    const text = pageText(
      ROLES,
      ecs(
        "RegisterTaskDefinition",
        { family: "evil", executionRoleArn: asArn("Wardensec-Ecs-Exec-Scanner") },
        user("alice"),
      ),
    );
    expect(text).not.toContain("RegisterTaskDefinition");
    expect(text).not.toContain(`arn:${P}:iam::${ACCOUNT}:user/alice`);
    expect(text).not.toContain("task definition family as sent: evil");
    expect(text).toContain("The scanner execution role can read its secret");
    expect(text).toContain("review the task definition and role trust");
  });
});

describe("the ECS rules fit EventBridge's limits", () => {
  it("keep each pattern under 2048 characters with the account and region written in", () => {
    for (const rule of [CHANGE, ROLES, SCHEDULES, OVERRIDES])
      expect(JSON.stringify(patternOf(rule)).length).toBeLessThan(2048);
  });
});

// Scheduler's CloudTrail records, with its request members in either casing (the U12 proof reads which).
const scheduler = (eventName: string, requestParameters: Record<string, unknown>, who: Who): Ev =>
  envelope({
    eventVersion: "1.09",
    userIdentity: who,
    eventTime: "2026-11-19T00:00:00Z",
    eventSource: "scheduler.amazonaws.com",
    eventName,
    awsRegion: REGION,
    sourceIPAddress: "192.0.2.10",
    userAgent: "aws-cli/2.15.33",
    requestParameters,
    responseElements: null,
    readOnly: false,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    eventCategory: "Management",
  }) as Ev;
const GROUP = "wardensec-ecs";
// What ECS_SCHEDULE_GROUP names, so the rule and the stack cannot drift apart.
const groupOfStack = String(
  (((ECS_T.Resources as Record<string, CfnObject>).ScheduleGroup ?? {}).Properties as CfnObject | undefined)?.Name,
);

describe("wardensec-watch-ecs-schedule pages on a schedule in Warden's group by anybody but the install service", () => {
  const universal = {
    Arn: "arn:aws:scheduler:::aws-sdk:ecs:runTask",
    RoleArn: `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Ecs-Schedule`,
    Input: JSON.stringify({ Cluster: "wardensec", TaskDefinition: "wardensec-scanner", Overrides: {} }),
  };

  it("watches the group the ECS stack makes", () => {
    expect(groupOfStack).toBe(GROUP);
  });

  it("pages on a schedule made, changed or deleted there, in either casing, by every other caller, the schedule role included", () => {
    for (const [who, caller] of [...WHOM_IT_PAGES, ["the scan schedule's role", SCHEDULE] as [string, Who]]) {
      for (const call of ["CreateSchedule", "UpdateSchedule", "DeleteSchedule"]) {
        expect(
          hits(SCHEDULES, scheduler(call, { Name: "x", GroupName: GROUP, Target: universal }, caller)),
          `${who} ${call}`,
        ).toBe(true);
        expect(hits(SCHEDULES, scheduler(call, { name: "x", groupName: GROUP }, caller)), `${who} ${call}`).toBe(true);
      }
      for (const call of ["CreateScheduleGroup", "DeleteScheduleGroup"])
        expect(hits(SCHEDULES, scheduler(call, { Name: GROUP }, caller)), `${who} ${call}`).toBe(true);
      expect(
        hits(
          SCHEDULES,
          scheduler(
            "TagResource",
            { ResourceArn: `arn:${P}:scheduler:${REGION}:${ACCOUNT}:schedule-group/${GROUP}` },
            caller,
          ),
        ),
        who,
      ).toBe(true);
    }
  });

  it("is silent for the install service, and for the customer's own groups", () => {
    for (const call of ["CreateSchedule", "UpdateSchedule", "DeleteSchedule"])
      expect(hits(SCHEDULES, scheduler(call, { Name: "wardensec-scanner", GroupName: GROUP }, DEPLOYER)), call).toBe(
        false,
      );
    expect(hits(SCHEDULES, scheduler("DeleteScheduleGroup", { Name: GROUP }, DEPLOYER))).toBe(false);
    expect(hits(SCHEDULES, scheduler("CreateSchedule", { Name: "x", GroupName: "default" }, ADMIN))).toBe(false);
    expect(hits(SCHEDULES, scheduler("CreateSchedule", { Name: "x", GroupName: "wardensec-ecs-2" }, ADMIN))).toBe(
      false,
    );
    expect(hits(SCHEDULES, scheduler("CreateScheduleGroup", { Name: "billing" }, ADMIN))).toBe(false);
  });

  it("says who made which call, and why a schedule there matters", () => {
    const text = pageText(SCHEDULES, scheduler("CreateSchedule", { Name: "x", GroupName: GROUP }, ADMIN));
    expect(text).toContain("an ECS schedule changed");
    expect(text).not.toContain(`by arn:${P}:sts::${ACCOUNT}:assumed-role/Admin/session`);
    expect(text).toContain("runs as Warden's schedule role");
  });
});

describe("wardensec-watch-ecs-overrides pages on a task of Warden's started with what it runs overridden, by anybody", () => {
  const OVERRIDDEN: [string, Record<string, unknown>][] = [
    ["a command", { containerOverrides: [{ name: "container", command: ["sh", "-c", "env"] }] }],
    [
      "an environment variable",
      { containerOverrides: [{ name: "container", environment: [{ name: "X", value: "1" }] }] },
    ],
    [
      "an environment file",
      { containerOverrides: [{ name: "container", environmentFiles: [{ type: "s3", value: "arn:aws:s3:::b/k" }] }] },
    ],
    ["the task role", { taskRoleArn: `arn:${P}:iam::${ACCOUNT}:role/Admin` }],
    ["the execution role", { executionRoleArn: `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Ecs-Exec-Scanner` }],
  ];

  it("pages for every caller, the scan schedule's role and the deploy role included, however the task is named", () => {
    for (const [who, caller] of [...WHOM_IT_PAGES, ...WHOM_IT_LETS_BY]) {
      for (const [what, overrides] of OVERRIDDEN) {
        for (const at of [
          { cluster: "wardensec", taskDefinition: taskDefArn("wardensec-scanner") },
          { cluster: CLUSTER_ARN, taskDefinition: "wardensec-scanner:3" },
          { cluster: "dev", taskDefinition: "wardensec-lane" },
        ])
          expect(hits(OVERRIDES, ecs("RunTask", { ...at, overrides }, caller)), `${who} ${what} ${at.cluster}`).toBe(
            true,
          );
        expect(
          hits(OVERRIDES, ecs("StartTask", { cluster: "wardensec", taskDefinition: "x:1", overrides }, caller)),
        ).toBe(true);
      }
    }
  });

  it("is silent for Warden's own scheduled run, a size override, and the customer's own tasks", () => {
    expect(
      hits(
        OVERRIDES,
        ecs("RunTask", { cluster: CLUSTER_ARN, taskDefinition: taskDefArn("wardensec-scanner"), count: 1 }, SCHEDULE),
      ),
    ).toBe(false);
    expect(
      hits(
        OVERRIDES,
        ecs(
          "RunTask",
          {
            cluster: "wardensec",
            taskDefinition: "wardensec-scanner:3",
            overrides: { containerOverrides: [{ name: "container", cpu: 512 }] },
          },
          ADMIN,
        ),
      ),
    ).toBe(false);
    expect(
      hits(
        OVERRIDES,
        ecs(
          "RunTask",
          {
            cluster: "dev",
            taskDefinition: "billing:1",
            overrides: { containerOverrides: [{ name: "app", command: ["x"] }] },
          },
          ADMIN,
        ),
      ),
    ).toBe(false);
  });

  it("closes the change watcher's exemption: the schedule role's overridden run pages here, though not there", () => {
    const run = ecs(
      "RunTask",
      {
        cluster: CLUSTER_ARN,
        taskDefinition: taskDefArn("wardensec-scanner"),
        overrides: { containerOverrides: [{ name: "container", command: ["sh"] }] },
      },
      SCHEDULE,
    );
    expect(hits(CHANGE, run)).toBe(false);
    expect(hits(OVERRIDES, run)).toBe(true);
    const text = pageText(OVERRIDES, run);
    expect(text).not.toContain(`RunTask of ${taskDefArn("wardensec-scanner")} in ${REGION}`);
    expect(text).toContain("does not run the signed release as it was signed");
  });
});
