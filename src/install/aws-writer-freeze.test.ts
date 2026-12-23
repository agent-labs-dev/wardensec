import { expect, it, vi } from "vitest";
import type { Transport } from "../awslite/http.js";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import { AwsCallError, type AwsCaller } from "./aws-call.js";
import { freezeAwsWriters } from "./aws-writer-freeze.js";
import { settleLeftWindow } from "./deploy-window.js";
import type { ScannerStop } from "./ecs-scanner-stop.js";
import { WATCH_RULES } from "./regional-audit.js";
import { stackEvidence } from "./removal-evidence.js";

const scope = { account: "111111111111", partition: "aws", region: "us-east-1", install: "abcd2345" };
const hub = "wardensec-hub";
const id = `arn:aws:cloudformation:us-east-1:${scope.account}:stack/${hub}/f36408e2-b8b2-41b8-95bc-2f6159b35515`;
const rule = "wardensec-notary-drain";
const functionName = "wardensec-authority-notary";
const rows = [
  { LogicalResourceId: "NotaryFunction", ResourceType: "AWS::Lambda::Function", PhysicalResourceId: functionName },
  {
    LogicalResourceId: "NotaryDrainRule",
    ResourceType: "AWS::Events::Rule",
    PhysicalResourceId: `arn:aws:events:us-east-1:${scope.account}:rule/${rule}`,
  },
];
// The bus the rule row above sits on; a trail rule's physical id is "<bus>|<name>".
let ruleBus = "default";
const evidence = async () => ({
  roleId: "AROA00000000000000001",
  stacks: {
    [hub]: await stackEvidence(() =>
      Promise.resolve({
        items: rows.map((r) => ({
          logicalId: r.LogicalResourceId,
          resourceType: r.ResourceType,
          physicalId: r.PhysicalResourceId,
        })),
        next: null,
      }),
    ),
  },
});

function model(refuseReadback = false, timeout = 30, delivery = false, functionUnderTest = functionName) {
  const events: string[] = [];
  const progress: string[] = [];
  let clock = 10;
  let revision = 1;
  let reservation: number | undefined;
  let missed = false;
  let state = "ENABLED";
  const admin: AwsCaller = {
    call: (_service, action, input, schema) => {
      if (action === "DescribeStacks")
        return Promise.resolve(
          schema.parse({
            Stacks: [
              {
                StackId: id,
                StackName: hub,
                StackStatus: "CREATE_COMPLETE",
                Tags: [{ Key: "wardensec:install", Value: scope.install }],
              },
            ],
          }),
        );
      if (action === "ListStackResources") return Promise.resolve(schema.parse({ StackResourceSummaries: rows }));
      expect(input.FunctionName).toBe(`arn:aws:lambda:us-east-1:${scope.account}:function:${functionUnderTest}`);
      if (action === "PutFunctionConcurrency") {
        expect(input.ReservedConcurrentExecutions).toBe(0);
        events.push(action);
        if (!refuseReadback) reservation = 0;
        return Promise.resolve(schema.parse({ ReservedConcurrentExecutions: 0 }));
      }
      if (action === "ListVersionsByFunction")
        return Promise.resolve(
          schema.parse({
            Versions: [
              {
                FunctionArn: input.FunctionName,
                Version: "$LATEST",
                Timeout: timeout,
                RevisionId: `revision-${revision}`,
              },
            ],
          }),
        );
      expect(action).toBe("GetFunctionConcurrency");
      if (missed) {
        missed = false;
        return Promise.resolve(schema.parse({}));
      }
      return Promise.resolve(schema.parse({ ReservedConcurrentExecutions: reservation }));
    },
  };
  const transport: Transport = (request) => {
    const input = JSON.parse(request.body.toString("utf8"));
    if (request.headers["x-amz-target"] === "AWSEvents.ListTargetsByRule")
      return Promise.resolve({
        status: 200,
        headers: {},
        body: Buffer.from(
          JSON.stringify({
            Targets: delivery ? [{ Arn: "arn:aws:sns:us-east-1:111111111111:wardensec-notice" }] : [],
          }),
        ),
      });
    expect(input).toEqual({ Name: rule, EventBusName: ruleBus });
    if (request.headers["x-amz-target"] === "AWSEvents.DisableRule") {
      events.push("DisableRule");
      state = "DISABLED";
    }
    return Promise.resolve({
      status: 200,
      headers: {},
      body: Buffer.from(
        JSON.stringify({
          Name: rule,
          State: state,
          Arn: `arn:aws:events:us-east-1:${scope.account}:rule/${ruleBus === "default" ? "" : `${ruleBus}/`}${rule}`,
        }),
      ),
    });
  };
  return {
    events,
    progress,
    reviseFunction: () => {
      revision++;
    },
    missReservationRead: () => {
      missed = true;
    },
    loseReservation: () => {
      reservation = undefined;
    },
    enableRule: () => {
      state = "ENABLED";
    },
    advance: (ms: number) => {
      clock += ms;
    },

    x: {
      admin,
      transport,
      credentials: () => Promise.resolve({ accessKeyId: "example", secretAccessKey: "example" }),
      beforeWrite: () => undefined,
      report: (line: string) => progress.push(line),
      now: () => clock,
      sleep: (ms: number) => {
        clock += ms;
        events.push(`wait ${ms}`);
        return Promise.resolve();
      },
    },
  };
}

it("closes function admission and reads back the rule before the workload preflight", async () => {
  const { x, events } = model();
  const workloads = () => {
    events.push("workloads");
    return Promise.resolve();
  };
  const approved = await evidence();
  await freezeAwsWriters(x, scope, { [hub]: id }, approved, workloads);
  expect(events).toEqual(["DisableRule", "PutFunctionConcurrency", "workloads", "wait 15000", "wait 15000"]);
  await freezeAwsWriters(x, scope, { [hub]: id }, approved, workloads);
  expect(events.slice(5)).toEqual(["workloads", "wait 15000", "wait 15000"]);
});

it("closes a trail-bus rule whose physical id CloudFormation reports as bus|name", async () => {
  const row = rows[1];
  if (row === undefined) throw new Error("no rule row");
  const saved = { ...row };
  Object.assign(row, { LogicalResourceId: "LaneEcrInRule", PhysicalResourceId: `wardensec-trail|${rule}` });
  ruleBus = "wardensec-trail";
  try {
    const { x, events } = model();
    await freezeAwsWriters(x, scope, { [hub]: id }, await evidence(), () => Promise.resolve());
    expect(events[0]).toBe("DisableRule");
  } finally {
    Object.assign(row, saved);
    ruleBus = "default";
  }
});

it("refuses a named function when reservation readback cannot establish zero", async () => {
  const { x, events } = model(true);
  await expect(
    freezeAwsWriters(x, scope, { [hub]: id }, await evidence(), () => {
      events.push("workloads");
      return Promise.resolve();
    }),
  ).rejects.toThrow(functionName);
  expect(events).toEqual(["DisableRule", "PutFunctionConcurrency"]);
});

it("waits through a signed writer's full invocation before checking workloads and confirming", async () => {
  const { x, events, progress } = model(false, 900);
  const confirmedWriters = () => {
    events.push("confirmed");
    return Promise.resolve();
  };
  await freezeAwsWriters({ ...x, confirmedWriters }, scope, { [hub]: id }, await evidence(), (deadline) => {
    expect(deadline).toBe(x.now() + 300_000);
    events.push("workloads");
    return Promise.resolve();
  });
  expect(events).toEqual(["DisableRule", "PutFunctionConcurrency", "wait 900000", "workloads", "confirmed"]);
  expect(progress).toEqual(["Waiting until 00:16 UTC for Warden's running functions to finish."]);
  events.length = 0;
  await expect(
    freezeAwsWriters(
      x,
      scope,
      { [hub]: id },
      await evidence(),
      () => Promise.resolve(),
      undefined,
      undefined,
      undefined,
      true,
      {
        waitForDrain: true,
      },
    ),
  ).rejects.toThrow(functionName);
  expect(events).toEqual([]);
});

it.each(["stalled clock", "interruption", "expired window", "repeated revisions"])(
  "refuses a signed drain on %s",
  async (fault) => {
    const { x, advance, reviseFunction } = model(false, 900);
    const workloads = vi.fn(() => Promise.resolve());
    const confirmedWriters = vi.fn(() => Promise.resolve());
    await expect(
      freezeAwsWriters(
        {
          ...x,
          confirmedWriters,
          beforeWrite: () => {
            if (fault === "expired window" && x.now() > 900_000) throw new Error("expired");
          },
          sleep: (ms) => {
            if (fault === "interruption") return Promise.reject(new Error("aborted"));
            if (fault === "repeated revisions") reviseFunction();
            advance(fault === "stalled clock" ? ms - 1 : ms);
            return Promise.resolve();
          },
        },
        scope,
        { [hub]: id },
        await evidence(),
        workloads,
      ),
    ).rejects.toThrow(fault === "repeated revisions" ? /versions, revisions or timeouts changed/ : /./);
    expect(workloads).not.toHaveBeenCalled();
    expect(confirmedWriters).not.toHaveBeenCalled();
  },
);

it.each([true, false])(
  "waits out a one millisecond early wake against the same deadline (stopped %s)",
  async (stopped) => {
    const { x, advance } = model(false, 900);
    const waits: number[] = [];
    const start = x.now();
    await freezeAwsWriters(
      {
        ...x,
        sleep: (ms) => {
          waits.push(ms);
          advance(waits.length === 1 ? ms - 1 : ms);
          return Promise.resolve();
        },
      },
      scope,
      { [hub]: id },
      await evidence(),
      () => {
        expect(x.now() - start).toBe(900_000);
        return Promise.resolve();
      },
      undefined,
      undefined,
      undefined,
      false,
      stopped ? { waitForDrain: true } : undefined,
    );
    expect(waits).toEqual([900_000, 1]);
  },
);

it("discards a changed revision and drains again from a new zero observation, even with a saved fence", async () => {
  const { x, reviseFunction, advance, events } = model(false, 900);
  const writerFence = vi.fn((_identity: string, _revision: string, observed: number, reset: boolean) =>
    reset ? observed : 10,
  );
  const waits: number[] = [];
  await freezeAwsWriters(
    {
      ...x,
      writerFence,
      sleep: (ms) => {
        waits.push(ms);
        if (waits.length === 1) reviseFunction();
        advance(ms);
        return Promise.resolve();
      },
    },
    scope,
    { [hub]: id },
    await evidence(),
    () => {
      expect(x.now()).toBe(1_800_010);
      return Promise.resolve();
    },
  );
  expect(waits).toEqual([900_000, 900_000]);
  expect(writerFence.mock.calls.slice(-2)).toEqual([
    [expect.any(String), "", 0, true],
    [expect.any(String), expect.stringContaining("revision-2"), 900_010, true],
  ]);
  expect(events.filter((e) => e === "PutFunctionConcurrency")).toHaveLength(1);
});

it("starts a whole new drain after a missing reservation reads back as zero again", async () => {
  const { x, advance, progress, missReservationRead } = model(false, 900);
  const waits: number[] = [];
  const writerFence = vi.fn((_identity: string, _revision: string, observed: number, reset: boolean) =>
    reset ? observed : 10,
  );
  await freezeAwsWriters(
    {
      ...x,
      writerFence,
      sleep: (ms) => {
        waits.push(ms);
        advance(ms);
        if (waits.length === 1) missReservationRead();
        return Promise.resolve();
      },
    },
    scope,
    { [hub]: id },
    await evidence(),
    () => Promise.resolve(),
  );
  expect(waits).toEqual([900_000, 900_000]);
  expect(progress.join(" ")).toContain("zero reserved concurrency could not be verified");
  expect(writerFence).toHaveBeenLastCalledWith(
    expect.any(String),
    expect.stringContaining("revision-1"),
    900_010,
    true,
  );
});

it("does not restart a drain when the stack no longer matches the approved function", async () => {
  const { x, advance, reviseFunction } = model(false, 900);
  const waits: number[] = [];
  await expect(
    freezeAwsWriters(
      {
        ...x,
        sleep: (ms) => {
          waits.push(ms);
          advance(ms);
          reviseFunction();
          return Promise.resolve();
        },
      },
      scope,
      { [hub]: id },
      await evidence(),
      () => Promise.resolve(),
      undefined,
      {
        caller: () => x.admin,
        stack: () => Promise.resolve({ StackId: waits.length ? "replacement" : id, StackStatus: "CREATE_COMPLETE" }),
      },
    ),
  ).rejects.toThrow(functionName);
  expect(waits).toEqual([900_000]);
});

it("names a missing reservation separately and never re-pauses the unverified function", async () => {
  const { x, advance, events, loseReservation } = model(false, 900);
  const writerFence = vi.fn((_identity: string, _revision: string, observed: number) => observed);
  const workloads = vi.fn(() => Promise.resolve());
  await expect(
    freezeAwsWriters(
      {
        ...x,
        writerFence,
        sleep: (ms) => {
          advance(ms);
          loseReservation();
          return Promise.resolve();
        },
      },
      scope,
      { [hub]: id },
      await evidence(),
      workloads,
    ),
  ).rejects.toThrow("zero reserved concurrency could not be verified");
  expect(writerFence).toHaveBeenLastCalledWith(expect.any(String), "", 0, true);
  expect(events.filter((e) => e === "PutFunctionConcurrency")).toHaveLength(1);
  expect(workloads).not.toHaveBeenCalled();
});

it("says once, with its end time, that it waits for running functions, and repeats nothing while it waits", async () => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-16T10:00:20Z"));
  try {
    const { x, progress } = model(false, 900);
    const waits: number[] = [];
    let during: string[] = [];
    const frozen = freezeAwsWriters(
      {
        ...x,
        now: () => Date.now(),
        // The wait takes its real time here, so every 15-second report that would be made during it is made.
        sleep: async (ms: number) => {
          waits.push(ms);
          const before = progress.length;
          await new Promise<void>((resolve) => setTimeout(resolve, ms));
          if (ms > 15_000) during = progress.slice(before);
        },
      },
      scope,
      { [hub]: id },
      await evidence(),
      () => Promise.resolve(),
      undefined,
      undefined,
      undefined,
      false,
      { waitForDrain: true },
    );
    let settled = false;
    void frozen.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );
    for (let step = 0; step < 200 && !settled; step++) await vi.advanceTimersByTimeAsync(15_000);
    await frozen;
    // The function may run for 15 minutes from 10:00:20, so the wait ends by 10:16.
    expect(waits[0]).toBe(900_000);
    expect(progress.filter((line) => line.startsWith("Waiting until"))).toEqual([
      "Waiting until 10:16 UTC for Warden's running functions to finish.",
    ]);
    expect(during).toEqual([]);
    expect(progress.join("\n")).not.toMatch(/Lambda invocations|Still checking Warden's running functions/);
  } finally {
    vi.useRealTimers();
  }
});

it("reuses a verified zero observation for an unchanged function on retry", async () => {
  const { x, advance, events } = model(false, 900);
  const stamps = new Map<string, number>();
  const controls = {
    ...x,
    writerFence: (identity: string, revision: string, observed: number, reset: boolean) => {
      const key = JSON.stringify([identity, revision]);
      const time = reset ? observed : (stamps.get(key) ?? observed);
      stamps.set(key, time);
      return time;
    },
  };
  const approved = await evidence();
  const workloads = () => Promise.resolve();
  const interrupted = { ...controls, sleep: () => Promise.reject(new Error("interrupted")) };
  await expect(freezeAwsWriters(interrupted, scope, { [hub]: id }, approved, workloads)).rejects.toThrow();
  advance(900_001);
  await freezeAwsWriters(controls, scope, { [hub]: id }, approved, workloads);
  expect(events.some((item) => item.startsWith("wait "))).toBe(false);
  expect(events.filter((item) => item === "PutFunctionConcurrency")).toHaveLength(1);
});

it.each(["eu-west-1", "us-west-2"])("verifies each regional forwarder in %s", async (region) => {
  const { x } = model();
  const stack = `wardensec-member-audit-${region}`;
  const regionalId = id.replace("us-east-1", region).replace(hub, stack);
  const rows = Object.entries(WATCH_RULES).map(([LogicalResourceId, name]) => ({
    LogicalResourceId,
    ResourceType: "AWS::Events::Rule",
    PhysicalResourceId: `arn:aws:events:${region}:${scope.account}:rule/${name}`,
  }));
  const stopped = new Set<string>();
  const admin: AwsCaller = {
    call: (_service, action, _input, schema) => {
      expect(action).toBe("ListStackResources");
      return Promise.resolve(schema.parse({ StackResourceSummaries: rows }));
    },
  };
  const transport: Transport = (req) => {
    expect(req.host).toBe(`events.${region}.amazonaws.com`);
    if (req.headers["x-amz-target"] === "AWSEvents.ListTargetsByRule")
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from('{"Targets":[]}') });
    const { Name, EventBusName } = JSON.parse(req.body.toString());
    expect(EventBusName).toBe("default");
    const row = rows.find((r) => r.PhysicalResourceId.endsWith(`/${Name}`));
    expect(row).toBeDefined();
    if (req.headers["x-amz-target"] === "AWSEvents.DisableRule") stopped.add(Name);
    return Promise.resolve({
      status: 200,
      headers: {},
      body: Buffer.from(
        JSON.stringify({
          Name,
          Arn: row?.PhysicalResourceId,
          State: stopped.has(Name) ? "DISABLED" : "ENABLED",
        }),
      ),
    });
  };
  const regional = await stackEvidence(() =>
    Promise.resolve({
      items: rows.map((r) => ({
        logicalId: r.LogicalResourceId,
        resourceType: r.ResourceType,
        physicalId: r.PhysicalResourceId,
      })),
      next: null,
    }),
  );
  await freezeAwsWriters(
    { ...x, admin, transport },
    scope,
    { [stack]: regionalId },
    { stacks: { [stack]: regional } },
    () => Promise.resolve(),
    undefined,
    {
      caller: () => admin,
      stack: (name) => {
        expect(name).toBe(stack);
        return Promise.resolve({ StackId: regionalId, StackStatus: "CREATE_COMPLETE" });
      },
    },
  );
  expect([...stopped].sort()).toEqual(Object.values(WATCH_RULES).sort());
});

it("refuses a stopped install with enabled writers without waiting or changing them", async () => {
  const { x, events } = model();
  await expect(
    freezeAwsWriters(
      x,
      scope,
      { [hub]: id },
      await evidence(),
      () => Promise.resolve(),
      undefined,
      undefined,
      undefined,
      true,
    ),
  ).rejects.toThrow(rule);
  expect(events).toEqual([]);
});

it("refuses a hub whose declared regional forwarder is outside the approved set", async () => {
  const { x, events } = model();
  await expect(
    freezeAwsWriters(x, scope, { [hub]: id }, await evidence(), () => Promise.resolve(), undefined, {
      caller: () => x.admin,
      stack: () =>
        Promise.resolve({
          StackId: id,
          StackStatus: "CREATE_COMPLETE",
          Parameters: [{ ParameterKey: "RegionalAuditRegions", ParameterValue: "eu-west-1" }],
        }),
    }),
  ).rejects.toThrow("wardensec-member-audit-eu-west-1");
  expect(events).toEqual([]);
});

it.each([rule, functionName])("refuses persistent drift in %s during the final identity read", async (writer) => {
  const { x, enableRule, reviseFunction } = model();
  let reads = 0;
  const inventory = {
    caller: () => x.admin,
    stack: () => {
      if (++reads >= 2) {
        if (writer === rule) enableRule();
        else reviseFunction();
      }
      return Promise.resolve({ StackId: id, StackStatus: "CREATE_COMPLETE" });
    },
  };
  await expect(
    freezeAwsWriters(x, scope, { [hub]: id }, await evidence(), () => Promise.resolve(), undefined, inventory),
  ).rejects.toThrow(writer);
});

it("refuses a previously absent stack that appears during the freeze", async () => {
  const { x, events } = model();
  let seen = false;
  const inventory = {
    caller: () => x.admin,
    stack: () => {
      if (seen) return Promise.resolve({ StackId: id, StackStatus: "CREATE_COMPLETE" });
      seen = true;
      return Promise.resolve(null);
    },
  };
  await expect(
    freezeAwsWriters(x, scope, { [hub]: null }, { stacks: {} }, () => Promise.resolve(), undefined, inventory),
  ).rejects.toThrow(hub);
  expect(events).toEqual([]);
});

it("pauses an SNS delivery rule before the stopped workload phase and sends no write on final verification", async () => {
  const { x, events, enableRule } = model(false, 30, true);
  await expect(
    freezeAwsWriters(
      x,
      scope,
      { [hub]: id },
      await evidence(),
      (_deadline, controls) => {
        if (controls.beforeWrite) {
          expect(events).toContain("DisableRule");
          events.push("pause workloads");
        } else {
          events.push("verify workloads");
          enableRule();
        }
        return Promise.resolve();
      },
      undefined,
      undefined,
      undefined,
      false,
      { waitForDrain: true },
    ),
  ).rejects.toThrow(rule);
  expect(events.filter((event) => event === "DisableRule")).toHaveLength(1);
  expect(events.indexOf("DisableRule")).toBeLessThan(events.indexOf("pause workloads"));
  expect(events.at(-1)).toBe("verify workloads");
});

it("sends the final notice before closing an alert delivery rule", async () => {
  const { x, events, advance } = model(false, 30, true);
  await freezeAwsWriters(
    {
      ...x,
      confirmedWriters: (report) => {
        expect(report.writers.mail?.at).toBeGreaterThan(report.writers.gate?.at ?? Infinity);
        expect(report.export.at).toBeLessThan(report.writers.mail?.at ?? 0);
        return Promise.resolve();
      },
      announceEnding: () => {
        events.push("Notice accepted");
        advance(1000);
        return Promise.resolve();
      },
    },
    scope,
    { [hub]: id },
    await evidence(),
    () => Promise.resolve(),
  );
  expect(events.indexOf("PutFunctionConcurrency")).toBeLessThan(events.indexOf("Notice accepted"));
  expect(events.slice(-2)).toEqual(["Notice accepted", "DisableRule"]);
});

it.each(["EKS", "ECS"])("refuses an unverified signature before provider writes on %s", async () => {
  const { x, events } = model();
  await expect(
    freezeAwsWriters(
      {
        ...x,
        beforeWrite: () => {
          throw new Error("unverified");
        },
      },
      scope,
      { [hub]: id },
      await evidence(),
      () => Promise.resolve(),
    ),
  ).rejects.toThrow();
  expect(events).toEqual([]);
});

it.each(["EKS", "ECS"])("holds %s removal while Inspector is still exporting", async () => {
  const { x, progress } = model();
  const reportId = "report-in-flight";
  const regionalRows = [
    ...rows,
    {
      LogicalResourceId: "AdvisoriesBucket",
      ResourceType: "AWS::S3::Bucket",
      PhysicalResourceId: "wardensec-advisories-111111111111-abcd2345",
    },
  ];
  const footprint = await stackEvidence(() =>
    Promise.resolve({
      items: regionalRows.map((r) => ({
        logicalId: r.LogicalResourceId,
        resourceType: r.ResourceType,
        physicalId: r.PhysicalResourceId,
      })),
      next: null,
    }),
  );
  let status = "IN_PROGRESS";
  let hasRecord = true;
  let enabled = true;
  const sdk: AwsCaller = {
    call(service, action, input, schema, opts) {
      if (action === "DescribeStacks")
        return Promise.resolve(
          schema.parse({
            Stacks: [
              {
                StackName: hub,
                StackId: id,
                StackStatus: "CREATE_COMPLETE",
                Tags: [{ Key: "wardensec:install", Value: scope.install }],
                Parameters: [{ ParameterKey: "SbomExport", ParameterValue: enabled ? "yes" : "no" }],
              },
            ],
          }),
        );
      if (action === "ListStackResources")
        return Promise.resolve(schema.parse({ StackResourceSummaries: regionalRows }));
      if (service === "s3") {
        expect(input).toMatchObject({ ExpectedBucketOwner: scope.account, Key: "sbom/report-state.json" });
        if (!hasRecord) return Promise.reject(new AwsCallError(service, action, "NoSuchKey", 404));
        const bytes = Buffer.from(JSON.stringify({ state: "started", reportId }));
        return Promise.resolve(
          schema.parse({
            ContentLength: bytes.length,
            Body: { transformToByteArray: () => Promise.resolve(bytes) },
          }),
        );
      }
      if (service === "inspector2") {
        expect(input).toEqual({ reportId });
        if (status === "unread") return Promise.reject(new AwsCallError(service, action, "NoSuchKey", 404));
        return Promise.resolve(schema.parse({ reportId, status }));
      }
      return x.admin.call(service, action, input, schema, opts);
    },
  };
  const freeze = () =>
    freezeAwsWriters({ ...x, admin: sdk }, scope, { [hub]: id }, { stacks: { [hub]: footprint } }, () =>
      Promise.resolve(),
    );
  await expect(freeze()).rejects.toThrow("the SBOM export");
  expect(progress.some((line) => line.includes("SBOM export"))).toBe(true);
  for (status of ["SUCCEEDED", "FAILED", "CANCELLED"]) await expect(freeze()).resolves.toBeUndefined();
  hasRecord = false;
  await expect(freeze()).rejects.toThrow("the SBOM export");
  enabled = false;
  await expect(freeze()).resolves.toBeUndefined();
  hasRecord = true;
  status = "unread";
  await expect(freeze()).rejects.toThrow("the SBOM export");
});

it.each(["signed", "stopped"] as const)(
  "settles a delegated Inspector report before %s removal closes the exporter",
  async (mode) => {
    const admin = "222222222222";
    const fn = "wardensec-sbom";
    const { x, events } = model(false, 30, false, fn);
    const bucket = "wardensec-advisories-111111111111-abcd2345";
    const reportId = "the-current-report";
    const bytes = Buffer.from(JSON.stringify({ state: "started", reportId }));
    const regionalRows = [
      { LogicalResourceId: "SbomFunction", ResourceType: "AWS::Lambda::Function", PhysicalResourceId: fn },
      { LogicalResourceId: "AdvisoriesBucket", ResourceType: "AWS::S3::Bucket", PhysicalResourceId: bucket },
      ...rows.slice(1),
    ];
    const proof = await stackEvidence(() =>
      Promise.resolve({
        items: regionalRows.map((r) => ({
          logicalId: r.LogicalResourceId,
          resourceType: r.ResourceType,
          physicalId: r.PhysicalResourceId,
        })),
        next: null,
      }),
    );
    let metadata: Record<string, string> = { "sbom-admin": admin };
    let checks = 0;
    let readsUntilChange = Infinity;
    let hubReads = 0;
    const sdk: AwsCaller = {
      call(service, action, input, schema, opts) {
        if (action === "DescribeStacks")
          return Promise.resolve(
            schema.parse({
              Stacks: [
                {
                  StackName: hub,
                  StackId: id,
                  StackStatus: "CREATE_COMPLETE",
                  Tags: [{ Key: "wardensec:install", Value: scope.install }],
                  Parameters: [
                    { ParameterKey: "SbomExport", ParameterValue: "yes" },
                    { ParameterKey: "SbomAdminAccount", ParameterValue: admin },
                  ],
                },
              ],
            }),
          );
        if (action === "ListStackResources")
          return Promise.resolve(schema.parse({ StackResourceSummaries: regionalRows }));
        if (service === "s3" && action === "GetObject") {
          expect(input).toEqual({ Bucket: bucket, Key: "sbom/report-state.json", ExpectedBucketOwner: scope.account });
          const current =
            --readsUntilChange < 0 ? Buffer.from(JSON.stringify({ state: "started", reportId: "new" })) : bytes;
          return Promise.resolve(
            schema.parse({
              ContentLength: current.length,
              Body: { transformToByteArray: () => Promise.resolve(current) },
              Metadata: metadata,
            }),
          );
        }
        if (service === "inspector2") hubReads++;
        return x.admin.call(service, action, input, schema, opts);
      },
    };
    const transport: Transport = (request) => {
      if (!request.host.startsWith("lambda.")) return x.transport(request);
      expect(request.path).toContain("function%3Awardensec-sbom/invocations");
      expect(JSON.parse(request.body.toString())).toEqual({});
      expect(request.headers["x-amz-client-context"]).toBeTruthy();
      expect(events).toContain("DisableRule");
      expect(events).not.toContain("PutFunctionConcurrency");
      if (++checks === 2) metadata = { ...metadata, "sbom-report": reportId, "sbom-status": "SUCCEEDED" };
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify({ outcome: "checked" })) });
    };
    const confirmedWriters = vi.fn(() => Promise.resolve());
    const freeze = (observeOnly = false) =>
      freezeAwsWriters(
        { ...x, admin: sdk, transport, confirmedWriters },
        scope,
        { [hub]: id },
        { stacks: { [hub]: proof } },
        () => Promise.resolve(),
        undefined,
        undefined,
        undefined,
        observeOnly,
        mode === "stopped" ? {} : undefined,
      );
    await freeze();
    expect(checks).toBe(2);
    expect(confirmedWriters).toHaveBeenCalledWith(
      expect.objectContaining({ export: expect.objectContaining({ state: "settled", reportId, status: "SUCCEEDED" }) }),
    );
    await freeze();
    expect(checks).toBe(2);
    readsUntilChange = 1;
    await expect(freeze()).rejects.toThrow("SBOM export");
    readsUntilChange = Infinity;
    for (metadata of [
      {},
      { "sbom-admin": scope.account },
      { "sbom-admin": admin, "sbom-report": reportId, "sbom-status": "IN_PROGRESS" },
    ]) {
      await expect(freeze()).rejects.toThrow("SBOM export");
    }
    expect(hubReads).toBe(0);
    expect(checks).toBe(2);
  },
);

it("requires the signed run's attribution before skipping a deleting stack", async () => {
  const { x, events } = model();
  const inventory = {
    caller: () => x.admin,
    stack: () => Promise.resolve({ StackId: id, StackStatus: "DELETE_IN_PROGRESS" }),
  };
  const requested: string[] = [];
  const bound = (name: string, arn: string, status: string) => {
    requested.push(name, arn, status);
    return Promise.resolve(false);
  };
  await expect(
    freezeAwsWriters(x, scope, { [hub]: id }, await evidence(), () => Promise.resolve(), undefined, inventory, bound),
  ).rejects.toThrow(hub);
  expect(requested).toEqual([hub, id, "DELETE_IN_PROGRESS"]);
  expect(events).toEqual([]);
});

it("keeps the full provider control list frozen on resume and stopped verification", async () => {
  const { x, events } = model(false, 30, false, "wardensec-gate");
  const schedule = "wardensec-gate-sweep";
  const group = "wardensec-gate";
  const alarm = "wardensec-gate-drift";
  const gate = "wardensec-gate";
  const gateId = id.replace(hub, gate);
  const resources = [
    ...rows.map((row) =>
      row.PhysicalResourceId === functionName
        ? { ...row, LogicalResourceId: "GateFunction", PhysicalResourceId: gate }
        : row,
    ),
    { LogicalResourceId: "SweepSchedule", ResourceType: "AWS::Scheduler::Schedule", PhysicalResourceId: schedule },
    {
      LogicalResourceId: "SweepScheduleGroup",
      ResourceType: "AWS::Scheduler::ScheduleGroup",
      PhysicalResourceId: group,
    },
    { LogicalResourceId: "GateDriftAlarm", ResourceType: "AWS::CloudWatch::Alarm", PhysicalResourceId: alarm },
  ];
  const proof = await stackEvidence(() =>
    Promise.resolve({
      items: resources.map((r) => ({
        logicalId: r.LogicalResourceId,
        resourceType: r.ResourceType,
        physicalId: r.PhysicalResourceId,
      })),
      next: null,
    }),
  );
  let alarmEnabled = true;
  let scheduleState = "ENABLED";
  const admin: AwsCaller = {
    call(service, action, input, schema, opts) {
      if (action === "ListStackResources") return Promise.resolve(schema.parse({ StackResourceSummaries: resources }));
      if (service === "cloudwatch") {
        expect(input.AlarmNames).toEqual([alarm]);
        if (action === "DisableAlarmActions") {
          events.push(action);
          alarmEnabled = false;
          return Promise.resolve(schema.parse({}));
        }
        expect(action).toBe("DescribeAlarms");
        return Promise.resolve(
          schema.parse({
            MetricAlarms: [
              {
                AlarmName: alarm,
                AlarmArn: `arn:aws:cloudwatch:${scope.region}:${scope.account}:alarm:${alarm}`,
                ActionsEnabled: alarmEnabled,
              },
            ],
          }),
        );
      }
      return x.admin.call(service, action, input, schema, opts);
    },
  };
  const transport: Transport = (request) => {
    if (!request.host.startsWith("scheduler.")) return x.transport(request);
    const arn = `arn:aws:scheduler:${scope.region}:${scope.account}:schedule/${group}/${schedule}`;
    if (request.method === "PUT") {
      const body = JSON.parse(request.body.toString());
      expect(body.State).toBe("DISABLED");
      scheduleState = body.State;
      events.push("DisableSchedule");
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify({ ScheduleArn: arn })) });
    }
    return Promise.resolve({
      status: 200,
      headers: {},
      body: Buffer.from(
        JSON.stringify({
          Arn: arn,
          Name: schedule,
          GroupName: group,
          State: scheduleState,
          ScheduleExpression: "rate(15 minutes)",
          FlexibleTimeWindow: { Mode: "OFF" },
          Target: {
            Arn: `arn:aws:lambda:${scope.region}:${scope.account}:function:wardensec-gate:live`,
            RoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Gate-Scheduler`,
          },
        }),
      ),
    });
  };
  const freeze = (stopped = false, fence?: ScannerStop["writerFence"]) =>
    freezeAwsWriters(
      { ...x, admin, transport, ...(fence ? { writerFence: fence } : {}) },
      scope,
      { [gate]: gateId },
      { stacks: { [gate]: proof } },
      () => Promise.resolve(),
      undefined,
      {
        caller: () => admin,
        stack: () => Promise.resolve({ StackId: gateId, StackStatus: "CREATE_COMPLETE" }),
      },
      undefined,
      stopped,
    );
  await freeze();
  await freeze();
  expect(events.filter((value) => !value.startsWith("wait "))).toEqual([
    "DisableSchedule",
    "DisableRule",
    "PutFunctionConcurrency",
    "DisableAlarmActions",
  ]);
  expect(scheduleState).toBe("DISABLED");
  expect(alarmEnabled).toBe(false);
  // There is no saved observation in this model, so read-only stopped verification refuses the
  // Lambda's unproved drain without changing any control.
  const writes = [...events];
  await expect(freeze(true)).rejects.toThrow(gate);
  expect(events).toEqual(writes);
  const stamps = new Map<string, number>();
  const fence: NonNullable<ScannerStop["writerFence"]> = (identity, revision, observed) => {
    const key = JSON.stringify([identity, revision]);
    if (!stamps.has(key)) stamps.set(key, observed);
    return stamps.get(key) as number;
  };
  await freeze(false, fence);
  const verified = [...events];
  await freeze(true, fence);
  expect(events).toEqual(verified);
  const role = new WindowWorld(scope.account);
  role.attached.add(role.policyArns[0] as string);
  expect(await settleLeftWindow(role.port(), () => false, true, true)).toMatchObject({ state: "settled", detached: 1 });
  expect(role.attached.size).toBe(0);
  expect(scheduleState).toBe("DISABLED");
  expect(alarmEnabled).toBe(false);
  alarmEnabled = true;
  await expect(
    freezeAwsWriters(
      { ...x, admin, transport },
      scope,
      { [gate]: gateId },
      { stacks: { [gate]: proof } },
      (_deadline, controls) => {
        if (controls.beforeWrite) expect(alarmEnabled).toBe(false);
        else alarmEnabled = true;
        return Promise.resolve();
      },
      undefined,
      {
        caller: () => admin,
        stack: () => Promise.resolve({ StackId: gateId, StackStatus: "CREATE_COMPLETE" }),
      },
      undefined,
      false,
      { waitForDrain: true },
    ),
  ).rejects.toThrow(alarm);
  expect(events.filter((event) => event === "DisableAlarmActions")).toHaveLength(2);
});

it("sends a throttled DisableAlarmActions again after a pause, on a stopped install", async () => {
  const { x, events } = model();
  const alarm = "wardensec-gate-bell-rule-failing";
  const resources = [
    ...rows,
    { LogicalResourceId: "GateBellRuleFailedAlarm", ResourceType: "AWS::CloudWatch::Alarm", PhysicalResourceId: alarm },
  ];
  const proof = await stackEvidence(() =>
    Promise.resolve({
      items: resources.map((r) => ({
        logicalId: r.LogicalResourceId,
        resourceType: r.ResourceType,
        physicalId: r.PhysicalResourceId,
      })),
      next: null,
    }),
  );
  let alarmEnabled = true;
  let throttled = 0;
  const admin: AwsCaller = {
    call(service, action, input, schema, opts) {
      if (action === "ListStackResources") return Promise.resolve(schema.parse({ StackResourceSummaries: resources }));
      if (service === "cloudwatch") {
        if (action === "DisableAlarmActions") {
          events.push(action);
          if (throttled < 2) {
            throttled += 1;
            return Promise.reject(new AwsCallError(service, action, "Throttling", 400));
          }
          alarmEnabled = false;
          return Promise.resolve(schema.parse({}));
        }
        return Promise.resolve(
          schema.parse({
            MetricAlarms: [
              {
                AlarmName: alarm,
                AlarmArn: `arn:aws:cloudwatch:${scope.region}:${scope.account}:alarm:${alarm}`,
                ActionsEnabled: alarmEnabled,
              },
            ],
          }),
        );
      }
      return x.admin.call(service, action, input, schema, opts);
    },
  };
  await freezeAwsWriters(
    { ...x, admin },
    scope,
    { [hub]: id },
    { stacks: { [hub]: proof } },
    () => Promise.resolve(),
    undefined,
    {
      caller: () => admin,
      stack: () => Promise.resolve({ StackId: id, StackStatus: "CREATE_COMPLETE" }),
    },
    undefined,
    false,
    {},
  ).catch(() => undefined);
  expect(events.filter((event) => event === "DisableAlarmActions")).toEqual([
    "DisableAlarmActions",
    "DisableAlarmActions",
    "DisableAlarmActions",
  ]);
  expect(alarmEnabled).toBe(false);
});

it("sends a throttled DisableRule again after a pause", async () => {
  const { x, events } = model();
  let refused = 0;
  const transport: Transport = (request) => {
    if (request.headers["x-amz-target"] === "AWSEvents.DisableRule" && refused === 0) {
      refused += 1;
      return Promise.resolve({
        status: 400,
        headers: {},
        body: Buffer.from(JSON.stringify({ __type: "ThrottlingException", message: "Rate exceeded" })),
      });
    }
    return x.transport(request);
  };
  await freezeAwsWriters({ ...x, transport }, scope, { [hub]: id }, await evidence(), () => Promise.resolve());
  expect(refused).toBe(1);
  expect(events.slice(0, 2)).toEqual(["wait 400", "DisableRule"]);
});
