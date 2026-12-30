import { createHash } from "node:crypto";
import { rmSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import {
  DEPLOY_ROLE_NAME,
  markerValue,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  windowPolicySets,
} from "../install/deploy-window.js";
import { HeldWindow, WindowCleanupError } from "../install/deploy-window-caller.js";
import { memberAuditName, REGIONAL_AUDIT_CAUSES, WATCH_RULES } from "../install/regional-audit.js";
import { dispatchCloudFormation, serialStackRequest, windowContext } from "../install/window-context.js";
import { canonTemplate } from "../release/canon.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { executeRegionalAudit, regionalAuditIntent } from "./audit-regions.js";
import type { GateClient, LocalStackOps } from "./gate-client.js";
import { SetupHeldSession } from "./held-session.js";
import {
  formatRegionalAuditLines,
  REGIONAL_AUDIT_CONCURRENCY,
  type RegionalAuditOutcome,
  readCompletedAuditRegions,
  reconcileApprovedRegionalAudit,
  recordCompletedAuditRegion,
  regionalAuditStop,
  regionalError,
} from "./regional-audit-run.js";

const ACCOUNT = "123456789012";
const INSTALL_ID = "abcd2345";
const HOME = "us-east-1";
const RELEASE = "a".repeat(64);
const DEPLOY_ROLE = `arn:aws:iam::${ACCOUNT}:role/${DEPLOY_ROLE_NAME}`;
const TEMPLATE_BODY = JSON.stringify({ AWSTemplateFormatVersion: "2010-09-09", Resources: {} });
const EXPECTED_CANON = {
  name: "wardensec-member.yaml",
  sha256: createHash("sha256")
    .update(canonTemplate(Buffer.from(TEMPLATE_BODY)))
    .digest("hex"),
};
const BASE_PARAMS = {
  InstallId: INSTALL_ID,
  HubAccountId: ACCOUNT,
  HubRegion: HOME,
  GlobalRegion: "us-east-1",
  HubClusterName: "",
  TrailLogGroupName: "/wardensec/trail",
  StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL_ID}`,
  VpceIds: "",
  NatEgressCidrs: "",
  ReconEnabled: "no",
  RegionalAuditOnly: "yes",
};

const THREE_RULE_CHANGES = Object.keys(WATCH_RULES).map((id) => ({
  ResourceChange: { Action: "Add", LogicalResourceId: id, ResourceType: "AWS::Events::Rule" },
}));

interface StackState {
  status: string;
  stackId: string;
  roleArn: string;
  tags: { Key: string; Value: string }[];
  templateBody?: string;
}

function ownedStack(region: string, status: string, templateBody = TEMPLATE_BODY): StackState {
  const stack = memberAuditName(region) as string;
  return {
    status,
    stackId: `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${stack}/11111111-1111-1111-1111-111111111111`,
    roleArn: DEPLOY_ROLE,
    tags: [{ Key: "wardensec:install", Value: INSTALL_ID }],
    templateBody,
  };
}

function makeFakeAws(
  stacks: Map<string, StackState>,
  options?: {
    building?: (region: string) => boolean;
    describeError?: (region: string) => Error | null;
    executeError?: (region: string) => Error | null;
    ends?: (region: string) => string | undefined;
    changeSetFails?: (region: string) => boolean;
  },
) {
  const calls: { region: string; action: string }[] = [];
  const createChangeSets: string[] = [];
  const executeChangeSets: string[] = [];
  const world = new WindowWorld(ACCOUNT);

  const aws: AwsCaller = {
    call(service, action, _input, output, opts) {
      const region = opts?.region ?? HOME;
      calls.push({ region, action: `${service}:${action}` });
      if (action === "DescribeStacks") {
        const err = options?.describeError?.(region);
        if (err) return Promise.reject(err);
        const state = stacks.get(region);
        if (!state) {
          return Promise.reject(
            new AwsCallError(
              "cloudformation",
              "DescribeStacks",
              "ValidationError",
              400,
              `Stack with id ${memberAuditName(region)} does not exist`,
            ),
          );
        }
        return Promise.resolve(
          output.parse({
            Stacks: [
              {
                StackName: memberAuditName(region),
                StackId: state.stackId,
                StackStatus: state.status,
                RoleARN: state.roleArn,
                Parameters: Object.entries(BASE_PARAMS).map(([ParameterKey, ParameterValue]) => ({
                  ParameterKey,
                  ParameterValue,
                })),
                Tags: state.tags,
              },
            ],
          }),
        );
      }
      if (action === "GetTemplate") {
        const state = stacks.get(region);
        return Promise.resolve(output.parse({ TemplateBody: state?.templateBody ?? TEMPLATE_BODY }));
      }
      if (action === "DescribeChangeSet") {
        if (options?.changeSetFails?.(region))
          return Promise.resolve(output.parse({ Status: "FAILED", StatusReason: "A hook refused AWS::Events::Rule" }));
        if (options?.building?.(region)) return Promise.resolve(output.parse({ Status: "CREATE_IN_PROGRESS" }));
        return Promise.resolve(
          output.parse({
            Status: "CREATE_COMPLETE",
            Changes: THREE_RULE_CHANGES,
          }),
        );
      }
      return Promise.reject(new Error(`unexpected call ${service}:${action} in ${region}`));
    },
  };

  const issueOps = (region: string, stack: string, name: string): Promise<LocalStackOps> => {
    const stackId =
      stacks.get(region)?.stackId ??
      `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${stack}/11111111-1111-1111-1111-111111111111`;
    return Promise.resolve({
      residual: "test",
      window: world.port(),
      createChangeSet(_input, targetRegion) {
        createChangeSets.push(targetRegion);
        return Promise.resolve({
          id: `arn:aws:cloudformation:${targetRegion}:${ACCOUNT}:changeSet/${name}/22222222-2222-2222-2222-222222222222`,
          stackId,
        });
      },
      executeChangeSet({ region: targetRegion }) {
        executeChangeSets.push(targetRegion);
        const err = options?.executeError?.(targetRegion);
        if (err) return Promise.reject(err);
        const status = options?.ends?.(targetRegion) ?? "CREATE_COMPLETE";
        stacks.set(targetRegion, ownedStack(targetRegion, status));
        world.stack(targetRegion, stack, status);
        return Promise.resolve();
      },
      deleteChangeSet() {
        return Promise.resolve();
      },
    });
  };

  return { world, aws, issueOps, calls, createChangeSets, executeChangeSets };
}

const REGIONS = [
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "sa-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];

/** The order setup runs them in: the home Region's part of the world first. */
const RUN_ORDER = [...REGIONS.slice(13), ...REGIONS.slice(0, 13)];
const FIRST = RUN_ORDER[0] as string;

function forwarding(fake: ReturnType<typeof makeFakeAws>) {
  return {
    aws: fake.aws,
    account: ACCOUNT,
    installId: INSTALL_ID,
    intent: regionalAuditIntent({
      enabled: [HOME, ...REGIONS],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    }),
    parameters: BASE_PARAMS,
    expectedCanon: EXPECTED_CANON,
    templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
    issueOps: fake.issueOps,
    sleep: async (ms: number) => {
      await new Promise((resolve) => setTimeout(resolve, ms));
    },
    now: () => Date.now(),
    deadline: Date.now() + 600_000,
  };
}

async function sharedForwarding() {
  const building = new Set<string>();
  const fake = makeFakeAws(new Map(), {
    building(region) {
      if (building.has(region)) return false;
      building.add(region);
      return true;
    },
  });
  const lifetime = 6 * 3_600_000;
  const serial = await regionalWindow(fake.world, INSTALL_ID, HOME, lifetime);
  const now = () => fake.world.nowMs;
  const deadline = now() + lifetime;
  const heldSession = new SetupHeldSession(RELEASE, INSTALL_ID, now, deadline);
  const polls = new Map<string, Set<number>>();
  const aws: AwsCaller = {
    call(service, action, input, output, opts) {
      const send = () => fake.aws.call(service, action, input, output, opts);
      if (action !== "DescribeChangeSet") return send();
      if (!windowContext.getStore()) throw new Error("unguarded regional poll");
      return serialStackRequest.run(null, () =>
        dispatchCloudFormation(
          async () => {
            const region = opts?.region ?? HOME;
            const leases = polls.get(region) ?? new Set<number>();
            const attached = (await serial.journal.read())?.state.lease?.firstAttach;
            if (attached == null) throw new Error("no live lease");
            leases.add(attached);
            polls.set(region, leases);
            return send();
          },
          () => false,
        ),
      );
    },
  };
  const input = {
    ...forwarding(fake),
    aws,
    now,
    deadline,
    heldSession,
    deployRoleSuffix: "V2" as const,
    sleep: fake.world.port().sleep,
    issueOps: async (region: string, stack: string, name: string): Promise<LocalStackOps> => {
      const ops = await fake.issueOps(region, stack, name);
      return {
        ...ops,
        window: serial.window,
        createChangeSet: (request, place) =>
          serial.send(place, "CreateChangeSet", { ...request, RoleARN: serial.roleArn }, () =>
            ops.createChangeSet(request, place),
          ),
        async executeChangeSet(request) {
          await serial.send(
            region,
            "ExecuteChangeSet",
            {
              StackName: request.stackId,
              ClientRequestToken: request.clientToken,
              ChangeSetName: request.changeSetId,
            },
            () => ops.executeChangeSet(request),
          );
          fake.world.op(region, stack, request.clientToken);
          fake.world.nowMs += 390_000;
        },
      };
    },
  };
  return { fake, input, serial, polls, heldSession };
}

it("guards regional proposal polls across a mid-batch lease rollover", async () => {
  const { fake, input, serial, polls, heldSession } = await sharedForwarding();
  const outcomes = await heldSession.run(() => reconcileApprovedRegionalAudit(input));
  expect(
    outcomes.filter((r) => r.state === "completed"),
    JSON.stringify(outcomes),
  ).toHaveLength(16);
  expect(outcomes.every((r) => r.cause === null)).toBe(true);
  expect(polls.size).toBe(16);
  expect([...polls.values()].some((leases) => leases.size > 1)).toBe(true);
  expect(fake.createChangeSets).toHaveLength(16);
  expect(fake.executeChangeSets).toHaveLength(16);
  expect(fake.world.open()).toBe(false);
  expect(fake.world.markers()).toEqual([]);
  expect(fake.world.attached.size).toBe(1);
  expect((await serial.journal.read())?.state).toMatchObject({
    phase: "released",
    claims: [],
    pending: null,
    lease: null,
  });
});

it.each(["create", "execute"] as const)(
  "propagates regional %s cleanup errors to the shared window owner",
  async (phase) => {
    const { input, heldSession } = await sharedForwarding();
    const error = new WindowCleanupError("Window closure unverified.", "Wardensec-DeployV2");
    vi.spyOn(heldSession, phase).mockRejectedValue(error);
    await expect(heldSession.run(() => reconcileApprovedRegionalAudit(input))).rejects.toBe(error);
  },
);

it("holds the writer through the regional execute wait", async () => {
  const stacks = new Map<string, StackState>();
  const fake = makeFakeAws(stacks);
  const proposed: number[] = [];
  const rows = await reconcileApprovedRegionalAudit({
    ...forwarding(fake),
    issueOps: async (...args) => {
      const ops = await fake.issueOps(...args);
      return {
        ...ops,
        async executeChangeSet(request) {
          await ops.executeChangeSet(request);
          if (request.region === FIRST) stacks.set(request.region, ownedStack(request.region, "CREATE_IN_PROGRESS"));
        },
      };
    },
    sleep: async () => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      proposed.push(fake.createChangeSets.length);
      stacks.set(FIRST, ownedStack(FIRST, "CREATE_COMPLETE"));
    },
  });
  expect(proposed).toEqual([1]);
  expect(rows.filter((r) => r.state === "completed")).toHaveLength(16);
});

it("surfaces unverified regional closure even when no proposal started", async () => {
  const fake = makeFakeAws(new Map());
  const input = forwarding(fake);
  const finish = HeldWindow.prototype.finish;
  vi.spyOn(HeldWindow.prototype, "finish").mockImplementationOnce(async function (this: HeldWindow) {
    await finish.call(this);
    return { state: "failed", detail: "unconfirmed" };
  });
  await expect(
    reconcileApprovedRegionalAudit({ ...input, now: () => (fake.world.open() ? input.deadline : 0) }),
  ).rejects.toMatchObject({ cleanup: expect.stringContaining("Regional deployment window closure is unverified") });
});

it("reports an interrupted regional proposal as started when polling reaches the deadline", async () => {
  const fake = makeFakeAws(new Map(), { building: () => true });
  const input = forwarding(fake);
  let now = 0;
  const outcomes = await reconcileApprovedRegionalAudit({
    ...input,
    now: () => now,
    sleep: () => {
      now = input.deadline;
      return Promise.resolve();
    },
  });
  expect(fake.createChangeSets).toHaveLength(1);
  expect(fake.executeChangeSets).toHaveLength(0);
  expect(outcomes.find((row) => row.region === FIRST)).toMatchObject({ state: "failed", cause: "SESSION_EXPIRED" });
  expect(outcomes.filter((row) => row.state === "not_started")).toHaveLength(15);
  expect(formatRegionalAuditLines(outcomes, "warden setup go").join(" ")).toContain("change set");
});

const HOLDER = {
  opener: "admin",
  plan: "1a2b3c4d".padEnd(64, "0"),
  own: false,
  untilMs: Date.parse("2026-12-24T09:40:59.400Z"),
};
const RESUME_LINE = "warden setup go --plan-sha 1a2b3c4d";

it.each([
  ["an earlier setup run", {}],
  ["the install service", { opener: "gate" }],
  ["a signed removal", { opener: "retire" }],
  ["an earlier step", { opener: null }],
  ["this setup's own earlier attempt", { own: true }],
] as const)("names %s when it holds the deploy window, and blames no access", async (who, over) => {
  const fake = makeFakeAws(new Map());
  const heldSession = new SetupHeldSession(RELEASE, INSTALL_ID, Date.now, Date.now() + 3_600_000);
  vi.spyOn(heldSession, "acquire").mockResolvedValue({
    ok: false,
    code: "GATE_DEPLOY_WINDOW_BUSY",
    detail: "The previous deploy window is still held.",
    holder: { ...HOLDER, ...over },
  });
  const issueOps: typeof fake.issueOps = async (...args) => {
    const ops = await fake.issueOps(...args);
    return ops && { ...ops, window: { ...ops.window, roleGeneration: "2" as const } };
  };
  const input = { ...forwarding(fake), heldSession, issueOps };
  const rows = await reconcileApprovedRegionalAudit(input);
  expect(rows.map(({ region }) => region)).toEqual(REGIONS);
  expect(new Set(rows.map(({ state }) => state))).toEqual(new Set(["not_started"]));
  expect(fake.createChangeSets).toEqual([]);
  expect(formatRegionalAuditLines(rows, RESUME_LINE)).toEqual([
    "Regional forwarding: 0 of 16 Regions covered, 0 failed, 16 not started.",
    `Regional forwarding has not started in: ${REGIONS.join(", ")}`,
    "Another Warden step still holds the deploy window. AWS did not refuse access to these Regions.",
    `Holder: ${who} for plan 1a2b3c4d`,
    "Hold ends: 2026-12-24T09:41:00Z",
    "At or after that time, run:",
    "  warden setup recover --window",
    "Then resume:",
    `  ${RESUME_LINE}`,
  ]);
  const stop = regionalAuditStop(input.intent, { fresh: "warden setup go", resume: RESUME_LINE });
  expect(stop).toMatchObject({ code: "GATE_DEPLOY_WINDOW_BUSY", next: "warden setup recover --window" });
  expect(stop?.detail?.join(" ")).toContain(
    `At or after 2026-12-24T09:41:00Z, run the next command. Then resume: ${RESUME_LINE}`,
  );
  expect(JSON.stringify(stop)).not.toMatch(/access|permission|opt-out/i);
});

it("advises on access only when AWS refused a deploy-window call", async () => {
  const advice = "Verify the account, Region and deployment role access";
  for (const [refusal, shown] of [
    [{ deniedBy: "identity-based policy" }, true],
    [{ detail: "a deploy-window call on role/Wardensec-DeployV2 failed: AccessDenied" }, true],
    [{ serviceFault: true as const }, false],
    [{ code: "GATE_DEPLOY_WINDOW_BUSY" as const }, false],
  ] as const) {
    const fake = makeFakeAws(new Map());
    const heldSession = new SetupHeldSession(RELEASE, INSTALL_ID, Date.now, Date.now() + 3_600_000);
    vi.spyOn(heldSession, "acquire").mockResolvedValue({
      ok: false,
      code: "GATE_DEPLOY_WINDOW_REFUSED",
      detail: "the window did not open",
      ...refusal,
    });
    const issueOps: typeof fake.issueOps = async (...args) => {
      const ops = await fake.issueOps(...args);
      return ops && { ...ops, window: { ...ops.window, roleGeneration: "2" as const } };
    };
    const rows = await reconcileApprovedRegionalAudit({ ...forwarding(fake), heldSession, issueOps });
    expect(formatRegionalAuditLines(rows, RESUME_LINE).join(" ").includes(advice), JSON.stringify(refusal)).toBe(shown);
  }
});

it("covers us-east-1 first, then the home Region's neighbours, and reports in plan order", async () => {
  const enabled = ["ap-south-1", "ca-central-1", "eu-central-1", "eu-north-1", "eu-west-1", "us-east-1", "us-west-2"];
  const intent = regionalAuditIntent({
    enabled,
    optedOut: [],
    home: "eu-central-1",
    account: ACCOUNT,
    partition: "aws",
    templateSha256: "b".repeat(64),
  });
  const planned = enabled.filter((region) => region !== "eu-central-1");
  const fake = makeFakeAws(new Map());
  const asked: string[] = [];
  const outcomes = await reconcileApprovedRegionalAudit({
    ...forwarding(fake),
    intent,
    sleep: async () => undefined,
    issueOps: (region, ...rest) => {
      asked.push(region);
      return fake.issueOps(region, ...rest);
    },
  });
  expect(asked).toEqual(["us-east-1", "eu-north-1", "eu-west-1", "ap-south-1", "ca-central-1", "us-west-2"]);
  expect(outcomes.map(({ region }) => region)).toEqual(planned);
  expect(intent.regions.map(({ region }) => region)).toEqual(planned);
});

it("opens no window when all forwarding Regions were already completed", async () => {
  const fake = makeFakeAws(new Map());
  const rows = await reconcileApprovedRegionalAudit({ ...forwarding(fake), completed: new Set(REGIONS) });
  expect(rows).toEqual(REGIONS.map((region) => ({ region, state: "already_healthy", cause: null })));
  expect(fake.calls).toEqual([]);
  expect(fake.world.calls).toEqual([]);
});

it("stops before the first regional read when the shared session is retained", async () => {
  const fake = makeFakeAws(new Map());
  const heldSession = new SetupHeldSession(RELEASE, INSTALL_ID, Date.now, Date.now() + 3_600_000);
  vi.spyOn(heldSession, "retained", "get").mockReturnValue(true);
  const rows = await reconcileApprovedRegionalAudit({ ...forwarding(fake), heldSession });
  expect(rows).toEqual(REGIONS.map((region) => ({ region, state: "not_started", cause: "BOOTSTRAP_AUDIT_REFUSED" })));
  expect(fake.calls).toEqual([]);
  expect(fake.world.calls).toEqual([]);
});

it("overlaps sixteen regional proposals in one window with at most six in flight and ordered results", async () => {
  vi.useFakeTimers();
  try {
    const polls = new Map<string, number>();
    const fake = makeFakeAws(new Map(), {
      building(region) {
        const count = (polls.get(region) ?? 0) + 1;
        polls.set(region, count);
        return count <= (region === REGIONS[0] ? 4 : 2);
      },
    });
    const completed: string[] = [];
    let active = 0;
    let peak = 0;
    const input = forwarding(fake);
    const start = Date.now();
    const result = reconcileApprovedRegionalAudit({
      ...input,
      issueOps: (...args) => {
        peak = Math.max(peak, ++active);
        return fake.issueOps(...args);
      },
      onCompleted(region) {
        active--;
        completed.push(region);
      },
    });
    await vi.runAllTimersAsync();
    const outcomes = await result;
    expect(peak).toBe(REGIONAL_AUDIT_CONCURRENCY);
    expect(peak).toBe(6);
    expect(Date.now() - start).toBeLessThan(60_000);
    expect(completed).toHaveLength(16);
    expect(completed[0]).not.toBe(REGIONS[0]);
    expect(outcomes).toEqual(REGIONS.map((region) => ({ region, state: "completed", cause: null })));
    expect(fake.world.calls.filter((c) => c.startsWith("AttachRolePolicy ") && c.endsWith("Fuse"))).toHaveLength(1);
    expect(fake.world.open()).toBe(false);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["deadline", "retained"])(
  "stops regional launches at the first %s and preserves completed entries",
  async (mode) => {
    const fake = makeFakeAws(new Map(), { executeError: () => (mode === "retained" ? new Error("ambiguous") : null) });
    const input = forwarding(fake);
    const completed = new Set([REGIONS[15] as string]);
    let now = 0;
    const outcomes = await reconcileApprovedRegionalAudit({
      ...input,
      completed,
      now: () => now,
      onCompleted: () => {
        now = input.deadline;
      },
      sleep: async () => undefined,
    });
    expect(fake.executeChangeSets).toHaveLength(1);
    expect(fake.createChangeSets).toHaveLength(1);
    expect(outcomes.find((row) => row.region === FIRST)?.state).toBe(mode === "retained" ? "failed" : "completed");
    expect(outcomes.at(-1)?.state).toBe("already_healthy");
    expect(outcomes.filter((row) => row.region !== FIRST).slice(0, -1)).toEqual(
      REGIONS.filter((region) => region !== FIRST && !completed.has(region)).map((region) => ({
        region,
        state: "not_started",
        cause: mode === "retained" ? "BOOTSTRAP_AUDIT_REFUSED" : "SESSION_EXPIRED",
      })),
    );
    const admitted = RUN_ORDER.filter((region) => !completed.has(region)).slice(0, 6);
    expect(fake.calls.filter((c) => !admitted.includes(c.region))).toEqual([]);
  },
);

describe("independent regional forwarding resume and ownership verification", () => {
  it("skips already completed Regions with zero AWS calls when resuming after a mid-run failure", async () => {
    const dir = makeTempDir("wd-reg-audit-");
    try {
      const regions = ["us-west-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"];
      const intent = regionalAuditIntent({
        enabled: [HOME, ...regions],
        optedOut: [],
        home: HOME,
        account: ACCOUNT,
        partition: "aws",
        templateSha256: "b".repeat(64),
      });
      const stacks = new Map<string, StackState>();
      const failOnce = new Set(["eu-west-1"]);
      const firstAws = makeFakeAws(stacks, {
        executeError: (region) =>
          failOnce.has(region) ? new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403) : null,
      });

      const first = await reconcileApprovedRegionalAudit({
        aws: firstAws.aws,
        account: ACCOUNT,
        installId: INSTALL_ID,
        intent,
        parameters: BASE_PARAMS,
        expectedCanon: EXPECTED_CANON,
        templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
        issueOps: firstAws.issueOps,
        sleep: async () => undefined,
        now: () => 1_000,
        deadline: 60_000,
        completed: readCompletedAuditRegions(dir),
        onCompleted: (region) => recordCompletedAuditRegion(dir, region),
      });

      expect(first.find((r) => r.region === "ap-southeast-1")?.state).toBe("completed");
      expect(first.find((r) => r.region === "eu-central-1")?.state).toBe("completed");
      expect(first.find((r) => r.region === "eu-west-1")?.state).toBe("failed");
      const saved = readCompletedAuditRegions(dir);
      expect(saved.has("ap-southeast-1")).toBe(true);
      expect(saved.has("eu-central-1")).toBe(true);
      expect(saved.has("eu-west-1")).toBe(false);

      // Resume: already-completed Regions are skipped with ZERO AWS calls; only remaining Regions run.
      const secondAws = makeFakeAws(stacks);
      const second = await reconcileApprovedRegionalAudit({
        aws: secondAws.aws,
        account: ACCOUNT,
        installId: INSTALL_ID,
        intent,
        parameters: BASE_PARAMS,
        expectedCanon: EXPECTED_CANON,
        templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
        issueOps: secondAws.issueOps,
        sleep: async () => undefined,
        now: () => 2_000,
        deadline: 60_000,
        completed: readCompletedAuditRegions(dir),
        onCompleted: (region) => recordCompletedAuditRegion(dir, region),
      });

      expect(second.every((r) => r.state === "already_healthy" || r.state === "completed")).toBe(true);
      expect(secondAws.calls.filter((c) => c.region === "ap-southeast-1")).toHaveLength(0);
      expect(secondAws.calls.filter((c) => c.region === "eu-central-1")).toHaveLength(0);
      expect(secondAws.calls.filter((c) => c.region === "us-west-1")).toHaveLength(0);
      expect(secondAws.calls.filter((c) => c.region === "us-west-2")).toHaveLength(0);
      expect(secondAws.createChangeSets).toEqual(["eu-west-1"]);
      expect(secondAws.executeChangeSets).toEqual(["eu-west-1"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finishes an owned REVIEW_IN_PROGRESS shell and refuses a foreign REVIEW_IN_PROGRESS shell", async () => {
    const intent = regionalAuditIntent({
      enabled: [HOME, "eu-west-1", "eu-central-1"],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const stacks = new Map<string, StackState>([
      ["eu-west-1", ownedStack("eu-west-1", "REVIEW_IN_PROGRESS")],
      [
        "eu-central-1",
        {
          ...ownedStack("eu-central-1", "REVIEW_IN_PROGRESS"),
          tags: [{ Key: "wardensec:install", Value: "other999" }],
        },
      ],
    ]);
    const fake = makeFakeAws(stacks);

    const outcomes = await reconcileApprovedRegionalAudit({
      aws: fake.aws,
      account: ACCOUNT,
      installId: INSTALL_ID,
      intent,
      parameters: BASE_PARAMS,
      expectedCanon: EXPECTED_CANON,
      templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
      issueOps: fake.issueOps,
      sleep: async () => undefined,
      now: () => 1_000,
      deadline: 60_000,
    });

    expect(outcomes.find((o) => o.region === "eu-west-1")).toEqual({
      region: "eu-west-1",
      state: "completed",
      cause: null,
    });
    expect(outcomes.find((o) => o.region === "eu-central-1")).toEqual({
      region: "eu-central-1",
      state: "failed",
      cause: "REGION_STACK_UNOWNED",
    });
    expect(fake.createChangeSets).toEqual(["eu-west-1"]);
    expect(fake.executeChangeSets).toEqual(["eu-west-1"]);
  });

  it.each(["legacy", "protocol 3", "shared protocol 3"] as const)(
    "holds one lease with a marker per Region and releases it within forty minutes for sixteen stacks (%s)",
    async (generation) => {
      const regions = REGIONS;
      const intent = regionalAuditIntent({
        enabled: [HOME, ...regions],
        optedOut: [],
        home: HOME,
        account: ACCOUNT,
        partition: "aws",
        templateSha256: "b".repeat(64),
      });
      const stacks = new Map<string, StackState>();
      const polled = new Set<string>();
      const fake = makeFakeAws(stacks, {
        building: (region) => {
          if (polled.has(region)) return false;
          polled.add(region);
          return true;
        },
      });
      const started = fake.world.nowMs;
      let settles = 0;
      const original = fake.world.port.bind(fake.world);
      vi.spyOn(fake.world, "port").mockImplementation((random) => {
        const port = original(random);
        return {
          ...port,
          sleep: async (ms) => {
            if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) settles++;
            await port.sleep(ms);
          },
        };
      });
      const serial = generation === "legacy" ? null : await regionalWindow(fake.world, INSTALL_ID, HOME);
      const heldSession =
        generation === "shared protocol 3"
          ? new SetupHeldSession(RELEASE, INSTALL_ID, () => fake.world.nowMs, started + 40 * 60_000)
          : undefined;
      const bound: string[] = [];
      const markerLengths = new Map<string, number>();
      const outcomes = await reconcileApprovedRegionalAudit({
        heldSession,
        ...(serial ? { deployRoleSuffix: "V2" as const } : {}),
        aws: fake.aws,
        account: ACCOUNT,
        installId: INSTALL_ID,
        intent,
        parameters: BASE_PARAMS,
        expectedCanon: EXPECTED_CANON,
        templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
        issueOps: async (...args) => {
          const ops = await fake.issueOps(...args);
          return {
            ...ops,
            ...(serial ? { window: serial.window } : {}),
            createChangeSet: (input, region) =>
              serial
                ? serial.send(region, "CreateChangeSet", { ...input, RoleARN: serial.roleArn }, () =>
                    ops.createChangeSet(input, region),
                  )
                : ops.createChangeSet(input, region),
            executeChangeSet: async (input) => {
              expect(fake.world.markers()).toHaveLength(fake.executeChangeSets.length + 1);
              const stack = args[1];
              if (serial) {
                const marker = serial.markers().find((m) => m?.region === input.region);
                expect((await serial.journal.read())?.state.claims[0]?.state).toBe("granted");
                expect(input.clientToken).toMatch(/^wardensec-a06-[0-9a-f]{24}$/);
                if (marker?.token)
                  markerLengths.set(input.region, markerValue({ ...marker, token: marker.token }).length);
                if (
                  marker?.exact?.owner === INSTALL_ID &&
                  marker.exact.stackId === input.stackId &&
                  marker.token === input.clientToken &&
                  marker.stack === stack
                )
                  bound.push(input.region);
                await serial.send(
                  input.region,
                  "ExecuteChangeSet",
                  { StackName: input.stackId, ClientRequestToken: input.clientToken, ChangeSetName: input.changeSetId },
                  () => ops.executeChangeSet(input),
                );
                fake.world.op(input.region, stack, input.clientToken);
              } else await ops.executeChangeSet(input);
              fake.world.nowMs += 67_000;
            },
          };
        },
        sleep: fake.world.port().sleep,
        now: () => fake.world.nowMs,
        deadline: started + 40 * 60_000,
      });
      expect(
        outcomes.filter((o) => o.state === "completed"),
        JSON.stringify(outcomes),
      ).toHaveLength(16);
      await heldSession?.finish();
      if (serial) {
        expect([...markerLengths.keys()].sort()).toEqual([...regions].sort());
        for (const [region, length] of markerLengths) expect(length, region).toBeLessThanOrEqual(256);
        expect(serial.roleName).toBe("Wardensec-DeployV2");
        expect(bound.sort()).toEqual([...regions].sort());
        expect(serial.phases).toContain("finalizing");
        expect((await serial.journal.read())?.state).toMatchObject({
          protocol: 3,
          phase: "released",
          claims: [],
          pending: null,
          lease: null,
        });
        expect(fake.world.markers()).toEqual([]);
        expect(fake.world.attached.size).toBe(1);
      }
      const opens = fake.world.calls.filter((c) => c.startsWith("AttachRolePolicy ") && c.endsWith("Fuse")).length;
      expect(opens).toBeGreaterThan(0);
      expect(opens).toBeLessThanOrEqual(2);
      expect(settles).toBeLessThanOrEqual(2);
      if (serial) expect(settles).toBeGreaterThan(0);
      const policies = windowPolicySets(fake.world.policyArns)[serial ? "ecs" : "eks"];
      expect(fake.world.calls.filter((c) => c.startsWith("AttachRolePolicy "))).toHaveLength(policies.length);
      expect(fake.world.calls.filter((c) => c.startsWith("AttachRolePolicy ") && c.endsWith("Fuse"))).toHaveLength(1);
      expect(fake.world.open()).toBe(false);
      expect(fake.world.nowMs - started).toBeLessThanOrEqual(40 * 60_000);
    },
  );

  it("stops at an ambiguous regional execute and retains its marker", async () => {
    const fake = makeFakeAws(new Map(), { executeError: () => new Error("transient regional failure") });
    const intent = regionalAuditIntent({
      enabled: [HOME, "us-west-1", "us-west-2"],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const results = await reconcileApprovedRegionalAudit({
      aws: fake.aws,
      account: ACCOUNT,
      installId: INSTALL_ID,
      intent,
      parameters: BASE_PARAMS,
      expectedCanon: EXPECTED_CANON,
      templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
      issueOps: fake.issueOps,
      sleep: fake.world.port().sleep,
      now: () => fake.world.nowMs,
      deadline: fake.world.nowMs + 40 * 60_000,
    });
    expect(results.map((o) => o.state)).toEqual(["failed", "not_started"]);
    expect(fake.world.markers()).toHaveLength(1);
    expect(fake.executeChangeSets).toHaveLength(1);
  });

  it("creates 15 missing Regions while skipping the 1 already-healthy Region when resuming before genesis", async () => {
    const fifteenMissing = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-2",
      "us-west-1",
    ];
    const healthy = "us-west-2";
    const intent = regionalAuditIntent({
      enabled: [HOME, healthy, ...fifteenMissing],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const stacks = new Map<string, StackState>([[healthy, ownedStack(healthy, "CREATE_COMPLETE")]]);
    const fake = makeFakeAws(stacks);

    const outcomes = await reconcileApprovedRegionalAudit({
      aws: fake.aws,
      account: ACCOUNT,
      installId: INSTALL_ID,
      intent,
      parameters: BASE_PARAMS,
      expectedCanon: EXPECTED_CANON,
      templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
      issueOps: fake.issueOps,
      sleep: async () => undefined,
      now: () => 1_000,
      deadline: 60_000,
    });

    expect(outcomes.find((o) => o.region === healthy)?.state).toBe("already_healthy");
    expect(fake.createChangeSets).toHaveLength(15);
    expect(fake.createChangeSets).not.toContain(healthy);
    expect(fake.executeChangeSets).toHaveLength(15);
    expect(outcomes.filter((o) => o.state === "completed")).toHaveLength(15);
  });

  it("stops immediately on session expiry with zero AWS calls for unattempted Regions and concise output", async () => {
    const regions = [
      "ap-northeast-1",
      "ap-south-1",
      "eu-central-1",
      "eu-west-1",
      "us-east-2",
      "us-west-1",
      "us-west-2",
    ];
    const intent = regionalAuditIntent({
      enabled: [HOME, ...regions],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const stacks = new Map<string, StackState>();
    const fake = makeFakeAws(stacks, {
      describeError: (region) =>
        region === "us-west-2"
          ? new AwsCallError(
              "cloudformation",
              "DescribeStacks",
              "ExpiredTokenException",
              400,
              "The security token included in the request is expired",
            )
          : null,
    });

    const outcomes = await reconcileApprovedRegionalAudit({
      aws: fake.aws,
      account: ACCOUNT,
      installId: INSTALL_ID,
      intent,
      parameters: BASE_PARAMS,
      expectedCanon: EXPECTED_CANON,
      templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
      issueOps: fake.issueOps,
      sleep: async () => undefined,
      now: () => 1_000,
      deadline: 60_000,
    });

    // Regions after us-west-2 in the run order were NEVER attempted.
    for (const untouched of ["ap-northeast-1", "ap-south-1", "eu-central-1", "eu-west-1"]) {
      expect(fake.calls.filter((c) => c.region === untouched)).toHaveLength(0);
      expect(outcomes.find((o) => o.region === untouched)).toEqual({
        region: untouched,
        state: "not_started",
        cause: "SESSION_EXPIRED",
      });
    }

    const lines = formatRegionalAuditLines(outcomes, "warden setup go");
    expect(lines).toEqual([
      "Regional forwarding: 2 of 7 Regions covered, 0 failed, 5 not started.",
      "  SESSION_EXPIRED: 5.",
      `Regions not started: ${outcomes
        .filter((o) => o.state === "not_started")
        .map((o) => o.region)
        .join(", ")}.`,
      "Renew the installer session for this account before resuming.",
      "Resume the approved plan: warden setup go",
    ]);
    // The one stop screen keeps the Regions not started and the session words, and never offers to leave them out.
    const stop = regionalAuditStop(intent, { fresh: "warden setup go", resume: "warden setup go --plan-sha ab" });
    expect(stop).toMatchObject({ code: "GO_SESSION_ENDED", next: "warden setup go --plan-sha ab" });
    expect(stop?.detail).toEqual([
      "Not started: ap-northeast-1, ap-south-1, eu-central-1, eu-west-1, us-west-2.",
      "Renew the installer session for this account before resuming.",
    ]);
  });

  it("records REGION_READ_FAILED when DescribeStacks is denied or throttled without stopping other Regions", async () => {
    const intent = regionalAuditIntent({
      enabled: [HOME, "ap-south-1", "eu-west-1", "us-west-2"],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const stacks = new Map<string, StackState>();
    const fake = makeFakeAws(stacks, {
      describeError: (region) =>
        region === "eu-west-1"
          ? new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403, "AccessDenied")
          : null,
    });

    const outcomes = await reconcileApprovedRegionalAudit({
      aws: fake.aws,
      account: ACCOUNT,
      installId: INSTALL_ID,
      intent,
      parameters: BASE_PARAMS,
      expectedCanon: EXPECTED_CANON,
      templateUrl: async () => "https://example.invalid/wardensec-member.yaml?versionId=v1",
      issueOps: fake.issueOps,
      sleep: async () => undefined,
      now: () => 1_000,
      deadline: 60_000,
    });

    expect(outcomes.find((o) => o.region === "eu-west-1")).toEqual({
      region: "eu-west-1",
      state: "failed",
      cause: REGIONAL_AUDIT_CAUSES.readFailed,
      lines: ["cloudformation:DescribeStacks AccessDenied"],
      refusal: "unnamed",
    });
    expect(outcomes.find((o) => o.region === "ap-south-1")?.state).toBe("completed");
    expect(outcomes.find((o) => o.region === "us-west-2")?.state).toBe("completed");
    expect(fake.createChangeSets).toEqual(["us-west-2", "ap-south-1"]);
  });

  it("executeRegionalAudit skips completed Regions in gate mode and records newly completed ones", async () => {
    const intent = regionalAuditIntent({
      enabled: [HOME, "eu-west-1", "us-west-2"],
      optedOut: [],
      home: HOME,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "c".repeat(64),
    });
    const sentRegions: string[] = [];
    const onCompleted = vi.fn();
    const gate: GateClient = {
      executor: "gate",
      send: (req: unknown) => {
        const ask = req as { op?: string; region?: string };
        if (ask.op === "plan") {
          const region = ask.region as string;
          sentRegions.push(region);
          return Promise.resolve({
            ok: true,
            op: "plan",
            plan: {
              plan_sha256: "d".repeat(64),
              release_sha256: RELEASE,
              stack: memberAuditName(region) as string,
              template: { file: "wardensec-member.yaml", raw_sha256: "c".repeat(64), matched: true },
              change_set_arn: `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/wd-1/abc`,
              changes: Object.keys(WATCH_RULES).map((logical_id) => ({
                logical_id,
                resource_type: "AWS::Events::Rule",
                action: "Add",
                replacement: "False",
              })),
              refusals: [],
            },
          } as never);
        }
        return Promise.resolve({ ok: true, op: "apply", plan_sha256: "d".repeat(64), executed: true } as never);
      },
    };

    const results = await executeRegionalAudit(
      gate,
      intent,
      { release: RELEASE, account: ACCOUNT, partition: "aws" },
      { completed: new Set(["eu-west-1"]), onCompleted },
    );

    expect(sentRegions).toEqual(["us-west-2"]);
    expect(results).toEqual([
      { region: "eu-west-1", cause: null },
      { region: "us-west-2", cause: null },
    ]);
    expect(onCompleted).toHaveBeenCalledTimes(1);
    expect(onCompleted).toHaveBeenCalledWith("us-west-2");
  });
});

describe("one Region that refuses", () => {
  const FRESH = "warden setup go";
  const RESUME = "warden setup go --plan-sha ab12";
  const commands = { fresh: FRESH, resume: RESUME };
  const REGIONS_HERE = ["ap-south-1", "eu-west-1", "us-west-2"];
  const denial = (deniedBy: "service control policy" | null, noAllowIn: "identity-based policy" | null = null) =>
    new AwsCallError(
      "cloudformation",
      "DescribeStacks",
      "AccessDenied",
      403,
      undefined,
      deniedBy,
      noAllowIn === null ? null : { action: "cloudformation:DescribeStacks", noAllowIn },
    );
  const run = async (
    errors: (region: string) => Error | null,
    o: {
      optedOut?: string[];
      home?: string;
      enabled?: string[];
      ends?: (region: string) => string | undefined;
      changeSetFails?: (region: string) => boolean;
    } = {},
  ) => {
    const home = o.home ?? HOME;
    const intent = regionalAuditIntent({
      enabled: [home, ...(o.enabled ?? REGIONS_HERE), ...(o.optedOut ?? [])],
      optedOut: o.optedOut ?? [],
      home,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const fake = makeFakeAws(new Map(), {
      describeError: errors,
      ...(o.ends ? { ends: o.ends } : {}),
      ...(o.changeSetFails ? { changeSetFails: o.changeSetFails } : {}),
    });
    const waits: number[] = [];
    const outcomes = await reconcileApprovedRegionalAudit({
      ...forwarding(fake),
      intent,
      sleep: async (ms) => void waits.push(ms),
      now: () => 1_000,
      deadline: 60_000,
    });
    return { intent, outcomes, waits, fake, stop: regionalAuditStop(intent, commands) };
  };

  it("offers a new plan without the Regions a service control policy denies, keeping earlier exclusions", async () => {
    const { outcomes, stop } = await run(
      (region) => (region === "us-west-2" || region === "eu-west-1" ? denial("service control policy") : null),
      { optedOut: ["sa-east-1"] },
    );
    expect(outcomes.filter((o) => o.state === "completed").map((o) => o.region)).toEqual(["ap-south-1"]);
    expect(stop).toMatchObject({
      code: "BOOTSTRAP_AUDIT_REFUSED",
      cause: "Regional forwarding failed in eu-west-1, us-west-2.",
      next: `warden setup answers --expert --audit-region-opt-out eu-west-1,sa-east-1,us-west-2 && ${FRESH}`,
    });
    const text = stop?.detail?.join("\n") ?? "";
    expect(text).toContain("eu-west-1, us-west-2: cloudformation:DescribeStacks AccessDenied");
    expect(text).toContain("service control policy");
    expect(text).toContain(RESUME);
    expect(text).toContain("the console still lists eu-west-1, us-west-2 as a gap");
    expect(text).toContain("Warden keeps trying to forward from eu-west-1, us-west-2.");
    // Only the stop screen prints a next command: the resume alone would loop here.
    expect(formatRegionalAuditLines(outcomes, RESUME)).not.toContain("Next:");
  });

  it("names the missing permission of a plain IAM denial and never offers to drop the Region", async () => {
    const { stop } = await run((region) => (region === "us-west-2" ? denial(null, "identity-based policy") : null));
    expect(stop?.next).toBe(RESUME);
    const text = stop?.detail?.join("\n") ?? "";
    expect(text).toContain("cloudformation:DescribeStacks AccessDenied");
    expect(text).toContain("missing a permission in us-west-2");
    expect(JSON.stringify(stop)).not.toContain("--audit-region-opt-out");
  });

  it("names a rolled-back forwarding stack and the way past it, since a resume would fail the same way", async () => {
    const { outcomes, stop } = await run(() => null, {
      ends: (region) => (region === "us-west-2" ? "ROLLBACK_COMPLETE" : undefined),
    });
    expect(outcomes.find((o) => o.region === "us-west-2")).toMatchObject({ state: "failed", cause: "STACK_FAILED" });
    expect(outcomes.filter((o) => o.state === "completed")).toHaveLength(2);
    expect(stop?.next).toBe(RESUME);
    const text = stop?.detail?.join("\n") ?? "";
    expect(text).toContain("us-west-2: wardensec-member-audit-us-west-2 did not settle: ROLLBACK_COMPLETE");
    expect(text).toContain("--audit-region-opt-out us-west-2 && warden setup go");
    expect(text).toContain("does not try again in us-west-2 until the forwarding stack standing there is removed");
    expect(text).not.toContain("keeps trying");
  });

  it("shows why a change set failed, and offers to leave the Region out", async () => {
    const { stop } = await run(() => null, { changeSetFails: (region) => region === "us-west-2" });
    expect(stop?.next).toBe(RESUME);
    const text = stop?.detail?.join("\n") ?? "";
    expect(text).toContain("change set status FAILED: A hook refused AWS::Events::Rule");
    expect(text).toContain("--audit-region-opt-out us-west-2 && warden setup go");
    expect(text).toContain("Warden keeps trying to forward from us-west-2.");
  });

  it("names the action AWS refused when it is not the one that was called", async () => {
    const pass = new AwsCallError("cloudformation", "CreateChangeSet", "AccessDenied", 403, undefined, null, {
      action: "iam:PassRole",
      noAllowIn: "identity-based policy",
    });
    const { stop } = await run((region) => (region === "us-west-2" ? pass : null));
    expect(stop?.detail?.join("\n")).toContain(
      "us-west-2: cloudformation:CreateChangeSet AccessDenied (refused action: iam:PassRole)",
    );
  });

  it("gives both ways on when AWS does not say whose denial it was", async () => {
    const { stop } = await run((region) => (region === "us-west-2" ? denial(null) : null));
    expect(stop?.next).toBe(RESUME);
    expect(stop?.detail?.join("\n")).toContain(
      "warden setup answers --expert --audit-region-opt-out us-west-2 && warden setup go",
    );
  });

  it("reads a throttled Region again and goes on when it answers", async () => {
    let tries = 0;
    const throttled = new AwsCallError("cloudformation", "DescribeStacks", "ThrottlingException", 400);
    const { outcomes, waits, stop } = await run((region) => (region === "us-west-2" && tries++ < 2 ? throttled : null));
    expect(outcomes.every((o) => o.state === "completed")).toBe(true);
    expect(waits.slice(0, 2)).toEqual([2_000, 8_000]);
    expect(stop).toBeNull();
  });

  it("stops after the retries, resuming first and naming the way on without the Region", async () => {
    let tries = 0;
    const { stop, outcomes } = await run((region) => {
      if (region !== "us-west-2") return null;
      tries += 1;
      return new AwsCallError("cloudformation", "DescribeStacks", "ServiceUnavailable", 503);
    });
    expect(tries).toBe(3);
    expect(outcomes.find((o) => o.region === "us-west-2")?.refusal).toBe("transient");
    expect(stop).toMatchObject({ code: "REGION_READ_FAILED", next: RESUME });
    expect(stop?.detail?.join("\n")).toContain("--audit-region-opt-out us-west-2");
  });

  it("never offers to leave out the global Region, which the plan would refuse", async () => {
    const { stop } = await run(() => denial("service control policy"), {
      home: "eu-central-1",
      enabled: ["us-east-1"],
    });
    expect(stop?.next).toBe(RESUME);
    expect(JSON.stringify(stop)).not.toContain("--audit-region-opt-out");
    expect(stop?.detail?.join("\n")).toContain("us-east-1 cannot be left out");
  });

  it("keeps the Region prefix, the pinned release and the plan's parameters in the command", async () => {
    const { intent } = await run((region) => (region === "us-west-2" ? denial("service control policy") : null));
    const head = "AWS_REGION=us-east-1 warden --root-sha256=ab";
    expect(
      regionalAuditStop(intent, { fresh: `${head} setup go --to v0.1.1 --parameter A=b`, resume: RESUME })?.next,
    ).toBe(
      `${head} setup answers --to v0.1.1 --expert --audit-region-opt-out us-west-2 && ${head} setup go --to v0.1.1 --parameter A=b`,
    );
  });

  it("has nothing to say about a plan that ran nothing", () => {
    expect(regionalAuditStop(undefined, commands)).toBeNull();
  });
});

it("groups regional forwarding failures that share a cause", () => {
  const outcomes = Array.from({ length: 30 }, (_, index) => ({
    region: `test-region-${index}`,
    state: "failed" as const,
    cause: "BOOTSTRAP_AUDIT_REFUSED",
  }));
  const lines = formatRegionalAuditLines(outcomes, "warden setup go");
  expect(lines.filter((line) => line.includes("BOOTSTRAP_AUDIT_REFUSED"))).toHaveLength(1);
  expect(lines.join(" ").match(/BOOTSTRAP_AUDIT_REFUSED/g)).toHaveLength(1);
  expect(lines.slice(-2)).toEqual(["Next:", "  warden setup go"]);
});

it("reports one summary for sixteen Regions including those never attempted", () => {
  const outcomes = ["completed", "already_healthy", "failed", "not_started"].flatMap((state, group) =>
    Array.from({ length: 4 }, (_, index) => ({
      region: `test-region-${group}-${index}`,
      state: state as RegionalAuditOutcome["state"],
      cause: state === "failed" ? "REGION_READ_FAILED" : null,
    })),
  );
  expect(formatRegionalAuditLines(outcomes, "warden setup go")).toEqual([
    "Regional forwarding: 8 of 16 Regions covered, 4 failed, 4 not started.",
    "  REGION_READ_FAILED: 4.",
    "Failed Regions: test-region-2-0, test-region-2-1, test-region-2-2, test-region-2-3.",
    "Regions not started: test-region-3-0, test-region-3-1, test-region-3-2, test-region-3-3.",
    "Check CloudFormation read access in the failed Regions.",
    "Next:",
    "  warden setup go",
  ]);
});

it("names role access only for a Region AWS refused", () => {
  const reason = regionalError(new TypeError("stage failed\n" + "x ".repeat(240)));
  expect(reason).toMatch(/^TypeError: stage failed/);
  expect(reason.length).toBeLessThanOrEqual(240);
  const waiting = { region: "us-west-2", state: "not_started", cause: "BOOTSTRAP_SCOPE_UNREAD" } as const;
  const lines = formatRegionalAuditLines([waiting], "resume").join(" ");
  expect(lines).toMatch(/BOOTSTRAP_SCOPE_UNREAD.*Regions not started: us-west-2.*resume/);
  expect(lines).not.toContain("deployment role access");
  const refused = {
    region: "us-west-1",
    state: "failed",
    cause: "BOOTSTRAP_AUDIT_REFUSED",
    accessRefused: true,
  } as const;
  expect(formatRegionalAuditLines([refused, waiting], "resume").join(" ")).toMatch(
    /Regions not started: us-west-2.*deployment role access.*resume/,
  );
});
