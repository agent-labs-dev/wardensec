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
        stacks.set(targetRegion, ownedStack(targetRegion, "CREATE_COMPLETE"));
        world.stack(targetRegion, stack, "CREATE_COMPLETE");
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
          if (request.region === REGIONS[0])
            stacks.set(request.region, ownedStack(request.region, "CREATE_IN_PROGRESS"));
        },
      };
    },
    sleep: async () => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      proposed.push(fake.createChangeSets.length);
      const first = REGIONS[0] as string;
      stacks.set(first, ownedStack(first, "CREATE_COMPLETE"));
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
  expect(outcomes[0]).toMatchObject({ state: "failed", cause: "SESSION_EXPIRED" });
  expect(outcomes.slice(1).every((row) => row.state === "not_started")).toBe(true);
  expect(formatRegionalAuditLines(outcomes, "warden setup go").join(" ")).toContain("change set");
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
    expect(outcomes[0]?.state).toBe(mode === "retained" ? "failed" : "completed");
    expect(outcomes.at(-1)?.state).toBe("already_healthy");
    expect(outcomes.slice(1, -1)).toEqual(
      REGIONS.slice(1, -1).map((region) => ({
        region,
        state: "not_started",
        cause: mode === "retained" ? "BOOTSTRAP_AUDIT_REFUSED" : "SESSION_EXPIRED",
      })),
    );
    expect(fake.calls.some((c) => REGIONS.indexOf(c.region) >= 6)).toBe(false);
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
        region === "eu-central-1"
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

    // Regions after eu-central-1 were NEVER attempted.
    for (const untouched of ["eu-west-1", "us-east-2", "us-west-1", "us-west-2"]) {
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
      "Next:",
      "  warden setup go",
    ]);
    expect(lines.slice(-2)).toEqual(["Next:", "  warden setup go"]);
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
    });
    expect(outcomes.find((o) => o.region === "ap-south-1")?.state).toBe("completed");
    expect(outcomes.find((o) => o.region === "us-west-2")?.state).toBe("completed");
    expect(fake.createChangeSets).toEqual(["ap-south-1", "us-west-2"]);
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

it("names the deployment prerequisite when no Region could start", () => {
  const reason = regionalError(new TypeError("stage failed\n" + "x ".repeat(240)));
  expect(reason).toMatch(/^TypeError: stage failed/);
  expect(reason.length).toBeLessThanOrEqual(240);
  const lines = formatRegionalAuditLines(
    [{ region: "us-west-2", state: "not_started", cause: "BOOTSTRAP_SCOPE_UNREAD" }],
    "resume",
  );
  expect(lines.join(" ")).toMatch(
    /BOOTSTRAP_SCOPE_UNREAD.*Regions not started: us-west-2.*deployment role access.*Next:.*resume/,
  );
});
